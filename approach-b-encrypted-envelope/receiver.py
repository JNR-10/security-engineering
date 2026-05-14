#!/usr/bin/env python3
"""
Approach B — Encrypted Envelope Receiver (Client)

Connects to sender over plain TCP, performs mutual authentication via Ed25519,
derives session key via X25519 ECDHE + HKDF, then receives per-chunk
AES-256-GCM encrypted data.

Supports resumable transfer: if a previous transfer was interrupted, the
receiver detects the partial temp file + state, re-hashes existing data,
and requests the sender to resume from where it left off.

Usage:
    python receiver.py [--host HOST] [--port PORT] [--output-dir DIR]
"""

import argparse
import hashlib
import json
import os
import socket
import struct
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature, InvalidTag

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from shared.constants import (
    AEAD_KEY_SIZE,
    AEAD_NONCE_SIZE,
    CHUNK_SIZE,
    CONNECTION_TIMEOUT,
    ED25519_SIG_SIZE,
    HASH_ALGORITHM,
    HOST,
    MAX_RETRIES,
    PORT_B,
    RETRY_BACKOFF_BASE,
    X25519_KEY_SIZE,
)
from shared.utils import (
    TransferTimer,
    cleanup_temp,
    get_temp_path,
    progress_bar,
    recv_exact,
)


# --- Reserved nonces (must match sender) ---
NONCE_METADATA = b"\xff" * AEAD_NONCE_SIZE
NONCE_SENTINEL = b"\xfe" + b"\xff" * (AEAD_NONCE_SIZE - 1)
NONCE_RESUME   = b"\xfd" + b"\xff" * (AEAD_NONCE_SIZE - 1)

# --- Resume state file suffix ---
RESUME_STATE_SUFFIX = ".resume"


def load_private_key(path: str) -> Ed25519PrivateKey:
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_public_key(path: str) -> Ed25519PublicKey:
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def perform_handshake(
    sock: socket.socket,
    my_signing_key: Ed25519PrivateKey,
    peer_verify_key: Ed25519PublicKey,
) -> bytes:
    """
    Receiver side of the handshake. Mirrors the sender's handshake but
    receives first, then sends.
    Returns 32-byte AES-256-GCM session key.
    """
    # Receive sender's ephemeral public key + signature
    peer_ephemeral_pub_bytes = recv_exact(sock, X25519_KEY_SIZE)
    peer_signature = recv_exact(sock, ED25519_SIG_SIZE)
    print(f"  ← Received sender's ephemeral key + signature")

    # Verify sender's signature
    try:
        peer_verify_key.verify(peer_signature, peer_ephemeral_pub_bytes)
        print(f"  ✓ Sender authentication successful")
    except InvalidSignature:
        print(f"  ✗ SENDER AUTHENTICATION FAILED — aborting!", file=sys.stderr)
        raise

    # Generate our ephemeral X25519 keypair
    my_ephemeral = X25519PrivateKey.generate()
    my_ephemeral_pub = my_ephemeral.public_key()
    my_ephemeral_pub_bytes = my_ephemeral_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    # Sign and send our ephemeral public key
    my_signature = my_signing_key.sign(my_ephemeral_pub_bytes)
    sock.sendall(my_ephemeral_pub_bytes)
    sock.sendall(my_signature)
    print(f"  → Sent ephemeral X25519 public key + Ed25519 signature")

    # Compute shared secret
    peer_ephemeral_pub = X25519PublicKey.from_public_bytes(peer_ephemeral_pub_bytes)
    shared_secret = my_ephemeral.exchange(peer_ephemeral_pub)

    # Derive session key — salt order must match sender
    salt = peer_ephemeral_pub_bytes + my_ephemeral_pub_bytes
    session_key = HKDF(
        algorithm=hashes.SHA256(),
        length=AEAD_KEY_SIZE,
        salt=salt,
        info=b"secure-file-transfer-v1",
    ).derive(shared_secret)

    print(f"  ✓ Session key derived (HKDF-SHA256, {AEAD_KEY_SIZE * 8}-bit)")
    return session_key


def send_encrypted(sock: socket.socket, aesgcm: AESGCM,
                   nonce: bytes, data: bytes, aad: bytes) -> None:
    """Encrypt data and send with length prefix + nonce + ciphertext."""
    ct = aesgcm.encrypt(nonce, data, aad)
    sock.sendall(struct.pack("!I", len(ct)))
    sock.sendall(nonce)
    sock.sendall(ct)


def recv_encrypted(sock: socket.socket, aesgcm: AESGCM, aad: bytes) -> tuple:
    """Receive and decrypt a message. Returns (nonce, plaintext)."""
    ct_len = struct.unpack("!I", recv_exact(sock, 4))[0]
    nonce = recv_exact(sock, AEAD_NONCE_SIZE)
    ct = recv_exact(sock, ct_len)
    plaintext = aesgcm.decrypt(nonce, ct, aad)
    return nonce, plaintext


def get_resume_state_path(temp_path: str) -> str:
    """Get the path for the resume state file."""
    return temp_path + RESUME_STATE_SUFFIX


def save_resume_state(temp_path: str, filename: str, file_sha256: str,
                      chunks_received: int) -> None:
    """
    Save resume state to disk so the receiver can resume after a crash.

    The state file records:
      - filename and hash: to verify we're resuming the same file
      - chunks_received: where to resume from
    """
    state = {
        "filename": filename,
        "file_sha256": file_sha256,
        "chunks_received": chunks_received,
        "bytes_received": chunks_received * CHUNK_SIZE,
        "temp_path": temp_path,
        "timestamp": time.time(),
    }
    state_path = get_resume_state_path(temp_path)
    with open(state_path, "w") as f:
        json.dump(state, f, indent=2)


def load_resume_state(temp_path: str, filename: str, file_sha256: str) -> int:
    """
    Check if a valid resume state exists for the given file.

    Returns:
        Number of chunks already received (0 if no valid resume state).
    """
    state_path = get_resume_state_path(temp_path)

    if not os.path.exists(state_path) or not os.path.exists(temp_path):
        return 0

    try:
        with open(state_path, "r") as f:
            state = json.load(f)

        # Verify the state matches this file
        if state.get("filename") != filename:
            print(f"  ⚠ Resume state filename mismatch, starting fresh")
            return 0
        if state.get("file_sha256") != file_sha256:
            print(f"  ⚠ Resume state hash mismatch (different file), starting fresh")
            return 0

        chunks = state.get("chunks_received", 0)
        expected_bytes = chunks * CHUNK_SIZE
        actual_bytes = os.path.getsize(temp_path)

        # Verify the temp file size matches the state
        if actual_bytes < expected_bytes:
            print(f"  ⚠ Temp file smaller than expected "
                  f"({actual_bytes} < {expected_bytes}), starting fresh")
            return 0

        # If temp file is larger, truncate to the last verified chunk boundary
        if actual_bytes > expected_bytes:
            print(f"  ⚠ Temp file has extra bytes, truncating to chunk boundary")
            with open(temp_path, "r+b") as tf:
                tf.truncate(expected_bytes)

        return chunks

    except (json.JSONDecodeError, KeyError, OSError) as e:
        print(f"  ⚠ Invalid resume state: {e}")
        return 0


def cleanup_resume_state(temp_path: str) -> None:
    """Remove the resume state file."""
    state_path = get_resume_state_path(temp_path)
    try:
        if os.path.exists(state_path):
            os.unlink(state_path)
    except OSError:
        pass


def rehash_existing_data(temp_path: str, chunks: int) -> hashlib._Hash:
    """
    Re-compute the running SHA-256 hash for the existing temp file data.
    This is necessary to continue the hash from where we left off.

    Args:
        temp_path: Path to the temp file with partial data.
        chunks: Number of verified chunks in the temp file.

    Returns:
        hashlib hash object with the state up to the given chunks.
    """
    h = hashlib.new(HASH_ALGORITHM)
    bytes_to_hash = chunks * CHUNK_SIZE

    print(f"  Re-hashing {bytes_to_hash / (1024**2):.0f} MB of existing data...")
    start = time.time()

    with open(temp_path, "rb") as f:
        remaining = bytes_to_hash
        while remaining > 0:
            read_size = min(CHUNK_SIZE, remaining)
            data = f.read(read_size)
            if not data:
                break
            h.update(data)
            remaining -= len(data)

    elapsed = time.time() - start
    speed = (bytes_to_hash / (1024**2)) / elapsed if elapsed > 0 else 0
    print(f"  ✓ Re-hashed in {elapsed:.1f}s ({speed:.0f} MB/s)")

    return h


def receive_file(host: str, port: int, output_dir: str, keys_dir: str) -> None:
    """Authenticate, receive, decrypt, and verify a file with resume support."""
    my_signing_key = load_private_key(os.path.join(keys_dir, "receiver_key.pem"))
    peer_verify_key = load_public_key(os.path.join(keys_dir, "sender_key.pub"))

    temp_path = None
    chunk_index = 0
    current_filename = None
    current_hash = None

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            print(f"[Receiver] Connecting to {host}:{port} (attempt {attempt}/{MAX_RETRIES})...")
            conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            conn.settimeout(CONNECTION_TIMEOUT)
            conn.connect((host, port))
            conn.settimeout(None)
            print(f"  TCP connection established")

            # --- Phase 1: Handshake ---
            print(f"\n[Receiver] Phase 1: Handshake")
            try:
                session_key = perform_handshake(conn, my_signing_key, peer_verify_key)
            except InvalidSignature:
                conn.close()
                print(f"[FAIL] Authentication failed. Aborting.", file=sys.stderr)
                sys.exit(1)

            aesgcm = AESGCM(session_key)

            # --- Phase 2: Receive Encrypted Metadata ---
            print(f"\n[Receiver] Phase 2: Receiving metadata...")
            try:
                _, meta_plain = recv_encrypted(conn, aesgcm, b"metadata")
            except InvalidTag:
                print(f"[FAIL] Metadata decryption failed — tampered!", file=sys.stderr)
                conn.close()
                sys.exit(1)

            metadata = json.loads(meta_plain.decode("utf-8"))
            filename = metadata["filename"]
            file_size = metadata["file_size"]
            total_chunks = metadata["total_chunks"]
            expected_hash = metadata["sha256"]
            session_id = metadata["session_id"]

            print(f"  Filename:   {filename}")
            print(f"  Size:       {file_size / (1024**3):.2f} GB")
            print(f"  Chunks:     {total_chunks}")
            print(f"  SHA-256:    {expected_hash}")
            print(f"  Session ID: {session_id[:16]}...")

            # --- Phase 2.5: Resume negotiation ---
            final_path = os.path.join(output_dir, filename)
            temp_path = get_temp_path(final_path)

            print(f"\n[Receiver] Phase 2.5: Resume negotiation...")
            resume_from = load_resume_state(temp_path, filename, expected_hash)

            if resume_from > 0 and resume_from < total_chunks:
                print(f"  ✓ Resuming from chunk {resume_from}/{total_chunks} "
                      f"({resume_from * CHUNK_SIZE / (1024**2):.0f} MB already received)")
                # Re-hash the existing data to continue the running hash
                running_hash = rehash_existing_data(temp_path, resume_from)
            else:
                if resume_from == 0:
                    # Fresh transfer — clean up any stale temp file
                    cleanup_temp(temp_path)
                    cleanup_resume_state(temp_path)
                    print(f"  ✓ Fresh transfer (no resume state found)")
                resume_from = 0
                running_hash = hashlib.new(HASH_ALGORITHM)

            # Send resume offset to sender (encrypted)
            resume_msg = json.dumps({
                "resume_from_chunk": resume_from,
            }).encode("utf-8")
            send_encrypted(conn, aesgcm, NONCE_RESUME, resume_msg, b"resume")

            # --- Phase 3: Receive Encrypted Chunks ---
            remaining_chunks = total_chunks - resume_from
            print(f"\n[Receiver] Phase 3: Receiving {remaining_chunks} encrypted chunks...")
            timer = TransferTimer()
            timer.start()
            chunk_index = resume_from
            current_filename = filename
            current_hash = expected_hash

            # Open in append mode if resuming, write mode if fresh
            file_mode = "ab" if resume_from > 0 else "wb"

            with open(temp_path, file_mode) as f:
                while True:
                    # Read chunk length
                    ct_len = struct.unpack("!I", recv_exact(conn, 4))[0]

                    # Zero-length = end of data chunks
                    if ct_len == 0:
                        break

                    # Read nonce + ciphertext
                    nonce = recv_exact(conn, AEAD_NONCE_SIZE)
                    ciphertext = recv_exact(conn, ct_len)

                    # Expected nonce = chunk index (counter-based)
                    expected_nonce = chunk_index.to_bytes(AEAD_NONCE_SIZE, "big")
                    if nonce != expected_nonce:
                        print(f"\n[FAIL] Nonce mismatch at chunk {chunk_index} "
                              f"— possible reordering attack!", file=sys.stderr)
                        cleanup_temp(temp_path)
                        cleanup_resume_state(temp_path)
                        conn.close()
                        sys.exit(1)

                    # Decrypt with AAD binding chunk to position
                    aad = chunk_index.to_bytes(8, byteorder="big")
                    try:
                        plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
                    except InvalidTag:
                        print(f"\n[FAIL] AEAD tag verification failed at "
                              f"chunk {chunk_index} — data tampered!",
                              file=sys.stderr)
                        cleanup_temp(temp_path)
                        cleanup_resume_state(temp_path)
                        conn.close()
                        sys.exit(1)

                    f.write(plaintext)
                    running_hash.update(plaintext)
                    chunk_index += 1
                    timer.add_bytes(len(plaintext))

                    # Save resume state periodically (every 50 chunks)
                    if chunk_index % 50 == 0:
                        f.flush()
                        save_resume_state(temp_path, filename, expected_hash, chunk_index)

                    if chunk_index % 100 == 0 or chunk_index == total_chunks:
                        bar = progress_bar(chunk_index, total_chunks)
                        print(
                            f"\r  {bar} chunk {chunk_index}/{total_chunks} "
                            f"({timer.throughput_mbps():.1f} MB/s)",
                            end="", flush=True,
                        )

                f.flush()
                os.fsync(f.fileno())

            # Save final resume state (in case sentinel verification fails)
            save_resume_state(temp_path, filename, expected_hash, chunk_index)

            # --- Phase 4: Receive and verify sentinel ---
            print(f"\n\n[Receiver] Phase 4: Verifying sentinel...")
            try:
                _, sentinel_plain = recv_encrypted(conn, aesgcm, b"sentinel")
                sentinel = json.loads(sentinel_plain.decode("utf-8"))
                if sentinel.get("chunks_sent") != chunk_index:
                    print(f"[FAIL] Chunk count mismatch: expected {sentinel['chunks_sent']}, "
                          f"got {chunk_index}", file=sys.stderr)
                    # Don't delete temp — allow resume
                    sys.exit(1)
                if sentinel.get("session_id") != session_id:
                    print(f"[FAIL] Session ID mismatch in sentinel!", file=sys.stderr)
                    cleanup_temp(temp_path)
                    cleanup_resume_state(temp_path)
                    sys.exit(1)
                print(f"  ✓ Sentinel verified (chunks: {chunk_index}, session: valid)")
            except InvalidTag:
                print(f"[FAIL] Sentinel decryption failed — tampered!", file=sys.stderr)
                # Don't delete temp — allow resume
                sys.exit(1)

            # --- Phase 5: Verify whole-file hash ---
            print(f"\n[Receiver] Phase 5: Verifying file integrity...")
            actual_hash = running_hash.hexdigest()

            if actual_hash == expected_hash:
                os.rename(temp_path, final_path)
                cleanup_resume_state(temp_path)  # Clean up state file on success
                print(f"\n[SUCCESS] File verified and saved!")
                print(f"  Path:    {os.path.abspath(final_path)}")
                print(f"  SHA-256: {actual_hash}")
                if resume_from > 0:
                    print(f"  Resumed: from chunk {resume_from} (saved "
                          f"{resume_from * CHUNK_SIZE / (1024**2):.0f} MB of re-transfer)")
                try:
                    conn.sendall(b"OK: Hash verified")
                except Exception:
                    pass
                timer.report("Receive")
            else:
                print(f"\n[FAIL] SHA-256 hash mismatch!", file=sys.stderr)
                print(f"  Expected: {expected_hash}", file=sys.stderr)
                print(f"  Got:      {actual_hash}", file=sys.stderr)
                cleanup_temp(temp_path)
                cleanup_resume_state(temp_path)
                try:
                    conn.sendall(b"FAIL: Hash mismatch")
                except Exception:
                    pass
                sys.exit(1)

            conn.close()
            return

        except InvalidSignature:
            sys.exit(1)

        except ConnectionError as e:
            print(f"\n[ERROR] Connection error: {e}", file=sys.stderr)
            # Save resume state so next run can pick up where we left off
            if temp_path and current_filename and current_hash and chunk_index > 0:
                save_resume_state(temp_path, current_filename, current_hash, chunk_index)
                print(f"  Resume state saved: {chunk_index} chunks received")
            if attempt < MAX_RETRIES:
                backoff = RETRY_BACKOFF_BASE ** attempt
                print(f"  Retrying in {backoff:.0f}s...")
                time.sleep(backoff)
            else:
                print(f"  Max retries exceeded. Resume state preserved.", file=sys.stderr)
                sys.exit(1)

        except KeyboardInterrupt:
            print(f"\n[INTERRUPTED] Transfer cancelled. Resume state preserved.")
            # Save state so next run can resume
            if temp_path and os.path.exists(temp_path):
                print(f"  Temp file preserved at: {temp_path}")
            sys.exit(130)


def main():
    parser = argparse.ArgumentParser(
        description="Approach B: Encrypted Envelope Receiver"
    )
    parser.add_argument("--host", default=HOST, help=f"Host (default: {HOST})")
    parser.add_argument("--port", type=int, default=PORT_B, help=f"Port (default: {PORT_B})")
    parser.add_argument("--output-dir", default=".", help="Output directory")
    parser.add_argument(
        "--keys-dir",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys"),
        help="Directory containing identity keys",
    )
    args = parser.parse_args()
    os.makedirs(args.output_dir, exist_ok=True)

    if not os.path.isdir(args.keys_dir):
        print(f"[ERROR] Keys dir not found: {args.keys_dir}", file=sys.stderr)
        print(f"  Run: python generate_keys.py", file=sys.stderr)
        sys.exit(1)

    receive_file(args.host, args.port, args.output_dir, args.keys_dir)


if __name__ == "__main__":
    main()
