#!/usr/bin/env python3
"""
Approach B — Encrypted Envelope Receiver (Client)

Connects to sender over plain TCP, performs mutual authentication via Ed25519,
derives session key via X25519 ECDHE + HKDF, then receives per-chunk
AES-256-GCM encrypted data.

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

    Returns:
        32-byte AES-256-GCM session key.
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
    # Sender's ephemeral pub comes first (same order as sender)
    salt = peer_ephemeral_pub_bytes + my_ephemeral_pub_bytes
    session_key = HKDF(
        algorithm=hashes.SHA256(),
        length=AEAD_KEY_SIZE,
        salt=salt,
        info=b"secure-file-transfer-v1",
    ).derive(shared_secret)

    print(f"  ✓ Session key derived (HKDF-SHA256, {AEAD_KEY_SIZE * 8}-bit)")
    return session_key


def receive_file(host: str, port: int, output_dir: str, keys_dir: str) -> None:
    """Authenticate, receive, decrypt, and verify a file."""
    my_signing_key = load_private_key(os.path.join(keys_dir, "receiver_key.pem"))
    peer_verify_key = load_public_key(os.path.join(keys_dir, "sender_key.pub"))

    temp_path = None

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
            meta_len = struct.unpack("!I", recv_exact(conn, 4))[0]
            meta_nonce = recv_exact(conn, AEAD_NONCE_SIZE)
            meta_ct = recv_exact(conn, meta_len)

            try:
                meta_plain = aesgcm.decrypt(meta_nonce, meta_ct, b"metadata")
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

            # --- Phase 3: Receive Encrypted Chunks ---
            final_path = os.path.join(output_dir, filename)
            temp_path = get_temp_path(final_path)
            cleanup_temp(temp_path)

            print(f"\n[Receiver] Phase 3: Receiving encrypted file...")
            timer = TransferTimer()
            timer.start()
            chunk_index = 0
            running_hash = hashlib.new(HASH_ALGORITHM)

            with open(temp_path, "wb") as f:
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
                        conn.close()
                        sys.exit(1)

                    f.write(plaintext)
                    running_hash.update(plaintext)
                    chunk_index += 1
                    timer.add_bytes(len(plaintext))

                    if chunk_index % 100 == 0 or chunk_index == total_chunks:
                        bar = progress_bar(chunk_index, total_chunks)
                        print(
                            f"\r  {bar} chunk {chunk_index}/{total_chunks} "
                            f"({timer.throughput_mbps():.1f} MB/s)",
                            end="", flush=True,
                        )

                f.flush()
                os.fsync(f.fileno())

            # --- Phase 4: Receive and verify sentinel ---
            print(f"\n\n[Receiver] Phase 4: Verifying sentinel...")
            sentinel_len = struct.unpack("!I", recv_exact(conn, 4))[0]
            sentinel_nonce = recv_exact(conn, AEAD_NONCE_SIZE)
            sentinel_ct = recv_exact(conn, sentinel_len)

            try:
                sentinel_plain = aesgcm.decrypt(sentinel_nonce, sentinel_ct, b"sentinel")
                sentinel = json.loads(sentinel_plain.decode("utf-8"))
                if sentinel.get("chunks_sent") != chunk_index:
                    print(f"[FAIL] Chunk count mismatch: expected {sentinel['chunks_sent']}, "
                          f"got {chunk_index}", file=sys.stderr)
                    cleanup_temp(temp_path)
                    sys.exit(1)
                if sentinel.get("session_id") != session_id:
                    print(f"[FAIL] Session ID mismatch in sentinel!", file=sys.stderr)
                    cleanup_temp(temp_path)
                    sys.exit(1)
                print(f"  ✓ Sentinel verified (chunks: {chunk_index}, session: valid)")
            except InvalidTag:
                print(f"[FAIL] Sentinel decryption failed — tampered!", file=sys.stderr)
                cleanup_temp(temp_path)
                sys.exit(1)

            # --- Phase 5: Verify whole-file hash ---
            print(f"\n[Receiver] Phase 5: Verifying file integrity...")
            actual_hash = running_hash.hexdigest()

            if actual_hash == expected_hash:
                os.rename(temp_path, final_path)
                print(f"\n[SUCCESS] File verified and saved!")
                print(f"  Path:    {os.path.abspath(final_path)}")
                print(f"  SHA-256: {actual_hash}")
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
            if temp_path:
                cleanup_temp(temp_path)
            if attempt < MAX_RETRIES:
                backoff = RETRY_BACKOFF_BASE ** attempt
                print(f"  Retrying in {backoff:.0f}s...")
                time.sleep(backoff)
            else:
                print(f"  Max retries exceeded.", file=sys.stderr)
                sys.exit(1)

        except KeyboardInterrupt:
            print(f"\n[INTERRUPTED] Transfer cancelled.")
            if temp_path:
                cleanup_temp(temp_path)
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
