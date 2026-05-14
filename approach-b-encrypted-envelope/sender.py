#!/usr/bin/env python3
"""
Approach B — Encrypted Envelope Sender (Server)

Performs Ed25519 mutual auth + X25519 ECDHE key exchange over plain TCP,
then streams per-chunk AES-256-GCM encrypted data.

Supports resumable transfer: receiver can request to start from a specific
chunk offset, and the sender will seek to that position and stream from there.

Usage:
    python sender.py <file_to_send> [--host HOST] [--port PORT]
"""

import argparse
import hashlib
import json
import os
import socket
import struct
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature, InvalidTag

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from shared.constants import (
    AEAD_KEY_SIZE,
    AEAD_NONCE_SIZE,
    CHUNK_SIZE,
    ED25519_SIG_SIZE,
    HOST,
    PORT_B,
    X25519_KEY_SIZE,
)
from shared.utils import (
    TransferTimer,
    compute_sha256,
    progress_bar,
    recv_exact,
)


# --- Reserved nonces (must not collide with chunk nonces 0..N-1) ---
NONCE_METADATA = b"\xff" * AEAD_NONCE_SIZE           # Metadata message
NONCE_SENTINEL = b"\xfe" + b"\xff" * (AEAD_NONCE_SIZE - 1)  # Sentinel message
NONCE_RESUME   = b"\xfd" + b"\xff" * (AEAD_NONCE_SIZE - 1)  # Resume negotiation


def load_private_key(path: str) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from PEM."""
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_public_key(path: str) -> Ed25519PublicKey:
    """Load an Ed25519 public key from PEM."""
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def perform_handshake(
    sock: socket.socket,
    my_signing_key: Ed25519PrivateKey,
    peer_verify_key: Ed25519PublicKey,
) -> bytes:
    """
    Sender-side handshake: mutual auth + key exchange.
    Returns 32-byte session key.
    """
    # Generate ephemeral X25519 (forward secrecy — discarded after)
    my_eph = X25519PrivateKey.generate()
    my_eph_pub = my_eph.public_key()
    my_eph_pub_bytes = my_eph_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    # Sign ephemeral key with long-term identity
    my_sig = my_signing_key.sign(my_eph_pub_bytes)

    # Send: ephemeral_pub(32B) + signature(64B)
    sock.sendall(my_eph_pub_bytes)
    sock.sendall(my_sig)
    print(f"  → Sent ephemeral X25519 key + Ed25519 signature")

    # Receive peer's ephemeral key + signature
    peer_eph_pub_bytes = recv_exact(sock, X25519_KEY_SIZE)
    peer_sig = recv_exact(sock, ED25519_SIG_SIZE)
    print(f"  ← Received peer's ephemeral key + signature")

    # Verify — fail closed on bad signature
    try:
        peer_verify_key.verify(peer_sig, peer_eph_pub_bytes)
        print(f"  ✓ Peer authentication successful")
    except InvalidSignature:
        print(f"  ✗ PEER AUTHENTICATION FAILED!", file=sys.stderr)
        raise

    # X25519 shared secret
    peer_eph_pub = X25519PublicKey.from_public_bytes(peer_eph_pub_bytes)
    shared_secret = my_eph.exchange(peer_eph_pub)

    # HKDF key derivation
    # Salt = sender_eph_pub || receiver_eph_pub (consistent ordering)
    salt = my_eph_pub_bytes + peer_eph_pub_bytes
    session_key = HKDF(
        algorithm=hashes.SHA256(),
        length=AEAD_KEY_SIZE,
        salt=salt,
        info=b"secure-file-transfer-v1",
    ).derive(shared_secret)

    print(f"  ✓ Session key derived ({AEAD_KEY_SIZE * 8}-bit)")
    return session_key


def send_encrypted(sock: socket.socket, aesgcm: AESGCM,
                   nonce: bytes, data: bytes, aad: bytes) -> None:
    """Encrypt data and send with length prefix + nonce + ciphertext."""
    ct = aesgcm.encrypt(nonce, data, aad)
    sock.sendall(struct.pack("!I", len(ct)))
    sock.sendall(nonce)
    sock.sendall(ct)


def recv_encrypted(sock: socket.socket, aesgcm: AESGCM, aad: bytes) -> tuple:
    """Receive and decrypt a length-prefixed encrypted message. Returns (nonce, plaintext)."""
    ct_len = struct.unpack("!I", recv_exact(sock, 4))[0]
    nonce = recv_exact(sock, AEAD_NONCE_SIZE)
    ct = recv_exact(sock, ct_len)
    plaintext = aesgcm.decrypt(nonce, ct, aad)
    return nonce, plaintext


def send_file(filepath: str, host: str, port: int, keys_dir: str) -> None:
    """Authenticate, encrypt, and stream a file over plain TCP with resume support."""
    # Load identity keys
    my_key = load_private_key(os.path.join(keys_dir, "sender_key.pem"))
    peer_pub = load_public_key(os.path.join(keys_dir, "receiver_key.pub"))

    # File metadata
    filename = os.path.basename(filepath)
    file_size = os.path.getsize(filepath)
    total_chunks = (file_size + CHUNK_SIZE - 1) // CHUNK_SIZE

    print(f"[Sender] Preparing: {filename}")
    print(f"  Size:   {file_size / (1024**3):.2f} GB")
    print(f"  Chunks: {total_chunks} × {CHUNK_SIZE // 1024} KB")

    print(f"  Computing SHA-256...")
    file_hash = compute_sha256(filepath)
    print(f"  SHA-256: {file_hash}")

    session_id = os.urandom(16).hex()

    # Listen for connection
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(1)

    print(f"\n[Sender] Listening on {host}:{port}...")

    try:
        conn, addr = srv.accept()
        print(f"  TCP from {addr}")

        # Phase 1: Handshake
        print(f"\n[Sender] Phase 1: Handshake")
        try:
            session_key = perform_handshake(conn, my_key, peer_pub)
        except InvalidSignature:
            conn.close()
            return

        aesgcm = AESGCM(session_key)

        # Phase 2: Encrypted metadata
        print(f"\n[Sender] Phase 2: Sending metadata...")
        meta = json.dumps({
            "filename": filename,
            "file_size": file_size,
            "total_chunks": total_chunks,
            "sha256": file_hash,
            "session_id": session_id,
            "chunk_size": CHUNK_SIZE,
        }).encode("utf-8")

        send_encrypted(conn, aesgcm, NONCE_METADATA, meta, b"metadata")
        print(f"  ✓ Metadata sent")

        # Phase 2.5: Resume negotiation — receive resume offset from receiver
        print(f"\n[Sender] Phase 2.5: Resume negotiation...")
        try:
            _, resume_data = recv_encrypted(conn, aesgcm, b"resume")
            resume_info = json.loads(resume_data.decode("utf-8"))
            resume_from = resume_info.get("resume_from_chunk", 0)
        except (InvalidTag, json.JSONDecodeError, KeyError):
            print(f"  ⚠ Invalid resume request, starting from 0")
            resume_from = 0

        # Validate resume offset
        if resume_from < 0 or resume_from > total_chunks:
            print(f"  ⚠ Invalid resume offset {resume_from}, starting from 0")
            resume_from = 0

        if resume_from > 0:
            print(f"  ✓ Resuming from chunk {resume_from}/{total_chunks} "
                  f"({resume_from * CHUNK_SIZE / (1024**2):.0f} MB already received)")
        else:
            print(f"  ✓ Fresh transfer (no resume)")

        # Phase 3: Encrypted chunks (starting from resume_from)
        remaining = total_chunks - resume_from
        print(f"\n[Sender] Phase 3: Streaming {remaining} chunks...")
        timer = TransferTimer()
        timer.start()
        idx = resume_from

        with open(filepath, "rb") as f:
            # Seek to the resume position
            if resume_from > 0:
                f.seek(resume_from * CHUNK_SIZE)

            while True:
                plain = f.read(CHUNK_SIZE)
                if not plain:
                    break

                nonce = idx.to_bytes(AEAD_NONCE_SIZE, "big")
                aad = idx.to_bytes(8, "big")
                ct = aesgcm.encrypt(nonce, plain, aad)

                conn.sendall(struct.pack("!I", len(ct)))
                conn.sendall(nonce)
                conn.sendall(ct)

                idx += 1
                timer.add_bytes(len(plain))

                if idx % 100 == 0 or idx == total_chunks:
                    bar = progress_bar(idx, total_chunks)
                    print(
                        f"\r  {bar} chunk {idx}/{total_chunks} "
                        f"({timer.throughput_mbps():.1f} MB/s)",
                        end="", flush=True,
                    )

        # Phase 4: Sentinel
        sentinel = json.dumps({
            "type": "DONE",
            "chunks_sent": idx,
            "resume_from": resume_from,
            "session_id": session_id,
        }).encode("utf-8")

        conn.sendall(struct.pack("!I", 0))  # end-of-data marker
        send_encrypted(conn, aesgcm, NONCE_SENTINEL, sentinel, b"sentinel")

        print(f"\n\n[Sender] {idx - resume_from} chunks sent "
              f"(chunks {resume_from}–{idx - 1}). Sentinel transmitted.")

        try:
            resp = conn.recv(1024)
            if resp:
                print(f"[Sender] Response: {resp.decode('utf-8', errors='replace')}")
        except Exception:
            pass

        timer.report("Send")
        conn.close()

    except Exception as e:
        print(f"\n[ERROR] {e}", file=sys.stderr)
        raise
    finally:
        srv.close()


def main():
    parser = argparse.ArgumentParser(
        description="Approach B: Encrypted Envelope Sender"
    )
    parser.add_argument("file", help="File to send")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT_B)
    parser.add_argument(
        "--keys-dir",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys"),
    )
    args = parser.parse_args()

    if not os.path.isfile(args.file):
        print(f"[ERROR] File not found: {args.file}", file=sys.stderr)
        sys.exit(1)
    if not os.path.isdir(args.keys_dir):
        print(f"[ERROR] Keys not found: {args.keys_dir}", file=sys.stderr)
        sys.exit(1)

    send_file(args.file, args.host, args.port, args.keys_dir)


if __name__ == "__main__":
    main()
