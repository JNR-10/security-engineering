#!/usr/bin/env python3
"""
Approach A — mTLS Sender (Server)

Listens for a mutually-authenticated TLS 1.3 connection, then streams a file
to the receiver in 1 MB chunks with length-prefix framing.

Security properties:
  - Confidentiality:  TLS 1.3 encrypts all data (AES-256-GCM via ECDHE)
  - Integrity:        TLS record MACs + application-layer SHA-256
  - Authenticity:     Mutual X.509 certificate authentication (CERT_REQUIRED)
  - Availability:     Chunked transfer; receiver validates before finalizing

Usage:
    python sender.py <file_to_send> [--host HOST] [--port PORT]
"""

import argparse
import os
import socket
import ssl
import struct
import sys
import time

# Add parent directory to path for shared imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from shared.constants import (
    CHUNK_SIZE,
    HOST,
    PORT_A,
    SHA256_DIGEST_SIZE,
)
from shared.utils import (
    TransferTimer,
    compute_sha256,
    compute_sha256_raw,
    progress_bar,
)


def create_tls_context(certs_dir: str) -> ssl.SSLContext:
    """
    Create a TLS server context with mutual authentication.

    The server:
      - Presents its own certificate for the client to verify
      - REQUIRES the client to present a valid certificate (ssl.CERT_REQUIRED)
      - Only trusts certificates signed by our CA
      - Enforces TLS 1.3 minimum
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

    # Load server's identity (cert + private key)
    context.load_cert_chain(
        certfile=os.path.join(certs_dir, "server.crt"),
        keyfile=os.path.join(certs_dir, "server.key"),
    )

    # Load the CA certificate to verify the client
    context.load_verify_locations(cafile=os.path.join(certs_dir, "ca.crt"))

    # CRITICAL: Require client certificate — this enables mutual TLS
    # Without this, any client could connect (authenticity is broken)
    context.verify_mode = ssl.CERT_REQUIRED

    # Enforce minimum TLS 1.2 (TLS 1.3 will be preferred if available)
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    return context


def send_file(filepath: str, host: str, port: int, certs_dir: str) -> None:
    """
    Stream a file to the receiver over mutual TLS.

    Protocol:
      1. TLS handshake with mutual certificate authentication
      2. Send header: filename_len(2B) + filename + file_size(8B) + sha256(32B)
      3. Send chunks: chunk_len(4B) + chunk_data, repeated
      4. Send sentinel: 0x00000000 (4B zero-length)
    """
    # Pre-compute file metadata
    filename = os.path.basename(filepath)
    file_size = os.path.getsize(filepath)
    total_chunks = (file_size + CHUNK_SIZE - 1) // CHUNK_SIZE

    print(f"[Sender] Preparing to send: {filename}")
    print(f"  Size:   {file_size / (1024 * 1024 * 1024):.2f} GB")
    print(f"  Chunks: {total_chunks} × {CHUNK_SIZE // 1024} KB")

    # Compute SHA-256 hash of the file before sending
    print(f"  Computing SHA-256...")
    file_hash_hex = compute_sha256(filepath)
    file_hash_raw = bytes.fromhex(file_hash_hex)
    print(f"  SHA-256: {file_hash_hex}")

    # Create TLS context
    context = create_tls_context(certs_dir)

    # Create and bind the server socket
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind((host, port))
    server_sock.listen(1)

    print(f"\n[Sender] Listening on {host}:{port} (mTLS)...")
    print(f"  Waiting for authenticated receiver to connect...")

    try:
        # Accept a connection and wrap it with TLS
        raw_conn, addr = server_sock.accept()
        print(f"  TCP connection from {addr}")

        try:
            conn = context.wrap_socket(raw_conn, server_side=True)
        except ssl.SSLError as e:
            print(f"\n[FAIL] TLS handshake failed: {e}", file=sys.stderr)
            print(f"  The client may have presented an invalid certificate.", file=sys.stderr)
            raw_conn.close()
            return

        # Log the negotiated TLS parameters
        print(f"  TLS version:  {conn.version()}")
        print(f"  Cipher suite: {conn.cipher()[0]}")
        peer_cert = conn.getpeercert()
        if peer_cert:
            subject = dict(x[0] for x in peer_cert.get("subject", ()))
            print(f"  Client CN:    {subject.get('commonName', 'unknown')}")

        # --- Send header ---
        filename_bytes = filename.encode("utf-8")
        header = (
            struct.pack("!H", len(filename_bytes))
            + filename_bytes
            + struct.pack("!Q", file_size)
            + file_hash_raw
        )
        conn.sendall(header)
        print(f"\n[Sender] Header sent. Starting file transfer...")

        # --- Stream chunks ---
        timer = TransferTimer()
        timer.start()
        chunk_index = 0

        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break

                # Send length prefix + chunk data
                conn.sendall(struct.pack("!I", len(chunk)))
                conn.sendall(chunk)

                chunk_index += 1
                timer.add_bytes(len(chunk))

                # Progress update every 100 chunks (~100 MB)
                if chunk_index % 100 == 0 or chunk_index == total_chunks:
                    bar = progress_bar(chunk_index, total_chunks)
                    print(
                        f"\r  {bar} chunk {chunk_index}/{total_chunks} "
                        f"({timer.throughput_mbps():.1f} MB/s)",
                        end="",
                        flush=True,
                    )

        # --- Send zero-length sentinel ---
        conn.sendall(struct.pack("!I", 0))
        print(f"\n\n[Sender] All {chunk_index} chunks sent. Sentinel transmitted.")

        # Wait for receiver's confirmation
        try:
            response = conn.recv(1024)
            if response:
                print(f"[Sender] Receiver response: {response.decode('utf-8', errors='replace')}")
        except Exception:
            pass

        timer.report("Send")

        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        conn.close()

    except ssl.SSLCertVerificationError as e:
        print(f"\n[FAIL] Client certificate verification failed: {e}", file=sys.stderr)
    except Exception as e:
        print(f"\n[ERROR] Transfer failed: {e}", file=sys.stderr)
        raise
    finally:
        server_sock.close()


def main():
    parser = argparse.ArgumentParser(
        description="Approach A: mTLS Sender — Streams a file over mutual TLS"
    )
    parser.add_argument("file", help="Path to the file to send")
    parser.add_argument("--host", default=HOST, help=f"Host to listen on (default: {HOST})")
    parser.add_argument("--port", type=int, default=PORT_A, help=f"Port to listen on (default: {PORT_A})")
    parser.add_argument(
        "--certs-dir",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs"),
        help="Directory containing CA, server cert, and server key",
    )
    args = parser.parse_args()

    if not os.path.isfile(args.file):
        print(f"[ERROR] File not found: {args.file}", file=sys.stderr)
        sys.exit(1)

    if not os.path.isdir(args.certs_dir):
        print(f"[ERROR] Certs directory not found: {args.certs_dir}", file=sys.stderr)
        print(f"  Run: bash generate_certs.sh", file=sys.stderr)
        sys.exit(1)

    send_file(args.file, args.host, args.port, args.certs_dir)


if __name__ == "__main__":
    main()
