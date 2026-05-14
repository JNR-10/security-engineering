#!/usr/bin/env python3
"""
Approach A — mTLS Receiver (Client)

Connects to the sender over mutually-authenticated TLS 1.3, receives a file
in 1 MB chunks, verifies the SHA-256 hash, and writes to the final path.

Security properties:
  - Confidentiality:  TLS 1.3 encrypts all data (AES-256-GCM via ECDHE)
  - Integrity:        TLS record MACs + application-layer SHA-256
  - Authenticity:     Mutual X.509 certificate authentication
  - Availability:     Writes to temp file; fails closed on hash mismatch or interruption

Usage:
    python receiver.py [--host HOST] [--port PORT] [--output-dir DIR]
"""

import argparse
import hashlib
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
    CONNECTION_TIMEOUT,
    HASH_ALGORITHM,
    HOST,
    LENGTH_PREFIX_SIZE,
    MAX_RETRIES,
    PORT_A,
    RETRY_BACKOFF_BASE,
    SHA256_DIGEST_SIZE,
)
from shared.utils import (
    TransferTimer,
    cleanup_temp,
    get_temp_path,
    progress_bar,
    recv_exact,
    safe_write_received_file,
)


def create_tls_context(certs_dir: str) -> ssl.SSLContext:
    """
    Create a TLS client context with mutual authentication.

    The client:
      - Presents its own certificate for the server to verify
      - Verifies the server's certificate against the trusted CA
      - Enforces hostname checking (server cert must have SAN=localhost)
      - Enforces TLS 1.2+ minimum
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    # Load client's identity (cert + private key)
    context.load_cert_chain(
        certfile=os.path.join(certs_dir, "client.crt"),
        keyfile=os.path.join(certs_dir, "client.key"),
    )

    # Load the CA certificate to verify the server
    context.load_verify_locations(cafile=os.path.join(certs_dir, "ca.crt"))

    # CRITICAL: Verify the server's certificate — do NOT set check_hostname=False
    # This prevents MITM attacks where an attacker presents their own cert
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    # Enforce minimum TLS version
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    return context


def receive_file(host: str, port: int, output_dir: str, certs_dir: str) -> None:
    """
    Receive a file from the sender over mutual TLS.

    Protocol:
      1. TLS handshake with mutual certificate authentication
      2. Receive header: filename_len(2B) + filename + file_size(8B) + sha256(32B)
      3. Receive chunks: chunk_len(4B) + chunk_data, until sentinel
      4. Verify SHA-256 hash, rename temp file to final path or delete on failure
    """
    context = create_tls_context(certs_dir)
    temp_path = None

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            print(f"[Receiver] Connecting to {host}:{port} (attempt {attempt}/{MAX_RETRIES})...")

            # Create TCP connection
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw_sock.settimeout(CONNECTION_TIMEOUT)

            # Wrap with TLS — server_hostname MUST match cert's SAN
            conn = context.wrap_socket(raw_sock, server_hostname="localhost")
            conn.connect((host, port))

            # Log TLS details
            print(f"  TLS version:  {conn.version()}")
            print(f"  Cipher suite: {conn.cipher()[0]}")
            peer_cert = conn.getpeercert()
            if peer_cert:
                subject = dict(x[0] for x in peer_cert.get("subject", ()))
                print(f"  Server CN:    {subject.get('commonName', 'unknown')}")

            # Remove timeout for transfer (TCP handles retransmission)
            conn.settimeout(None)

            # --- Receive header ---
            # Filename
            filename_len = struct.unpack("!H", recv_exact(conn, 2))[0]
            filename = recv_exact(conn, filename_len).decode("utf-8")

            # File size
            file_size = struct.unpack("!Q", recv_exact(conn, 8))[0]

            # SHA-256 hash
            expected_hash_raw = recv_exact(conn, SHA256_DIGEST_SIZE)
            expected_hash_hex = expected_hash_raw.hex()

            total_chunks = (file_size + CHUNK_SIZE - 1) // CHUNK_SIZE

            print(f"\n[Receiver] File metadata received:")
            print(f"  Filename: {filename}")
            print(f"  Size:     {file_size / (1024 * 1024 * 1024):.2f} GB")
            print(f"  Chunks:   {total_chunks} × {CHUNK_SIZE // 1024} KB")
            print(f"  SHA-256:  {expected_hash_hex}")

            # --- Prepare output paths ---
            final_path = os.path.join(output_dir, filename)
            temp_path = get_temp_path(final_path)

            # Clean up any previous partial transfer
            cleanup_temp(temp_path)

            # --- Receive chunks ---
            print(f"\n[Receiver] Receiving file...")
            timer = TransferTimer()
            timer.start()
            chunk_index = 0
            running_hash = hashlib.new(HASH_ALGORITHM)

            with open(temp_path, "wb") as f:
                while True:
                    # Read chunk length prefix
                    chunk_len_bytes = recv_exact(conn, LENGTH_PREFIX_SIZE)
                    chunk_len = struct.unpack("!I", chunk_len_bytes)[0]

                    # Zero-length sentinel means end of file
                    if chunk_len == 0:
                        break

                    # Read chunk data
                    chunk_data = recv_exact(conn, chunk_len)

                    # Write to temp file
                    f.write(chunk_data)
                    running_hash.update(chunk_data)

                    chunk_index += 1
                    timer.add_bytes(len(chunk_data))

                    # Progress update
                    if chunk_index % 100 == 0 or chunk_index == total_chunks:
                        bar = progress_bar(chunk_index, total_chunks)
                        print(
                            f"\r  {bar} chunk {chunk_index}/{total_chunks} "
                            f"({timer.throughput_mbps():.1f} MB/s)",
                            end="",
                            flush=True,
                        )

                # Ensure all data is flushed to disk
                f.flush()
                os.fsync(f.fileno())

            print(f"\n\n[Receiver] All {chunk_index} chunks received. Verifying integrity...")

            # --- Verify SHA-256 ---
            actual_hash_hex = running_hash.hexdigest()

            if actual_hash_hex == expected_hash_hex:
                # Rename temp file to final path
                os.rename(temp_path, final_path)
                print(f"\n[SUCCESS] File verified and saved!")
                print(f"  Path:    {os.path.abspath(final_path)}")
                print(f"  SHA-256: {actual_hash_hex}")

                # Send success confirmation to sender
                try:
                    conn.sendall(b"OK: Hash verified")
                except Exception:
                    pass

                timer.report("Receive")
            else:
                # FAIL CLOSED: delete the temp file
                print(f"\n[FAIL] SHA-256 hash mismatch!", file=sys.stderr)
                print(f"  Expected: {expected_hash_hex}", file=sys.stderr)
                print(f"  Got:      {actual_hash_hex}", file=sys.stderr)
                cleanup_temp(temp_path)

                try:
                    conn.sendall(b"FAIL: Hash mismatch")
                except Exception:
                    pass

                sys.exit(1)

            conn.shutdown(socket.SHUT_RDWR)
            conn.close()
            return  # Success — exit retry loop

        except ssl.SSLCertVerificationError as e:
            print(f"\n[FAIL] Server certificate verification failed: {e}", file=sys.stderr)
            print(f"  The server may be using an untrusted or invalid certificate.", file=sys.stderr)
            if temp_path:
                cleanup_temp(temp_path)
            sys.exit(1)  # Don't retry auth failures

        except ssl.SSLError as e:
            print(f"\n[FAIL] TLS error: {e}", file=sys.stderr)
            if temp_path:
                cleanup_temp(temp_path)
            sys.exit(1)

        except ConnectionError as e:
            print(f"\n[ERROR] Connection error: {e}", file=sys.stderr)
            if temp_path:
                cleanup_temp(temp_path)

            if attempt < MAX_RETRIES:
                backoff = RETRY_BACKOFF_BASE ** attempt
                print(f"  Retrying in {backoff:.0f} seconds...")
                time.sleep(backoff)
            else:
                print(f"  Max retries ({MAX_RETRIES}) exceeded.", file=sys.stderr)
                sys.exit(1)

        except KeyboardInterrupt:
            print(f"\n[INTERRUPTED] Transfer cancelled by user.")
            if temp_path:
                cleanup_temp(temp_path)
            sys.exit(130)

        except Exception as e:
            print(f"\n[ERROR] Unexpected error: {e}", file=sys.stderr)
            if temp_path:
                cleanup_temp(temp_path)
            raise


def main():
    parser = argparse.ArgumentParser(
        description="Approach A: mTLS Receiver — Receives a file over mutual TLS"
    )
    parser.add_argument("--host", default=HOST, help=f"Host to connect to (default: {HOST})")
    parser.add_argument("--port", type=int, default=PORT_A, help=f"Port to connect to (default: {PORT_A})")
    parser.add_argument(
        "--output-dir",
        default=".",
        help="Directory to save the received file (default: current directory)",
    )
    parser.add_argument(
        "--certs-dir",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs"),
        help="Directory containing CA cert, client cert, and client key",
    )
    args = parser.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    if not os.path.isdir(args.certs_dir):
        print(f"[ERROR] Certs directory not found: {args.certs_dir}", file=sys.stderr)
        print(f"  Run: bash generate_certs.sh", file=sys.stderr)
        sys.exit(1)

    receive_file(args.host, args.port, args.output_dir, args.certs_dir)


if __name__ == "__main__":
    main()
