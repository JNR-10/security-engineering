"""
Shared utilities for secure file transfer.
Used by both Approach A (mTLS) and Approach B (Encrypted Envelope).
"""

import hashlib
import os
import struct
import sys
import time
from pathlib import Path

from .constants import (
    CHUNK_SIZE,
    HASH_ALGORITHM,
    LENGTH_PREFIX_SIZE,
    SOCKET_BUFFER_SIZE,
    TEMP_SUFFIX,
)


def compute_sha256(filepath: str) -> str:
    """
    Compute SHA-256 hash of a file by streaming in chunks.
    Never loads entire file into memory.

    Args:
        filepath: Path to the file to hash.

    Returns:
        Hex-encoded SHA-256 digest string.
    """
    h = hashlib.new(HASH_ALGORITHM)
    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def compute_sha256_raw(filepath: str) -> bytes:
    """
    Compute SHA-256 hash of a file, returning raw bytes (32 bytes).
    """
    h = hashlib.new(HASH_ALGORITHM)
    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.digest()


def recv_exact(sock, n: int) -> bytes:
    """
    Receive exactly n bytes from a socket.
    Raises ConnectionError if the connection closes before n bytes arrive.

    Args:
        sock: Socket or SSLSocket to read from.
        n: Exact number of bytes to receive.

    Returns:
        Exactly n bytes.
    """
    data = bytearray()
    while len(data) < n:
        remaining = n - len(data)
        chunk = sock.recv(min(remaining, SOCKET_BUFFER_SIZE))
        if not chunk:
            raise ConnectionError(
                f"Connection closed after {len(data)} bytes, expected {n}"
            )
        data.extend(chunk)
    return bytes(data)


def send_length_prefixed(sock, data: bytes) -> None:
    """
    Send data with a 4-byte big-endian length prefix.

    Args:
        sock: Socket to send on.
        data: Data bytes to send.
    """
    length = len(data)
    sock.sendall(struct.pack("!I", length))
    if length > 0:
        sock.sendall(data)


def recv_length_prefixed(sock) -> bytes:
    """
    Receive a length-prefixed message.
    Returns the data bytes (without the length prefix).
    Returns empty bytes if a zero-length sentinel is received.

    Args:
        sock: Socket to receive from.

    Returns:
        Data bytes.
    """
    length_bytes = recv_exact(sock, LENGTH_PREFIX_SIZE)
    length = struct.unpack("!I", length_bytes)[0]
    if length == 0:
        return b""
    return recv_exact(sock, length)


def safe_write_received_file(
    temp_path: str, final_path: str, expected_hash_hex: str
) -> bool:
    """
    Verify the temp file's SHA-256 hash and rename to final path if valid.
    Deletes temp file if hash does not match. Fail-closed.

    Args:
        temp_path: Path to the temporary received file.
        final_path: Path to rename to on success.
        expected_hash_hex: Expected SHA-256 hex digest.

    Returns:
        True if verification passed and file was renamed.
        False if verification failed (temp file is deleted).
    """
    actual_hash = compute_sha256(temp_path)

    if actual_hash == expected_hash_hex:
        # Ensure data is flushed to disk before rename
        os.sync() if hasattr(os, "sync") else None
        os.rename(temp_path, final_path)
        return True
    else:
        print(f"\n[FAIL] Hash mismatch!", file=sys.stderr)
        print(f"  Expected: {expected_hash_hex}", file=sys.stderr)
        print(f"  Got:      {actual_hash}", file=sys.stderr)
        # Fail closed: delete the partial/corrupt file
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        return False


def get_temp_path(final_path: str) -> str:
    """
    Generate a temp file path for fail-safe writing.

    Args:
        final_path: The intended final file path.

    Returns:
        Temp file path with .tmp suffix.
    """
    return final_path + TEMP_SUFFIX


def cleanup_temp(temp_path: str) -> None:
    """Remove temp file if it exists. Called on error paths."""
    try:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
            print(f"[CLEANUP] Removed partial file: {temp_path}")
    except OSError as e:
        print(f"[WARNING] Could not remove temp file: {e}", file=sys.stderr)


class TransferTimer:
    """Measures and reports transfer throughput."""

    def __init__(self):
        self.start_time = None
        self.bytes_transferred = 0

    def start(self):
        self.start_time = time.time()
        self.bytes_transferred = 0

    def add_bytes(self, n: int):
        self.bytes_transferred += n

    def elapsed(self) -> float:
        return time.time() - self.start_time

    def throughput_mbps(self) -> float:
        elapsed = self.elapsed()
        if elapsed == 0:
            return 0.0
        return (self.bytes_transferred / (1024 * 1024)) / elapsed

    def report(self, label: str = "Transfer"):
        elapsed = self.elapsed()
        size_mb = self.bytes_transferred / (1024 * 1024)
        size_gb = self.bytes_transferred / (1024 * 1024 * 1024)
        throughput = self.throughput_mbps()
        print(f"\n[{label} Complete]")
        print(f"  Size:       {size_gb:.2f} GB ({size_mb:.1f} MB)")
        print(f"  Time:       {elapsed:.2f} seconds")
        print(f"  Throughput: {throughput:.2f} MB/s")


def progress_bar(current: int, total: int, width: int = 40) -> str:
    """Generate a text progress bar string."""
    if total == 0:
        return "[" + "=" * width + "] 100%"
    pct = current / total
    filled = int(width * pct)
    bar = "=" * filled + "-" * (width - filled)
    return f"[{bar}] {pct * 100:.1f}%"
