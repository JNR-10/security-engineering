#!/usr/bin/env python3
"""
Generate a test file for secure file transfer validation.

Usage:
    python generate_test_file.py [size_mb] [output_path]

Defaults to 4096 MB (4 GB) written to test_4gb.bin in the current directory.
Uses os.urandom() for random bytes, written in 1 MB chunks to avoid memory issues.
Prints the SHA-256 hash of the generated file for verification.
"""

import hashlib
import os
import sys
import time

# Import shared constants
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from shared.constants import CHUNK_SIZE, HASH_ALGORITHM


def generate_test_file(size_mb: int = 4096, output_path: str = "test_4gb.bin") -> str:
    """
    Generate a test file of the specified size with random bytes.

    Args:
        size_mb: Size in megabytes.
        output_path: Output file path.

    Returns:
        SHA-256 hex digest of the generated file.
    """
    total_bytes = size_mb * 1024 * 1024
    total_chunks = total_bytes // CHUNK_SIZE
    h = hashlib.new(HASH_ALGORITHM)

    print(f"Generating {size_mb} MB test file: {output_path}")
    print(f"  Chunk size: {CHUNK_SIZE // 1024} KB")
    print(f"  Total chunks: {total_chunks}")

    start = time.time()

    with open(output_path, "wb") as f:
        for i in range(total_chunks):
            chunk = os.urandom(CHUNK_SIZE)
            f.write(chunk)
            h.update(chunk)

            # Progress every 256 chunks (~256 MB)
            if (i + 1) % 256 == 0 or (i + 1) == total_chunks:
                pct = (i + 1) / total_chunks * 100
                elapsed = time.time() - start
                speed = ((i + 1) * CHUNK_SIZE / (1024 * 1024)) / elapsed if elapsed > 0 else 0
                print(f"\r  Progress: {pct:.1f}% ({(i + 1) * CHUNK_SIZE // (1024 * 1024)} MB) "
                      f"- {speed:.1f} MB/s", end="", flush=True)

    elapsed = time.time() - start
    digest = h.hexdigest()

    print(f"\n\nFile generated successfully!")
    print(f"  Path:      {os.path.abspath(output_path)}")
    print(f"  Size:      {os.path.getsize(output_path) / (1024 * 1024 * 1024):.2f} GB")
    print(f"  Time:      {elapsed:.1f} seconds")
    print(f"  SHA-256:   {digest}")

    return digest


if __name__ == "__main__":
    size = int(sys.argv[1]) if len(sys.argv) > 1 else 4096
    path = sys.argv[2] if len(sys.argv) > 2 else "test_4gb.bin"
    generate_test_file(size, path)
