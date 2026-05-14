#!/usr/bin/env python3
"""
Key Generation for Approach B: Application-Layer Encrypted Envelope

Generates Ed25519 identity keypairs for both sender and receiver.
Public keys are shared out-of-band (each side gets the other's public key).
Private keys stay with their respective owners.

Ed25519 is chosen over RSA for:
  - Smaller keys (32 bytes vs 2048+ bits)
  - Faster signing and verification
  - Deterministic signatures (no nonce needed)
  - Strong security at 128-bit equivalent level

Usage: python generate_keys.py
"""

import os
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

KEYS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys")


def generate_keypair(name: str) -> None:
    """Generate an Ed25519 keypair and save to PEM files."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    # Save private key (unencrypted PEM — in production, use a passphrase)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    private_path = os.path.join(KEYS_DIR, f"{name}_key.pem")
    with open(private_path, "wb") as f:
        f.write(private_pem)
    os.chmod(private_path, 0o600)  # Owner read/write only

    # Save public key (PEM)
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    public_path = os.path.join(KEYS_DIR, f"{name}_key.pub")
    with open(public_path, "wb") as f:
        f.write(public_pem)

    print(f"  ✓ {name} private key: {private_path}")
    print(f"  ✓ {name} public key:  {public_path}")


def main():
    os.makedirs(KEYS_DIR, exist_ok=True)

    print("============================================")
    print("  Generating Ed25519 Identity Keypairs")
    print("============================================")
    print()

    print("[1/2] Generating sender keypair...")
    generate_keypair("sender")
    print()

    print("[2/2] Generating receiver keypair...")
    generate_keypair("receiver")
    print()

    print("============================================")
    print("  All keys generated successfully!")
    print(f"  Directory: {KEYS_DIR}/")
    print("============================================")
    print()
    print("Key distribution (simulated out-of-band):")
    print("  Sender   has: sender_key.pem (private), receiver_key.pub (public)")
    print("  Receiver has: receiver_key.pem (private), sender_key.pub (public)")
    print()
    print("Files created:")
    for f in sorted(os.listdir(KEYS_DIR)):
        fpath = os.path.join(KEYS_DIR, f)
        print(f"  {f:20s} ({os.path.getsize(fpath)} bytes)")


if __name__ == "__main__":
    main()
