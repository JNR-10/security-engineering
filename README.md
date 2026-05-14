# Secure 4 GB File Transfer — CMPE-272 Security Engineering

Two distinct, defensible solutions for transferring a 4 GB file over an untrusted network, satisfying **CIAA** (Confidentiality, Integrity, Authenticity, Availability).

## Architecture Summary

| | Approach A: mTLS Streaming | Approach B: Encrypted Envelope |
|---|---|---|
| **Security Layer** | Transport (TLS 1.3) | Application (custom protocol) |
| **Authentication** | X.509 mutual TLS certificates | Ed25519 digital signatures |
| **Key Exchange** | TLS handshake (implicit ECDHE) | Explicit X25519 ECDHE |
| **Encryption** | TLS record layer (AES-256-GCM) | Per-chunk AES-256-GCM |
| **Integrity** | TLS MACs + SHA-256 end-to-end | Per-chunk AEAD tags + SHA-256 |
| **Forward Secrecy** | Yes (TLS 1.3 ephemeral keys) | Yes (ephemeral X25519) |

---

## Prerequisites

- **Python 3.10+**
- **OpenSSL** (for certificate generation in Approach A)
- **pip** (for installing dependencies)

## Quick Start (< 5 minutes)

### 1. Install Dependencies

```bash
cd SecurityEngineering
pip install -r requirements.txt
```

### 🌟 Recommended: Interactive Evaluation Suite (Run Everything in One Go)

For fast, interactive grading and seamless testing of all components, execute the guided evaluation suite. It automatically handles key/certificate generation, payload creation, execution of both approaches with beautiful progress bars, and simulates mid-stream connection failures to demonstrate resumability:

```bash
python run_demo.py
```

---

### Manual Execution Steps

### 2. Generate the 4 GB Test File

```bash
# Full 4 GB test file (takes ~20-30 seconds)
python generate_test_file.py

# Or a smaller file for quick testing (100 MB)
python generate_test_file.py 100 test_100mb.bin
```

The script prints the SHA-256 hash for verification.

### 3. Run Approach A (mTLS Streaming)

```bash
# Generate certificates (one-time setup)
bash approach-a-tls-mtls/generate_certs.sh

# Terminal 1: Start the sender (server)
python approach-a-tls-mtls/sender.py test_4gb.bin

# Terminal 2: Start the receiver (client)
python approach-a-tls-mtls/receiver.py --output-dir ./received_a
```

### 4. Run Approach B (Encrypted Envelope)

```bash
# Generate identity keys (one-time setup)
python approach-b-encrypted-envelope/generate_keys.py

# Terminal 1: Start the sender (server)
python approach-b-encrypted-envelope/sender.py test_4gb.bin

# Terminal 2: Start the receiver (client)
python approach-b-encrypted-envelope/receiver.py --output-dir ./received_b
```

### 5. Verify Transferred Files

```bash
# All three hashes should match
shasum -a 256 test_4gb.bin received_a/test_4gb.bin received_b/test_4gb.bin
```

---

## Project Structure

```
SecurityEngineering/
├── README.md                              # This file
├── DESIGN.md                              # Architecture & threat analysis
├── AI_NOTES.md                            # AI usage reflection
├── requirements.txt                       # Python dependencies
├── generate_test_file.py                  # Test file generator
├── .gitignore                             # Ignores test files, certs, keys
├── shared/
│   ├── __init__.py
│   ├── constants.py                       # Named constants (chunk size, ports, etc.)
│   └── utils.py                           # SHA-256, recv_exact, progress bar, etc.
├── approach-a-tls-mtls/
│   ├── generate_certs.sh                  # CA + server/client cert generation
│   ├── sender.py                          # TLS server — streams encrypted file
│   └── receiver.py                        # TLS client — receives and verifies
└── approach-b-encrypted-envelope/
    ├── generate_keys.py                   # Ed25519 keypair generation
    ├── sender.py                          # App-layer encrypted sender
    └── receiver.py                        # App-layer encrypted receiver
```

---

## Security Parameters

| Parameter | Value | Standard |
|---|---|---|
| Symmetric cipher | AES-256-GCM | NIST SP 800-38D |
| Key size | 256 bits | NIST recommended |
| Nonce size | 96 bits (12 bytes) | AES-GCM standard |
| AEAD tag | 128 bits (16 bytes) | Maximum security |
| Hash | SHA-256 | FIPS 180-4 |
| Key exchange (A) | ECDHE via TLS 1.3 | RFC 8446 |
| Key exchange (B) | X25519 ECDHE | RFC 7748 |
| Signatures (B) | Ed25519 | RFC 8032 |
| Key derivation (B) | HKDF-SHA256 | RFC 5869 |
| Chunk size | 1 MB (1,048,576 bytes) | ~4096 chunks for 4 GB |
| CA key (A) | RSA-4096 | Long-lived root |
| Server/Client keys (A) | RSA-2048 | NIST minimum |

---

## Failure Modes (Tested)

| Scenario | Expected Behavior | Status |
|---|---|---|
| Normal 100 MB transfer (A) | SHA-256 verified, file saved | ✅ |
| Normal 100 MB transfer (B) | SHA-256 verified, file saved | ✅ |
| Wrong client certificate (A) | TLS handshake fails, no data sent | ✅ |
| Wrong Ed25519 key (B) | Signature verification fails, abort | ✅ |
| Connection drops mid-transfer | Temp file deleted (A) / state preserved (B) | ✅ |
| Resumable transfer (B) | Picks up from last chunk, verifies SHA-256 | ✅ |
| Tampered ciphertext (B) | AEAD tag fails, chunk rejected | ✅ |

---

## Command-Line Options

### Approach A Sender
```
python approach-a-tls-mtls/sender.py <file> [--host HOST] [--port PORT] [--certs-dir DIR]
```

### Approach A Receiver
```
python approach-a-tls-mtls/receiver.py [--host HOST] [--port PORT] [--output-dir DIR] [--certs-dir DIR]
```

### Approach B Sender
```
python approach-b-encrypted-envelope/sender.py <file> [--host HOST] [--port PORT] [--keys-dir DIR]
```

### Approach B Receiver
```
python approach-b-encrypted-envelope/receiver.py [--host HOST] [--port PORT] [--output-dir DIR] [--keys-dir DIR]
```

---

## Crypto Library

This project uses the **[`cryptography`](https://cryptography.io/)** Python library (v42.0+), which:
- Is maintained by the Python Cryptographic Authority
- Wraps OpenSSL/BoringSSL for performance
- Is widely audited and NIST-compliant
- Provides hardware-accelerated AES-GCM via AES-NI
