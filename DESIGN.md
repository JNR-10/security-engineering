# DESIGN.md — Secure File Transfer Architecture

## 1. Problem Statement

Transfer a 4 GB file between a sender and receiver over a fully untrusted network, satisfying:
- **Confidentiality**: Eavesdropper cannot read file contents
- **Integrity**: Receiver detects any modification, truncation, or reordering
- **Authenticity**: Receiver proves file came from claimed sender (and vice versa)
- **Availability**: Transfer completes despite loss, latency, or disruption

---

## 2. Approach A — Mutual TLS (mTLS) Streaming

### 2.1 Architecture

```
┌─────────────────┐         TLS 1.3 (mTLS)          ┌─────────────────┐
│     SENDER      │ ═══════════════════════════════  │    RECEIVER     │
│  (TLS Server)   │  AES-256-GCM + ECDHE + X.509   │  (TLS Client)   │
│                 │                                  │                 │
│  server.crt     │  ← mutual cert verification →   │  client.crt     │
│  server.key     │                                  │  client.key     │
│  ca.crt         │                                  │  ca.crt         │
└─────────────────┘                                  └─────────────────┘
         │                                                    │
         │  1. TLS 1.3 handshake (ECDHE + mutual certs)      │
         │  2. Send header (filename, size, SHA-256)          │
         │  3. Stream 1 MB chunks with length prefix          │
         │  4. Send zero-length sentinel                      │
         │                                                    │
         │                              5. Verify SHA-256     │
         │                              6. Rename or delete   │
```

### 2.2 Key Management

| Component | Algorithm | Purpose |
|---|---|---|
| Certificate Authority | RSA-4096, self-signed | Root of trust for both endpoints |
| Server Certificate | RSA-2048, CA-signed | Server identity (SAN: localhost, 127.0.0.1) |
| Client Certificate | RSA-2048, CA-signed | Client identity |
| TLS Session Keys | ECDHE → AES-256-GCM | Per-session encryption (forward secrecy) |

**Key distribution model**: Both endpoints receive the CA certificate out-of-band. Each endpoint has its own private key + certificate. The CA never leaves the setup machine.

### 2.3 Wire Protocol

```
HEADER:
  ├── filename_len    (2 bytes, big-endian uint16)
  ├── filename        (variable, UTF-8)
  ├── file_size       (8 bytes, big-endian uint64)
  └── sha256_hash     (32 bytes, raw digest)

CHUNKS (repeated):
  ├── chunk_len       (4 bytes, big-endian uint32)
  └── chunk_data      (up to 1,048,576 bytes)

SENTINEL:
  └── 0x00000000      (4 bytes, zero-length = end)
```

All of this is encrypted by TLS at the record layer. The application sees plaintext; the wire sees ciphertext.

### 2.4 Algorithms and Parameters

| Parameter | Value | Justification |
|---|---|---|
| TLS version | 1.3 (minimum 1.2) | Latest standard, mandatory forward secrecy |
| Cipher suite | TLS_AES_256_GCM_SHA384 | Negotiated by OpenSSL; AEAD with 256-bit key |
| Key exchange | ECDHE (secp256r1 or x25519) | Ephemeral keys provide forward secrecy |
| Certificate verification | `ssl.CERT_REQUIRED` both sides | Mutual authentication enforced |
| Hostname check | Enabled (SAN matching) | Prevents certificate substitution |
| Chunk size | 1 MB | Balances throughput vs. memory |
| Integrity hash | SHA-256 (application layer) | End-to-end verification beyond TLS |

### 2.5 Availability Mechanisms

- **TCP retransmission**: Handles packet loss at the transport layer
- **Temp file pattern**: Writes to `.tmp`, renames only after SHA-256 verification
- **Connection retry**: Receiver retries with exponential backoff (2s, 4s, 8s)
- **Fail-closed**: Partial file is deleted on any failure
- **`fsync`**: Data flushed to disk before verification

---

## 3. Approach B — Application-Layer Encrypted Envelope

### 3.1 Architecture

```
┌──────────────────┐        Plain TCP Socket          ┌──────────────────┐
│      SENDER      │ ═══════════════════════════════  │     RECEIVER     │
│                  │                                  │                  │
│  sender_key.pem  │   App-layer encryption:          │ receiver_key.pem │
│  receiver_key.pub│   Ed25519 auth + X25519 ECDHE    │ sender_key.pub   │
│                  │   → HKDF → AES-256-GCM           │                  │
└──────────────────┘                                  └──────────────────┘

Protocol phases:
  ┌─ Phase 1: Mutual Auth ──────────────────────────────────┐
  │  Sender → ephemeral_X25519_pub + Ed25519_signature      │
  │  Receiver → ephemeral_X25519_pub + Ed25519_signature    │
  │  Both verify signatures against pre-shared public keys  │
  ├─ Phase 2: Key Derivation ───────────────────────────────┤
  │  shared_secret = X25519(my_eph_priv, peer_eph_pub)      │
  │  session_key = HKDF-SHA256(shared_secret, salt, info)   │
  ├─ Phase 3: Encrypted Metadata ──────────────────────────┤
  │  AES-GCM encrypt: {filename, size, sha256, session_id} │
  ├─ Phase 3.5: Resume Negotiation ────────────────────────┤
  │  Receiver sends requested chunk offset (encrypted)      │
  ├─ Phase 4: Encrypted Chunks ────────────────────────────┤
  │  For each chunk: nonce=counter, AAD=chunk_index         │
  │  Send: len(4B) + nonce(12B) + ciphertext+tag            │
  ├─ Phase 5: Encrypted Sentinel ──────────────────────────┤
  │  Verify chunk count + session_id                        │
  └─ Phase 6: SHA-256 Verification ────────────────────────┘
```

### 3.2 Key Management

| Component | Algorithm | Purpose |
|---|---|---|
| Sender identity | Ed25519 keypair | Signs ephemeral keys to prove sender identity |
| Receiver identity | Ed25519 keypair | Signs ephemeral keys to prove receiver identity |
| Ephemeral exchange | X25519 (per-session) | Forward-secret key agreement |
| Key derivation | HKDF-SHA256 | Derives session key from shared secret |
| Symmetric cipher | AES-256-GCM | Per-chunk authenticated encryption |

**Key distribution model**: Each party generates an Ed25519 keypair. Public keys are exchanged out-of-band (simulating a trusted introduction). Private keys never leave their owner.

### 3.3 Nonce Strategy (Critical for Security)

```
Nonce allocation:
  0x000000000000000000000000  →  Chunk 0
  0x000000000000000000000001  →  Chunk 1
  ...
  0x000000000000000000000FFF  →  Chunk 4095 (last chunk of 4 GB)
  0xFDFFFFFFFFFFFFFFFFFFFFFF  →  Resume negotiation
  0xFEFFFFFFFFFFFFFFFFFFFFFF  →  Sentinel message
  0xFFFFFFFFFFFFFFFFFFFFFFFF  →  Metadata message

Counter-based nonces guarantee:
  - No nonce reuse (strictly monotonic)
  - Receiver can verify ordering (expected nonce = chunk index)
  - Reordering attacks detected (nonce mismatch → abort)
```

### 3.4 Associated Authenticated Data (AAD)

Each chunk's AEAD encryption includes the chunk index as AAD:
```
aad = chunk_index.to_bytes(8, 'big')
```

This binds each chunk to its position in the file. An attacker who swaps chunk 5 and chunk 10 would cause AEAD decryption failure because the AAD would not match.

### 3.5 Forward Secrecy

Ephemeral X25519 keys are generated fresh for every session and discarded immediately after deriving the session key. If an attacker later compromises the long-term Ed25519 identity keys, they cannot:
- Decrypt past session traffic (no access to ephemeral keys)
- Forge past signatures (Ed25519 is deterministic; past ephemeral keys are gone)

This is a significant advantage over a PSK-based approach.

---

## 4. Threat Model Analysis

### 4.1 Approach A — mTLS Streaming

| Threat | CIAA | Defense | Mechanism |
|---|---|---|---|
| **Passive eavesdropper** records TCP stream | Confidentiality | TLS 1.3 encrypts all application data with AES-256-GCM. Session keys derived from ECDHE never traverse the wire unencrypted. | TLS record layer encryption |
| **Active MITM** modifies bytes mid-flight | Integrity | TLS record-layer AEAD tags detect any modification per TLS record. Application-layer SHA-256 catches any bypass or implementation bug. | TLS AEAD + app SHA-256 |
| **Attacker spoofs** sender or receiver | Authenticity | `ssl.CERT_REQUIRED` on both sides. Server verifies client cert against CA; client verifies server cert + hostname against CA. Invalid cert → handshake fails closed. | Mutual X.509 verification |
| **Replay** of earlier valid transfer | Integrity/Auth | TLS 1.3 handshake includes fresh client/server random values and ephemeral ECDHE keys. Each session produces unique session keys. | TLS session freshness |
| **Connection drops** at 80% transferred | Availability | Zero-length sentinel not received → receiver knows transfer is incomplete. Temp file is deleted. Retry with exponential backoff available. | Sentinel + temp file + retry |
| **Untrusted intermediary** (broker) | N/A | Not applicable — direct sender→receiver. TLS provides end-to-end encryption regardless. | Direct connection |

### 4.2 Approach B — Encrypted Envelope

| Threat | CIAA | Defense | Mechanism |
|---|---|---|---|
| **Passive eavesdropper** records TCP stream | Confidentiality | All file data encrypted with AES-256-GCM. Session key derived from ephemeral X25519 ECDHE via HKDF — never on the wire. Only encrypted ciphertext + AEAD tags visible. | Per-chunk AES-256-GCM |
| **Active MITM** modifies bytes mid-flight | Integrity | Each chunk has a 16-byte AEAD authentication tag. Any byte modification causes `InvalidTag` exception → chunk rejected, transfer aborted, temp file deleted. Additionally, whole-file SHA-256 in metadata. | AEAD tags + SHA-256 |
| **Attacker spoofs** sender or receiver | Authenticity | Both sides sign their ephemeral X25519 public keys with Ed25519. Signatures verified against pre-shared public keys. Invalid signature → `InvalidSignature` exception → connection closed immediately. | Ed25519 mutual auth |
| **Replay** of earlier valid transfer | Integrity/Auth | Fresh ephemeral X25519 keys per session → unique shared secret → unique session key. 16-byte random `session_id` in encrypted metadata. Sentinel verifies session_id match. | Ephemeral keys + session ID |
| **Connection drops** at 80% transferred | Availability | Receiver checks for sentinel after data chunks. Missing sentinel → transfer incomplete. SHA-256 verification would fail anyway. Temp file deleted. Retry with backoff. | Sentinel + temp file + retry |
| **Untrusted intermediary** (broker) | Confid/Integrity | Each chunk is independently encrypted with AES-256-GCM. Even if stored on a broker, the broker sees only ciphertext. Long-term Ed25519 keys are never sent over the wire — only ephemeral X25519 keys (signed). | Independent chunk encryption |

---

## 5. Architectural Comparison

### 5.1 Key Differences

| Dimension | Approach A | Approach B |
|---|---|---|
| **Where encryption happens** | OS/OpenSSL TLS stack | Application code (cryptography lib) |
| **Trust model** | PKI (CA signs certs) | Identity keys (Ed25519 public keys) |
| **What's on the wire** | TLS records (opaque) | Visible framing: nonces, ciphertext, tags |
| **Extensibility** | Limited by TLS API | Full control over protocol |
| **Broker-friendly** | No (TLS is session-bound) | Yes (chunks are independently encrypted) |
| **Complexity** | Lower (TLS handles crypto) | Higher (manual crypto management) |
| **Performance** | Higher (kernel TLS offload possible) | Lower (userspace crypto per chunk) |

### 5.2 When to Use Each

- **Approach A (mTLS)**: Best for direct, real-time transfers where both endpoints are online simultaneously. Leverages battle-tested TLS stack. Simpler to audit.
- **Approach B (Envelope)**: Best when data may transit through untrusted intermediaries (CDNs, object stores), or when fine-grained chunk-level verification is needed. Supports offline encryption and resumable transfers.

---

## 6. Chunk Size Justification

**Chosen: 1 MB (1,048,576 bytes)**

| Consideration | Impact |
|---|---|
| Memory usage | ~1 MB per chunk in flight + AEAD overhead (16 bytes) |
| Chunks for 4 GB | ~4,096 chunks — manageable for counter nonces |
| AES-GCM overhead | 16-byte tag per chunk = 65,536 bytes total (0.0015%) |
| TCP efficiency | 1 MB fits well within TCP window sizes |
| Progress granularity | ~0.024% per chunk — smooth progress reporting |
| Nonce space | 12-byte nonce supports 2^96 values; 4096 << 2^96 |

---

## 7. Forward Secrecy Discussion

Both approaches provide **forward secrecy**:

### Approach A
TLS 1.3 mandates ECDHE key exchange. Every TLS session uses fresh ephemeral keys. Even if the server's RSA private key is later compromised, an attacker cannot decrypt past recordings because:
- The RSA key only authenticates (proves identity)
- The actual encryption keys come from ephemeral ECDHE, which is discarded after the handshake

### Approach B
Ephemeral X25519 keys are generated per session:
```python
my_eph = X25519PrivateKey.generate()  # Fresh every session
# ... derive session_key ...
# my_eph is garbage collected — never stored
```

The long-term Ed25519 keys only sign the ephemeral public keys. Compromising Ed25519 keys lets an attacker impersonate in future sessions, but cannot decrypt past sessions.

**Why forward secrecy matters here**: If an attacker records the encrypted 4 GB transfer and later compromises a key, forward secrecy ensures the recorded ciphertext remains undecryptable.

---

## 8. Common Pitfalls Avoided

| Pitfall | How We Avoid It |
|---|---|
| CBC with no MAC | Both approaches use AEAD (AES-GCM) — encryption + authentication in one operation |
| Nonce reuse | Counter-based nonces (Approach B); TLS manages nonces (Approach A) |
| Hash of ciphertext only | SHA-256 computed on plaintext before encryption (sender) and after decryption (receiver) |
| Trust before auth | No data processed until TLS handshake (A) or Ed25519 verification (B) completes |
| Final filename before verify | Write to `.tmp`, verify SHA-256, then `os.rename()` |
| Skip cert verification | `ssl.CERT_REQUIRED` + `check_hostname=True` enforced |
| Secrets in source | Keys loaded from files; no hardcoded secrets |
| TCP FIN = complete | Zero-length sentinel + SHA-256 verification required |
