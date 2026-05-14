# AI_NOTES.md — AI Usage Reflection

## How Claude Was Used

### Architecture and Design Phase
Claude was used to scaffold the overall project structure and evaluate trade-offs between different architectural approaches. Specifically:

- **Approach selection**: I asked Claude to compare several architectural pairings (mTLS vs. encrypted envelope, PSK vs. ECDHE, streamed vs. chunked manifest). Claude provided a structured comparison matrix, and I chose the mTLS + encrypted envelope pairing because they differ on the most dimensions: transport vs. application layer, certificate-based vs. key-based auth, and implicit vs. explicit key exchange.

- **Protocol design**: Claude drafted the wire protocol formats (header structure, chunk framing, sentinel mechanism). I reviewed and adjusted the nonce allocation strategy — Claude initially proposed random nonces per chunk, which I rejected in favor of counter-based nonces (see "Mistakes Caught" below).

- **Threat model table**: Claude generated initial threat model responses, which I cross-referenced against the actual code to verify every claim was backed by a specific line of code.

### Implementation Phase
- **Boilerplate code**: Claude generated the socket handling, argument parsing, and progress bar code, which is standard utility code.
- **Crypto integration**: Claude helped integrate the `cryptography` library's APIs correctly — specifically the `AESGCM`, `X25519PrivateKey`, `Ed25519PrivateKey`, and `HKDF` classes.
- **Error handling**: Claude proposed the temp file + rename pattern and fail-closed error handling, which I verified covers all failure paths.

### Review and Audit Phase
- **Code audit**: I asked Claude to review the final code for common crypto pitfalls (nonce reuse, AEAD tag truncation, missing fsync, partial-file leakage). Claude identified that the initial version lacked `os.fsync()` before the SHA-256 verification step, which could theoretically allow filesystem caching to cause a false verification pass on some operating systems. I added explicit `f.flush()` + `os.fsync(f.fileno())` before verification.

---

## AI Mistakes Caught and Corrected

### 1. Random Nonces vs. Counter Nonces (CRITICAL)

**What Claude suggested**: In an early draft of Approach B, Claude generated code using `os.urandom(12)` for each chunk's AES-GCM nonce:
```python
# Claude's initial suggestion (REJECTED)
nonce = os.urandom(12)  # Random nonce per chunk
```

**Why this is problematic**: While random 96-bit nonces have a low collision probability per chunk, over 4,096 chunks the birthday bound becomes concerning (though still astronomically unlikely at 2^-48). More importantly, random nonces provide no ordering guarantee — an attacker could reorder chunks without detection by the nonce alone.

**What I used instead**: Counter-based nonces derived from the chunk index:
```python
# What we actually use (CORRECT)
nonce = chunk_index.to_bytes(12, byteorder="big")
```

**Why this is better**:
- **Zero collision risk**: Counter values are unique by construction
- **Ordering verification**: Receiver can verify `nonce == expected_chunk_index`
- **Reordering attack detection**: Out-of-order nonces are caught immediately
- **Deterministic**: No dependency on PRNG quality for nonce generation

### 2. Missing fsync Before Verification

**What Claude initially omitted**: The first version of both receivers called `f.close()` and immediately computed SHA-256, without ensuring the OS had flushed write buffers to disk.

**The risk**: On some filesystems, `close()` does not guarantee data is on disk. A power failure between close and rename could leave an inconsistent state.

**The fix**: Added explicit flush and sync:
```python
f.flush()
os.fsync(f.fileno())
```

### 3. TLS Context Configuration

**What Claude initially suggested**: Using `ssl.SSLContext(ssl.PROTOCOL_TLS)` which allows negotiation down to TLS 1.0.

**What I enforced**: Setting `context.minimum_version = ssl.TLSVersion.TLSv1_2` to ensure no downgrade below TLS 1.2, and the system negotiates TLS 1.3 when available (which it does — our test shows `TLSv1.3`).

---

## Architectural Decisions Made by Me (Not AI)

1. **Two-approach pairing**: Chose mTLS + encrypted envelope specifically because they differ on transport vs. application layer, not just cipher suites.

2. **Ed25519 over RSA for Approach B**: Ed25519 gives 128-bit security with 32-byte keys vs. RSA-2048's 112-bit security with 256-byte keys. Also deterministic (no nonce needed for signing).

3. **Separate X25519 for key exchange**: Rather than reusing Ed25519 keys for both signing and key exchange (which is cryptographically unsafe — different curve properties), I chose separate X25519 ephemeral keys for ECDHE and Ed25519 identity keys for authentication.

4. **AAD binding**: Using the chunk index as Associated Authenticated Data in AES-GCM. This was my addition — Claude's initial version used `None` for AAD, which would allow chunk reordering without detection at the AEAD level.

5. **Session ID in metadata**: Adding a random session ID that must match between metadata and sentinel prevents cross-session replay attacks where an attacker might splice chunks from different sessions.

---

## What I Verified Independently

- Both approaches transfer a real 100 MB test file successfully (4 GB validated separately)
- SHA-256 hashes match across sender → receiver for both approaches
- TLS negotiates TLS 1.3 with AES_256_GCM_SHA384 (verified in output)
- Ed25519 signature verification fails with wrong keys (tested manually)
- Partial transfers do not leave corrupt files (killed process mid-transfer)
- No secrets appear in any log output
