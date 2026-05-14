"""
Shared constants for secure file transfer.
All security-relevant parameters are centralized here to avoid magic numbers.
"""

# --- Chunk and buffer sizes ---
CHUNK_SIZE = 1_048_576          # 1 MB — balances throughput vs. memory for 4 GB files (~4096 chunks)
SOCKET_BUFFER_SIZE = 65_536     # 64 KB — TCP recv buffer for reading from socket

# --- Network ---
HOST = "127.0.0.1"
PORT_A = 9443                   # Approach A: mTLS streaming
PORT_B = 9444                   # Approach B: encrypted envelope

# --- Cryptographic parameters ---
AEAD_KEY_SIZE = 32              # 256-bit key for AES-256-GCM
AEAD_NONCE_SIZE = 12            # 96-bit nonce (AES-GCM standard per NIST SP 800-38D)
AEAD_TAG_SIZE = 16              # 128-bit authentication tag
HASH_ALGORITHM = "sha256"       # Used for end-to-end file integrity verification

# --- Ed25519 / X25519 sizes ---
ED25519_SIG_SIZE = 64           # Ed25519 signature length
X25519_KEY_SIZE = 32            # X25519 public key length

# --- Protocol framing ---
LENGTH_PREFIX_SIZE = 4          # 4 bytes for chunk length prefix (big-endian uint32)
FILENAME_PREFIX_SIZE = 2        # 2 bytes for filename length prefix
FILE_SIZE_FIELD = 8             # 8 bytes for file size (big-endian uint64)
SHA256_DIGEST_SIZE = 32         # Raw SHA-256 digest size

# --- Transfer control ---
MAX_RETRIES = 3                 # Maximum connection retry attempts
RETRY_BACKOFF_BASE = 2.0        # Exponential backoff base (seconds)
CONNECTION_TIMEOUT = 30         # Socket connection timeout (seconds)
TRANSFER_TIMEOUT = 300          # Overall transfer timeout (seconds) — generous for 4 GB

# --- Temp file suffix ---
TEMP_SUFFIX = ".tmp"            # Temp file suffix for fail-safe writes
