//! Cryptography at the edges: API key generation and verification (HMAC-SHA256 with a
//! versioned pepper, constant-time comparison, CRC32 check digits) and the AES-256-GCM secret
//! envelope `v1:<key_id>:<nonce>:<ciphertext+tag>` for channel secrets with its keyring.

pub(crate) mod apikey;
