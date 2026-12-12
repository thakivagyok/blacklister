//! Cryptography at the edges: API key generation and verification (HMAC-SHA256 with a
//! versioned pepper, constant-time comparison, CRC32 check digits) and the AES-256-GCM secret
//! envelope `v1:<key_id>:<nonce>:<ciphertext+tag>` for channel secrets with its keyring.
//!
//! - [`apikey`]: API key generation, parsing and verification.
//! - [`keyring`]: key ids, key material and the [`Keyring`](keyring::Keyring) of an active key
//!   plus older keys (used for both encryption keys and API-key peppers), and secret rotation.
//! - [`envelope`]: sealing and opening one channel secret.

pub(crate) mod apikey;
pub(crate) mod envelope;
pub(crate) mod keyring;
