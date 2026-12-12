//! Cryptography at the edges: API key generation and verification (HMAC-SHA256 with a
//! versioned pepper, constant-time comparison, CRC32 check digits) and the AES-256-GCM secret
//! envelope `v1:<key_id>:<nonce>:<ciphertext+tag>` for channel secrets with its keyring.
//!
//! - [`keyring`]: key ids, key material and the [`Keyring`](keyring::Keyring) of an active key
//!   plus older keys (used for both encryption keys and API-key peppers), and secret rotation.
//! - [`envelope`]: sealing and opening one channel secret.

// TODO(api agent): delete `apikey_local` and use `crate::crypto::apikey` (same functions)
// once the API milestone lands; `cli::keys` and `legacy` are the only callers.
#[cfg_attr(
    all(not(test), not(feature = "sqlite")),
    expect(
        dead_code,
        reason = "`LEGACY_KEY_ID` is only used by `import-legacy` (feature `sqlite`)"
    )
)]
pub(crate) mod apikey_local;
pub(crate) mod envelope;
pub(crate) mod keyring;
