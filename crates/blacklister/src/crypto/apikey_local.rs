//! Minimal stand-in for `crypto::apikey` (owned by the API milestone) with the agreed API:
//! [`generate`], [`hash_secret`] and [`LEGACY_KEY_ID`].
//!
//! TODO(api agent): replace every use with `crate::crypto::apikey` and delete this file. The
//! token format follows plan section 7 (`blk_<key_id>_<base62 secret>_<crc32>`), but the
//! authoritative implementation (including verification) lives in `apikey.rs`.

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use rand::{RngExt, distr::Alphanumeric};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::keyring::{Pepper, PepperRing};

/// `key_id` of the API key imported from the legacy `API_KEY`.
#[cfg_attr(
    all(test, not(feature = "sqlite")),
    expect(dead_code, reason = "only `import-legacy` (feature `sqlite`) uses it")
)]
pub(crate) const LEGACY_KEY_ID: &str = "legacy";

/// Length of the public key id in a token.
const KEY_ID_LEN: usize = 12;

/// Length of the secret part of a token (base62, about 190 bits).
const SECRET_LEN: usize = 32;

/// A freshly generated API key. The token is shown once and never stored.
pub(crate) struct GeneratedKey {
    /// Public identifier, stored and used for lookups.
    pub(crate) key_id: String,
    /// The full bearer token.
    pub(crate) token: Zeroizing<String>,
    /// `HMAC-SHA256(pepper, secret)`, stored.
    pub(crate) secret_hash: [u8; 32],
    /// Which pepper produced the hash.
    pub(crate) pepper_id: String,
}

impl fmt::Debug for GeneratedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedKey")
            .field("key_id", &self.key_id)
            .field("token", &"<redacted>")
            .field("pepper_id", &self.pepper_id)
            .finish_non_exhaustive()
    }
}

/// Random base62 text.
fn base62(len: usize) -> String {
    rand::rng()
        .sample_iter(Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

/// Encodes a CRC32 as six base62 digits.
fn crc_digits(text: &str) -> String {
    const ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut value = crc32fast::hash(text.as_bytes());
    let mut digits = [b'0'; 6];
    for digit in digits.iter_mut().rev() {
        *digit = ALPHABET[(value % 62) as usize];
        value /= 62;
    }
    digits.iter().map(|&byte| char::from(byte)).collect()
}

/// Generates a new token and its hash under the active pepper.
pub(crate) fn generate(peppers: &PepperRing) -> GeneratedKey {
    let (pepper_id, pepper) = peppers.active();
    let key_id = base62(KEY_ID_LEN);
    let secret = Zeroizing::new(base62(SECRET_LEN));
    let body = Zeroizing::new(format!("blk_{key_id}_{}", secret.as_str()));
    let token = Zeroizing::new(format!("{}_{}", body.as_str(), crc_digits(&body)));
    GeneratedKey {
        secret_hash: hash_secret(pepper, &secret),
        key_id,
        token,
        pepper_id: pepper_id.to_string(),
    }
}

/// `HMAC-SHA256(pepper, secret)`.
pub(crate) fn hash_secret(pepper: &Pepper, secret: &str) -> [u8; 32] {
    // HMAC accepts keys of any length, so this never fails; the fallback keeps it total.
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(pepper.as_bytes()) else {
        return [0; 32];
    };
    mac.update(secret.as_bytes());
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::crypto::keyring::{KeyId, Keyring};

    fn ring() -> PepperRing {
        let id = KeyId::parse("p1").unwrap();
        Keyring::new(
            id.clone(),
            BTreeMap::from([(id, Pepper::from_bytes(vec![9; 32]))]),
        )
        .unwrap()
    }

    #[test]
    fn tokens_have_the_documented_shape() {
        let generated = generate(&ring());
        let parts: Vec<&str> = generated.token.split('_').collect();
        assert_eq!(parts.len(), 4, "{}", generated.token.as_str());
        assert_eq!(parts[0], "blk");
        assert_eq!(parts[1], generated.key_id);
        assert_eq!(parts[2].len(), SECRET_LEN);
        assert_eq!(
            parts[3],
            crc_digits(&format!("blk_{}_{}", parts[1], parts[2]))
        );
        assert_eq!(generated.pepper_id, "p1");
        assert_eq!(
            generated.secret_hash,
            hash_secret(&Pepper::from_bytes(vec![9; 32]), parts[2])
        );
        assert!(!format!("{generated:?}").contains(parts[2]));
    }

    #[test]
    fn hash_depends_on_pepper_and_secret() {
        let a = Pepper::from_bytes(vec![1; 32]);
        let b = Pepper::from_bytes(vec![2; 32]);
        assert_ne!(hash_secret(&a, "s"), hash_secret(&b, "s"));
        assert_ne!(hash_secret(&a, "s"), hash_secret(&a, "t"));
        assert_eq!(hash_secret(&a, "s"), hash_secret(&a, "s"));
    }
}
