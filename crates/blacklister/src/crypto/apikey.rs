//! API key tokens: generation, parsing, hashing and constant-time verification.
//!
//! A token looks like `blk_<key_id>_<secret>_<checksum>`:
//!
//! - `key_id`: 8 base62 characters, public, stored in clear and used for the lookup;
//! - `secret`: 43 base62 characters (about 256 bits), never stored;
//! - `checksum`: CRC32 of `blk_<key_id>_<secret>` as 6 base62 digits, so that typos and
//!   truncated tokens are rejected without a database lookup (and secret scanners can
//!   validate candidates offline).
//!
//! Storage keeps `HMAC-SHA256(pepper, secret)` together with the id of the pepper, so peppers
//! can be rotated. Verification compares in constant time, and a lookup of an unknown
//! `key_id` still performs the same HMAC computation ([`dummy_verify`]) so that response
//! times do not reveal which key ids exist.
//!
//! The imported legacy `API_KEY` of the `NestJS` version (an arbitrary string without the
//! `blk_` prefix) is matched by [`verify_legacy`] and authenticates as [`LEGACY_KEY_ID`] with
//! the `checks:run` scope only.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "used by the API and the `keys` CLI, which the wiring milestone starts"
    )
)]

use std::{collections::BTreeSet, fmt};

use blacklister_core::storage::{NewApiKey, Scope};
use hmac::{Hmac, KeyInit, Mac};
use jiff::Timestamp;
use rand::distr::{Alphanumeric, SampleString};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Prefix of every token.
pub(crate) const TOKEN_PREFIX: &str = "blk";
/// Length of the public key id.
pub(crate) const KEY_ID_LEN: usize = 8;
/// Length of the secret part.
pub(crate) const SECRET_LEN: usize = 43;
/// Length of the base62 checksum (`62^6 > 2^32`).
pub(crate) const CHECKSUM_LEN: usize = 6;
/// Total length of a token: `blk_` + id + `_` + secret + `_` + checksum.
pub(crate) const TOKEN_LEN: usize =
    TOKEN_PREFIX.len() + 1 + KEY_ID_LEN + 1 + SECRET_LEN + 1 + CHECKSUM_LEN;

/// The principal id of the imported legacy key. It is not a valid generated key id (too
/// short), so it can never collide with one.
pub(crate) const LEGACY_KEY_ID: &str = "legacy";

const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

type HmacSha256 = Hmac<Sha256>;

/// A versioned HMAC key used to hash API key secrets.
///
/// `Debug` never prints the key material.
#[derive(Clone)]
pub(crate) struct Pepper {
    id: String,
    key: Vec<u8>,
}

impl Pepper {
    /// A pepper with its id (stored next to every hash computed with it) and key material.
    pub(crate) fn new(id: impl Into<String>, key: impl Into<Vec<u8>>) -> Self {
        Self {
            id: id.into(),
            key: key.into(),
        }
    }

    /// The pepper id.
    pub(crate) fn id(&self) -> &str {
        &self.id
    }
}

impl fmt::Debug for Pepper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pepper")
            .field("id", &self.id)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// The peppers known to this process: the current one (used for new keys) and older ones
/// (still accepted for keys hashed with them).
#[derive(Debug, Clone)]
pub(crate) struct PepperRing {
    current: Pepper,
    previous: Vec<Pepper>,
}

impl PepperRing {
    /// A ring whose newest pepper is `current`.
    pub(crate) fn new(current: Pepper, previous: Vec<Pepper>) -> Self {
        Self { current, previous }
    }

    /// The pepper new keys are hashed with.
    pub(crate) const fn current(&self) -> &Pepper {
        &self.current
    }

    /// Looks a pepper up by id.
    pub(crate) fn get(&self, id: &str) -> Option<&Pepper> {
        std::iter::once(&self.current)
            .chain(&self.previous)
            .find(|pepper| pepper.id == id)
    }
}

/// A complete token. Shown to the user exactly once; `Debug` redacts it.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ApiToken(String);

impl ApiToken {
    /// The token text, for the one response (or CLI output) that reveals it.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ApiToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiToken(<redacted>)")
    }
}

/// A freshly generated key: the token for the user and what storage keeps.
#[derive(Debug, Clone)]
pub(crate) struct GeneratedKey {
    /// Public id embedded in the token.
    pub(crate) key_id: String,
    /// The full token.
    pub(crate) token: ApiToken,
    /// `HMAC-SHA256(pepper, secret)`.
    pub(crate) secret_hash: [u8; 32],
    /// The id of the pepper the hash was computed with.
    pub(crate) pepper_id: String,
    /// The scopes the key is generated for.
    pub(crate) scopes: BTreeSet<Scope>,
}

impl GeneratedKey {
    /// The storage input for this key.
    pub(crate) fn new_api_key(&self, name: String, expires_at: Option<Timestamp>) -> NewApiKey {
        NewApiKey {
            key_id: self.key_id.clone(),
            hash: self.secret_hash.to_vec(),
            pepper_id: self.pepper_id.clone(),
            scopes: self.scopes.clone(),
            name,
            expires_at,
        }
    }
}

/// Generates a new key with a random id and secret, hashed with `pepper`.
pub(crate) fn generate(pepper: &Pepper, scopes: BTreeSet<Scope>) -> GeneratedKey {
    let mut rng = rand::rng();
    let key_id = Alphanumeric.sample_string(&mut rng, KEY_ID_LEN);
    let secret = Alphanumeric.sample_string(&mut rng, SECRET_LEN);
    GeneratedKey {
        secret_hash: hash_secret(pepper, &secret),
        token: ApiToken(assemble(&key_id, &secret)),
        key_id,
        pepper_id: pepper.id.clone(),
        scopes,
    }
}

/// Builds the token text `blk_<key_id>_<secret>_<checksum>` (no validation of the parts).
pub(crate) fn assemble(key_id: &str, secret: &str) -> String {
    let body = format!("{TOKEN_PREFIX}_{key_id}_{secret}");
    let checksum = checksum(&body);
    format!("{body}_{checksum}")
}

/// Why a presented token was rejected before any lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum TokenError {
    /// The token does not start with `blk_`.
    #[error("not a blacklister token")]
    Prefix,
    /// Wrong length, separators or characters.
    #[error("malformed token")]
    Malformed,
    /// The checksum does not match (a typo or a truncated token).
    #[error("token checksum mismatch")]
    Checksum,
}

/// A syntactically valid token split into its parts. `Debug` redacts the secret.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ParsedToken<'a> {
    /// The public id, for the lookup.
    pub(crate) key_id: &'a str,
    /// The secret, to hash and compare.
    pub(crate) secret: &'a str,
}

impl fmt::Debug for ParsedToken<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedToken")
            .field("key_id", &self.key_id)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Whether `token` looks like a generated token (as opposed to a legacy key).
pub(crate) fn has_token_prefix(token: &str) -> bool {
    token
        .strip_prefix(TOKEN_PREFIX)
        .is_some_and(|rest| rest.starts_with('_'))
}

/// Splits and checks a token: prefix, lengths, alphabet and checksum. No database access.
pub(crate) fn parse(token: &str) -> Result<ParsedToken<'_>, TokenError> {
    if !has_token_prefix(token) {
        return Err(TokenError::Prefix);
    }
    if token.len() != TOKEN_LEN || !token.is_ascii() {
        return Err(TokenError::Malformed);
    }
    let id_start = TOKEN_PREFIX.len() + 1;
    let secret_start = id_start + KEY_ID_LEN + 1;
    let checksum_start = secret_start + SECRET_LEN + 1;
    let bytes = token.as_bytes();
    if bytes[id_start + KEY_ID_LEN] != b'_' || bytes[secret_start + SECRET_LEN] != b'_' {
        return Err(TokenError::Malformed);
    }
    let key_id = &token[id_start..id_start + KEY_ID_LEN];
    let secret = &token[secret_start..secret_start + SECRET_LEN];
    let presented_checksum = &token[checksum_start..];
    let alphanumeric = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric());
    if !alphanumeric(key_id) || !alphanumeric(secret) || !alphanumeric(presented_checksum) {
        return Err(TokenError::Malformed);
    }
    if checksum(&token[..checksum_start - 1]) != presented_checksum {
        return Err(TokenError::Checksum);
    }
    Ok(ParsedToken { key_id, secret })
}

/// `HMAC-SHA256(pepper, secret)`.
pub(crate) fn hash_secret(pepper: &Pepper, secret: &str) -> [u8; 32] {
    // HMAC accepts keys of any length, so this cannot fail; an empty MAC on the impossible
    // error path would simply never match.
    let Ok(mut mac) = <HmacSha256 as KeyInit>::new_from_slice(&pepper.key) else {
        return [0; 32];
    };
    mac.update(secret.as_bytes());
    mac.finalize().into_bytes().into()
}

/// Compares the hash of `secret` with a stored hash in constant time.
pub(crate) fn verify(pepper: &Pepper, secret: &str, stored_hash: &[u8]) -> bool {
    let computed = hash_secret(pepper, secret);
    bool::from(computed.as_slice().ct_eq(stored_hash))
}

/// The work [`verify`] does, for a key id that does not exist, so that unknown and known
/// ids take the same time. Always returns `false`.
pub(crate) fn dummy_verify(pepper: &Pepper, secret: &str) -> bool {
    const DUMMY_HASH: [u8; 32] = [0x5a; 32];
    // Keep the comparison observable so it is not optimized away, but never authenticate.
    std::hint::black_box(verify(pepper, secret, &DUMMY_HASH));
    false
}

/// Compares a presented key with the configured legacy key in constant time.
///
/// Both sides are hashed first, so the comparison does not leak the length of the
/// configured key either.
pub(crate) fn verify_legacy(configured: &[u8], presented: &[u8]) -> bool {
    let configured = Sha256::digest(configured);
    let presented = Sha256::digest(presented);
    bool::from(configured.as_slice().ct_eq(presented.as_slice()))
}

/// CRC32 of `body` as fixed-width base62.
fn checksum(body: &str) -> String {
    let mut value = crc32fast::hash(body.as_bytes());
    let mut digits = [b'0'; CHECKSUM_LEN];
    for digit in digits.iter_mut().rev() {
        *digit = BASE62[(value % 62) as usize];
        value /= 62;
    }
    digits.iter().map(|&b| char::from(b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pepper() -> Pepper {
        Pepper::new("p1", b"pepper-one".to_vec())
    }

    fn scopes(list: &[Scope]) -> BTreeSet<Scope> {
        list.iter().copied().collect()
    }

    #[test]
    fn generated_tokens_have_the_documented_shape() {
        let key = generate(&pepper(), scopes(&[Scope::Read]));
        let token = key.token.expose();
        assert_eq!(token.len(), TOKEN_LEN);
        assert!(token.starts_with("blk_"));
        let parts: Vec<&str> = token.split('_').collect();
        assert_eq!(parts.len(), 4);
        assert_eq!(parts[1], key.key_id);
        assert_eq!(parts[1].len(), KEY_ID_LEN);
        assert_eq!(parts[2].len(), SECRET_LEN);
        assert_eq!(parts[3].len(), CHECKSUM_LEN);
        assert_eq!(key.pepper_id, "p1");
        assert_eq!(key.scopes, scopes(&[Scope::Read]));
        assert!(
            !format!("{key:?}").contains(parts[2]),
            "debug leaks the secret"
        );
    }

    #[test]
    fn generated_tokens_parse_and_verify() {
        let pepper = pepper();
        let key = generate(&pepper, scopes(&[Scope::Admin]));
        let parsed = parse(key.token.expose()).unwrap();
        assert_eq!(parsed.key_id, key.key_id);
        assert!(verify(&pepper, parsed.secret, &key.secret_hash));
        // Another pepper or another secret does not verify.
        let other = Pepper::new("p2", b"pepper-two".to_vec());
        assert!(!verify(&other, parsed.secret, &key.secret_hash));
        assert!(!verify(&pepper, "x", &key.secret_hash));
        assert!(!dummy_verify(&pepper, parsed.secret));
    }

    #[test]
    fn tokens_are_unique() {
        let a = generate(&pepper(), BTreeSet::new());
        let b = generate(&pepper(), BTreeSet::new());
        assert_ne!(a.token, b.token);
        assert_ne!(a.key_id, b.key_id);
    }

    #[test]
    fn typos_fail_the_checksum() {
        let key = generate(&pepper(), BTreeSet::new());
        let token = key.token.expose();
        // Flip one character of the secret to another alphanumeric character.
        let mut bytes = token.as_bytes().to_vec();
        let index = 4 + KEY_ID_LEN + 1 + 5;
        bytes[index] = if bytes[index] == b'a' { b'b' } else { b'a' };
        let typo = String::from_utf8(bytes).unwrap();
        assert_eq!(parse(&typo), Err(TokenError::Checksum));
    }

    #[test]
    fn malformed_tokens_are_rejected() {
        let key = generate(&pepper(), BTreeSet::new());
        let token = key.token.expose();
        assert_eq!(parse("legacy-key"), Err(TokenError::Prefix));
        assert_eq!(parse("blkx_abc"), Err(TokenError::Prefix));
        assert_eq!(parse(&token[..token.len() - 1]), Err(TokenError::Malformed));
        assert_eq!(parse(&format!("{token}0")), Err(TokenError::Malformed));
        let mut dashed = token.to_owned();
        dashed.replace_range(12..13, "-");
        assert_eq!(parse(&dashed), Err(TokenError::Malformed));
        let mut non_ascii = token[..token.len() - 2].to_owned();
        non_ascii.push('é');
        assert_eq!(parse(&non_ascii), Err(TokenError::Malformed));
        assert!(has_token_prefix(token));
        assert!(!has_token_prefix("blk"));
    }

    #[test]
    fn checksum_is_fixed_width_base62() {
        assert_eq!(checksum("").len(), CHECKSUM_LEN);
        assert_eq!(checksum("blk_x").len(), CHECKSUM_LEN);
        // CRC32("") = 0.
        assert_eq!(checksum(""), "000000");
        assert!(checksum("abc").bytes().all(|b| b.is_ascii_alphanumeric()));
    }

    #[test]
    fn hash_matches_a_known_vector() {
        // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?".
        let pepper = Pepper::new("rfc", b"Jefe".to_vec());
        let hash = hash_secret(&pepper, "what do ya want for nothing?");
        let hex = hash.iter().fold(String::new(), |mut hex, b| {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
            hex
        });
        assert_eq!(
            hex,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn legacy_keys_compare_exactly() {
        assert!(verify_legacy(b"old-secret", b"old-secret"));
        assert!(!verify_legacy(b"old-secret", b"old-secreT"));
        assert!(!verify_legacy(b"old-secret", b"old-secret "));
        assert!(!verify_legacy(b"old-secret", b""));
    }

    #[test]
    fn pepper_ring_finds_current_and_previous() {
        let ring = PepperRing::new(
            Pepper::new("p2", b"two".to_vec()),
            vec![Pepper::new("p1", b"one".to_vec())],
        );
        assert_eq!(ring.current().id(), "p2");
        assert_eq!(ring.get("p1").map(Pepper::id), Some("p1"));
        assert!(ring.get("p0").is_none());
        assert!(!format!("{ring:?}").contains("one"));
    }

    #[test]
    fn new_api_key_carries_hash_and_scopes() {
        let key = generate(&pepper(), scopes(&[Scope::Write]));
        let new = key.new_api_key("ci".to_owned(), None);
        assert_eq!(new.key_id, key.key_id);
        assert_eq!(new.hash, key.secret_hash.to_vec());
        assert_eq!(new.pepper_id, "p1");
        assert_eq!(new.scopes, scopes(&[Scope::Write]));
        assert_eq!(new.name, "ci");
    }
}
