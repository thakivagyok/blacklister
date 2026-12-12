//! The versioned secret envelope `v1:<key_id>:<nonce>:<ciphertext+tag>`.
//!
//! - `v1`: AES-256-GCM with a random 96-bit nonce and a 128-bit tag.
//! - `key_id`: the [`KeyId`] of the keyring entry that sealed the secret, so old secrets stay
//!   readable after the active key changes.
//! - `nonce`, `ciphertext+tag`: standard base64 without padding (the alphabet has no `:`).
//! - Associated data: the 16 bytes of the channel id. A secret copied to another channel row
//!   fails authentication instead of being sent to the wrong receiver.
//!
//! The envelope is ASCII and stored as opaque bytes ([`SecretEnvelope`]).

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use blacklister_core::{domain::ChannelId, storage::SecretEnvelope};
use zeroize::Zeroizing;

use super::keyring::{EncryptionKey, KeyId};

/// The only envelope version so far.
pub(crate) const VERSION: &str = "v1";

/// Nonce length of AES-GCM in bytes.
const NONCE_LEN: usize = 12;

/// Length of the authentication tag in bytes.
const TAG_LEN: usize = 16;

/// Why an envelope cannot be produced or opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum EnvelopeError {
    /// The bytes are not `v1:<key_id>:<nonce>:<ciphertext>`.
    #[error("malformed secret envelope: {0}")]
    Malformed(&'static str),
    /// The version prefix is not one this build understands.
    #[error("unsupported secret envelope version `{0}`")]
    UnsupportedVersion(String),
    /// The envelope was sealed with a key that is not in the keyring.
    #[error("secret was encrypted with key `{0}`, which is not in the keyring")]
    UnknownKey(String),
    /// Authentication failed: wrong key, tampered ciphertext or another channel's secret.
    #[error("secret failed authentication (wrong key, tampered data or another channel's secret)")]
    Authentication,
    /// The cipher refused to encrypt (plaintext too long).
    #[error("secret could not be encrypted")]
    Encryption,
}

/// A parsed, not yet authenticated envelope.
#[derive(Debug)]
pub(crate) struct ParsedEnvelope<'a> {
    /// Id of the sealing key.
    pub(crate) key_id: &'a str,
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

/// Encrypts `plaintext` for `channel` with `key` and returns the envelope.
pub(crate) fn seal(
    key_id: &KeyId,
    key: &EncryptionKey,
    channel: ChannelId,
    plaintext: &[u8],
) -> Result<SecretEnvelope, EnvelopeError> {
    let mut nonce = [0_u8; NONCE_LEN];
    rand::fill(&mut nonce[..]);
    seal_with_nonce(key_id, key, channel, plaintext, nonce)
}

/// [`seal`] with a caller-chosen nonce. A nonce must never be reused with the same key.
fn seal_with_nonce(
    key_id: &KeyId,
    key: &EncryptionKey,
    channel: ChannelId,
    plaintext: &[u8],
    nonce: [u8; NONCE_LEN],
) -> Result<SecretEnvelope, EnvelopeError> {
    let cipher = Aes256Gcm::new(key.as_bytes().into());
    let aad = channel.as_uuid();
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| EnvelopeError::Encryption)?;
    let text = format!(
        "{VERSION}:{key_id}:{}:{}",
        STANDARD_NO_PAD.encode(nonce),
        STANDARD_NO_PAD.encode(ciphertext)
    );
    Ok(SecretEnvelope::new(text.into_bytes()))
}

/// Splits an envelope into its parts without decrypting it.
pub(crate) fn parse(envelope: &SecretEnvelope) -> Result<ParsedEnvelope<'_>, EnvelopeError> {
    let text = std::str::from_utf8(envelope.as_bytes())
        .map_err(|_| EnvelopeError::Malformed("not ASCII"))?;
    let mut parts = text.split(':');
    let (Some(version), Some(key_id), Some(nonce), Some(ciphertext), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(EnvelopeError::Malformed(
            "expected four `:`-separated parts",
        ));
    };
    if version != VERSION {
        return Err(EnvelopeError::UnsupportedVersion(version.to_owned()));
    }
    if KeyId::parse(key_id).is_err() {
        return Err(EnvelopeError::Malformed("invalid key id"));
    }
    let nonce: [u8; NONCE_LEN] = STANDARD_NO_PAD
        .decode(nonce)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(EnvelopeError::Malformed("invalid nonce"))?;
    let ciphertext = STANDARD_NO_PAD
        .decode(ciphertext)
        .map_err(|_| EnvelopeError::Malformed("invalid ciphertext encoding"))?;
    if ciphertext.len() < TAG_LEN {
        return Err(EnvelopeError::Malformed("ciphertext shorter than the tag"));
    }
    Ok(ParsedEnvelope {
        key_id,
        nonce,
        ciphertext,
    })
}

/// Authenticates and decrypts a parsed envelope for `channel`.
pub(crate) fn open(
    key: &EncryptionKey,
    channel: ChannelId,
    parsed: &ParsedEnvelope<'_>,
) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    let cipher = Aes256Gcm::new(key.as_bytes().into());
    let aad = channel.as_uuid();
    cipher
        .decrypt(
            &Nonce::from(parsed.nonce),
            Payload {
                msg: &parsed.ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| EnvelopeError::Authentication)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(fill: u8) -> EncryptionKey {
        EncryptionKey::from_bytes([fill; 32])
    }

    fn k1() -> KeyId {
        KeyId::parse("k1").unwrap()
    }

    fn open_with(
        key: &EncryptionKey,
        channel: ChannelId,
        envelope: &SecretEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
        open(key, channel, &parse(envelope)?)
    }

    #[test]
    fn round_trip() {
        let channel = ChannelId::generate();
        let sealed = seal(&k1(), &key(1), channel, b"whsec_abc").unwrap();
        let text = std::str::from_utf8(sealed.as_bytes()).unwrap();
        assert!(text.starts_with("v1:k1:"), "{text}");
        assert_eq!(text.split(':').count(), 4);
        assert_eq!(
            open_with(&key(1), channel, &sealed).unwrap().as_slice(),
            b"whsec_abc"
        );
    }

    #[test]
    fn nonces_are_fresh() {
        let channel = ChannelId::generate();
        let first = seal(&k1(), &key(1), channel, b"same").unwrap();
        let second = seal(&k1(), &key(1), channel, b"same").unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn layout_is_stable() {
        let channel = ChannelId::from_uuid(uuid::Uuid::nil());
        let sealed = seal_with_nonce(&k1(), &key(0), channel, b"abc", [0; NONCE_LEN]).unwrap();
        let text = std::str::from_utf8(sealed.as_bytes()).unwrap();
        let (head, ciphertext) = text.rsplit_once(':').unwrap();
        assert_eq!(head, "v1:k1:AAAAAAAAAAAAAAAA");
        assert_eq!(
            STANDARD_NO_PAD.decode(ciphertext).unwrap().len(),
            3 + TAG_LEN
        );
    }

    #[test]
    fn tampering_is_detected() {
        let channel = ChannelId::generate();
        let sealed = seal(&k1(), &key(1), channel, b"secret").unwrap();
        let text = std::str::from_utf8(sealed.as_bytes()).unwrap().to_owned();
        let (head, ciphertext) = text.rsplit_once(':').unwrap();
        let mut bytes = STANDARD_NO_PAD.decode(ciphertext).unwrap();
        bytes[0] ^= 0x01;
        let tampered =
            SecretEnvelope::new(format!("{head}:{}", STANDARD_NO_PAD.encode(bytes)).into_bytes());
        assert_eq!(
            open_with(&key(1), channel, &tampered).unwrap_err(),
            EnvelopeError::Authentication
        );
    }

    #[test]
    fn another_channel_cannot_open_the_secret() {
        let sealed = seal(&k1(), &key(1), ChannelId::generate(), b"secret").unwrap();
        assert_eq!(
            open_with(&key(1), ChannelId::generate(), &sealed).unwrap_err(),
            EnvelopeError::Authentication
        );
    }

    #[test]
    fn wrong_key_is_rejected() {
        let channel = ChannelId::generate();
        let sealed = seal(&k1(), &key(1), channel, b"secret").unwrap();
        assert_eq!(
            open_with(&key(2), channel, &sealed).unwrap_err(),
            EnvelopeError::Authentication
        );
    }

    #[test]
    fn malformed_envelopes_are_rejected() {
        let cases: [(&[u8], EnvelopeError); 6] = [
            (
                b"v1:k1:AAAA",
                EnvelopeError::Malformed("expected four `:`-separated parts"),
            ),
            (
                b"v1:k1:a:b:c",
                EnvelopeError::Malformed("expected four `:`-separated parts"),
            ),
            (
                b"v2:k1:a:b",
                EnvelopeError::UnsupportedVersion("v2".to_owned()),
            ),
            (b"v1:k 1:a:b", EnvelopeError::Malformed("invalid key id")),
            (
                b"v1:k1:AAAA:AAAA",
                EnvelopeError::Malformed("invalid nonce"),
            ),
            (
                b"v1:k1:AAAAAAAAAAAAAAAA:AAAA",
                EnvelopeError::Malformed("ciphertext shorter than the tag"),
            ),
        ];
        for (bytes, expected) in cases {
            let envelope = SecretEnvelope::new(bytes.to_vec());
            assert_eq!(parse(&envelope).unwrap_err(), expected, "{bytes:?}");
        }
        let invalid_utf8 = SecretEnvelope::new(vec![0xff, b':']);
        assert_eq!(
            parse(&invalid_utf8).unwrap_err(),
            EnvelopeError::Malformed("not ASCII")
        );
    }
}
