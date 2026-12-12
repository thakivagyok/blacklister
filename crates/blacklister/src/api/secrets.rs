//! Encryption of channel secrets, as seen by the API.
//!
//! The API never stores or returns plaintext secrets: it seals them before they reach
//! storage and masks them (`"***"`) in responses. The AES-256-GCM envelope of the crypto
//! module implements [`SecretSealer`]; tests use a fake.

use std::fmt;

use blacklister_core::{domain::ChannelId, storage::SecretEnvelope};

/// Error of sealing or unsealing a secret. Carries no secret material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("secret sealing failed: {0}")]
pub(crate) struct SealError(pub(crate) String);

/// A decrypted secret. `Debug` redacts it.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "only returned by `SecretSealer::unseal`, which no endpoint calls yet"
    )
)]
pub(crate) struct SecretBytes(pub(crate) Vec<u8>);

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes({} bytes)", self.0.len())
    }
}

/// Encrypts and decrypts channel secrets, binding each envelope to its channel id
/// (associated data), so an envelope copied to another channel does not decrypt.
pub(crate) trait SecretSealer: Send + Sync + 'static {
    /// Encrypts `plaintext` for channel `channel_id` under the newest key of the keyring.
    fn seal(&self, channel_id: ChannelId, plaintext: &[u8]) -> Result<SecretEnvelope, SealError>;

    /// Decrypts an envelope of channel `channel_id` with whichever key of the keyring it
    /// names.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "responses mask secrets; the notifier decrypts through `SecretProvider`"
        )
    )]
    fn unseal(
        &self,
        channel_id: ChannelId,
        envelope: &SecretEnvelope,
    ) -> Result<SecretBytes, SealError>;
}

#[cfg(test)]
pub(crate) mod fake {
    //! A reversible, clearly-not-encryption sealer for tests.

    use super::*;

    /// "Seals" as `fake:<channel id>:<plaintext>`, so tests can see what was stored and that
    /// the channel id was bound.
    #[derive(Debug, Clone, Copy, Default)]
    pub(crate) struct FakeSealer;

    impl SecretSealer for FakeSealer {
        fn seal(
            &self,
            channel_id: ChannelId,
            plaintext: &[u8],
        ) -> Result<SecretEnvelope, SealError> {
            let mut bytes = format!("fake:{channel_id}:").into_bytes();
            bytes.extend_from_slice(plaintext);
            Ok(SecretEnvelope::new(bytes))
        }

        fn unseal(
            &self,
            channel_id: ChannelId,
            envelope: &SecretEnvelope,
        ) -> Result<SecretBytes, SealError> {
            let prefix = format!("fake:{channel_id}:");
            envelope
                .as_bytes()
                .strip_prefix(prefix.as_bytes())
                .map(|plain| SecretBytes(plain.to_vec()))
                .ok_or_else(|| SealError("envelope belongs to another channel".to_owned()))
        }
    }

    #[test]
    fn fake_sealer_binds_the_channel() {
        let a = ChannelId::generate();
        let b = ChannelId::generate();
        let envelope = FakeSealer.seal(a, b"s3cret").unwrap();
        assert_eq!(FakeSealer.unseal(a, &envelope).unwrap().0, b"s3cret");
        assert!(FakeSealer.unseal(b, &envelope).is_err());
        assert_eq!(
            format!("{:?}", SecretBytes(b"s3cret".to_vec())),
            "SecretBytes(6 bytes)"
        );
    }
}
