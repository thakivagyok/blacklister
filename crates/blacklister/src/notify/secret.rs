//! Access to decrypted channel secrets.
//!
//! Channel secrets are stored encrypted ([`blacklister_core::storage::SecretEnvelope`],
//! AES-256-GCM with the channel id as associated data). Decryption belongs to the crypto
//! module; the notifier only needs "channel -> plaintext", which is what [`SecretProvider`]
//! expresses. Keeping it a trait lets the notifier be tested without a keyring.

use std::fmt;

use blacklister_core::storage::Channel;

/// A decrypted channel secret: the Slack webhook URL, or the space-separated `whsec_` signing
/// secret(s) of a generic webhook.
///
/// `Debug` never prints the value.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PlainSecret(String);

impl PlainSecret {
    /// Wraps a plaintext secret.
    pub(crate) fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    /// The plaintext. Keep the borrow short and never log it.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PlainSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PlainSecret(***)")
    }
}

/// A channel secret could not be decrypted (unknown key id, tampered envelope, ...).
///
/// The notifier reports it as a permanent delivery failure: retrying cannot help until an
/// operator fixes the keyring or the channel.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub(crate) struct SecretError(String);

impl SecretError {
    /// Creates an error with a description that must not contain secret material.
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Decrypts the secret of a channel for one delivery attempt.
///
/// Implemented by the crypto module's keyring (decrypting [`Channel::secret`] with the channel
/// id as associated data) and, for tests or simple wiring, by any closure
/// `Fn(&Channel) -> Result<Option<PlainSecret>, SecretError>`.
///
/// Contract:
///
/// - `Ok(None)`: the channel has no secret. Slack and webhook channels then fail permanently
///   because they require one; email channels do not ask.
/// - `Ok(Some(_))`: the plaintext. It is used for one attempt and then dropped, never cached
///   or logged by the notifier.
/// - `Err(_)`: decryption failed; reported as a permanent failure.
///
/// Decryption is CPU-only and fast, so the method is synchronous.
pub(crate) trait SecretProvider: Send + Sync + 'static {
    /// Returns the plaintext secret of `channel`.
    fn secret(&self, channel: &Channel) -> Result<Option<PlainSecret>, SecretError>;
}

impl<F> SecretProvider for F
where
    F: Fn(&Channel) -> Result<Option<PlainSecret>, SecretError> + Send + Sync + 'static,
{
    fn secret(&self, channel: &Channel) -> Result<Option<PlainSecret>, SecretError> {
        self(channel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_hides_the_secret() {
        let secret = PlainSecret::new("https://hooks.slack.com/services/T0/B0/xyz");
        assert_eq!(format!("{secret:?}"), "PlainSecret(***)");
        assert_eq!(
            secret.expose(),
            "https://hooks.slack.com/services/T0/B0/xyz"
        );
    }
}
