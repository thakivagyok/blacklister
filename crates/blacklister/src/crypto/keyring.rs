//! Keyrings: an active key used for new material plus older keys that stay readable until
//! everything is rotated to the active one.
//!
//! The same structure holds the AES-256-GCM keys of channel secrets
//! ([`EncryptionKeyring`]) and the HMAC peppers of API keys ([`PepperRing`]). Key ids end up
//! in stored data (`v1:<key_id>:...` envelopes, `api_keys.pepper_id`), so they are
//! restricted to a small alphabet without the envelope separator.

use std::{collections::BTreeMap, fmt};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use blacklister_core::{
    domain::ChannelId,
    storage::{Channel, ChannelPatch, ChannelRepo, SecretEnvelope, StoreError},
};
use jiff::Timestamp;
use zeroize::Zeroizing;

use super::envelope::{self, EnvelopeError};
use crate::{
    api::secrets::{SealError, SecretBytes, SecretSealer},
    notify::secret::{PlainSecret, SecretError, SecretProvider},
};

/// Longest accepted key id.
const MAX_KEY_ID_LEN: usize = 32;

/// Length of an AES-256 key in bytes.
pub(crate) const ENCRYPTION_KEY_LEN: usize = 32;

/// Shortest accepted pepper in bytes.
pub(crate) const MIN_PEPPER_LEN: usize = 32;

/// Why key material or a keyring is rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum KeyringError {
    /// The key id is empty, too long or uses characters outside `[A-Za-z0-9_-]`.
    #[error(
        "invalid key id `{0}`: use 1 to {MAX_KEY_ID_LEN} characters from A-Z, a-z, 0-9, `_` and `-`"
    )]
    InvalidKeyId(String),
    /// The key is not valid base64.
    #[error("key `{0}` is not valid base64")]
    NotBase64(String),
    /// The decoded key has the wrong length.
    #[error("key `{id}` decodes to {actual} bytes, expected {expected}")]
    WrongLength {
        /// Key id.
        id: String,
        /// Decoded length.
        actual: usize,
        /// Required length description.
        expected: String,
    },
    /// The keyring has no keys.
    #[error("the keyring is empty")]
    Empty,
    /// The active key id is not in the keyring.
    #[error("active key `{active}` is not one of the configured keys ({known})")]
    UnknownActive {
        /// The configured active id.
        active: String,
        /// The configured ids, comma separated.
        known: String,
    },
}

/// Identifier of a key inside a keyring.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct KeyId(String);

impl KeyId {
    /// Parses a key id: 1 to 32 characters from `[A-Za-z0-9_-]`.
    pub(crate) fn parse(input: &str) -> Result<Self, KeyringError> {
        let valid = !input.is_empty()
            && input.len() <= MAX_KEY_ID_LEN
            && input
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
        if valid {
            Ok(Self(input.to_owned()))
        } else {
            Err(KeyringError::InvalidKeyId(input.to_owned()))
        }
    }

    /// The id as text.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Decodes base64 key material into a zeroizing buffer.
fn decode_key(id: &str, encoded: &str) -> Result<Zeroizing<Vec<u8>>, KeyringError> {
    STANDARD
        .decode(encoded.trim())
        .map(Zeroizing::new)
        .map_err(|_| KeyringError::NotBase64(id.to_owned()))
}

/// An AES-256-GCM key. Zeroed on drop; `Debug` is redacted.
#[derive(Clone)]
pub(crate) struct EncryptionKey(Zeroizing<[u8; ENCRYPTION_KEY_LEN]>);

impl EncryptionKey {
    /// Wraps raw key bytes.
    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: [u8; ENCRYPTION_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Decodes a base64 key of exactly 32 bytes. `id` only labels errors.
    pub(crate) fn from_base64(id: &str, encoded: &str) -> Result<Self, KeyringError> {
        let decoded = decode_key(id, encoded)?;
        let mut bytes = Zeroizing::new([0_u8; ENCRYPTION_KEY_LEN]);
        if decoded.len() != ENCRYPTION_KEY_LEN {
            return Err(KeyringError::WrongLength {
                id: id.to_owned(),
                actual: decoded.len(),
                expected: ENCRYPTION_KEY_LEN.to_string(),
            });
        }
        bytes.copy_from_slice(&decoded);
        Ok(Self(bytes))
    }

    /// The key bytes.
    pub(crate) fn as_bytes(&self) -> &[u8; ENCRYPTION_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EncryptionKey(<redacted>)")
    }
}

/// An HMAC pepper for API-key hashes (at least 32 bytes). Zeroed on drop; `Debug` is
/// redacted.
#[derive(Clone)]
pub(crate) struct Pepper(Zeroizing<Vec<u8>>);

impl Pepper {
    /// Wraps raw pepper bytes.
    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Decodes a base64 pepper of at least 32 bytes. `id` only labels errors.
    pub(crate) fn from_base64(id: &str, encoded: &str) -> Result<Self, KeyringError> {
        let decoded = decode_key(id, encoded)?;
        if decoded.len() < MIN_PEPPER_LEN {
            return Err(KeyringError::WrongLength {
                id: id.to_owned(),
                actual: decoded.len(),
                expected: format!("at least {MIN_PEPPER_LEN}"),
            });
        }
        Ok(Self(decoded))
    }

    /// The pepper bytes.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Pepper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pepper(<redacted>)")
    }
}

/// An active key plus older keys that remain usable for reading.
#[derive(Debug, Clone)]
pub(crate) struct Keyring<K> {
    active_id: KeyId,
    active_key: K,
    /// The other keys, without the active one.
    older: BTreeMap<KeyId, K>,
}

/// The keyring of channel-secret encryption keys.
pub(crate) type EncryptionKeyring = Keyring<EncryptionKey>;

/// The keyring of API-key peppers.
pub(crate) type PepperRing = Keyring<Pepper>;

impl<K> Keyring<K> {
    /// Builds a keyring. The active id must be one of the keys.
    pub(crate) fn new(active: KeyId, mut keys: BTreeMap<KeyId, K>) -> Result<Self, KeyringError> {
        if keys.is_empty() {
            return Err(KeyringError::Empty);
        }
        let Some(active_key) = keys.remove(&active) else {
            return Err(KeyringError::UnknownActive {
                active: active.0,
                known: keys
                    .keys()
                    .map(KeyId::as_str)
                    .collect::<Vec<_>>()
                    .join(", "),
            });
        };
        Ok(Self {
            active_id: active,
            active_key,
            older: keys,
        })
    }

    /// The id of the key used for new material.
    pub(crate) const fn active_id(&self) -> &KeyId {
        &self.active_id
    }

    /// The active key.
    pub(crate) const fn active(&self) -> (&KeyId, &K) {
        (&self.active_id, &self.active_key)
    }

    /// Looks a key up by id.
    pub(crate) fn get(&self, id: &str) -> Option<&K> {
        if self.active_id.as_str() == id {
            return Some(&self.active_key);
        }
        self.older
            .iter()
            .find_map(|(key_id, key)| (key_id.as_str() == id).then_some(key))
    }

    /// All key ids, sorted.
    pub(crate) fn ids(&self) -> Vec<&KeyId> {
        let mut ids: Vec<&KeyId> = self.older.keys().collect();
        ids.push(&self.active_id);
        ids.sort();
        ids
    }
}

impl EncryptionKeyring {
    /// Encrypts a channel secret with the active key; the channel id is the associated data.
    pub(crate) fn encrypt(
        &self,
        channel: ChannelId,
        plaintext: &[u8],
    ) -> Result<SecretEnvelope, EnvelopeError> {
        let (id, key) = self.active();
        envelope::seal(id, key, channel, plaintext)
    }

    /// Decrypts a channel secret with whichever key of the ring sealed it.
    pub(crate) fn decrypt(
        &self,
        channel: ChannelId,
        sealed: &SecretEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
        let parsed = envelope::parse(sealed)?;
        let key = self
            .get(parsed.key_id)
            .ok_or_else(|| EnvelopeError::UnknownKey(parsed.key_id.to_owned()))?;
        envelope::open(key, channel, &parsed)
    }

    /// Re-encrypts a secret under the active key. `None` if it already uses the active key.
    pub(crate) fn reencrypt(
        &self,
        channel: ChannelId,
        sealed: &SecretEnvelope,
    ) -> Result<Option<SecretEnvelope>, EnvelopeError> {
        let parsed = envelope::parse(sealed)?;
        if parsed.key_id == self.active_id.as_str() {
            // Still authenticate it, so a corrupt secret is reported instead of skipped.
            self.decrypt(channel, sealed)?;
            return Ok(None);
        }
        let plaintext = self.decrypt(channel, sealed)?;
        self.encrypt(channel, &plaintext).map(Some)
    }
}

/// The notifier's view of the keyring: decrypts [`Channel::secret`] with the channel id as
/// associated data, so a secret copied to another channel row fails instead of being used.
impl SecretProvider for EncryptionKeyring {
    fn secret(&self, channel: &Channel) -> Result<Option<PlainSecret>, SecretError> {
        let Some(sealed) = &channel.secret else {
            return Ok(None);
        };
        let plaintext = self
            .decrypt(channel.id, sealed)
            .map_err(|error| SecretError::new(error.to_string()))?;
        let text = std::str::from_utf8(&plaintext)
            .map_err(|_| SecretError::new("decrypted channel secret is not UTF-8"))?;
        Ok(Some(PlainSecret::new(text)))
    }
}

/// The API's view of the keyring: seals new channel secrets under the active key and opens
/// stored ones, both bound to the channel id.
impl SecretSealer for EncryptionKeyring {
    fn seal(&self, channel_id: ChannelId, plaintext: &[u8]) -> Result<SecretEnvelope, SealError> {
        self.encrypt(channel_id, plaintext)
            .map_err(|error| SealError(error.to_string()))
    }

    fn unseal(
        &self,
        channel_id: ChannelId,
        envelope: &SecretEnvelope,
    ) -> Result<SecretBytes, SealError> {
        self.decrypt(channel_id, envelope)
            .map(|plaintext| SecretBytes(plaintext.to_vec()))
            .map_err(|error| SealError(error.to_string()))
    }
}

/// Outcome of [`rotate_channel_secrets`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RotationReport {
    /// Channels inspected.
    pub(crate) channels: usize,
    /// Channels whose secret was (or, in a dry run, would be) re-encrypted.
    pub(crate) rotated: usize,
    /// Channels whose secret already uses the active key.
    pub(crate) current: usize,
    /// Channels without a secret.
    pub(crate) without_secret: usize,
    /// Channels whose secret could not be decrypted, with the reason. Left untouched.
    pub(crate) failed: Vec<(ChannelId, String)>,
}

/// Re-encrypts every channel secret that does not use the active key of `keyring`.
///
/// Secrets that cannot be decrypted (unknown key id, tampered envelope) are reported in
/// [`RotationReport::failed`] and left as they are; the other channels are still rotated.
/// With `dry_run` nothing is written. Run it while no channel is being edited through the
/// API: the update replaces the secret read moments before.
pub(crate) async fn rotate_channel_secrets(
    repo: &impl ChannelRepo,
    keyring: &EncryptionKeyring,
    dry_run: bool,
    now: Timestamp,
) -> Result<RotationReport, StoreError> {
    let channels = repo.list_channels(None).await?;
    let mut report = RotationReport {
        channels: channels.len(),
        ..RotationReport::default()
    };
    for channel in channels {
        let Some(sealed) = channel.secret else {
            report.without_secret += 1;
            continue;
        };
        match keyring.reencrypt(channel.id, &sealed) {
            Ok(None) => report.current += 1,
            Ok(Some(rotated)) => {
                if !dry_run {
                    let patch = ChannelPatch {
                        secret: Some(Some(rotated)),
                        ..ChannelPatch::default()
                    };
                    repo.update_channel(channel.id, patch, now).await?;
                }
                report.rotated += 1;
            }
            Err(error) => report.failed.push((channel.id, error.to_string())),
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use blacklister_core::{
        domain::NotificationFilter,
        storage::{ChannelConfig, NewChannel},
        testkit::MemoryStore,
    };

    use super::*;

    fn id(value: &str) -> KeyId {
        KeyId::parse(value).unwrap()
    }

    pub(crate) fn ring(active: &str, keys: &[(&str, u8)]) -> EncryptionKeyring {
        let keys = keys
            .iter()
            .map(|(key_id, fill)| (id(key_id), EncryptionKey::from_bytes([*fill; 32])))
            .collect();
        Keyring::new(id(active), keys).unwrap()
    }

    #[test]
    fn key_ids_are_restricted() {
        assert!(KeyId::parse("k1").is_ok());
        assert!(KeyId::parse("key_2026-12").is_ok());
        for bad in ["", "a:b", "k 1", "ü", &"x".repeat(33)] {
            assert!(KeyId::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn key_material_is_checked() {
        let good = STANDARD.encode([7_u8; 32]);
        assert!(EncryptionKey::from_base64("k1", &good).is_ok());
        assert_eq!(
            EncryptionKey::from_base64("k1", &STANDARD.encode([7_u8; 16])).unwrap_err(),
            KeyringError::WrongLength {
                id: "k1".to_owned(),
                actual: 16,
                expected: "32".to_owned()
            }
        );
        assert!(matches!(
            EncryptionKey::from_base64("k1", "not base64!"),
            Err(KeyringError::NotBase64(_))
        ));
        assert!(Pepper::from_base64("p1", &STANDARD.encode([1_u8; 48])).is_ok());
        assert!(Pepper::from_base64("p1", &STANDARD.encode([1_u8; 31])).is_err());
    }

    #[test]
    fn keyring_requires_its_active_key() {
        let keys = BTreeMap::from([(id("k1"), EncryptionKey::from_bytes([1; 32]))]);
        assert_eq!(
            Keyring::new(id("k2"), keys).unwrap_err(),
            KeyringError::UnknownActive {
                active: "k2".to_owned(),
                known: "k1".to_owned()
            }
        );
        assert_eq!(
            Keyring::<EncryptionKey>::new(id("k1"), BTreeMap::new()).unwrap_err(),
            KeyringError::Empty
        );
    }

    #[test]
    fn debug_never_prints_key_material() {
        let ring = ring("k1", &[("k1", 0xAB)]);
        let debug = format!("{ring:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("171"), "{debug}");
    }

    #[test]
    fn keyring_provides_channel_secrets_bound_to_the_channel() {
        let ring = ring("k1", &[("k1", 3)]);
        let mut channel = Channel {
            id: ChannelId::generate(),
            name: "slack".to_owned(),
            config: ChannelConfig::Slack {},
            secret: None,
            filter: NotificationFilter::default(),
            digest: false,
            enabled: true,
            created_at: Timestamp::UNIX_EPOCH,
            updated_at: Timestamp::UNIX_EPOCH,
        };
        assert_eq!(ring.secret(&channel), Ok(None));

        channel.secret = Some(
            ring.encrypt(channel.id, b"https://hooks.slack.com/x")
                .unwrap(),
        );
        assert_eq!(
            ring.secret(&channel).unwrap().unwrap().expose(),
            "https://hooks.slack.com/x"
        );

        // The same envelope on another channel fails authentication.
        let other = Channel {
            id: ChannelId::generate(),
            ..channel
        };
        assert!(ring.secret(&other).is_err());
    }

    #[test]
    fn keyring_seals_api_secrets_bound_to_the_channel() {
        let ring = ring("k1", &[("k1", 4)]);
        let (a, b) = (ChannelId::generate(), ChannelId::generate());
        let sealed = ring.seal(a, b"whsec_x").unwrap();
        assert!(sealed.as_bytes().starts_with(b"v1:k1:"));
        assert_eq!(ring.unseal(a, &sealed).unwrap().0, b"whsec_x");
        assert!(ring.unseal(b, &sealed).is_err());
    }

    #[test]
    fn reencrypt_moves_old_secrets_to_the_active_key() {
        let channel = ChannelId::generate();
        let old = ring("k1", &[("k1", 1)]);
        let sealed = old.encrypt(channel, b"https://hooks.slack.com/x").unwrap();

        let new = ring("k2", &[("k1", 1), ("k2", 2)]);
        let rotated = new.reencrypt(channel, &sealed).unwrap().unwrap();
        assert!(rotated.as_bytes().starts_with(b"v1:k2:"));
        assert_eq!(
            new.decrypt(channel, &rotated).unwrap().as_slice(),
            b"https://hooks.slack.com/x"
        );
        assert_eq!(new.reencrypt(channel, &rotated).unwrap(), None);

        // Once k1 is removed, only the rotated secret is readable.
        let only_new = ring("k2", &[("k2", 2)]);
        assert!(only_new.decrypt(channel, &rotated).is_ok());
        assert_eq!(
            only_new.decrypt(channel, &sealed).unwrap_err(),
            EnvelopeError::UnknownKey("k1".to_owned())
        );
    }

    async fn add_channel(store: &MemoryStore, secret: Option<SecretEnvelope>, id: ChannelId) {
        store
            .create_channel(
                NewChannel {
                    id,
                    name: format!("channel {id}"),
                    config: ChannelConfig::Slack {},
                    secret,
                    filter: NotificationFilter::default(),
                    digest: true,
                    enabled: true,
                },
                Timestamp::UNIX_EPOCH,
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn rotation_reencrypts_every_old_secret_and_reports_the_rest() {
        let store = MemoryStore::new();
        let old = ring("k1", &[("k1", 1)]);
        let new = ring("k2", &[("k1", 1), ("k2", 2)]);

        let (a, b, c, d) = (
            ChannelId::generate(),
            ChannelId::generate(),
            ChannelId::generate(),
            ChannelId::generate(),
        );
        add_channel(&store, Some(old.encrypt(a, b"secret-a").unwrap()), a).await;
        add_channel(&store, Some(new.encrypt(b, b"secret-b").unwrap()), b).await;
        add_channel(&store, None, c).await;
        // Sealed for another channel: the AAD check fails, so it is reported, not rotated.
        add_channel(&store, Some(old.encrypt(a, b"misplaced").unwrap()), d).await;

        let dry = rotate_channel_secrets(&store, &new, true, Timestamp::UNIX_EPOCH)
            .await
            .unwrap();
        assert_eq!((dry.rotated, dry.current, dry.without_secret), (1, 1, 1));
        let untouched = store.get_channel(a).await.unwrap().secret.unwrap();
        assert!(untouched.as_bytes().starts_with(b"v1:k1:"));

        let report = rotate_channel_secrets(&store, &new, false, Timestamp::UNIX_EPOCH)
            .await
            .unwrap();
        assert_eq!(report.channels, 4);
        assert_eq!(
            (report.rotated, report.current, report.without_secret),
            (1, 1, 1)
        );
        assert_eq!(report.failed.len(), 1);
        assert_eq!(report.failed[0].0, d);

        let rotated = store.get_channel(a).await.unwrap().secret.unwrap();
        assert!(rotated.as_bytes().starts_with(b"v1:k2:"));
        assert_eq!(new.decrypt(a, &rotated).unwrap().as_slice(), b"secret-a");

        // Idempotent.
        let again = rotate_channel_secrets(&store, &new, false, Timestamp::UNIX_EPOCH)
            .await
            .unwrap();
        assert_eq!((again.rotated, again.current), (0, 2));
    }
}
