//! `keys create` and `keys list`.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "used through `wiring::commands`, whose stubs the integrator implements"
    )
)]

use std::{collections::BTreeSet, fmt::Write as _};

use blacklister_core::storage::{
    ApiKey, KeyRepo, MAX_PAGE_LIMIT, NewApiKey, PageRequest, Scope, StoreError,
};
use clap::{Args, ValueEnum};
use jiff::{SignedDuration, Timestamp};
use zeroize::Zeroizing;

use crate::crypto::{apikey_local as apikey, keyring::PepperRing};

/// Scopes accepted on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum ScopeArg {
    /// Read everything except keys and the audit log.
    Read,
    /// Create and change targets, RBLs, channels and scans.
    Write,
    /// Everything, including keys and the audit log.
    Admin,
    /// On-demand checks only.
    #[value(name = "checks:run")]
    ChecksRun,
}

impl From<ScopeArg> for Scope {
    fn from(scope: ScopeArg) -> Self {
        match scope {
            ScopeArg::Read => Self::Read,
            ScopeArg::Write => Self::Write,
            ScopeArg::Admin => Self::Admin,
            ScopeArg::ChecksRun => Self::ChecksRun,
        }
    }
}

/// Arguments of `keys create`.
#[derive(Debug, Args)]
pub(crate) struct CreateKeyArgs {
    /// Display name of the key.
    #[arg(long)]
    pub(crate) name: String,
    /// Granted scope (repeatable).
    #[arg(long = "scope", value_enum, required = true)]
    pub(crate) scopes: Vec<ScopeArg>,
    /// Expire the key after this many days.
    #[arg(long, value_name = "DAYS", value_parser = clap::value_parser!(u32).range(1..=3650))]
    pub(crate) expires_in_days: Option<u32>,
}

impl CreateKeyArgs {
    /// Validates the arguments into a request.
    pub(crate) fn into_request(self) -> anyhow::Result<NewKeyRequest> {
        let name = self.name.trim().to_owned();
        anyhow::ensure!(
            !name.is_empty() && name.len() <= 100,
            "--name must have 1 to 100 characters"
        );
        Ok(NewKeyRequest {
            name,
            scopes: self.scopes.into_iter().map(Scope::from).collect(),
            expires_in: self
                .expires_in_days
                .map(|days| SignedDuration::from_hours(i64::from(days) * 24)),
        })
    }
}

/// What `keys create` asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NewKeyRequest {
    /// Display name.
    pub(crate) name: String,
    /// Scopes; never empty.
    pub(crate) scopes: BTreeSet<Scope>,
    /// Lifetime, if the key expires.
    pub(crate) expires_in: Option<SignedDuration>,
}

/// A created key with its token, which is never shown again.
#[derive(Debug)]
pub(crate) struct CreatedKey {
    /// The stored record.
    pub(crate) key: ApiKey,
    /// The bearer token.
    pub(crate) token: Zeroizing<String>,
}

/// Generates a key under the active pepper and stores its hash.
pub(crate) async fn create_key(
    repo: &impl KeyRepo,
    peppers: &PepperRing,
    request: NewKeyRequest,
    now: Timestamp,
) -> Result<CreatedKey, StoreError> {
    let generated = apikey::generate(peppers);
    let expires_at = request
        .expires_in
        .map(|lifetime| now.saturating_add(lifetime))
        .transpose()
        .map_err(|error| StoreError::Validation(format!("invalid expiry: {error}")))?;
    let key = repo
        .create_api_key(
            NewApiKey {
                key_id: generated.key_id,
                hash: generated.secret_hash.to_vec(),
                pepper_id: generated.pepper_id,
                scopes: request.scopes,
                name: request.name,
                expires_at,
            },
            now,
        )
        .await?;
    Ok(CreatedKey {
        key,
        token: generated.token,
    })
}

/// All keys, following the pagination to the end.
pub(crate) async fn list_keys(repo: &impl KeyRepo) -> Result<Vec<ApiKey>, StoreError> {
    let mut keys = Vec::new();
    let mut page = PageRequest::first(MAX_PAGE_LIMIT);
    loop {
        let result = repo.list_api_keys(&page).await?;
        keys.extend(result.items);
        match result.next_cursor {
            Some(cursor) => page = page.after(cursor),
            None => return Ok(keys),
        }
    }
}

fn scopes(key: &ApiKey) -> String {
    key.scopes
        .iter()
        .map(|scope| scope.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

/// The output of `keys create`.
pub(crate) fn render_created(created: &CreatedKey) -> String {
    format!(
        "created API key `{}` (id {}, key_id {}, scopes {})\n\n  {}\n\n\
         Store the token now: it is shown only once.\n",
        created.key.name,
        created.key.id,
        created.key.key_id,
        scopes(&created.key),
        created.token.as_str(),
    )
}

/// The output of `keys list`: one row per key.
pub(crate) fn render_list(keys: &[ApiKey]) -> String {
    let mut out = format!(
        "{:<36}  {:<12}  {:<20}  {:<16}  {:<8}  {}\n",
        "ID", "KEY_ID", "NAME", "SCOPES", "STATUS", "LAST_USED"
    );
    let now = Timestamp::now();
    for key in keys {
        let status = if key.revoked_at.is_some() {
            "revoked"
        } else if key.is_active(now) {
            "active"
        } else {
            "expired"
        };
        let last_used = key
            .last_used_at
            .map_or_else(|| "never".to_owned(), |at| at.to_string());
        let _ = writeln!(
            out,
            "{:<36}  {:<12}  {:<20}  {:<16}  {:<8}  {last_used}",
            key.id,
            key.key_id,
            key.name,
            scopes(key),
            status
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use blacklister_core::testkit::MemoryStore;

    use super::*;
    use crate::crypto::keyring::{KeyId, Keyring, Pepper};

    fn peppers() -> PepperRing {
        let id = KeyId::parse("p1").unwrap();
        Keyring::new(
            id.clone(),
            BTreeMap::from([(id, Pepper::from_bytes(vec![5; 32]))]),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn create_stores_only_the_hash_and_prints_the_token_once() {
        let store = MemoryStore::new();
        let now: Timestamp = "2026-12-12T00:00:00Z".parse().unwrap();
        let request = NewKeyRequest {
            name: "bootstrap".to_owned(),
            scopes: BTreeSet::from([Scope::Admin]),
            expires_in: Some(SignedDuration::from_hours(24)),
        };
        let created = create_key(&store, &peppers(), request, now).await.unwrap();

        let stored = store
            .find_api_key(&created.key.key_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.pepper_id, "p1");
        assert_eq!(stored.scopes, BTreeSet::from([Scope::Admin]));
        assert_eq!(
            stored.expires_at,
            Some("2026-12-13T00:00:00Z".parse().unwrap())
        );
        let secret = created.token.split('_').nth(2).unwrap();
        assert_eq!(
            stored.hash,
            apikey::hash_secret(&Pepper::from_bytes(vec![5; 32]), secret).to_vec()
        );

        let output = render_created(&created);
        assert!(output.contains(created.token.as_str()));
        assert!(output.contains("shown only once"));

        let listed = list_keys(&store).await.unwrap();
        assert_eq!(listed.len(), 1);
        let table = render_list(&listed);
        assert!(table.contains("bootstrap"));
        assert!(table.contains("admin"));
        assert!(!table.contains(secret));
    }

    #[tokio::test]
    async fn list_follows_pagination() {
        let store = MemoryStore::new();
        let now = Timestamp::UNIX_EPOCH;
        for index in 0..(MAX_PAGE_LIMIT + 3) {
            let request = NewKeyRequest {
                name: format!("key {index}"),
                scopes: BTreeSet::from([Scope::Read]),
                expires_in: None,
            };
            create_key(&store, &peppers(), request, now).await.unwrap();
        }
        assert_eq!(
            list_keys(&store).await.unwrap().len(),
            MAX_PAGE_LIMIT as usize + 3
        );
    }

    #[test]
    fn args_are_validated() {
        let args = CreateKeyArgs {
            name: "  ".to_owned(),
            scopes: vec![ScopeArg::Read],
            expires_in_days: None,
        };
        assert!(args.into_request().is_err());
        let args = CreateKeyArgs {
            name: "ci".to_owned(),
            scopes: vec![ScopeArg::Read, ScopeArg::ChecksRun, ScopeArg::Read],
            expires_in_days: Some(30),
        };
        let request = args.into_request().unwrap();
        assert_eq!(
            request.scopes,
            BTreeSet::from([Scope::Read, Scope::ChecksRun])
        );
        assert_eq!(request.expires_in, Some(SignedDuration::from_hours(720)));
    }
}
