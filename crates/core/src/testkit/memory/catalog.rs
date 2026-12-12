//! Targets, the RBL catalog, channels, API keys and the audit log.

use std::{cmp::Reverse, collections::HashSet, net::IpAddr};

use jiff::Timestamp;

use super::{MemoryStore, State, paginate};
use crate::{
    domain::{ApiKeyId, AuditId, ChannelId, Cidr, RblHealthStatus, RblId, RblZone, TargetId},
    storage::{
        ApiKey, ApiKeyPatch, AuditEntry, AuditFilter, AuditRepo, Channel, ChannelPatch,
        ChannelRepo, ImportOutcome, KeyRepo, NewApiKey, NewAuditEntry, NewChannel, NewRbl,
        NewTarget, Page, PageRequest, ProbeRecord, Rbl, RblFilter, RblHealthUpdate, RblRepo,
        RblUpdate, StoreError, Target, TargetFilter, TargetPatch, TargetRepo,
    },
};

fn target_matches(target: &Target, filter: &TargetFilter) -> bool {
    let needle = filter.q.as_deref().map(str::to_lowercase);
    filter
        .label
        .as_ref()
        .is_none_or(|label| target.labels.contains(label))
        && filter
            .enabled
            .is_none_or(|enabled| target.enabled == enabled)
        && filter.contains_ip.is_none_or(|ip| target.cidr.contains(ip))
        && needle.is_none_or(|needle| {
            let contains = |text: &str| text.to_lowercase().contains(&needle);
            contains(&target.cidr.to_string())
                || target.description.as_deref().is_some_and(contains)
                || target.labels.iter().any(|label| contains(label))
        })
}

fn build_target(new: NewTarget, now: Timestamp) -> Target {
    Target {
        id: TargetId::generate(),
        cidr: new.cidr,
        labels: new.labels,
        description: new.description,
        enabled: new.enabled,
        created_at: now,
        updated_at: now,
    }
}

fn build_rbl(new: NewRbl, now: Timestamp) -> Rbl {
    Rbl {
        id: RblId::generate(),
        definition: new.definition,
        enabled: new.enabled,
        source: new.source,
        health: RblHealthStatus::Unknown,
        health_reason: None,
        health_checked_at: None,
        created_at: now,
        updated_at: now,
    }
}

impl State {
    fn has_cidr(&self, cidr: Cidr, except: Option<TargetId>) -> bool {
        self.targets
            .values()
            .any(|target| target.cidr == cidr && Some(target.id) != except)
    }

    fn has_zone(&self, zone: &RblZone, except: Option<RblId>) -> bool {
        self.rbls
            .values()
            .any(|rbl| rbl.definition.zone == *zone && Some(rbl.id) != except)
    }
}

impl TargetRepo for MemoryStore {
    async fn list_targets(
        &self,
        filter: &TargetFilter,
        page: &PageRequest,
    ) -> Result<Page<Target>, StoreError> {
        let state = self.enter()?;
        let rows = state
            .targets
            .values()
            .filter(|target| target_matches(target, filter))
            .map(|target| (target.id, target.clone()))
            .collect();
        paginate(rows, page)
    }

    async fn get_target(&self, id: TargetId) -> Result<Target, StoreError> {
        let state = self.enter()?;
        state
            .targets
            .get(&id)
            .cloned()
            .ok_or_else(|| StoreError::not_found("target", id))
    }

    async fn create_target(&self, new: NewTarget, now: Timestamp) -> Result<Target, StoreError> {
        let mut state = self.enter()?;
        if state.has_cidr(new.cidr, None) {
            return Err(StoreError::Conflict(format!(
                "target {} already exists",
                new.cidr
            )));
        }
        let target = build_target(new, now);
        state.targets.insert(target.id, target.clone());
        Ok(target)
    }

    async fn update_target(
        &self,
        id: TargetId,
        patch: TargetPatch,
        now: Timestamp,
    ) -> Result<Target, StoreError> {
        let mut state = self.enter()?;
        if !state.targets.contains_key(&id) {
            return Err(StoreError::not_found("target", id));
        }
        if let Some(cidr) = patch.cidr
            && state.has_cidr(cidr, Some(id))
        {
            return Err(StoreError::Conflict(format!(
                "target {cidr} already exists"
            )));
        }
        let target = state
            .targets
            .get_mut(&id)
            .ok_or_else(|| StoreError::not_found("target", id))?;
        if let Some(cidr) = patch.cidr {
            target.cidr = cidr;
        }
        if let Some(labels) = patch.labels {
            target.labels = labels;
        }
        if let Some(description) = patch.description {
            target.description = description;
        }
        if let Some(enabled) = patch.enabled {
            target.enabled = enabled;
        }
        target.updated_at = now;
        Ok(target.clone())
    }

    async fn delete_target(&self, id: TargetId) -> Result<(), StoreError> {
        let mut state = self.enter()?;
        state
            .targets
            .remove(&id)
            .map(drop)
            .ok_or_else(|| StoreError::not_found("target", id))
    }

    async fn import_targets(
        &self,
        targets: Vec<NewTarget>,
        now: Timestamp,
    ) -> Result<ImportOutcome, StoreError> {
        let mut state = self.enter()?;
        let mut outcome = ImportOutcome::default();
        for new in targets {
            if state.has_cidr(new.cidr, None) {
                outcome.existing += 1;
            } else {
                let target = build_target(new, now);
                state.targets.insert(target.id, target);
                outcome.created += 1;
            }
        }
        Ok(outcome)
    }

    async fn enabled_target_cidrs(
        &self,
        only: Option<&[TargetId]>,
    ) -> Result<Vec<Cidr>, StoreError> {
        let state = self.enter()?;
        let only: Option<HashSet<TargetId>> = only.map(|ids| ids.iter().copied().collect());
        Ok(state
            .targets
            .values()
            .filter(|target| target.enabled)
            .filter(|target| only.as_ref().is_none_or(|only| only.contains(&target.id)))
            .map(|target| target.cidr)
            .collect())
    }

    async fn targets_covering(&self, ip: IpAddr) -> Result<Vec<Target>, StoreError> {
        let state = self.enter()?;
        Ok(state
            .targets
            .values()
            .filter(|target| target.enabled && target.cidr.contains(ip))
            .cloned()
            .collect())
    }
}

impl RblRepo for MemoryStore {
    async fn list_rbls(&self, filter: &RblFilter) -> Result<Vec<Rbl>, StoreError> {
        let state = self.enter()?;
        let mut rbls: Vec<Rbl> = state
            .rbls
            .values()
            .filter(|rbl| filter.enabled.is_none_or(|enabled| rbl.enabled == enabled))
            .filter(|rbl| filter.source.is_none_or(|source| rbl.source == source))
            .cloned()
            .collect();
        rbls.sort_by(|a, b| a.definition.zone.cmp(&b.definition.zone));
        Ok(rbls)
    }

    async fn get_rbl(&self, id: RblId) -> Result<Rbl, StoreError> {
        let state = self.enter()?;
        state
            .rbls
            .get(&id)
            .cloned()
            .ok_or_else(|| StoreError::not_found("rbl", id))
    }

    async fn get_rbl_by_zone(&self, zone: &RblZone) -> Result<Option<Rbl>, StoreError> {
        let state = self.enter()?;
        Ok(state
            .rbls
            .values()
            .find(|rbl| rbl.definition.zone == *zone)
            .cloned())
    }

    async fn create_rbl(&self, new: NewRbl, now: Timestamp) -> Result<Rbl, StoreError> {
        let mut state = self.enter()?;
        if state.has_zone(&new.definition.zone, None) {
            return Err(StoreError::Conflict(format!(
                "RBL zone {} already exists",
                new.definition.zone
            )));
        }
        let rbl = build_rbl(new, now);
        state.rbls.insert(rbl.id, rbl.clone());
        Ok(rbl)
    }

    async fn update_rbl(
        &self,
        id: RblId,
        update: RblUpdate,
        now: Timestamp,
    ) -> Result<Rbl, StoreError> {
        let mut state = self.enter()?;
        if !state.rbls.contains_key(&id) {
            return Err(StoreError::not_found("rbl", id));
        }
        if let Some(definition) = &update.definition
            && state.has_zone(&definition.zone, Some(id))
        {
            return Err(StoreError::Conflict(format!(
                "RBL zone {} already exists",
                definition.zone
            )));
        }
        let rbl = state
            .rbls
            .get_mut(&id)
            .ok_or_else(|| StoreError::not_found("rbl", id))?;
        if let Some(definition) = update.definition {
            rbl.definition = definition;
            rbl.health = RblHealthStatus::Unknown;
            rbl.health_reason = None;
            rbl.health_checked_at = None;
        }
        if let Some(enabled) = update.enabled {
            rbl.enabled = enabled;
        }
        rbl.updated_at = now;
        Ok(rbl.clone())
    }

    async fn delete_rbl(&self, id: RblId) -> Result<(), StoreError> {
        let mut state = self.enter()?;
        if state.rbls.remove(&id).is_none() {
            return Err(StoreError::not_found("rbl", id));
        }
        state.listings.retain(|(_, rbl_id), _| *rbl_id != id);
        state.probes.retain(|(_, probe)| probe.rbl_id != id);
        Ok(())
    }

    async fn seed_rbls(&self, entries: Vec<NewRbl>, now: Timestamp) -> Result<u64, StoreError> {
        let mut state = self.enter()?;
        let mut inserted = 0;
        for new in entries {
            if !state.has_zone(&new.definition.zone, None) {
                let rbl = build_rbl(new, now);
                state.rbls.insert(rbl.id, rbl);
                inserted += 1;
            }
        }
        Ok(inserted)
    }

    async fn set_rbl_health(&self, update: RblHealthUpdate) -> Result<RblHealthStatus, StoreError> {
        let mut state = self.enter()?;
        let rbl = state
            .rbls
            .get_mut(&update.rbl_id)
            .ok_or_else(|| StoreError::not_found("rbl", update.rbl_id))?;
        let previous = rbl.health;
        rbl.health = update.status;
        rbl.health_reason = update.reason;
        rbl.health_checked_at = Some(update.checked_at);
        Ok(previous)
    }

    async fn record_probes(&self, probes: Vec<ProbeRecord>) -> Result<(), StoreError> {
        let mut state = self.enter()?;
        for probe in probes {
            if state.rbls.contains_key(&probe.rbl_id) {
                state.seq += 1;
                let seq = state.seq;
                state.probes.push((seq, probe));
            }
        }
        Ok(())
    }

    async fn list_probes(
        &self,
        rbl_id: RblId,
        page: &PageRequest,
    ) -> Result<Page<ProbeRecord>, StoreError> {
        let state = self.enter()?;
        let rows = state
            .probes
            .iter()
            .filter(|(_, probe)| probe.rbl_id == rbl_id)
            .map(|(seq, probe)| (Reverse((probe.at, *seq)), probe.clone()))
            .collect();
        paginate(rows, page)
    }
}

impl ChannelRepo for MemoryStore {
    async fn list_channels(&self, enabled: Option<bool>) -> Result<Vec<Channel>, StoreError> {
        let state = self.enter()?;
        Ok(state
            .channels
            .values()
            .filter(|channel| enabled.is_none_or(|enabled| channel.enabled == enabled))
            .cloned()
            .collect())
    }

    async fn get_channel(&self, id: ChannelId) -> Result<Channel, StoreError> {
        let state = self.enter()?;
        state
            .channels
            .get(&id)
            .cloned()
            .ok_or_else(|| StoreError::not_found("channel", id))
    }

    async fn create_channel(&self, new: NewChannel, now: Timestamp) -> Result<Channel, StoreError> {
        let mut state = self.enter()?;
        if state.channels.contains_key(&new.id) {
            return Err(StoreError::Conflict(format!(
                "channel {} already exists",
                new.id
            )));
        }
        let channel = Channel {
            id: new.id,
            name: new.name,
            config: new.config,
            secret: new.secret,
            filter: new.filter,
            digest: new.digest,
            enabled: new.enabled,
            created_at: now,
            updated_at: now,
        };
        state.channels.insert(channel.id, channel.clone());
        Ok(channel)
    }

    async fn update_channel(
        &self,
        id: ChannelId,
        patch: ChannelPatch,
        now: Timestamp,
    ) -> Result<Channel, StoreError> {
        let mut state = self.enter()?;
        let channel = state
            .channels
            .get_mut(&id)
            .ok_or_else(|| StoreError::not_found("channel", id))?;
        if let Some(config) = &patch.config
            && config.kind() != channel.config.kind()
        {
            return Err(StoreError::Conflict(
                "the kind of a channel cannot change".to_owned(),
            ));
        }
        if let Some(name) = patch.name {
            channel.name = name;
        }
        if let Some(config) = patch.config {
            channel.config = config;
        }
        if let Some(secret) = patch.secret {
            channel.secret = secret;
        }
        if let Some(filter) = patch.filter {
            channel.filter = filter;
        }
        if let Some(digest) = patch.digest {
            channel.digest = digest;
        }
        if let Some(enabled) = patch.enabled {
            channel.enabled = enabled;
        }
        channel.updated_at = now;
        Ok(channel.clone())
    }

    async fn delete_channel(&self, id: ChannelId) -> Result<(), StoreError> {
        let mut state = self.enter()?;
        let state = &mut *state;
        if state.channels.remove(&id).is_none() {
            return Err(StoreError::not_found("channel", id));
        }
        state.notifications.retain(|_, row| row.channel_id != id);
        let notifications = &state.notifications;
        state
            .attempts
            .retain(|attempt| notifications.contains_key(&attempt.notification_id));
        Ok(())
    }
}

impl KeyRepo for MemoryStore {
    async fn create_api_key(&self, new: NewApiKey, now: Timestamp) -> Result<ApiKey, StoreError> {
        let mut state = self.enter()?;
        if state.keys.values().any(|key| key.key_id == new.key_id) {
            return Err(StoreError::Conflict(format!(
                "API key {} already exists",
                new.key_id
            )));
        }
        let key = ApiKey {
            id: ApiKeyId::generate(),
            key_id: new.key_id,
            hash: new.hash,
            pepper_id: new.pepper_id,
            scopes: new.scopes,
            name: new.name,
            expires_at: new.expires_at,
            revoked_at: None,
            last_used_at: None,
            created_at: now,
        };
        state.keys.insert(key.id, key.clone());
        Ok(key)
    }

    async fn find_api_key(&self, key_id: &str) -> Result<Option<ApiKey>, StoreError> {
        let state = self.enter()?;
        Ok(state
            .keys
            .values()
            .find(|key| key.key_id == key_id)
            .cloned())
    }

    async fn list_api_keys(&self, page: &PageRequest) -> Result<Page<ApiKey>, StoreError> {
        let state = self.enter()?;
        paginate(
            state
                .keys
                .values()
                .map(|key| (key.id, key.clone()))
                .collect(),
            page,
        )
    }

    async fn get_api_key(&self, id: ApiKeyId) -> Result<ApiKey, StoreError> {
        let state = self.enter()?;
        state
            .keys
            .get(&id)
            .cloned()
            .ok_or_else(|| StoreError::not_found("api key", id))
    }

    async fn update_api_key(&self, id: ApiKeyId, patch: ApiKeyPatch) -> Result<ApiKey, StoreError> {
        let mut state = self.enter()?;
        let key = state
            .keys
            .get_mut(&id)
            .ok_or_else(|| StoreError::not_found("api key", id))?;
        if let Some(name) = patch.name {
            key.name = name;
        }
        if let Some(scopes) = patch.scopes {
            key.scopes = scopes;
        }
        if let Some(expires_at) = patch.expires_at {
            key.expires_at = expires_at;
        }
        Ok(key.clone())
    }

    async fn revoke_api_key(&self, id: ApiKeyId, now: Timestamp) -> Result<ApiKey, StoreError> {
        let mut state = self.enter()?;
        let key = state
            .keys
            .get_mut(&id)
            .ok_or_else(|| StoreError::not_found("api key", id))?;
        key.revoked_at.get_or_insert(now);
        Ok(key.clone())
    }

    async fn touch_api_keys(&self, uses: &[(ApiKeyId, Timestamp)]) -> Result<(), StoreError> {
        let mut state = self.enter()?;
        for (id, used_at) in uses {
            if let Some(key) = state.keys.get_mut(id)
                && key.last_used_at.is_none_or(|last| last < *used_at)
            {
                key.last_used_at = Some(*used_at);
            }
        }
        Ok(())
    }
}

fn audit_matches(entry: &AuditEntry, filter: &AuditFilter) -> bool {
    filter
        .actor_key_id
        .is_none_or(|actor| entry.actor_key_id == Some(actor))
        && filter
            .resource
            .as_ref()
            .is_none_or(|resource| entry.resource == *resource)
        && filter
            .resource_id
            .as_ref()
            .is_none_or(|id| entry.resource_id.as_ref() == Some(id))
        && filter.since.is_none_or(|since| entry.at >= since)
        && filter.until.is_none_or(|until| entry.at < until)
}

impl AuditRepo for MemoryStore {
    async fn append_audit(
        &self,
        entry: NewAuditEntry,
        now: Timestamp,
    ) -> Result<AuditEntry, StoreError> {
        let mut state = self.enter()?;
        let entry = AuditEntry {
            id: AuditId::generate(),
            actor_key_id: entry.actor_key_id,
            action: entry.action,
            resource: entry.resource,
            resource_id: entry.resource_id,
            diff: entry.diff,
            at: now,
        };
        state.audit.insert(entry.id, entry.clone());
        Ok(entry)
    }

    async fn list_audit(
        &self,
        filter: &AuditFilter,
        page: &PageRequest,
    ) -> Result<Page<AuditEntry>, StoreError> {
        let state = self.enter()?;
        let rows = state
            .audit
            .values()
            .filter(|entry| audit_matches(entry, filter))
            .map(|entry| (Reverse((entry.at, entry.id)), entry.clone()))
            .collect();
        paginate(rows, page)
    }
}
