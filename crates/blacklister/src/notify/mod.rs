//! Notification senders: the implementation of [`blacklister_core::ports::Notifier`] for
//! email (lettre), Slack (Block Kit) and Standard Webhooks (signed with `hmac` + `sha2`),
//! minijinja templates, and the outbound SSRF guard built on `domain::is_global`.
