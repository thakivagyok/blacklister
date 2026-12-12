//! Notification senders: the implementation of [`blacklister_core::ports::Notifier`] for
//! email (lettre), Slack (Block Kit) and Standard Webhooks (signed with `hmac` + `sha2`),
//! minijinja templates, and the outbound SSRF guard built on `domain::is_global`.
//!
//! [`ChannelNotifier`] is the single entry point. It picks the transport with an exhaustive
//! `match` over [`ChannelConfig`] (enum dispatch, plan section 3.1), obtains the plaintext
//! channel secret through a [`SecretProvider`], renders the payload and performs exactly one
//! delivery attempt whose result is checked explicitly (SMTP reply code, HTTP status).

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the notifier is wired into the outbox dispatcher by the wiring module"
    )
)]

pub(crate) mod email;
pub(crate) mod http;
pub(crate) mod secret;
pub(crate) mod slack;
pub(crate) mod templates;
pub(crate) mod webhook;

#[cfg(test)]
mod fixtures;

use std::sync::Arc;

use blacklister_core::{
    ports::{Clock, DeliveryOutcome, Notifier, SystemClock},
    storage::{Channel, ChannelConfig, Notification},
};

use self::{
    email::{EmailSender, SmtpConfig, SmtpConfigError},
    http::{HttpConfig, OutboundHttp},
    secret::{PlainSecret, SecretProvider},
    slack::SlackSender,
    templates::{TemplateError, Templates},
    webhook::WebhookSender,
};

/// Deployment configuration of the notifier.
#[derive(Debug, Clone, Default)]
pub(crate) struct NotifyConfig {
    /// The SMTP relay used by every email channel. `None`: email channels fail permanently
    /// with a configuration error.
    pub(crate) smtp: Option<SmtpConfig>,
    /// Outbound HTTP settings for Slack and webhook channels.
    pub(crate) http: HttpConfig,
}

/// Error building a [`ChannelNotifier`].
#[derive(Debug, thiserror::Error)]
pub(crate) enum NotifierBuildError {
    /// The SMTP settings are invalid.
    #[error(transparent)]
    Smtp(#[from] SmtpConfigError),
    /// The HTTP client could not be built.
    #[error("cannot build the outbound HTTP client: {0}")]
    Http(#[source] reqwest::Error),
    /// A built-in template does not compile (a bug).
    #[error(transparent)]
    Template(#[from] TemplateError),
}

/// Sends notifications to email, Slack and webhook channels.
///
/// Cheap to share: every transport is pooled internally, so one instance serves the whole
/// dispatcher.
#[derive(Debug)]
pub(crate) struct ChannelNotifier<S> {
    secrets: S,
    email: Option<EmailSender>,
    slack: SlackSender,
    webhook: WebhookSender,
}

impl<S: SecretProvider> ChannelNotifier<S> {
    /// Builds the notifier with the system clock.
    ///
    /// Also makes sure a rustls crypto provider is installed (ring), which reqwest needs with
    /// the `rustls-no-provider` feature.
    pub(crate) fn new(config: NotifyConfig, secrets: S) -> Result<Self, NotifierBuildError> {
        Self::with_clock(config, secrets, Arc::new(SystemClock))
    }

    /// Builds the notifier with an explicit clock for `webhook-timestamp` (tests).
    pub(crate) fn with_clock(
        config: NotifyConfig,
        secrets: S,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, NotifierBuildError> {
        let templates = Arc::new(Templates::builtin()?);
        let http = OutboundHttp::new(&config.http).map_err(NotifierBuildError::Http)?;
        Self::from_parts(config.smtp, http, &templates, secrets, clock).map_err(Into::into)
    }

    /// Assembles the notifier from an already built HTTP client (tests use one with a fixed
    /// DNS table).
    fn from_parts(
        smtp: Option<SmtpConfig>,
        http: OutboundHttp,
        templates: &Arc<Templates>,
        secrets: S,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, SmtpConfigError> {
        let email = smtp
            .map(|smtp| EmailSender::new(&smtp, Arc::clone(templates)))
            .transpose()?;
        let http = Arc::new(http);
        Ok(Self {
            secrets,
            slack: SlackSender::new(Arc::clone(&http), Arc::clone(templates)),
            webhook: WebhookSender::new(http, clock),
            email,
        })
    }

    /// Returns the plaintext secret of the channel, or the permanent failure to report.
    fn secret(&self, channel: &Channel) -> Result<PlainSecret, DeliveryOutcome> {
        match self.secrets.secret(channel) {
            Ok(Some(secret)) => Ok(secret),
            Ok(None) => Err(DeliveryOutcome::permanent(format!(
                "{} channel has no secret configured",
                kind_name(&channel.config)
            ))),
            Err(error) => Err(DeliveryOutcome::permanent(format!(
                "channel secret cannot be decrypted: {error}"
            ))),
        }
    }
}

const fn kind_name(config: &ChannelConfig) -> &'static str {
    match config {
        ChannelConfig::Email { .. } => "email",
        ChannelConfig::Slack {} => "slack",
        ChannelConfig::Webhook { .. } => "webhook",
    }
}

impl<S: SecretProvider> Notifier for ChannelNotifier<S> {
    async fn send(&self, channel: &Channel, notification: &Notification) -> DeliveryOutcome {
        let outcome = match &channel.config {
            ChannelConfig::Email { to, subject_prefix } => match &self.email {
                Some(email) => {
                    email
                        .send(channel, to, subject_prefix.as_deref(), notification)
                        .await
                }
                None => DeliveryOutcome::permanent("email is not configured (no SMTP relay)"),
            },
            ChannelConfig::Slack {} => match self.secret(channel) {
                Ok(url) => self.slack.send(channel, &url, notification).await,
                Err(outcome) => outcome,
            },
            ChannelConfig::Webhook {
                url,
                allow_internal,
            } => match self.secret(channel) {
                Ok(secret) => {
                    self.webhook
                        .send(url, *allow_internal, &secret, notification)
                        .await
                }
                Err(outcome) => outcome,
            },
        };
        tracing::debug!(
            channel_id = %channel.id,
            notification_id = %notification.id,
            kind = kind_name(&channel.config),
            delivered = outcome.is_delivered(),
            http_status = outcome.http_status(),
            error = outcome.error(),
            "delivery attempt finished"
        );
        outcome
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use blacklister_core::ports::DeliveryOutcome;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header_exists, method, path},
    };

    use super::*;
    use crate::notify::{fixtures, secret::SecretError};

    fn notifier(
        secret: Option<&'static str>,
        smtp: Option<SmtpConfig>,
    ) -> ChannelNotifier<impl SecretProvider> {
        let http = OutboundHttp::with_fixed_dns(&fixtures::loopback_http_config(), HashMap::new())
            .unwrap();
        ChannelNotifier::from_parts(
            smtp,
            http,
            &Arc::new(Templates::builtin().unwrap()),
            move |_: &Channel| Ok(secret.map(PlainSecret::new)),
            Arc::new(SystemClock),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn builds_from_deployment_config() {
        let config = NotifyConfig {
            smtp: Some(SmtpConfig::new(
                "smtp.example.net",
                email::SmtpTls::StartTls,
                "blacklister <alerts@example.net>",
            )),
            http: HttpConfig::default(),
        };
        ChannelNotifier::new(config, |_: &Channel| Ok(None)).unwrap();

        let invalid = NotifyConfig {
            smtp: Some(SmtpConfig::new(
                "smtp.example.net",
                email::SmtpTls::Tls,
                "no sender",
            )),
            ..NotifyConfig::default()
        };
        assert!(matches!(
            ChannelNotifier::new(invalid, |_: &Channel| Ok(None)),
            Err(NotifierBuildError::Smtp(_))
        ));
    }

    #[tokio::test]
    async fn dispatches_by_channel_kind() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .and(header_exists("webhook-signature"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let url = format!("{}/hook", server.uri());
        let notifier = notifier(Some("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"), None);
        let channel = fixtures::channel(ChannelConfig::Webhook {
            url,
            allow_internal: true,
        });
        let outcome = notifier
            .send(&channel, &fixtures::notification(fixtures::test_data()))
            .await;
        assert_eq!(
            outcome,
            DeliveryOutcome::Delivered {
                http_status: Some(204)
            }
        );
    }

    #[tokio::test]
    async fn missing_secret_and_smtp_are_permanent() {
        let notifier = notifier(None, None);
        let slack = fixtures::channel(ChannelConfig::Slack {});
        let outcome = notifier
            .send(&slack, &fixtures::notification(fixtures::test_data()))
            .await;
        assert_eq!(
            outcome,
            DeliveryOutcome::permanent("slack channel has no secret configured")
        );

        let email = fixtures::channel(ChannelConfig::Email {
            to: vec!["ops@example.net".into()],
            subject_prefix: None,
        });
        let outcome = notifier
            .send(&email, &fixtures::notification(fixtures::test_data()))
            .await;
        assert!(matches!(outcome, DeliveryOutcome::Permanent { .. }));
    }

    #[tokio::test]
    async fn undecryptable_secret_is_permanent() {
        let http = OutboundHttp::with_fixed_dns(&fixtures::loopback_http_config(), HashMap::new())
            .unwrap();
        let notifier = ChannelNotifier::from_parts(
            None,
            http,
            &Arc::new(Templates::builtin().unwrap()),
            |_: &Channel| Err(SecretError::new("unknown key id k9")),
            Arc::new(SystemClock),
        )
        .unwrap();
        let channel = fixtures::channel(ChannelConfig::Slack {});
        let outcome = notifier
            .send(&channel, &fixtures::notification(fixtures::test_data()))
            .await;
        assert_eq!(
            outcome,
            DeliveryOutcome::permanent("channel secret cannot be decrypted: unknown key id k9")
        );
    }
}
