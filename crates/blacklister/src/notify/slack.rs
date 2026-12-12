//! Slack incoming webhooks with Block Kit messages.
//!
//! The webhook URL is the channel secret: it is never logged, and errors name only the host.
//! Slack answers 200 on success, 429 with `Retry-After` when rate limited, 5xx on outages
//! (all retryable) and 4xx such as `invalid_payload`, `no_service` or `channel_is_archived`
//! when the hook or the message is broken (permanent).

use std::sync::Arc;

use blacklister_core::{
    ports::DeliveryOutcome,
    storage::{Channel, Notification},
};
use reqwest::header::HeaderMap;

use super::{OutboundHttp, PlainSecret, Templates};

/// Delivers notifications to Slack incoming webhooks.
#[derive(Debug, Clone)]
pub(crate) struct SlackSender {
    http: Arc<OutboundHttp>,
    templates: Arc<Templates>,
}

impl SlackSender {
    /// Creates the sender.
    pub(crate) fn new(http: Arc<OutboundHttp>, templates: Arc<Templates>) -> Self {
        Self { http, templates }
    }

    /// Renders the Block Kit message and performs one delivery attempt to the webhook URL.
    ///
    /// Slack hooks are public endpoints; the operator allowlist still applies so that a
    /// relay on an internal network can be used.
    pub(crate) async fn send(
        &self,
        channel: &Channel,
        webhook_url: &PlainSecret,
        notification: &Notification,
    ) -> DeliveryOutcome {
        let message = match self.templates.render_slack(channel, notification) {
            Ok(message) => message,
            Err(error) => return DeliveryOutcome::permanent(error.to_string()),
        };
        let body = match serde_json::to_vec(&message) {
            Ok(body) => body,
            Err(error) => {
                return DeliveryOutcome::permanent(format!("cannot serialize message: {error}"));
            }
        };
        self.http
            .post_json(webhook_url.expose(), true, HeaderMap::new(), body)
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, time::Duration};

    use blacklister_core::storage::ChannelConfig;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    use super::*;
    use crate::notify::fixtures;

    fn sender() -> SlackSender {
        let http = OutboundHttp::with_fixed_dns(&fixtures::loopback_http_config(), HashMap::new())
            .unwrap();
        SlackSender::new(Arc::new(http), Arc::new(Templates::builtin().unwrap()))
    }

    async fn send_to(server: &MockServer, route: &str) -> DeliveryOutcome {
        let url = PlainSecret::new(format!("{}{route}", server.uri()));
        sender()
            .send(
                &fixtures::channel(ChannelConfig::Slack {}),
                &url,
                &fixtures::notification(fixtures::digest_data()),
            )
            .await
    }

    #[tokio::test]
    async fn posts_block_kit_json() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/services/T0/B0/secret"))
            .and(header("content-type", "application/json"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .expect(1)
            .mount(&server)
            .await;
        let outcome = send_to(&server, "/services/T0/B0/secret").await;
        assert_eq!(
            outcome,
            DeliveryOutcome::Delivered {
                http_status: Some(200)
            }
        );
        let request = &server.received_requests().await.unwrap()[0];
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        assert!(body["text"].as_str().unwrap().contains("2 new listings"));
        let blocks = body["blocks"].as_array().unwrap();
        assert_eq!(blocks[0]["type"], "header");
        let text = body.to_string();
        for rbl in ["Spamhaus ZEN", "SpamCop", "Custom list"] {
            assert!(text.contains(rbl), "{rbl} missing");
        }
    }

    #[tokio::test]
    async fn status_mapping() {
        let server = MockServer::start().await;
        Mock::given(path("/limited"))
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "12"))
            .mount(&server)
            .await;
        Mock::given(path("/down"))
            .respond_with(ResponseTemplate::new(502))
            .mount(&server)
            .await;
        Mock::given(path("/archived"))
            .respond_with(ResponseTemplate::new(410).set_body_string("channel_is_archived"))
            .mount(&server)
            .await;
        Mock::given(path("/invalid"))
            .respond_with(ResponseTemplate::new(400).set_body_string("invalid_payload"))
            .mount(&server)
            .await;

        assert_eq!(
            send_to(&server, "/limited").await,
            DeliveryOutcome::Retryable {
                error: "HTTP 429 Too Many Requests".into(),
                http_status: Some(429),
                retry_after: Some(Duration::from_secs(12)),
            }
        );
        assert_eq!(
            send_to(&server, "/down").await,
            DeliveryOutcome::Retryable {
                error: "HTTP 502 Bad Gateway".into(),
                http_status: Some(502),
                retry_after: None,
            }
        );
        assert_eq!(
            send_to(&server, "/archived").await,
            DeliveryOutcome::Permanent {
                error: "HTTP 410 Gone: channel_is_archived".into(),
                http_status: Some(410),
            }
        );
        assert_eq!(
            send_to(&server, "/invalid").await,
            DeliveryOutcome::Permanent {
                error: "HTTP 400 Bad Request: invalid_payload".into(),
                http_status: Some(400),
            }
        );
    }

    #[tokio::test]
    async fn plain_http_to_public_hosts_is_refused_without_leaking_the_url() {
        let outcome = sender()
            .send(
                &fixtures::channel(ChannelConfig::Slack {}),
                &PlainSecret::new("http://hooks.slack.com/services/T0/B0/secret"),
                &fixtures::notification(fixtures::test_data()),
            )
            .await;
        let error = outcome.error().unwrap().to_owned();
        assert!(matches!(outcome, DeliveryOutcome::Permanent { .. }));
        assert!(!error.contains("secret"), "{error}");
    }
}
