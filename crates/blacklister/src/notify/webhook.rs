//! Generic webhooks following the Standard Webhooks specification.
//!
//! - Body: the notification envelope `{"type", "timestamp", "data"}`.
//! - `webhook-id`: the notification id, stable across retries, so receivers can deduplicate.
//! - `webhook-timestamp`: Unix seconds of *this* attempt, so retries are not rejected by the
//!   receiver's replay window.
//! - `webhook-signature`: `v1,<base64 HMAC-SHA256(key, "{id}.{timestamp}.{body}")>`, one per
//!   configured secret, space-separated (secret rotation).
//!
//! Signing is implemented here with `hmac` + `sha2`; the `standardwebhooks` crate verifies
//! interoperability in the tests.

use std::sync::Arc;

use base64::{Engine, engine::general_purpose::STANDARD};
use blacklister_core::{
    ports::{Clock, DeliveryOutcome},
    storage::Notification,
};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use sha2::Sha256;

use super::{OutboundHttp, PlainSecret};

/// Prefix of Standard Webhooks symmetric secrets.
const SECRET_PREFIX: &str = "whsec_";
/// Random bytes in a generated secret (the specification asks for 24 to 64).
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "used by `generate_secret`, see there")
)]
const GENERATED_SECRET_BYTES: usize = 32;

const WEBHOOK_ID: HeaderName = HeaderName::from_static("webhook-id");
const WEBHOOK_TIMESTAMP: HeaderName = HeaderName::from_static("webhook-timestamp");
const WEBHOOK_SIGNATURE: HeaderName = HeaderName::from_static("webhook-signature");

/// Generates a new signing secret: `whsec_` followed by 32 random bytes in base64.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "called by the channel endpoints of the HTTP API (`crate::api`), merged \
                  separately"
    )
)]
pub(crate) fn generate_secret() -> String {
    let mut key = [0_u8; GENERATED_SECRET_BYTES];
    rand::fill(&mut key[..]);
    format!("{SECRET_PREFIX}{}", STANDARD.encode(key))
}

/// The secret of a webhook channel is not a valid list of signing secrets.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum InvalidWebhookSecret {
    /// No secret at all.
    #[error("webhook secret is empty")]
    Empty,
    /// The `n`-th (1-based) secret is not valid base64 or decodes to nothing.
    #[error("webhook secret #{0} is not valid base64 (expected `whsec_<base64>`)")]
    Encoding(usize),
}

/// The decoded HMAC keys of a webhook channel, newest first.
///
/// The channel secret is one or more space-separated `whsec_<base64>` values (the prefix is
/// optional). During rotation the channel holds both the new and the old secret and every
/// request carries a signature for each, so the receiver can switch at its own pace.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct WebhookSecrets(Vec<Vec<u8>>);

impl std::fmt::Debug for WebhookSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WebhookSecrets({} keys)", self.0.len())
    }
}

impl WebhookSecrets {
    /// Parses and decodes a channel secret.
    pub(crate) fn parse(secret: &str) -> Result<Self, InvalidWebhookSecret> {
        let keys = secret
            .split_ascii_whitespace()
            .enumerate()
            .map(|(index, part)| {
                let encoded = part.strip_prefix(SECRET_PREFIX).unwrap_or(part);
                match STANDARD.decode(encoded) {
                    Ok(key) if !key.is_empty() => Ok(key),
                    _ => Err(InvalidWebhookSecret::Encoding(index + 1)),
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        if keys.is_empty() {
            return Err(InvalidWebhookSecret::Empty);
        }
        Ok(Self(keys))
    }

    /// The `webhook-signature` header value for one attempt.
    pub(crate) fn sign(&self, msg_id: &str, timestamp: i64, body: &[u8]) -> String {
        self.0
            .iter()
            // HMAC accepts keys of any length, so `new_from_slice` never fails here.
            .filter_map(|key| <Hmac<Sha256> as KeyInit>::new_from_slice(key).ok())
            .map(|mut mac| {
                mac.update(msg_id.as_bytes());
                mac.update(b".");
                mac.update(timestamp.to_string().as_bytes());
                mac.update(b".");
                mac.update(body);
                format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Delivers notifications to generic webhook endpoints.
#[derive(Clone)]
pub(crate) struct WebhookSender {
    http: Arc<OutboundHttp>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for WebhookSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookSender").finish_non_exhaustive()
    }
}

impl WebhookSender {
    /// Creates the sender. `clock` provides `webhook-timestamp`.
    pub(crate) fn new(http: Arc<OutboundHttp>, clock: Arc<dyn Clock>) -> Self {
        Self { http, clock }
    }

    /// Performs one signed delivery attempt.
    ///
    /// `allow_internal` lets the endpoint use the operator allowlist (internal receivers).
    pub(crate) async fn send(
        &self,
        url: &str,
        allow_internal: bool,
        secret: &PlainSecret,
        notification: &Notification,
    ) -> DeliveryOutcome {
        let secrets = match WebhookSecrets::parse(secret.expose()) {
            Ok(secrets) => secrets,
            Err(error) => return DeliveryOutcome::permanent(error.to_string()),
        };
        let body = match serde_json::to_vec(&notification.payload) {
            Ok(body) => body,
            Err(error) => {
                return DeliveryOutcome::permanent(format!("cannot serialize payload: {error}"));
            }
        };
        let msg_id = notification.id.to_string();
        let timestamp = self.clock.now().as_second();
        let signature = secrets.sign(&msg_id, timestamp, &body);
        let headers = match signed_headers(&msg_id, timestamp, &signature) {
            Ok(headers) => headers,
            Err(error) => {
                return DeliveryOutcome::permanent(format!("invalid header value: {error}"));
            }
        };
        self.http
            .post_json(url, allow_internal, headers, body)
            .await
    }
}

fn signed_headers(
    msg_id: &str,
    timestamp: i64,
    signature: &str,
) -> Result<HeaderMap, reqwest::header::InvalidHeaderValue> {
    let mut headers = HeaderMap::new();
    headers.insert(WEBHOOK_ID, HeaderValue::from_str(msg_id)?);
    headers.insert(WEBHOOK_TIMESTAMP, HeaderValue::from(timestamp));
    headers.insert(WEBHOOK_SIGNATURE, HeaderValue::from_str(signature)?);
    Ok(headers)
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::atomic::{AtomicI64, Ordering},
    };

    use blacklister_core::ports::DeliveryOutcome;
    use jiff::Timestamp;
    use standardwebhooks::Webhook;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    use super::*;
    use crate::notify::fixtures;

    /// Example secret of the Standard Webhooks specification.
    const SPEC_SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";

    #[derive(Debug)]
    struct StepClock(AtomicI64);

    impl Clock for StepClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_second(self.0.load(Ordering::SeqCst)).unwrap()
        }
    }

    fn sender(clock: Arc<dyn Clock>) -> WebhookSender {
        let http = OutboundHttp::with_fixed_dns(&fixtures::loopback_http_config(), HashMap::new())
            .unwrap();
        WebhookSender::new(Arc::new(http), clock)
    }

    #[test]
    fn signature_matches_the_reference_implementation() {
        let (id, ts, body) = (
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            1_614_265_330,
            br#"{"test": 2432232314}"#,
        );
        let ours = WebhookSecrets::parse(SPEC_SECRET)
            .unwrap()
            .sign(id, ts, body);
        let reference = Webhook::new(SPEC_SECRET)
            .unwrap()
            .sign(id, ts, body)
            .unwrap();
        assert_eq!(ours, reference);
    }

    #[test]
    fn secrets_parse_rotation_lists_and_reject_garbage() {
        let rotated = format!("{} {SPEC_SECRET}", generate_secret());
        let secrets = WebhookSecrets::parse(&rotated).unwrap();
        assert_eq!(secrets.0.len(), 2);
        assert_eq!(secrets.sign("id", 1, b"x").matches("v1,").count(), 2);
        assert_eq!(
            WebhookSecrets::parse("  "),
            Err(InvalidWebhookSecret::Empty)
        );
        assert_eq!(
            WebhookSecrets::parse(&format!("{SPEC_SECRET} whsec_%%%")),
            Err(InvalidWebhookSecret::Encoding(2))
        );
        assert_eq!(
            WebhookSecrets::parse("whsec_"),
            Err(InvalidWebhookSecret::Encoding(1))
        );
        // Without prefix is accepted too.
        assert!(WebhookSecrets::parse("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").is_ok());
    }

    #[test]
    fn generated_secrets_are_valid_and_distinct() {
        let a = generate_secret();
        let b = generate_secret();
        assert!(a.starts_with("whsec_"));
        assert_ne!(a, b);
        let decoded = STANDARD.decode(&a["whsec_".len()..]).unwrap();
        assert_eq!(decoded.len(), GENERATED_SECRET_BYTES);
        Webhook::new(&a).unwrap();
    }

    #[tokio::test]
    async fn retries_are_resigned_with_a_fresh_timestamp_and_verify() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .and(header("content-type", "application/json"))
            .respond_with(ResponseTemplate::new(503).insert_header("retry-after", "30"))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let start = Timestamp::now().as_second();
        let clock = Arc::new(StepClock(AtomicI64::new(start)));
        let sender = sender(Arc::clone(&clock) as Arc<dyn Clock>);
        let secret = PlainSecret::new(format!("{} {SPEC_SECRET}", generate_secret()));
        let notification = fixtures::notification(fixtures::listed_data());
        let url = format!("{}/hook", server.uri());

        let first = sender.send(&url, true, &secret, &notification).await;
        assert_eq!(
            first,
            DeliveryOutcome::Retryable {
                error: "HTTP 503 Service Unavailable".into(),
                http_status: Some(503),
                retry_after: Some(std::time::Duration::from_secs(30)),
            }
        );
        clock.0.store(start + 61, Ordering::SeqCst);
        let second = sender.send(&url, true, &secret, &notification).await;
        assert_eq!(
            second,
            DeliveryOutcome::Delivered {
                http_status: Some(200)
            }
        );

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        let verifier = Webhook::new(SPEC_SECRET).unwrap();
        let mut timestamps = Vec::new();
        for request in &requests {
            // The old (second) secret verifies every attempt during rotation.
            verifier.verify(&request.body, &request.headers).unwrap();
            assert_eq!(
                request.headers["webhook-id"],
                notification.id.to_string().as_str()
            );
            timestamps.push(
                request.headers["webhook-timestamp"]
                    .to_str()
                    .unwrap()
                    .parse::<i64>()
                    .unwrap(),
            );
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["type"], "listing.listed");
            assert!(body["timestamp"].is_string() && body["data"].is_object());
        }
        assert_eq!(timestamps, [start, start + 61]);
        assert_ne!(
            requests[0].headers["webhook-signature"],
            requests[1].headers["webhook-signature"]
        );
        // A tampered body does not verify.
        let mut tampered = requests[1].body.clone();
        tampered.push(b' ');
        assert!(verifier.verify(&tampered, &requests[1].headers).is_err());
    }

    #[tokio::test]
    async fn status_mapping() {
        let server = MockServer::start().await;
        for (route, status) in [("/gone", 410), ("/limited", 429), ("/bad", 400)] {
            let mut response = ResponseTemplate::new(status).set_body_string("nope\n");
            if status == 429 {
                response = response.insert_header("retry-after", "7");
            }
            Mock::given(path(route))
                .respond_with(response)
                .mount(&server)
                .await;
        }
        let sender = sender(Arc::new(blacklister_core::ports::SystemClock));
        let secret = PlainSecret::new(SPEC_SECRET);
        let notification = fixtures::notification(fixtures::test_data());
        let send = |route: &'static str| {
            let url = format!("{}{route}", server.uri());
            let sender = sender.clone();
            let secret = secret.clone();
            let notification = notification.clone();
            async move { sender.send(&url, true, &secret, &notification).await }
        };
        assert_eq!(
            send("/gone").await,
            DeliveryOutcome::Permanent {
                error: "HTTP 410 Gone: nope".into(),
                http_status: Some(410)
            }
        );
        assert_eq!(
            send("/limited").await,
            DeliveryOutcome::Retryable {
                error: "HTTP 429 Too Many Requests: nope".into(),
                http_status: Some(429),
                retry_after: Some(std::time::Duration::from_secs(7)),
            }
        );
        assert!(matches!(
            send("/bad").await,
            DeliveryOutcome::Permanent {
                http_status: Some(400),
                ..
            }
        ));
    }

    #[tokio::test]
    async fn invalid_secret_and_internal_url_are_permanent() {
        let sender = sender(Arc::new(blacklister_core::ports::SystemClock));
        let notification = fixtures::notification(fixtures::test_data());
        let outcome = sender
            .send(
                "https://hooks.example.com/x",
                false,
                &PlainSecret::new("whsec_!!"),
                &notification,
            )
            .await;
        assert_eq!(
            outcome,
            DeliveryOutcome::permanent(
                "webhook secret #1 is not valid base64 (expected `whsec_<base64>`)"
            )
        );
        let outcome = sender
            .send(
                "https://127.0.0.1/x",
                false,
                &PlainSecret::new(SPEC_SECRET),
                &notification,
            )
            .await;
        assert!(matches!(outcome, DeliveryOutcome::Permanent { .. }));
    }
}
