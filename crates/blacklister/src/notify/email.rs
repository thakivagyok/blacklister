//! Email over SMTP with lettre (tokio, rustls, pooled connections).
//!
//! The relay is deployment configuration ([`SmtpConfig`]); a channel only names recipients.
//! Every attempt sends one `multipart/alternative` message (plain text + HTML) and checks the
//! SMTP reply explicitly: a 2xx/3xx sequence is delivered, a 4xx reply, connection error or
//! timeout is retryable, a 5xx reply is permanent.

use std::{sync::Arc, time::Duration};

use blacklister_core::{
    ports::DeliveryOutcome,
    storage::{Channel, Notification},
};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, MultiPart},
    transport::smtp::{
        PoolConfig,
        authentication::Credentials,
        client::{Tls, TlsParameters},
    },
};

use super::{PlainSecret, Templates, http::error_chain};

/// Default bound of one SMTP attempt (connect, TLS, auth and transaction), below the
/// dispatcher's 5 s shutdown budget.
pub(crate) const DEFAULT_SMTP_TIMEOUT: Duration = Duration::from_secs(4);
/// Default maximum number of pooled SMTP connections.
pub(crate) const DEFAULT_POOL_SIZE: u32 = 4;

/// Transport security of the SMTP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SmtpTls {
    /// Plaintext. Only for a trusted relay on the local network.
    None,
    /// Plaintext connection upgraded with `STARTTLS`; the upgrade is required.
    StartTls,
    /// TLS from the first byte (implicit TLS, "SMTPS").
    #[default]
    Tls,
}

impl SmtpTls {
    /// The conventional port: 25, 587 or 465.
    pub(crate) const fn default_port(self) -> u16 {
        match self {
            Self::None => 25,
            Self::StartTls => 587,
            Self::Tls => 465,
        }
    }
}

/// SMTP credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SmtpAuth {
    /// User name.
    pub(crate) username: String,
    /// Password.
    pub(crate) password: PlainSecret,
}

/// The SMTP relay used for every email channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SmtpConfig {
    /// Relay host name; also the TLS server name.
    pub(crate) host: String,
    /// Port; `None` uses [`SmtpTls::default_port`].
    pub(crate) port: Option<u16>,
    /// Transport security.
    pub(crate) tls: SmtpTls,
    /// Optional credentials.
    pub(crate) auth: Option<SmtpAuth>,
    /// Sender mailbox, e.g. `blacklister <alerts@example.com>`. Required: there is no default.
    pub(crate) from: String,
    /// Bound of one attempt; also the per-command timeout.
    pub(crate) timeout: Duration,
    /// Maximum number of pooled connections.
    pub(crate) pool_size: u32,
}

impl SmtpConfig {
    /// A configuration with default port, timeout and pool size.
    pub(crate) fn new(host: impl Into<String>, tls: SmtpTls, from: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port: None,
            tls,
            auth: None,
            from: from.into(),
            timeout: DEFAULT_SMTP_TIMEOUT,
            pool_size: DEFAULT_POOL_SIZE,
        }
    }
}

/// Invalid SMTP settings, reported at startup.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SmtpConfigError {
    /// The sender is not a valid mailbox.
    #[error("invalid SMTP sender `{from}`: {reason}")]
    From {
        /// The configured value.
        from: String,
        /// Parser message.
        reason: String,
    },
    /// The TLS parameters could not be built.
    #[error("invalid SMTP TLS settings: {0}")]
    Tls(#[source] lettre::transport::smtp::Error),
}

/// Sends notification emails through one pooled SMTP transport.
#[derive(Clone)]
pub(crate) struct EmailSender {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    timeout: Duration,
    templates: Arc<Templates>,
}

impl std::fmt::Debug for EmailSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailSender")
            .field("from", &self.from)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl EmailSender {
    /// Builds the pooled transport. Connections are opened lazily on the first send.
    ///
    /// Must be called inside a tokio runtime: lettre spawns the pool's idle-connection
    /// cleanup task, which ends when the transport is dropped.
    pub(crate) fn new(
        config: &SmtpConfig,
        templates: Arc<Templates>,
    ) -> Result<Self, SmtpConfigError> {
        let from: Mailbox =
            config
                .from
                .parse()
                .map_err(
                    |error: lettre::address::AddressError| SmtpConfigError::From {
                        from: config.from.clone(),
                        reason: error.to_string(),
                    },
                )?;
        let tls = match config.tls {
            SmtpTls::None => Tls::None,
            SmtpTls::StartTls => Tls::Required(
                TlsParameters::new(config.host.clone()).map_err(SmtpConfigError::Tls)?,
            ),
            SmtpTls::Tls => {
                Tls::Wrapper(TlsParameters::new(config.host.clone()).map_err(SmtpConfigError::Tls)?)
            }
        };
        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&config.host)
            .port(config.port.unwrap_or_else(|| config.tls.default_port()))
            .tls(tls)
            .timeout(Some(config.timeout))
            .pool_config(
                PoolConfig::new()
                    .max_size(config.pool_size.max(1))
                    .idle_timeout(Duration::from_secs(60)),
            );
        if let Some(auth) = &config.auth {
            builder = builder.credentials(Credentials::new(
                auth.username.clone(),
                auth.password.expose().to_owned(),
            ));
        }
        Ok(Self {
            transport: builder.build(),
            from,
            timeout: config.timeout,
            templates,
        })
    }

    /// Renders and sends one email to the channel's recipients.
    pub(crate) async fn send(
        &self,
        channel: &Channel,
        to: &[String],
        subject_prefix: Option<&str>,
        notification: &Notification,
    ) -> DeliveryOutcome {
        let message = match self.build_message(channel, to, subject_prefix, notification) {
            Ok(message) => message,
            Err(outcome) => return outcome,
        };
        match tokio::time::timeout(self.timeout, self.transport.send(message)).await {
            Ok(Ok(_response)) => DeliveryOutcome::delivered(),
            Ok(Err(error)) => outcome_from_smtp_error(&error),
            Err(_elapsed) => DeliveryOutcome::retryable(format!(
                "SMTP delivery timed out after {} ms",
                self.timeout.as_millis()
            )),
        }
    }

    fn build_message(
        &self,
        channel: &Channel,
        to: &[String],
        subject_prefix: Option<&str>,
        notification: &Notification,
    ) -> Result<Message, DeliveryOutcome> {
        if to.is_empty() {
            return Err(DeliveryOutcome::permanent(
                "email channel has no recipients",
            ));
        }
        let rendered = self
            .templates
            .render_email(channel, subject_prefix, notification)
            .map_err(|error| DeliveryOutcome::permanent(error.to_string()))?;
        let mut builder = Message::builder()
            .from(self.from.clone())
            .subject(rendered.subject)
            // Stable across retries, so receivers can recognise duplicates.
            .message_id(Some(format!("<{}@blacklister>", notification.id)));
        for recipient in to {
            let mailbox: Mailbox = recipient.parse().map_err(|error| {
                DeliveryOutcome::permanent(format!("invalid recipient `{recipient}`: {error}"))
            })?;
            builder = builder.to(mailbox);
        }
        builder
            .multipart(MultiPart::alternative_plain_html(
                rendered.text,
                rendered.html,
            ))
            .map_err(|error| DeliveryOutcome::permanent(format!("cannot build email: {error}")))
    }
}

/// 5xx replies and client-side errors are permanent; 4xx replies, timeouts, connection, TLS
/// and protocol errors are retryable.
fn outcome_from_smtp_error(error: &lettre::transport::smtp::Error) -> DeliveryOutcome {
    let message = format!("SMTP: {}", error_chain(error));
    if error.is_permanent() || error.is_client() {
        DeliveryOutcome::permanent(message)
    } else {
        DeliveryOutcome::retryable(message)
    }
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, sync::Mutex};

    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::{TcpListener, TcpStream},
    };

    use super::*;
    use crate::notify::fixtures;

    /// A minimal SMTP server: answers every command, records each message, and replies to
    /// `RCPT TO` with a configurable line.
    struct SmtpSink {
        addr: SocketAddr,
        messages: Arc<Mutex<Vec<String>>>,
    }

    impl SmtpSink {
        async fn start(rcpt_reply: &'static str) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let messages = Arc::new(Mutex::new(Vec::new()));
            let recorded = Arc::clone(&messages);
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(serve(stream, rcpt_reply, Arc::clone(&recorded)));
                }
            });
            Self { addr, messages }
        }

        fn config(&self) -> SmtpConfig {
            SmtpConfig {
                port: Some(self.addr.port()),
                auth: None,
                ..SmtpConfig::new(
                    "127.0.0.1",
                    SmtpTls::None,
                    "blacklister <alerts@example.net>",
                )
            }
        }
    }

    async fn serve(stream: TcpStream, rcpt_reply: &str, messages: Arc<Mutex<Vec<String>>>) {
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        writer.write_all(b"220 sink ESMTP\r\n").await.unwrap();
        while let Ok(Some(line)) = lines.next_line().await {
            let command = line.to_ascii_uppercase();
            let reply = if command.starts_with("EHLO") {
                "250-sink\r\n250 8BITMIME\r\n".to_owned()
            } else if command.starts_with("RCPT TO") {
                format!("{rcpt_reply}\r\n")
            } else if command == "DATA" {
                writer.write_all(b"354 go ahead\r\n").await.unwrap();
                let mut data = Vec::new();
                while let Ok(Some(line)) = lines.next_line().await {
                    if line == "." {
                        break;
                    }
                    data.push(line);
                }
                messages.lock().unwrap().push(data.join("\n"));
                "250 2.0.0 queued\r\n".to_owned()
            } else if command == "QUIT" {
                writer.write_all(b"221 bye\r\n").await.unwrap();
                break;
            } else {
                "250 2.0.0 ok\r\n".to_owned()
            };
            if writer.write_all(reply.as_bytes()).await.is_err() {
                break;
            }
        }
    }

    fn sender(config: &SmtpConfig) -> EmailSender {
        EmailSender::new(config, Arc::new(Templates::builtin().unwrap())).unwrap()
    }

    async fn send(sender: &EmailSender, to: &[&str]) -> DeliveryOutcome {
        let to: Vec<String> = to.iter().map(|&s| s.to_owned()).collect();
        sender
            .send(
                &fixtures::channel(fixtures::email_config()),
                &to,
                Some("[prod]"),
                &fixtures::notification(fixtures::digest_data()),
            )
            .await
    }

    #[tokio::test]
    async fn delivers_multipart_text_and_html() {
        let sink = SmtpSink::start("250 2.1.5 ok").await;
        let sender = sender(&sink.config());
        let outcome = send(&sender, &["ops@example.net", "Oncall <oncall@example.net>"]).await;
        assert_eq!(outcome, DeliveryOutcome::delivered());

        let message = sink.messages.lock().unwrap()[0].clone();
        assert!(message.contains("From: blacklister <alerts@example.net>"));
        assert!(message.contains("To: ops@example.net, Oncall <oncall@example.net>"));
        assert!(message.contains("Subject: [prod] blacklister: 2 new listings, 1 cleared"));
        assert!(message.contains("Message-ID: <01900000-0000-7000-8000-00000000002a@blacklister>"));
        assert!(message.contains("Content-Type: multipart/alternative"));
        assert!(message.contains("Content-Type: text/plain; charset=utf-8"));
        assert!(message.contains("Content-Type: text/html; charset=utf-8"));
        assert!(message.contains("[LISTED]  198.41.0.4 on Spamhaus ZEN (zen.spamhaus.org)"));
        assert!(
            message.contains("<h1 style=3D\"font-size:20px;margin:0 0 8px\">Scan digest</h1>")
                || message.contains("<h1 style=\"font-size:20px;margin:0 0 8px\">Scan digest</h1>")
        );

        // The pooled connection is reused for the next message.
        let outcome = send(&sender, &["ops@example.net"]).await;
        assert_eq!(outcome, DeliveryOutcome::delivered());
        assert_eq!(sink.messages.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn transient_replies_are_retryable() {
        let sink = SmtpSink::start("451 4.3.0 mailbox temporarily unavailable").await;
        let outcome = send(&sender(&sink.config()), &["ops@example.net"]).await;
        match outcome {
            DeliveryOutcome::Retryable { error, .. } => {
                assert!(error.contains("mailbox temporarily unavailable"), "{error}");
            }
            other => panic!("expected retryable, got {other:?}"),
        }
        assert!(sink.messages.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn permanent_replies_are_permanent() {
        let sink = SmtpSink::start("550 5.1.1 user unknown").await;
        let outcome = send(&sender(&sink.config()), &["nobody@example.net"]).await;
        match outcome {
            DeliveryOutcome::Permanent { error, .. } => {
                assert!(error.contains("user unknown"), "{error}");
            }
            other => panic!("expected permanent, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn connection_failures_are_retryable() {
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let config = SmtpConfig {
            port: Some(port),
            ..SmtpConfig::new("127.0.0.1", SmtpTls::None, "alerts@example.net")
        };
        let outcome = send(&sender(&config), &["ops@example.net"]).await;
        assert!(
            matches!(outcome, DeliveryOutcome::Retryable { .. }),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn invalid_recipients_are_permanent() {
        let sink = SmtpSink::start("250 ok").await;
        let sender = sender(&sink.config());
        assert!(matches!(
            send(&sender, &["not an address"]).await,
            DeliveryOutcome::Permanent { .. }
        ));
        assert_eq!(
            send(&sender, &[]).await,
            DeliveryOutcome::permanent("email channel has no recipients")
        );
        assert!(sink.messages.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn invalid_sender_is_a_config_error() {
        let config = SmtpConfig::new("smtp.example.net", SmtpTls::Tls, "not a mailbox");
        let error = EmailSender::new(&config, Arc::new(Templates::builtin().unwrap())).unwrap_err();
        assert!(matches!(error, SmtpConfigError::From { .. }));
        let config = SmtpConfig::new("smtp.example.net", SmtpTls::StartTls, "a@example.net");
        EmailSender::new(&config, Arc::new(Templates::builtin().unwrap())).unwrap();
        assert_eq!(SmtpTls::StartTls.default_port(), 587);
    }
}
