//! minijinja templates for email and Slack messages.
//!
//! Every value printed by a template is escaped for its output context, chosen by the
//! template name's extension (TXT records and RBL meanings are untrusted input):
//!
//! - `.html`: HTML escaping;
//! - `.json` (Slack): Slack control characters `&`, `<`, `>` become entities (no injected
//!   links or `<!channel>` mentions), then JSON string escaping (no breaking out of the
//!   string). Slack templates emit one Block Kit block per line;
//! - `.txt`: control characters (including newlines) become spaces, so a value cannot forge
//!   extra lines or headers.
//!
//! Rendering is bounded by fuel and a recursion limit, so a future per-channel override
//! cannot loop or allocate without bound. Built-in templates are compiled once at startup;
//! [`compile_check`] validates an override before it is saved.

use std::sync::LazyLock;

use blacklister_core::{
    domain::{ListingChange, NotificationData, ScanDigest, Severity},
    storage::{Channel, Notification},
};
use minijinja::{
    AutoEscape, Environment, Output, State, UndefinedBehavior, escape_formatter,
    syntax::SyntaxConfig,
    value::{Serde, Value},
};
use serde::Serialize;
use serde_json::json;

/// Fuel of one render: roughly instructions plus 64-byte units of produced data. Generous for
/// digests with thousands of transitions, small enough to stop a runaway template quickly.
const FUEL: u64 = 2_000_000;
/// Maximum nesting depth of a render (loops, includes, macros).
const RECURSION_LIMIT: usize = 64;
/// Slack: at most 50 blocks per message.
const SLACK_MAX_BLOCKS: usize = 50;
/// Slack: at most 3000 characters in a section's text.
const SLACK_MAX_SECTION_TEXT: usize = 3000;
/// Slack: at most 150 characters in a header.
const SLACK_MAX_HEADER_TEXT: usize = 150;

/// Custom auto-escape mode of Slack templates.
const SLACK_ESCAPE: &str = "slack-json";
/// Custom auto-escape mode of plain-text templates.
const TEXT_ESCAPE: &str = "text";

/// The built-in templates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum TemplateKind {
    /// Email subject line (plain text).
    EmailSubject,
    /// Plain-text email body.
    EmailText,
    /// HTML email body.
    EmailHtml,
    /// Slack Block Kit blocks, one JSON object per line.
    SlackBlocks,
}

impl TemplateKind {
    /// Every kind.
    pub(crate) const ALL: [Self; 4] = [
        Self::EmailSubject,
        Self::EmailText,
        Self::EmailHtml,
        Self::SlackBlocks,
    ];

    /// The template name; its extension selects the escaping.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::EmailSubject => "email/subject.txt",
            Self::EmailText => "email/body.txt",
            Self::EmailHtml => "email/body.html",
            Self::SlackBlocks => "slack/blocks.json",
        }
    }

    /// The built-in source.
    const fn builtin_source(self) -> &'static str {
        match self {
            Self::EmailSubject => include_str!("templates/email_subject.txt.j2"),
            Self::EmailText => include_str!("templates/email_body.txt.j2"),
            Self::EmailHtml => include_str!("templates/email_body.html.j2"),
            Self::SlackBlocks => include_str!("templates/slack_blocks.json.j2"),
        }
    }
}

/// A template failed to compile or render.
#[derive(Debug, thiserror::Error)]
pub(crate) enum TemplateError {
    /// Syntax error.
    #[error("template `{name}` does not compile: {source}")]
    Compile {
        /// Template name.
        name: &'static str,
        /// The minijinja error.
        #[source]
        source: minijinja::Error,
    },
    /// Runtime error, including running out of fuel.
    #[error("template `{name}` failed to render: {source}")]
    Render {
        /// Template name.
        name: &'static str,
        /// The minijinja error.
        #[source]
        source: minijinja::Error,
    },
    /// A Slack template line is not a JSON object.
    #[error("Slack template line {line} is not a JSON object: {reason}")]
    SlackBlock {
        /// 1-based line of the rendered output.
        line: usize,
        /// What is wrong.
        reason: String,
    },
    /// The notification could not be turned into a template context.
    #[error("cannot build the template context: {0}")]
    Context(#[source] serde_json::Error),
}

/// A rendered email.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RenderedEmail {
    /// Subject, a single line.
    pub(crate) subject: String,
    /// Plain-text body.
    pub(crate) text: String,
    /// HTML body.
    pub(crate) html: String,
}

/// The compiled templates.
#[derive(Debug)]
pub(crate) struct Templates {
    env: Environment<'static>,
}

impl Templates {
    /// Compiles the built-in templates.
    pub(crate) fn builtin() -> Result<Self, TemplateError> {
        let mut env = environment();
        for kind in TemplateKind::ALL {
            env.add_template(kind.name(), kind.builtin_source())
                .map_err(|source| TemplateError::Compile {
                    name: kind.name(),
                    source,
                })?;
        }
        Ok(Self { env })
    }

    fn render(&self, kind: TemplateKind, context: &Value) -> Result<String, TemplateError> {
        let render_error = |source| TemplateError::Render {
            name: kind.name(),
            source,
        };
        self.env
            .get_template(kind.name())
            .and_then(|template| template.render(context))
            .map_err(render_error)
    }

    /// Renders subject, text and HTML body of an email.
    pub(crate) fn render_email(
        &self,
        channel: &Channel,
        subject_prefix: Option<&str>,
        notification: &Notification,
    ) -> Result<RenderedEmail, TemplateError> {
        let context = context(channel, subject_prefix, notification, false)?;
        let subject = self.render(TemplateKind::EmailSubject, &context)?;
        Ok(RenderedEmail {
            subject: single_line(&subject),
            text: self.render(TemplateKind::EmailText, &context)?,
            html: self.render(TemplateKind::EmailHtml, &context)?,
        })
    }

    /// Renders the Slack message: `{"text": <fallback>, "blocks": [...]}`, fitted to Slack's
    /// limits.
    ///
    /// A digest too large for one message is rendered again in compact form (one line per
    /// transition, without codes and TXT), so that every RBL is still listed; only if that
    /// does not fit either is the tail replaced by a note.
    pub(crate) fn render_slack(
        &self,
        channel: &Channel,
        notification: &Notification,
    ) -> Result<serde_json::Value, TemplateError> {
        let full = context(channel, None, notification, false)?;
        let fallback = single_line(&self.render(TemplateKind::EmailSubject, &full)?);
        let mut blocks = self.slack_blocks(&full)?;
        if blocks.len() > SLACK_MAX_BLOCKS {
            let compact = context(channel, None, notification, true)?;
            blocks = self.slack_blocks(&compact)?;
        }
        Ok(json!({
            "text": escape_slack(&fallback),
            "blocks": cap_slack_blocks(blocks),
        }))
    }

    /// Renders and parses the Slack blocks, with long texts split.
    fn slack_blocks(&self, context: &Value) -> Result<Vec<serde_json::Value>, TemplateError> {
        let rendered = self.render(TemplateKind::SlackBlocks, context)?;
        Ok(split_slack_blocks(parse_blocks(&rendered)?))
    }
}

/// Checks that `source` compiles as a template of `kind`, with the same syntax and escaping
/// as the built-in one. Used to validate per-channel overrides before they are saved.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "per-channel template overrides are a v1.1 API feature (plan section 15)"
    )
)]
pub(crate) fn compile_check(kind: TemplateKind, source: &str) -> Result<(), TemplateError> {
    let env = environment();
    env.template_from_named_str(kind.name(), source)
        .map(drop)
        .map_err(|source| TemplateError::Compile {
            name: kind.name(),
            source,
        })
}

/// The shared environment configuration.
fn environment<'source>() -> Environment<'source> {
    static SYNTAX: LazyLock<Option<SyntaxConfig>> = LazyLock::new(|| {
        SyntaxConfig::builder()
            .trim_blocks(true)
            .lstrip_blocks(true)
            .build()
            .ok()
    });
    let mut env = Environment::new();
    if let Some(syntax) = SYNTAX.clone() {
        env.set_syntax(syntax);
    }
    env.set_fuel(Some(FUEL));
    env.set_recursion_limit(RECURSION_LIMIT);
    env.set_undefined_behavior(UndefinedBehavior::SemiStrict);
    env.set_auto_escape_callback(|name| {
        let extension = std::path::Path::new(name)
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        match extension.as_str() {
            "html" => AutoEscape::Html,
            "json" => AutoEscape::Custom(SLACK_ESCAPE.into()),
            _ => AutoEscape::Custom(TEXT_ESCAPE.into()),
        }
    });
    env.set_formatter(format_value);
    env
}

/// Escapes every printed value for the template's output context. `none` prints nothing.
fn format_value(
    out: &mut Output,
    state: &mut State,
    value: &Value,
) -> Result<(), minijinja::Error> {
    if value.is_none() {
        return Ok(());
    }
    if value.is_safe() {
        return escape_formatter(out, state, value);
    }
    match state.auto_escape() {
        AutoEscape::Custom(mode) if mode == SLACK_ESCAPE => {
            let escaped = escape_slack(&value.to_string());
            out.write_str(&json_string_content(&escaped))
                .map_err(minijinja::Error::from)
        }
        AutoEscape::Custom(mode) if mode == TEXT_ESCAPE => out
            .write_str(&strip_controls(&value.to_string()))
            .map_err(minijinja::Error::from),
        _ => escape_formatter(out, state, value),
    }
}

/// Replaces control characters (including line breaks) with spaces.
fn strip_controls(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// A trimmed single line.
fn single_line(text: &str) -> String {
    strip_controls(text).trim().to_owned()
}

/// Escapes Slack's control characters (`&`, `<`, `>`).
fn escape_slack(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

/// The content of a JSON string literal for `text`, without the quotes.
fn json_string_content(text: &str) -> String {
    let quoted = serde_json::Value::String(text.to_owned()).to_string();
    quoted
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or_default()
        .to_owned()
}

/// Parses the rendered Slack template: one JSON object per non-empty line.
fn parse_blocks(rendered: &str) -> Result<Vec<serde_json::Value>, TemplateError> {
    rendered
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            let block_error = |reason: String| TemplateError::SlackBlock {
                line: index + 1,
                reason,
            };
            let value: serde_json::Value =
                serde_json::from_str(line).map_err(|error| block_error(error.to_string()))?;
            if value.is_object() {
                Ok(value)
            } else {
                Err(block_error("not an object".to_owned()))
            }
        })
        .collect()
}

/// Applies Slack's per-block limits without dropping content: long section texts are split
/// at line breaks into several sections; long headers are shortened.
fn split_slack_blocks(blocks: Vec<serde_json::Value>) -> Vec<serde_json::Value> {
    let mut fitted = Vec::with_capacity(blocks.len());
    for mut block in blocks {
        let kind = block["type"].as_str().unwrap_or_default().to_owned();
        let text = block["text"]["text"].as_str().map(str::to_owned);
        match (kind.as_str(), text) {
            ("section", Some(text)) if text.chars().count() > SLACK_MAX_SECTION_TEXT => {
                for chunk in split_text(&text, SLACK_MAX_SECTION_TEXT) {
                    let mut part = block.clone();
                    part["text"]["text"] = chunk.into();
                    fitted.push(part);
                }
            }
            ("header", Some(text)) if text.chars().count() > SLACK_MAX_HEADER_TEXT => {
                block["text"]["text"] = truncate(&text, SLACK_MAX_HEADER_TEXT).into();
                fitted.push(block);
            }
            _ => fitted.push(block),
        }
    }
    fitted
}

/// Applies Slack's limit of 50 blocks by replacing the tail with a note.
fn cap_slack_blocks(mut fitted: Vec<serde_json::Value>) -> Vec<serde_json::Value> {
    if fitted.len() > SLACK_MAX_BLOCKS {
        let omitted = fitted.len() - (SLACK_MAX_BLOCKS - 1);
        fitted.truncate(SLACK_MAX_BLOCKS - 1);
        fitted.push(json!({
            "type": "context",
            "elements": [{
                "type": "mrkdwn",
                "text": format!(
                    "{omitted} more blocks did not fit into one Slack message; \
                     the full list is available from the blacklister API."
                ),
            }],
        }));
    }
    fitted
}

/// Splits at line breaks into chunks of at most `max` characters; a single longer line is
/// cut.
fn split_text(text: &str, max: usize) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut current = String::new();
    for line in text.split('\n') {
        let line = truncate(line, max);
        let needed = usize::from(!current.is_empty()) + line.chars().count();
        if !current.is_empty() && current.chars().count() + needed > max {
            chunks.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push('\n');
        }
        current.push_str(&line);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

/// Shortens to at most `max` characters, marking the cut with an ellipsis.
fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Transitions of one severity in a digest.
#[derive(Debug, Serialize)]
struct SeverityGroup<'a> {
    /// Severity name, or `unknown`.
    severity: &'static str,
    listed: Vec<&'a ListingChange>,
    cleared: Vec<&'a ListingChange>,
    changed: Vec<&'a ListingChange>,
}

/// The digest as templates see it: transitions grouped by severity, worst first.
#[derive(Debug, Serialize)]
struct DigestView<'a> {
    scan: &'a blacklister_core::domain::ScanSummary,
    listed_count: usize,
    cleared_count: usize,
    changed_count: usize,
    groups: Vec<SeverityGroup<'a>>,
    health_changes: &'a [blacklister_core::domain::RblHealthChange],
    failure: Option<&'a blacklister_core::domain::ScanFailure>,
}

impl<'a> DigestView<'a> {
    fn new(digest: &'a ScanDigest) -> Self {
        let order = Severity::ALL
            .into_iter()
            .rev()
            .map(Some)
            .chain(std::iter::once(None));
        let groups = order
            .filter_map(|severity| {
                let pick = |changes: &'a [ListingChange]| {
                    let mut picked: Vec<_> = changes
                        .iter()
                        .filter(|change| change.severity == severity)
                        .collect();
                    picked.sort_by(|a, b| (a.ip, &a.rbl.name).cmp(&(b.ip, &b.rbl.name)));
                    picked
                };
                let group = SeverityGroup {
                    severity: severity.map_or("unknown", Severity::as_str),
                    listed: pick(&digest.listed),
                    cleared: pick(&digest.cleared),
                    changed: pick(&digest.changed),
                };
                let empty =
                    group.listed.is_empty() && group.cleared.is_empty() && group.changed.is_empty();
                (!empty).then_some(group)
            })
            .collect();
        Self {
            scan: &digest.scan,
            listed_count: digest.listed.len(),
            cleared_count: digest.cleared.len(),
            changed_count: digest.changed.len(),
            groups,
            health_changes: &digest.health_changes,
            failure: digest.failure.as_ref(),
        }
    }
}

/// The template context.
#[derive(Debug, Serialize)]
struct Context<'a> {
    /// Notification type, e.g. `scan.digest`.
    #[serde(rename = "type")]
    kind: &'static str,
    /// When the notification was created.
    timestamp: jiff::Timestamp,
    /// Notification id.
    notification_id: String,
    /// Channel display name.
    channel_name: &'a str,
    /// Email subject prefix.
    subject_prefix: Option<&'a str>,
    /// The type-specific payload, as in the webhook envelope.
    data: serde_json::Value,
    /// Grouped view of a digest; `none` for other types.
    digest: Option<DigestView<'a>>,
    /// Render one short line per transition (large Slack digests).
    compact: bool,
}

fn context(
    channel: &Channel,
    subject_prefix: Option<&str>,
    notification: &Notification,
    compact: bool,
) -> Result<Value, TemplateError> {
    let payload = &notification.payload;
    let mut envelope = serde_json::to_value(payload).map_err(TemplateError::Context)?;
    let data = envelope
        .get_mut("data")
        .map_or(serde_json::Value::Null, serde_json::Value::take);
    let digest = match &payload.data {
        NotificationData::ScanDigest(digest) => Some(DigestView::new(digest)),
        NotificationData::ListingListed(_)
        | NotificationData::ListingCleared(_)
        | NotificationData::ListingChanged(_)
        | NotificationData::RblHealthChanged(_)
        | NotificationData::ScanFailed(_)
        | NotificationData::Test(_) => None,
    };
    let context = Context {
        kind: payload.kind().as_str(),
        timestamp: payload.timestamp,
        notification_id: notification.id.to_string(),
        channel_name: &channel.name,
        subject_prefix,
        data,
        digest,
        compact,
    };
    // Through JSON so that templates see exactly the webhook representation.
    let value = serde_json::to_value(&context).map_err(TemplateError::Context)?;
    Ok(Value::from(Serde(value)))
}

#[cfg(test)]
mod tests {
    use blacklister_core::domain::{NotificationData, Severity};

    use super::*;
    use crate::notify::fixtures;

    fn templates() -> Templates {
        Templates::builtin().unwrap()
    }

    fn all_payloads() -> Vec<(&'static str, NotificationData)> {
        vec![
            ("digest", fixtures::digest_data()),
            ("listed", fixtures::listed_data()),
            ("cleared", fixtures::cleared_data()),
            ("changed", fixtures::changed_data()),
            ("health", fixtures::health_data()),
            ("failed", fixtures::failed_data()),
            ("test", fixtures::test_data()),
        ]
    }

    #[test]
    fn email_snapshots() {
        let channel = fixtures::channel(fixtures::email_config());
        for (name, data) in all_payloads() {
            let email = templates()
                .render_email(&channel, Some("[prod]"), &fixtures::notification(data))
                .unwrap();
            insta::assert_snapshot!(format!("email_{name}_subject"), email.subject);
            insta::assert_snapshot!(format!("email_{name}_text"), email.text);
            insta::assert_snapshot!(format!("email_{name}_html"), email.html);
        }
    }

    #[test]
    fn slack_snapshots() {
        let channel = fixtures::channel(blacklister_core::storage::ChannelConfig::Slack {});
        for (name, data) in all_payloads() {
            let message = templates()
                .render_slack(&channel, &fixtures::notification(data))
                .unwrap();
            insta::assert_json_snapshot!(format!("slack_{name}"), message);
        }
    }

    #[test]
    fn untrusted_txt_is_escaped_in_every_context() {
        let evil = "<script>alert(1)</script> <!channel> <https://evil.example|click> \"q\"\r\nSubject: injected";
        let data = fixtures::listed_with_txt(evil);
        let notification = fixtures::notification(data);
        let channel = fixtures::channel(fixtures::email_config());

        let email = templates()
            .render_email(&channel, None, &notification)
            .unwrap();
        assert!(!email.html.contains("<script>"));
        assert!(email.html.contains("&lt;script&gt;"));
        assert!(!email.text.contains("\r\nSubject: injected"));
        assert!(email.text.contains("<script>alert(1)</script>"));

        let slack = templates().render_slack(&channel, &notification).unwrap();
        let rendered = slack.to_string();
        assert!(!rendered.contains("<!channel>"));
        assert!(!rendered.contains("<https://evil.example"));
        assert!(rendered.contains("&lt;!channel&gt;"));
    }

    fn slack_digest(listings: u128) -> Vec<serde_json::Value> {
        let channel = fixtures::channel(blacklister_core::storage::ChannelConfig::Slack {});
        let message = templates()
            .render_slack(
                &channel,
                &fixtures::notification(fixtures::large_digest(listings)),
            )
            .unwrap();
        let blocks = message["blocks"].as_array().unwrap().clone();
        assert!(blocks.len() <= SLACK_MAX_BLOCKS);
        for block in &blocks {
            if let Some(text) = block["text"]["text"].as_str() {
                assert!(text.chars().count() <= SLACK_MAX_SECTION_TEXT);
            }
        }
        blocks
    }

    fn section_text(blocks: &[serde_json::Value]) -> String {
        blocks
            .iter()
            .filter_map(|block| block["text"]["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn slack_digests_list_every_rbl_within_block_limits() {
        // Small enough for full detail.
        let blocks = slack_digest(100);
        let text = section_text(&blocks);
        assert!(text.contains("TXT: https://check.spamhaus.org"));
        assert!((0..100).all(|n| text.contains(&format!("*RBL {n}*"))));

        // Too large for full detail: compact lines, still every RBL.
        let blocks = slack_digest(1500);
        let text = section_text(&blocks);
        assert!(!text.contains("TXT:"));
        for n in 0..1500 {
            assert!(text.contains(&format!("*RBL {n}*")), "RBL {n} missing");
        }

        // Too large even when compact: the tail becomes a note.
        let blocks = slack_digest(5000);
        assert_eq!(blocks.len(), SLACK_MAX_BLOCKS);
        let note = blocks.last().unwrap()["elements"][0]["text"]
            .as_str()
            .unwrap();
        assert!(
            note.contains("did not fit into one Slack message"),
            "{note}"
        );
    }

    #[test]
    fn digest_groups_are_ordered_by_severity() {
        let NotificationData::ScanDigest(digest) = fixtures::digest_data() else {
            unreachable!()
        };
        let view = DigestView::new(&digest);
        let order: Vec<_> = view.groups.iter().map(|group| group.severity).collect();
        assert_eq!(order, ["critical", "medium", "unknown"]);
        assert_eq!(view.listed_count, 2);
        assert_eq!(view.cleared_count, 1);
        assert_eq!(Severity::Critical.as_str(), order[0]);
    }

    #[test]
    fn compile_check_reports_syntax_errors() {
        for kind in TemplateKind::ALL {
            compile_check(kind, kind.builtin_source()).unwrap();
        }
        let error = compile_check(TemplateKind::EmailText, "{% for x in %}").unwrap_err();
        assert!(matches!(
            error,
            TemplateError::Compile {
                name: "email/body.txt",
                ..
            }
        ));
    }

    #[test]
    fn runaway_templates_run_out_of_fuel_or_recursion() {
        let env = environment();
        let looping = env
            .template_from_named_str(
                "loop.txt",
                "{% for a in range(10000) %}{% for b in range(10000) %}x{% endfor %}{% endfor %}",
            )
            .unwrap();
        let error = looping.render(()).unwrap_err();
        assert_eq!(error.kind(), minijinja::ErrorKind::OutOfFuel);

        let recursive = env
            .template_from_named_str(
                "rec.txt",
                "{% macro f(n) %}{{ f(n + 1) }}{% endmacro %}{{ f(0) }}",
            )
            .unwrap();
        let error = recursive.render(()).unwrap_err();
        assert!(
            matches!(
                error.kind(),
                minijinja::ErrorKind::InvalidOperation | minijinja::ErrorKind::OutOfFuel
            ),
            "{error:?}"
        );
    }

    #[test]
    fn slack_text_splitting() {
        let text = (0..10)
            .map(|n| format!("line {n}"))
            .collect::<Vec<_>>()
            .join("\n");
        let chunks = split_text(&text, 20);
        assert!(chunks.iter().all(|chunk| chunk.chars().count() <= 20));
        assert_eq!(chunks.join("\n"), text);
        assert_eq!(
            split_text(&"x".repeat(30), 10),
            vec![format!("{}…", "x".repeat(9))]
        );
        assert_eq!(truncate("héllo", 3), "hé…");
        assert_eq!(json_string_content("a\"b\n"), "a\\\"b\\n");
        assert_eq!(escape_slack("a & <b>"), "a &amp; &lt;b&gt;");
    }
}
