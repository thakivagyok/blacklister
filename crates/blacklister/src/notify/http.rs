//! Outbound HTTP for Slack and webhook channels, hardened against SSRF.
//!
//! Channel URLs are user input (anyone with `write` scope can create a webhook), so every
//! request goes through these checks:
//!
//! - `https` only; plain `http` only for allowlisted hosts;
//! - redirects are never followed (`Policy::none()`): a 3xx is a permanent failure;
//! - no proxy from the environment;
//! - a custom [`reqwest::dns::Resolve`] resolves through hickory and the configured
//!   recursive resolvers (`[dns] resolvers`; never `/etc/hosts`, `resolv.conf` or search
//!   domains, so a local hosts entry cannot point a public-looking name inward), unmaps
//!   IPv4-mapped IPv6 addresses, rejects the whole answer if any address is not global
//!   ([`blacklister_core::domain::is_global`]) and hands exactly the checked addresses to the
//!   connector, so the connection is pinned to them (no second lookup, which defeats DNS
//!   rebinding);
//! - IP literals in URLs, which bypass the resolver, are checked before the request;
//! - connect and total timeouts well below the dispatcher's 5 s shutdown budget.
//!
//! Internal receivers are reachable only through an explicit operator [`Allowlist`] of CIDRs
//! and host names, and only for requests that opt into it.

use std::{
    error::Error as StdError,
    fmt,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use blacklister_core::{
    domain::{AddressScope, address_scope, canonical_ip},
    ports::DeliveryOutcome,
};
use ipnet::IpNet;
use jiff::Timestamp;
use reqwest::{
    Client, StatusCode, Url,
    dns::{Addrs, Name, Resolve, Resolving},
    header::{HeaderMap, RETRY_AFTER},
    redirect,
};

use crate::dns::{DnsConfig, DnsConfigError, HickoryResolver};

/// Default connect timeout (DNS resolution and TCP/TLS connect).
pub(crate) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Default total timeout of one request, well below the dispatcher's 5 s shutdown budget.
pub(crate) const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(4);
/// At most this much of an error response body is kept for `last_error`.
const ERROR_BODY_LIMIT: usize = 512;

/// Destinations that may resolve to non-global addresses, and may use plain `http`.
///
/// Configured by the operator, never through the API.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Allowlist {
    /// Networks an allowlisted request may connect to although they are not global.
    pub(crate) cidrs: Vec<IpNet>,
    /// Host names (exact, case-insensitive) that may resolve to any address and may use
    /// plain `http`.
    pub(crate) hosts: Vec<String>,
}

impl Allowlist {
    /// Whether the host name is allowlisted.
    fn allows_host(&self, host: &str) -> bool {
        let host = normalize_host(host);
        self.hosts
            .iter()
            .any(|allowed| normalize_host(allowed).eq_ignore_ascii_case(host))
    }

    /// Whether the address lies in an allowlisted network.
    fn allows_ip(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        self.cidrs.iter().any(|net| net.contains(&ip))
    }
}

/// Trailing dot removed, IPv6 brackets stripped.
fn normalize_host(host: &str) -> &str {
    let host = host.strip_suffix('.').unwrap_or(host);
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// Settings of the outbound HTTP client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpConfig {
    /// Timeout for resolving and connecting.
    pub(crate) connect_timeout: Duration,
    /// Timeout of the whole request including the response body.
    pub(crate) request_timeout: Duration,
    /// Internal receivers.
    pub(crate) allowlist: Allowlist,
    /// `User-Agent` header.
    pub(crate) user_agent: String,
    /// The recursive resolvers that host names are resolved through.
    pub(crate) dns: DnsConfig,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            dns: DnsConfig::new([SocketAddr::from(([127, 0, 0, 1], 53))]),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            allowlist: Allowlist::default(),
            user_agent: concat!("blacklister/", env!("CARGO_PKG_VERSION")).to_owned(),
        }
    }
}

/// Why a destination was refused. Always a permanent delivery failure: the URL or the DNS
/// data must change before a retry can succeed.
///
/// Messages name the host but never the path, because a Slack webhook URL is a secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum BlockedDestination {
    /// The URL does not parse or has no host.
    #[error("invalid destination URL")]
    InvalidUrl,
    /// Neither `https` nor `http` to an allowlisted host.
    #[error("scheme `{0}` is not allowed: use https (plain http only for allowlisted hosts)")]
    Scheme(String),
    /// The host is or resolves to an address outside global unicast space.
    #[error("{host} resolves to {ip} ({scope}), which is not a global address and not allowlisted")]
    Address {
        /// Host of the URL.
        host: String,
        /// The offending (unmapped) address.
        ip: IpAddr,
        /// Its classification.
        scope: ScopeName,
    },
    /// The resolver returned no address.
    #[error("{0} did not resolve to any address")]
    NoAddress(String),
}

/// Display wrapper for [`AddressScope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ScopeName(pub(crate) AddressScope);

impl fmt::Display for ScopeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.0 {
            AddressScope::Global => "global",
            AddressScope::Unspecified => "unspecified",
            AddressScope::Loopback => "loopback",
            AddressScope::Private => "private",
            AddressScope::LinkLocal => "link-local",
            AddressScope::CarrierGradeNat => "carrier-grade NAT",
            AddressScope::UniqueLocal => "unique local",
            AddressScope::Multicast => "multicast",
            AddressScope::Documentation => "documentation",
            AddressScope::Benchmarking => "benchmarking",
            AddressScope::Reserved => "reserved",
        };
        f.write_str(name)
    }
}

/// Checks one address against the global/allowlist rules.
fn check_address(
    host: &str,
    ip: IpAddr,
    allowlist: Option<&Allowlist>,
) -> Result<IpAddr, BlockedDestination> {
    let ip = canonical_ip(ip);
    let scope = address_scope(ip);
    let allowed = scope.is_global()
        || allowlist.is_some_and(|list| list.allows_host(host) || list.allows_ip(ip));
    if allowed {
        Ok(ip)
    } else {
        Err(BlockedDestination::Address {
            host: host.to_owned(),
            ip,
            scope: ScopeName(scope),
        })
    }
}

/// Where the resolver gets raw answers from.
#[derive(Debug, Clone)]
enum Upstream {
    /// hickory with the configured recursive resolvers.
    Hickory(Arc<HickoryResolver>),
    /// A fixed table, for tests of names that resolve to internal addresses. Names that are
    /// not in the table do not resolve.
    #[cfg(test)]
    Fixed(Arc<std::collections::HashMap<String, Vec<IpAddr>>>),
}

impl Upstream {
    async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        match self {
            Self::Hickory(resolver) => resolver
                .lookup_host(host)
                .await
                .map_err(std::io::Error::other),
            #[cfg(test)]
            Self::Fixed(table) => table.get(host).cloned().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "not in the DNS table")
            }),
        }
    }
}

/// The SSRF-filtering resolver installed into the reqwest client.
#[derive(Debug, Clone)]
struct GuardedResolver {
    upstream: Upstream,
    /// `Some` for the client that serves allowlisted requests.
    allowlist: Option<Arc<Allowlist>>,
}

impl GuardedResolver {
    /// Resolves and checks `host`. A policy rejection is returned as a boxed
    /// [`BlockedDestination`] so that it can be found in reqwest's error chain and reported as
    /// permanent; lookup failures stay `io::Error` (retryable).
    async fn resolve_checked(
        &self,
        host: String,
    ) -> Result<Vec<SocketAddr>, Box<dyn StdError + Send + Sync>> {
        let host = normalize_host(&host).to_ascii_lowercase();
        let answers = self.upstream.lookup(&host).await?;
        if answers.is_empty() {
            return Err(Box::new(BlockedDestination::NoAddress(host)));
        }
        let checked = answers
            .into_iter()
            .map(|ip| {
                check_address(&host, ip, self.allowlist.as_deref()).map(|ip| SocketAddr::new(ip, 0))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(checked)
    }
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.clone();
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs = resolver.resolve_checked(host).await?;
            let addrs: Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

/// Why the outbound HTTP client could not be built.
#[derive(Debug, thiserror::Error)]
pub(crate) enum HttpBuildError {
    /// reqwest rejected the client settings.
    #[error(transparent)]
    Client(#[from] reqwest::Error),
    /// The resolver settings are unusable.
    #[error(transparent)]
    Dns(#[from] DnsConfigError),
}

/// The two SSRF-guarded clients: one that never reaches internal addresses, one that also
/// reaches allowlisted destinations.
#[derive(Debug, Clone)]
pub(crate) struct OutboundHttp {
    strict: Client,
    allowlisted: Client,
    allowlist: Arc<Allowlist>,
}

impl OutboundHttp {
    /// Builds the clients with a hickory resolver for [`HttpConfig::dns`].
    pub(crate) fn new(config: &HttpConfig) -> Result<Self, HttpBuildError> {
        let resolver = HickoryResolver::new(&config.dns)?;
        Ok(Self::build(config, &Upstream::Hickory(Arc::new(resolver)))?)
    }

    /// Builds the clients with a fixed DNS table (names not in the table do not resolve).
    #[cfg(test)]
    pub(crate) fn with_fixed_dns(
        config: &HttpConfig,
        table: std::collections::HashMap<String, Vec<IpAddr>>,
    ) -> Result<Self, reqwest::Error> {
        Self::build(config, &Upstream::Fixed(Arc::new(table)))
    }

    fn build(config: &HttpConfig, upstream: &Upstream) -> Result<Self, reqwest::Error> {
        ensure_crypto_provider();
        let allowlist = Arc::new(config.allowlist.clone());
        let client = |allowlist: Option<Arc<Allowlist>>| {
            Client::builder()
                .redirect(redirect::Policy::none())
                .no_proxy()
                .referer(false)
                .connect_timeout(config.connect_timeout)
                .timeout(config.request_timeout)
                .pool_idle_timeout(Duration::from_secs(30))
                .user_agent(config.user_agent.clone())
                .dns_resolver(GuardedResolver {
                    upstream: upstream.clone(),
                    allowlist,
                })
                .build()
        };
        Ok(Self {
            strict: client(None)?,
            allowlisted: client(Some(Arc::clone(&allowlist)))?,
            allowlist,
        })
    }

    /// Validates the URL before any network activity: scheme, and IP literals (which the
    /// resolver never sees).
    pub(crate) fn check_url(
        &self,
        url: &str,
        use_allowlist: bool,
    ) -> Result<Url, BlockedDestination> {
        let url = Url::parse(url).map_err(|_| BlockedDestination::InvalidUrl)?;
        let host = url.host_str().ok_or(BlockedDestination::InvalidUrl)?;
        let host = normalize_host(host);
        let allowlist = use_allowlist.then_some(&*self.allowlist);
        let literal: Option<IpAddr> = host.parse().ok();
        let host_allowlisted = allowlist.is_some_and(|list| {
            list.allows_host(host) || literal.is_some_and(|ip| list.allows_ip(ip))
        });
        match url.scheme() {
            "https" => {}
            "http" if host_allowlisted => {}
            other => return Err(BlockedDestination::Scheme(other.to_owned())),
        }
        if let Some(ip) = literal {
            check_address(host, ip, allowlist)?;
        }
        Ok(url)
    }

    /// POSTs a JSON body and maps the result to a [`DeliveryOutcome`].
    ///
    /// `use_allowlist` selects the client that may reach allowlisted internal receivers.
    pub(crate) async fn post_json(
        &self,
        url: &str,
        use_allowlist: bool,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> DeliveryOutcome {
        let url = match self.check_url(url, use_allowlist) {
            Ok(url) => url,
            Err(blocked) => return DeliveryOutcome::permanent(blocked.to_string()),
        };
        let client = if use_allowlist {
            &self.allowlisted
        } else {
            &self.strict
        };
        let result = client
            .post(url)
            .headers(headers)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await;
        match result {
            Ok(response) => outcome_from_response(response).await,
            Err(error) => outcome_from_error(&error.without_url()),
        }
    }
}

/// Installs ring as the process-wide rustls provider if none is installed yet.
///
/// The workspace builds reqwest with `rustls-no-provider`; `serve` installs ring at startup,
/// and this keeps the notifier (and its tests) safe if it is built first.
pub(crate) fn ensure_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        #[expect(
            deprecated,
            reason = "ring is the build's only crypto backend (plan section 10); rustls deprecated \
                      its provider for lacking post-quantum key exchange"
        )]
        let provider = rustls::crypto::ring::default_provider();
        // Losing a race against another installer is fine: some provider is installed.
        let _ = provider.install_default();
    }
}

/// Maps a transport error. The URL must already be stripped (it can be a secret).
fn outcome_from_error(error: &reqwest::Error) -> DeliveryOutcome {
    if let Some(blocked) = find_source::<BlockedDestination>(error) {
        return DeliveryOutcome::permanent(blocked.to_string());
    }
    if error.is_builder() {
        return DeliveryOutcome::permanent(error_chain(error));
    }
    if error.is_timeout() {
        return DeliveryOutcome::retryable(format!("request timed out: {}", error_chain(error)));
    }
    DeliveryOutcome::retryable(error_chain(error))
}

/// Finds an error of type `T` in the source chain.
fn find_source<'a, T: StdError + 'static>(error: &'a (dyn StdError + 'static)) -> Option<&'a T> {
    let mut current = Some(error);
    while let Some(err) = current {
        if let Some(found) = err.downcast_ref::<T>() {
            return Some(found);
        }
        current = err.source();
    }
    None
}

/// `error: source: source ...`, without repeating identical messages.
pub(crate) fn error_chain(error: &(dyn StdError + 'static)) -> String {
    let mut out = error.to_string();
    let mut current = error.source();
    while let Some(err) = current {
        let message = err.to_string();
        if !out.ends_with(&message) {
            out.push_str(": ");
            out.push_str(&message);
        }
        current = err.source();
    }
    out
}

/// Maps an HTTP response: 2xx delivered; 408, 429 and 5xx retryable (with `Retry-After`);
/// 3xx permanent (redirects are not followed); every other status permanent.
async fn outcome_from_response(response: reqwest::Response) -> DeliveryOutcome {
    let status = response.status();
    let http_status = Some(status.as_u16());
    if status.is_success() {
        return DeliveryOutcome::Delivered { http_status };
    }
    let retry_after = parse_retry_after(response.headers(), Timestamp::now());
    let body = read_error_body(response).await;
    let error = describe_status(status, &body);
    if is_retryable_status(status) {
        DeliveryOutcome::Retryable {
            error,
            http_status,
            retry_after,
        }
    } else {
        DeliveryOutcome::Permanent { error, http_status }
    }
}

/// 408, 429 and 5xx.
fn is_retryable_status(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
        || status.is_server_error()
}

fn describe_status(status: StatusCode, body: &str) -> String {
    let mut error = if status.is_redirection() {
        format!("HTTP {status}: redirects are not followed")
    } else {
        format!("HTTP {status}")
    };
    if !body.is_empty() {
        error.push_str(": ");
        error.push_str(body);
    }
    error
}

/// Reads at most [`ERROR_BODY_LIMIT`] bytes of the body, lossily decoded, control characters
/// removed. Errors while reading are ignored: the status alone decides the outcome.
async fn read_error_body(mut response: reqwest::Response) -> String {
    let mut bytes = Vec::new();
    while bytes.len() < ERROR_BODY_LIMIT {
        match response.chunk().await {
            Ok(Some(chunk)) => bytes.extend_from_slice(&chunk),
            Ok(None) | Err(_) => break,
        }
    }
    bytes.truncate(ERROR_BODY_LIMIT);
    String::from_utf8_lossy(&bytes)
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Parses `Retry-After` as delay-seconds or an HTTP date (RFC 9110, section 10.2.3).
///
/// A date in the past means "now" (zero delay). Unparseable values are ignored.
pub(crate) fn parse_retry_after(headers: &HeaderMap, now: Timestamp) -> Option<Duration> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let date = jiff::fmt::rfc2822::parse(value).ok()?.timestamp();
    let delta = date.duration_since(now);
    Some(Duration::try_from(delta).unwrap_or(Duration::ZERO))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use reqwest::header::HeaderValue;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use super::*;

    fn allowlisted_loopback() -> HttpConfig {
        HttpConfig {
            allowlist: Allowlist {
                cidrs: vec!["127.0.0.0/8".parse().unwrap()],
                hosts: vec!["receiver.internal".into()],
            },
            ..HttpConfig::default()
        }
    }

    fn table(entries: &[(&str, &str)]) -> HashMap<String, Vec<IpAddr>> {
        let mut table = HashMap::<String, Vec<IpAddr>>::new();
        for (name, ip) in entries {
            table
                .entry((*name).to_owned())
                .or_default()
                .push(ip.parse().unwrap());
        }
        table
    }

    fn assert_permanent_containing(outcome: &DeliveryOutcome, needle: &str) {
        match outcome {
            DeliveryOutcome::Permanent { error, .. } => {
                assert!(
                    error.contains(needle),
                    "`{error}` does not contain `{needle}`"
                );
            }
            other => panic!("expected a permanent failure, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn names_resolving_to_internal_addresses_are_rejected() {
        let http = OutboundHttp::with_fixed_dns(
            &HttpConfig::default(),
            table(&[
                ("loopback.example", "127.0.0.1"),
                ("metadata.example", "169.254.169.254"),
                ("mapped.example", "::ffff:10.0.0.1"),
                ("mixed.example", "93.184.215.14"),
                ("mixed.example", "10.1.2.3"),
            ]),
        )
        .unwrap();
        for (host, ip) in [
            ("loopback.example", "127.0.0.1 (loopback)"),
            ("metadata.example", "169.254.169.254 (link-local)"),
            ("mapped.example", "10.0.0.1 (private)"),
            ("mixed.example", "10.1.2.3 (private)"),
        ] {
            for use_allowlist in [false, true] {
                let outcome = http
                    .post_json(
                        &format!("https://{host}/hook"),
                        use_allowlist,
                        HeaderMap::new(),
                        b"{}".to_vec(),
                    )
                    .await;
                assert_permanent_containing(&outcome, &format!("{host} resolves to {ip}"));
            }
        }
    }

    #[tokio::test]
    async fn host_names_resolve_through_the_configured_resolvers_only() {
        use std::net::Ipv4Addr;

        use crate::dns::testing::DnsScript;

        let dns = DnsScript::new()
            .a("hooks.test", [Ipv4Addr::LOCALHOST])
            .a("v4only.test", [Ipv4Addr::new(10, 9, 8, 7)])
            .start()
            .await
            .unwrap();
        let http = OutboundHttp::new(&HttpConfig {
            dns: dns.resolver_config(),
            ..HttpConfig::default()
        })
        .unwrap();
        // A name only the configured resolver knows: resolved by it, then refused.
        let outcome = http
            .post_json(
                "https://hooks.test/hook",
                false,
                HeaderMap::new(),
                Vec::new(),
            )
            .await;
        assert_permanent_containing(&outcome, "hooks.test resolves to 127.0.0.1 (loopback)");
        assert!(dns.query_count("hooks.test") >= 1);
        let outcome = http
            .post_json(
                "https://v4only.test/hook",
                false,
                HeaderMap::new(),
                Vec::new(),
            )
            .await;
        assert_permanent_containing(&outcome, "v4only.test resolves to 10.9.8.7 (private)");
        // A name the configured resolver does not know is a (retryable) lookup failure;
        // nothing else (system resolver, hosts file) is asked.
        let outcome = http
            .post_json(
                "https://unknown.test/hook",
                false,
                HeaderMap::new(),
                Vec::new(),
            )
            .await;
        assert!(
            matches!(
                outcome,
                DeliveryOutcome::Retryable {
                    http_status: None,
                    ..
                }
            ),
            "{outcome:?}"
        );
        assert!(dns.query_count("unknown.test") >= 1);
        // `localhost` never reaches the loopback address either (hickory answers it locally,
        // RFC 6761, and the guard refuses it).
        let outcome = http
            .post_json(
                "https://localhost/hook",
                false,
                HeaderMap::new(),
                Vec::new(),
            )
            .await;
        assert_permanent_containing(&outcome, "localhost resolves to 127.0.0.1 (loopback)");
    }

    #[tokio::test]
    async fn ip_literals_are_checked_before_connecting() {
        let http = OutboundHttp::new(&allowlisted_loopback()).unwrap();
        for url in [
            "https://127.0.0.1/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://[::ffff:10.0.0.1]/hook",
            "https://[::1]:8443/hook",
            "https://0.0.0.0/",
        ] {
            let outcome = http
                .post_json(url, false, HeaderMap::new(), Vec::new())
                .await;
            assert_permanent_containing(&outcome, "not a global address");
        }
        // Allowlisted CIDRs do not open other internal ranges.
        let outcome = http
            .post_json("https://10.0.0.1/", true, HeaderMap::new(), Vec::new())
            .await;
        assert_permanent_containing(&outcome, "10.0.0.1 (private)");
    }

    #[test]
    fn https_only_unless_allowlisted() {
        let http = OutboundHttp::new(&allowlisted_loopback()).unwrap();
        assert_eq!(
            http.check_url("http://hooks.example.com/x", true),
            Err(BlockedDestination::Scheme("http".into()))
        );
        assert_eq!(
            http.check_url("ftp://hooks.example.com/x", true),
            Err(BlockedDestination::Scheme("ftp".into()))
        );
        assert_eq!(
            http.check_url("http://127.0.0.1:8080/x", false),
            Err(BlockedDestination::Scheme("http".into()))
        );
        assert_eq!(
            http.check_url("not a url", true),
            Err(BlockedDestination::InvalidUrl)
        );
        assert!(http.check_url("https://hooks.example.com/x", false).is_ok());
        assert!(http.check_url("http://127.0.0.1:8080/x", true).is_ok());
        assert!(http.check_url("http://Receiver.Internal./x", true).is_ok());
    }

    #[tokio::test]
    async fn allowlist_permits_internal_receivers() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(200))
            .expect(2)
            .mount(&server)
            .await;
        let port = server.address().port();
        let http = OutboundHttp::with_fixed_dns(
            &allowlisted_loopback(),
            table(&[
                ("receiver.internal", "127.0.0.1"),
                ("rebind.example", "127.0.0.1"),
            ]),
        )
        .unwrap();
        // By CIDR (IP literal) and by host name.
        for url in [
            format!("http://127.0.0.1:{port}/hook"),
            format!("http://receiver.internal:{port}/hook"),
        ] {
            let outcome = http
                .post_json(&url, true, HeaderMap::new(), b"{}".to_vec())
                .await;
            assert_eq!(
                outcome,
                DeliveryOutcome::Delivered {
                    http_status: Some(200)
                }
            );
        }
        // Without opting in, the allowlist does not apply.
        let outcome = http
            .post_json(
                &format!("https://receiver.internal:{port}/hook"),
                false,
                HeaderMap::new(),
                Vec::new(),
            )
            .await;
        assert_permanent_containing(&outcome, "receiver.internal resolves to 127.0.0.1");
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(307).insert_header("location", "/internal-target"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/internal-target"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let http = OutboundHttp::new(&allowlisted_loopback()).unwrap();
        let outcome = http
            .post_json(
                &format!("{}/hook", server.uri()),
                true,
                HeaderMap::new(),
                Vec::new(),
            )
            .await;
        assert_eq!(
            outcome,
            DeliveryOutcome::Permanent {
                error: "HTTP 307 Temporary Redirect: redirects are not followed".into(),
                http_status: Some(307),
            }
        );
    }

    #[tokio::test]
    async fn connection_errors_are_retryable() {
        // Bind and drop a listener to get a closed loopback port.
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let http = OutboundHttp::new(&allowlisted_loopback()).unwrap();
        let outcome = http
            .post_json(
                &format!("http://127.0.0.1:{port}/hook"),
                true,
                HeaderMap::new(),
                Vec::new(),
            )
            .await;
        assert!(
            matches!(
                outcome,
                DeliveryOutcome::Retryable {
                    http_status: None,
                    ..
                }
            ),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn timeouts_are_retryable() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
            .mount(&server)
            .await;
        let config = HttpConfig {
            request_timeout: Duration::from_millis(200),
            ..allowlisted_loopback()
        };
        let http = OutboundHttp::new(&config).unwrap();
        let outcome = http
            .post_json(&server.uri(), true, HeaderMap::new(), Vec::new())
            .await;
        match outcome {
            DeliveryOutcome::Retryable { error, .. } => {
                assert!(error.starts_with("request timed out"), "{error}");
                assert!(!error.contains(&server.uri()), "the URL is not leaked");
            }
            other => panic!("expected retryable, got {other:?}"),
        }
    }

    #[test]
    fn retry_after_seconds_and_dates() {
        let now: Timestamp = "2026-12-12T10:00:00Z".parse().unwrap();
        let mut headers = HeaderMap::new();
        assert_eq!(parse_retry_after(&headers, now), None);
        headers.insert(RETRY_AFTER, HeaderValue::from_static("120"));
        assert_eq!(
            parse_retry_after(&headers, now),
            Some(Duration::from_secs(120))
        );
        headers.insert(
            RETRY_AFTER,
            HeaderValue::from_static("Sat, 12 Dec 2026 10:01:30 GMT"),
        );
        assert_eq!(
            parse_retry_after(&headers, now),
            Some(Duration::from_secs(90))
        );
        headers.insert(
            RETRY_AFTER,
            HeaderValue::from_static("Fri, 11 Dec 2026 10:00:00 GMT"),
        );
        assert_eq!(parse_retry_after(&headers, now), Some(Duration::ZERO));
        headers.insert(RETRY_AFTER, HeaderValue::from_static("soon"));
        assert_eq!(parse_retry_after(&headers, now), None);
    }

    #[test]
    fn status_classes() {
        for (status, retryable) in [
            (StatusCode::TOO_MANY_REQUESTS, true),
            (StatusCode::REQUEST_TIMEOUT, true),
            (StatusCode::INTERNAL_SERVER_ERROR, true),
            (StatusCode::SERVICE_UNAVAILABLE, true),
            (StatusCode::BAD_REQUEST, false),
            (StatusCode::FORBIDDEN, false),
            (StatusCode::NOT_FOUND, false),
            (StatusCode::GONE, false),
            (StatusCode::FOUND, false),
        ] {
            assert_eq!(is_retryable_status(status), retryable, "{status}");
        }
    }
}
