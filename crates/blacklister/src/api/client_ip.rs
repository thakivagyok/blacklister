//! Client address resolution (plan section 7, "Proxy trust").
//!
//! By default the client is the socket peer and forwarding headers are ignored, so they
//! cannot be spoofed to dodge rate limits. When `trusted_proxies` is configured and the peer
//! is one of them, exactly one forwarding header is read, the one the operator names in
//! [`ClientIpHeader`] (`X-Forwarded-For` by default). Every other forwarding header is
//! ignored: common proxies (nginx, Traefik, `HAProxy`) append to `X-Forwarded-For` but pass a
//! client-supplied `Forwarded` header through untouched, so preferring whichever header is
//! present would let a client choose its own address.
//!
//! `X-Forwarded-For` and `Forwarded` (RFC 7239) are walked from right to left, skipping
//! trusted hops; the first untrusted address is the client. `X-Real-IP` holds a single
//! address that the proxy overwrites. IPv4-mapped IPv6 addresses are normalized to IPv4.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, header},
    middleware::Next,
    response::Response,
};
use blacklister_core::{domain::canonical_ip, ports::Deps};
use ipnet::IpNet;

use super::state::AppState;

/// The resolved client address, stored in the request extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClientIp(pub(crate) IpAddr);

impl ClientIp {
    /// The client address of a request that went through [`resolve_client_ip`]; the
    /// unspecified address otherwise.
    pub(crate) fn of<B>(request: &axum::http::Request<B>) -> IpAddr {
        request
            .extensions()
            .get::<Self>()
            .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |ip| ip.0)
    }
}

/// The one forwarding header that carries the client address when the peer is a trusted
/// proxy. Configure the header the proxy in front of the API sets (and overwrites or
/// appends to); the others are ignored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ClientIpHeader {
    /// `X-Forwarded-For`, walked right to left (nginx `$proxy_add_x_forwarded_for`, Traefik,
    /// `HAProxy` `option forwardfor`, most load balancers).
    #[default]
    XForwardedFor,
    /// `Forwarded` (RFC 7239) `for=` parameters, walked right to left. Only for proxies that
    /// append to `Forwarded` themselves.
    Forwarded,
    /// `X-Real-IP`: a single address that the proxy sets, overwriting any client value
    /// (nginx `proxy_set_header X-Real-IP $remote_addr`).
    XRealIp,
}

/// The configured trusted proxies and the header they put the client address in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TrustedProxies {
    networks: Vec<IpNet>,
    header: ClientIpHeader,
}

impl TrustedProxies {
    /// Trusts the given networks to report the client address in `header`.
    pub(crate) const fn new(networks: Vec<IpNet>, header: ClientIpHeader) -> Self {
        Self { networks, header }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        self.networks.iter().any(|net| net.contains(&ip))
    }

    /// Resolves the client address from the socket peer and the request headers.
    pub(crate) fn resolve(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let peer = canonical_ip(peer);
        if self.networks.is_empty() || !self.contains(peer) {
            return peer;
        }
        let hops = match self.header {
            ClientIpHeader::XForwardedFor => x_forwarded_for_hops(headers),
            ClientIpHeader::Forwarded => forwarded_hops(headers),
            ClientIpHeader::XRealIp => return x_real_ip(headers).unwrap_or(peer),
        };
        // Right to left: the rightmost entry was added by the proxy closest to us.
        let mut client = peer;
        for hop in hops.iter().rev() {
            match hop {
                Some(ip) => {
                    client = *ip;
                    if !self.contains(*ip) {
                        return *ip;
                    }
                }
                // An unparseable or obfuscated hop: nothing to the left of it can be trusted;
                // the last trusted hop is the best we know.
                None => return client,
            }
        }
        client
    }
}

/// The `X-Forwarded-For` hop list, left to right (several header lines form one list).
/// `None` marks an entry that is not an IP address; a line that is not text is one such
/// entry, so the walk stops there instead of skipping it.
fn x_forwarded_for_hops(headers: &HeaderMap) -> Vec<Option<IpAddr>> {
    headers
        .get_all("x-forwarded-for")
        .iter()
        .flat_map(|value| match value.to_str() {
            Ok(text) => text
                .split(',')
                .map(|entry| parse_node(entry.trim()))
                .collect(),
            Err(_) => vec![None],
        })
        .collect()
}

/// The `Forwarded` hop list (the `for=` parameter of each element), left to right. An
/// element without `for=` or with an obfuscated node is `None`.
fn forwarded_hops(headers: &HeaderMap) -> Vec<Option<IpAddr>> {
    headers
        .get_all(header::FORWARDED)
        .iter()
        .flat_map(|value| match value.to_str() {
            Ok(text) => text
                .split(',')
                .map(|element| forwarded_for(element).and_then(parse_node))
                .collect(),
            Err(_) => vec![None],
        })
        .collect()
}

/// The address in `X-Real-IP`; `None` unless there is exactly one parseable value.
fn x_real_ip(headers: &HeaderMap) -> Option<IpAddr> {
    let mut values = headers.get_all("x-real-ip").iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    parse_node(value.to_str().ok()?.trim())
}

/// The (unquoted) value of the `for=` parameter of one `Forwarded` element, if it has one.
fn forwarded_for(element: &str) -> Option<&str> {
    element.split(';').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("for")
            .then(|| value.trim().trim_matches('"'))
    })
}

/// Parses a node: `192.0.2.1`, `192.0.2.1:8080`, `[2001:db8::1]`, `[2001:db8::1]:8080` or a
/// bare IPv6 address. Anything else (`unknown`, `_hidden`) is `None`.
fn parse_node(node: &str) -> Option<IpAddr> {
    if let Ok(ip) = node.parse::<IpAddr>() {
        return Some(canonical_ip(ip));
    }
    if let Ok(socket) = node.parse::<SocketAddr>() {
        return Some(canonical_ip(socket.ip()));
    }
    let inner = node.strip_prefix('[')?;
    let (address, _) = inner.split_once(']')?;
    address.parse::<IpAddr>().ok().map(canonical_ip)
}

/// Middleware: resolves the client address and stores it as [`ClientIp`].
///
/// The socket peer comes from [`ConnectInfo`], which `serve` provides; without it (in-process
/// tests without `MockConnectInfo`) the peer is the unspecified address.
pub(crate) async fn resolve_client_ip<D: Deps>(
    State(state): State<AppState<D>>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |info| info.0.ip());
    let client = state.trusted_proxies().resolve(peer, request.headers());
    tracing::Span::current().record("client.address", tracing::field::display(client));
    request.extensions_mut().insert(ClientIp(client));
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    fn trusted_via(list: &[&str], header: ClientIpHeader) -> TrustedProxies {
        TrustedProxies::new(list.iter().map(|s| s.parse().unwrap()).collect(), header)
    }

    fn trusted(list: &[&str]) -> TrustedProxies {
        trusted_via(list, ClientIpHeader::default())
    }

    #[test]
    fn forwarding_headers_are_ignored_without_trusted_proxies() {
        let spoofed = headers(&[("x-forwarded-for", "203.0.113.9")]);
        assert_eq!(
            TrustedProxies::default().resolve(ip("198.51.100.1"), &spoofed),
            ip("198.51.100.1")
        );
        // Also when the peer is not one of the trusted proxies.
        assert_eq!(
            trusted(&["10.0.0.0/8"]).resolve(ip("198.51.100.1"), &spoofed),
            ip("198.51.100.1")
        );
    }

    #[test]
    fn x_forwarded_for_is_walked_right_to_left() {
        let proxies = trusted(&["10.0.0.0/8"]);
        // client spoofs a left entry; the real client is the first untrusted from the right.
        let h = headers(&[("x-forwarded-for", "1.1.1.1, 203.0.113.9, 10.0.0.2")]);
        assert_eq!(proxies.resolve(ip("10.0.0.1"), &h), ip("203.0.113.9"));
        // Several header lines are one list.
        let h = headers(&[
            ("x-forwarded-for", "1.1.1.1"),
            ("x-forwarded-for", "203.0.113.9"),
        ]);
        assert_eq!(proxies.resolve(ip("10.0.0.1"), &h), ip("203.0.113.9"));
        // All hops trusted: the leftmost one.
        let h = headers(&[("x-forwarded-for", "10.0.0.5, 10.0.0.2")]);
        assert_eq!(proxies.resolve(ip("10.0.0.1"), &h), ip("10.0.0.5"));
        // No header at all: the proxy itself.
        assert_eq!(
            proxies.resolve(ip("10.0.0.1"), &HeaderMap::new()),
            ip("10.0.0.1")
        );
    }

    #[test]
    fn garbage_hops_stop_the_walk() {
        let proxies = trusted(&["10.0.0.0/8"]);
        let h = headers(&[("x-forwarded-for", "203.0.113.9, garbage, 10.0.0.2")]);
        assert_eq!(proxies.resolve(ip("10.0.0.1"), &h), ip("10.0.0.2"));
    }

    #[test]
    fn only_the_configured_header_is_read() {
        // nginx/Traefik/HAProxy append the real client to X-Forwarded-For but pass a
        // client-supplied `Forwarded` header through: it must not win.
        let h = headers(&[
            ("forwarded", "for=192.0.2.66"),
            ("x-real-ip", "192.0.2.77"),
            ("x-forwarded-for", "203.0.113.9"),
        ]);
        let proxies = trusted(&["10.0.0.0/8"]);
        assert_eq!(proxies.resolve(ip("10.0.0.1"), &h), ip("203.0.113.9"));
        // Without the configured header the client is the proxy, whatever else is sent.
        let h = headers(&[("forwarded", "for=192.0.2.66"), ("x-real-ip", "192.0.2.77")]);
        assert_eq!(proxies.resolve(ip("10.0.0.1"), &h), ip("10.0.0.1"));

        let proxies = trusted_via(&["10.0.0.0/8"], ClientIpHeader::Forwarded);
        let h = headers(&[
            ("forwarded", "for=203.0.113.9"),
            ("x-forwarded-for", "192.0.2.66"),
        ]);
        assert_eq!(proxies.resolve(ip("10.0.0.1"), &h), ip("203.0.113.9"));

        let proxies = trusted_via(&["10.0.0.0/8"], ClientIpHeader::XRealIp);
        let h = headers(&[
            ("x-real-ip", "203.0.113.9"),
            ("x-forwarded-for", "192.0.2.66"),
            ("forwarded", "for=192.0.2.67"),
        ]);
        assert_eq!(proxies.resolve(ip("10.0.0.1"), &h), ip("203.0.113.9"));
    }

    #[test]
    fn forwarded_is_walked_right_to_left() {
        let proxies = trusted_via(&["10.0.0.0/8", "fd00::/8"], ClientIpHeader::Forwarded);
        let h = headers(&[(
            "forwarded",
            r#"for=192.0.2.60;proto=http, for="[2001:db8:cafe::17]:4711", for=10.0.0.3"#,
        )]);
        assert_eq!(proxies.resolve(ip("fd00::1"), &h), ip("2001:db8:cafe::17"));
        let h = headers(&[("forwarded", "for=unknown, for=10.0.0.3")]);
        assert_eq!(proxies.resolve(ip("10.0.0.1"), &h), ip("10.0.0.3"));
        let h = headers(&[("forwarded", r#"for="198.51.100.4:80";by=10.0.0.1"#)]);
        assert_eq!(proxies.resolve(ip("10.0.0.1"), &h), ip("198.51.100.4"));
        // An element without `for=` stops the walk like an obfuscated node.
        let h = headers(&[("forwarded", "for=198.51.100.4, proto=https, for=10.0.0.3")]);
        assert_eq!(proxies.resolve(ip("10.0.0.1"), &h), ip("10.0.0.3"));
    }

    #[test]
    fn x_real_ip_is_a_single_address() {
        let proxies = trusted_via(&["10.0.0.0/8"], ClientIpHeader::XRealIp);
        let h = headers(&[("x-real-ip", " 2001:db8::5 ")]);
        assert_eq!(proxies.resolve(ip("10.0.0.1"), &h), ip("2001:db8::5"));
        // Missing, ambiguous or unparseable: the proxy itself.
        for h in [
            HeaderMap::new(),
            headers(&[("x-real-ip", "203.0.113.9"), ("x-real-ip", "203.0.113.10")]),
            headers(&[("x-real-ip", "203.0.113.9, 203.0.113.10")]),
            headers(&[("x-real-ip", "unknown")]),
        ] {
            assert_eq!(proxies.resolve(ip("10.0.0.1"), &h), ip("10.0.0.1"));
        }
        // Not from a trusted proxy: ignored.
        let h = headers(&[("x-real-ip", "203.0.113.9")]);
        assert_eq!(proxies.resolve(ip("198.51.100.1"), &h), ip("198.51.100.1"));
    }

    #[test]
    fn ipv4_mapped_addresses_are_normalized() {
        let proxies = trusted(&["10.0.0.0/8"]);
        assert_eq!(
            TrustedProxies::default().resolve(ip("::ffff:198.51.100.1"), &HeaderMap::new()),
            ip("198.51.100.1")
        );
        // A mapped peer matches an IPv4 trusted network.
        let h = headers(&[("x-forwarded-for", "::ffff:203.0.113.9")]);
        assert_eq!(
            proxies.resolve(ip("::ffff:10.0.0.1"), &h),
            ip("203.0.113.9")
        );
    }
}
