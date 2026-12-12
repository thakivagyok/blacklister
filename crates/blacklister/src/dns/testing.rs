//! An in-process fake DNS server for tests.
//!
//! [`FakeDns`] answers UDP and TCP queries on `127.0.0.1` with an ephemeral port, from a
//! [`DnsScript`] that says per name what to answer: A and TXT records, NODATA, NXDOMAIN,
//! SERVFAIL, REFUSED, no answer at all (a timeout for the client), a delay, or a truncated
//! UDP answer (so that the client repeats the query over TCP). Names that are not scripted
//! are NXDOMAIN, like an RBL zone that does not list an address. The script can be changed
//! while the server runs, and every query is logged.
//!
//! ```ignore
//! let zone: RblZone = "bl.test".parse()?;
//! let listed: IpAddr = "192.0.2.99".parse()?;
//! let dns = DnsScript::new()
//!     .rbl_test_points(&zone)
//!     .listed(&zone, listed, [Ipv4Addr::new(127, 0, 0, 2)])
//!     .start()
//!     .await?;
//! let resolver = dns.resolver()?;
//! // ... later the listing disappears:
//! dns.edit(|script| script.remove(query_name(listed, &zone)));
//! ```

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use blacklister_core::domain::{
    NEGATIVE_TEST_V4, NEGATIVE_TEST_V6, POSITIVE_TEST_V4, POSITIVE_TEST_V6, RblZone, query_name,
};
use hickory_resolver::proto::{
    op::{Edns, Message, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, SOA, TXT},
    },
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
};

use super::{DnsConfig, DnsConfigError, HickoryResolver};

/// TTL of scripted records unless [`DnsScript::ttl`] changes it. Deliberately long, so that
/// tests notice when the resolver's cache caps do not work.
pub(crate) const DEFAULT_TTL: u32 = 3_600;

/// Per-attempt timeout of [`FakeDns::resolver_config`].
pub(crate) const TEST_TIMEOUT: Duration = Duration::from_millis(500);

/// TXT text of the positive test points added by [`DnsScript::rbl_test_points`].
pub(crate) const TEST_POINT_TXT: &str = "RFC 5782 test point";

/// How the server answers one name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Reply {
    /// NOERROR with the scripted records of the queried type, or NODATA if there are none.
    #[default]
    Records,
    NxDomain,
    ServFail,
    Refused,
    /// Never answer.
    Silence,
}

/// The script of one name.
#[derive(Debug, Clone, Default)]
struct NameScript {
    reply: Reply,
    a: Vec<Ipv4Addr>,
    /// One entry per TXT record, each a list of character strings.
    txt: Vec<Vec<String>>,
    delay: Option<Duration>,
    truncate_udp: bool,
}

/// What [`FakeDns`] answers, per name. Every method takes and returns the script, so
/// scripts are written as one chain.
///
/// Names are case-insensitive and may be given with or without the trailing dot; a
/// [`QueryName`](blacklister_core::domain::QueryName) can be passed directly.
#[derive(Debug, Clone)]
pub(crate) struct DnsScript {
    names: HashMap<String, NameScript>,
    ttl: u32,
}

impl Default for DnsScript {
    fn default() -> Self {
        Self {
            names: HashMap::new(),
            ttl: DEFAULT_TTL,
        }
    }
}

impl DnsScript {
    /// An empty script: every name is NXDOMAIN.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Starts a [`FakeDns`] serving this script.
    pub(crate) async fn start(self) -> io::Result<FakeDns> {
        FakeDns::start(self).await
    }

    /// Adds A records to `name` (which then exists).
    pub(crate) fn a(
        mut self,
        name: impl AsRef<str>,
        addresses: impl IntoIterator<Item = Ipv4Addr>,
    ) -> Self {
        let entry = self.entry(name);
        entry.reply = Reply::Records;
        entry.a.extend(addresses);
        self
    }

    /// Adds one TXT record made of `strings` to `name` (which then exists). Strings longer than
    /// 255 bytes are split into several character strings.
    pub(crate) fn txt(
        mut self,
        name: impl AsRef<str>,
        strings: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let entry = self.entry(name);
        entry.reply = Reply::Records;
        entry
            .txt
            .push(strings.into_iter().map(Into::into).collect());
        self
    }

    /// Makes `name` exist without records: NOERROR with an empty answer (NODATA) for every
    /// type.
    pub(crate) fn nodata(mut self, name: impl AsRef<str>) -> Self {
        let entry = self.entry(name);
        *entry = NameScript {
            delay: entry.delay,
            truncate_udp: entry.truncate_udp,
            ..NameScript::default()
        };
        self
    }

    /// Answers NXDOMAIN for `name` (also the default for names not in the script).
    pub(crate) fn nxdomain(self, name: impl AsRef<str>) -> Self {
        self.reply(name, Reply::NxDomain)
    }

    /// Answers SERVFAIL for `name`.
    pub(crate) fn servfail(self, name: impl AsRef<str>) -> Self {
        self.reply(name, Reply::ServFail)
    }

    /// Answers REFUSED for `name`.
    pub(crate) fn refused(self, name: impl AsRef<str>) -> Self {
        self.reply(name, Reply::Refused)
    }

    /// Never answers queries for `name`: the client times out.
    pub(crate) fn no_response(self, name: impl AsRef<str>) -> Self {
        self.reply(name, Reply::Silence)
    }

    /// Delays every answer for `name` by `delay`.
    pub(crate) fn delay(mut self, name: impl AsRef<str>, delay: Duration) -> Self {
        self.entry(name).delay = Some(delay);
        self
    }

    /// Answers UDP queries for `name` with an empty truncated (TC) response, so that the full
    /// answer is only available over TCP.
    pub(crate) fn truncate_udp(mut self, name: impl AsRef<str>) -> Self {
        self.entry(name).truncate_udp = true;
        self
    }

    /// Forgets everything about `name`, which becomes NXDOMAIN again.
    pub(crate) fn remove(mut self, name: impl AsRef<str>) -> Self {
        self.names.remove(&normalize(name.as_ref()));
        self
    }

    /// Sets the TTL of all records and of the SOA in negative answers.
    pub(crate) fn ttl(mut self, ttl: u32) -> Self {
        self.ttl = ttl;
        self
    }

    /// Lists `ip` in `zone` with the return `codes` (IPv6 addresses in nibble form).
    pub(crate) fn listed(
        self,
        zone: &RblZone,
        ip: IpAddr,
        codes: impl IntoIterator<Item = Ipv4Addr>,
    ) -> Self {
        self.a(query_name(ip, zone), codes)
    }

    /// Lists `ip` in `zone` with the return `codes` and a TXT explanation.
    pub(crate) fn listed_with_txt(
        self,
        zone: &RblZone,
        ip: IpAddr,
        codes: impl IntoIterator<Item = Ipv4Addr>,
        txt: &str,
    ) -> Self {
        let name = query_name(ip, zone);
        self.a(&name, codes).txt(&name, [txt])
    }

    /// Adds the RFC 5782 test points of a healthy zone: `127.0.0.2` and `::ffff:7f00:2`
    /// listed with `127.0.0.2` (and a TXT record), `127.0.0.1` and `::ffff:7f00:1` NXDOMAIN.
    pub(crate) fn rbl_test_points(self, zone: &RblZone) -> Self {
        let listed = [POSITIVE_TEST_V4];
        self.listed_with_txt(zone, IpAddr::V4(POSITIVE_TEST_V4), listed, TEST_POINT_TXT)
            .listed_with_txt(zone, IpAddr::V6(POSITIVE_TEST_V6), listed, TEST_POINT_TXT)
            .nxdomain(query_name(IpAddr::V4(NEGATIVE_TEST_V4), zone))
            .nxdomain(query_name(IpAddr::V6(NEGATIVE_TEST_V6), zone))
    }

    fn entry(&mut self, name: impl AsRef<str>) -> &mut NameScript {
        self.names.entry(normalize(name.as_ref())).or_default()
    }

    fn reply(mut self, name: impl AsRef<str>, reply: Reply) -> Self {
        self.entry(name).reply = reply;
        self
    }
}

/// Lowercase with a trailing dot.
fn normalize(name: &str) -> String {
    let mut name = name.trim().to_ascii_lowercase();
    if !name.ends_with('.') {
        name.push('.');
    }
    name
}

/// The transport a query arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    /// UDP.
    Udp,
    /// TCP.
    Tcp,
}

/// One query received by [`FakeDns`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoggedQuery {
    /// The queried name, lowercase with a trailing dot.
    pub(crate) name: String,
    /// The queried type.
    pub(crate) record_type: RecordType,
    /// The transport the query arrived on.
    pub(crate) transport: Transport,
}

/// State shared between the handle and the server tasks.
#[derive(Debug)]
struct Shared {
    script: Mutex<DnsScript>,
    log: Mutex<Vec<LoggedQuery>>,
}

/// An answer to send, after an optional delay.
struct Planned {
    bytes: Vec<u8>,
    delay: Option<Duration>,
}

/// A running fake DNS server; it stops when dropped.
#[derive(Debug)]
pub(crate) struct FakeDns {
    addr: SocketAddr,
    shared: Arc<Shared>,
    /// The UDP and TCP server tasks, aborted on drop.
    _tasks: JoinSet<()>,
}

impl FakeDns {
    /// Binds UDP and TCP on the same ephemeral port of `127.0.0.1` and starts serving
    /// `script`. Must be called inside a Tokio runtime.
    pub(crate) async fn start(script: DnsScript) -> io::Result<Self> {
        let (udp, tcp) = bind_pair().await?;
        let addr = udp.local_addr()?;
        let shared = Arc::new(Shared {
            script: Mutex::new(script),
            log: Mutex::new(Vec::new()),
        });

        let mut tasks = JoinSet::new();
        tasks.spawn(serve_udp(Arc::new(udp), Arc::clone(&shared)));
        tasks.spawn(serve_tcp(tcp, Arc::clone(&shared)));
        Ok(Self {
            addr,
            shared,
            _tasks: tasks,
        })
    }

    /// The address (UDP and TCP) the server listens on.
    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Changes the script while the server runs.
    pub(crate) fn edit(&self, change: impl FnOnce(DnsScript) -> DnsScript) {
        let mut script = lock(&self.shared.script);
        let current = std::mem::take(&mut *script);
        *script = change(current);
    }

    /// Every query received so far, in order.
    pub(crate) fn queries(&self) -> Vec<LoggedQuery> {
        lock(&self.shared.log).clone()
    }

    /// The number of queries received for `name` (any type, any transport).
    pub(crate) fn query_count(&self, name: impl AsRef<str>) -> usize {
        let name = normalize(name.as_ref());
        lock(&self.shared.log)
            .iter()
            .filter(|query| query.name == name)
            .count()
    }

    /// Forgets the queries received so far.
    pub(crate) fn clear_queries(&self) {
        lock(&self.shared.log).clear();
    }

    /// A resolver configuration for this server: one attempt of [`TEST_TIMEOUT`], TCP
    /// fallback, no caching.
    pub(crate) fn resolver_config(&self) -> DnsConfig {
        DnsConfig {
            timeout: TEST_TIMEOUT,
            attempts: NonZeroU32::MIN,
            cache_max_ttl: Duration::ZERO,
            cache_max_negative_ttl: Duration::ZERO,
            ..DnsConfig::new([self.addr])
        }
    }

    /// A [`HickoryResolver`] built from [`Self::resolver_config`].
    pub(crate) fn resolver(&self) -> Result<HickoryResolver, DnsConfigError> {
        HickoryResolver::new(&self.resolver_config())
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Binds a UDP socket on an ephemeral port and a TCP listener on the same port.
async fn bind_pair() -> io::Result<(UdpSocket, TcpListener)> {
    let mut last_error = None;
    for _ in 0..32 {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = udp.local_addr()?;
        match TcpListener::bind(addr).await {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| io::Error::other("no free port")))
}

async fn serve_udp(socket: Arc<UdpSocket>, shared: Arc<Shared>) {
    let mut replies = JoinSet::new();
    let mut buffer = vec![0; 4_096];
    loop {
        // Errors such as ICMP port unreachable from a vanished client concern one datagram.
        let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
            continue;
        };
        while replies.try_join_next().is_some() {}
        let Some(planned) = buffer
            .get(..len)
            .and_then(|request| shared.answer(request, Transport::Udp))
        else {
            continue;
        };
        let socket = Arc::clone(&socket);
        replies.spawn(async move {
            if let Some(delay) = planned.delay {
                tokio::time::sleep(delay).await;
            }
            // The client may be gone; nothing to do about it.
            let _ = socket.send_to(&planned.bytes, peer).await;
        });
    }
}

async fn serve_tcp(listener: TcpListener, shared: Arc<Shared>) {
    let mut connections = JoinSet::new();
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        while connections.try_join_next().is_some() {}
        connections.spawn(serve_tcp_connection(stream, Arc::clone(&shared)));
    }
}

/// Serves length-prefixed queries (RFC 1035 section 4.2.2) until the client disconnects.
async fn serve_tcp_connection(mut stream: TcpStream, shared: Arc<Shared>) {
    loop {
        let Ok(len) = stream.read_u16().await else {
            return;
        };
        let mut request = vec![0; usize::from(len)];
        if stream.read_exact(&mut request).await.is_err() {
            return;
        }
        let Some(planned) = shared.answer(&request, Transport::Tcp) else {
            continue;
        };
        if let Some(delay) = planned.delay {
            tokio::time::sleep(delay).await;
        }
        let Ok(len) = u16::try_from(planned.bytes.len()) else {
            return;
        };
        if stream.write_all(&len.to_be_bytes()).await.is_err()
            || stream.write_all(&planned.bytes).await.is_err()
        {
            return;
        }
    }
}

impl Shared {
    /// Logs a query and builds the scripted answer, if any.
    fn answer(&self, request: &[u8], transport: Transport) -> Option<Planned> {
        let request = Message::from_vec(request).ok()?;
        let query = request.queries.first()?;
        let name = normalize(&query.name().to_ascii());
        lock(&self.log).push(LoggedQuery {
            name: name.clone(),
            record_type: query.query_type(),
            transport,
        });

        let (script, ttl) = {
            let script = lock(&self.script);
            let entry = script
                .names
                .get(&name)
                .cloned()
                .unwrap_or_else(|| NameScript {
                    reply: Reply::NxDomain,
                    ..NameScript::default()
                });
            (entry, script.ttl)
        };

        let mut response = Message::response(request.metadata.id, request.metadata.op_code);
        response.metadata.authoritative = true;
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.metadata.recursion_available = true;
        response.add_queries(request.queries.iter().cloned());
        if request.edns.is_some() {
            let mut edns = Edns::new();
            edns.set_max_payload(1_232);
            response.set_edns(edns);
        }

        let owner = query.name().clone();
        match script.reply {
            Reply::Silence => return None,
            Reply::NxDomain => {
                response.metadata.response_code = ResponseCode::NXDomain;
                response.add_authority(soa(&owner, ttl));
            }
            Reply::ServFail => response.metadata.response_code = ResponseCode::ServFail,
            Reply::Refused => response.metadata.response_code = ResponseCode::Refused,
            Reply::Records if transport == Transport::Udp && script.truncate_udp => {
                response.metadata.truncation = true;
            }
            Reply::Records => {
                let answers = records(&script, &owner, query.query_type(), ttl);
                if answers.is_empty() {
                    response.add_authority(soa(&owner, ttl));
                } else {
                    response.add_answers(answers);
                }
            }
        }

        Some(Planned {
            bytes: response.to_vec().ok()?,
            delay: script.delay,
        })
    }
}

/// The scripted records of `record_type`.
fn records(script: &NameScript, owner: &Name, record_type: RecordType, ttl: u32) -> Vec<Record> {
    let data: Vec<RData> = match record_type {
        RecordType::A => script.a.iter().map(|ip| RData::A(A(*ip))).collect(),
        RecordType::TXT => script
            .txt
            .iter()
            .filter_map(|strings| {
                let parts = strings
                    .iter()
                    .flat_map(|string| string.as_bytes().chunks(255))
                    .map(<[u8]>::to_vec);
                TXT::try_new(parts).ok().map(RData::TXT)
            })
            .collect(),
        _ => Vec::new(),
    };
    data.into_iter()
        .map(|rdata| Record::from_rdata(owner.clone(), ttl, rdata))
        .collect()
}

/// The SOA of a negative answer, owned by the last two labels of the queried name; its
/// minimum (the negative TTL) is `ttl`.
fn soa(name: &Name, ttl: u32) -> Record {
    let apex = name.trim_to(2);
    let soa = SOA::new(Name::root(), Name::root(), 1, 3_600, 600, 86_400, ttl);
    Record::from_rdata(apex, ttl, RData::SOA(soa))
}
