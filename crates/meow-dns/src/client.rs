//! Internal DNS client transports — UDP, TCP, DoT, DoH.
//!
//! Sockets are created through a pluggable [`SocketFactory`] so the caller
//! (e.g. an Android VPN service) can intercept fd creation and call
//! `protect()` before the socket is used. This is the reason the project
//! ships its own DNS client instead of relying on `hickory-resolver`.

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use std::collections::{hash_map::Entry, HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

#[cfg(all(test, feature = "encrypted"))]
#[path = "encrypted_proxy_tests.rs"]
mod encrypted_proxy_tests;

#[cfg(feature = "encrypted")]
use {
    parking_lot::Mutex,
    rustls::pki_types::ServerName,
    std::convert::TryFrom,
    std::time::Instant,
    tokio_rustls::{client::TlsStream, TlsConnector},
};

/// Default per-query timeout (matches the hickory-resolver value previously
/// used in `Resolver::build_*`).
pub const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(5);

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Factory that creates the raw sockets the DNS client transports run on.
///
/// Implementations may call platform-specific hooks (Android `protect()`,
/// Linux `SO_MARK`, …) before returning the socket so DNS traffic bypasses
/// the local VPN tunnel.
pub trait SocketFactory: Send + Sync + 'static {
    /// Bind an unconnected UDP socket. Implementations typically bind to
    /// `0.0.0.0:0`.
    fn bind_udp(&self) -> BoxFuture<'_, io::Result<UdpSocket>>;

    /// Open an outbound TCP connection to `addr`.
    fn connect_tcp(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>>;
}

/// Tokio default factory: routes through [`meow_common::bind_udp`] /
/// [`meow_common::connect_tcp`] so the Android `VpnService.protect(fd)`
/// hook (when installed) covers DNS upstream sockets too.
struct DefaultSocketFactory;

impl SocketFactory for DefaultSocketFactory {
    fn bind_udp(&self) -> BoxFuture<'_, io::Result<UdpSocket>> {
        Box::pin(async {
            // Bind to v4 unspecified; this is fine because we always
            // `connect()` the socket before sending, and connect() will
            // re-resolve the local address family.
            meow_common::bind_udp(SocketAddr::from(([0u8; 4], 0))).await
        })
    }

    fn connect_tcp(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>> {
        Box::pin(async move { meow_common::connect_tcp(addr).await })
    }
}

static SOCKET_FACTORY: OnceLock<Arc<dyn SocketFactory>> = OnceLock::new();
static DEFAULT_FACTORY: DefaultSocketFactory = DefaultSocketFactory;

/// Install a custom [`SocketFactory`]. Can only be called once; subsequent
/// calls return the supplied factory unchanged so the caller can detect the
/// programming error.
pub fn set_socket_factory(factory: Arc<dyn SocketFactory>) -> Result<(), Arc<dyn SocketFactory>> {
    SOCKET_FACTORY.set(factory)
}

fn factory() -> &'static dyn SocketFactory {
    match SOCKET_FACTORY.get() {
        Some(f) => f.as_ref(),
        None => &DEFAULT_FACTORY,
    }
}

/// All errors produced by the internal DNS client.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("dns proto: {0}")]
    Proto(#[from] hickory_proto::ProtoError),
    #[error("dns decode: {0}")]
    Decode(#[from] hickory_proto::serialize::binary::DecodeError),
    #[error("query timed out after {0:?}")]
    Timeout(Duration),
    #[error("invalid response: {0}")]
    Protocol(&'static str),
    #[error("tls: {0}")]
    Tls(String),
    #[error("upstream returned rcode {0:?}")]
    Rcode(hickory_proto::op::ResponseCode),
}

/// Optional proxy adapter for routing DNS queries through. When set, the
/// TCP exchange is performed via `proxy.dial_tcp` instead of
/// `factory().connect_tcp` — see ADR-0012 (issue #67 phase 2).
pub type DnsProxy = Arc<dyn meow_common::Proxy>;

/// A single DNS upstream the resolver can query.
pub struct DnsClient {
    transport: Transport,
    timeout: Duration,
    proxy: Option<DnsProxy>,
    label: Option<Arc<str>>,
}

enum Transport {
    Udp {
        addr: SocketAddr,
    },
    Tcp {
        addr: SocketAddr,
    },
    #[cfg(feature = "encrypted")]
    Dot {
        addr: SocketAddr,
        sni: Arc<str>,
        tls: Arc<rustls::ClientConfig>,
    },
    #[cfg(feature = "encrypted")]
    Doh {
        addr: SocketAddr,
        sni: Arc<str>,
        path: Arc<str>,
        tls: Arc<rustls::ClientConfig>,
        pool: Arc<Mutex<Vec<PooledDohConn>>>,
    },
    RCode {
        code: ResponseCode,
    },
}

impl DnsClient {
    /// Plain DNS over UDP.
    pub fn udp(addr: SocketAddr) -> Self {
        Self {
            transport: Transport::Udp { addr },
            timeout: DEFAULT_QUERY_TIMEOUT,
            proxy: None,
            label: None,
        }
    }

    /// Plain DNS over TCP (RFC 7766 length-prefixed framing).
    pub fn tcp(addr: SocketAddr) -> Self {
        Self {
            transport: Transport::Tcp { addr },
            timeout: DEFAULT_QUERY_TIMEOUT,
            proxy: None,
            label: None,
        }
    }

    /// Synthetic DNS response with a fixed response code and no answers.
    pub fn rcode(code: ResponseCode) -> Self {
        Self {
            transport: Transport::RCode { code },
            timeout: DEFAULT_QUERY_TIMEOUT,
            proxy: None,
            label: None,
        }
    }

    /// DNS over TLS (RFC 7858).
    #[cfg(feature = "encrypted")]
    pub fn dot(addr: SocketAddr, sni: &str) -> Self {
        Self {
            transport: Transport::Dot {
                addr,
                sni: Arc::from(sni),
                tls: tls_client_config("dot"),
            },
            timeout: DEFAULT_QUERY_TIMEOUT,
            proxy: None,
            label: None,
        }
    }

    /// DNS over HTTPS (RFC 8484) — HTTP/1.1 POST application/dns-message.
    #[cfg(feature = "encrypted")]
    pub fn doh(addr: SocketAddr, sni: &str, path: &str) -> Self {
        Self {
            transport: Transport::Doh {
                addr,
                sni: Arc::from(sni),
                path: Arc::from(path),
                tls: tls_client_config("doh"),
                pool: Arc::new(Mutex::new(Vec::new())),
            },
            timeout: DEFAULT_QUERY_TIMEOUT,
            proxy: None,
            label: None,
        }
    }

    /// Override the per-query timeout.
    pub fn with_timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }

    /// Route this client's exchanges through `proxy` (issue #67 phase 2).
    ///
    /// When set:
    /// - TCP / DoT / DoH exchanges use `proxy.dial_tcp` instead of opening
    ///   a direct TCP connection.
    /// - UDP exchanges fall through to TCP-over-proxy, since most proxy
    ///   adapters can't relay arbitrary UDP. The fallback matches the
    ///   semantics in ADR-0012.
    pub fn with_proxy(mut self, proxy: DnsProxy) -> Self {
        self.proxy = Some(proxy);
        self
    }

    /// Override the API/UI label used to report this upstream in DNS results.
    pub fn with_upstream_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(Arc::from(label.into()));
        self
    }

    /// Whether this client's exchanges are routed through a proxy adapter
    /// (`with_proxy`). Exposed so config-layer tests can assert that
    /// `#PROXY`-tagged nameserver entries actually got their adapter wired.
    pub fn is_proxied(&self) -> bool {
        self.proxy.is_some()
    }

    /// Human-readable upstream identifier for API/UI surfaces.
    pub fn upstream_label(&self) -> String {
        let mut label = if let Some(label) = &self.label {
            label.to_string()
        } else {
            match &self.transport {
                Transport::Udp { addr } | Transport::Tcp { addr } => socket_label(*addr, 53),
                Transport::RCode { code } => format!("rcode:{code:?}"),
                #[cfg(feature = "encrypted")]
                Transport::Dot { addr, sni, .. } => {
                    if sni.is_empty() {
                        format!("tls://{}", socket_label(*addr, 853))
                    } else if addr.port() == 853 {
                        format!("tls://{sni}")
                    } else {
                        format!("tls://{sni}:{}", addr.port())
                    }
                }
                #[cfg(feature = "encrypted")]
                Transport::Doh {
                    addr, sni, path, ..
                } => {
                    if sni.is_empty() {
                        format!("https://{}", socket_label(*addr, 443))
                    } else if path.as_ref() == "/dns-query" {
                        if addr.port() == 443 {
                            format!("https://{sni}")
                        } else {
                            format!("https://{sni}:{}", addr.port())
                        }
                    } else if addr.port() == 443 {
                        format!("https://{sni}{path}")
                    } else {
                        format!("https://{sni}:{}{path}", addr.port())
                    }
                }
            }
        };
        if self.proxy.is_some() {
            label.push_str("#PROXY");
        }
        label
    }

    /// Send a query for `(name, record_type)` and return the parsed response
    /// `Message`. The response transaction ID, message type, opcode, and
    /// question must match the request before any response flags or records
    /// are used.
    pub async fn query(&self, name: &str, record_type: RecordType) -> Result<Message, ClientError> {
        let id: u16 = rand::random();
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        let parsed: Name = name
            .parse()
            .map_err(|_| ClientError::Protocol("invalid query name"))?;
        let query = Query::query(parsed, record_type);
        if let Transport::RCode { code } = &self.transport {
            let mut resp = Message::new(id, MessageType::Response, OpCode::Query);
            resp.metadata.recursion_desired = true;
            resp.metadata.recursion_available = true;
            resp.metadata.response_code = *code;
            resp.add_query(query);
            return Ok(resp);
        }
        msg.add_query(query.clone());
        let wire = msg.to_bytes()?;
        let expected = ExpectedResponse { id, query };
        tokio::time::timeout(self.timeout, self.exchange(&wire, &expected))
            .await
            .map_err(|_| ClientError::Timeout(self.timeout))?
    }

    /// Convenience: query `A` and `AAAA` in parallel (or `A` only when `ipv6`
    /// is `false`), merge addresses, and return `(addrs, min_ttl)`.
    /// Empty answer set returns `Ok((vec![], _))`; upstream SERVFAIL surfaces
    /// as `ClientError::Rcode`.
    pub async fn lookup_ip(&self, name: &str) -> Result<(Vec<IpAddr>, Duration), ClientError> {
        self.lookup_ip_with_ipv6(name, true).await
    }

    /// Query `A` (and `AAAA` when `ipv6` is `true`) and return `(addrs, min_ttl)`.
    pub async fn lookup_ip_with_ipv6(
        &self,
        name: &str,
        ipv6: bool,
    ) -> Result<(Vec<IpAddr>, Duration), ClientError> {
        if !ipv6 {
            let msg = self.query(name, RecordType::A).await?;
            let (addrs, ttl) = relevant_ip_answers(&msg);
            return Ok((addrs, Duration::from_secs(u64::from(ttl.unwrap_or(0)))));
        }
        let (a, aaaa) = tokio::join!(
            self.query(name, RecordType::A),
            self.query(name, RecordType::AAAA),
        );
        let mut addrs = Vec::new();
        let mut min_ttl: Option<u32> = None;
        let mut had_any_ok = false;
        let mut last_err: Option<ClientError> = None;
        for r in [a, aaaa] {
            match r {
                Ok(msg) => {
                    had_any_ok = true;
                    let (response_addrs, response_ttl) = relevant_ip_answers(&msg);
                    addrs.extend(response_addrs);
                    if let Some(ttl) = response_ttl {
                        min_ttl = Some(min_ttl.map_or(ttl, |current| current.min(ttl)));
                    }
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        if !had_any_ok {
            return Err(last_err.unwrap_or(ClientError::Protocol("no response")));
        }
        Ok((addrs, Duration::from_secs(u64::from(min_ttl.unwrap_or(0)))))
    }

    async fn exchange(
        &self,
        wire: &[u8],
        expected: &ExpectedResponse,
    ) -> Result<Message, ClientError> {
        match &self.transport {
            Transport::Udp { addr } | Transport::Tcp { addr } if self.proxy.is_some() => {
                let mut stream = connect_stream(*addr, self.proxy.as_ref()).await?;
                write_lp(&mut stream, wire).await?;
                let response = read_lp(&mut stream).await?;
                decode_validated_response(&response, expected)
            }
            Transport::Udp { addr } => udp_exchange(*addr, wire, expected).await,
            Transport::Tcp { addr } => {
                let response = tcp_exchange(*addr, wire).await?;
                decode_validated_response(&response, expected)
            }
            Transport::RCode { .. } => Err(ClientError::Protocol(
                "rcode transport should not perform network exchange",
            )),
            #[cfg(feature = "encrypted")]
            Transport::Dot { addr, sni, tls } => {
                let response =
                    dot_exchange(*addr, sni, Arc::clone(tls), wire, self.proxy.as_ref()).await?;
                decode_validated_response(&response, expected)
            }
            #[cfg(feature = "encrypted")]
            Transport::Doh {
                addr,
                sni,
                path,
                tls,
                pool,
            } => {
                let response = doh_exchange(
                    *addr,
                    sni,
                    path,
                    Arc::clone(tls),
                    pool,
                    wire,
                    self.proxy.as_ref(),
                )
                .await?;
                decode_validated_response(&response, expected)
            }
        }
    }
}

struct ExpectedResponse {
    id: u16,
    query: Query,
}

fn decode_validated_response(
    wire: &[u8],
    expected: &ExpectedResponse,
) -> Result<Message, ClientError> {
    let response = Message::from_bytes(wire)?;
    validate_response(&response, expected)?;
    Ok(response)
}

fn validate_response(response: &Message, expected: &ExpectedResponse) -> Result<(), ClientError> {
    if response.metadata.id != expected.id {
        return Err(ClientError::Protocol("response ID mismatch"));
    }
    if response.metadata.message_type != MessageType::Response {
        return Err(ClientError::Protocol("received DNS query as response"));
    }
    if response.metadata.op_code != OpCode::Query {
        return Err(ClientError::Protocol("response opcode mismatch"));
    }
    let [question] = response.queries.as_slice() else {
        return Err(ClientError::Protocol("response question count mismatch"));
    };
    if !question.name.eq_ignore_root(&expected.query.name) {
        return Err(ClientError::Protocol("response question name mismatch"));
    }
    if question.query_type != expected.query.query_type {
        return Err(ClientError::Protocol("response question type mismatch"));
    }
    if question.query_class != expected.query.query_class {
        return Err(ClientError::Protocol("response question class mismatch"));
    }
    Ok(())
}

fn socket_label(addr: SocketAddr, default_port: u16) -> String {
    if addr.port() == default_port {
        addr.ip().to_string()
    } else {
        addr.to_string()
    }
}

async fn connect_stream(
    addr: SocketAddr,
    proxy: Option<&DnsProxy>,
) -> Result<Box<dyn meow_common::ProxyConn>, ClientError> {
    let Some(proxy) = proxy else {
        return Ok(Box::new(factory().connect_tcp(addr).await?));
    };
    use meow_common::{ConnType, Metadata, Network};
    let metadata = Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Inner,
        host: smol_str::SmolStr::from(addr.ip().to_string()),
        dst_ip: Some(addr.ip()),
        dst_port: addr.port(),
        ..Default::default()
    };
    // A failed proxy dial returns immediately. It must never expose the DNS
    // query to a direct connection or downgrade an encrypted transport.
    proxy
        .dial_tcp(&metadata)
        .await
        .map_err(|e| ClientError::Io(io::Error::other(format!("dns-via-proxy dial: {e}"))))
}

fn is_unspecified_ipv4_network(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 0)
}

fn ip_from_record(rec: &Record) -> Option<IpAddr> {
    match &rec.data {
        RData::A(a) => Some(IpAddr::V4(a.0)),
        RData::AAAA(a) => Some(IpAddr::V6(a.0)),
        _ => None,
    }
}

fn canonical_name(name: &Name) -> Name {
    let mut canonical = name.to_lowercase();
    canonical.set_fqdn(true);
    canonical
}

struct CnameLink {
    target: Name,
    ttl: u32,
    ambiguous: bool,
}

fn relevant_ip_answers(message: &Message) -> (Vec<IpAddr>, Option<u32>) {
    let Some(question) = message.queries.first() else {
        return (Vec::new(), None);
    };
    if !matches!(question.query_type, RecordType::A | RecordType::AAAA) {
        return (Vec::new(), None);
    }

    // Index CNAME links once, then walk the single chain from QNAME. Besides
    // making answer order irrelevant, this keeps hostile reverse-ordered
    // chains linear instead of repeatedly rescanning every answer.
    let mut cname_links = HashMap::new();
    for record in &message.answers {
        if record.dns_class != question.query_class {
            continue;
        }
        let RData::CNAME(target) = &record.data else {
            continue;
        };
        let owner = canonical_name(&record.name);
        let target = canonical_name(&target.0);
        match cname_links.entry(owner) {
            Entry::Vacant(entry) => {
                entry.insert(CnameLink {
                    target,
                    ttl: record.ttl,
                    ambiguous: false,
                });
            }
            Entry::Occupied(mut entry) => {
                let link = entry.get_mut();
                if link.target == target {
                    link.ttl = link.ttl.min(record.ttl);
                } else {
                    // Multiple canonical names for one owner violate the
                    // CNAME rules. Do not pick an attacker-controlled branch.
                    link.ambiguous = true;
                }
            }
        }
    }

    let mut reachable = HashSet::new();
    let mut current = canonical_name(&question.name);
    let mut cname_ttl: Option<u32> = None;
    loop {
        if !reachable.insert(current.clone()) {
            // A CNAME loop has no usable terminal address.
            return (Vec::new(), None);
        }
        let Some(link) = cname_links.get(&current) else {
            break;
        };
        if link.ambiguous {
            return (Vec::new(), None);
        }
        cname_ttl = Some(cname_ttl.map_or(link.ttl, |ttl| ttl.min(link.ttl)));
        current = link.target.clone();
    }

    let mut addrs = Vec::new();
    let mut min_ttl = cname_ttl;
    for record in &message.answers {
        if record.dns_class != question.query_class
            || !reachable.contains(&canonical_name(&record.name))
        {
            continue;
        }
        let matches_query = matches!(
            (&record.data, question.query_type),
            (RData::A(_), RecordType::A) | (RData::AAAA(_), RecordType::AAAA)
        );
        if matches_query {
            if let Some(ip) = ip_from_record(record) {
                if !is_unspecified_ipv4_network(ip) {
                    addrs.push(ip);
                    min_ttl = Some(min_ttl.map_or(record.ttl, |ttl| ttl.min(record.ttl)));
                }
            }
        }
    }
    if addrs.is_empty() {
        return (Vec::new(), None);
    }
    (addrs, min_ttl)
}

async fn udp_exchange(
    addr: SocketAddr,
    wire: &[u8],
    expected: &ExpectedResponse,
) -> Result<Message, ClientError> {
    let sock = factory().bind_udp().await?;
    sock.connect(addr).await?;
    sock.send(wire).await?;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = sock.recv(&mut buf).await?;
        let Ok(response) = decode_validated_response(&buf[..n], expected) else {
            // A connected UDP socket only filters the peer tuple. Ignore
            // malformed or unrelated datagrams and keep waiting under the
            // query's original overall timeout.
            continue;
        };
        if response.metadata.truncation {
            let response = tcp_exchange(addr, wire).await?;
            return decode_validated_response(&response, expected);
        }
        return Ok(response);
    }
}

async fn tcp_exchange(addr: SocketAddr, wire: &[u8]) -> Result<Vec<u8>, ClientError> {
    let mut stream = factory().connect_tcp(addr).await?;
    write_lp(&mut stream, wire).await?;
    read_lp(&mut stream).await
}

async fn write_lp<W: AsyncWriteExt + Unpin>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    let len =
        u16::try_from(payload.len()).map_err(|_| io::Error::other("dns message too large"))?;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(payload).await?;
    w.flush().await
}

async fn read_lp<R: AsyncReadExt + Unpin>(r: &mut R) -> Result<Vec<u8>, ClientError> {
    let mut len_buf = [0u8; 2];
    r.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(feature = "encrypted")]
async fn dot_exchange(
    addr: SocketAddr,
    sni: &str,
    tls: Arc<rustls::ClientConfig>,
    wire: &[u8],
    proxy: Option<&DnsProxy>,
) -> Result<Vec<u8>, ClientError> {
    let tcp = connect_stream(addr, proxy).await?;
    let connector = TlsConnector::from(tls);
    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|e| ClientError::Tls(format!("invalid SNI: {e}")))?;
    let mut stream = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| ClientError::Tls(e.to_string()))?;
    write_lp(&mut stream, wire).await?;
    read_lp(&mut stream).await
}

#[cfg(feature = "encrypted")]
const MAX_DOH_HEADER_BYTES: usize = 16 * 1024;
#[cfg(feature = "encrypted")]
const MAX_DOH_RESPONSE_BYTES: usize = 64 * 1024;
#[cfg(feature = "encrypted")]
const DOH_POOL_MAX_IDLE: usize = 4;
#[cfg(feature = "encrypted")]
const DOH_POOL_IDLE_TTL: Duration = Duration::from_secs(30);

#[cfg(feature = "encrypted")]
type DohTlsStream = TlsStream<Box<dyn meow_common::ProxyConn>>;

#[cfg(feature = "encrypted")]
struct PooledDohConn {
    stream: DohTlsStream,
    last_used: Instant,
}

#[cfg(feature = "encrypted")]
fn pop_pooled_doh(pool: &Mutex<Vec<PooledDohConn>>) -> Option<DohTlsStream> {
    let now = Instant::now();
    let mut guard = pool.lock();
    guard.retain(|conn| now.saturating_duration_since(conn.last_used) < DOH_POOL_IDLE_TTL);
    guard.pop().map(|conn| conn.stream)
}

#[cfg(feature = "encrypted")]
fn push_pooled_doh(pool: &Mutex<Vec<PooledDohConn>>, stream: DohTlsStream) {
    let now = Instant::now();
    let mut guard = pool.lock();
    guard.retain(|conn| now.saturating_duration_since(conn.last_used) < DOH_POOL_IDLE_TTL);
    if guard.len() >= DOH_POOL_MAX_IDLE {
        guard.remove(0);
    }
    guard.push(PooledDohConn {
        stream,
        last_used: now,
    });
}

#[cfg(feature = "encrypted")]
async fn connect_doh_tls(
    addr: SocketAddr,
    sni: &str,
    tls: Arc<rustls::ClientConfig>,
    proxy: Option<&DnsProxy>,
) -> Result<DohTlsStream, ClientError> {
    let tcp = connect_stream(addr, proxy).await?;
    let connector = TlsConnector::from(tls);
    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|e| ClientError::Tls(format!("invalid SNI: {e}")))?;
    connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| ClientError::Tls(e.to_string()))
}

#[cfg(feature = "encrypted")]
async fn doh_exchange(
    addr: SocketAddr,
    sni: &str,
    path: &str,
    tls: Arc<rustls::ClientConfig>,
    pool: &Mutex<Vec<PooledDohConn>>,
    wire: &[u8],
    proxy: Option<&DnsProxy>,
) -> Result<Vec<u8>, ClientError> {
    if let Some(stream) = pop_pooled_doh(pool) {
        match doh_exchange_on_stream(stream, sni, path, wire).await {
            Ok((body, reused)) => {
                if let Some(stream) = reused {
                    push_pooled_doh(pool, stream);
                }
                return Ok(body);
            }
            Err(ClientError::Io(_) | ClientError::Tls(_)) => {
                // Pooled connection went stale or half-closed; retry once on a fresh connection.
            }
            Err(err) => return Err(err),
        }
    }

    let stream = connect_doh_tls(addr, sni, tls, proxy).await?;
    let (body, reusable) = doh_exchange_on_stream(stream, sni, path, wire).await?;
    if let Some(stream) = reusable {
        push_pooled_doh(pool, stream);
    }
    Ok(body)
}

#[cfg(feature = "encrypted")]
struct ChunkStreamReader<'a, S> {
    stream: &'a mut S,
    buf: Vec<u8>,
    pos: usize,
}

#[cfg(feature = "encrypted")]
impl<S: AsyncReadExt + Unpin> ChunkStreamReader<'_, S> {
    async fn ensure_byte(&mut self) -> Result<u8, ClientError> {
        while self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
            let mut tmp = [0u8; 1024];
            let n = self.stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(ClientError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "doh: unexpected EOF in chunked body",
                )));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    async fn read_line_crlf(&mut self, max_len: usize) -> Result<String, ClientError> {
        let mut line = Vec::new();
        loop {
            if line.len() >= max_len {
                return Err(ClientError::Protocol(
                    "doh: chunked metadata line too large",
                ));
            }
            let b = self.ensure_byte().await?;
            line.push(b);
            if line.ends_with(b"\r\n") {
                line.truncate(line.len() - 2);
                return String::from_utf8(line)
                    .map_err(|_| ClientError::Protocol("doh: invalid chunked metadata"));
            }
        }
    }

    async fn read_exact_bytes(&mut self, dst: &mut [u8]) -> Result<(), ClientError> {
        let avail = self.buf.len() - self.pos;
        let from_buf = avail.min(dst.len());
        if from_buf > 0 {
            dst[..from_buf].copy_from_slice(&self.buf[self.pos..self.pos + from_buf]);
            self.pos += from_buf;
        }
        if from_buf < dst.len() {
            self.stream.read_exact(&mut dst[from_buf..]).await?;
        }
        Ok(())
    }

    fn is_drained(&self) -> bool {
        self.pos >= self.buf.len()
    }
}

#[cfg(feature = "encrypted")]
async fn read_chunked_body<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    leftover: &[u8],
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), ClientError> {
    let mut reader = ChunkStreamReader {
        stream,
        buf: leftover.to_vec(),
        pos: 0,
    };
    let mut body = Vec::new();
    loop {
        let line = reader.read_line_crlf(1024).await?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ClientError::Protocol("doh: invalid chunk size"))?;
        if chunk_size == 0 {
            loop {
                let trailer = reader.read_line_crlf(4096).await?;
                if trailer.is_empty() {
                    break;
                }
            }
            break;
        }
        if body
            .len()
            .checked_add(chunk_size)
            .is_none_or(|total| total > max_bytes)
        {
            return Err(ClientError::Protocol(
                "doh: response body exceeds 64 KiB limit",
            ));
        }
        let old_len = body.len();
        body.resize(old_len + chunk_size, 0);
        reader.read_exact_bytes(&mut body[old_len..]).await?;
        let mut crlf = [0u8; 2];
        reader.read_exact_bytes(&mut crlf).await?;
        if crlf != *b"\r\n" {
            return Err(ClientError::Protocol("doh: malformed chunk terminator"));
        }
    }
    Ok((body, reader.is_drained()))
}

#[cfg(feature = "encrypted")]
async fn doh_exchange_on_stream(
    mut stream: DohTlsStream,
    sni: &str,
    path: &str,
    wire: &[u8],
) -> Result<(Vec<u8>, Option<DohTlsStream>), ClientError> {
    let head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {sni}\r\n\
         User-Agent: meow-rs\r\n\
         Accept: application/dns-message\r\n\
         Content-Type: application/dns-message\r\n\
         Content-Length: {len}\r\n\
         Connection: keep-alive\r\n\
         \r\n",
        len = wire.len(),
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(wire).await?;
    stream.flush().await?;

    let mut header_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let split = loop {
        if let Some(pos) = find_subseq(&header_buf, b"\r\n\r\n") {
            break pos;
        }
        if header_buf.len() >= MAX_DOH_HEADER_BYTES {
            return Err(ClientError::Protocol("doh: response headers too large"));
        }
        let max_read = (MAX_DOH_HEADER_BYTES - header_buf.len()).min(tmp.len());
        let n = stream.read(&mut tmp[..max_read]).await?;
        if n == 0 {
            if header_buf.is_empty() {
                return Err(ClientError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "doh: peer closed before response",
                )));
            }
            return Err(ClientError::Protocol("doh: missing header terminator"));
        }
        header_buf.extend_from_slice(&tmp[..n]);
    };

    let head_bytes = &header_buf[..split];
    let leftover = &header_buf[split + 4..];
    let head_str =
        std::str::from_utf8(head_bytes).map_err(|_| ClientError::Protocol("doh: bad headers"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or(ClientError::Protocol("doh: empty response"))?;
    // "HTTP/1.1 200 OK" — extract the status code.
    let mut parts = status_line.split_whitespace();
    let _version = parts.next();
    let status = parts.next().unwrap_or("");
    if status != "200" {
        return Err(ClientError::Protocol("doh: non-200 status"));
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut close_requested = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let name = name.trim();
            let val = val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let parsed = val
                    .parse::<usize>()
                    .map_err(|_| ClientError::Protocol("doh: invalid content-length"))?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(ClientError::Protocol("doh: conflicting content-length"));
                    }
                }
                content_length = Some(parsed);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if val
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
                {
                    chunked = true;
                }
            } else if name.eq_ignore_ascii_case("connection")
                && val
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("close"))
            {
                close_requested = true;
            }
        }
    }

    if chunked {
        let (body, clean) =
            read_chunked_body(&mut stream, leftover, MAX_DOH_RESPONSE_BYTES).await?;
        let reusable = if clean && !close_requested {
            Some(stream)
        } else {
            None
        };
        return Ok((body, reusable));
    }

    if let Some(len) = content_length {
        if len > MAX_DOH_RESPONSE_BYTES {
            return Err(ClientError::Protocol(
                "doh: response body exceeds 64 KiB limit",
            ));
        }
        if leftover.len() > len {
            return Ok((leftover[..len].to_vec(), None));
        }
        let mut body = vec![0u8; len];
        body[..leftover.len()].copy_from_slice(leftover);
        if leftover.len() < len {
            stream.read_exact(&mut body[leftover.len()..]).await?;
        }
        let reusable = if close_requested { None } else { Some(stream) };
        return Ok((body, reusable));
    }

    if leftover.len() > MAX_DOH_RESPONSE_BYTES {
        return Err(ClientError::Protocol(
            "doh: response body exceeds 64 KiB limit",
        ));
    }
    let mut body = leftover.to_vec();
    let remaining_cap = (MAX_DOH_RESPONSE_BYTES + 1 - body.len()) as u64;
    (&mut stream)
        .take(remaining_cap)
        .read_to_end(&mut body)
        .await?;
    if body.len() > MAX_DOH_RESPONSE_BYTES {
        return Err(ClientError::Protocol(
            "doh: response body exceeds 64 KiB limit",
        ));
    }
    Ok((body, None))
}

#[cfg(feature = "encrypted")]
fn find_subseq(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    (0..=hay.len() - needle.len()).find(|&i| &hay[i..i + needle.len()] == needle)
}

#[cfg(feature = "encrypted")]
fn tls_client_config(alpn: &str) -> Arc<rustls::ClientConfig> {
    use std::sync::OnceLock;
    static DOT: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    static DOH: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    let slot = match alpn {
        "dot" => &DOT,
        _ => &DOH,
    };
    Arc::clone(slot.get_or_init(|| {
        let root_store = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        // Be explicit about the provider — when both `ring` and `aws_lc_rs`
        // are linked (e.g. by meow-transport's `ech` feature), the default
        // `ClientConfig::builder()` panics on the auto-detect.
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("rustls protocol versions are safe defaults")
            .with_root_certificates(root_store)
            .with_no_client_auth();
        cfg.alpn_protocols = match alpn {
            "dot" => vec![b"dot".to_vec()],
            // h2 first, but the client speaks http/1.1 so include it too.
            _ => vec![b"http/1.1".to_vec()],
        };
        Arc::new(cfg)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::{A, CNAME};
    use hickory_proto::rr::DNSClass;
    use std::net::Ipv4Addr;

    fn expected(name: &str, record_type: RecordType, id: u16) -> ExpectedResponse {
        ExpectedResponse {
            id,
            query: Query::query(name.parse().unwrap(), record_type),
        }
    }

    fn response_for(request: &Message, id: u16) -> Message {
        let mut response = Message::new(id, MessageType::Response, OpCode::Query);
        response.add_queries(request.queries.iter().cloned());
        response
    }

    fn a_record(name: &str, ttl: u32, octets: [u8; 4]) -> Record {
        Record::from_rdata(
            name.parse().unwrap(),
            ttl,
            RData::A(A(Ipv4Addr::from(octets))),
        )
    }

    fn cname_record(name: &str, ttl: u32, target: &str) -> Record {
        Record::from_rdata(
            name.parse().unwrap(),
            ttl,
            RData::CNAME(CNAME(target.parse().unwrap())),
        )
    }

    #[cfg(feature = "encrypted")]
    #[test]
    fn find_subseq_basic() {
        assert_eq!(find_subseq(b"abc\r\n\r\nbody", b"\r\n\r\n"), Some(3));
        assert_eq!(find_subseq(b"abcdef", b"\r\n\r\n"), None);
        assert_eq!(find_subseq(b"", b"x"), None);
    }

    #[tokio::test]
    async fn udp_client_times_out_when_server_does_not_answer() {
        // 문서용 외부 주소도 VPN·DNS 중계기가 응답할 수 있다. 바인딩만 하고
        // 응답하지 않는 루프백 서버로 실제 수신 시간 제한을 검증한다.
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = DnsClient::udp(blackhole.local_addr().unwrap())
            .with_timeout(Duration::from_millis(200));
        let r = client.query("example.test", RecordType::A).await;
        assert!(matches!(r, Err(ClientError::Timeout(_))));
    }

    #[tokio::test]
    async fn rcode_client_returns_noerror_empty_without_network() {
        let client = DnsClient::rcode(ResponseCode::NoError);
        let resp = client.query("example.test", RecordType::A).await.unwrap();
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(resp.answers.is_empty());
        assert_eq!(resp.queries.len(), 1);
    }

    #[test]
    fn response_validation_rejects_mismatched_metadata_and_question() {
        let expected = expected("victim.example", RecordType::A, 0x1234);
        let mut response = Message::new(0x1234, MessageType::Response, OpCode::Query);
        response.add_query(expected.query.clone());
        assert!(validate_response(&response, &expected).is_ok());

        response.metadata.id = 0x4321;
        assert!(matches!(
            validate_response(&response, &expected),
            Err(ClientError::Protocol("response ID mismatch"))
        ));
        response.metadata.id = expected.id;

        response.metadata.message_type = MessageType::Query;
        assert!(matches!(
            validate_response(&response, &expected),
            Err(ClientError::Protocol("received DNS query as response"))
        ));
        response.metadata.message_type = MessageType::Response;

        response.metadata.op_code = OpCode::Status;
        assert!(matches!(
            validate_response(&response, &expected),
            Err(ClientError::Protocol("response opcode mismatch"))
        ));
        response.metadata.op_code = OpCode::Query;

        response.queries[0].name = "other.example".parse().unwrap();
        assert!(matches!(
            validate_response(&response, &expected),
            Err(ClientError::Protocol("response question name mismatch"))
        ));
        response.queries[0].name = expected.query.name.clone();

        response.queries[0].query_type = RecordType::AAAA;
        assert!(matches!(
            validate_response(&response, &expected),
            Err(ClientError::Protocol("response question type mismatch"))
        ));
        response.queries[0].query_type = expected.query.query_type;

        response.queries[0].query_class = DNSClass::CH;
        assert!(matches!(
            validate_response(&response, &expected),
            Err(ClientError::Protocol("response question class mismatch"))
        ));
    }

    #[test]
    fn address_answers_are_limited_to_the_valid_cname_chain() {
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(
            "victim.example".parse().unwrap(),
            RecordType::A,
        ));
        // Deliberately put the terminal address and second CNAME before the
        // first link to prove answer ordering is irrelevant.
        message.add_answer(a_record("target.example", 300, [192, 0, 2, 10]));
        message.add_answer(cname_record("alias.example", 120, "target.example"));
        message.add_answer(a_record("unrelated.example", 1, [6, 6, 6, 6]));
        message.add_answer(cname_record("victim.example", 60, "alias.example"));

        let (addrs, ttl) = relevant_ip_answers(&message);
        assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))]);
        assert_eq!(ttl, Some(60));
    }

    #[test]
    fn unrelated_address_answer_is_not_returned() {
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(
            "victim.example".parse().unwrap(),
            RecordType::A,
        ));
        message.add_answer(a_record("unrelated.example", 30, [6, 6, 6, 6]));

        assert_eq!(relevant_ip_answers(&message), (Vec::new(), None));
    }

    #[test]
    fn cname_loop_is_rejected() {
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(
            "victim.example".parse().unwrap(),
            RecordType::A,
        ));
        message.add_answer(cname_record("victim.example", 60, "alias.example"));
        message.add_answer(cname_record("alias.example", 30, "victim.example"));
        message.add_answer(a_record("alias.example", 300, [192, 0, 2, 10]));

        assert_eq!(relevant_ip_answers(&message), (Vec::new(), None));
    }

    #[test]
    fn conflicting_cname_targets_are_rejected() {
        let mut message = Message::new(7, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(
            "victim.example".parse().unwrap(),
            RecordType::A,
        ));
        message.add_answer(cname_record("victim.example", 60, "first.example"));
        message.add_answer(cname_record("victim.example", 30, "second.example"));
        message.add_answer(a_record("first.example", 300, [192, 0, 2, 10]));
        message.add_answer(a_record("second.example", 300, [192, 0, 2, 11]));

        assert_eq!(relevant_ip_answers(&message), (Vec::new(), None));
    }

    #[tokio::test]
    async fn udp_ignores_wrong_id_before_valid_response() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = server.recv_from(&mut buf).await.unwrap();
            let request = Message::from_bytes(&buf[..len]).unwrap();

            let wrong = response_for(&request, request.metadata.id.wrapping_add(1));
            server
                .send_to(&wrong.to_bytes().unwrap(), peer)
                .await
                .unwrap();
            let valid = response_for(&request, request.metadata.id);
            server
                .send_to(&valid.to_bytes().unwrap(), peer)
                .await
                .unwrap();
        });

        let response = DnsClient::udp(addr)
            .with_timeout(Duration::from_secs(1))
            .query("victim.example", RecordType::A)
            .await
            .unwrap();
        assert_eq!(response.queries[0].query_type, RecordType::A);
    }

    #[tokio::test]
    async fn wrong_id_truncated_udp_response_does_not_trigger_tcp_fallback() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = server.recv_from(&mut buf).await.unwrap();
            let request = Message::from_bytes(&buf[..len]).unwrap();

            let mut wrong = response_for(&request, request.metadata.id.wrapping_add(1));
            wrong.metadata.truncation = true;
            server
                .send_to(&wrong.to_bytes().unwrap(), peer)
                .await
                .unwrap();
            let valid = response_for(&request, request.metadata.id);
            server
                .send_to(&valid.to_bytes().unwrap(), peer)
                .await
                .unwrap();
        });

        DnsClient::udp(addr)
            .with_timeout(Duration::from_secs(1))
            .query("victim.example", RecordType::A)
            .await
            .expect("the valid UDP response must win without a TCP connection");
    }

    #[tokio::test]
    async fn tcp_rejects_mismatched_framed_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_lp(&mut stream).await.unwrap();
            let request = Message::from_bytes(&request).unwrap();
            let wrong = response_for(&request, request.metadata.id.wrapping_add(1));
            write_lp(&mut stream, &wrong.to_bytes().unwrap())
                .await
                .unwrap();
        });

        let result = DnsClient::tcp(addr)
            .with_timeout(Duration::from_secs(1))
            .query("victim.example", RecordType::A)
            .await;
        assert!(matches!(
            result,
            Err(ClientError::Protocol("response ID mismatch"))
        ));
    }

    #[cfg(feature = "encrypted")]
    #[test]
    fn encrypted_upstream_labels_include_scheme() {
        let dot = DnsClient::dot("8.8.8.8:853".parse().unwrap(), "dns.google");
        assert_eq!(dot.upstream_label(), "tls://dns.google");

        let doh = DnsClient::doh(
            "1.1.1.1:443".parse().unwrap(),
            "cloudflare-dns.com",
            "/dns-query",
        );
        assert_eq!(doh.upstream_label(), "https://cloudflare-dns.com");
    }

    #[test]
    fn explicit_upstream_label_overrides_default_label() {
        let client = DnsClient::udp("8.8.8.8:53".parse().unwrap())
            .with_upstream_label("tls://dns.google:853");
        assert_eq!(client.upstream_label(), "tls://dns.google:853");
    }

    #[test]
    fn relevant_ip_answers_filters_unspecified_ipv4_network() {
        let mut message = Message::new(9, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(
            "poisoned.example".parse().unwrap(),
            RecordType::A,
        ));
        message.add_answer(a_record("poisoned.example", 60, [0, 0, 0, 0]));
        message.add_answer(a_record("poisoned.example", 60, [0, 0, 0, 1]));
        message.add_answer(a_record("poisoned.example", 60, [0, 255, 255, 254]));
        assert_eq!(relevant_ip_answers(&message), (Vec::new(), None));

        message.add_answer(a_record("poisoned.example", 120, [93, 184, 216, 34]));
        let (addrs, ttl) = relevant_ip_answers(&message);
        assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
        assert_eq!(ttl, Some(120));
    }

    #[tokio::test]
    async fn lookup_ip_with_ipv6_false_skips_aaaa_query() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let qcount = Arc::new(AtomicUsize::new(0));
        let qcount_srv = Arc::clone(&qcount);
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let Ok(Ok((len, peer))) =
                    tokio::time::timeout(Duration::from_millis(200), server.recv_from(&mut buf))
                        .await
                else {
                    break;
                };
                let req = Message::from_bytes(&buf[..len]).unwrap();
                qcount_srv.fetch_add(1, Ordering::Relaxed);
                assert_eq!(req.queries[0].query_type, RecordType::A);
                let mut resp = response_for(&req, req.metadata.id);
                resp.add_answer(a_record("only4.example", 60, [198, 51, 100, 10]));
                server
                    .send_to(&resp.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });

        let client = DnsClient::udp(addr).with_timeout(Duration::from_secs(1));
        let (ips, _) = client
            .lookup_ip_with_ipv6("only4.example", false)
            .await
            .unwrap();
        srv.await.unwrap();
        assert_eq!(qcount.load(Ordering::Relaxed), 1);
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))]);
    }

    #[cfg(feature = "encrypted")]
    fn loopback_doh_client(addr: SocketAddr, tls: Arc<rustls::ClientConfig>) -> DnsClient {
        DnsClient {
            transport: Transport::Doh {
                addr,
                sni: Arc::from("dns.example"),
                path: Arc::from("/dns-query"),
                tls,
                pool: Arc::new(Mutex::new(Vec::new())),
            },
            timeout: Duration::from_secs(2),
            proxy: None,
            label: None,
        }
    }

    #[cfg(feature = "encrypted")]
    async fn read_http_post_dns_wire<S: AsyncReadExt + Unpin>(stream: &mut S) -> Option<Message> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let b = stream.read_u8().await.ok()?;
            head.push(b);
        }
        let head = String::from_utf8(head).unwrap();
        let len: usize = head
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .unwrap()
            .parse()
            .unwrap();
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.unwrap();
        Some(Message::from_bytes(&body).unwrap())
    }

    #[cfg(feature = "encrypted")]
    #[tokio::test]
    async fn doh_rejects_oversized_responses_and_accepts_chunked() {
        let (client_tls, server_tls) = super::encrypted_proxy_tests::tls_configs();

        for mode in ["content_length", "eof", "chunked_oversized", "chunked_ok"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server_tls = Arc::clone(&server_tls);
            let srv = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream = tokio_rustls::TlsAcceptor::from(server_tls)
                    .accept(tcp)
                    .await
                    .unwrap();
                let req = read_http_post_dns_wire(&mut stream).await.unwrap();
                match mode {
                    "content_length" => {
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                            MAX_DOH_RESPONSE_BYTES + 1
                        );
                        let _ = stream.write_all(header.as_bytes()).await;
                    }
                    "eof" => {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                            .await;
                        let big = vec![0u8; MAX_DOH_RESPONSE_BYTES + 128];
                        let _ = stream.write_all(&big).await;
                        let _ = stream.shutdown().await;
                    }
                    "chunked_oversized" => {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                            .await;
                        let chunk = format!("{:x}\r\n", MAX_DOH_RESPONSE_BYTES + 1);
                        let _ = stream.write_all(chunk.as_bytes()).await;
                    }
                    "chunked_ok" => {
                        let mut resp = response_for(&req, req.metadata.id);
                        resp.add_answer(a_record("chunked.example", 60, [203, 0, 113, 5]));
                        let wire = resp.to_bytes().unwrap();
                        let split = wire.len() / 2;
                        let part1 = &wire[..split];
                        let part2 = &wire[split..];
                        stream
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                            .await
                            .unwrap();
                        stream
                            .write_all(format!("{:x}\r\n", part1.len()).as_bytes())
                            .await
                            .unwrap();
                        stream.write_all(part1).await.unwrap();
                        stream.write_all(b"\r\n").await.unwrap();
                        stream
                            .write_all(format!("{:x}\r\n", part2.len()).as_bytes())
                            .await
                            .unwrap();
                        stream.write_all(part2).await.unwrap();
                        stream.write_all(b"\r\n0\r\n\r\n").await.unwrap();
                        stream.flush().await.unwrap();
                    }
                    _ => unreachable!(),
                }
            });

            let client = loopback_doh_client(addr, Arc::clone(&client_tls));
            let res = client.query("chunked.example", RecordType::A).await;
            if mode == "chunked_ok" {
                let msg = res.expect("chunked DoH response must succeed");
                let (ips, _) = relevant_ip_answers(&msg);
                assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))]);
            } else {
                assert!(
                    matches!(
                        res,
                        Err(ClientError::Protocol(
                            "doh: response body exceeds 64 KiB limit"
                        ))
                    ),
                    "mode {mode} got {res:?}"
                );
            }
            srv.await.unwrap();
        }
    }

    #[cfg(feature = "encrypted")]
    #[tokio::test]
    async fn doh_pools_keep_alive_connection_and_retries_on_stale_close() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (client_tls, server_tls) = super::encrypted_proxy_tests::tls_configs();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let accept_count_srv = Arc::clone(&accept_count);

        let srv = tokio::spawn(async move {
            // Connection 1: handle 2 keep-alive requests, then close immediately.
            let (tcp1, _) = listener.accept().await.unwrap();
            accept_count_srv.fetch_add(1, Ordering::Relaxed);
            let mut s1 = tokio_rustls::TlsAcceptor::from(Arc::clone(&server_tls))
                .accept(tcp1)
                .await
                .unwrap();
            for _ in 0..2 {
                let req = read_http_post_dns_wire(&mut s1).await.unwrap();
                let mut resp = response_for(&req, req.metadata.id);
                resp.add_answer(a_record("pool.example", 60, [198, 51, 100, 1]));
                let wire = resp.to_bytes().unwrap();
                s1.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                        wire.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
                s1.write_all(&wire).await.unwrap();
                s1.flush().await.unwrap();
            }
            let _ = s1.shutdown().await;
            drop(s1);

            // Connection 2: serves retry after pooled connection was closed.
            let (tcp2, _) = listener.accept().await.unwrap();
            accept_count_srv.fetch_add(1, Ordering::Relaxed);
            let mut s2 = tokio_rustls::TlsAcceptor::from(server_tls)
                .accept(tcp2)
                .await
                .unwrap();
            let req = read_http_post_dns_wire(&mut s2).await.unwrap();
            let mut resp = response_for(&req, req.metadata.id);
            resp.add_answer(a_record("pool.example", 60, [198, 51, 100, 2]));
            let wire = resp.to_bytes().unwrap();
            s2.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                    wire.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            s2.write_all(&wire).await.unwrap();
            s2.flush().await.unwrap();
        });

        let client = loopback_doh_client(addr, client_tls);
        let r1 = client.query("pool.example", RecordType::A).await.unwrap();
        let r2 = client.query("pool.example", RecordType::A).await.unwrap();
        assert_eq!(accept_count.load(Ordering::Relaxed), 1);
        assert_eq!(
            relevant_ip_answers(&r1).0,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]
        );
        assert_eq!(
            relevant_ip_answers(&r2).0,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]
        );

        // Give server a tick to complete shutdown of connection 1 so next reuse hits stale close.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let r3 = client.query("pool.example", RecordType::A).await.unwrap();
        assert_eq!(accept_count.load(Ordering::Relaxed), 2);
        assert_eq!(
            relevant_ip_answers(&r3).0,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))]
        );
        srv.await.unwrap();
    }
}
