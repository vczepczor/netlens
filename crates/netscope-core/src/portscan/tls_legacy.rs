//! Legacy TLS probe: does the server still accept TLS 1.0 / 1.1 (or SSL 3.0)
//! or weak cipher suites?
//!
//! `rustls` deliberately cannot speak these, so we send our own minimal
//! ClientHello and read only the server's first flight (`ServerHello`,
//! `Certificate`, … or an `Alert`). The connection is closed right after: no
//! key exchange is completed and no application data is sent.

use std::net::SocketAddr;
use std::time::Duration;

use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::starttls::Endpoint;
use super::tls::{self, TlsInfo, parse_certificate};

pub const SSL30: u16 = 0x0300;
pub const TLS10: u16 = 0x0301;
pub const TLS11: u16 = 0x0302;
pub const TLS12: u16 = 0x0303;

const RECORD_ALERT: u8 = 0x15;
const RECORD_HANDSHAKE: u8 = 0x16;
const HS_CLIENT_HELLO: u8 = 0x01;
const HS_SERVER_HELLO: u8 = 0x02;
const HS_CERTIFICATE: u8 = 0x0b;
const HS_SERVER_KEY_EXCHANGE: u8 = 0x0c;
const HS_SERVER_HELLO_DONE: u8 = 0x0e;
/// Signals secure renegotiation support (RFC 5746); some servers want it.
const EMPTY_RENEGOTIATION_INFO_SCSV: u16 = 0x00ff;
/// Never read more than this from one probe.
const MAX_FLIGHT: usize = 64 * 1024;
/// How many weak suites we try to enumerate per server.
const MAX_WEAK_ROUNDS: usize = 3;

/// Weakness class of a cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WeakClass {
    Null,
    Export,
    Rc4,
    Des,
    TripleDes,
}

impl WeakClass {
    pub fn code(self) -> &'static str {
        match self {
            WeakClass::Null => "NULL",
            WeakClass::Export => "EXPORT",
            WeakClass::Rc4 => "RC4",
            WeakClass::Des => "DES",
            WeakClass::TripleDes => "3DES",
        }
    }
}

struct Suite {
    id: u16,
    name: &'static str,
    weak: Option<WeakClass>,
}

const fn suite(id: u16, name: &'static str, weak: Option<WeakClass>) -> Suite {
    Suite { id, name, weak }
}

/// Every suite we may offer (IANA TLS Cipher Suites registry).
const SUITES: &[Suite] = &[
    // Acceptable legacy suites, offered so that old-but-sane servers answer
    // the TLS 1.0/1.1 probes.
    suite(0xc013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", None),
    suite(0xc014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", None),
    suite(0xc009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", None),
    suite(0xc00a, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", None),
    suite(0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", None),
    suite(0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", None),
    suite(0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA", None),
    suite(0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", None),
    // Weak suites.
    suite(
        0xc011,
        "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
        Some(WeakClass::Rc4),
    ),
    suite(
        0xc007,
        "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
        Some(WeakClass::Rc4),
    ),
    suite(0x0005, "TLS_RSA_WITH_RC4_128_SHA", Some(WeakClass::Rc4)),
    suite(0x0004, "TLS_RSA_WITH_RC4_128_MD5", Some(WeakClass::Rc4)),
    suite(
        0xc012,
        "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
        Some(WeakClass::TripleDes),
    ),
    suite(
        0xc008,
        "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
        Some(WeakClass::TripleDes),
    ),
    suite(
        0x0016,
        "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
        Some(WeakClass::TripleDes),
    ),
    suite(
        0x000a,
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        Some(WeakClass::TripleDes),
    ),
    suite(0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA", Some(WeakClass::Des)),
    suite(0x0009, "TLS_RSA_WITH_DES_CBC_SHA", Some(WeakClass::Des)),
    suite(
        0x0014,
        "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
        Some(WeakClass::Export),
    ),
    suite(
        0x0008,
        "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
        Some(WeakClass::Export),
    ),
    suite(
        0x0006,
        "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
        Some(WeakClass::Export),
    ),
    suite(
        0x0003,
        "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
        Some(WeakClass::Export),
    ),
    suite(0xc010, "TLS_ECDHE_RSA_WITH_NULL_SHA", Some(WeakClass::Null)),
    suite(
        0xc006,
        "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
        Some(WeakClass::Null),
    ),
    suite(0x003b, "TLS_RSA_WITH_NULL_SHA256", Some(WeakClass::Null)),
    suite(0x0002, "TLS_RSA_WITH_NULL_SHA", Some(WeakClass::Null)),
    suite(0x0001, "TLS_RSA_WITH_NULL_MD5", Some(WeakClass::Null)),
];

fn all_suites() -> Vec<u16> {
    SUITES.iter().map(|s| s.id).collect()
}

fn weak_suites() -> Vec<u16> {
    SUITES
        .iter()
        .filter(|s| s.weak.is_some())
        .map(|s| s.id)
        .collect()
}

pub fn suite_name(id: u16) -> String {
    SUITES
        .iter()
        .find(|s| s.id == id)
        .map(|s| s.name.to_owned())
        .unwrap_or_else(|| format!("0x{id:04X}"))
}

/// Weakness class of a suite by its IANA name, if it is one of ours.
pub fn weak_class(name: &str) -> Option<WeakClass> {
    SUITES.iter().find(|s| s.name == name).and_then(|s| s.weak)
}

pub fn version_name(version: u16) -> String {
    match version {
        SSL30 => "SSL 3.0".to_owned(),
        TLS10 => "TLS 1.0".to_owned(),
        TLS11 => "TLS 1.1".to_owned(),
        TLS12 => "TLS 1.2".to_owned(),
        0x0304 => "TLS 1.3".to_owned(),
        other => format!("0x{other:04X}"),
    }
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_u24(out: &mut Vec<u8>, v: usize) {
    let v = u32::try_from(v).unwrap_or(0) & 0x00ff_ffff;
    out.extend_from_slice(&v.to_be_bytes()[1..]);
}

fn push_extension(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    push_u16(out, kind);
    push_u16(out, u16::try_from(data.len()).unwrap_or(0));
    out.extend_from_slice(data);
}

/// A complete ClientHello record offering `version` and `ciphers`.
/// `server_name` is sent as SNI when it is a host name (not an IP).
pub fn client_hello(version: u16, ciphers: &[u16], server_name: Option<&str>) -> Vec<u8> {
    let mut random = [0u8; 32];
    // A predictable random value is harmless here: no keys are derived.
    let _ = SystemRandom::new().fill(&mut random);

    let mut extensions = Vec::new();
    if let Some(name) = server_name.filter(|n| n.parse::<std::net::IpAddr>().is_err())
        && name.len() < 256
        && !name.is_empty()
    {
        let mut sni = Vec::new();
        push_u16(&mut sni, u16::try_from(name.len() + 3).unwrap_or(0));
        sni.push(0); // host_name
        push_u16(&mut sni, u16::try_from(name.len()).unwrap_or(0));
        sni.extend_from_slice(name.as_bytes());
        push_extension(&mut extensions, 0x0000, &sni);
    }
    // supported_groups: x25519, secp256r1, secp384r1 (needed for ECDHE).
    push_extension(
        &mut extensions,
        0x000a,
        &[0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18],
    );
    // ec_point_formats: uncompressed.
    push_extension(&mut extensions, 0x000b, &[0x01, 0x00]);
    if version >= TLS12 {
        // signature_algorithms (TLS 1.2 only).
        let schemes: [u16; 8] = [
            0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501, 0x0201, 0x0203,
        ];
        let mut data = Vec::new();
        push_u16(&mut data, (schemes.len() * 2) as u16);
        for s in schemes {
            push_u16(&mut data, s);
        }
        push_extension(&mut extensions, 0x000d, &data);
    }

    let mut body = Vec::new();
    push_u16(&mut body, version);
    body.extend_from_slice(&random);
    body.push(0); // empty session id
    push_u16(
        &mut body,
        u16::try_from((ciphers.len() + 1) * 2).unwrap_or(0),
    );
    for c in ciphers {
        push_u16(&mut body, *c);
    }
    push_u16(&mut body, EMPTY_RENEGOTIATION_INFO_SCSV);
    body.extend_from_slice(&[0x01, 0x00]); // compression: null only
    push_u16(&mut body, u16::try_from(extensions.len()).unwrap_or(0));
    body.extend_from_slice(&extensions);

    let mut handshake = vec![HS_CLIENT_HELLO];
    push_u24(&mut handshake, body.len());
    handshake.extend_from_slice(&body);

    // Record layer version 3.1 is what real clients send for compatibility.
    let mut record = vec![RECORD_HANDSHAKE];
    push_u16(&mut record, TLS10);
    push_u16(&mut record, u16::try_from(handshake.len()).unwrap_or(0));
    record.extend_from_slice(&handshake);
    record
}

/// Bounds-checked big-endian reader.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    fn u24(&mut self) -> Option<usize> {
        self.take(3)
            .map(|b| (usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2]))
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }
}

/// What the server chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub version: u16,
    pub cipher: u16,
}

/// The server's first flight as far as we read it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Flight {
    pub hello: Option<ServerHello>,
    /// DER certificates, leaf first.
    pub certificates: Vec<Vec<u8>>,
    /// Everything we need has arrived.
    pub complete: bool,
}

/// Result of parsing the bytes received so far.
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// Wait for more bytes.
    Partial(Flight),
    Done(Flight),
    /// The server sent an alert (it refuses what we offered).
    Refused,
    /// Not a TLS answer at all.
    NotTls,
}

fn parse_server_hello(body: &[u8]) -> Option<ServerHello> {
    let mut r = Reader::new(body);
    let version = r.u16()?;
    r.take(32)?; // random
    let sid_len = usize::from(r.u8()?);
    r.take(sid_len)?;
    let cipher = r.u16()?;
    Some(ServerHello { version, cipher })
}

fn parse_certificates(body: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut r = Reader::new(body);
    let total = r.u24()?;
    let mut list = Reader::new(r.take(total)?);
    let mut certs = Vec::new();
    while !list.is_empty() {
        let len = list.u24()?;
        certs.push(list.take(len)?.to_vec());
    }
    Some(certs)
}

/// Parse the server's records (handshake messages may span records).
pub fn parse_flight(bytes: &[u8]) -> Parsed {
    let mut records = Reader::new(bytes);
    let mut handshake = Vec::new();
    while !records.is_empty() {
        let start = records.pos;
        let (Some(kind), Some(major)) = (records.u8(), records.u8()) else {
            break;
        };
        if major != 0x03 || !matches!(kind, RECORD_ALERT | RECORD_HANDSHAKE) {
            return if start == 0 {
                Parsed::NotTls
            } else {
                parse_handshake(&handshake)
            };
        }
        let (Some(_minor), Some(len)) = (records.u8(), records.u16()) else {
            break;
        };
        let Some(payload) = records.take(usize::from(len)) else {
            break; // record not complete yet
        };
        if kind == RECORD_ALERT {
            return Parsed::Refused;
        }
        handshake.extend_from_slice(payload);
    }
    parse_handshake(&handshake)
}

/// Walk the reassembled handshake messages.
fn parse_handshake(handshake: &[u8]) -> Parsed {
    let mut flight = Flight::default();
    let mut r = Reader::new(handshake);
    while !r.is_empty() {
        let (Some(kind), Some(len)) = (r.u8(), r.u24()) else {
            break;
        };
        let Some(body) = r.take(len) else {
            break; // message not complete yet
        };
        match kind {
            HS_SERVER_HELLO => match parse_server_hello(body) {
                Some(hello) => flight.hello = Some(hello),
                None => return Parsed::NotTls,
            },
            HS_CERTIFICATE => {
                flight.certificates = parse_certificates(body).unwrap_or_default();
                flight.complete = true;
            }
            HS_SERVER_KEY_EXCHANGE | HS_SERVER_HELLO_DONE => flight.complete = true,
            _ => {}
        }
        if flight.complete {
            break;
        }
    }
    if flight.complete && flight.hello.is_some() {
        Parsed::Done(flight)
    } else {
        Parsed::Partial(flight)
    }
}

/// Send one ClientHello and read the server's answer. `None` = refused,
/// closed or not TLS.
async fn exchange(endpoint: Endpoint, hello: &[u8], timeout: Duration) -> Option<Flight> {
    let result = tokio::time::timeout(timeout, async {
        let mut stream = endpoint.connect().await?;
        stream.write_all(hello).await.ok()?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                // Closed: keep what we have if the ServerHello arrived.
                return match parse_flight(&buf) {
                    Parsed::Done(f) | Parsed::Partial(f) if f.hello.is_some() => Some(f),
                    _ => None,
                };
            }
            buf.extend_from_slice(&chunk[..n]);
            match parse_flight(&buf) {
                Parsed::Done(flight) => return Some(flight),
                Parsed::Refused | Parsed::NotTls => return None,
                Parsed::Partial(_) if buf.len() >= MAX_FLIGHT => return None,
                Parsed::Partial(_) => {}
            }
        }
    })
    .await;
    // Dropping the stream closes the connection without finishing the handshake.
    result.ok().flatten()
}

/// What the legacy probe learned about one TLS port.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyReport {
    /// Accepted outdated versions, oldest first.
    pub versions: Vec<String>,
    /// Accepted weak cipher suites (IANA names).
    pub weak_ciphers: Vec<String>,
    /// First successful legacy answer (used when rustls could not connect).
    pub flight: Option<Flight>,
}

/// Probe TLS 1.0, TLS 1.1 and weak cipher suites (at most 2 + 3 connections).
pub async fn probe(
    endpoint: Endpoint,
    server_name: Option<&str>,
    timeout: Duration,
) -> LegacyReport {
    let mut report = LegacyReport::default();
    fn note_version(report: &mut LegacyReport, version: u16) {
        if version < TLS12 {
            let name = version_name(version);
            if !report.versions.contains(&name) {
                report.versions.push(name);
            }
        }
    }

    for version in [TLS10, TLS11] {
        let hello = client_hello(version, &all_suites(), server_name);
        if let Some(flight) = exchange(endpoint, &hello, timeout).await
            && let Some(sh) = flight.hello.clone()
        {
            note_version(&mut report, sh.version);
            report.flight.get_or_insert(flight);
        }
    }

    let mut offered = weak_suites();
    for _ in 0..MAX_WEAK_ROUNDS {
        let hello = client_hello(TLS12, &offered, server_name);
        let Some(flight) = exchange(endpoint, &hello, timeout).await else {
            break;
        };
        let Some(sh) = flight.hello.clone() else {
            break;
        };
        if !offered.contains(&sh.cipher) {
            break; // the server picked something we did not offer
        }
        note_version(&mut report, sh.version);
        report.weak_ciphers.push(suite_name(sh.cipher));
        offered.retain(|c| *c != sh.cipher);
        report.flight.get_or_insert(flight);
        if offered.is_empty() {
            break;
        }
    }

    report.versions.sort_by_key(|v| {
        ["SSL 3.0", "TLS 1.0", "TLS 1.1"]
            .iter()
            .position(|x| x == v)
    });
    report
}

/// Build a [`TlsInfo`] for a server that only speaks legacy TLS (rustls
/// could not connect), from the legacy probe's handshake.
pub async fn tls_info(
    report: &LegacyReport,
    addr: SocketAddr,
    server_name: Option<&str>,
) -> Option<TlsInfo> {
    let flight = report.flight.as_ref()?;
    let hello = flight.hello.as_ref()?;
    let certificate = flight
        .certificates
        .first()
        .and_then(|der| parse_certificate(der));
    let trust_problem = if flight.certificates.is_empty() {
        None
    } else {
        let verdict = tls::verify_chain(
            flight.certificates.clone(),
            server_name.map(str::to_owned),
            addr.ip(),
        )
        .await;
        tls::normalize_trust(verdict, certificate.as_ref())
    };
    Some(TlsInfo {
        version: version_name(hello.version),
        cipher_suite: suite_name(hello.cipher),
        chain_length: u32::try_from(flight.certificates.len()).unwrap_or(u32::MAX),
        certificate,
        trust_problem,
        legacy_versions: report.versions.clone(),
        weak_ciphers: report.weak_ciphers.clone(),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::net::TcpListener;

    use super::*;
    use crate::portscan::starttls::StartTlsProtocol;
    use crate::portscan::starttls::tests::{SMTP, Script, speak};

    /// What the mock server sees in a ClientHello.
    fn offered(hello: &[u8]) -> Option<(u16, Vec<u16>)> {
        let mut r = Reader::new(hello);
        r.take(5)?; // record header
        if r.u8()? != HS_CLIENT_HELLO {
            return None;
        }
        r.u24()?;
        let version = r.u16()?;
        r.take(32)?;
        let sid = usize::from(r.u8()?);
        r.take(sid)?;
        let len = usize::from(r.u16()?);
        let mut list = Reader::new(r.take(len)?);
        let mut ciphers = Vec::new();
        while let Some(c) = list.u16() {
            ciphers.push(c);
        }
        Some((version, ciphers))
    }

    fn record(kind: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![kind, 0x03, 0x01];
        push_u16(&mut out, payload.len() as u16);
        out.extend_from_slice(payload);
        out
    }

    fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![kind];
        push_u24(&mut out, body.len());
        out.extend_from_slice(body);
        out
    }

    fn server_flight(version: u16, cipher: u16, cert: &[u8]) -> Vec<u8> {
        let mut hello = Vec::new();
        push_u16(&mut hello, version);
        hello.extend_from_slice(&[7u8; 32]);
        hello.push(0);
        push_u16(&mut hello, cipher);
        hello.push(0);
        let mut certs = Vec::new();
        push_u24(&mut certs, cert.len() + 3);
        push_u24(&mut certs, cert.len());
        certs.extend_from_slice(cert);

        let mut hs = message(HS_SERVER_HELLO, &hello);
        hs.extend(message(HS_CERTIFICATE, &certs));
        hs.extend(message(HS_SERVER_HELLO_DONE, &[]));
        // Split the handshake over two records to exercise reassembly.
        let mid = hs.len() / 2;
        let mut out = record(RECORD_HANDSHAKE, &hs[..mid]);
        out.extend(record(RECORD_HANDSHAKE, &hs[mid..]));
        out
    }

    /// A fake legacy server: accepts `versions` and picks the first cipher
    /// from `preference` that the client offered.
    async fn legacy_server(versions: &'static [u16], preference: &'static [u16]) -> SocketAddr {
        legacy_server_behind(None, versions, preference).await
    }

    /// The same behind a plain-text dialog (greeting, script, last command).
    async fn legacy_server_behind(
        plain: Option<(&'static str, Script, &'static str)>,
        versions: &'static [u16],
        preference: &'static [u16],
    ) -> SocketAddr {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["old.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let der = Arc::new(cert.der().to_vec());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let der = der.clone();
                tokio::spawn(async move {
                    if let Some((greeting, script, then_tls)) = plain
                        && !speak(&mut s, greeting, script, then_tls).await
                    {
                        return;
                    }
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = s.read(&mut buf).await else {
                        return;
                    };
                    let Some((client_version, ciphers)) = offered(&buf[..n]) else {
                        return;
                    };
                    let max = *versions.iter().max().unwrap();
                    let min = *versions.iter().min().unwrap();
                    let chosen_version = client_version.min(max);
                    let cipher = preference.iter().find(|c| ciphers.contains(c));
                    let reply = match cipher {
                        Some(c) if chosen_version >= min => server_flight(chosen_version, *c, &der),
                        // protocol_version / handshake_failure alert
                        _ => record(RECORD_ALERT, &[2, 70]),
                    };
                    let _ = s.write_all(&reply).await;
                });
            }
        });
        addr
    }

    const T: Duration = Duration::from_secs(3);

    #[test]
    fn builds_a_well_formed_client_hello() {
        let hello = client_hello(TLS11, &[0x002f, 0x0005], Some("router.lan"));
        assert_eq!(&hello[..3], &[RECORD_HANDSHAKE, 0x03, 0x01]);
        let record_len = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
        assert_eq!(record_len, hello.len() - 5);
        let (version, ciphers) = offered(&hello).unwrap();
        assert_eq!(version, TLS11);
        assert_eq!(ciphers, [0x002f, 0x0005, EMPTY_RENEGOTIATION_INFO_SCSV]);
        assert!(hello.windows(10).any(|w| w == b"router.lan"));
        // No SNI for IP addresses.
        let by_ip = client_hello(TLS10, &[0x002f], Some("192.168.1.1"));
        assert!(!by_ip.windows(11).any(|w| w == b"192.168.1.1"));
    }

    #[test]
    fn parses_flights_and_alerts() {
        let flight = server_flight(TLS10, 0x0005, b"CERT");
        match parse_flight(&flight) {
            Parsed::Done(f) => {
                assert_eq!(
                    f.hello,
                    Some(ServerHello {
                        version: TLS10,
                        cipher: 0x0005
                    })
                );
                assert_eq!(f.certificates, vec![b"CERT".to_vec()]);
            }
            other => panic!("unexpected {other:?}"),
        }
        // Every truncation is either partial or still parseable – never a panic.
        for cut in 0..flight.len() {
            let _ = parse_flight(&flight[..cut]);
        }
        assert!(matches!(
            parse_flight(&flight[..20]),
            Parsed::Partial(Flight { hello: None, .. })
        ));
        assert_eq!(
            parse_flight(&record(RECORD_ALERT, &[2, 70])),
            Parsed::Refused
        );
        assert_eq!(parse_flight(b"HTTP/1.1 400 Bad Request"), Parsed::NotTls);
        assert_eq!(parse_flight(b"SSH-2.0-OpenSSH"), Parsed::NotTls);
    }

    #[test]
    fn names_and_classes() {
        assert_eq!(suite_name(0x000a), "TLS_RSA_WITH_3DES_EDE_CBC_SHA");
        assert_eq!(suite_name(0x1301), "0x1301");
        assert_eq!(weak_class("TLS_RSA_WITH_RC4_128_MD5"), Some(WeakClass::Rc4));
        assert_eq!(weak_class("TLS_RSA_WITH_AES_128_CBC_SHA"), None);
        assert_eq!(version_name(TLS10), "TLS 1.0");
    }

    #[tokio::test]
    async fn detects_tls10_only_server_with_weak_ciphers() {
        static VERSIONS: [u16; 1] = [TLS10];
        static PREF: [u16; 3] = [0x0005, 0x000a, 0x002f];
        let addr = legacy_server(&VERSIONS, &PREF).await;
        let report = probe(addr.into(), None, T).await;
        assert_eq!(report.versions, ["TLS 1.0"]);
        assert_eq!(
            report.weak_ciphers,
            ["TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"]
        );

        // rustls cannot talk to it, so TlsInfo comes from the legacy flight.
        let info = tls_info(&report, addr, None).await.unwrap();
        assert_eq!(info.version, "TLS 1.0");
        assert_eq!(info.chain_length, 1);
        assert!(info.certificate.unwrap().self_signed);
        assert!(info.trust_problem.is_some());
    }

    #[tokio::test]
    async fn finds_legacy_tls_behind_starttls() {
        static VERSIONS: [u16; 1] = [TLS10];
        static PREF: [u16; 2] = [0x000a, 0x002f];
        let plain = ("220 old ESMTP\r\n", SMTP, "STARTTLS");
        let addr = legacy_server_behind(Some(plain), &VERSIONS, &PREF).await;
        let endpoint = Endpoint {
            addr,
            starttls: Some(StartTlsProtocol::Smtp),
        };
        let report = probe(endpoint, None, T).await;
        assert_eq!(report.versions, ["TLS 1.0"]);
        assert_eq!(report.weak_ciphers, ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]);
        assert!(report.flight.is_some());
    }

    #[tokio::test]
    async fn modern_server_reports_nothing() {
        // A real rustls server: TLS 1.2+ with strong suites only.
        let addr = super::super::tls::tests::tls_server("HTTP/1.1 200 OK\r\n\r\n").await;
        let report = probe(addr.into(), None, T).await;
        assert!(report.versions.is_empty(), "{report:?}");
        assert!(report.weak_ciphers.is_empty(), "{report:?}");
        assert!(report.flight.is_none());
    }

    #[tokio::test]
    async fn tls11_server_without_weak_ciphers() {
        static VERSIONS: [u16; 3] = [TLS10, TLS11, TLS12];
        static PREF: [u16; 1] = [0xc013];
        let addr = legacy_server(&VERSIONS, &PREF).await;
        let report = probe(addr.into(), None, T).await;
        assert_eq!(report.versions, ["TLS 1.0", "TLS 1.1"]);
        assert!(report.weak_ciphers.is_empty());
    }

    #[tokio::test]
    async fn non_tls_service_is_ignored() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            }
        });
        let report = probe(addr.into(), None, T).await;
        assert_eq!(report, LegacyReport::default());
    }
}
