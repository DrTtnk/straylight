//! Names instead of port numbers: `http://photos.home.localhost:7777`.
//!
//! One door on 127.0.0.1 for every web page of the other devices: the name in the
//! request says which one is wanted. The names are chosen here, by whoever connects:
//! another device cannot make one appear on this computer.
//!
//! Names under `.localhost` always mean "this computer", without asking any DNS. For
//! other names, `https` and no port in the address, the system has to be told: see
//! [`setup_script`]. Then a small DNS answers for our names only, on 127.0.0.1 too.
use crate::error::{Error, Result, user};
use crate::keys::random;
use crate::roster::{check_name, now};
use futures_rustls::TlsAcceptor;
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

/// Where names under our own domain lead: still this computer and nobody else (all of
/// 127.x.x.x is), but apart from 127.0.0.1, where another program may be using port 443.
pub(crate) const HERE: Ipv4Addr = Ipv4Addr::new(127, 77, 0, 1);
/// A request that has not said what it wants by then is dropped.
pub(crate) const HEAD_TIME: Duration = Duration::from_secs(30);
const MAX_HEAD: usize = 64 * 1024;
/// Of every key here: the one all browsers know, said aloud because the library's own
/// choice is another and may change.
const KIND: &rcgen::SignatureAlgorithm = &rcgen::PKCS_ECDSA_P256_SHA256;
const DAY: Duration = Duration::from_secs(24 * 3600);

/// Local ports for the names, and the domain, if one was set up.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Names {
    /// 127.0.0.1, web pages by name
    pub http: u16,
    /// the same with a certificate; 0 without a domain
    pub https: u16,
    /// answers for the domain only; 0 without a domain
    pub dns: u16,
    /// for example `home.internal`
    pub domain: Option<String>,
}

/// A domain that can be ours: whole labels, and nothing that belongs to somebody else
/// by mistake (one label alone, or an ending that means something already).
pub(crate) fn check_domain(d: &str) -> Result<()> {
    let labels: Vec<_> = d.split('.').collect();
    let last = labels.last().copied().unwrap_or_default();
    let taken = ["localhost", "onion", "local", "arpa", "alt", "invalid"].contains(&last);
    let number = last.bytes().all(|b| b.is_ascii_digit());
    if labels.len() < 2 || labels.len() > 4 || taken || number {
        return user(format!(
            "“{}” cannot be used: choose something like home.internal",
            d.escape_debug()
        ));
    }
    labels.into_iter().try_for_each(check_name)
}

// ---------- who is wanted ----------

/// The beginning of a request, up to the empty line.
pub(crate) async fn read_head(s: &mut (impl tokio::io::AsyncRead + Unpin)) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut head = Vec::with_capacity(2048);
    loop {
        if s.read_buf(&mut head).await? == 0 {
            return Err(Error::Closed);
        }
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(head);
        }
        if head.len() > MAX_HEAD {
            return Err(Error::Security("request too long"));
        }
    }
}
/// The name asked for, without port. `None` if missing, repeated or not a plain name:
/// two different programs could read such a request in two different ways.
pub(crate) fn host(head: &[u8]) -> Option<String> {
    let end = head.windows(4).position(|w| w == b"\r\n\r\n")?;
    let text = std::str::from_utf8(&head[..end]).ok()?;
    let mut hosts = text.split("\r\n").skip(1).filter_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case("host").then(|| v.trim())
    });
    let (h, None) = (hosts.next()?, hosts.next()) else {
        return None;
    };
    let name = h.rsplit_once(':').map_or(h, |(n, _)| n);
    let plain = |c: u8| c.is_ascii_alphanumeric() || c == b'-' || c == b'.';
    let name = name.strip_suffix('.').unwrap_or(name);
    (!name.is_empty() && name.bytes().all(plain)).then(|| name.to_ascii_lowercase())
}
/// The path asked for, only if it can go in a redirect as it is.
pub(crate) fn path(head: &[u8]) -> &str {
    let line = head.split(|b| *b == b'\r').next().unwrap_or_default();
    let p = std::str::from_utf8(line)
        .unwrap_or_default()
        .split(' ')
        .nth(1);
    p.filter(|p| p.starts_with('/') && p.bytes().all(|b| b.is_ascii_graphic()))
        .unwrap_or("/")
}
/// `photos` in `photos.home.localhost`; empty for `home.localhost` itself.
pub(crate) fn label<'a>(host: &'a str, base: &str) -> Option<&'a str> {
    let rest = host.strip_suffix(base)?;
    if rest.is_empty() {
        return Some("");
    }
    rest.strip_suffix('.')
        .filter(|l| !l.contains('.') && !l.is_empty())
}
/// An answer of our own. `title` and `body` are HTML already.
pub(crate) fn page(status: &str, title: &str, body: &str) -> Vec<u8> {
    let html = format!(
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content=\"width=device-width\"><meta name=color-scheme content=\"light dark\"><title>{title}</title><style>html{{background:#fff;color:#111}}a{{color:#06c}}@media(prefers-color-scheme:dark){{html{{background:#181818;color:#eee}}a{{color:#8cf}}}}</style><body style=\"font:18px/1.6 system-ui;max-width:34em;margin:3em auto;padding:0 1em\"><h1>{title}</h1>{body}</body></html>"
    );
    // no scripts, no pictures, not inside other pages: this one needs nothing
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{html}",
        html.len()
    )
    .into_bytes()
}
/// Whether somebody is looking at a screen that would stay empty: a browser opening a page.
pub(crate) fn is_visit(head: &[u8]) -> bool {
    let head = String::from_utf8_lossy(head).to_ascii_lowercase();
    head.starts_with("get ")
        && head
            .lines()
            .any(|l| l.starts_with("accept:") && l.contains("text/html"))
}
/// Asks to try again by itself.
pub(crate) fn wait_page(device: &str) -> Vec<u8> {
    let body = format!(
        "<p>Looking for <b>{device}</b> through Tor. The first time can take a minute; this page tries again by itself."
    );
    let p = page(
        "503 Service Unavailable\r\nRefresh: 2",
        "Connecting…",
        &body,
    );
    debug_assert!(p.starts_with(b"HTTP/1.1 503"));
    p
}
/// Words from elsewhere, harmless inside a page.
pub(crate) fn text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
pub(crate) fn redirect(to: &str) -> Vec<u8> {
    format!("HTTP/1.1 308 Permanent Redirect\r\nLocation: {to}\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
}

// ---------- certificate ----------

/// This device's own authority, made here and never sent anywhere. Browsers on this
/// computer are asked to trust it, so it is limited to our domain: whoever stole the
/// key could not pretend to be any other site.
#[derive(Serialize, Deserialize)]
pub(crate) struct Authority {
    domain: String,
    key: String,
    /// what browsers get
    certificate: String,
}
impl Drop for Authority {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
fn bad<E>(_: E) -> Error {
    Error::Security("certificate")
}
fn authority(domain: &str) -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut who = DistinguishedName::new();
    who.push(
        DnType::CommonName,
        format!("Straylight on this device, only for {domain}"),
    );
    p.distinguished_name = who;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    p.name_constraints = Some(NameConstraints {
        permitted_subtrees: vec![GeneralSubtree::DnsName(domain.into())],
        // a limit on names says nothing about sites called by address: none of those
        excluded_subtrees: vec![
            GeneralSubtree::IpAddress(CidrSubnet::V4([0; 4], [0; 4])),
            GeneralSubtree::IpAddress(CidrSubnet::V6([0; 16], [0; 16])),
        ],
    });
    valid_for(&mut p, 3650);
    p
}
fn valid_for(p: &mut CertificateParams, days: u32) {
    let today = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now());
    p.not_before = today - DAY;
    p.not_after = today + DAY * days;
}
impl Authority {
    pub fn new(domain: &str) -> Result<Self> {
        let key = KeyPair::generate_for(KIND).map_err(bad)?;
        let made = authority(domain).self_signed(&key).map_err(bad)?;
        Ok(Self {
            domain: domain.into(),
            key: data_encoding::BASE64.encode(&Zeroizing::new(key.serialize_der())),
            certificate: data_encoding::BASE64.encode(made.der()),
        })
    }
    pub fn domain(&self) -> &str {
        &self.domain
    }
    pub fn pem(&self) -> String {
        let lines: Vec<_> = self.certificate.as_bytes().chunks(64).collect();
        let lines = lines.iter().map(|l| String::from_utf8_lossy(l) + "\n");
        format!(
            "-----BEGIN CERTIFICATE-----\n{}-----END CERTIFICATE-----\n",
            lines.collect::<String>()
        )
    }
    /// A certificate for all the names of the domain, made anew at every start.
    pub fn acceptor(&self) -> Result<TlsAcceptor> {
        let names = vec![self.domain.clone(), format!("*.{}", self.domain)];
        Ok(TlsAcceptor::from(Arc::new(self.sign(names)?)))
    }
    fn sign(&self, names: Vec<String>) -> Result<rustls::ServerConfig> {
        let raw = Zeroizing::new(
            data_encoding::BASE64
                .decode(self.key.as_bytes())
                .map_err(bad)?,
        );
        let der = PrivatePkcs8KeyDer::from(raw.as_slice());
        let key = KeyPair::from_pkcs8_der_and_sign_algo(&der, KIND);
        let issuer = Issuer::new(authority(&self.domain), key.map_err(bad)?);
        let mut p = CertificateParams::new(names).map_err(bad)?;
        p.distinguished_name = DistinguishedName::new();
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.use_authority_key_identifier_extension = true;
        valid_for(&mut p, 365);
        let ours = KeyPair::generate_for(KIND).map_err(bad)?;
        let chain = vec![p.signed_by(&ours, &issuer).map_err(bad)?.der().clone()];
        #[allow(deprecated)] // same reason as in direct.rs, and this stays inside the computer
        let ring = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(ring)
            .with_safe_default_protocol_versions()
            .map_err(bad)?
            .with_no_client_auth()
            .with_single_cert(chain, PrivatePkcs8KeyDer::from(ours.serialize_der()).into())
            .map_err(bad)?;
        // not HTTP/2: browsers would send requests for several names down one connection
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(tls)
    }
}

// ---------- DNS ----------

/// Answers a question about our domain with [`HERE`], and refuses all the others: this
/// is not a DNS for the rest of the Internet, and never asks anybody anything.
pub(crate) fn dns_answer(q: &[u8], domain: &str) -> Option<Vec<u8>> {
    const A: u16 = 1;
    let word = |at: usize| Some(u16::from_be_bytes([*q.get(at)?, *q.get(at + 1)?]));
    // a question, only one, of the ordinary kind
    if word(2)? & 0xf800 != 0 || word(4)? != 1 {
        return None;
    }
    let (mut at, mut name) = (12, String::new());
    loop {
        let len = usize::from(*q.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        if len > 63 || name.len() > 253 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(q.get(at..at + len)?).ok()?);
        at += len;
    }
    let (kind, class) = (word(at)?, word(at + 2)?);
    let ours = class == 1 && label(&name.to_ascii_lowercase(), domain).is_some();
    let found = ours && kind == A;
    let inside = name.to_ascii_lowercase().ends_with(&format!(".{domain}"));
    let mut a = q[..at + 4].to_vec();
    // answer, authoritative, same "recursion desired"; 0 fine, 3 no such name, 5 refused
    let code = if ours {
        0
    } else if inside {
        3
    } else {
        5
    };
    a[2] = 0x84 | (q[2] & 1);
    a[3] = code;
    a[4..12].copy_from_slice(&[0, 1, 0, u8::from(found), 0, 0, 0, 0]);
    if found {
        // the name above, A, Internet, valid for a minute
        a.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        a.extend(HERE.octets());
    }
    Some(a)
}

// ---------- what the system has to be told ----------

/// A short script for the administrator, to be read before running it. It touches no
/// file of the system except one service of its own, so that it lasts after a restart.
pub(crate) fn setup_script(n: &Names) -> Option<String> {
    let domain = n.domain.as_ref()?;
    let (http, https, dns) = (n.http, n.https, n.dns);
    Some(format!(
        r#"#!/bin/sh
# Straylight: names under {domain}, on this computer only.
#   sudo sh names.sh          sets it up, also after a restart
#   sudo sh names.sh undo     takes everything away
# 1. questions about {domain} go to Straylight (127.0.0.1:{dns}) and to no other DNS,
#    not even when Straylight is off
# 2. {here}, an address inside this computer, leads to Straylight's own ports,
#    so that no port number is needed
set -eu
[ "$(id -u)" = 0 ] || {{ echo "run it with sudo"; exit 1; }}
for c in ip nft resolvectl systemctl; do command -v $c > /dev/null || {{ echo "missing: $c"; exit 1; }}; done
systemctl is-active -q systemd-resolved || {{ echo "this needs systemd-resolved, which is not running here"; exit 1; }}
off() {{ ip link del straylight 2> /dev/null || true; nft delete table ip straylight 2> /dev/null || true; }}
on() {{
  off
  ip link add straylight type dummy
  ip addr add 192.0.2.77/32 dev straylight
  ip link set straylight up
  nft -f - <<N
table ip straylight {{
  chain out {{
    type nat hook output priority -100;
    ip daddr {here} tcp dport 80 redirect to :{http}
    ip daddr {here} tcp dport 443 redirect to :{https}
  }}
}}
N
  resolvectl dns straylight 127.0.0.1:{dns}
  resolvectl domain straylight '~{domain}'
  resolvectl default-route straylight no
  resolvectl llmnr straylight no
  resolvectl mdns straylight no
}}
UNIT=/etc/systemd/system/straylight-names.service COPY=/usr/local/lib/straylight-names.sh
case "${{1:-}}" in
  on) on;;
  off) off;;
  undo) systemctl disable --now straylight-names 2> /dev/null || true; rm -f "$UNIT" "$COPY"; off; echo "Done: no trace left.";;
  "") on
    if mkdir -p /usr/local/lib 2> /dev/null && cp "$0" "$COPY" 2> /dev/null && (: > "$UNIT") 2> /dev/null; then
      chown root "$COPY"; chmod 755 "$COPY"
      cat > "$UNIT" <<U
[Unit]
Description=Names for Straylight ({domain})
After=systemd-resolved.service
Requires=systemd-resolved.service
PartOf=systemd-resolved.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh $COPY on
ExecStop=/bin/sh $COPY off
[Install]
WantedBy=multi-user.target
U
      systemctl daemon-reload; systemctl enable -q straylight-names; systemctl restart straylight-names
      echo "Done, also after a restart."
    else
      rm -f "$COPY" 2> /dev/null || true
      echo "Done, until the next restart: this system does not let programs add services."
    fi;;
  *) echo "sh names.sh [undo]"; exit 1;;
esac
"#,
        here = HERE
    ))
}

/// A port that is usually free, so that the address stays the same for ever.
pub(crate) fn some_port() -> u16 {
    20_000 + u16::from_be_bytes(*random::<2>()) % 12_000
}

/// What a browser that trusts this certificate does.
#[cfg(test)]
pub(crate) fn browser(pem: &str) -> futures_rustls::TlsConnector {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    let c = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    roots.add(c).unwrap();
    #[allow(deprecated)]
    let ring = Arc::new(rustls::crypto::ring::default_provider());
    let c = rustls::ClientConfig::builder_with_provider(ring)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(c).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_in_the_request() {
        let ask = |h: &str| host(format!("GET / HTTP/1.1\r\n{h}\r\n\r\n").as_bytes());
        assert_eq!(
            ask("Host: Photos.home.localhost:7777").as_deref(),
            Some("photos.home.localhost")
        );
        assert_eq!(
            ask("a: b\r\nhost:x.home.internal.").as_deref(),
            Some("x.home.internal")
        );
        for no in [
            "a: b",
            "Host:",
            "Host: a\r\nHost: b",
            "Host: a b",
            "Host: <b>",
            "Host: [::1]:80",
        ] {
            assert_eq!(ask(no), None, "{no}");
        }
        assert_eq!(host(b"GET / HTTP/1.1\r\nHost: half"), None);
    }
    #[test]
    fn labels() {
        assert_eq!(
            label("photos.home.localhost", "home.localhost"),
            Some("photos")
        );
        assert_eq!(label("home.localhost", "home.localhost"), Some(""));
        for no in [
            "xhome.localhost",
            "a.b.home.localhost",
            ".home.localhost",
            "evil.com",
            "home.localhost.evil.com",
        ] {
            assert_eq!(label(no, "home.localhost"), None, "{no}");
        }
    }
    #[test]
    fn paths_cannot_break_the_answer() {
        assert_eq!(path(b"GET /a?b=c HTTP/1.1\r\n"), "/a?b=c");
        assert_eq!(path(b"GET http://evil/ HTTP/1.1\r\n"), "/");
        assert_eq!(path("GET /è HTTP/1.1\r\n".as_bytes()), "/");
        assert_eq!(path(b""), "/");
    }
    #[test]
    fn domains() {
        for ok in ["home.internal", "a.b.internal", "my-net.lan"] {
            assert!(check_domain(ok).is_ok(), "{ok}");
        }
        for no in [
            "internal",
            "home.localhost",
            "x.onion",
            "x.local",
            "a..b",
            "Home.internal",
            "1.2.3.4",
            "x.y'$(id)",
            "a.b.c.d.e",
            "",
        ] {
            assert!(check_domain(no).is_err(), "{no}");
        }
    }
    fn question(name: &str, kind: u16) -> Vec<u8> {
        let mut q = vec![7, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend(l.as_bytes());
        }
        q.push(0);
        q.extend(kind.to_be_bytes());
        q.extend([0, 1]);
        q
    }
    #[test]
    fn dns_answers_for_us_only() {
        let ask = |n, k| dns_answer(&question(n, k), "home.internal").unwrap();
        let a = ask("Photos.home.internal", 1);
        assert_eq!((&a[..2], a[3] & 15, a[7]), (&[7, 9][..], 0, 1));
        assert!(a.ends_with(&HERE.octets()));
        // no IPv6: "nothing of that kind", not "no such name"
        let v6 = ask("photos.home.internal", 28);
        assert_eq!((v6[3] & 15, v6[7]), (0, 0));
        assert_eq!(ask("a.b.home.internal", 1)[3] & 15, 3);
        assert_eq!(ask("example.com", 1)[3] & 15, 5);
        // broken packets, and answers dressed up as questions
        let whole = question("photos.home.internal", 1);
        for n in 0..whole.len() {
            assert!(dns_answer(&whole[..n], "home.internal").is_none());
        }
        let mut answer = whole;
        answer[2] |= 0x80;
        assert!(dns_answer(&answer, "home.internal").is_none());
    }
    #[test]
    fn authority_survives_the_disk() {
        let a = Authority::new("home.internal").unwrap();
        let a: Authority = serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
        assert!(a.acceptor().is_ok());
        assert!(a.pem().starts_with("-----BEGIN CERTIFICATE-----\n"));
    }
    #[tokio::test]
    async fn a_stolen_key_is_good_for_our_domain_only() {
        use tokio_util::compat::TokioAsyncReadCompatExt;
        let a = Authority::new("home.internal").unwrap();
        let other = Authority::new("home.internal").unwrap();
        let trusted = async |by: &Authority, name: &str| {
            let tls = by.sign(vec![name.into()]).unwrap();
            let (x, y) = tokio::io::duplex(1 << 16);
            let who = name.to_owned().try_into().unwrap();
            let (seen, _) = tokio::join!(
                browser(&a.pem()).connect(who, x.compat()),
                TlsAcceptor::from(Arc::new(tls)).accept(y.compat())
            );
            seen.is_ok()
        };
        assert!(trusted(&a, "home.internal").await);
        assert!(trusted(&a, "photos.home.internal").await);
        for no in ["example.com", "xhome.internal", "1.2.3.4", "::1"] {
            assert!(!trusted(&a, no).await, "{no}");
        }
        assert!(!trusted(&other, "photos.home.internal").await);
    }
}
