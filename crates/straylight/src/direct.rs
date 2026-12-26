//! The direct connection: everything that does **not** go through Tor is in this file.
//!
//! Off unless both devices name each other (`stray start --direct NAME`). It opens only
//! after the two have recognised each other over Tor, which is also how they exchange the
//! addresses. Nobody opens ports on the router and nobody else takes part: both devices
//! send at the same moment, and each firewall lets in the answer to what went out.
//!
//! QUIC (`quinn`) only carries bytes here. Who is on the other side is decided by the same
//! Noise channel used over Tor, which runs inside it.
//!
//! IP addresses never reach the disk, the screen or the logs: the types that hold them
//! cannot be printed.
#![allow(clippy::disallowed_methods)]
use crate::channel::BoxIo;
use crate::error::{Error, Result};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, Runtime, TokioRuntime, UdpPoller, VarInt};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{sleep, timeout};

/// How long the two devices try to reach each other.
const MEET: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 12 });
/// A silent path is given up after this long, and everything goes back to Tor.
const SILENT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 10 });
const KEEP_ALIVE: Duration = Duration::from_millis(if cfg!(test) { 500 } else { 3000 });
/// The name inside the certificate. It is never sent in the clear.
const NAME: &str = "device";

/// What a device tells the other one, over Tor: where to find it, and the certificate
/// its door shows. Both are made anew every time.
#[derive(Serialize, Deserialize)]
pub(crate) struct Card {
    addresses: Vec<SocketAddr>,
    /// what the Internet sees, when a router stands in between (see `Tor::outside`)
    outside: Option<Ipv4Addr>,
    certificate: Vec<u8>,
}

/// Addresses worth trying. The other device is registered, but it must not be able to
/// make us send packets to services of this computer or to a whole network.
fn usable(a: &SocketAddr) -> bool {
    let ip = a.ip().to_canonical();
    let near = match ip {
        IpAddr::V4(v) => v.is_link_local() || v.is_broadcast(),
        IpAddr::V6(v) => v.is_unicast_link_local(),
    };
    let here = ip.is_loopback() && !cfg!(test);
    !(near || here || ip.is_unspecified() || ip.is_multicast()) && a.port() >= 1024
}
/// The address this computer would use to go out, for each kind of IP. Nothing is sent:
/// `connect` on UDP only asks the system which address it would pick (for IPv6, the
/// temporary one when there is one). The destinations are reserved for documentation.
fn own_addresses() -> Vec<IpAddr> {
    if cfg!(test) {
        return vec![[127, 0, 0, 1].into()];
    }
    let ask = |from: &str, to: &str| {
        let s = UdpSocket::bind(from).ok()?;
        s.connect(to).ok()?;
        Some(s.local_addr().ok()?.ip())
    };
    [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")]
        .into_iter()
        .filter_map(|(from, to)| ask(from, to))
        .collect()
}

/// Where to look for the other device, starting from the address it has at home.
///
/// Behind two different routers that address is useless: we try the one seen from outside,
/// hoping that their router keeps the port number, as many do. With the same outside
/// address we are probably in the same home, and the inside one is right.
fn from_here(theirs: SocketAddr, outside: Option<Ipv4Addr>, ours: Option<Ipv4Addr>) -> SocketAddr {
    match (theirs, outside, ours) {
        (SocketAddr::V4(_), Some(o), Some(us)) if o != us => (o, theirs.port()).into(),
        _ => theirs,
    }
}

/// A socket that is deaf to everyone but one address, known only later. Whoever else
/// knocks gets no answer at all, as if nothing were there.
struct OnlyFrom {
    socket: Arc<dyn AsyncUdpSocket>,
    peer: Arc<OnceLock<SocketAddr>>,
}
impl std::fmt::Debug for OnlyFrom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnlyFrom")
    }
}
impl AsyncUdpSocket for OnlyFrom {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.socket.clone().create_io_poller()
    }
    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        self.socket.try_send(t)
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(self.socket.poll_recv(cx, bufs, meta))?;
        for m in &mut meta[..n] {
            if self.peer.get() != Some(&m.addr) {
                m.len = 0; // empty packets are ignored
            }
        }
        Poll::Ready(Ok(n))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.socket.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}

struct Port {
    endpoint: Endpoint,
    /// the same socket, to send the packet that opens our own firewall
    raw: UdpSocket,
    address: SocketAddr,
    peer: Arc<OnceLock<SocketAddr>>,
}
/// Ports opened for one meeting with one device, on random numbers. They close when this
/// is dropped, or together with the connection that came out of it.
pub(crate) struct Door {
    ports: Vec<Port>,
    outside: Option<Ipv4Addr>,
    certificate: Vec<u8>,
}
fn failed<E>(_: E) -> Error {
    // without details: they could contain an address
    Error::Timeout("no direct connection")
}
impl Door {
    pub fn open(outside: Option<Ipv4Addr>) -> Result<Self> {
        let made = rcgen::generate_simple_self_signed([NAME.to_owned()]).map_err(failed)?;
        let certificate = made.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
        let tls = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(failed)?
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key.into())
            .map_err(failed)?;
        let tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(failed)?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(tls));
        server.transport_config(transport()).migration(false);
        let open = |ip: IpAddr| -> io::Result<Port> {
            let socket = UdpSocket::bind((ip, 0))?;
            socket.set_nonblocking(true)?;
            let (raw, peer) = (socket.try_clone()?, Arc::<OnceLock<_>>::default());
            let deaf = OnlyFrom {
                socket: TokioRuntime.wrap_udp_socket(socket)?,
                peer: peer.clone(),
            };
            Ok(Port {
                address: raw.local_addr()?,
                endpoint: Endpoint::new_with_abstract_socket(
                    quinn::EndpointConfig::default(),
                    Some(server.clone()),
                    Arc::new(deaf),
                    Arc::new(TokioRuntime),
                )?,
                raw,
                peer,
            })
        };
        let own = own_addresses().into_iter();
        let ports: Vec<_> = own
            .filter_map(|ip| open(ip).ok())
            .filter(|p| usable(&p.address))
            .collect();
        if ports.is_empty() {
            return Err(failed(()));
        }
        Ok(Self {
            ports,
            outside,
            certificate: certificate.to_vec(),
        })
    }
    pub fn card(&self) -> Card {
        Card {
            addresses: self.ports.iter().map(|p| p.address).collect(),
            outside: self.outside,
            certificate: self.certificate.clone(),
        }
    }
    /// Pairs each port with their address of the same kind: one at most, whatever they say.
    fn meet(self, theirs: &Card) -> impl Iterator<Item = (Port, SocketAddr)> {
        let ours = self.outside;
        // whether, never which
        tracing::debug!(
            ours = ours.is_some(),
            theirs = theirs.outside.is_some(),
            same = ours == theirs.outside,
            "meeting: addresses seen from outside"
        );
        self.ports.into_iter().filter_map(move |p| {
            let same = |a: &&SocketAddr| a.is_ipv4() == p.address.is_ipv4();
            let to = *theirs.addresses.iter().find(same)?;
            let to = Some(from_here(to, theirs.outside, ours)).filter(usable)?;
            // two homes often use the same numbers inside: that would be ourselves
            if to.ip() == p.address.ip() && !cfg!(test) {
                return None;
            }
            p.peer.set(to).ok()?;
            Some((p, to))
        })
    }
    /// Calls the other device, which is waiting.
    pub async fn call(self, theirs: Card) -> Result<BoxIo> {
        let mut roots = rustls::RootCertStore::empty();
        let certificate = CertificateDer::from(theirs.certificate.clone());
        roots.add(certificate).map_err(failed)?;
        let mut tls = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(failed)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.enable_sni = false;
        let tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(failed)?;
        let mut client = quinn::ClientConfig::new(Arc::new(tls));
        client.transport_config(transport());
        first(self.meet(&theirs).map(|(p, to)| {
            let client = client.clone();
            async move {
                let connecting = p.endpoint.connect_with(client, to, NAME);
                let c = connecting.map_err(failed)?.await.map_err(failed)?;
                p.endpoint.set_server_config(None); // nobody else comes in
                let (send, receive) = c.open_bi().await.map_err(failed)?;
                Ok(Box::new(Path { send, receive, c }) as BoxIo)
            }
        }))
        .await
    }
    /// Waits for the other device to call.
    pub async fn wait(self, theirs: Card) -> Result<BoxIo> {
        first(self.meet(&theirs).map(|(p, to)| async move {
            let knock = async {
                loop {
                    // one byte that means nothing: it only opens our own firewall
                    let _ = p.raw.send_to(&[0], to);
                    sleep(Duration::from_millis(250)).await;
                }
            };
            let answer = async {
                let c = p.endpoint.accept().await.ok_or(Error::Closed)?;
                let c = c.await.map_err(failed)?;
                p.endpoint.set_server_config(None);
                let (send, receive) = c.accept_bi().await.map_err(failed)?;
                Ok(Box::new(Path { send, receive, c }) as BoxIo)
            };
            tokio::select! { r = answer => r, () = knock => Err(Error::Closed) }
        }))
        .await
    }
}
/// The first one that works.
async fn first(tries: impl Iterator<Item = impl Future<Output = Result<BoxIo>>>) -> Result<BoxIo> {
    let tries: Vec<_> = tries.map(Box::pin).collect();
    if tries.is_empty() {
        return Err(failed(()));
    }
    let (io, _) = timeout(MEET, futures::future::select_ok(tries))
        .await
        .map_err(failed)??;
    Ok(io)
}
// Deprecated only because it does not resist quantum computers. Neither does Noise, which
// is what protects the contents: this layer is not relied upon.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
fn transport() -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.max_idle_timeout(SILENT.try_into().ok())
        .keep_alive_interval(Some(KEEP_ALIVE))
        // the first packet may leave before the other firewall is open: try again soon
        .initial_rtt(Duration::from_millis(100))
        .max_concurrent_bidi_streams(VarInt::from_u32(1))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .datagram_receive_buffer_size(None);
    Arc::new(t)
}

/// The way to the other device. Dropping it closes the port.
struct Path {
    send: quinn::SendStream,
    receive: quinn::RecvStream,
    c: quinn::Connection,
}
impl Drop for Path {
    fn drop(&mut self) {
        self.c.close(VarInt::from_u32(0), b"");
    }
}
impl AsyncRead for Path {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.receive), cx, buf)
    }
}
impl AsyncWrite for Path {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn two_doors_meet() {
        let (a, b) = (Door::open(None).unwrap(), Door::open(None).unwrap());
        let (ca, cb) = (a.card(), b.card());
        let caller = async {
            let mut io = a.call(cb).await.unwrap();
            io.write_all(b"hello").await.unwrap();
            let mut got = [0; 5];
            io.read_exact(&mut got).await.unwrap();
            got
        };
        let waiter = async {
            let mut io = b.wait(ca).await.unwrap();
            let mut got = [0; 5];
            io.read_exact(&mut got).await.unwrap();
            io.write_all(&got).await.unwrap();
            sleep(Duration::from_millis(200)).await;
        };
        let (got, ()) = tokio::join!(caller, waiter);
        assert_eq!(&got, b"hello");
    }
    #[tokio::test]
    async fn strangers_hear_nothing() {
        let (a, b, stranger) = (
            Door::open(None).unwrap(),
            Door::open(None).unwrap(),
            Door::open(None).unwrap(),
        );
        // the stranger even has the right card
        let (ca, cb, cb2) = (a.card(), b.card(), b.card());
        let to = cb.addresses[0];
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        probe.set_nonblocking(true).unwrap();
        let waiting = tokio::spawn(b.wait(ca));
        // a QUIC packet of an unknown version normally gets an answer from anyone
        let mut unknown = vec![0xc0, 0xba, 0xba, 0xba, 0xba, 8];
        unknown.resize(1200, 7);
        probe.send_to(&unknown, to).unwrap();
        assert!(stranger.call(cb2).await.is_err());
        assert!(probe.recv(&mut [0; 2000]).is_err(), "answered a stranger");
        assert!(waiting.await.unwrap().is_err());
        drop(a);
    }
    #[tokio::test]
    async fn another_certificate_is_refused() {
        let (a, b) = (Door::open(None).unwrap(), Door::open(None).unwrap());
        let (ca, mut cb) = (a.card(), b.card());
        cb.certificate = ca.certificate.clone();
        let (x, y) = tokio::join!(a.call(cb), b.wait(ca));
        assert!(x.is_err() && y.is_err());
    }
    #[test]
    fn inside_or_outside() {
        let home: SocketAddr = "192.168.1.5:5000".parse().unwrap();
        let six: SocketAddr = "[2001:db8::5]:5000".parse().unwrap();
        let (a, b) = (Ipv4Addr::new(203, 0, 113, 1), Ipv4Addr::new(203, 0, 113, 2));
        assert_eq!(from_here(home, Some(a), Some(a)), home, "same home");
        let out = "203.0.113.1:5000".parse().unwrap();
        assert_eq!(from_here(home, Some(a), Some(b)), out);
        // unless both are known we cannot tell
        assert_eq!(from_here(home, Some(a), None), home);
        assert_eq!(from_here(home, None, Some(b)), home);
        assert_eq!(from_here(six, Some(a), Some(b)), six);
    }
    #[test]
    fn only_sensible_addresses() {
        for bad in [
            "0.0.0.0:5000",
            "224.0.0.1:5000",
            "255.255.255.255:5000",
            "169.254.1.1:5000",
            "[fe80::1]:5000",
            "[ff02::1]:5000",
            "[::]:5000",
            "192.168.1.5:53",
        ] {
            assert!(!usable(&bad.parse().unwrap()), "{bad}");
        }
        for good in ["192.168.1.5:5000", "[2001:db8::5]:5000"] {
            assert!(usable(&good.parse().unwrap()), "{good}");
        }
    }
}
