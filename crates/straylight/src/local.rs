//! Connections inside this computer: 127.0.0.1, always. The only other file with
//! connections outside Tor is `direct.rs`, which is off unless asked for.
#![allow(clippy::disallowed_methods)]
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub(crate) async fn connect(port: u16) -> std::io::Result<TcpStream> {
    TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await
}
pub(crate) async fn listen(port: u16) -> std::io::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await
}
/// The port used last time (0: none yet), or the usual one, or one that is free.
fn candidates(last: u16, usual: u16) -> impl Iterator<Item = u16> {
    [last, usual, crate::names::some_port(), 0]
        .into_iter()
        .skip(usize::from(last == 0))
}
///
/// The system may have been told about the last port, and people keep addresses: when it
/// is taken, perhaps by a copy of us that is closing, we wait a little before changing.
pub(crate) async fn listen_near(port: &mut u16, usual: u16) -> std::io::Result<TcpListener> {
    for _ in 0..if *port == 0 { 0 } else { 30 } {
        if let Ok(l) = listen(*port).await {
            return Ok(l);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut r = Err(std::io::ErrorKind::AddrInUse.into());
    for p in candidates(*port, usual) {
        r = listen(p).await;
        if let Ok(l) = &r {
            *port = l.local_addr()?.port();
            break;
        }
    }
    r
}
/// For our small DNS, which only answers.
pub(crate) async fn dns_near(port: &mut u16, usual: u16) -> std::io::Result<UdpSocket> {
    for _ in 0..if *port == 0 { 0 } else { 30 } {
        if let Ok(l) = UdpSocket::bind((Ipv4Addr::LOCALHOST, *port)).await {
            return Ok(l);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut r = Err(std::io::ErrorKind::AddrInUse.into());
    for p in candidates(*port, usual) {
        r = UdpSocket::bind((Ipv4Addr::LOCALHOST, p)).await;
        if let Ok(l) = &r {
            *port = l.local_addr()?.port();
            break;
        }
    }
    r
}
/// Whether something answers on the https port of an address inside this computer.
pub(crate) async fn leads_here(a: Ipv4Addr) -> bool {
    debug_assert!(a.is_loopback());
    let c = tokio::time::timeout(Duration::from_secs(1), TcpStream::connect((a, 443)));
    matches!(c.await, Ok(Ok(_)))
}
