//! Connections inside this computer: 127.0.0.1, always. Only `direct.rs` connects elsewhere
//! without Tor.
#![allow(clippy::disallowed_methods)]
use std::io::{ErrorKind, Result};
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::sleep;

pub(crate) async fn connect(port: u16) -> Result<TcpStream> {
    TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await
}
pub(crate) async fn listen(port: u16) -> Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await
}
/// The last port used (0: none), else the usual one, else a free one.
fn candidates(last: u16, usual: u16) -> impl Iterator<Item = u16> {
    [last, usual, crate::names::some_port(), 0]
        .into_iter()
        .skip(usize::from(last == 0))
}
/// The system and people remember the last port: if it is taken, perhaps by a copy of us that is
/// closing, wait a little.
async fn near<T>(last: u16, usual: u16, open: impl AsyncFn(u16) -> Result<T>) -> Result<T> {
    for _ in 0..if last == 0 { 0 } else { 30 } {
        if let Ok(l) = open(last).await {
            return Ok(l);
        }
        sleep(Duration::from_millis(100)).await;
    }
    let mut r = Err(ErrorKind::AddrInUse.into());
    for p in candidates(last, usual) {
        r = open(p).await;
        if r.is_ok() {
            break;
        }
    }
    r
}
pub(crate) async fn listen_near(port: &mut u16, usual: u16) -> Result<TcpListener> {
    let l = near(*port, usual, listen).await?;
    *port = l.local_addr()?.port();
    Ok(l)
}
pub(crate) async fn dns_near(port: &mut u16, usual: u16) -> Result<UdpSocket> {
    let bind = async |p| UdpSocket::bind((Ipv4Addr::LOCALHOST, p)).await;
    let l = near(*port, usual, bind).await?;
    *port = l.local_addr()?.port();
    Ok(l)
}
/// Errors here pass (e.g. too many open files): they must not close the door.
pub(crate) async fn visitor(l: &TcpListener) -> TcpStream {
    loop {
        match l.accept().await {
            Ok((s, _)) => return s,
            Err(_) => sleep(Duration::from_millis(100)).await,
        }
    }
}
pub(crate) async fn leads_here(a: Ipv4Addr) -> bool {
    debug_assert!(a.is_loopback());
    let c = tokio::time::timeout(Duration::from_secs(1), TcpStream::connect((a, 443)));
    matches!(c.await, Ok(Ok(_)))
}
