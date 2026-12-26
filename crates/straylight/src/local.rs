//! Connections inside this computer: 127.0.0.1, always. The only other file with
//! connections outside Tor is `direct.rs`, which is off unless asked for.
#![allow(clippy::disallowed_methods)]
use std::net::Ipv4Addr;
use tokio::net::{TcpListener, TcpStream};

pub(crate) async fn connect(port: u16) -> std::io::Result<TcpStream> {
    TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await
}
pub(crate) async fn listen(port: u16) -> std::io::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await
}
