//! Straylight: private networks over Tor that only devices registered by the
//! owner can enter.
//!
//! Everything goes through **Tor only**: if Tor does not work, nothing connects.
//!
//! The one exception has to be asked for, every time and on both devices:
//! [`Node::allow_direct`]. It is much faster, and each of the two learns the IP
//! address of the other. The connection is made in `direct.rs`; who may
//! ask for it is decided in `node/meet.rs`.
//!
//! Start with [`Node::create`] or [`Node::join`], then [`Node::start`].

mod address;
mod channel;
mod direct;
mod error;
mod invite;
mod keys;
mod link;
mod local;
mod names;
mod node;
mod resume;
mod roster;
mod store;
mod tor;
mod transport;

pub use error::{Error, Result};
pub use keys::DeviceId;
pub use names::Names;
pub use node::{
    Candidate, DeviceStatus, Exposure, Forward, Invitation, Joining, NetworkStatus, Node,
};
pub use resume::Stream;
