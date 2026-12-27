//! cxn: small private networks between people who trust each other.
//!
//! This crate is what commx's rooms stand on: encrypted links (direct or over
//! Tor), invites and joining, who the members are, the keys they share, the
//! signed chain that keeps the host honest, and the kill switch. It knows
//! nothing about chat. See `CXN.md` for where it's going: nothing here is
//! stable yet.

mod admit;
mod app;
mod door;
mod join;
mod killswitch;
mod link;
mod log;
mod network;
mod node;
mod noise;
mod sleep;
pub mod supervise;
pub mod transport;
mod tunnel;
mod udp;

pub use admit::PW_MAX_FAILS;
pub use app::{lock, pump, App, Event, PeerKind, Shared, Submission};
pub use join::join;
pub use link::{relay, Outgoing, Targets};
pub use log::set_log;
pub use network::{mono_ms, Network, Presence};
pub use node::{serve_onion, start, Node};
pub use tunnel::{connect, Allow, Gone, Listener, Stream};

/// Failures a program may want to put in its own words.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Problem {
    #[error("that's an onion address, and Tor is off")]
    NeedsTor,
    #[error("the network is locked")]
    Locked,
    #[error("that's you")]
    Yourself,
}
