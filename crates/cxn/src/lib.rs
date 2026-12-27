//! cxn: small private networks between people who trust each other.
//!
//! This crate is what commx's rooms stand on: encrypted links (direct or over
//! Tor), invites and joining, who the members are, the keys they share, the
//! signed chain that keeps the host honest, and the kill switch. It knows
//! nothing about chat. See `CXN.md` for where it's going: nothing here is
//! stable yet.

pub mod door;
mod log;
pub mod sleep;
pub mod supervise;
pub mod transport;

pub use log::set_log;

/// Failures a program may want to put in its own words.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Problem {
    #[error("that's an onion address, and Tor is off")]
    NeedsTor,
}
