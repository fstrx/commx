//! cxn: small private networks between people who trust each other.
//!
//! Someone hosts a network and hands out invites. Its members can open
//! encrypted streams to each other, which the host carries but can't read, and
//! when it ends, it's gone. Direct or over Tor.
//!
//! ```no_run
//! # async fn example() -> anyhow::Result<()> {
//! use cxn::{Identity, Node, Options};
//!
//! let node = Node::builder().start().await?;
//! let net = node.create(Identity::generate("bob"), Options::new("lounge")).await?;
//! println!("invite: {}", net.invite(None, None)?);
//!
//! let mut port = net.listen(7000)?;
//! while let Some(stream) = port.accept().await {
//!     // AsyncRead + AsyncWrite; `peer` is a verified key.
//!     println!("a call from {:?}", net.name_of(&stream.peer()));
//! }
//! println!("over: {}", net.ended().await);
//! # Ok(())
//! # }
//! ```
//!
//! On the other side it's `node.join(me, invite)` and
//! `net.connect("bob", 7000)`.
//!
//! [`engine`] is what's underneath, for programs that keep a log of their own
//! in a network, as the chat commx does. See `CXN.md` for the design. Nothing
//! here is stable yet, and nobody outside the project has reviewed it.

mod admit;
mod api;
mod app;
mod door;
mod fading;
mod join;
mod killswitch;
mod link;
mod local;
mod log;
mod names;
mod network;
mod node;
mod noise;
mod router;
mod sleep;
#[doc(hidden)]
pub mod supervise;
#[doc(hidden)]
pub mod transport;
mod tunnel;
mod udp;

pub use api::{Builder, Happening, Member, Net, Node, Options, Service};
pub use api::{Datagrams, Exposed, Forward};
pub use commx_core::identity::Identity;
#[doc(hidden)]
pub use local::pair as local_pair;
pub use local::{Socks, Target, Web};
pub use log::set_log;
pub use names::key_address;
pub use router::{Closed, Reach};
pub use transport::tor::TorOpts;
pub use tunnel::{Allow, Gone, Listener, Offer, Stream};
pub use tunnel::{Datagram, Life, MAX_DATAGRAM};

/// What [`Node`] is built on: the program shares a lock with the networks and
/// handles their events itself.
pub mod engine {
    pub use crate::admit::{Paused, INVITE_TTL, PW_MAX_FAILS, PW_MAX_FAILS_ALL};
    pub use crate::api::{bind, reachable_at};
    pub use crate::app::{lock, pump, App, Event, PeerKind, Shared, Submission};
    pub use crate::join::join;
    pub use crate::link::{relay, Outgoing, Targets};
    pub use crate::network::{mono_ms, Network, Presence};
    pub use crate::node::{serve_onion, start, Node, Tasks};
    pub use crate::tunnel::connect;
    #[doc(inline)]
    pub use crate::{supervise, transport};
}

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
