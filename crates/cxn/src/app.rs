//! The seam between a network and the program on top of it.
//!
//! A program that puts things of its own into a network's log (as commx does
//! with messages, files and calls) keeps a [`Node`] inside its state, behind
//! one lock, and implements [`App`]. The node never calls into the program
//! halfway through a change. It queues [`Event`]s, and [`pump`] hands them
//! over in order, before the lock is let go. So the program always sees a
//! network that's in a consistent state, and nobody sees the network without
//! the program having caught up.

use commx_core::chain::{Block, Payload};
use commx_core::pending::Kind;
use commx_core::room::MemberInfo;
use commx_core::wire::WireMsg;
use commx_core::RoomId;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::net::TcpStream;

use crate::node::Node;
use crate::supervise::{contain, Panicked};
use crate::transport::Stream;

/// The program's state, node included. A std mutex, never held across an await.
pub type Shared<A> = Arc<Mutex<A>>;

pub fn lock<A>(s: &Shared<A>) -> MutexGuard<'_, A> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

/// Which end of a link a message came from.
#[derive(Clone, Copy, Debug)]
pub enum PeerKind {
    /// Seen by the host: a member, keyed by signing key.
    Member([u8; 32]),
    /// Seen by a member: the network's host.
    Host,
}

/// A member's payload the host may sequence: checked by the network, still to
/// be judged by the program. Give it to `Network::accept` or `refuse`.
pub struct Submission {
    pub(crate) from: [u8; 32],
    pub(crate) payload: Payload,
    /// The chain's position when it was checked.
    pub(crate) checked_at: u64,
}

impl Submission {
    pub fn payload(&self) -> &Payload {
        &self.payload
    }
}

/// What happened to a network. In a method's place, `pk` is a member's
/// signing key.
pub enum Event {
    /// We joined someone's network.
    Entered,
    /// The network is gone: keys wiped, links closed. `told`: the others were
    /// told by us.
    Ended {
        name: String,
        reason: String,
        told: bool,
    },

    /// Host: a member wants this in the log.
    Submitted(Submission),
    /// A block of the program's own is in the log. `author` is the name of
    /// the member who wrote it, `mine` if that's us.
    Block {
        block: Block,
        author: String,
        mine: bool,
    },
    /// The host said no to something of ours.
    Refused {
        kind: Kind,
        reason: String,
    },
    /// Something of ours never came back from the host.
    Overdue(Kind),

    /// Someone is now a member.
    Joined(MemberInfo),
    /// Someone no longer is.
    Left {
        pk: [u8; 32],
        name: String,
    },
    /// Host: this new member's link is up, and what we send now arrives after
    /// the welcome.
    Linked([u8; 32]),
    /// Host: this member's link is gone. If they're being removed, that comes
    /// next.
    Unlinked([u8; 32]),
    /// Host: a member's link broke, and they may still come back.
    Away {
        pk: [u8; 32],
        name: String,
    },
    Back {
        pk: [u8; 32],
        name: String,
    },
    /// Member: our link to the host broke, and we're trying to get back.
    Lost,
    Reconnected,
    KeyChanged {
        epoch: u32,
    },

    /// Comparing notes with this member (which happens in every new tunnel)
    /// showed that the host told us different things about who is in the
    /// network, or that this member's client is lying. The tunnel is closed;
    /// tell the user.
    ListsDiffer {
        pk: [u8; 32],
        name: String,
    },

    /// Host: someone used the password invite with a wrong password.
    /// `paused`: once too often, so it stops answering them, or everyone, for
    /// a while.
    WrongPassword {
        paused: Option<crate::admit::Paused>,
    },
    /// Host: someone waits to be let in (`Node::answer`).
    Knock {
        name: String,
        fingerprint: String,
    },
}

/// Something queued on a network. Short-lived, so its size doesn't matter.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Step {
    Tell(Event),
    /// Take a member out and change the key. Queued behind `Unlinked`, so
    /// what the program has to say about it is sent before they're gone.
    Remove([u8; 32]),
    /// End the network, telling the others.
    End(String),
}

pub trait App: Sized + Send + 'static {
    /// What has to happen before the next message from the same peer is read.
    type Work: Send;

    fn node(&mut self) -> &mut Node;

    fn on_event(&mut self, id: RoomId, event: Event);

    /// A message only the program understands.
    fn on_message(&mut self, id: RoomId, from: PeerKind, msg: WireMsg) -> Option<Self::Work>;

    /// Runs without the lock. While it does, that peer has to wait: this is
    /// what slows down a sender that's faster than we are.
    fn work(
        shared: &Shared<Self>,
        id: RoomId,
        from: PeerKind,
        work: Self::Work,
    ) -> impl Future<Output = ()> + Send;

    /// Once a second, after the node's own tick.
    fn on_tick(&mut self) {}

    /// Look at a connection before the handshake. `None`: it was something
    /// else (a browser asking for a page, say) and has been dealt with.
    fn screen(
        shared: &Shared<Self>,
        stream: TcpStream,
    ) -> impl Future<Output = Option<Box<dyn Stream>>> + Send {
        let _ = shared;
        async move { Some(Box::new(stream) as Box<dyn Stream>) }
    }
}

/// Hand over everything that's queued. Call it after every change to the
/// node, before letting go of the lock.
pub fn pump<A: App>(app: &mut A) {
    // Called again by a handler: the outer call gets to it, in order.
    if std::mem::replace(&mut app.node().pumping, true) {
        return;
    }
    while let Some((id, step)) = app.node().next_step() {
        let done = contain(|| match step {
            Step::Tell(event) => app.on_event(id, event),
            Step::Remove(pk) => app.node().finish_removal(&id, pk),
            Step::End(reason) => app.node().end(&id, &reason, true),
        });
        if done.is_err() {
            app.node().fault(&id);
        }
    }
    app.node().pumping = false;
}

/// Change something under the lock and let the program catch up. If that
/// panics, `at_stake` is the network to give up.
pub(crate) fn with<A: App, T>(
    shared: &Shared<A>,
    at_stake: Option<&RoomId>,
    f: impl FnOnce(&mut A) -> T,
) -> Result<T, Panicked> {
    let mut app = lock(shared);
    let res = contain(|| f(&mut app));
    if let (Err(Panicked), Some(id)) = (&res, at_stake) {
        app.node().fault(id);
    }
    pump(&mut *app);
    res
}
