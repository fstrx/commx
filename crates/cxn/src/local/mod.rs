//! Ordinary programs, which know nothing of cxn, on both ends of a stream:
//! exposing one here, and local ports that lead to one elsewhere (CXN.md §7,
//! §8). Loopback only.

mod guard;
mod socks;
mod udp;
mod web;

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::AbortHandle;

use crate::supervise::io_backoff;
use crate::tunnel::{Listener, Offer, Stream};
pub(crate) use guard::is_ours;
use guard::may_send;
pub use socks::Socks;
pub(crate) use udp::{expose as expose_udp, forward as forward_udp};
pub(crate) use web::site;
pub use web::Web;

/// For a program on this machine to pick up.
const LOCAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Which program answers for an exposed port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// One on this machine, by its port. It may listen on `127.0.0.1` or
    /// `::1`.
    Port(u16),
    /// Somewhere else. That opens a piece of your own network to the members,
    /// so be sure they mean it.
    Elsewhere(SocketAddr),
}

impl Target {
    /// Does anything answer there right now?
    pub async fn is_up(self) -> bool {
        self.connect().await.is_ok()
    }

    async fn connect(self) -> io::Result<TcpStream> {
        let dial = async {
            let s = match self {
                Target::Port(p) => match TcpStream::connect((Ipv4Addr::LOCALHOST, p)).await {
                    Ok(s) => s,
                    Err(_) => TcpStream::connect((Ipv6Addr::LOCALHOST, p)).await?,
                },
                Target::Elsewhere(a) => TcpStream::connect(a).await?,
            };
            s.set_nodelay(true)?;
            Ok(s)
        };
        tokio::time::timeout(LOCAL_TIMEOUT, dial).await?
    }
}

/// Stops what it stands for when dropped.
pub(crate) struct Running(pub AbortHandle);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Their ports have nothing to do with each other.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Proto {
    Tcp,
    Udp,
}

/// To an exposed program every connection comes from this machine. This is who
/// is really behind each, by the source port it sees.
#[derive(Default)]
pub(crate) struct Callers(Mutex<HashMap<(Proto, u16), [u8; 32]>>);

impl Callers {
    fn map(&self) -> MutexGuard<'_, HashMap<(Proto, u16), [u8; 32]>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn get(&self, proto: Proto, port: u16) -> Option<[u8; 32]> {
        self.map().get(&(proto, port)).copied()
    }

    fn enter(self: &Arc<Self>, proto: Proto, port: u16, who: [u8; 32]) -> Caller {
        self.map().insert((proto, port), who);
        Caller { all: self.clone(), port: (proto, port) }
    }
}

struct Caller {
    all: Arc<Callers>,
    port: (Proto, u16),
}

impl Drop for Caller {
    fn drop(&mut self) {
        self.all.map().remove(&self.port);
    }
}

/// Move bytes both ways until both are done.
pub(crate) async fn join(tcp: TcpStream, stream: Stream) {
    let mut ends = Ends(Some((tcp, stream)));
    if let Some((tcp, stream)) = &mut ends.0 {
        if copy_bidirectional(tcp, stream).await.is_ok() {
            ends.0 = None;
        }
    }
}

/// Unless everything got through, both close with an error: a program must
/// never take a cut for the end. That includes us being stopped halfway.
struct Ends(Option<(TcpStream, Stream)>);

impl Drop for Ends {
    fn drop(&mut self) {
        if let Some((tcp, stream)) = self.0.take() {
            let _ = tcp.set_zero_linger();
            stream.cut();
        }
    }
}

impl Stream {
    /// An ordinary socket that leads to this stream, for code that knows only
    /// those. Reading from it gives an error if the stream was cut, never just
    /// an end. Call it on a Tokio runtime, which then moves the bytes.
    pub fn into_socket(self) -> io::Result<std::net::TcpStream> {
        let (ours, theirs) = pair()?;
        ours.set_nonblocking(true)?;
        let ours = TcpStream::from_std(ours)?;
        tokio::spawn(join(ours, self));
        Ok(theirs)
    }
}

/// Two ends of a connection within this process. Nobody else gets hold of one,
/// though anyone on the machine may connect while we listen.
pub fn pair() -> io::Result<(std::net::TcpStream, std::net::TcpStream)> {
    let l = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    pair_at(&l)
}

fn pair_at(l: &std::net::TcpListener) -> io::Result<(std::net::TcpStream, std::net::TcpStream)> {
    let theirs = std::net::TcpStream::connect_timeout(&l.local_addr()?, LOCAL_TIMEOUT)?;
    let me = theirs.local_addr()?;
    // It's connected, so it's in the queue, perhaps behind strangers.
    let ours = loop {
        let (s, from) = l.accept()?;
        if from == me {
            break s;
        }
    };
    ours.set_nodelay(true)?;
    theirs.set_nodelay(true)?;
    Ok((ours, theirs))
}

/// Answer for a port with a local program, until the listener ends.
pub(crate) fn expose(mut l: Listener, target: Target, callers: Arc<Callers>) -> Running {
    let task = tokio::spawn(async move {
        let mut open = tokio::task::JoinSet::new();
        while let Some(offer) = l.offer().await {
            open.spawn(answer(offer, target, callers.clone()));
            while open.try_join_next().is_some() {}
        }
    });
    Running(task.abort_handle())
}

async fn answer(offer: Offer, target: Target, callers: Arc<Callers>) {
    let who = offer.peer();
    let Ok(tcp) = target.connect().await else { return offer.nobody_home() };
    let Ok(port) = tcp.local_addr().map(|a| a.port()) else { return };
    // Before the program sees the first byte, so it can ask right away.
    let _caller = callers.enter(Proto::Tcp, port, who);
    if let Some(stream) = offer.accept() {
        join(tcp, stream).await;
    }
}

/// Take in connections to a loopback port, until dropped with everything it
/// took in. `each` handles one, and has to check whose it is.
pub(crate) async fn serve<F>(l: TcpListener, each: impl Fn(TcpStream) -> F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let mut open = tokio::task::JoinSet::new();
    loop {
        match l.accept().await {
            Ok((s, _)) => {
                let _ = s.set_nodelay(true);
                open.spawn(each(s));
            }
            Err(_) => io_backoff().await,
        }
        while open.try_join_next().is_some() {}
    }
}

/// `127.0.0.1:port`; any free port for 0.
pub(crate) async fn bind(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn a_pair_is_ours_alone() {
        let l = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut strangers: Vec<_> = (0..5)
            .map(|_| std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap())
            .collect();
        strangers.iter_mut().for_each(|s| s.write_all(b"let me in").unwrap());
        let (mut a, mut b) = pair_at(&l).unwrap();
        assert_eq!(a.peer_addr().unwrap(), b.local_addr().unwrap());
        assert_eq!(b.peer_addr().unwrap(), a.local_addr().unwrap());
        b.write_all(b"us").unwrap();
        let mut buf = [0; 9];
        assert_eq!(a.read(&mut buf).unwrap(), 2);
        for mut s in strangers {
            assert!(!matches!(s.read(&mut buf), Ok(1..)), "they got something");
        }
    }
}
