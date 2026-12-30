//! Whose program is that? A loopback port is open to every user of the
//! machine, so whoever connects to one of ours is looked up first (CXN.md
//! §8.4). Not finding out counts as no.

use std::net::SocketAddr;
use tokio::net::TcpStream;

/// Does the other end of this loopback connection belong to the user we run
/// as?
pub(crate) async fn is_ours(s: &TcpStream) -> bool {
    let (Ok(peer), Ok(here)) = (s.peer_addr(), s.local_addr()) else { return false };
    let (peer, here) = (plain(peer), plain(here));
    if !peer.ip().is_loopback() || !here.ip().is_loopback() {
        return false;
    }
    // Walks tables of the operating system: not on the runtime.
    tokio::task::spawn_blocking(move || imp::same_user(peer, here)).await.unwrap_or(false)
}

/// The same for whoever sent a datagram from `from` to a loopback port. All
/// there is to go by is that address, so every socket that could have sent it
/// has to be ours.
pub(super) async fn may_send(from: SocketAddr, here: SocketAddr) -> bool {
    let from = plain(from);
    if !from.ip().is_loopback() || !here.ip().is_loopback() {
        return false;
    }
    tokio::task::spawn_blocking(move || imp::all_ours(from)).await.unwrap_or(false)
}

/// Can a socket bound to `at` send from this loopback address?
#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
fn could_be(at: SocketAddr, from: SocketAddr) -> bool {
    at.port() == from.port() && (at.ip() == from.ip() || at.ip().is_unspecified())
}

fn plain(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    pub fn same_user(peer: SocketAddr, here: SocketAddr) -> bool {
        // Two tables: an IPv6 socket may well talk to an IPv4 address.
        let owner = ["/proc/net/tcp", "/proc/net/tcp6"].iter().find_map(|table| {
            let text = std::fs::read_to_string(table).ok()?;
            text.lines().skip(1).find_map(|l| owner(l, peer, here))
        });
        owner == Some(unsafe { libc::getuid() })
    }

    pub fn all_ours(from: SocketAddr) -> bool {
        let mut any = false;
        for table in ["/proc/net/udp", "/proc/net/udp6"] {
            // Without IPv6 there's no second one.
            let Ok(text) = std::fs::read_to_string(table) else { continue };
            for (at, uid) in text.lines().skip(1).filter_map(holder) {
                if could_be(at, from) {
                    if uid != unsafe { libc::getuid() } {
                        return false;
                    }
                    any = true;
                }
            }
        }
        any
    }

    /// Where a UDP socket is bound, and whose it is.
    fn holder(line: &str) -> Option<(SocketAddr, u32)> {
        let f: Vec<&str> = line.split_whitespace().collect();
        let held = f.get(9).is_some_and(|inode| *inode != "0");
        if !held {
            return None;
        }
        Some((address(f.get(1)?)?, f.get(7)?.parse().ok()?))
    }

    /// `sl local_address rem_address st tx:rx tr:when retrnsmt uid ...`
    fn owner(line: &str, local: SocketAddr, remote: SocketAddr) -> Option<u32> {
        let f: Vec<&str> = line.split_whitespace().collect();
        let hit = address(f.get(1)?)? == local && address(f.get(2)?)? == remote;
        // A socket its program has let go of shows as user 0 and inode 0.
        // That's nobody, not root.
        let held = f.get(9).is_some_and(|inode| *inode != "0");
        (hit && held).then(|| f.get(7)?.parse().ok()).flatten()
    }

    /// Hex, each 32-bit word in the machine's own byte order.
    fn address(s: &str) -> Option<SocketAddr> {
        let (ip, port) = s.split_once(':')?;
        let mut bytes = Vec::new();
        for i in (0..ip.len()).step_by(8) {
            bytes.extend(u32::from_str_radix(ip.get(i..i + 8)?, 16).ok()?.to_ne_bytes());
        }
        let ip = if let Ok(v4) = <[u8; 4]>::try_from(&bytes[..]) {
            IpAddr::V4(Ipv4Addr::from(v4))
        } else {
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[..]).ok()?))
        };
        Some(plain(SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?)))
    }

    #[cfg(all(test, target_endian = "little"))]
    #[test]
    fn reads_the_table() {
        let l = "  3: 0100007F:C350 0100007F:12AC 01 00000000:00000000 00:00000000 00000000  1000        0 99";
        let (peer, here) = ("127.0.0.1:50000".parse().unwrap(), "127.0.0.1:4780".parse().unwrap());
        assert_eq!(owner(l, peer, here), Some(1000));
        assert_eq!(owner(l, here, peer), None, "the other end of it");
        let orphan = l.replace("1000        0 99", "0        0 0");
        assert_eq!(owner(&orphan, peer, here), None);
        let six = "0000000000000000FFFF00000100007F:C350";
        assert_eq!(address(six), Some(peer));
        assert_eq!(address("nonsense"), None);
        let udp = "  9: 00000000:C350 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 99 2 0 0";
        let (at, uid) = holder(udp).unwrap();
        assert!(could_be(at, peer) && !could_be(at, here));
        assert_eq!(uid, 1000);
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    // <sys/proc_info.h>. The structures are part of the system's ABI.
    const PROC_UID_ONLY: u32 = 4;
    const PROC_PIDFDSOCKETINFO: i32 = 3;
    const SOCKET_FDINFO: usize = 792;
    const KIND: usize = 256;
    const KIND_IN: i32 = 1;
    const KIND_TCP: i32 = 2;
    const PROTOCOL: usize = 180;
    const REMOTE_PORT: usize = 264;
    const LOCAL_PORT: usize = 268;
    const VERSIONS: usize = 288;
    const REMOTE_IP: usize = 296;
    const LOCAL_IP: usize = 312;

    pub fn same_user(peer: SocketAddr, here: SocketAddr) -> bool {
        user_has(unsafe { libc::getuid() }, peer, here)
    }

    /// Only sees our own processes. That's enough: the system doesn't let two
    /// users have the same port, unless both ask for sharing it
    /// (`SO_REUSEPORT`) on every address, which is for multicast.
    pub fn all_ours(from: SocketAddr) -> bool {
        let udp = |pid: &i32| sockets(*pid, libc::IPPROTO_UDP).any(|(at, _)| could_be(at, from));
        pids(unsafe { libc::getuid() }).iter().any(udp)
    }

    /// Only this user's processes are asked, so the answer can't be about
    /// somebody else's.
    pub(super) fn user_has(uid: u32, local: SocketAddr, remote: SocketAddr) -> bool {
        let tcp = |pid: &i32| sockets(*pid, libc::IPPROTO_TCP).any(|s| s == (local, remote));
        pids(uid).iter().any(tcp)
    }

    fn pids(uid: u32) -> Vec<i32> {
        let int = size_of::<i32>();
        let mut pids = vec![0i32; 16 * 1024];
        let n = unsafe {
            let room = (pids.len() * int) as i32;
            libc::proc_listpids(PROC_UID_ONLY, uid, pids.as_mut_ptr() as *mut c_void, room)
        };
        pids.truncate(n.max(0) as usize / int);
        pids
    }

    fn sockets(pid: i32, protocol: i32) -> impl Iterator<Item = (SocketAddr, SocketAddr)> {
        let one = size_of::<libc::proc_fdinfo>();
        let list = |buf: *mut c_void, len: usize| unsafe {
            libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, buf, len as i32).max(0) as usize
        };
        // Room for some more, if it's just opening them.
        let room = list(std::ptr::null_mut(), 0) / one + 16;
        let mut fds: Vec<libc::proc_fdinfo> = Vec::with_capacity(room);
        let n = (list(fds.as_mut_ptr() as *mut c_void, room * one) / one).min(room);
        unsafe { fds.set_len(n) };
        fds.into_iter()
            .filter(|f| f.proc_fdtype == libc::PROX_FDTYPE_SOCKET as u32)
            .filter_map(move |f| socket(pid, f.proc_fd, protocol))
    }

    fn socket(pid: i32, fd: i32, protocol: i32) -> Option<(SocketAddr, SocketAddr)> {
        // Aligned like the structure it stands for.
        let mut buf = [0u64; SOCKET_FDINFO / 8];
        let n = unsafe {
            let p = buf.as_mut_ptr() as *mut c_void;
            libc::proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, p, SOCKET_FDINFO as i32)
        };
        if n as usize != SOCKET_FDINFO {
            return None;
        }
        let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_ne_bytes()).collect();
        let int = |at: usize| i32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap());
        let kind = if protocol == libc::IPPROTO_TCP { KIND_TCP } else { KIND_IN };
        if int(KIND) != kind || int(PROTOCOL) != protocol {
            return None;
        }
        let addr = |ip: usize, port: usize| {
            let raw: [u8; 16] = bytes[ip..ip + 16].try_into().unwrap();
            let v4: [u8; 4] = raw[12..].try_into().unwrap();
            // Bit 0: it's IPv4, in the last four bytes.
            let ip = if bytes[VERSIONS] & 1 != 0 {
                IpAddr::V4(Ipv4Addr::from(v4))
            } else {
                IpAddr::V6(Ipv6Addr::from(raw))
            };
            plain(SocketAddr::new(ip, u16::from_be(int(port) as u16)))
        };
        Some((addr(LOCAL_IP, LOCAL_PORT), addr(REMOTE_IP, REMOTE_PORT)))
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    pub fn same_user(peer: SocketAddr, here: SocketAddr) -> bool {
        pid_of(peer, here).is_some_and(commx_core::local_ipc::same_user_as)
    }

    pub fn all_ours(from: SocketAddr) -> bool {
        let (Some(four), Some(six)) = (table(AF_INET, false), table(AF_INET6, false)) else {
            return false;
        };
        let four = rows::<MIB_UDPROW_OWNER_PID>(&four)
            .into_iter()
            .map(|r| (v4(r.dwLocalAddr, r.dwLocalPort), r.dwOwningPid));
        let six = rows::<MIB_UDP6ROW_OWNER_PID>(&six)
            .into_iter()
            .map(|r| (v6(r.ucLocalAddr, r.dwLocalPort), r.dwOwningPid));
        let holders: Vec<u32> =
            four.chain(six).filter(|(at, _)| could_be(*at, from)).map(|(_, pid)| pid).collect();
        !holders.is_empty() && holders.into_iter().all(commx_core::local_ipc::same_user_as)
    }

    fn port(p: u32) -> u16 {
        u16::from_be(p as u16)
    }

    fn v4(ip: u32, p: u32) -> SocketAddr {
        SocketAddr::new(Ipv4Addr::from(ip.to_ne_bytes()).into(), port(p))
    }

    fn v6(ip: [u8; 16], p: u32) -> SocketAddr {
        plain(SocketAddr::new(Ipv6Addr::from(ip).into(), port(p)))
    }

    fn table(family: u16, tcp: bool) -> Option<Vec<u32>> {
        let mut len = 0u32;
        // It may grow between asking for the size and for the table.
        for _ in 0..5 {
            let mut buf = vec![0u32; len as usize / 4 + 1];
            let res = unsafe {
                let p = buf.as_mut_ptr() as *mut _;
                let family = family as u32;
                if tcp {
                    GetExtendedTcpTable(p, &mut len, 0, family, TCP_TABLE_OWNER_PID_ALL, 0)
                } else {
                    GetExtendedUdpTable(p, &mut len, 0, family, UDP_TABLE_OWNER_PID, 0)
                }
            };
            if res == 0 {
                return Some(buf);
            }
            len += 1024;
        }
        None
    }

    /// The rows of a table: a count, then as many `T`, all made of 32-bit
    /// words.
    fn rows<T: Copy>(table: &[u32]) -> Vec<T> {
        let words = size_of::<T>() / 4;
        let Some((n, rest)) = table.split_first() else { return Vec::new() };
        rest.chunks_exact(words)
            .take(*n as usize)
            .map(|c| unsafe { std::ptr::read_unaligned(c.as_ptr() as *const T) })
            .collect()
    }

    fn pid_of(local: SocketAddr, remote: SocketAddr) -> Option<u32> {
        let four = rows::<MIB_TCPROW_OWNER_PID>(&table(AF_INET, true)?).into_iter().find_map(|r| {
            let hit = v4(r.dwLocalAddr, r.dwLocalPort) == local
                && v4(r.dwRemoteAddr, r.dwRemotePort) == remote;
            hit.then_some(r.dwOwningPid)
        });
        four.or_else(|| {
            rows::<MIB_TCP6ROW_OWNER_PID>(&table(AF_INET6, true)?).into_iter().find_map(|r| {
                let hit = v6(r.ucLocalAddr, r.dwLocalPort) == local
                    && v6(r.ucRemoteAddr, r.dwRemotePort) == remote;
                hit.then_some(r.dwOwningPid)
            })
        })
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", windows)))]
mod imp {
    use super::*;

    pub fn same_user(_: SocketAddr, _: SocketAddr) -> bool {
        false
    }

    pub fn all_ours(_: SocketAddr) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn our_own_connections_are_recognised() {
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            // Not every machine has IPv6.
            let Ok(l) = TcpListener::bind(addr).await else { continue };
            let at = l.local_addr().unwrap();
            let (a, b) = tokio::join!(TcpStream::connect(at), l.accept());
            let (a, (b, from)) = (a.unwrap(), b.unwrap());
            assert!(is_ours(&b).await, "{addr}");
            // Nobody has this one.
            let other = SocketAddr::new(from.ip(), from.port() ^ 1);
            assert!(!imp::same_user(other, at));
            drop(a);
        }
    }

    /// The tables change while we read them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ours_are_recognised_on_a_busy_machine() {
        async fn connect(l: &TcpListener) -> (TcpStream, TcpStream) {
            let (a, b) = tokio::join!(TcpStream::connect(l.local_addr().unwrap()), l.accept());
            let a = a.unwrap();
            // Or every port here would soon be used up.
            a.set_zero_linger().unwrap();
            (a, b.unwrap().0)
        }
        let mut others = tokio::task::JoinSet::new();
        for _ in 0..4 {
            others.spawn(async {
                let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let mut open = std::collections::VecDeque::new();
                loop {
                    open.push_back(connect(&l).await);
                    if open.len() > 8 {
                        open.pop_front();
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            });
        }
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut missed = 0;
        for _ in 0..3000 {
            let (_a, b) = connect(&l).await;
            missed += u32::from(!is_ours(&b).await);
        }
        assert_eq!(missed, 0, "of 3000");
        assert!(others.try_join_next().is_none(), "the others should still be at it");
    }

    #[tokio::test]
    async fn our_own_datagrams_are_recognised() {
        let here = "127.0.0.1:9".parse().unwrap();
        for addr in ["127.0.0.1:0", "0.0.0.0:0"] {
            let s = tokio::net::UdpSocket::bind(addr).await.unwrap();
            let from = SocketAddr::from(([127, 0, 0, 1], s.local_addr().unwrap().port()));
            assert!(may_send(from, here).await, "{addr}");
            assert!(!may_send(SocketAddr::from(([192, 0, 2, 1], from.port())), here).await);
            // A TCP port of the same number says nothing.
            drop(s);
            let _l = TcpListener::bind(from).await;
            assert!(!may_send(from, here).await, "{addr}");
        }
    }

    /// Its program is gone, so there's nobody to ask about, and that's a no.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_connection_nobody_holds_is_not_ours() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap();
        let (a, b) = tokio::join!(TcpStream::connect(at), l.accept());
        let b = b.unwrap().0;
        drop(a);
        assert!(!is_ours(&b).await);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn somebody_elses_is_not_ours() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap();
        let (_a, b) = tokio::join!(TcpStream::connect(at), l.accept());
        let from = b.unwrap().1;
        let me = unsafe { libc::getuid() };
        assert!(imp::user_has(me, from, at));
        assert!(!imp::user_has(me + 1, from, at));
    }
}
