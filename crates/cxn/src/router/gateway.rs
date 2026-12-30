//! Which router leads out of this network.

use std::net::Ipv4Addr;

/// The next hop of the default route.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn find() -> Option<Ipv4Addr> {
    // Android doesn't let apps read this; then there's no router we know of.
    parse(&std::fs::read_to_string("/proc/net/route").ok()?)
}

/// The kernel's table: addresses are hex, as they are in memory.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse(table: &str) -> Option<Ipv4Addr> {
    const GATEWAY: u32 = 2;
    let route = |line: &str| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let hex = |i: usize| u32::from_str_radix(f.get(i)?, 16).ok();
        let default = hex(1)? == 0 && hex(7)? == 0 && hex(3)? & GATEWAY != 0;
        let metric: u32 = f.get(6)?.parse().ok()?;
        default.then_some((metric, Ipv4Addr::from(hex(2)?.to_ne_bytes())))
    };
    table.lines().skip(1).filter_map(route).min().map(|(_, at)| at).filter(usable)
}

#[cfg(windows)]
pub fn find() -> Option<Ipv4Addr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute, MIB_IPFORWARDROW};
    // SAFETY: plain numbers, for which all zeroes is a value.
    let mut row: MIB_IPFORWARDROW = unsafe { std::mem::zeroed() };
    // An address that's nobody's, so nothing but the default route fits.
    let far = u32::from_ne_bytes([192, 0, 2, 1]);
    // SAFETY: `row` is ours to fill in and outlives the call.
    let res = unsafe { GetBestRoute(far, 0, &mut row) };
    (res == 0).then(|| Ipv4Addr::from(row.dwForwardNextHop.to_ne_bytes())).filter(usable)
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub fn find() -> Option<Ipv4Addr> {
    let mut name =
        [libc::CTL_NET, libc::PF_ROUTE, 0, libc::AF_INET, libc::NET_RT_FLAGS, libc::RTF_GATEWAY];
    let mut len = 0usize;
    let mut get = |buf: *mut libc::c_void, len: &mut usize| {
        // SAFETY: `name` has as many entries as we say, and `buf` is null or
        // has room for `len` bytes.
        unsafe { libc::sysctl(name.as_mut_ptr(), 6, buf, len, std::ptr::null_mut(), 0) == 0 }
    };
    if !get(std::ptr::null_mut(), &mut len) {
        return None;
    }
    // It may have grown in between.
    let mut buf = vec![0u8; len + 4096];
    len = buf.len();
    if !get(buf.as_mut_ptr().cast(), &mut len) {
        return None;
    }
    from_messages(&buf[..len.min(buf.len())]).filter(usable)
}

/// One message per route: a header, then the addresses that its bits name.
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn from_messages(mut buf: &[u8]) -> Option<Ipv4Addr> {
    use std::mem::{offset_of, size_of};
    type Head = libc::rt_msghdr;
    let int = |m: &[u8], at: usize| Some(i32::from_ne_bytes(m.get(at..at + 4)?.try_into().ok()?));
    while buf.len() >= size_of::<Head>() {
        let size = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
        let msg = buf.get(..size).filter(|m| m.len() >= size_of::<Head>())?;
        buf = &buf[size..];
        let flags = int(msg, offset_of!(Head, rtm_flags))?;
        let has = int(msg, offset_of!(Head, rtm_addrs))?;
        // Others are only for programs that ask for a certain interface.
        if flags & libc::RTF_IFSCOPE != 0 {
            continue;
        }
        let mut rest = &msg[size_of::<Head>()..];
        let mut next = |bit: i32| {
            if has & bit == 0 {
                return Some(None);
            }
            let len = *rest.first()? as usize;
            let this = rest.get(..len)?;
            // An empty one still takes four bytes.
            rest = rest.get(len.max(1).next_multiple_of(4)..).unwrap_or_default();
            Some(Some(this))
        };
        let (Some(to), Some(via), Some(mask)) =
            (next(libc::RTA_DST), next(libc::RTA_GATEWAY), next(libc::RTA_NETMASK))
        else {
            continue;
        };
        let zero = |a: Option<&[u8]>| a.is_none_or(|a| a.iter().skip(4).take(4).all(|b| *b == 0));
        let via = via.filter(|a| a.len() >= 8 && a[1] == libc::AF_INET as u8);
        if let (true, true, Some(via)) = (zero(to), zero(mask), via) {
            return Some(Ipv4Addr::new(via[4], via[5], via[6], via[7]));
        }
    }
    None
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
)))]
pub fn find() -> Option<Ipv4Addr> {
    None
}

/// Without a router in between, the "next hop" is nothing or everybody.
fn usable(at: &Ipv4Addr) -> bool {
    !at.is_unspecified() && !at.is_loopback() && !at.is_broadcast() && !at.is_multicast()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kernels_table() {
        let hex = |a: [u8; 4]| format!("{:08X}", u32::from_ne_bytes(a));
        let (near, far) = (hex([192, 168, 1, 1]), hex([10, 8, 0, 1]));
        let lan = hex([192, 168, 1, 0]);
        let head = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\n";
        let table = format!(
            "{head}tun0\t00000000\t{far}\t0003\t0\t0\t700\t00000000\t0\n\
             wlan0\t00000000\t{near}\t0003\t0\t0\t600\t00000000\t0\n\
             wlan0\t{lan}\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\n"
        );
        assert_eq!(parse(&table), Some(Ipv4Addr::new(192, 168, 1, 1)), "the preferred one");
        assert_eq!(parse(head), None);
        assert_eq!(parse(""), None);
        assert_eq!(parse(&format!("{head}wlan0\t00000000\tnonsense\t0003\n")), None);
        let none = "00000000";
        let ppp = format!("{head}ppp0\t{none}\t{none}\t0001\t0\t0\t0\t{none}\t0\n");
        assert_eq!(parse(&ppp), None, "a line without a router");
    }

    /// Whatever this machine has, asking must not fail badly.
    #[test]
    fn this_machine() {
        if let Some(at) = find() {
            assert!(usable(&at), "{at}");
        }
    }
}
