use serde::{Deserialize, Serialize};
#[cfg(target_os = "macos")]
use std::{ffi::CStr, ptr};
use std::{
    fmt::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

const IPV4_PREFIX: &str = "100.64.0.0/10";
const IPV6_PREFIX: &str = "fd7a:115c:a1e0::/48";

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct PeerAddress {
    interface: u32,
    ip: IpAddr,
}

impl PeerAddress {
    #[cfg(any(target_os = "macos", test))]
    fn new(name: &str, ip: IpAddr) -> Option<Self> {
        let suffix = name.strip_prefix("utun")?;
        if !suffix.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let interface = suffix.parse().ok()?;
        Self::contains(ip).then_some(Self { interface, ip })
    }

    fn contains(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => {
                u32::from(ip) & 0xffc0_0000 == u32::from(Ipv4Addr::new(100, 64, 0, 0))
            }
            IpAddr::V6(ip) => {
                ip.segments()[..3]
                    == Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0).segments()[..3]
            }
        }
    }

    pub fn append_pf_rules(self, text: &mut String) {
        if !Self::contains(self.ip) {
            return;
        }
        let (family, prefix) = if self.ip.is_ipv4() {
            ("inet", IPV4_PREFIX)
        } else {
            ("inet6", IPV6_PREFIX)
        };
        let (interface, ip) = (self.interface, self.ip);
        writeln!(
            text,
            "pass out quick on utun{interface} {family} from {ip} to {prefix} no state"
        )
        .unwrap();
        writeln!(
            text,
            "pass in quick on utun{interface} {family} from {prefix} to {ip} no state"
        )
        .unwrap();
    }
}

fn select_interface(mut addresses: Vec<PeerAddress>) -> Vec<PeerAddress> {
    // The Tailscale ULA identifies the tunnel. A CGNAT address alone is ambiguous.
    let mut owners = addresses.iter().filter(|address| address.ip.is_ipv6());
    let Some(owner) = owners.next().map(|address| address.interface) else {
        return Vec::new();
    };
    if owners.any(|address| address.interface != owner) {
        return Vec::new();
    }
    addresses.retain(|address| address.interface == owner);
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

#[cfg(target_os = "macos")]
pub fn addresses(warp_interface: &str) -> Vec<PeerAddress> {
    let mut head = ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Vec::new();
    }
    let mut addresses = Vec::new();
    let mut next = head;
    while let Some(entry) = unsafe { next.as_ref() } {
        next = entry.ifa_next;
        if entry.ifa_flags & libc::IFF_UP as u32 == 0
            || entry.ifa_addr.is_null()
            || entry.ifa_name.is_null()
        {
            continue;
        }
        let Ok(name) = unsafe { CStr::from_ptr(entry.ifa_name) }.to_str() else {
            continue;
        };
        if name == warp_interface {
            continue;
        }
        let ip = unsafe {
            match i32::from((*entry.ifa_addr).sa_family) {
                libc::AF_INET => {
                    let addr = &*entry.ifa_addr.cast::<libc::sockaddr_in>();
                    IpAddr::from(addr.sin_addr.s_addr.to_ne_bytes())
                }
                libc::AF_INET6 => {
                    let addr = &*entry.ifa_addr.cast::<libc::sockaddr_in6>();
                    IpAddr::from(addr.sin6_addr.s6_addr)
                }
                _ => continue,
            }
        };
        addresses.extend(PeerAddress::new(name, ip));
    }
    unsafe { libc::freeifaddrs(head) };
    select_interface(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(name: &str, ip: &str) -> PeerAddress {
        PeerAddress::new(name, ip.parse().unwrap()).unwrap()
    }

    #[test]
    fn peer_rules_require_both_tunnel_interface_and_private_addresses() {
        let v4 = address("utun3", "100.78.2.4");
        let v6 = address("utun3", "fd7a:115c:a1e0::2");
        let selected = select_interface(vec![v6, address("utun4", "100.69.0.2"), v4, v6]);
        assert_eq!(selected, vec![v4, v6]);
        let mut rules = String::new();
        for peer in selected {
            peer.append_pf_rules(&mut rules);
        }
        assert_eq!(
            rules.lines().collect::<Vec<_>>(),
            [
                "pass out quick on utun3 inet from 100.78.2.4 to 100.64.0.0/10 no state",
                "pass in quick on utun3 inet from 100.64.0.0/10 to 100.78.2.4 no state",
                "pass out quick on utun3 inet6 from fd7a:115c:a1e0::2 to fd7a:115c:a1e0::/48 no state",
                "pass in quick on utun3 inet6 from fd7a:115c:a1e0::/48 to fd7a:115c:a1e0::2 no state",
            ]
        );
    }

    #[test]
    fn missing_and_ambiguous_interfaces_create_no_exception() {
        for (name, ip) in [
            ("en0", "100.78.2.4"),
            ("utun+3", "100.78.2.4"),
            ("utun3", "192.0.2.6"),
            ("utun3", "fd7a:115c:a1e1::2"),
        ] {
            assert!(PeerAddress::new(name, ip.parse().unwrap()).is_none());
        }
        assert!(select_interface(vec![address("utun3", "100.78.2.4")]).is_empty());
        let v6 = address("utun3", "fd7a:115c:a1e0::2");
        assert_eq!(select_interface(vec![v6]), vec![v6]);
        assert!(select_interface(vec![v6, address("utun4", "fd7a:115c:a1e0::3")]).is_empty());
    }
}
