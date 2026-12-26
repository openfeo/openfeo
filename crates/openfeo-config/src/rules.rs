// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! The small parsers behind `[[firewall.rules]]` and `[[public_ipv4]]` (SPEC §7.5), shared by
//! validation and the ruleset generator: a rule's target (an address, an `a-b` range or a CIDR),
//! its ports (`"443"` or `"1000-1010"`), its protocol, and what counts as global unicast space.

use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};

/// The protocols a rule may name.
pub const PROTOS: [&str; 4] = ["tcp", "udp", "icmp", "any"];

/// A rule's destination hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// One address.
    Addr(Ipv4Addr),
    /// An inclusive range, first not above last.
    Range(Ipv4Addr, Ipv4Addr),
    /// A whole prefix.
    Net(Ipv4Net),
}

impl Target {
    /// Whether every address of the target lies inside `net`.
    #[must_use]
    pub fn within(&self, net: Ipv4Net) -> bool {
        let (first, last) = self.bounds();
        net.contains(&first) && net.contains(&last)
    }

    /// The first and last address of the target.
    #[must_use]
    pub fn bounds(&self) -> (Ipv4Addr, Ipv4Addr) {
        match *self {
            Target::Addr(a) => (a, a),
            Target::Range(a, b) => (a, b),
            Target::Net(n) => (n.network(), n.broadcast()),
        }
    }
}

/// A rule's IPv6 destination hosts (SPEC §7.5): the family of a rule is its target's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target6 {
    /// One address.
    Addr(Ipv6Addr),
    /// An inclusive range, first not above last.
    Range(Ipv6Addr, Ipv6Addr),
    /// A whole prefix.
    Net(Ipv6Net),
}

impl Target6 {
    /// Whether every address of the target lies inside `net`.
    #[must_use]
    pub fn within(&self, net: Ipv6Net) -> bool {
        let (first, last) = self.bounds();
        net.contains(&first) && net.contains(&last)
    }

    /// The first and last address of the target.
    #[must_use]
    pub fn bounds(&self) -> (Ipv6Addr, Ipv6Addr) {
        match *self {
            Target6::Addr(a) => (a, a),
            Target6::Range(a, b) => (a, b),
            Target6::Net(n) => (n.network(), n.broadcast()),
        }
    }
}

/// `a`, `a-b` (with `a <= b`) or `a/n` in IPv6; `None` for anything else, IPv4 included.
#[must_use]
pub fn parse_target6(text: &str) -> Option<Target6> {
    if let Some((a, b)) = text.split_once('-') {
        let (a, b) = (a.parse::<Ipv6Addr>().ok()?, b.parse::<Ipv6Addr>().ok()?);
        return (a <= b).then_some(Target6::Range(a, b));
    }
    if text.contains('/') {
        return text.parse::<Ipv6Net>().ok().map(Target6::Net);
    }
    text.parse::<Ipv6Addr>().ok().map(Target6::Addr)
}

/// Whether `net` lies entirely in IPv6 global unicast space, `2000::/3`: not ULA, link-local,
/// loopback, multicast, IPv4-mapped or unspecified.
#[must_use]
pub fn is_global_unicast_v6(net: Ipv6Net) -> bool {
    let global = Ipv6Net::new_assert(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);
    global.contains(&net.network()) && global.contains(&net.broadcast())
}

/// Whether `net` lies entirely in unique local address space, `fc00::/7` (RFC 4193).
#[must_use]
pub fn is_ula(net: Ipv6Net) -> bool {
    let ula = Ipv6Net::new_assert(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7);
    ula.contains(&net.network()) && ula.contains(&net.broadcast())
}

/// The word under a LAN's `ipv6` that keeps it IPv4-only (SPEC §7.3).
pub const IPV6_NONE: &str = "none";

/// Whether the LAN carries no IPv6 at all: `ipv6 = "none"`.
#[must_use]
pub fn lan_is_ipv4_only(lan: &crate::Lan) -> bool {
    lan.ipv6 == IPV6_NONE
}

/// The delegation length asked for: 48 to 64, or 56 when absent (SPEC §7.3).
pub const PD_HINT_DEFAULT: u8 = 56;

/// `[wans.ipv6].pd_hint` with its default; validation keeps it in 48..=64.
#[must_use]
pub fn pd_hint(ipv6: &crate::Ipv6Wan) -> u8 {
    u8::try_from(ipv6.pd_hint)
        .ok()
        .filter(|hint| (48..=64).contains(hint))
        .unwrap_or(PD_HINT_DEFAULT)
}

/// `a`, `a-b` (with `a <= b`) or `a/n`; `None` for anything else.
#[must_use]
pub fn parse_target(text: &str) -> Option<Target> {
    if let Some((a, b)) = text.split_once('-') {
        let (a, b) = (a.parse::<Ipv4Addr>().ok()?, b.parse::<Ipv4Addr>().ok()?);
        return (a <= b).then_some(Target::Range(a, b));
    }
    if text.contains('/') {
        return text.parse::<Ipv4Net>().ok().map(Target::Net);
    }
    text.parse::<Ipv4Addr>().ok().map(Target::Addr)
}

/// Every entry a port (`"443"`) or a range (`"1000-1010"`, first not above last), all within
/// 1..=65535; `None` when any entry is wrong or the list is empty.
#[must_use]
pub fn parse_ports(entries: &[String]) -> Option<Vec<(u16, u16)>> {
    if entries.is_empty() {
        return None;
    }
    entries
        .iter()
        .map(|entry| parse_port_range(entry))
        .collect()
}

fn parse_port_range(text: &str) -> Option<(u16, u16)> {
    let (a, b) = if let Some((a, b)) = text.split_once('-') {
        (parse_port(a)?, parse_port(b)?)
    } else {
        let port = parse_port(text)?;
        (port, port)
    };
    (a <= b).then_some((a, b))
}

/// A port in its canonical spelling: decimal digits with no sign and no leading zero, 1 to
/// 65535 (so `"+80"` and `"0080"` are refused, not read as 80).
fn parse_port(text: &str) -> Option<u16> {
    if !is_canonical_decimal(text) {
        return None;
    }
    text.parse::<u16>().ok().filter(|port| *port != 0)
}

/// Digits only, and no leading zero unless the number is `0` itself.
#[must_use]
pub fn is_canonical_decimal(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text.len() == 1 || !text.starts_with('0'))
}

/// Whether `net` lies entirely in global unicast space: not RFC 1918, not shared (100.64/10),
/// loopback, link-local, multicast, reserved (240/4) or "this network" (0/8).
#[must_use]
pub fn is_global_unicast_v4(net: Ipv4Net) -> bool {
    const NOT_GLOBAL: [(Ipv4Addr, u8); 9] = [
        (Ipv4Addr::UNSPECIFIED, 8),
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(100, 64, 0, 0), 10),
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        (Ipv4Addr::new(224, 0, 0, 0), 4),
        (Ipv4Addr::new(240, 0, 0, 0), 4),
    ];
    let (first, last) = (net.network(), net.broadcast());
    NOT_GLOBAL.iter().all(|(addr, len)| {
        let reserved = Ipv4Net::new_assert(*addr, *len);
        !reserved.contains(&first)
            && !reserved.contains(&last)
            && !net.contains(&reserved.network())
    })
}

/// Whether the WAN speaks PPPoE (SPEC §7.2).
#[must_use]
pub fn is_pppoe(wan: &crate::Wan) -> bool {
    matches!(wan.kind, Some(crate::wan::Kind::Pppoe(_)))
}

/// The netdev a PPPoE WAN's IP traffic flows through: `ppp-<wan>` (SPEC §7.2, §7.8).
#[must_use]
pub fn ppp_ifname(wan: &str) -> String {
    format!("ppp-{wan}")
}

#[cfg(test)]
mod tests {
    #[test]
    fn ppp_ifname_is_ppp_dash_wan_and_is_pppoe_reads_the_kind() {
        assert_eq!(super::ppp_ifname("wan0"), "ppp-wan0");
        let mut wan = crate::Wan {
            name: "wan0".into(),
            port: "p0".into(),
            vlan: 0,
            priority: 10,
            kind: Some(crate::wan::Kind::Pppoe(crate::PppoeWan::default())),
            ipv6: None,
            shaping: None,
        };
        assert!(super::is_pppoe(&wan));
        wan.kind = Some(crate::wan::Kind::Dhcp(crate::DhcpWan::default()));
        assert!(!super::is_pppoe(&wan));
    }

    use super::*;

    #[test]
    fn targets_and_ports_parse_in_their_three_shapes() {
        assert!(matches!(parse_target("192.0.2.234"), Some(Target::Addr(_))));
        assert!(matches!(
            parse_target("192.0.2.234-192.0.2.238"),
            Some(Target::Range(_, _))
        ));
        assert!(matches!(
            parse_target("192.0.2.232/29"),
            Some(Target::Net(_))
        ));
        assert!(parse_target("192.0.2.238-192.0.2.234").is_none());
        assert!(parse_target("192.0.2.234-").is_none());
        assert!(parse_target("nope").is_none());
        let block: Ipv4Net = "192.0.2.232/29".parse().unwrap();
        assert!(
            parse_target("192.0.2.234-192.0.2.238")
                .unwrap()
                .within(block)
        );
        assert!(
            !parse_target("192.0.2.234-192.0.2.240")
                .unwrap()
                .within(block)
        );
        assert!(parse_target("192.0.2.232/30").unwrap().within(block));
        assert!(!parse_target("192.0.2.0/24").unwrap().within(block));
        assert_eq!(
            parse_ports(&["80".into(), "1000-1010".into()]),
            Some(vec![(80, 80), (1000, 1010)])
        );
        for bad in [
            vec!["0".to_string()],
            vec!["70000".to_string()],
            vec!["90-80".to_string()],
            vec!["a".to_string()],
            vec!["+80".to_string()],
            vec!["0080".to_string()],
            vec!["80-0090".to_string()],
            vec![],
        ] {
            assert!(parse_ports(&bad).is_none(), "{bad:?}");
        }
        assert!(is_global_unicast_v4("192.0.2.232/29".parse().unwrap()));
        for private in [
            "10.0.0.0/8",
            "172.16.5.0/24",
            "192.168.1.0/24",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "0.0.0.0/8",
        ] {
            assert!(!is_global_unicast_v4(private.parse().unwrap()), "{private}");
        }
    }
}

#[cfg(test)]
mod ipv6_tests {
    use super::*;

    #[test]
    fn parse_target6_accepts_address_range_and_cidr() {
        assert!(matches!(
            parse_target6("2001:db8:232::10"),
            Some(Target6::Addr(_))
        ));
        assert!(matches!(
            parse_target6("2001:db8:232::10-2001:db8:232::20"),
            Some(Target6::Range(_, _))
        ));
        assert!(matches!(
            parse_target6("2001:db8:232::/64"),
            Some(Target6::Net(_))
        ));
        assert_eq!(parse_target6("2001:db8:232::20-2001:db8:232::10"), None);
        assert_eq!(parse_target6("192.0.2.234"), None);
        let lan: ipnet::Ipv6Net = "2001:db8:232::/64".parse().unwrap();
        assert!(
            parse_target6("2001:db8:232::10-2001:db8:232::20")
                .unwrap()
                .within(lan)
        );
        assert!(!parse_target6("2001:db8:233::10").unwrap().within(lan));
    }

    #[test]
    fn is_global_unicast_v6_excludes_ula_link_local_and_loopback() {
        let net = |text: &str| text.parse::<ipnet::Ipv6Net>().unwrap();
        assert!(is_global_unicast_v6(net("2001:db8::/48")));
        assert!(is_global_unicast_v6(net("3fff::/20")));
        for not in [
            "fd00::/48",
            "fc00::/7",
            "fe80::/64",
            "::1/128",
            "ff02::/16",
            "::/0",
            "::ffff:0:0/96",
        ] {
            assert!(!is_global_unicast_v6(net(not)), "{not}");
        }
    }
}
