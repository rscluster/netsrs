// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::net::IpAddr;

use crate::address::{IpVersion, is_zero_mac, normalize_mac};
use crate::model::Neighbor;

use super::strip_zone;

/// Parses `arp -an` output into IPv4 neighbors.
///
/// Multicast, broadcast and unspecified addresses and the all-ones MAC are
/// skipped. `(incomplete)` entries keep a `None` MAC and an `incomplete` state;
/// entries marked `permanent` report that state and the rest report
/// `reachable`.
pub fn parse_arp_an(text: &str) -> Vec<Neighbor> {
    let mut neighbors = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        let Some(start) = line.find('(') else {
            continue;
        };
        let Some(end) = line[start + 1..].find(')') else {
            continue;
        };
        let address_text = &line[start + 1..start + 1 + end];
        let Ok(address) = address_text.parse::<IpAddr>() else {
            continue;
        };
        if is_pseudo(address) {
            continue;
        }
        let rest = line[start + 1 + end + 1..].trim();
        let rest = rest.strip_prefix("at ").unwrap_or(rest);
        let target = rest.split_whitespace().next().unwrap_or("");
        let permanent = line
            .split_whitespace()
            .any(|token| token.eq_ignore_ascii_case("permanent"));
        let interface = line
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .find(|pair| pair[0] == "on")
            .map(|pair| pair[1].to_string())
            .unwrap_or_default();
        let (mac, state) = if target.starts_with('(') {
            (None, "incomplete".to_string())
        } else {
            match normalize_mac(target)
                .filter(|value| !is_zero_mac(value) && value != "ff:ff:ff:ff:ff:ff")
            {
                Some(mac) if permanent => (Some(mac), "permanent".to_string()),
                Some(mac) => (Some(mac), "reachable".to_string()),
                None => (None, "incomplete".to_string()),
            }
        };
        neighbors.push(Neighbor {
            family: IpVersion::of(address),
            address,
            mac,
            interface,
            state,
        });
    }
    neighbors
}

/// Parses `ndp -an` output into IPv6 neighbors.
///
/// The neighbor address zone suffix (`%en0`) is stripped, `(incomplete)`
/// entries keep a `None` MAC, `permanent` entries report that state and other
/// states map the `St` column (`R` reachable, `S` stale, `D` delay, `P` probe,
/// `I` incomplete) to the shared lowercase vocabulary.
pub fn parse_ndp_an(text: &str) -> Vec<Neighbor> {
    let mut neighbors = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("Neighbor") {
            continue;
        }
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        if tokens.len() < 4 {
            continue;
        }
        let Ok(address) = strip_zone(tokens[0]).parse::<IpAddr>() else {
            continue;
        };
        if is_pseudo(address) {
            continue;
        }
        let mac = normalize_mac(tokens[1])
            .filter(|value| !is_zero_mac(value) && value != "ff:ff:ff:ff:ff:ff");
        let interface = tokens[2].to_string();
        let expire = tokens[3].to_ascii_lowercase();
        let state = if tokens[1].eq_ignore_ascii_case("(incomplete)") || mac.is_none() {
            "incomplete".to_string()
        } else if expire == "permanent" {
            "permanent".to_string()
        } else {
            match tokens.get(4).map(|value| value.to_ascii_uppercase()) {
                Some(flag) if flag.starts_with('I') => "incomplete".to_string(),
                Some(flag) if flag.starts_with('S') => "stale".to_string(),
                Some(flag) if flag.starts_with('D') => "delay".to_string(),
                Some(flag) if flag.starts_with('P') => "probe".to_string(),
                _ => "reachable".to_string(),
            }
        };
        neighbors.push(Neighbor {
            family: IpVersion::of(address),
            address,
            mac,
            interface,
            state,
        });
    }
    neighbors
}

/// Parses both neighbor tables and returns a deterministic sorted list.
pub fn parse_neighbors(arp: &str, ndp: &str) -> Vec<Neighbor> {
    let mut neighbors = parse_arp_an(arp);
    neighbors.extend(parse_ndp_an(ndp));
    neighbors.sort_by(|left, right| {
        left.interface
            .cmp(&right.interface)
            .then_with(|| left.address.to_string().cmp(&right.address.to_string()))
    });
    neighbors.dedup();
    neighbors
}

fn is_pseudo(address: IpAddr) -> bool {
    if address.is_multicast() || address.is_unspecified() {
        return true;
    }
    matches!(address, IpAddr::V4(ipv4) if ipv4.is_broadcast())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARP: &str = "? (192.168.0.1) at 18:b0:a4:e4:9f:58 on en0 ifscope [ethernet]\n\
? (192.168.0.11) at 5e:fb:7d:63:61:4f on en0 ifscope [ethernet]\n\
? (192.168.0.98) at 2e:a:f7:6:13:7 on en0 ifscope permanent [ethernet]\n\
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]\n\
? (192.168.0.99) at (incomplete) on en0 ifscope [ethernet]\n";

    const NDP: &str = "Neighbor                                Linklayer Address  Netif Expire    St Flgs Prbs\n\
fe80::1%lo0                             (incomplete)         lo0 permanent R      \n\
fe80::10f5:3f10:55f2:c14d%en0           2e:a:f7:6:13:7       en0 permanent R      \n\
fe80::1c94:cd14:7107:8b79%en0           be:8f:4f:8a:4d:c7    en0 30s       R      \n\
ff02::1%en0                             33:33:00:00:00:01    en0 23h       R      \n";

    #[test]
    fn parses_arp_entries_and_skips_multicast() {
        let neighbors = parse_arp_an(ARP);
        assert_eq!(neighbors.len(), 4);
        let gateway = neighbors
            .iter()
            .find(|neighbor| neighbor.address.to_string() == "192.168.0.1")
            .expect("gateway");
        assert_eq!(gateway.mac.as_deref(), Some("18:b0:a4:e4:9f:58"));
        assert_eq!(gateway.interface, "en0");
        assert_eq!(gateway.state, "reachable");

        let permanent = neighbors
            .iter()
            .find(|neighbor| neighbor.address.to_string() == "192.168.0.98")
            .expect("permanent");
        assert_eq!(permanent.mac.as_deref(), Some("2e:0a:f7:06:13:07"));
        assert_eq!(permanent.state, "permanent");

        let incomplete = neighbors
            .iter()
            .find(|neighbor| neighbor.address.to_string() == "192.168.0.99")
            .expect("incomplete");
        assert_eq!(incomplete.mac, None);
        assert_eq!(incomplete.state, "incomplete");
        assert!(
            neighbors
                .iter()
                .all(|neighbor| !neighbor.address.is_multicast())
        );
    }

    #[test]
    fn parses_ndp_entries_and_strips_zones() {
        let neighbors = parse_ndp_an(NDP);
        assert_eq!(neighbors.len(), 3);
        let incomplete = neighbors
            .iter()
            .find(|neighbor| neighbor.address.to_string() == "fe80::1")
            .expect("incomplete");
        assert_eq!(incomplete.state, "incomplete");
        assert_eq!(incomplete.mac, None);
        assert_eq!(incomplete.interface, "lo0");

        let permanent = neighbors
            .iter()
            .find(|neighbor| neighbor.address.to_string() == "fe80::10f5:3f10:55f2:c14d")
            .expect("permanent");
        assert_eq!(permanent.state, "permanent");
        assert_eq!(permanent.mac.as_deref(), Some("2e:0a:f7:06:13:07"));

        let reachable = neighbors
            .iter()
            .find(|neighbor| neighbor.address.to_string() == "fe80::1c94:cd14:7107:8b79")
            .expect("reachable");
        assert_eq!(reachable.state, "reachable");
        assert_eq!(reachable.family, IpVersion::V6);
        assert_eq!(reachable.interface, "en0");
    }

    #[test]
    fn combines_and_sorts_neighbors() {
        let neighbors = parse_neighbors(ARP, NDP);
        assert_eq!(neighbors.len(), 7);
        assert!(neighbors.windows(2).all(|pair| {
            let left = (&pair[0].interface, pair[0].address.to_string());
            let right = (&pair[1].interface, pair[1].address.to_string());
            left <= right
        }));
    }
}
