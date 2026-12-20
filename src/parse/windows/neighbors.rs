// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::address::{IpVersion, is_zero_mac, normalize_mac};
use crate::error::Result;
use crate::model::Neighbor;

use super::json::Json;
use super::{parse_document, parse_ip, text_field};

/// Parses the JSON emitted by `Get-NetNeighbor`.
///
/// Multicast, broadcast and unspecified addresses are skipped because Windows
/// lists them as permanent neighbors while Linux neighbor tables do not.
pub fn parse_neighbors(text: &str) -> Result<Vec<Neighbor>> {
    let root = parse_document(text)?;
    let mut neighbors = Vec::new();
    for item in root.items() {
        let Some(address) = item.get("ip").and_then(Json::as_str).and_then(parse_ip) else {
            continue;
        };
        if address.is_multicast() || address.is_unspecified() {
            continue;
        }
        if let std::net::IpAddr::V4(ipv4) = address
            && ipv4.is_broadcast()
        {
            continue;
        }
        let mac = text_field(item, "mac")
            .and_then(|value| normalize_mac(&value))
            .filter(|value| !is_zero_mac(value));
        if mac.as_deref() == Some("ff:ff:ff:ff:ff:ff") {
            continue;
        }
        let interface = text_field(item, "alias").unwrap_or_default();
        let state = text_field(item, "state")
            .unwrap_or_else(|| "unknown".to_string())
            .to_ascii_lowercase();
        neighbors.push(Neighbor {
            family: IpVersion::of(address),
            address,
            mac,
            interface,
            state,
        });
    }
    neighbors.sort_by(|left, right| {
        left.interface
            .cmp(&right.interface)
            .then_with(|| left.address.to_string().cmp(&right.address.to_string()))
    });
    Ok(neighbors)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"[
        {"family":"IPv6","ip":"ff02::1:ff0c:27f7","mac":"33-33-FF-0C-27-F7","alias":"Ethernet","state":"Permanent","index":10},
        {"family":"IPv4","ip":"255.255.255.255","mac":"FF-FF-FF-FF-FF-FF","alias":"Ethernet","state":"Permanent","index":10},
        {"family":"IPv4","ip":"192.168.122.1","mac":"52-54-00-F0-7E-D4","alias":"Ethernet","state":"Reachable","index":10},
        {"family":"IPv4","ip":"192.168.122.255","mac":"FF-FF-FF-FF-FF-FF","alias":"Ethernet","state":"Permanent","index":10},
        {"family":"IPv4","ip":"192.168.122.99","mac":"","alias":"Ethernet","state":"Incomplete","index":10},
        {"family":"IPv6","ip":"fe80::1%10","mac":"52-54-00-F0-7E-D5","alias":"Ethernet","state":"Stale","index":10}
    ]"#;

    #[test]
    fn parses_unicast_neighbors_and_normalizes_state_and_mac() {
        let neighbors = parse_neighbors(SAMPLE).expect("parse");
        assert_eq!(neighbors.len(), 3);
        let reachable = neighbors
            .iter()
            .find(|neighbor| neighbor.address.to_string() == "192.168.122.1")
            .expect("reachable");
        assert_eq!(reachable.mac.as_deref(), Some("52:54:00:f0:7e:d4"));
        assert_eq!(reachable.state, "reachable");
        assert_eq!(reachable.family, IpVersion::V4);

        let incomplete = neighbors
            .iter()
            .find(|neighbor| neighbor.address.to_string() == "192.168.122.99")
            .expect("incomplete");
        assert_eq!(incomplete.mac, None);
        assert_eq!(incomplete.state, "incomplete");

        let stale = neighbors
            .iter()
            .find(|neighbor| neighbor.address.to_string() == "fe80::1")
            .expect("stale");
        assert_eq!(stale.family, IpVersion::V6);
        assert_eq!(stale.state, "stale");
    }

    #[test]
    fn accepts_empty_and_single_objects() {
        assert!(parse_neighbors("[]").expect("parse").is_empty());
        let one = parse_neighbors(
            r#"{"ip":"10.0.0.1","mac":"AA-BB-CC-DD-EE-FF","alias":"Ethernet","state":"Stale"}"#,
        )
        .expect("parse");
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    }
}
