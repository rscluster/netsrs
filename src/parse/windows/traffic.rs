// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::TrafficCounter;

use super::json::Json;
use super::{parse_document, text_field};

/// Parses `Get-NetAdapterStatistics` output into traffic counters.
///
/// Received/sent packet totals are the sum of the unicast, multicast and
/// broadcast counters; null counters reported by drivers count as zero.
pub fn parse_traffic(text: &str) -> Result<Vec<TrafficCounter>> {
    let root = parse_document(text)?;
    let mut counters = Vec::new();
    for item in root.items() {
        let Some(interface) = text_field(item, "name").filter(|name| !name.is_empty()) else {
            continue;
        };
        let counter = TrafficCounter {
            interface,
            rx_bytes: number(item, "rxbytes"),
            rx_packets: number(item, "rxpackets")
                .saturating_add(number(item, "rxmulti"))
                .saturating_add(number(item, "rxbcast")),
            rx_errors: number(item, "rxerrors"),
            rx_dropped: number(item, "rxdisc"),
            tx_bytes: number(item, "txbytes"),
            tx_packets: number(item, "txpackets")
                .saturating_add(number(item, "txmulti"))
                .saturating_add(number(item, "txbcast")),
            tx_errors: number(item, "txerrors"),
            tx_dropped: number(item, "txdisc"),
        };
        counters.push(counter);
    }
    counters.sort_by(|left, right| left.interface.cmp(&right.interface));
    Ok(counters)
}

fn number(item: &Json, key: &str) -> u64 {
    item.get(key).and_then(Json::as_u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_packet_kinds_and_handles_null_counters() {
        let counters = parse_traffic(
            r#"[{"name":"Ethernet","rxbytes":1697340555,"rxpackets":1256325,"rxmulti":0,"rxbcast":3,"rxerrors":0,"rxdisc":null,"txbytes":176723843,"txpackets":122978,"txmulti":436,"txbcast":23,"txerrors":null,"txdisc":null}]"#,
        )
        .expect("parse");
        assert_eq!(counters.len(), 1);
        let counter = &counters[0];
        assert_eq!(counter.interface, "Ethernet");
        assert_eq!(counter.rx_bytes, 1697340555);
        assert_eq!(counter.rx_packets, 1256328);
        assert_eq!(counter.rx_dropped, 0);
        assert_eq!(counter.tx_bytes, 176723843);
        assert_eq!(counter.tx_packets, 123437);
        assert_eq!(counter.tx_errors, 0);
    }

    #[test]
    fn accepts_empty_and_single_objects() {
        assert!(parse_traffic("[]").expect("parse").is_empty());
        let single = parse_traffic(r#"{"name":"Wi-Fi","rxbytes":10}"#).expect("parse");
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].tx_bytes, 0);
    }
}
