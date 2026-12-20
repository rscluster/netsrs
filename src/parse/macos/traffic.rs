// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;

use crate::model::TrafficCounter;

/// Parses `netstat -ib` link-layer rows into traffic counters.
///
/// Only rows whose network column is `<Link#N>` are read, which yields one
/// counter per interface. macOS does not report dropped packets separately, so
/// the drop counters are `0`. Interface names marked with a trailing `*` by
/// `netstat` have the marker stripped.
pub fn parse_netstat_ib(text: &str) -> Vec<TrafficCounter> {
    let mut counters = parse_link_rows(text)
        .into_iter()
        .map(|row| TrafficCounter {
            interface: row.name,
            rx_bytes: row.ibytes,
            rx_packets: row.ipkts,
            rx_errors: row.ierrs,
            rx_dropped: 0,
            tx_bytes: row.obytes,
            tx_packets: row.opkts,
            tx_errors: row.oerrs,
            tx_dropped: 0,
        })
        .collect::<Vec<_>>();
    counters.sort_by(|left, right| left.interface.cmp(&right.interface));
    counters
}

/// Extracts the interface index from the `<Link#N>` column of `netstat -ib`.
pub fn parse_link_indices(text: &str) -> BTreeMap<String, u32> {
    let mut indices = BTreeMap::new();
    for row in parse_link_rows(text) {
        if let Some(index) = row.link_index {
            indices.insert(row.name, index);
        }
    }
    indices
}

struct LinkRow {
    name: String,
    link_index: Option<u32>,
    ipkts: u64,
    ierrs: u64,
    ibytes: u64,
    opkts: u64,
    oerrs: u64,
    obytes: u64,
}

fn parse_link_rows(text: &str) -> Vec<LinkRow> {
    let mut rows = Vec::new();
    for line in text.lines().skip(1) {
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        if tokens.len() < 10 {
            continue;
        }
        let name = tokens[0].trim_end_matches('*');
        if name.is_empty() {
            continue;
        }
        let Some(link_index) = tokens[2]
            .strip_prefix("<Link#")
            .and_then(|value| value.strip_suffix('>'))
            .and_then(|value| value.parse::<u32>().ok())
        else {
            continue;
        };
        let start = if tokens
            .get(3)
            .and_then(|value| value.parse::<u64>().ok())
            .is_some()
        {
            3
        } else {
            4
        };
        let Some(values) = tokens.get(start..start + 7) else {
            continue;
        };
        let numbers = values
            .iter()
            .map(|value| value.parse::<u64>().ok())
            .collect::<Vec<_>>();
        if numbers.iter().any(Option::is_none) {
            continue;
        }
        let get = |index: usize| numbers[index].unwrap_or(0);
        rows.push(LinkRow {
            name: name.to_string(),
            link_index: Some(link_index),
            ipkts: get(0),
            ierrs: get(1),
            ibytes: get(2),
            opkts: get(3),
            oerrs: get(4),
            obytes: get(5),
        });
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll\n\
lo0        16384 <Link#1>                          2918     0     609866     2918     0     609866     0\n\
lo0        16384 127           localhost           2918     -     609866     2918     -     609866     -\n\
gif0*      1280  <Link#2>                             0     0          0        0     0          0     0\n\
en0        1500  <Link#11>   2e:0a:f7:06:13:07  1601305     0 2206410319   292818     0  207729853     0\n\
en0        1500  192.168.0     192.168.0.98     1601305     - 2206410319   292818     -  207729853     -\n\
utun0      1380  <Link#15>                            0     0          0        4     0        320     0\n";

    #[test]
    fn parses_link_rows_and_strips_markers() {
        let counters = parse_netstat_ib(SAMPLE);
        assert_eq!(counters.len(), 4);
        let names = counters
            .iter()
            .map(|counter| counter.interface.as_str())
            .collect::<Vec<_>>();
        assert_eq!(names, vec!["en0", "gif0", "lo0", "utun0"]);

        let ethernet = counters
            .iter()
            .find(|counter| counter.interface == "en0")
            .expect("en0");
        assert_eq!(ethernet.rx_bytes, 2_206_410_319);
        assert_eq!(ethernet.rx_packets, 1_601_305);
        assert_eq!(ethernet.rx_errors, 0);
        assert_eq!(ethernet.tx_bytes, 207_729_853);
        assert_eq!(ethernet.tx_packets, 292_818);
        assert_eq!(ethernet.tx_errors, 0);
        assert_eq!(ethernet.rx_dropped, 0);
        assert_eq!(ethernet.tx_dropped, 0);

        let loopback = counters
            .iter()
            .find(|counter| counter.interface == "lo0")
            .expect("lo0");
        assert_eq!(loopback.rx_bytes, 609_866);
        assert_eq!(loopback.tx_bytes, 609_866);
    }

    #[test]
    fn extracts_link_indices() {
        let indices = parse_link_indices(SAMPLE);
        assert_eq!(indices.get("lo0"), Some(&1));
        assert_eq!(indices.get("gif0"), Some(&2));
        assert_eq!(indices.get("en0"), Some(&11));
        assert_eq!(indices.get("utun0"), Some(&15));
        assert!(!indices.contains_key("gif0*"));
    }
}
