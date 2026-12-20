// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::WirelessLink;

pub fn parse_proc_net_wireless(text: &str) -> Vec<WirelessLink> {
    let mut links = Vec::new();
    for line in text.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let tokens = rest.split_whitespace().collect::<Vec<_>>();
        if tokens.len() < 4 {
            continue;
        }
        let discarded = tokens
            .get(4..9)
            .map(|values| {
                values
                    .iter()
                    .filter_map(|value| value.parse::<u64>().ok())
                    .sum::<u64>()
            })
            .filter(|_| tokens.len() >= 9);
        let missed_beacons = tokens.last().and_then(|value| value.parse::<u64>().ok());
        links.push(WirelessLink {
            interface: name.trim().to_string(),
            status: tokens[0].to_string(),
            link_quality: parse_metric(tokens[1], false),
            signal_level_dbm: parse_metric(tokens[2], true),
            noise_level_dbm: parse_metric(tokens[3], true),
            discarded_packets: discarded,
            missed_beacons,
            ssid: None,
            channel: None,
            tx_power_dbm: None,
        });
    }
    links
}

fn parse_metric(value: &str, signed: bool) -> Option<f64> {
    let cleaned = value.trim_end_matches('.');
    let parsed = cleaned.parse::<f64>().ok()?;
    if signed && parsed <= -200.0 {
        None
    } else {
        Some(parsed)
    }
}
