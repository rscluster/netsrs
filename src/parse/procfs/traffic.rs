// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::TrafficCounter;

pub fn parse_proc_net_dev(text: &str) -> Vec<TrafficCounter> {
    let mut counters = Vec::new();
    for line in text.lines().skip(2) {
        let Some((name, values)) = line.split_once(':') else {
            continue;
        };
        let numbers = values
            .split_whitespace()
            .map(|value| value.parse::<u64>().ok())
            .collect::<Vec<_>>();
        if numbers.len() < 12 || numbers.iter().any(Option::is_none) {
            continue;
        }
        let get = |index: usize| numbers[index].unwrap_or(0);
        counters.push(TrafficCounter {
            interface: name.trim().to_string(),
            rx_bytes: get(0),
            rx_packets: get(1),
            rx_errors: get(2),
            rx_dropped: get(3),
            tx_bytes: get(8),
            tx_packets: get(9),
            tx_errors: get(10),
            tx_dropped: get(11),
        });
    }
    counters
}
