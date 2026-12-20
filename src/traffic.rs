// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::{TrafficCounter, TrafficRate};

pub fn rates(
    before: &[TrafficCounter],
    after: &[TrafficCounter],
    elapsed_ms: u128,
) -> Vec<TrafficRate> {
    let seconds = elapsed_ms.max(1) as f64 / 1000.0;
    after
        .iter()
        .filter_map(|current| {
            let prior = before
                .iter()
                .find(|item| item.interface == current.interface)?;
            Some(TrafficRate {
                interface: current.interface.clone(),
                elapsed_ms,
                rx_bytes_per_sec: delta(current.rx_bytes, prior.rx_bytes) / seconds,
                tx_bytes_per_sec: delta(current.tx_bytes, prior.tx_bytes) / seconds,
                rx_packets_per_sec: delta(current.rx_packets, prior.rx_packets) / seconds,
                tx_packets_per_sec: delta(current.tx_packets, prior.tx_packets) / seconds,
            })
        })
        .collect()
}

fn delta(after: u64, before: u64) -> f64 {
    if after >= before {
        (after - before) as f64
    } else {
        after as f64
    }
}
