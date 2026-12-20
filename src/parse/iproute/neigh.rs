// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::net::IpAddr;
use std::str::FromStr;

use crate::address::{IpVersion, normalize_mac};
use crate::model::Neighbor;

const STATES: &[&str] = &[
    "INCOMPLETE",
    "REACHABLE",
    "STALE",
    "DELAY",
    "PROBE",
    "PERMANENT",
    "NOARP",
    "FAILED",
];

pub fn parse_ip_neigh(text: &str) -> Vec<Neighbor> {
    let mut neighbors = Vec::new();
    for line in text.lines() {
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        if tokens.len() < 3 {
            continue;
        }
        let Ok(address) = IpAddr::from_str(tokens[0]) else {
            continue;
        };
        let Some(dev_index) = tokens.iter().position(|token| *token == "dev") else {
            continue;
        };
        let Some(interface) = tokens.get(dev_index + 1) else {
            continue;
        };
        let mac = tokens
            .iter()
            .position(|token| *token == "lladdr")
            .and_then(|index| tokens.get(index + 1))
            .and_then(|value| normalize_mac(value));
        let state = tokens
            .iter()
            .skip(dev_index + 2)
            .find(|token| STATES.contains(&token.to_ascii_uppercase().as_str()))
            .map(|value| value.to_ascii_lowercase())
            .unwrap_or_else(|| "unknown".to_string());
        neighbors.push(Neighbor {
            family: IpVersion::of(address),
            address,
            mac,
            interface: (*interface).to_string(),
            state,
        });
    }
    neighbors
}
