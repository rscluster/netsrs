// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::net::IpAddr;
use std::str::FromStr;

use crate::address::{IpVersion, is_zero_mac, normalize_mac};
use crate::model::Neighbor;

pub fn parse_arp(text: &str) -> Vec<Neighbor> {
    let mut neighbors = Vec::new();
    for line in text.lines().skip(1) {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 6 {
            continue;
        }
        let Ok(address) = IpAddr::from_str(fields[0]) else {
            continue;
        };
        let mac = normalize_mac(fields[3]);
        let flags = u32::from_str_radix(
            fields[2].trim_start_matches("0x").trim_start_matches("0X"),
            16,
        )
        .unwrap_or(0);
        let complete = flags & 0x2 != 0 && mac.as_deref().is_some_and(|value| !is_zero_mac(value));
        let state = if complete { "reachable" } else { "incomplete" };
        neighbors.push(Neighbor {
            family: IpVersion::of(address),
            address,
            mac: if complete { mac } else { None },
            interface: fields[5].to_string(),
            state: state.to_string(),
        });
    }
    neighbors
}
