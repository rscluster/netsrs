// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::net::IpAddr;
use std::str::FromStr;

use crate::model::HostEntry;

pub fn parse_hosts(text: &str) -> Vec<HostEntry> {
    let mut entries = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("");
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        if tokens.len() < 2 {
            continue;
        }
        let Ok(address) = IpAddr::from_str(tokens[0]) else {
            continue;
        };
        entries.push(HostEntry {
            address,
            names: tokens[1..].iter().map(|name| (*name).to_string()).collect(),
        });
    }
    entries
}
