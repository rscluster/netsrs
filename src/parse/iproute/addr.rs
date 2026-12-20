// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;

use crate::address::Cidr;
use crate::model::Interface;

pub fn parse_ip_addr(text: &str) -> BTreeMap<String, Vec<Cidr>> {
    let mut addresses: BTreeMap<String, Vec<Cidr>> = BTreeMap::new();
    for line in text.lines() {
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        if tokens.len() < 4 {
            continue;
        }
        if tokens[2] != "inet" && tokens[2] != "inet6" {
            continue;
        }
        let name = tokens[1].split('@').next().unwrap_or(tokens[1]).to_string();
        let Ok(cidr) = Cidr::parse(tokens[3]) else {
            continue;
        };
        let entry = addresses.entry(name).or_default();
        if !entry.contains(&cidr) {
            entry.push(cidr);
        }
    }
    addresses
}

pub fn apply_ip_addr(text: &str, interfaces: &mut [Interface]) {
    let parsed = parse_ip_addr(text);
    for interface in interfaces {
        if let Some(addresses) = parsed.get(&interface.name) {
            for cidr in addresses {
                if !interface.addresses.contains(cidr) {
                    interface.addresses.push(*cidr);
                }
            }
        }
    }
}
