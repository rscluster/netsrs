// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::net::IpAddr;
use std::str::FromStr;

use crate::model::DnsConfig;

pub fn parse_resolv_conf(text: &str) -> DnsConfig {
    let mut config = DnsConfig::default();
    for raw in text.lines() {
        let line = raw
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("");
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        let Some(keyword) = tokens.first() else {
            continue;
        };
        match *keyword {
            "nameserver" => {
                if let Some(value) = tokens.get(1)
                    && let Ok(address) = IpAddr::from_str(value)
                    && !config.resolvers.contains(&address)
                {
                    config.resolvers.push(address);
                }
            }
            "search" | "domain" => {
                for value in tokens.iter().skip(1) {
                    if !config.search.iter().any(|item| item == value) {
                        config.search.push((*value).to_string());
                    }
                }
            }
            "options" => {
                for value in tokens.iter().skip(1) {
                    if !config.options.iter().any(|item| item == value) {
                        config.options.push((*value).to_string());
                    }
                }
            }
            _ => {}
        }
    }
    config
}
