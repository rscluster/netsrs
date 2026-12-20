// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::WirelessLink;

pub fn parse_iw_dev(text: &str) -> Vec<WirelessLink> {
    let mut links: Vec<WirelessLink> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("Interface ") {
            links.push(WirelessLink {
                interface: rest.trim().to_string(),
                ..WirelessLink::default()
            });
            continue;
        }
        let Some(current) = links.last_mut() else {
            continue;
        };
        if let Some(value) = line.strip_prefix("ssid ") {
            let trimmed = value.trim();
            current.ssid = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        } else if let Some(value) = line.strip_prefix("channel ") {
            current.channel = value
                .split_whitespace()
                .next()
                .and_then(|token| token.parse::<u32>().ok());
        } else if let Some(value) = line.strip_prefix("txpower ") {
            current.tx_power_dbm = value
                .split_whitespace()
                .next()
                .and_then(|token| token.parse::<f64>().ok());
        }
    }
    links
}
