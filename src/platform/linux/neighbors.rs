// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::Neighbor;
use crate::parse::iproute::neigh::parse_ip_neigh;
use crate::parse::procfs::arp::parse_arp;

use super::command;
use super::fsutil::read_text;

pub(crate) fn neighbors() -> Result<Vec<Neighbor>> {
    if let Ok(text) = command::run("ip", &["-o", "neigh", "show"], 2000, 512 * 1024) {
        let parsed = parse_ip_neigh(&text);
        if !parsed.is_empty() {
            return Ok(parsed);
        }
    }
    Ok(parse_arp(&read_text("/proc/net/arp")?))
}
