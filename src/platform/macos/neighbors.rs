// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::{NetError, Result};
use crate::model::Neighbor;
use crate::parse::macos::neighbors::parse_neighbors;

use super::command;

pub(crate) fn neighbors() -> Result<Vec<Neighbor>> {
    let arp = command::run(command::ARP, &["-an"], 2000, 256 * 1024);
    let ndp = command::run(command::NDP, &["-an"], 2000, 256 * 1024);
    match (arp, ndp) {
        (Ok(arp), Ok(ndp)) => Ok(parse_neighbors(&arp, &ndp)),
        (Ok(arp), Err(_)) => Ok(parse_neighbors(&arp, "")),
        (Err(_), Ok(ndp)) => Ok(parse_neighbors("", &ndp)),
        (Err(arp), Err(ndp)) => Err(NetError::new(format!("{arp}; {ndp}"))),
    }
}
