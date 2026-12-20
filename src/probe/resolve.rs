// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::net::{IpAddr, ToSocketAddrs};

use crate::error::{NetError, Result};

pub(crate) fn resolve_host(host: &str) -> Result<Vec<IpAddr>> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![address]);
    }
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    let addresses = (trimmed, 0u16)
        .to_socket_addrs()
        .map_err(|error| NetError::new(format!("cannot resolve '{host}': {error}")))?;
    let mut resolved = Vec::new();
    for address in addresses {
        let ip = address.ip();
        if !resolved.contains(&ip) {
            resolved.push(ip);
        }
    }
    Ok(resolved)
}
