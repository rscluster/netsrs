// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::error::{NetError, Result};
use crate::model::{DnsQueryResult, RecordType};
use crate::platform;

use super::wire::{build_query, parse_response};

pub fn query(name: &str, record_type: RecordType, timeout_ms: u64) -> Result<DnsQueryResult> {
    let config = platform::collect_dns()?;
    let resolver = config
        .resolvers
        .into_iter()
        .next()
        .ok_or_else(|| NetError::new("no DNS resolver configured; cannot perform DNS query"))?;
    query_with_resolver(resolver, name, record_type, timeout_ms)
}

pub fn query_with_resolver(
    resolver: IpAddr,
    name: &str,
    record_type: RecordType,
    timeout_ms: u64,
) -> Result<DnsQueryResult> {
    let id = query_id();
    let packet = build_query(id, name, record_type)?;
    let bind = match resolver {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let socket = UdpSocket::bind(bind)?;
    let timeout = Duration::from_millis(timeout_ms.max(1));
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    let destination = SocketAddr::new(resolver, 53);
    let start = Instant::now();
    socket
        .send_to(&packet, destination)
        .map_err(|error| NetError::new(format!("DNS send failed: {error}")))?;
    let mut buffer = [0u8; 4096];
    let (length, _) = socket
        .recv_from(&mut buffer)
        .map_err(|error| NetError::new(format!("DNS query failed: {error}")))?;
    let elapsed_ms = start.elapsed().as_millis();
    let parsed = parse_response(&buffer[..length])?;
    if parsed.id != id {
        return Err(NetError::new("DNS response ID does not match the query"));
    }
    Ok(DnsQueryResult {
        name: name.trim().trim_end_matches('.').to_string(),
        resolver,
        record_type,
        rcode: parsed.rcode,
        elapsed_ms,
        records: parsed.records,
    })
}

fn query_id() -> u16 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.subsec_nanos())
        .unwrap_or(0);
    ((nanos as u16) ^ (std::process::id() as u16)).max(1)
}
