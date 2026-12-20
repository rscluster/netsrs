// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

mod resolve;
mod tcp;

use std::net::{IpAddr, SocketAddr};

use crate::error::{NetError, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeTarget {
    pub host: String,
    pub port: Option<u16>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpAttempt {
    pub address: SocketAddr,
    pub connected: bool,
    pub elapsed_ms: u128,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    pub host: String,
    pub port: Option<u16>,
    pub timeout_ms: u64,
    pub resolved: Vec<IpAddr>,
    pub attempts: Vec<TcpAttempt>,
    pub success: bool,
}

pub fn probe(target: &ProbeTarget) -> Result<ProbeReport> {
    let host = target.host.trim();
    if host.is_empty() {
        return Err(NetError::new("host is required"));
    }
    if target.timeout_ms == 0 || target.timeout_ms > 60_000 {
        return Err(NetError::new("timeout-ms must be between 1 and 60000"));
    }
    let resolved = resolve::resolve_host(host)?;
    if resolved.is_empty() {
        return Err(NetError::new(format!("no addresses resolved for '{host}'")));
    }
    let mut attempts = Vec::new();
    if let Some(port) = target.port {
        if port == 0 {
            return Err(NetError::new("tcp port must be between 1 and 65535"));
        }
        for address in &resolved {
            attempts.push(tcp::attempt(
                SocketAddr::new(*address, port),
                target.timeout_ms,
            ));
        }
    }
    let success = match target.port {
        Some(_) => attempts.iter().any(|attempt| attempt.connected),
        None => !resolved.is_empty(),
    };
    Ok(ProbeReport {
        host: host.to_string(),
        port: target.port,
        timeout_ms: target.timeout_ms,
        resolved,
        attempts,
        success,
    })
}
