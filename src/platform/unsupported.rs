// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::{NetError, Result};
use crate::model::{
    DnsConfig, FirewallStatus, HostEntry, Interface, Neighbor, Route, SocketEntry, TrafficCounter,
    WirelessLink,
};

fn unsupported<T>(feature: &str) -> Result<T> {
    Err(NetError::new(format!(
        "{feature} is not implemented on this platform"
    )))
}

pub fn interfaces() -> Result<Vec<Interface>> {
    unsupported("interfaces")
}

pub fn routes() -> Result<Vec<Route>> {
    unsupported("routes")
}

pub fn neighbors() -> Result<Vec<Neighbor>> {
    unsupported("neighbors")
}

pub fn sockets(_include_processes: bool) -> Result<Vec<SocketEntry>> {
    unsupported("sockets")
}

pub fn dns() -> Result<DnsConfig> {
    unsupported("dns")
}

pub fn hosts() -> Result<Vec<HostEntry>> {
    unsupported("hosts")
}

pub fn traffic() -> Result<Vec<TrafficCounter>> {
    unsupported("traffic")
}

pub fn firewall(_include_rules: bool) -> Result<FirewallStatus> {
    unsupported("firewall")
}

pub fn wireless() -> Result<Vec<WirelessLink>> {
    unsupported("wireless")
}

pub(crate) fn resolver_source() -> &'static str {
    "system resolver configuration"
}
