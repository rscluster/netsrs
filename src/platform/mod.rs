// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::{
    DnsConfig, FirewallStatus, HostEntry, Interface, Neighbor, SocketEntry, TrafficCounter,
    WirelessLink,
};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod unsupported;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
use linux as imp;
#[cfg(target_os = "macos")]
use macos as imp;
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
use unsupported as imp;
#[cfg(target_os = "windows")]
use windows as imp;

pub fn collect_interfaces() -> Result<Vec<Interface>> {
    imp::interfaces()
}

pub fn collect_routes() -> Result<Vec<crate::model::Route>> {
    imp::routes()
}

pub fn collect_neighbors() -> Result<Vec<Neighbor>> {
    imp::neighbors()
}

pub fn collect_sockets(include_processes: bool) -> Result<Vec<SocketEntry>> {
    imp::sockets(include_processes)
}

pub fn collect_dns() -> Result<DnsConfig> {
    imp::dns()
}

pub fn collect_hosts() -> Result<Vec<HostEntry>> {
    imp::hosts()
}

pub fn collect_traffic() -> Result<Vec<TrafficCounter>> {
    imp::traffic()
}

pub fn collect_firewall(include_rules: bool) -> Result<FirewallStatus> {
    imp::firewall(include_rules)
}

pub fn collect_wireless() -> Result<Vec<WirelessLink>> {
    imp::wireless()
}

/// Human-readable source of the resolver configuration for review findings.
pub(crate) fn resolver_source() -> &'static str {
    imp::resolver_source()
}
