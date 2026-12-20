// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use super::{
    DnsConfig, FirewallStatus, HostEntry, Interface, Neighbor, Route, SocketEntry, TrafficCounter,
    WirelessLink,
};

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Snapshot {
    pub interfaces: Vec<Interface>,
    pub routes: Vec<Route>,
    pub neighbors: Vec<Neighbor>,
    pub sockets: Vec<SocketEntry>,
    pub dns: DnsConfig,
    pub hosts: Vec<HostEntry>,
    pub traffic: Vec<TrafficCounter>,
    pub firewall: FirewallStatus,
    pub wireless: Vec<WirelessLink>,
    pub notes: Vec<String>,
}
