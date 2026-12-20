// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::address::IpVersion;
use crate::model::{Snapshot, SocketState};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    pub interface_count: usize,
    pub interfaces_up: usize,
    pub ipv4_addresses: usize,
    pub ipv6_addresses: usize,
    pub default_routes: Vec<String>,
    pub resolver_count: usize,
    pub search_domain_count: usize,
    pub neighbor_count: usize,
    pub listening_count: usize,
    pub established_count: usize,
    pub wireless_count: usize,
    pub firewall_backend: String,
    pub firewall_readable: bool,
    pub firewall_rule_count: usize,
    pub note_count: usize,
}

pub fn summarize(snapshot: &Snapshot) -> Summary {
    let interfaces_up = snapshot
        .interfaces
        .iter()
        .filter(|interface| interface.is_up())
        .count();
    let mut ipv4_addresses = 0;
    let mut ipv6_addresses = 0;
    for interface in &snapshot.interfaces {
        for cidr in &interface.addresses {
            match cidr.family() {
                IpVersion::V4 => ipv4_addresses += 1,
                IpVersion::V6 => ipv6_addresses += 1,
            }
        }
    }
    let default_routes = snapshot
        .routes
        .iter()
        .filter(|route| route.is_default())
        .map(|route| {
            let gateway = route
                .gateway
                .map(|gateway| gateway.to_string())
                .unwrap_or_else(|| "direct".to_string());
            format!("{} via {} dev {}", route.family, gateway, route.interface)
        })
        .collect::<Vec<_>>();
    Summary {
        interface_count: snapshot.interfaces.len(),
        interfaces_up,
        ipv4_addresses,
        ipv6_addresses,
        default_routes,
        resolver_count: snapshot.dns.resolvers.len(),
        search_domain_count: snapshot.dns.search.len(),
        neighbor_count: snapshot.neighbors.len(),
        listening_count: snapshot
            .sockets
            .iter()
            .filter(|socket| socket.listening)
            .count(),
        established_count: snapshot
            .sockets
            .iter()
            .filter(|socket| !socket.listening && socket.state == SocketState::Established)
            .count(),
        wireless_count: snapshot.wireless.len(),
        firewall_backend: snapshot.firewall.backend.as_str().to_string(),
        firewall_readable: snapshot.firewall.readable,
        firewall_rule_count: snapshot.firewall.rule_count,
        note_count: snapshot.notes.len(),
    }
}

pub fn compact_summary(summary: &Summary) -> String {
    let default = summary
        .default_routes
        .first()
        .cloned()
        .unwrap_or_else(|| "none".to_string());
    format!(
        "net: {} iface(s) ({} up), default {}, dns {}, neighbors {}, listening {}, established {}",
        summary.interface_count,
        summary.interfaces_up,
        default,
        summary.resolver_count,
        summary.neighbor_count,
        summary.listening_count,
        summary.established_count
    )
}
