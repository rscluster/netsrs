// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

//! Local network monitoring, inspection and review logic.
//!
//! The crate provides shared models, pure parsers, platform collectors,
//! rule-based review, local report building and opt-in probes. Callers own
//! CLI parsing and presentation.
#![forbid(unsafe_code)]

pub mod address;
pub mod dns;
pub mod error;
pub mod model;
pub mod parse;
pub mod platform;
pub mod probe;
pub mod report;
pub mod review;
pub mod snapshot;
pub mod summary;
pub mod traffic;

pub use address::{Cidr, IpVersion, normalize_mac};
pub use dns::{query as dns_query, query_with_resolver as dns_query_with_resolver};
pub use error::{NetError, Result};
pub use model::{
    Diagnostic, DnsConfig, DnsQueryResult, DnsRecord, FirewallBackend, FirewallPolicy,
    FirewallRule, FirewallStatus, HostEntry, Interface, InterfaceKind, Neighbor, RecordType,
    ReviewScope, Route, Severity, Snapshot, SocketEntry, SocketState, TrafficCounter, TrafficRate,
    Transport, WirelessLink,
};
pub use platform::{
    collect_dns, collect_firewall, collect_hosts, collect_interfaces, collect_neighbors,
    collect_routes, collect_sockets, collect_traffic, collect_wireless,
};
pub use probe::{ProbeReport, ProbeTarget, probe};
pub use report::{REPORT_SCHEMA_VERSION, Report, build_report};
pub use review::review;
pub use snapshot::collect as collect_snapshot;
pub use snapshot::collect_basic as collect_basic_snapshot;
pub use snapshot::collect_with_processes as collect_snapshot_with_processes;
pub use summary::{Summary, compact_summary, summarize};
pub use traffic::rates as traffic_rates;
