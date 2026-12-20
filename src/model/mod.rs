// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

pub mod diagnostic;
pub mod dns;
pub mod firewall;
pub mod interface;
pub mod neighbor;
pub mod route;
pub mod snapshot;
pub mod socket;
pub mod traffic;
pub mod wireless;

pub use diagnostic::{Diagnostic, ReviewScope, Severity};
pub use dns::{DnsConfig, DnsQueryResult, DnsRecord, HostEntry, RecordType};
pub use firewall::{FirewallBackend, FirewallPolicy, FirewallRule, FirewallStatus};
pub use interface::{Interface, InterfaceKind};
pub use neighbor::Neighbor;
pub use route::Route;
pub use snapshot::Snapshot;
pub use socket::{SocketEntry, SocketState, Transport};
pub use traffic::{TrafficCounter, TrafficRate};
pub use wireless::WirelessLink;
