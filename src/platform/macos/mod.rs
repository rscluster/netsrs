// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

//! macOS collectors backed by bounded, read-only system utilities
//! (`ifconfig`, `netstat`, `scutil`, `arp`, `ndp`, `networksetup`, `ipconfig`,
//! `pfctl` and `socketfilterfw`) and `/etc` files.

pub mod command;
pub mod dns;
pub mod firewall;
pub mod fsutil;
pub mod interfaces;
pub mod neighbors;
pub mod routes;
pub mod sockets;
pub mod traffic;
pub mod wireless;

pub(crate) use dns::{dns, hosts};
pub(crate) use firewall::firewall;
pub(crate) use interfaces::interfaces;
pub(crate) use neighbors::neighbors;
pub(crate) use routes::routes;
pub(crate) use sockets::sockets;
pub(crate) use traffic::traffic;
pub(crate) use wireless::wireless;

pub(crate) fn resolver_source() -> &'static str {
    "scutil --dns"
}
