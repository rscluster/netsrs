// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

//! Windows collectors backed by bounded, read-only PowerShell queries to the
//! NetAdapter, NetTCPIP, DnsClient and NetSecurity CIM cmdlets.

pub mod command;
pub mod dns;
pub mod firewall;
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
    "Get-DnsClientServerAddress"
}
