// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

//! Windows collectors backed by native Win32 APIs (IP Helper, WLAN, COM
//! firewall and Toolhelp) through the isolated `ffi` submodule.

pub mod dns;
mod ffi;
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
    "GetAdaptersAddresses"
}
