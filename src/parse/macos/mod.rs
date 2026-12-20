// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

//! Pure parsers for the text emitted by the macOS system utilities.

pub mod dns;
pub mod firewall;
pub mod interfaces;
pub mod neighbors;
pub mod routes;
pub mod sockets;
pub mod traffic;
pub mod wireless;

use std::net::IpAddr;

pub(crate) fn strip_zone(value: &str) -> &str {
    value.split('%').next().unwrap_or(value)
}

pub(crate) fn parse_ip(value: &str) -> Option<IpAddr> {
    let trimmed = value.trim().trim_start_matches('[').trim_end_matches(']');
    strip_zone(trimmed).parse().ok()
}
