// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

//! Pure parsers for the JSON fixture format historically emitted by the
//! Windows PowerShell collectors (kept as public pure-parsing utilities).

pub mod dns;
pub mod firewall;
pub mod interfaces;
pub mod json;
pub mod neighbors;
pub mod routes;
pub mod sockets;
pub mod traffic;
pub mod wireless;

use std::net::IpAddr;

use crate::address::IpVersion;
use crate::error::{NetError, Result};

use json::Json;

pub(crate) fn parse_document(text: &str) -> Result<Json> {
    Json::parse(text).map_err(|error| NetError::new(format!("invalid PowerShell JSON: {error}")))
}

pub(crate) fn items_of<'a>(root: &'a Json, key: &str) -> Vec<&'a Json> {
    root.get(key).map(Json::items).unwrap_or_default()
}

pub(crate) fn text_field(item: &Json, key: &str) -> Option<String> {
    item.get(key).and_then(Json::as_str).map(str::to_string)
}

pub(crate) fn parse_family(text: &str) -> Option<IpVersion> {
    match text.trim().to_ascii_lowercase().as_str() {
        "ipv4" | "2" | "af_inet" | "inet" => Some(IpVersion::V4),
        "ipv6" | "23" | "af_inet6" | "inet6" => Some(IpVersion::V6),
        _ => None,
    }
}

pub(crate) fn parse_ip(text: &str) -> Option<IpAddr> {
    let trimmed = text.trim().trim_start_matches('[').trim_end_matches(']');
    let without_zone = trimmed.split('%').next().unwrap_or(trimmed);
    without_zone.parse().ok()
}
