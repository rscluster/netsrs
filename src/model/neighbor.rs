// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::net::IpAddr;

use crate::address::IpVersion;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub family: IpVersion,
    pub address: IpAddr,
    pub mac: Option<String>,
    pub interface: String,
    pub state: String,
}
