// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::net::IpAddr;

use crate::address::{Cidr, IpVersion};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub family: IpVersion,
    pub destination: Cidr,
    pub gateway: Option<IpAddr>,
    pub interface: String,
    pub metric: Option<u32>,
    pub scope: Option<String>,
}

impl Route {
    pub fn is_default(&self) -> bool {
        self.destination.is_default()
    }
}
