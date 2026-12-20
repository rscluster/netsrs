// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::{DnsConfig, HostEntry};
use crate::parse::etc::hosts::parse_hosts;
use crate::parse::etc::resolv::parse_resolv_conf;

use super::fsutil::read_text;

pub(crate) fn dns() -> Result<DnsConfig> {
    Ok(parse_resolv_conf(&read_text("/etc/resolv.conf")?))
}

pub(crate) fn hosts() -> Result<Vec<HostEntry>> {
    Ok(parse_hosts(&read_text("/etc/hosts")?))
}
