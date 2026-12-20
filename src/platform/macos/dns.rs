// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::{DnsConfig, HostEntry};
use crate::parse::etc::hosts::parse_hosts;
use crate::parse::etc::resolv::parse_resolv_conf;
use crate::parse::macos::dns::parse_scutil_dns;

use super::command;
use super::fsutil::read_text;

pub(crate) fn dns() -> Result<DnsConfig> {
    if let Ok(text) = command::run(command::SCUTIL, &["--dns"], 2000, 512 * 1024) {
        let config = parse_scutil_dns(&text);
        if !config.resolvers.is_empty() || !config.search.is_empty() || !config.options.is_empty() {
            return Ok(config);
        }
    }
    Ok(parse_resolv_conf(&read_text("/etc/resolv.conf")?))
}

pub(crate) fn hosts() -> Result<Vec<HostEntry>> {
    Ok(parse_hosts(&read_text("/etc/hosts")?))
}
