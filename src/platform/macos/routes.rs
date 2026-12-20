// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::address::IpVersion;
use crate::error::Result;
use crate::model::Route;
use crate::parse::macos::routes::parse_routes;

use super::command;

pub(crate) fn routes() -> Result<Vec<Route>> {
    let ipv4 = command::run(command::NETSTAT, &["-rn", "-f", "inet"], 2000, 512 * 1024)?;
    let ipv6 = command::run(command::NETSTAT, &["-rn", "-f", "inet6"], 2000, 512 * 1024)?;
    let mut routes = parse_routes(&ipv4, IpVersion::V4);
    routes.extend(parse_routes(&ipv6, IpVersion::V6));
    routes.sort_by(|left, right| {
        left.family
            .as_str()
            .cmp(right.family.as_str())
            .then_with(|| {
                left.destination
                    .to_string()
                    .cmp(&right.destination.to_string())
            })
            .then_with(|| left.interface.cmp(&right.interface))
    });
    Ok(routes)
}
