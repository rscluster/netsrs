// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::Route;
use crate::parse::procfs::route::{parse_ipv4_routes, parse_ipv6_routes};

use super::fsutil::read_text;

pub(crate) fn routes() -> Result<Vec<Route>> {
    let mut routes = parse_ipv4_routes(&read_text("/proc/net/route")?);
    routes.extend(parse_ipv6_routes(&read_text("/proc/net/ipv6_route")?));
    Ok(routes)
}
