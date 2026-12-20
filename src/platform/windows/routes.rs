// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::Route;
use crate::parse::windows::routes::parse_routes;

use super::command;

const SCRIPT: &str = r#"
$routes = @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction SilentlyContinue | ForEach-Object {
    @{
        family = [string]$_.AddressFamily
        destination = $_.DestinationPrefix
        nexthop = $_.NextHop
        alias = $_.InterfaceAlias
        metric = $_.RouteMetric
        ifmetric = $_.InterfaceMetric
        protocol = [string]$_.Protocol
        state = [string]$_.State
        index = $_.ifIndex
    }
})
ConvertTo-Json -InputObject $routes -Depth 4 -Compress
"#;

pub(crate) fn routes() -> Result<Vec<Route>> {
    let text = command::run_script(SCRIPT, 10_000, 512 * 1024)?;
    parse_routes(&text)
}
