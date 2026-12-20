// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::Neighbor;
use crate::parse::windows::neighbors::parse_neighbors;

use super::command;

const SCRIPT: &str = r#"
$neighbors = @(Get-NetNeighbor -PolicyStore ActiveStore -ErrorAction SilentlyContinue | ForEach-Object {
    @{
        family = [string]$_.AddressFamily
        ip = $_.IPAddress
        mac = $_.LinkLayerAddress
        alias = $_.InterfaceAlias
        state = [string]$_.State
        index = $_.ifIndex
    }
})
ConvertTo-Json -InputObject $neighbors -Depth 4 -Compress
"#;

pub(crate) fn neighbors() -> Result<Vec<Neighbor>> {
    let text = command::run_script(SCRIPT, 10_000, 512 * 1024)?;
    parse_neighbors(&text)
}
