// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::WirelessLink;
use crate::parse::windows::wireless::parse_wireless;

use super::command;

const SCRIPT: &str = r#"
$adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
    $_.NdisPhysicalMedium -eq 9 -or
    [string]$_.PhysicalMediaType -like '*802.11*' -or
    [string]$_.MediaType -like '*802.11*'
} | ForEach-Object {
    @{
        name = $_.Name
        description = $_.InterfaceDescription
        status = [string]$_.Status
        ndis = [int]$_.NdisPhysicalMedium
    }
})
$names = @($adapters | ForEach-Object { $_.name })
$profiles = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object {
    $names -contains $_.InterfaceAlias
} | ForEach-Object {
    @{ name = $_.Name; alias = $_.InterfaceAlias }
})
$netsh = ''
try {
    $netsh = (& netsh.exe wlan show interfaces 2>$null | Out-String)
} catch {
    $netsh = ''
}
$result = @{ adapters = $adapters; profiles = $profiles; netsh = $netsh }
ConvertTo-Json -InputObject $result -Depth 5 -Compress
"#;

pub(crate) fn wireless() -> Result<Vec<WirelessLink>> {
    let text = command::run_script(SCRIPT, 10_000, 512 * 1024)?;
    parse_wireless(&text)
}
