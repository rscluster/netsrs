// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::SocketEntry;
use crate::parse::windows::sockets::parse_sockets;

use super::command;

const SCRIPT_BEFORE_FLAG: &str = r#"
$tcp = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | ForEach-Object {
    @{
        local = $_.LocalAddress
        lport = $_.LocalPort
        remote = $_.RemoteAddress
        rport = $_.RemotePort
        state = [string]$_.State
        pid = $_.OwningProcess
    }
})
$udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object {
    @{
        local = $_.LocalAddress
        lport = $_.LocalPort
        pid = $_.OwningProcess
    }
})
$processes = $null
if ($includeProcesses) {
    $processes = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
        @{ id = $_.Id; name = $_.ProcessName }
    })
}
$result = @{ tcp = $tcp; udp = $udp; processes = $processes }
ConvertTo-Json -InputObject $result -Depth 5 -Compress
"#;

pub(crate) fn sockets(include_processes: bool) -> Result<Vec<SocketEntry>> {
    let flag = if include_processes { "$true" } else { "$false" };
    let script = format!("$includeProcesses = {flag}\n{SCRIPT_BEFORE_FLAG}");
    let text = command::run_script(&script, 15_000, 2 * 1024 * 1024)?;
    parse_sockets(&text)
}
