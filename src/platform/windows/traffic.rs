// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::TrafficCounter;
use crate::parse::windows::traffic::parse_traffic;

use super::command;

const SCRIPT: &str = r#"
$stats = @(Get-NetAdapterStatistics -ErrorAction SilentlyContinue | ForEach-Object {
    @{
        name = $_.Name
        rxbytes = $_.ReceivedBytes
        rxpackets = $_.ReceivedUnicastPackets
        rxmulti = $_.ReceivedMulticastPackets
        rxbcast = $_.ReceivedBroadcastPackets
        rxerrors = $_.ReceivedPacketErrors
        rxdisc = $_.ReceivedDiscardedPackets
        txbytes = $_.SentBytes
        txpackets = $_.SentUnicastPackets
        txmulti = $_.SentMulticastPackets
        txbcast = $_.SentBroadcastPackets
        txerrors = $_.SentPacketErrors
        txdisc = $_.SentDiscardedPackets
    }
})
ConvertTo-Json -InputObject $stats -Depth 4 -Compress
"#;

pub(crate) fn traffic() -> Result<Vec<TrafficCounter>> {
    let text = command::run_script(SCRIPT, 10_000, 512 * 1024)?;
    parse_traffic(&text)
}
