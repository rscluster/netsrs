// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::FirewallStatus;
use crate::parse::windows::firewall::parse_firewall;

use super::command;

const SCRIPT_BEFORE_FLAG: &str = r#"
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue | ForEach-Object {
    @{
        name = $_.Name
        enabled = [string]$_.Enabled
        inbound = [string]$_.DefaultInboundAction
        outbound = [string]$_.DefaultOutboundAction
    }
})
$all = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
$ruleCount = $all.Count
$rules = @()
if ($includeRules) {
    $rules = @($all | ForEach-Object {
        @{
            name = $_.DisplayName
            direction = [string]$_.Direction
            action = [string]$_.Action
            enabled = [string]$_.Enabled
            profile = [string]$_.Profile
        }
    })
}
$result = @{ profiles = $profiles; ruleCount = $ruleCount; rules = $rules }
ConvertTo-Json -InputObject $result -Depth 5 -Compress
"#;

pub(crate) fn firewall(include_rules: bool) -> Result<FirewallStatus> {
    let flag = if include_rules { "$true" } else { "$false" };
    let script = format!("$includeRules = {flag}\n{SCRIPT_BEFORE_FLAG}");
    let timeout = if include_rules { 20_000 } else { 10_000 };
    let text = command::run_script(&script, timeout, 4 * 1024 * 1024)?;
    parse_firewall(&text)
}
