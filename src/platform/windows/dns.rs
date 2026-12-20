// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

use crate::error::{NetError, Result};
use crate::model::{DnsConfig, HostEntry};
use crate::parse::etc::hosts::parse_hosts;
use crate::parse::windows::dns::parse_dns_config;

use super::command;

const HOSTS_LIMIT: u64 = 512 * 1024;

const SCRIPT: &str = r#"
$servers = @(Get-DnsClientServerAddress -ErrorAction SilentlyContinue | ForEach-Object {
    @{
        alias = $_.InterfaceAlias
        index = $_.InterfaceIndex
        family = [string]$_.AddressFamily
        servers = @($_.ServerAddresses)
    }
})
$suffixes = @()
$global = Get-DnsClientGlobalSetting -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -ne $global) {
    $suffixes = @($global.SuffixSearchList)
}
$clientSuffixes = @(Get-DnsClient -ErrorAction SilentlyContinue | ForEach-Object {
    @{
        alias = $_.InterfaceAlias
        suffix = $_.ConnectionSpecificSuffix
    }
})
$result = @{ servers = $servers; suffixes = $suffixes; clientSuffixes = $clientSuffixes }
ConvertTo-Json -InputObject $result -Depth 5 -Compress
"#;

pub(crate) fn dns() -> Result<DnsConfig> {
    let text = command::run_script(SCRIPT, 10_000, 512 * 1024)?;
    parse_dns_config(&text)
}

pub(crate) fn hosts() -> Result<Vec<HostEntry>> {
    let path = hosts_path();
    let file = File::open(&path).map_err(|error| {
        NetError::new(format!(
            "cannot read hosts file {}: {error}",
            path.display()
        ))
    })?;
    let mut data = Vec::new();
    file.take(HOSTS_LIMIT)
        .read_to_end(&mut data)
        .map_err(|error| {
            NetError::new(format!(
                "cannot read hosts file {}: {error}",
                path.display()
            ))
        })?;
    Ok(parse_hosts(&String::from_utf8_lossy(&data)))
}

fn hosts_path() -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("windir"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}
