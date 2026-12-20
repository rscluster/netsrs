// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::Interface;
use crate::parse::windows::interfaces::parse_interfaces;

use super::command;

const SCRIPT: &str = r#"
$adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
    @{
        index = $_.ifIndex
        name = $_.Name
        description = $_.InterfaceDescription
        status = [string]$_.Status
        admin = [string]$_.AdminStatus
        mac = $_.MacAddress
        mtu = $_.MtuSize
        speed = $_.Speed
        media = [string]$_.MediaType
        pmedia = [string]$_.PhysicalMediaType
        ndis = [int]$_.NdisPhysicalMedium
        virtual = [bool]$_.Virtual
        hardware = [bool]$_.HardwareInterface
        connector = [bool]$_.ConnectorPresent
    }
})
$ipInterfaces = @(Get-NetIPInterface -ErrorAction SilentlyContinue | ForEach-Object {
    @{
        index = $_.ifIndex
        alias = $_.InterfaceAlias
        family = [string]$_.AddressFamily
        mtu = $_.NlMtu
        connection = [string]$_.ConnectionState
        metric = $_.InterfaceMetric
        dhcp = [string]$_.Dhcp
    }
})
$addresses = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object {
    @{
        index = $_.InterfaceIndex
        alias = $_.InterfaceAlias
        family = [string]$_.AddressFamily
        address = $_.IPAddress
        prefix = $_.PrefixLength
        state = [string]$_.AddressState
    }
})
$result = @{ adapters = $adapters; ipInterfaces = $ipInterfaces; addresses = $addresses }
ConvertTo-Json -InputObject $result -Depth 5 -Compress
"#;

pub(crate) fn interfaces() -> Result<Vec<Interface>> {
    let text = command::run_script(SCRIPT, 10_000, 1024 * 1024)?;
    parse_interfaces(&text)
}
