// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::WirelessLink;
use crate::parse::macos::interfaces::{is_wireless_port, parse_hardware_ports};
use crate::parse::macos::wireless::{
    is_wifi_summary, parse_airport_network, parse_ipconfig_summary,
};

use super::command;

pub(crate) fn wireless() -> Result<Vec<WirelessLink>> {
    let ports_text = command::run(
        command::NETWORKSETUP,
        &["-listallhardwareports"],
        2000,
        64 * 1024,
    )?;
    let ports = parse_hardware_ports(&ports_text);
    let mut devices = ports
        .iter()
        .filter(|(_, port)| is_wireless_port(port))
        .map(|(device, _)| device.clone())
        .collect::<Vec<_>>();
    if devices.is_empty() {
        for device in ports.keys() {
            let args = ["getsummary", device.as_str()];
            if let Ok(summary) = command::run(command::IPCONFIG, &args, 2000, 128 * 1024)
                && is_wifi_summary(&summary)
            {
                devices.push(device.clone());
            }
        }
    }
    devices.sort();
    devices.dedup();
    let mut links = Vec::new();
    for device in devices {
        let args = ["getsummary", device.as_str()];
        let summary = command::run(command::IPCONFIG, &args, 2000, 128 * 1024).unwrap_or_default();
        let mut link = parse_ipconfig_summary(&device, &summary);
        if link.ssid.is_none() {
            let args = ["-getairportnetwork", device.as_str()];
            if let Ok(text) = command::run(command::NETWORKSETUP, &args, 2000, 16 * 1024) {
                link.ssid = parse_airport_network(&text);
            }
        }
        links.push(link);
    }
    links.sort_by(|left, right| left.interface.cmp(&right.interface));
    Ok(links)
}
