// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::Interface;
use crate::parse::macos::interfaces::{apply_hardware_ports, parse_hardware_ports, parse_ifconfig};
use crate::parse::macos::traffic::parse_link_indices;

use super::command;

pub(crate) fn interfaces() -> Result<Vec<Interface>> {
    let text = command::run(command::IFCONFIG, &["-a"], 2000, 512 * 1024)?;
    let mut interfaces = parse_ifconfig(&text);
    if let Ok(ports_text) = command::run(
        command::NETWORKSETUP,
        &["-listallhardwareports"],
        2000,
        64 * 1024,
    ) {
        let ports = parse_hardware_ports(&ports_text);
        apply_hardware_ports(&ports, &mut interfaces);
    }
    if let Ok(stats_text) = command::run(command::NETSTAT, &["-inb"], 3000, 512 * 1024) {
        let indices = parse_link_indices(&stats_text);
        for interface in &mut interfaces {
            if let Some(index) = indices.get(&interface.name) {
                interface.index = Some(*index);
            }
        }
    }
    interfaces.sort_by(|left, right| {
        left.index
            .unwrap_or(u32::MAX)
            .cmp(&right.index.unwrap_or(u32::MAX))
            .then_with(|| left.name.cmp(&right.name))
    });
    Ok(interfaces)
}
