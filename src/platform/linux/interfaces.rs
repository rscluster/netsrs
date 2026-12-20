// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::fs;
use std::path::Path;

use crate::address::{is_zero_mac, normalize_mac};
use crate::error::Result;
use crate::model::{Interface, InterfaceKind};
use crate::parse::iproute::addr::apply_ip_addr;
use crate::parse::procfs::ipv6::parse_if_inet6;

use super::command;
use super::fsutil::{read_optional, read_trimmed};

pub(crate) fn interfaces() -> Result<Vec<Interface>> {
    let mut interfaces = Vec::new();
    let entries = fs::read_dir("/sys/class/net")?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let base = entry.path();
        let index = read_trimmed(&format!("/sys/class/net/{name}/ifindex"))
            .and_then(|value| value.parse::<u32>().ok());
        let raw_mac = read_trimmed(&format!("/sys/class/net/{name}/address"));
        let mac = raw_mac
            .as_deref()
            .and_then(normalize_mac)
            .filter(|value| !is_zero_mac(value));
        let mtu = read_trimmed(&format!("/sys/class/net/{name}/mtu"))
            .and_then(|value| value.parse::<u64>().ok());
        let state = read_trimmed(&format!("/sys/class/net/{name}/operstate"))
            .unwrap_or_else(|| "unknown".to_string());
        let flags = read_trimmed(&format!("/sys/class/net/{name}/flags"))
            .and_then(|value| u32::from_str_radix(value.trim_start_matches("0x"), 16).ok())
            .map(flag_names)
            .unwrap_or_default();
        let speed_mbps = read_trimmed(&format!("/sys/class/net/{name}/speed"))
            .and_then(|value| value.parse::<i64>().ok())
            .filter(|value| *value > 0)
            .map(|value| value as u64);
        let link_type = read_trimmed(&format!("/sys/class/net/{name}/type"))
            .and_then(|value| value.parse::<u32>().ok());
        let kind = classify(&name, &base, &flags, link_type);
        interfaces.push(Interface {
            name,
            index,
            kind,
            state,
            mac,
            mtu,
            addresses: Vec::new(),
            flags,
            speed_mbps,
        });
    }
    if let Ok(text) = command::run("ip", &["-o", "addr", "show"], 2000, 512 * 1024) {
        apply_ip_addr(&text, &mut interfaces);
    } else if let Some(text) = read_optional("/proc/net/if_inet6") {
        parse_if_inet6(&text, &mut interfaces);
    }
    interfaces.sort_by(|left, right| {
        left.index
            .unwrap_or(u32::MAX)
            .cmp(&right.index.unwrap_or(u32::MAX))
            .then_with(|| left.name.cmp(&right.name))
    });
    Ok(interfaces)
}

fn flag_names(bits: u32) -> Vec<String> {
    let known = [
        (0x1, "UP"),
        (0x2, "BROADCAST"),
        (0x4, "DEBUG"),
        (0x8, "LOOPBACK"),
        (0x10, "POINTOPOINT"),
        (0x20, "NOTRAILERS"),
        (0x40, "RUNNING"),
        (0x80, "NOARP"),
        (0x100, "PROMISC"),
        (0x200, "ALLMULTI"),
        (0x400, "MASTER"),
        (0x800, "SLAVE"),
        (0x1000, "MULTICAST"),
    ];
    known
        .iter()
        .filter(|(mask, _)| bits & mask != 0)
        .map(|(_, label)| (*label).to_string())
        .collect()
}

fn classify(name: &str, base: &Path, flags: &[String], link_type: Option<u32>) -> InterfaceKind {
    if name == "lo" || flags.iter().any(|flag| flag == "LOOPBACK") {
        return InterfaceKind::Loopback;
    }
    if base.join("wireless").exists() || name.starts_with("wlan") || name.starts_with("wlp") {
        return InterfaceKind::Wireless;
    }
    if base.join("bridge").exists() || name.starts_with("br-") {
        return InterfaceKind::Bridge;
    }
    if name == "docker0" || name.starts_with("docker") {
        return InterfaceKind::Docker;
    }
    if name.starts_with("veth") {
        return InterfaceKind::Veth;
    }
    if base.join("tun_flags").exists()
        || name.starts_with("tun")
        || name.starts_with("tap")
        || name.starts_with("wg")
    {
        return InterfaceKind::Tun;
    }
    match link_type {
        Some(1) => InterfaceKind::Ethernet,
        Some(other) => InterfaceKind::Unknown(format!("type-{other}")),
        None => InterfaceKind::Unknown("unknown".to_string()),
    }
}
