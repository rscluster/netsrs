// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use crate::address::{Cidr, is_zero_mac, normalize_mac};
use crate::model::{Interface, InterfaceKind};

use super::strip_zone;

/// Parses `ifconfig -a` output into interfaces.
///
/// Interfaces are returned in command order with their flags, MTU, MAC address,
/// IPv4/IPv6 CIDR addresses and a state derived from the `status:` line when
/// present or from `UP`/`RUNNING` flags otherwise. Hardware-port names are not
/// known here; use [`parse_hardware_ports`] and [`apply_hardware_ports`] to
/// refine interface kinds from `networksetup -listallhardwareports`.
pub fn parse_ifconfig(text: &str) -> Vec<Interface> {
    let mut interfaces = Vec::new();
    let mut current: Option<Builder> = None;
    for raw in text.lines() {
        let line = raw.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        if !raw.starts_with([' ', '\t']) {
            if let Some(builder) = current.take() {
                interfaces.push(builder.finish());
            }
            if let Some(builder) = parse_header(line) {
                current = Some(builder);
            }
            continue;
        }
        let Some(builder) = current.as_mut() else {
            continue;
        };
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("inet ") {
            builder.apply_inet(rest);
        } else if let Some(rest) = line.strip_prefix("inet6 ") {
            builder.apply_inet6(rest);
        } else if let Some(rest) = line.strip_prefix("ether ") {
            builder.apply_ether(rest);
        } else if let Some(rest) = line.strip_prefix("status: ") {
            builder.status = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("media: ") {
            builder.speed_mbps = parse_media_speed(rest).or(builder.speed_mbps);
        }
    }
    if let Some(builder) = current {
        interfaces.push(builder.finish());
    }
    interfaces
}

/// Parses `networksetup -listallhardwareports` into a device-to-port map.
pub fn parse_hardware_ports(text: &str) -> BTreeMap<String, String> {
    let mut ports = BTreeMap::new();
    let mut current_port: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            current_port = None;
            continue;
        }
        if let Some(value) = line.strip_prefix("Hardware Port:") {
            current_port = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("Device:") {
            let device = value.trim();
            if let Some(port) = current_port.as_ref()
                && !device.is_empty()
                && !port.is_empty()
            {
                ports
                    .entry(device.to_string())
                    .or_insert_with(|| port.clone());
            }
        }
    }
    ports
}

/// Refines interface kinds using the hardware-port map.
pub fn apply_hardware_ports(ports: &BTreeMap<String, String>, interfaces: &mut [Interface]) {
    for interface in interfaces {
        let Some(port) = ports.get(&interface.name) else {
            continue;
        };
        if matches!(interface.kind, InterfaceKind::Loopback | InterfaceKind::Tun) {
            continue;
        }
        let lower = port.to_ascii_lowercase();
        if is_wireless_port(port) {
            interface.kind = InterfaceKind::Wireless;
        } else if lower.contains("bridge") {
            interface.kind = InterfaceKind::Bridge;
        } else if lower.contains("bluetooth") {
            interface.kind = InterfaceKind::Unknown("bluetooth".to_string());
        } else if lower.contains("ethernet")
            || lower.contains("lan")
            || lower.contains("thunderbolt")
            || lower.contains("usb")
            || lower.contains("modem")
        {
            interface.kind = InterfaceKind::Ethernet;
        }
    }
}

/// Whether a hardware-port name describes a Wi-Fi interface.
pub fn is_wireless_port(port: &str) -> bool {
    let lower = port.to_ascii_lowercase();
    ["wi-fi", "wifi", "airport", "wireless", "wlan"]
        .iter()
        .any(|needle| lower.contains(needle))
}

#[derive(Debug, Default)]
struct Builder {
    name: String,
    index: Option<u32>,
    flags: Vec<String>,
    mtu: Option<u64>,
    mac: Option<String>,
    addresses: Vec<Cidr>,
    status: Option<String>,
    speed_mbps: Option<u64>,
}

impl Builder {
    fn apply_inet(&mut self, rest: &str) {
        let tokens = rest.split_whitespace().collect::<Vec<_>>();
        let Some(address) = tokens
            .first()
            .and_then(|value| value.parse::<IpAddr>().ok())
        else {
            return;
        };
        let Some(mask_index) = tokens.iter().position(|token| *token == "netmask") else {
            return;
        };
        let Some(prefix) = tokens
            .get(mask_index + 1)
            .and_then(|value| netmask_prefix(value))
        else {
            return;
        };
        if let Ok(cidr) = Cidr::new(address, prefix)
            && !self.addresses.contains(&cidr)
        {
            self.addresses.push(cidr);
        }
    }

    fn apply_inet6(&mut self, rest: &str) {
        let tokens = rest.split_whitespace().collect::<Vec<_>>();
        let Some(address) = tokens
            .first()
            .and_then(|value| strip_zone(value).parse::<IpAddr>().ok())
        else {
            return;
        };
        let prefix = tokens
            .iter()
            .position(|token| *token == "prefixlen")
            .and_then(|index| tokens.get(index + 1))
            .and_then(|value| value.parse::<u8>().ok());
        if let Some(prefix) = prefix
            && let Ok(cidr) = Cidr::new(address, prefix)
            && !self.addresses.contains(&cidr)
        {
            self.addresses.push(cidr);
        }
        if self.index.is_none()
            && let Some(index) = tokens
                .iter()
                .position(|token| *token == "scopeid")
                .and_then(|position| tokens.get(position + 1))
        {
            self.index = parse_hex_u32(index);
        }
    }

    fn apply_ether(&mut self, rest: &str) {
        let raw = rest.split_whitespace().next().unwrap_or("");
        if let Some(mac) = normalize_mac(raw).filter(|value| !is_zero_mac(value)) {
            self.mac = Some(mac);
        }
    }

    fn finish(self) -> Interface {
        let state = match self.status.as_deref() {
            Some(status) if status.eq_ignore_ascii_case("active") => "up".to_string(),
            Some(status) if status.eq_ignore_ascii_case("inactive") => "down".to_string(),
            Some(status) if !status.is_empty() => status.to_ascii_lowercase(),
            _ => {
                let up = self.flags.iter().any(|flag| flag == "UP");
                let running = self
                    .flags
                    .iter()
                    .any(|flag| flag == "RUNNING" || flag == "LOOPBACK");
                if up && running { "up" } else { "down" }.to_string()
            }
        };
        let kind = classify(&self.name, &self.flags);
        Interface {
            name: self.name,
            index: self.index,
            kind,
            state,
            mac: self.mac,
            mtu: self.mtu,
            addresses: self.addresses,
            flags: self.flags,
            speed_mbps: self.speed_mbps,
        }
    }
}

fn parse_header(line: &str) -> Option<Builder> {
    let (name, rest) = line.split_once(':')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let mut flags = Vec::new();
    if let Some(start) = rest.find("flags=") {
        let after = &rest[start + "flags=".len()..];
        if let Some(open) = after.find('<')
            && let Some(close) = after[open + 1..].find('>')
        {
            let inside = &after[open + 1..open + 1 + close];
            flags = inside
                .split(',')
                .map(|flag| flag.trim().to_ascii_uppercase())
                .filter(|flag| !flag.is_empty())
                .collect();
        }
    }
    let tokens = rest.split_whitespace().collect::<Vec<_>>();
    let mtu = tokens
        .iter()
        .position(|token| *token == "mtu")
        .and_then(|index| tokens.get(index + 1))
        .and_then(|value| value.parse::<u64>().ok());
    Some(Builder {
        name: name.to_string(),
        flags,
        mtu,
        ..Builder::default()
    })
}

fn parse_hex_u32(value: &str) -> Option<u32> {
    let hex = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    u32::from_str_radix(hex, 16).ok()
}

fn netmask_prefix(value: &str) -> Option<u8> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        let bits = u32::from_str_radix(hex, 16).ok()?;
        return Some(bits.leading_ones() as u8);
    }
    let mask: Ipv4Addr = value.parse().ok()?;
    Some(u32::from(mask).leading_ones() as u8)
}

fn parse_media_speed(text: &str) -> Option<u64> {
    let lower = text.to_ascii_lowercase();
    for (needle, speed) in [
        ("2.5gbase", 2_500),
        ("5gbase", 5_000),
        ("10gbase", 10_000),
        ("1000base", 1_000),
        ("100base", 100),
        ("10base", 10),
    ] {
        if lower.contains(needle) {
            return Some(speed);
        }
    }
    None
}

fn classify(name: &str, flags: &[String]) -> InterfaceKind {
    if name == "lo0" || flags.iter().any(|flag| flag == "LOOPBACK") {
        return InterfaceKind::Loopback;
    }
    if ["utun", "tun", "tap", "gif", "stf", "ppp", "ipsec", "wg"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
    {
        return InterfaceKind::Tun;
    }
    if name.starts_with("bridge") {
        return InterfaceKind::Bridge;
    }
    if name.starts_with("anpi") {
        return InterfaceKind::Unknown("apple-network".to_string());
    }
    if ["awdl", "llw", "ap"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
    {
        return InterfaceKind::Wireless;
    }
    if name.starts_with("en") || name.starts_with("eth") {
        return InterfaceKind::Ethernet;
    }
    InterfaceKind::Unknown("unknown".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const IFCONFIG: &str = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\
\toptions=1203<RXCSUM,TXCSUM,TXSTATUS,SW_TIMESTAMP>\n\
\tinet 127.0.0.1 netmask 0xff000000\n\
\tinet6 ::1 prefixlen 128 \n\
\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1 \n\
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\
\toptions=6460<TSO4,TSO6,CHANNEL_IO,PARTIAL_CSUM,ZEROINVERT_CSUM>\n\
\tether 2e:0a:f7:06:13:07\n\
\tinet6 fe80::10f5:3f10:55f2:c14d%en0 prefixlen 64 secured scopeid 0xb \n\
\tinet 192.168.0.98 netmask 0xffffff00 broadcast 192.168.0.255\n\
\tnd6 options=201<PERFORMNUD,DAD>\n\
\tmedia: autoselect\n\
\tstatus: active\n\
en1: flags=8963<UP,BROADCAST,SMART,RUNNING,PROMISC,SIMPLEX,MULTICAST> mtu 1500\n\
\tether 36:5d:ee:3f:04:c0\n\
\tmedia: autoselect (1000baseT <full-duplex>)\n\
\tstatus: inactive\n\
utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n\
\tinet6 fe80::1346:a584:7669:7bd1%utun0 prefixlen 64 scopeid 0xf \n\
bridge0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\
\tether 36:5d:ee:3f:04:c0\n\
\tstatus: inactive\n";

    const HARDWARE_PORTS: &str = "\nHardware Port: Ethernet Adapter (en3)\n\
Device: en3\n\
Ethernet Address: b6:e1:d9:4d:75:6d\n\
\n\
Hardware Port: Thunderbolt Bridge\n\
Device: bridge0\n\
Ethernet Address: 36:5d:ee:3f:04:c0\n\
\n\
Hardware Port: Wi-Fi\n\
Device: en0\n\
Ethernet Address: 68:5e:dd:68:fc:54\n\
\n\
Hardware Port: Thunderbolt 1\n\
Device: en1\n\
Ethernet Address: 36:5d:ee:3f:04:c0\n";

    #[test]
    fn parses_ifconfig_flags_addresses_and_status() {
        let interfaces = parse_ifconfig(IFCONFIG);
        assert_eq!(interfaces.len(), 5);

        let loopback = interfaces
            .iter()
            .find(|interface| interface.name == "lo0")
            .expect("lo0");
        assert_eq!(loopback.kind, InterfaceKind::Loopback);
        assert_eq!(loopback.state, "up");
        assert!(loopback.is_up());
        assert!(loopback.is_loopback());
        assert_eq!(loopback.mtu, Some(16384));
        assert_eq!(loopback.index, Some(1));
        assert_eq!(loopback.addresses.len(), 3);
        assert_eq!(loopback.addresses[0].to_string(), "127.0.0.1/8");
        assert_eq!(loopback.addresses[1].to_string(), "::1/128");
        assert_eq!(loopback.addresses[2].to_string(), "fe80::1/64");

        let ethernet = interfaces
            .iter()
            .find(|interface| interface.name == "en0")
            .expect("en0");
        assert_eq!(ethernet.state, "up");
        assert_eq!(ethernet.index, Some(11));
        assert_eq!(ethernet.mac.as_deref(), Some("2e:0a:f7:06:13:07"));
        assert_eq!(ethernet.addresses.len(), 2);
        assert_eq!(ethernet.addresses[1].to_string(), "192.168.0.98/24");
        assert_eq!(
            ethernet.addresses[0].address.to_string(),
            "fe80::10f5:3f10:55f2:c14d"
        );

        let inactive = interfaces
            .iter()
            .find(|interface| interface.name == "en1")
            .expect("en1");
        assert_eq!(inactive.state, "down");
        assert!(!inactive.is_up());
        assert!(inactive.is_promiscuous());
        assert_eq!(inactive.speed_mbps, Some(1000));

        let tunnel = interfaces
            .iter()
            .find(|interface| interface.name == "utun0")
            .expect("utun0");
        assert_eq!(tunnel.kind, InterfaceKind::Tun);
        assert_eq!(tunnel.state, "up");
        assert_eq!(tunnel.index, Some(15));

        let bridge = interfaces
            .iter()
            .find(|interface| interface.name == "bridge0")
            .expect("bridge0");
        assert_eq!(bridge.kind, InterfaceKind::Bridge);
    }

    #[test]
    fn applies_hardware_ports_to_refine_kinds() {
        let ports = parse_hardware_ports(HARDWARE_PORTS);
        assert_eq!(ports.get("en0").map(String::as_str), Some("Wi-Fi"));
        assert_eq!(
            ports.get("bridge0").map(String::as_str),
            Some("Thunderbolt Bridge")
        );
        assert!(is_wireless_port("Wi-Fi"));
        assert!(!is_wireless_port("Thunderbolt 1"));

        let mut interfaces = parse_ifconfig(IFCONFIG);
        apply_hardware_ports(&ports, &mut interfaces);
        let by_name = |name: &str| {
            interfaces
                .iter()
                .find(|interface| interface.name == name)
                .expect("interface")
        };
        assert_eq!(by_name("en0").kind, InterfaceKind::Wireless);
        assert_eq!(by_name("en1").kind, InterfaceKind::Ethernet);
        assert_eq!(by_name("bridge0").kind, InterfaceKind::Bridge);
        assert_eq!(by_name("lo0").kind, InterfaceKind::Loopback);
        assert_eq!(by_name("utun0").kind, InterfaceKind::Tun);
    }

    #[test]
    fn classifies_special_macos_interfaces() {
        let sample = "awdl0: flags=8863<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n\
\tstatus: active\n\
ap1: flags=8863<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n\
\tstatus: inactive\n\
anpi0: flags=8863<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n\
\tstatus: inactive\n\
gif0: flags=8010<POINTOPOINT,MULTICAST> mtu 1280\n";
        let interfaces = parse_ifconfig(sample);
        let kind = |name: &str| {
            interfaces
                .iter()
                .find(|interface| interface.name == name)
                .expect("interface")
                .kind
                .clone()
        };
        assert_eq!(kind("awdl0"), InterfaceKind::Wireless);
        assert_eq!(kind("ap1"), InterfaceKind::Wireless);
        assert_eq!(
            kind("anpi0"),
            InterfaceKind::Unknown("apple-network".to_string())
        );
        assert_eq!(kind("gif0"), InterfaceKind::Tun);
        let gif = interfaces
            .iter()
            .find(|interface| interface.name == "gif0")
            .expect("gif0");
        assert_eq!(gif.state, "down");
    }
}
