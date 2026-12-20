// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;

use crate::address::{Cidr, is_zero_mac, normalize_mac};
use crate::error::Result;
use crate::model::{Interface, InterfaceKind};

use super::json::Json;
use super::{items_of, parse_document, parse_ip, text_field};

const INVALID_MTU: u64 = u32::MAX as u64;

#[derive(Debug, Default)]
struct Builder {
    name: String,
    index: u32,
    connected: bool,
    saw_ip_interface: bool,
    adapter_status: Option<String>,
    mac: Option<String>,
    mtu: Option<u64>,
    speed_mbps: Option<u64>,
    addresses: Vec<Cidr>,
    description: String,
    media: String,
    pmedia: String,
    ndis: Option<u64>,
    virtualized: bool,
    hardware: bool,
    has_adapter: bool,
}

/// Parses the JSON produced by the Windows interfaces collector.
pub fn parse_interfaces(text: &str) -> Result<Vec<Interface>> {
    let root = parse_document(text)?;
    let mut builders: BTreeMap<u32, Builder> = BTreeMap::new();

    for item in items_of(&root, "ipInterfaces") {
        let Some(index) = item.get("index").and_then(Json::as_u32) else {
            continue;
        };
        let alias = text_field(item, "alias").unwrap_or_default();
        let connection = text_field(item, "connection").unwrap_or_default();
        let mtu = item
            .get("mtu")
            .and_then(Json::as_u64)
            .filter(|value| *value > 0 && *value != INVALID_MTU);
        let builder = builders.entry(index).or_insert_with(|| Builder {
            index,
            ..Builder::default()
        });
        if !alias.is_empty() {
            builder.name = alias;
        }
        builder.saw_ip_interface = true;
        if connection.eq_ignore_ascii_case("connected") {
            builder.connected = true;
        }
        if builder.mtu.is_none() {
            builder.mtu = mtu;
        }
    }

    for item in items_of(&root, "adapters") {
        let Some(index) = item.get("index").and_then(Json::as_u32) else {
            continue;
        };
        let name = text_field(item, "name").unwrap_or_default();
        let status = text_field(item, "status").unwrap_or_default();
        let mac = text_field(item, "mac")
            .and_then(|value| normalize_mac(&value))
            .filter(|value| !is_zero_mac(value));
        let mtu = item
            .get("mtu")
            .and_then(Json::as_u64)
            .filter(|value| *value > 0 && *value != INVALID_MTU);
        let speed_mbps = item
            .get("speed")
            .and_then(Json::as_u64)
            .filter(|value| *value >= 1_000_000)
            .map(|value| value / 1_000_000);
        let builder = builders.entry(index).or_insert_with(|| Builder {
            name: name.clone(),
            index,
            ..Builder::default()
        });
        if builder.name.is_empty() {
            builder.name = name;
        }
        builder.has_adapter = true;
        if status.eq_ignore_ascii_case("up") {
            builder.connected = true;
        }
        if builder.adapter_status.is_none() && !status.is_empty() {
            builder.adapter_status = Some(status);
        }
        if builder.mac.is_none() {
            builder.mac = mac;
        }
        if builder.mtu.is_none() {
            builder.mtu = mtu;
        }
        if builder.speed_mbps.is_none() {
            builder.speed_mbps = speed_mbps;
        }
        builder.description = text_field(item, "description").unwrap_or_default();
        builder.media = text_field(item, "media").unwrap_or_default();
        builder.pmedia = text_field(item, "pmedia").unwrap_or_default();
        builder.ndis = item.get("ndis").and_then(Json::as_u64);
        builder.virtualized = item.get("virtual").and_then(Json::as_bool).unwrap_or(false);
        builder.hardware = item
            .get("hardware")
            .and_then(Json::as_bool)
            .unwrap_or(false);
    }

    for item in items_of(&root, "addresses") {
        let Some(index) = item.get("index").and_then(Json::as_u32) else {
            continue;
        };
        let Some(address) = item
            .get("address")
            .and_then(Json::as_str)
            .and_then(parse_ip)
        else {
            continue;
        };
        let Some(prefix) = item
            .get("prefix")
            .and_then(Json::as_u64)
            .and_then(|value| u8::try_from(value).ok())
        else {
            continue;
        };
        let Ok(cidr) = Cidr::new(address, prefix) else {
            continue;
        };
        let alias = text_field(item, "alias").unwrap_or_default();
        let builder = builders.entry(index).or_insert_with(|| Builder {
            name: alias.clone(),
            index,
            ..Builder::default()
        });
        if builder.name.is_empty() && !alias.is_empty() {
            builder.name = alias;
        }
        if !builder.addresses.contains(&cidr) {
            builder.addresses.push(cidr);
        }
    }

    let interfaces = builders
        .into_values()
        .map(|builder| {
            let loopback = is_loopback(&builder);
            let state = state_for(&builder);
            let mut flags = Vec::new();
            if builder.connected {
                flags.push("UP".to_string());
            }
            if loopback {
                flags.push("LOOPBACK".to_string());
            }
            Interface {
                name: if builder.name.is_empty() {
                    format!("if{}", builder.index)
                } else {
                    builder.name.clone()
                },
                index: Some(builder.index),
                kind: classify(&builder, loopback),
                state,
                mac: builder.mac.clone(),
                mtu: builder.mtu,
                addresses: builder.addresses.clone(),
                flags,
                speed_mbps: builder.speed_mbps,
            }
        })
        .collect::<Vec<_>>();
    Ok(interfaces)
}

fn is_loopback(builder: &Builder) -> bool {
    let name = builder.name.to_ascii_lowercase();
    let description = builder.description.to_ascii_lowercase();
    name.starts_with("loopback")
        || description.contains("loopback")
        || (builder.index == 1 && !builder.has_adapter)
}

fn classify(builder: &Builder, loopback: bool) -> InterfaceKind {
    if loopback {
        return InterfaceKind::Loopback;
    }
    let name = builder.name.to_ascii_lowercase();
    let description = builder.description.to_ascii_lowercase();
    let media = builder.media.to_ascii_lowercase();
    let pmedia = builder.pmedia.to_ascii_lowercase();
    let text = format!("{name} {description}");
    if builder.ndis == Some(9)
        || media.contains("802.11")
        || pmedia.contains("802.11")
        || ["wi-fi", "wifi", "wireless", "wlan"]
            .iter()
            .any(|needle| text.contains(needle))
    {
        return InterfaceKind::Wireless;
    }
    if ["bridge", "vethernet", "hyper-v virtual"]
        .iter()
        .any(|needle| text.contains(needle))
    {
        return InterfaceKind::Bridge;
    }
    if [
        "tunnel",
        "vpn",
        "wan miniport",
        "teredo",
        "ip-https",
        "6to4",
        "pppoe",
        "ppp",
        "l2tp",
        "ikev2",
        "sstp",
        "wireguard",
        "openvpn",
        "tap-windows",
    ]
    .iter()
    .any(|needle| text.contains(needle))
    {
        return InterfaceKind::Tun;
    }
    if media == "802.3" || pmedia == "802.3" || (builder.hardware && !builder.virtualized) {
        return InterfaceKind::Ethernet;
    }
    if builder.virtualized {
        return InterfaceKind::Unknown("virtual".to_string());
    }
    InterfaceKind::Unknown("unknown".to_string())
}

fn state_for(builder: &Builder) -> String {
    if builder.connected {
        return "up".to_string();
    }
    let Some(status) = builder.adapter_status.as_deref() else {
        return if builder.saw_ip_interface {
            "down".to_string()
        } else {
            "unknown".to_string()
        };
    };
    let lower = status.to_ascii_lowercase();
    match lower.as_str() {
        "" => "unknown".to_string(),
        "up" => "up".to_string(),
        "disconnected" | "disabled" | "not present" | "lower layer down" | "down" => {
            "down".to_string()
        }
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::IpVersion;

    const SAMPLE: &str = r#"{
        "adapters": [
            {"index":10,"name":"Ethernet","description":"Intel(R) 82574L Gigabit Network Connection","status":"Up","admin":"Up","mac":"52-54-00-42-29-0A","mtu":1500,"speed":1000000000,"media":"802.3","pmedia":"802.3","ndis":14,"virtual":false,"hardware":true,"connector":true},
            {"index":12,"name":"Wi-Fi","description":"Intel(R) Wi-Fi 6 AX201","status":"Disconnected","admin":"Up","mac":"AA-BB-CC-DD-EE-FF","mtu":1500,"speed":0,"media":"Native 802.11","pmedia":"Native 802.11","ndis":9,"virtual":false,"hardware":true,"connector":true}
        ],
        "ipInterfaces": [
            {"index":10,"alias":"Ethernet","family":"IPv4","mtu":1500,"connection":"Connected","metric":25,"dhcp":"Enabled"},
            {"index":10,"alias":"Ethernet","family":"IPv6","mtu":1500,"connection":"Connected","metric":25,"dhcp":"Enabled"},
            {"index":1,"alias":"Loopback Pseudo-Interface 1","family":"IPv4","mtu":4294967295,"connection":"Connected","metric":75,"dhcp":"Disabled"}
        ],
        "addresses": [
            {"index":10,"alias":"Ethernet","family":"IPv4","address":"192.168.122.7","prefix":24,"state":"Preferred"},
            {"index":10,"alias":"Ethernet","family":"IPv6","address":"fe80::5cb4:d36d:230c:27f7%10","prefix":64,"state":"Preferred"},
            {"index":1,"alias":"Loopback Pseudo-Interface 1","family":"IPv4","address":"127.0.0.1","prefix":8,"state":"Preferred"}
        ]
    }"#;

    #[test]
    fn parses_adapters_ip_interfaces_and_addresses() {
        let interfaces = parse_interfaces(SAMPLE).expect("parse");
        assert_eq!(interfaces.len(), 3);
        let ethernet = interfaces
            .iter()
            .find(|interface| interface.name == "Ethernet")
            .expect("ethernet");
        assert_eq!(ethernet.index, Some(10));
        assert_eq!(ethernet.kind, InterfaceKind::Ethernet);
        assert_eq!(ethernet.state, "up");
        assert!(ethernet.is_up());
        assert!(!ethernet.is_loopback());
        assert_eq!(ethernet.mac.as_deref(), Some("52:54:00:42:29:0a"));
        assert_eq!(ethernet.mtu, Some(1500));
        assert_eq!(ethernet.speed_mbps, Some(1000));
        assert_eq!(ethernet.addresses.len(), 2);
        assert_eq!(ethernet.addresses[0].family(), IpVersion::V4);
        assert_eq!(ethernet.addresses[0].to_string(), "192.168.122.7/24");
        assert_eq!(
            ethernet.addresses[1].address.to_string(),
            "fe80::5cb4:d36d:230c:27f7"
        );

        let wifi = interfaces
            .iter()
            .find(|interface| interface.name == "Wi-Fi")
            .expect("wifi");
        assert_eq!(wifi.kind, InterfaceKind::Wireless);
        assert_eq!(wifi.state, "down");
        assert!(!wifi.is_up());

        let loopback = interfaces
            .iter()
            .find(|interface| interface.name == "Loopback Pseudo-Interface 1")
            .expect("loopback");
        assert_eq!(loopback.kind, InterfaceKind::Loopback);
        assert!(loopback.is_up());
        assert!(loopback.is_loopback());
        assert_eq!(loopback.mtu, None);
        assert_eq!(loopback.addresses.len(), 1);
    }

    #[test]
    fn tolerates_missing_sections_and_bad_addresses() {
        let interfaces = parse_interfaces(r#"{"adapters":[{"index":3,"name":"vEthernet (WSL)","virtual":true,"hardware":false,"status":"Up"}]}"#).expect("parse");
        assert_eq!(interfaces.len(), 1);
        assert_eq!(interfaces[0].kind, InterfaceKind::Bridge);
        assert!(interfaces[0].is_up());
        let empty =
            parse_interfaces(r#"{"adapters":[],"ipInterfaces":[],"addresses":[]}"#).expect("parse");
        assert!(empty.is_empty());
        let bad =
            parse_interfaces(r#"{"addresses":[{"index":2,"address":"not-an-ip","prefix":24}]}"#)
                .expect("parse");
        assert!(bad.is_empty());
    }
}
