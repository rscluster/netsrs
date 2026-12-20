// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::WirelessLink;

use super::json::Json;
use super::{items_of, parse_document, text_field};

/// Parses wireless adapters, connection profiles and best-effort
/// `netsh wlan show interfaces` text.
///
/// Labels from the `netsh` output are localized by Windows; English and
/// Spanish labels are recognized and unknown labels are ignored, leaving the
/// structured adapter/profile fields intact.
pub fn parse_wireless(text: &str) -> Result<Vec<WirelessLink>> {
    let root = parse_document(text)?;
    let mut links: Vec<WirelessLink> = Vec::new();

    for item in items_of(&root, "adapters") {
        let Some(name) = text_field(item, "name").filter(|value| !value.is_empty()) else {
            continue;
        };
        if links
            .iter()
            .any(|link| link.interface.eq_ignore_ascii_case(&name))
        {
            continue;
        }
        let status = text_field(item, "status")
            .map(|value| normalize_status(&value))
            .unwrap_or_else(|| "unknown".to_string());
        links.push(WirelessLink {
            interface: name,
            status,
            ..WirelessLink::default()
        });
    }

    for item in items_of(&root, "profiles") {
        let alias = text_field(item, "alias").unwrap_or_default();
        let name = text_field(item, "name").unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        if let Some(link) = links
            .iter_mut()
            .find(|link| link.interface.eq_ignore_ascii_case(&alias))
            && link.ssid.is_none()
        {
            link.ssid = Some(name);
        }
    }

    if let Some(netsh) = root.get("netsh").and_then(Json::as_str) {
        for block in parse_netsh(netsh) {
            let position = links
                .iter()
                .position(|link| link.interface.eq_ignore_ascii_case(&block.interface));
            let index = match position {
                Some(index) => index,
                None => {
                    links.push(WirelessLink {
                        interface: block.interface.clone(),
                        status: "unknown".to_string(),
                        ..WirelessLink::default()
                    });
                    links.len() - 1
                }
            };
            let link = &mut links[index];
            if let Some(ssid) = block.ssid
                && link.ssid.is_none()
            {
                link.ssid = Some(ssid);
            }
            if let Some(status) = block.status {
                link.status = status;
            }
            if link.link_quality.is_none() {
                link.link_quality = block.link_quality;
            }
            if link.channel.is_none() {
                link.channel = block.channel;
            }
        }
    }

    links.sort_by(|left, right| left.interface.cmp(&right.interface));
    Ok(links)
}

#[derive(Debug, Default)]
struct NetshBlock {
    interface: String,
    ssid: Option<String>,
    status: Option<String>,
    link_quality: Option<f64>,
    channel: Option<u32>,
}

fn parse_netsh(text: &str) -> Vec<NetshBlock> {
    let mut blocks: Vec<NetshBlock> = Vec::new();
    for raw in text.lines() {
        let Some((key, value)) = raw.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        if matches!(key.as_str(), "name" | "nombre") {
            if !value.is_empty() {
                blocks.push(NetshBlock {
                    interface: value.to_string(),
                    ..NetshBlock::default()
                });
            }
            continue;
        }
        let Some(current) = blocks.last_mut() else {
            continue;
        };
        match key.as_str() {
            "ssid" => {
                if !value.is_empty() {
                    current.ssid = Some(value.to_string());
                }
            }
            "state" | "estado" => {
                if !value.is_empty() {
                    current.status = Some(normalize_status(value));
                }
            }
            "signal" | "señal" | "senal" => {
                current.link_quality = value
                    .trim_end_matches('%')
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|quality| (0.0..=100.0).contains(quality));
            }
            "channel" | "canal" => {
                current.channel = value
                    .split_whitespace()
                    .next()
                    .and_then(|token| token.parse::<u32>().ok());
            }
            _ => {}
        }
    }
    blocks
}

fn normalize_status(value: &str) -> String {
    let lower = value.trim().to_ascii_lowercase();
    match lower.as_str() {
        "up" | "connected" | "conectado" => "up".to_string(),
        "down" | "disconnected" | "desconectado" | "not present" | "disabled" => "down".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_adapters_profiles_and_netsh_text() {
        let sample = r#"{
            "adapters": [
                {"name":"Wi-Fi","description":"Intel(R) Wi-Fi 6 AX201","status":"Up","ndis":9},
                {"name":"Wi-Fi 2","description":"USB adapter","status":"Disconnected","ndis":9}
            ],
            "profiles": [{"name":"OfficeNet","alias":"Wi-Fi"}],
            "netsh": "There is 1 interface on the system:\r\n\r\n    Name                   : Wi-Fi\r\n    Description            : Intel(R) Wi-Fi 6 AX201\r\n    State                  : connected\r\n    SSID                   : OfficeNet\r\n    BSSID                  : aa:bb:cc:dd:ee:ff\r\n    Signal                 : 92%\r\n    Channel                : 36\r\n"
        }"#;
        let links = parse_wireless(sample).expect("parse");
        assert_eq!(links.len(), 2);
        let wifi = links
            .iter()
            .find(|link| link.interface == "Wi-Fi")
            .expect("wifi");
        assert_eq!(wifi.status, "up");
        assert_eq!(wifi.ssid.as_deref(), Some("OfficeNet"));
        assert_eq!(wifi.link_quality, Some(92.0));
        assert_eq!(wifi.channel, Some(36));
        assert_eq!(wifi.signal_level_dbm, None);

        let second = links
            .iter()
            .find(|link| link.interface == "Wi-Fi 2")
            .expect("second");
        assert_eq!(second.status, "down");
        assert_eq!(second.ssid, None);
    }

    #[test]
    fn parses_spanish_netsh_labels_and_ignores_unknown_text() {
        let sample = r#"{
            "adapters": [],
            "profiles": [],
            "netsh": "    Nombre                   : Wi-Fi\r\n    Estado                   : conectado\r\n    SSID                   : Red Casa\r\n    Señal                  : 75%\r\n    Canal                  : 11\r\n"
        }"#;
        let links = parse_wireless(sample).expect("parse");
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].interface, "Wi-Fi");
        assert_eq!(links[0].ssid.as_deref(), Some("Red Casa"));
        assert_eq!(links[0].link_quality, Some(75.0));
        assert_eq!(links[0].channel, Some(11));

        let empty = parse_wireless(r#"{"adapters":[],"profiles":[],"netsh":""}"#).expect("parse");
        assert!(empty.is_empty());
        let no_netsh = parse_wireless(r#"{"adapters":[{"name":"Wi-Fi","status":"Disconnected"}]}"#)
            .expect("parse");
        assert_eq!(no_netsh.len(), 1);
        assert_eq!(no_netsh[0].status, "down");
    }
}
