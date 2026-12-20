// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::WirelessLink;

/// Parses `ipconfig getsummary <device>` output into a wireless link.
///
/// `LinkStatusActive` drives the `up`/`down` status and `SSID` is used when the
/// value is visible; macOS privacy redaction such as `<redacted>` leaves `ssid`
/// as `None`.
pub fn parse_ipconfig_summary(interface: &str, text: &str) -> WirelessLink {
    let mut link = WirelessLink {
        interface: interface.to_string(),
        status: "unknown".to_string(),
        ..WirelessLink::default()
    };
    for raw in text.lines() {
        let line = raw.trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "SSID" => {
                if let Some(ssid) = visible_ssid(value) {
                    link.ssid = Some(ssid);
                }
            }
            "LinkStatusActive" => {
                link.status = match value.to_ascii_uppercase().as_str() {
                    "TRUE" | "1" | "YES" => "up".to_string(),
                    "FALSE" | "0" | "NO" => "down".to_string(),
                    _ => "unknown".to_string(),
                };
            }
            _ => {}
        }
    }
    link
}

/// Whether an `ipconfig getsummary` output describes a Wi-Fi interface.
pub fn is_wifi_summary(text: &str) -> bool {
    text.lines().any(|raw| {
        let Some((key, value)) = raw.trim().split_once(':') else {
            return false;
        };
        key.trim().eq_ignore_ascii_case("InterfaceType")
            && value.trim().eq_ignore_ascii_case("WiFi")
    })
}

/// Parses `networksetup -getairportnetwork <device>` into the current SSID.
///
/// The localized "not associated" message and redacted values return `None`.
pub fn parse_airport_network(text: &str) -> Option<String> {
    let line = text.lines().map(str::trim).find(|line| !line.is_empty())?;
    let (_, value) = line.split_once(':')?;
    visible_ssid(value.trim())
}

fn visible_ssid(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.starts_with('<') {
        return None;
    }
    Some(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUMMARY_REDACTED: &str = "<dictionary> {\n\
  BSSID : <redacted>\n\
  ConnectionID : 1\n\
  IPv4 : <array> {\n\
  }\n\
  IPv6 : <array> {\n\
  }\n\
  InterfaceType : WiFi\n\
  LinkStatusActive : TRUE\n\
  NetworkID : <redacted>\n\
  SSID : <redacted>\n\
  Security : WPA2_PSK\n\
}\n";

    #[test]
    fn parses_visible_and_redacted_ssid_with_status() {
        let redacted = parse_ipconfig_summary("en0", SUMMARY_REDACTED);
        assert_eq!(redacted.interface, "en0");
        assert_eq!(redacted.status, "up");
        assert_eq!(redacted.ssid, None);
        assert_eq!(redacted.channel, None);
        assert_eq!(redacted.signal_level_dbm, None);

        let visible = parse_ipconfig_summary(
            "en1",
            "<dictionary> {\n  InterfaceType : WiFi\n  LinkStatusActive : TRUE\n  SSID : HomeNet\n}\n",
        );
        assert_eq!(visible.status, "up");
        assert_eq!(visible.ssid.as_deref(), Some("HomeNet"));

        let down = parse_ipconfig_summary(
            "en1",
            "<dictionary> {\n  InterfaceType : WiFi\n  LinkStatusActive : FALSE\n}\n",
        );
        assert_eq!(down.status, "down");
        assert_eq!(down.ssid, None);
    }

    #[test]
    fn detects_wifi_summaries_and_airport_network_text() {
        assert!(is_wifi_summary(SUMMARY_REDACTED));
        assert!(!is_wifi_summary(
            "<dictionary> {\n  Active : FALSE\n  InterfaceType : Ethernet\n}\n"
        ));
        assert_eq!(
            parse_airport_network("Current Wi-Fi Network: HomeNet\n").as_deref(),
            Some("HomeNet")
        );
        assert_eq!(
            parse_airport_network("You are not associated with an AirPort network.\n"),
            None
        );
        assert_eq!(
            parse_airport_network("Current Wi-Fi Network: <redacted>"),
            None
        );
        assert_eq!(parse_airport_network(""), None);
    }
}
