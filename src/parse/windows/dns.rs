// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::DnsConfig;

use super::json::Json;
use super::{items_of, parse_document, parse_ip, text_field};

/// Parses DNS client settings from `Get-DnsClientServerAddress`,
/// `Get-DnsClientGlobalSetting` and `Get-DnsClient`.
pub fn parse_dns_config(text: &str) -> Result<DnsConfig> {
    let root = parse_document(text)?;
    let mut config = DnsConfig::default();

    for item in items_of(&root, "servers") {
        let alias = text_field(item, "alias").unwrap_or_default();
        if is_pseudo_interface(&alias) {
            continue;
        }
        let Some(servers) = item.get("servers") else {
            continue;
        };
        for server in servers.items() {
            let Some(address) = server.as_str().and_then(parse_ip) else {
                continue;
            };
            if !config.resolvers.contains(&address) {
                config.resolvers.push(address);
            }
        }
    }

    for item in root.get("suffixes").map(Json::items).unwrap_or_default() {
        if let Some(value) = item.as_str() {
            push_unique(&mut config.search, value);
        }
    }
    for item in items_of(&root, "clientSuffixes") {
        if let Some(value) = item.get("suffix").and_then(Json::as_str) {
            push_unique(&mut config.search, value);
        }
    }
    Ok(config)
}

fn is_pseudo_interface(alias: &str) -> bool {
    alias
        .trim()
        .to_ascii_lowercase()
        .starts_with("loopback pseudo-interface")
}

fn push_unique(values: &mut Vec<String>, raw: &str) {
    let value = raw.trim().trim_matches('.');
    if value.is_empty() {
        return;
    }
    if values
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(value))
    {
        return;
    }
    values.push(value.to_string());
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
        "servers": [
            {"family":"IPv4","alias":"Ethernet","servers":["192.168.122.1"],"index":10},
            {"family":"IPv6","alias":"Ethernet","servers":[],"index":10},
            {"family":"IPv6","alias":"Loopback Pseudo-Interface 1","servers":["fec0:0:0:ffff::1"],"index":1}
        ],
        "suffixes": ["corp.example.com"],
        "clientSuffixes": [
            {"alias":"Ethernet","suffix":"lan.example.com"},
            {"alias":"Ethernet","suffix":"LAN.EXAMPLE.COM."}
        ]
    }"#;

    #[test]
    fn parses_resolvers_and_search_domains() {
        let config = parse_dns_config(SAMPLE).expect("parse");
        assert_eq!(
            config.resolvers,
            vec!["192.168.122.1".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(
            config.search,
            vec![
                "corp.example.com".to_string(),
                "lan.example.com".to_string()
            ]
        );
        assert!(config.options.is_empty());
    }

    #[test]
    fn tolerates_single_server_strings_and_empty_documents() {
        let config = parse_dns_config(
            r#"{"servers":{"alias":"Ethernet","servers":"10.0.0.53"},"suffixes":null}"#,
        )
        .expect("parse");
        assert_eq!(config.resolvers.len(), 1);
        assert!(config.search.is_empty());
        let empty = parse_dns_config("{}").expect("parse");
        assert!(empty.resolvers.is_empty());
    }
}
