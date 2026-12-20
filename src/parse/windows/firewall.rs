// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::{FirewallBackend, FirewallPolicy, FirewallRule, FirewallStatus};

use super::json::Json;
use super::{items_of, parse_document, text_field};

/// Parses Windows Defender Firewall profiles and rules.
pub fn parse_firewall(text: &str) -> Result<FirewallStatus> {
    let root = parse_document(text)?;
    let mut status = FirewallStatus {
        backend: FirewallBackend::WindowsFirewall,
        ..FirewallStatus::default()
    };

    for item in items_of(&root, "profiles") {
        let name = text_field(item, "name")
            .unwrap_or_else(|| "unknown".to_string())
            .to_ascii_lowercase();
        let inbound = text_field(item, "inbound")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let outbound = text_field(item, "outbound")
            .unwrap_or_default()
            .to_ascii_lowercase();
        status.policies.push(FirewallPolicy {
            table: name.clone(),
            chain: "inbound".to_string(),
            verdict: inbound,
        });
        status.policies.push(FirewallPolicy {
            table: name,
            chain: "outbound".to_string(),
            verdict: outbound,
        });
    }
    status.readable = !status.policies.is_empty();
    if !status.readable {
        status.note = Some("windows firewall profiles are not readable".to_string());
    }

    let rules = items_of(&root, "rules");
    for item in &rules {
        let name = text_field(item, "name").unwrap_or_default();
        let enabled = match item.get("enabled") {
            Some(Json::String(value)) => !value.eq_ignore_ascii_case("false"),
            Some(Json::Bool(value)) => *value,
            _ => true,
        };
        let description = if enabled {
            name
        } else {
            format!("{name} [disabled]")
        };
        status.rules.push(FirewallRule {
            table: text_field(item, "profile")
                .unwrap_or_else(|| "any".to_string())
                .to_ascii_lowercase(),
            chain: text_field(item, "direction")
                .unwrap_or_default()
                .to_ascii_lowercase(),
            action: text_field(item, "action").map(|value| value.to_ascii_lowercase()),
            description,
        });
    }

    let count = root
        .get("ruleCount")
        .and_then(Json::as_usize)
        .unwrap_or(rules.len());
    status.rule_count = count.max(status.rules.len());
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
        "profiles": [
            {"name":"Domain","enabled":"True","inbound":"Block","outbound":"Allow"},
            {"name":"Private","enabled":"True","inbound":"Block","outbound":"Allow"},
            {"name":"Public","enabled":"True","inbound":"Block","outbound":"Allow"}
        ],
        "ruleCount": 489,
        "rules": [
            {"name":"Deteccion de redes (UPnP de salida)","direction":"Outbound","action":"Allow","enabled":"False","profile":"Public"},
            {"name":"Escritorio remoto (TCP de entrada)","direction":"Inbound","action":"Block","enabled":"True","profile":"Domain, Private"}
        ]
    }"#;

    #[test]
    fn parses_profiles_rules_and_counts() {
        let status = parse_firewall(SAMPLE).expect("parse");
        assert_eq!(status.backend, FirewallBackend::WindowsFirewall);
        assert_eq!(status.backend.as_str(), "windows-firewall");
        assert!(status.readable);
        assert_eq!(status.policies.len(), 6);
        assert_eq!(status.policies[0].table, "domain");
        assert_eq!(status.policies[0].chain, "inbound");
        assert_eq!(status.policies[0].verdict, "block");
        assert_eq!(status.policies[1].verdict, "allow");
        assert_eq!(status.rule_count, 489);
        assert_eq!(status.rules.len(), 2);
        assert_eq!(
            status.rules[0].description,
            "Deteccion de redes (UPnP de salida) [disabled]"
        );
        assert_eq!(status.rules[0].action.as_deref(), Some("allow"));
        assert_eq!(status.rules[1].chain, "inbound");
        assert_eq!(status.rules[1].table, "domain, private");
        assert_eq!(status.note, None);
    }

    #[test]
    fn reports_unreadable_profiles_without_failing() {
        let status = parse_firewall(r#"{"profiles":[],"ruleCount":0,"rules":[]}"#).expect("parse");
        assert_eq!(status.backend, FirewallBackend::WindowsFirewall);
        assert!(!status.readable);
        assert!(status.note.is_some());
        let no_rules = parse_firewall(
            r#"{"profiles":[{"name":"Public","enabled":"True","inbound":"Block","outbound":"Allow"}],"ruleCount":12}"#,
        )
        .expect("parse");
        assert_eq!(no_rules.rule_count, 12);
        assert!(no_rules.rules.is_empty());
    }
}
