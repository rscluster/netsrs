// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::{FirewallBackend, FirewallPolicy, FirewallRule, FirewallStatus};

/// Builds a [`FirewallStatus`] from the macOS Application Firewall output of
/// `socketfilterfw --getglobalstate`, `--getstealthmode` and `--listapps`.
///
/// The global state maps to verdicts `disabled` (0), `enabled` (1) and
/// `blockall` (2). Stealth mode is reported as an additional policy. App entries
/// are parsed into `application-firewall`/`apps` rules and their count becomes
/// `rule_count`.
pub fn parse_application_firewall(
    global_state: &str,
    stealth: Option<&str>,
    apps: Option<&str>,
) -> FirewallStatus {
    let mut status = FirewallStatus {
        backend: FirewallBackend::MacosFirewall,
        ..FirewallStatus::default()
    };
    if let Some(state) = parse_global_state(global_state) {
        status.readable = true;
        let verdict = match state {
            0 => "disabled".to_string(),
            1 => "enabled".to_string(),
            2 => "blockall".to_string(),
            other => format!("state-{other}"),
        };
        status.policies.push(FirewallPolicy {
            table: "application-firewall".to_string(),
            chain: "global".to_string(),
            verdict,
        });
    }
    if let Some(stealth) = stealth
        && let Some(enabled) = parse_stealth(stealth)
    {
        status.readable = true;
        status.policies.push(FirewallPolicy {
            table: "application-firewall".to_string(),
            chain: "stealth".to_string(),
            verdict: if enabled { "on" } else { "off" }.to_string(),
        });
    }
    if let Some(apps) = apps {
        let (count, rules) = parse_apps(apps);
        status.rule_count = count.max(rules.len());
        status.rules = rules;
    }
    status
}

/// Parses the firewall state from `socketfilterfw --getglobalstate` output.
pub fn parse_global_state(text: &str) -> Option<u8> {
    if let Some(index) = text.find("State =") {
        let rest = text[index + "State =".len()..].trim_start();
        let digits = rest
            .chars()
            .take_while(|character| character.is_ascii_digit())
            .collect::<String>();
        if let Ok(value) = digits.parse::<u8>() {
            return Some(value);
        }
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("disabled") {
        return Some(0);
    }
    if lower.contains("enabled") {
        return Some(1);
    }
    None
}

/// Parses the stealth-mode state from `socketfilterfw --getstealthmode` output.
pub fn parse_stealth(text: &str) -> Option<bool> {
    let lower = text.to_ascii_lowercase();
    if !lower.contains("stealth") {
        return None;
    }
    if lower.contains(" is on") || lower.contains("enabled") {
        return Some(true);
    }
    if lower.contains(" is off") || lower.contains("disabled") {
        return Some(false);
    }
    None
}

/// Parses `socketfilterfw --listapps` into the declared app count and rules.
pub fn parse_apps(text: &str) -> (usize, Vec<FirewallRule>) {
    let mut total = None;
    let mut rules = Vec::new();
    let mut current: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("Total number of apps")
            && let Some((_, value)) = rest.split_once('=')
        {
            total = value.trim().parse::<usize>().ok();
            continue;
        }
        if let Some((index, path)) = line.split_once(" : ")
            && !index.trim().is_empty()
            && index
                .trim()
                .chars()
                .all(|character| character.is_ascii_digit())
        {
            current = Some(path.trim().to_string());
            continue;
        }
        if let Some(path) = current.as_ref()
            && line.starts_with('(')
            && line.ends_with(')')
        {
            let status = line.trim_start_matches('(').trim_end_matches(')').trim();
            let lower = status.to_ascii_lowercase();
            let action = if lower.contains("allow") {
                Some("allow".to_string())
            } else if lower.contains("block") {
                Some("block".to_string())
            } else {
                None
            };
            rules.push(FirewallRule {
                table: "application-firewall".to_string(),
                chain: "apps".to_string(),
                action,
                description: format!("{path} [{status}]"),
            });
            current = None;
        }
    }
    let count = total.unwrap_or(rules.len()).max(rules.len());
    (count, rules)
}

/// Parses the `Status:` line of `pfctl -s info` into a global PF policy.
pub fn parse_pf_info(text: &str) -> Option<FirewallPolicy> {
    let line = text
        .lines()
        .find(|line| line.trim_start().starts_with("Status:"))?;
    let rest = line.trim_start().strip_prefix("Status:")?.trim();
    let lower = rest.to_ascii_lowercase();
    let verdict = if lower.starts_with("enabled") {
        "enabled"
    } else if lower.starts_with("disabled") {
        "disabled"
    } else {
        return None;
    };
    Some(FirewallPolicy {
        table: "pf".to_string(),
        chain: "global".to_string(),
        verdict: verdict.to_string(),
    })
}

/// Parses `pfctl -sr` rules into `pf` firewall rules.
pub fn parse_pf_ruleset(text: &str) -> Vec<FirewallRule> {
    const ACTIONS: &[&str] = &[
        "pass",
        "block",
        "match",
        "anchor",
        "load",
        "scrub",
        "nat",
        "rdr",
        "binat",
        "dummynet-anchor",
        "scrub-anchor",
        "nat-anchor",
        "rdr-anchor",
    ];
    let mut rules = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        let Some(first) = tokens.first() else {
            continue;
        };
        let first = first.to_ascii_lowercase();
        if !ACTIONS.contains(&first.as_str()) {
            continue;
        }
        let chain = tokens
            .iter()
            .skip(1)
            .find_map(|token| {
                let lower = token.to_ascii_lowercase();
                matches!(lower.as_str(), "in" | "out").then_some(lower)
            })
            .unwrap_or_else(|| {
                if first.contains("anchor") || first == "load" {
                    "anchor".to_string()
                } else {
                    "pf".to_string()
                }
            });
        rules.push(FirewallRule {
            table: "pf".to_string(),
            chain,
            action: Some(first),
            description: line.to_string(),
        });
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTAPPS: &str = "Total number of apps = 2 \n\
1 : /usr/libexec/remoted \n\
             (Allow incoming connections)\n\
2 : /usr/libexec/smbd \n\
             (Block incoming connections)\n";

    #[test]
    fn builds_application_firewall_status() {
        let status = parse_application_firewall(
            "Firewall is disabled. (State = 0)\n",
            Some("Firewall stealth mode is off\n"),
            Some(LISTAPPS),
        );
        assert_eq!(status.backend, FirewallBackend::MacosFirewall);
        assert_eq!(status.backend.as_str(), "macos-firewall");
        assert!(status.readable);
        assert_eq!(status.policies.len(), 2);
        assert_eq!(status.policies[0].table, "application-firewall");
        assert_eq!(status.policies[0].chain, "global");
        assert_eq!(status.policies[0].verdict, "disabled");
        assert_eq!(status.policies[1].chain, "stealth");
        assert_eq!(status.policies[1].verdict, "off");
        assert_eq!(status.rule_count, 2);
        assert_eq!(status.rules.len(), 2);
        assert_eq!(
            status.rules[0].description,
            "/usr/libexec/remoted [Allow incoming connections]"
        );
        assert_eq!(status.rules[0].action.as_deref(), Some("allow"));
        assert_eq!(status.rules[1].action.as_deref(), Some("block"));
        assert_eq!(status.rules[1].table, "application-firewall");
        assert_eq!(status.rules[1].chain, "apps");
    }

    #[test]
    fn parses_states_stealth_and_unreadable_output() {
        assert_eq!(
            parse_global_state("Firewall is disabled. (State = 0)"),
            Some(0)
        );
        assert_eq!(
            parse_global_state("Firewall is enabled. (State = 1)"),
            Some(1)
        );
        assert_eq!(
            parse_global_state("Firewall is enabled. (State = 2)"),
            Some(2)
        );
        assert_eq!(parse_global_state("unexpected"), None);
        assert_eq!(parse_stealth("Firewall stealth mode is on"), Some(true));
        assert_eq!(parse_stealth("Firewall stealth mode is off"), Some(false));
        assert_eq!(parse_stealth("unexpected"), None);

        let empty = parse_application_firewall("unexpected", Some("unexpected"), None);
        assert_eq!(empty.backend, FirewallBackend::MacosFirewall);
        assert!(!empty.readable);
        assert!(empty.policies.is_empty());
        assert!(empty.rules.is_empty());
    }

    #[test]
    fn parses_pf_info_and_rules() {
        let policy = parse_pf_info(
            "Status: Enabled for 12 days 03:04:05           Debug: Urgent\n\
State Table                          Total             Rate\n",
        )
        .expect("policy");
        assert_eq!(policy.table, "pf");
        assert_eq!(policy.chain, "global");
        assert_eq!(policy.verdict, "enabled");
        assert!(parse_pf_info("Status: Disabled").is_some());
        assert!(parse_pf_info("no status").is_none());

        let rules = parse_pf_ruleset(
            "# comment\n\
set skip on lo0\n\
pass in all\n\
block drop in on en0 inet from 192.168.0.0/24 to any\n\
block return out log on en0 proto tcp from any to 10.0.0.1 port 22\n\
anchor \"com.apple/*\" all\n\
load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"\n",
        );
        assert_eq!(rules.len(), 5);
        assert_eq!(rules[0].action.as_deref(), Some("pass"));
        assert_eq!(rules[0].chain, "in");
        assert_eq!(rules[1].action.as_deref(), Some("block"));
        assert_eq!(rules[1].chain, "in");
        assert_eq!(rules[2].chain, "out");
        assert_eq!(rules[3].action.as_deref(), Some("anchor"));
        assert_eq!(rules[3].chain, "anchor");
        assert_eq!(rules[4].action.as_deref(), Some("load"));
        assert_eq!(rules[4].chain, "anchor");
        assert_eq!(rules[0].table, "pf");
    }
}
