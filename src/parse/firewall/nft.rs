// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::{FirewallBackend, FirewallPolicy, FirewallRule, FirewallStatus};

const VERDICTS: &[&str] = &[
    "accept",
    "drop",
    "reject",
    "return",
    "masquerade",
    "snat",
    "dnat",
    "redirect",
    "continue",
    "jump",
    "goto",
    "queue",
];

pub fn parse_nft_ruleset(text: &str) -> FirewallStatus {
    let mut status = FirewallStatus {
        backend: FirewallBackend::Nftables,
        readable: true,
        ..FirewallStatus::default()
    };
    let mut table = String::new();
    let mut chain = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("table ") {
            table = rest.trim_end_matches('{').trim().to_string();
            chain.clear();
            continue;
        }
        if let Some(rest) = line.strip_prefix("chain ") {
            chain = rest.trim_end_matches('{').trim().to_string();
            continue;
        }
        if line == "}" {
            if chain.is_empty() {
                table.clear();
            } else {
                chain.clear();
            }
            continue;
        }
        if chain.is_empty() {
            continue;
        }
        let statement = line.trim_end_matches(';').trim();
        if statement.starts_with("type ") {
            if let Some((_, verdict)) = statement.rsplit_once("policy ") {
                let verdict = verdict.trim();
                if !verdict.is_empty() {
                    status.policies.push(FirewallPolicy {
                        table: table.clone(),
                        chain: chain.clone(),
                        verdict: verdict.to_string(),
                    });
                }
            }
            continue;
        }
        let action = statement
            .split_whitespace()
            .rev()
            .map(|token| token.trim_matches('"').to_ascii_lowercase())
            .find(|token| VERDICTS.contains(&token.as_str()));
        status.rules.push(FirewallRule {
            table: table.clone(),
            chain: chain.clone(),
            action,
            description: statement.to_string(),
        });
        status.rule_count += 1;
    }
    status
}
