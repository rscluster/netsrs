// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::{FirewallBackend, FirewallPolicy, FirewallRule, FirewallStatus};

pub fn parse_iptables_ruleset(text: &str, backend: FirewallBackend) -> FirewallStatus {
    let mut status = FirewallStatus {
        backend,
        readable: true,
        ..FirewallStatus::default()
    };
    let mut table = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('*') {
            table = rest.trim().to_string();
            continue;
        }
        if line == "COMMIT" {
            table.clear();
            continue;
        }
        if let Some(rest) = line.strip_prefix(':') {
            let tokens = rest.split_whitespace().collect::<Vec<_>>();
            if tokens.len() >= 2 {
                status.policies.push(FirewallPolicy {
                    table: table.clone(),
                    chain: tokens[0].to_string(),
                    verdict: tokens[1].to_string(),
                });
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("-A ") {
            let tokens = rest.split_whitespace().collect::<Vec<_>>();
            let chain = tokens.first().copied().unwrap_or_default().to_string();
            let action = tokens
                .iter()
                .position(|token| *token == "-j" || *token == "-g")
                .and_then(|index| tokens.get(index + 1))
                .map(|value| value.to_ascii_lowercase());
            status.rules.push(FirewallRule {
                table: table.clone(),
                chain,
                action,
                description: line.to_string(),
            });
            status.rule_count += 1;
        }
    }
    status
}
