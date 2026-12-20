// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::{FirewallBackend, FirewallStatus};
use crate::parse::macos::firewall::{parse_application_firewall, parse_pf_info, parse_pf_ruleset};

use super::command;

pub(crate) fn firewall(include_rules: bool) -> Result<FirewallStatus> {
    let global = command::run(
        command::SOCKETFILTERFW,
        &["--getglobalstate"],
        2000,
        64 * 1024,
    );
    let stealth = command::run(
        command::SOCKETFILTERFW,
        &["--getstealthmode"],
        2000,
        16 * 1024,
    )
    .ok();
    let apps = command::run(command::SOCKETFILTERFW, &["--listapps"], 3000, 256 * 1024).ok();
    let mut status = match global {
        Ok(text) => parse_application_firewall(&text, stealth.as_deref(), apps.as_deref()),
        Err(_) => FirewallStatus {
            backend: FirewallBackend::MacosFirewall,
            ..FirewallStatus::default()
        },
    };
    if let Ok(info) = command::run(command::PFCTL, &["-s", "info"], 2000, 64 * 1024)
        && let Some(policy) = parse_pf_info(&info)
    {
        status.readable = true;
        status.policies.push(policy);
    }
    if let Ok(rules_text) = command::run(command::PFCTL, &["-sr"], 3000, 512 * 1024) {
        let rules = parse_pf_ruleset(&rules_text);
        if !rules.is_empty() {
            status.readable = true;
            status.rule_count += rules.len();
            status.rules.extend(rules);
        }
    }
    if !include_rules {
        status.rules.clear();
    }
    if !status.readable {
        status.note = Some(
            "macOS firewall state is not readable; pf rules require root privileges".to_string(),
        );
    }
    Ok(status)
}
