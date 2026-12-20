// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::path::Path;

use crate::error::Result;
use crate::model::{FirewallBackend, FirewallStatus};
use crate::parse::firewall::iptables::parse_iptables_ruleset;
use crate::parse::firewall::nft::parse_nft_ruleset;

use super::command;
use super::fsutil::read_optional;

pub(crate) fn firewall(include_rules: bool) -> Result<FirewallStatus> {
    if let Ok(text) = command::run("nft", &["list", "ruleset"], 3000, 512 * 1024)
        && !text.trim().is_empty()
    {
        let mut status = parse_nft_ruleset(&text);
        if !include_rules {
            status.rules.clear();
        }
        return Ok(status);
    }
    if let Ok(text) = command::run("iptables-save", &[], 3000, 512 * 1024)
        && !text.trim().is_empty()
    {
        let mut status = parse_iptables_ruleset(&text, FirewallBackend::Iptables);
        if !include_rules {
            status.rules.clear();
        }
        return Ok(status);
    }
    if let Some(config) = read_optional("/etc/ufw/ufw.conf") {
        let enabled = config
            .lines()
            .any(|line| line.trim().eq_ignore_ascii_case("ENABLED=yes"));
        if let Some(text) = read_optional("/etc/ufw/user.rules") {
            let mut status = parse_iptables_ruleset(&text, FirewallBackend::Ufw);
            if !include_rules {
                status.rules.clear();
            }
            if !enabled {
                status.note = Some("ufw configuration found but disabled".to_string());
            }
            return Ok(status);
        }
        return Ok(FirewallStatus {
            backend: FirewallBackend::Ufw,
            readable: false,
            note: Some(if enabled {
                "ufw is enabled but rules are not readable".to_string()
            } else {
                "ufw configuration found but disabled".to_string()
            }),
            ..FirewallStatus::default()
        });
    }
    if Path::new("/etc/firewalld").exists() {
        return Ok(FirewallStatus {
            backend: FirewallBackend::Firewalld,
            readable: false,
            note: Some("firewalld configuration present but rules are not parsed".to_string()),
            ..FirewallStatus::default()
        });
    }
    Ok(FirewallStatus {
        backend: FirewallBackend::Unknown,
        readable: false,
        note: Some("no local firewall backend detected or readable".to_string()),
        ..FirewallStatus::default()
    })
}
