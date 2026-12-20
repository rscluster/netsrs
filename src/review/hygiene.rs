// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;

use crate::model::{Diagnostic, Severity, Snapshot};

use super::engine::diagnostic;

pub fn check_hygiene(snapshot: &Snapshot) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut by_address: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut by_mac: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for neighbor in &snapshot.neighbors {
        if let Some(mac) = &neighbor.mac {
            by_address
                .entry(neighbor.address.to_string())
                .or_default()
                .push(mac.clone());
            by_mac
                .entry(mac.clone())
                .or_default()
                .push(neighbor.address.to_string());
        }
    }
    for (address, mut macs) in by_address {
        macs.sort();
        macs.dedup();
        if macs.len() > 1 {
            diagnostics.push(diagnostic(
                "NET-HYG-001",
                Severity::Warning,
                "hygiene",
                format!(
                    "neighbor {address} maps to multiple MAC addresses: {}",
                    macs.join(", ")
                ),
                Some(address),
            ));
        }
    }
    for (mac, mut addresses) in by_mac {
        addresses.sort();
        addresses.dedup();
        if addresses.len() > 1 {
            diagnostics.push(diagnostic(
                "NET-HYG-002",
                Severity::Warning,
                "hygiene",
                format!(
                    "MAC {mac} maps to multiple neighbor addresses: {}",
                    addresses.join(", ")
                ),
                Some(mac),
            ));
        }
    }
    for neighbor in &snapshot.neighbors {
        if matches!(
            neighbor.state.as_str(),
            "incomplete" | "failed" | "INCOMPLETE" | "FAILED"
        ) {
            diagnostics.push(diagnostic(
                "NET-HYG-003",
                Severity::Info,
                "hygiene",
                format!(
                    "neighbor {} on {} is {}",
                    neighbor.address, neighbor.interface, neighbor.state
                ),
                Some(neighbor.address.to_string()),
            ));
        }
    }
    diagnostics
}
