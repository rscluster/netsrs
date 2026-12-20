// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::address::IpVersion;
use crate::model::{Diagnostic, Severity, Snapshot};

use super::engine::diagnostic;

pub fn check_config(snapshot: &Snapshot) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let active_interfaces = snapshot
        .interfaces
        .iter()
        .filter(|interface| interface.is_up() && !interface.is_loopback())
        .count();
    let defaults = snapshot
        .routes
        .iter()
        .filter(|route| route.is_default())
        .collect::<Vec<_>>();
    for family in [IpVersion::V4, IpVersion::V6] {
        let family_defaults = defaults
            .iter()
            .filter(|route| route.family == family)
            .collect::<Vec<_>>();
        if family_defaults.is_empty() && active_interfaces > 0 {
            diagnostics.push(diagnostic(
                "NET-CONFIG-001",
                Severity::Warning,
                "config",
                format!("no {family} default route while {active_interfaces} interface(s) are up"),
                Some(family.to_string()),
            ));
        }
        if family_defaults.len() > 1 {
            let targets = family_defaults
                .iter()
                .map(|route| {
                    format!(
                        "{} via {}",
                        route.interface,
                        route
                            .gateway
                            .map(|gateway| gateway.to_string())
                            .unwrap_or_else(|| "direct".to_string())
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            diagnostics.push(diagnostic(
                "NET-CONFIG-002",
                Severity::Warning,
                "config",
                format!("multiple {family} default routes: {}", targets),
                Some(family.to_string()),
            ));
        }
    }
    if snapshot.dns.resolvers.is_empty() {
        diagnostics.push(diagnostic(
            "NET-CONFIG-003",
            Severity::Warning,
            "config",
            "no DNS resolvers configured".to_string(),
            Some(crate::platform::resolver_source().to_string()),
        ));
    }
    for interface in &snapshot.interfaces {
        if interface.is_up() && !interface.is_loopback() && interface.addresses.is_empty() {
            diagnostics.push(diagnostic(
                "NET-CONFIG-004",
                Severity::Info,
                "config",
                format!("interface {} is up without addresses", interface.name),
                Some(interface.name.clone()),
            ));
        }
        if interface.is_promiscuous() {
            diagnostics.push(diagnostic(
                "NET-CONFIG-005",
                Severity::Warning,
                "config",
                format!("interface {} is in promiscuous mode", interface.name),
                Some(interface.name.clone()),
            ));
        }
    }
    diagnostics
}
