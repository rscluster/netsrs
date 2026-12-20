// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::{Diagnostic, Severity, Snapshot};

use super::config::check_config;
use super::hygiene::check_hygiene;
use super::listeners::{check_listeners, duplicate_listener_ports};

pub fn diagnostic(
    code: &str,
    severity: Severity,
    category: &str,
    message: String,
    target: Option<String>,
) -> Diagnostic {
    Diagnostic {
        code: code.to_string(),
        severity,
        category: category.to_string(),
        message,
        target,
    }
}

pub fn review(snapshot: &Snapshot, scope: crate::model::ReviewScope) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let listeners = matches!(
        scope,
        crate::model::ReviewScope::Listeners | crate::model::ReviewScope::All
    );
    let config = matches!(
        scope,
        crate::model::ReviewScope::Config | crate::model::ReviewScope::All
    );
    let hygiene = matches!(
        scope,
        crate::model::ReviewScope::Hygiene | crate::model::ReviewScope::All
    );
    if listeners {
        diagnostics.extend(check_listeners(&snapshot.sockets));
        diagnostics.extend(duplicate_listener_ports(&snapshot.sockets));
    }
    if config {
        diagnostics.extend(check_config(snapshot));
    }
    if hygiene {
        diagnostics.extend(check_hygiene(snapshot));
    }
    if matches!(scope, crate::model::ReviewScope::All) {
        if !snapshot.firewall.readable {
            diagnostics.push(diagnostic(
                "NET-REVIEW-001",
                Severity::Info,
                "review",
                format!(
                    "firewall state is not fully readable ({})",
                    snapshot.firewall.note.as_deref().unwrap_or("no details")
                ),
                Some(snapshot.firewall.backend.as_str().to_string()),
            ));
        }
        for note in &snapshot.notes {
            diagnostics.push(diagnostic(
                "NET-REVIEW-002",
                Severity::Info,
                "review",
                format!("collector note: {note}"),
                None,
            ));
        }
    }
    diagnostics
}
