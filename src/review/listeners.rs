// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};

use crate::model::{Diagnostic, Severity, SocketEntry};

use super::engine::diagnostic;

pub fn check_listeners(sockets: &[SocketEntry]) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for socket in sockets.iter().filter(|socket| socket.listening) {
        let target = Some(format!(
            "{}://{} pid={} process={}",
            socket.transport.as_str(),
            socket.local,
            socket
                .pid
                .map(|pid| pid.to_string())
                .unwrap_or_else(|| "-".to_string()),
            socket.process.as_deref().unwrap_or("-")
        ));
        if socket.local.ip().is_unspecified() {
            diagnostics.push(diagnostic(
                "NET-LISTEN-001",
                Severity::Warning,
                "listeners",
                format!(
                    "{} listener on all interfaces at {}",
                    socket.transport.as_str(),
                    socket.local
                ),
                target.clone(),
            ));
        }
        if socket.local.port() < 1024 {
            diagnostics.push(diagnostic(
                "NET-LISTEN-002",
                Severity::Info,
                "listeners",
                format!(
                    "{} privileged listener at {}",
                    socket.transport.as_str(),
                    socket.local
                ),
                target,
            ));
        }
    }
    diagnostics
}

pub fn duplicate_listener_ports(sockets: &[SocketEntry]) -> Vec<Diagnostic> {
    let mut seen: BTreeMap<(String, u16), BTreeSet<String>> = BTreeMap::new();
    for socket in sockets.iter().filter(|socket| socket.listening) {
        seen.entry((socket.transport.as_str().to_string(), socket.local.port()))
            .or_default()
            .insert(socket.local.ip().to_string());
    }
    seen.into_iter()
        .filter(|(_, addresses)| addresses.len() > 1)
        .map(|((transport, port), addresses)| {
            diagnostic(
                "NET-LISTEN-003",
                Severity::Info,
                "listeners",
                format!(
                    "{transport} port {port} is bound on multiple addresses: {}",
                    addresses.into_iter().collect::<Vec<_>>().join(", ")
                ),
                Some(format!("{transport}:{port}")),
            )
        })
        .collect()
}
