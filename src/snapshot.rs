// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::Snapshot;
use crate::platform;

pub fn collect() -> Snapshot {
    let mut snapshot = Snapshot::default();
    macro_rules! section {
        ($name:expr, $call:expr, $field:ident) => {
            match $call {
                Ok(value) => snapshot.$field = value,
                Err(error) => snapshot.notes.push(format!("{}: {}", $name, error)),
            }
        };
    }
    section!("interfaces", platform::collect_interfaces(), interfaces);
    section!("routes", platform::collect_routes(), routes);
    section!("neighbors", platform::collect_neighbors(), neighbors);
    section!("sockets", platform::collect_sockets(false), sockets);
    section!("dns", platform::collect_dns(), dns);
    section!("hosts", platform::collect_hosts(), hosts);
    section!("traffic", platform::collect_traffic(), traffic);
    section!("firewall", platform::collect_firewall(false), firewall);
    section!("wireless", platform::collect_wireless(), wireless);
    snapshot
}

pub fn collect_basic() -> Snapshot {
    let mut snapshot = Snapshot::default();
    macro_rules! section {
        ($name:expr, $call:expr, $field:ident) => {
            match $call {
                Ok(value) => snapshot.$field = value,
                Err(error) => snapshot.notes.push(format!("{}: {}", $name, error)),
            }
        };
    }
    section!("interfaces", platform::collect_interfaces(), interfaces);
    section!("routes", platform::collect_routes(), routes);
    section!("neighbors", platform::collect_neighbors(), neighbors);
    section!("sockets", platform::collect_sockets(false), sockets);
    section!("dns", platform::collect_dns(), dns);
    snapshot
}

pub fn collect_with_processes(include_processes: bool) -> Snapshot {
    let mut snapshot = collect();
    if include_processes {
        match platform::collect_sockets(true) {
            Ok(sockets) => snapshot.sockets = sockets,
            Err(error) => snapshot.notes.push(format!("sockets(processes): {error}")),
        }
    }
    snapshot
}
