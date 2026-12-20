// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::address::IpVersion;
use crate::error::{NetError, Result};
use crate::model::SocketEntry;
use crate::parse::procfs::sockets::{parse_tcp_table, parse_udp_table};

use super::fsutil::read_optional;
use super::processes::socket_processes;

pub(crate) fn sockets(include_processes: bool) -> Result<Vec<SocketEntry>> {
    let mut sockets = Vec::new();
    let mut found = false;
    for (path, family, tcp) in [
        ("/proc/net/tcp", IpVersion::V4, true),
        ("/proc/net/tcp6", IpVersion::V6, true),
        ("/proc/net/udp", IpVersion::V4, false),
        ("/proc/net/udp6", IpVersion::V6, false),
    ] {
        let Some(text) = read_optional(path) else {
            continue;
        };
        found = true;
        if tcp {
            sockets.extend(parse_tcp_table(&text, family));
        } else {
            sockets.extend(parse_udp_table(&text, family));
        }
    }
    if !found {
        return Err(NetError::new("no procfs socket tables were readable"));
    }
    if include_processes {
        let processes = socket_processes();
        for socket in &mut sockets {
            if let Some(inode) = socket.inode
                && let Some((pid, process)) = processes.get(&inode)
            {
                socket.pid = Some(*pid);
                socket.process = Some(process.clone());
            }
        }
    }
    Ok(sockets)
}
