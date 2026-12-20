// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::address::IpVersion;
use crate::model::{SocketEntry, SocketState, Transport};

use super::ipv6::parse_proc_endpoint;

pub fn parse_tcp_table(text: &str, family: IpVersion) -> Vec<SocketEntry> {
    parse_socket_table(text, Transport::Tcp, family)
}

pub fn parse_udp_table(text: &str, family: IpVersion) -> Vec<SocketEntry> {
    parse_socket_table(text, Transport::Udp, family)
}

fn parse_socket_table(text: &str, transport: Transport, family: IpVersion) -> Vec<SocketEntry> {
    let mut sockets = Vec::new();
    for line in text.lines().skip(1) {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 10 {
            continue;
        }
        let Some(local) = parse_proc_endpoint(fields[1], family) else {
            continue;
        };
        let Some(remote) = parse_proc_endpoint(fields[2], family) else {
            continue;
        };
        let state = SocketState::from_proc_code(fields[3]);
        let uid = fields[7].parse::<u32>().ok();
        let inode = fields[9].parse::<u64>().ok().filter(|value| *value > 0);
        let listening = transport == Transport::Tcp && state == SocketState::Listen
            || transport == Transport::Udp
                && remote.port() == 0
                && remote.ip().is_unspecified()
                && local.port() != 0;
        sockets.push(SocketEntry {
            transport,
            family,
            local,
            remote,
            state,
            uid,
            inode,
            pid: None,
            process: None,
            listening,
        });
    }
    sockets
}
