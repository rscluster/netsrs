// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::SocketEntry;
use crate::parse::macos::sockets::parse_sockets;

use super::command;

const OUTPUT_LIMIT: usize = 2 * 1024 * 1024;

pub(crate) fn sockets(include_processes: bool) -> Result<Vec<SocketEntry>> {
    let tcp = command::run(command::NETSTAT, &["-anv", "-p", "tcp"], 3000, OUTPUT_LIMIT)?;
    let udp = command::run(command::NETSTAT, &["-anv", "-p", "udp"], 3000, OUTPUT_LIMIT)?;
    let mut text = tcp;
    text.push('\n');
    text.push_str(&udp);
    let mut sockets = parse_sockets(&text);
    if !include_processes {
        for socket in &mut sockets {
            socket.pid = None;
            socket.process = None;
        }
    }
    Ok(sockets)
}
