// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use super::TcpAttempt;

pub(crate) fn attempt(address: SocketAddr, timeout_ms: u64) -> TcpAttempt {
    let timeout = Duration::from_millis(timeout_ms.max(1));
    let start = Instant::now();
    match TcpStream::connect_timeout(&address, timeout) {
        Ok(_stream) => TcpAttempt {
            address,
            connected: true,
            elapsed_ms: start.elapsed().as_millis(),
            error: None,
        },
        Err(error) => TcpAttempt {
            address,
            connected: false,
            elapsed_ms: start.elapsed().as_millis(),
            error: Some(error.to_string()),
        },
    }
}
