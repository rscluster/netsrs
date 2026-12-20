// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::io::Read;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{NetError, Result};

pub const IFCONFIG: &str = "/sbin/ifconfig";
pub const NETSTAT: &str = "/usr/sbin/netstat";
pub const ARP: &str = "/usr/sbin/arp";
pub const NDP: &str = "/usr/sbin/ndp";
pub const SCUTIL: &str = "/usr/sbin/scutil";
pub const PFCTL: &str = "/sbin/pfctl";
pub const NETWORKSETUP: &str = "/usr/sbin/networksetup";
pub const IPCONFIG: &str = "/usr/sbin/ipconfig";
pub const SOCKETFILTERFW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";

pub fn run(program: &str, args: &[&str], timeout_ms: u64, max_bytes: usize) -> Result<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| NetError::new(format!("cannot run {program}: {error}")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| NetError::new(format!("{program}: stdout unavailable")))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| NetError::new(format!("{program}: stderr unavailable")))?;
    let out_handle = thread::spawn(move || read_limited(stdout, max_bytes));
    let err_handle = thread::spawn(move || read_limited(stderr, 16 * 1024));
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let output = out_handle.join().unwrap_or_default();
                let errors = err_handle.join().unwrap_or_default();
                if !status.success() {
                    let message = String::from_utf8_lossy(&errors).trim().to_string();
                    return Err(NetError::new(if message.is_empty() {
                        format!("{program} exited with {status}")
                    } else {
                        format!("{program} failed: {message}")
                    }));
                }
                return Ok(String::from_utf8_lossy(&output).into_owned());
            }
            Ok(None) => {
                if start.elapsed() >= Duration::from_millis(timeout_ms) {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(NetError::new(format!("{program} timed out")));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(NetError::new(format!("{program} wait failed: {error}")));
            }
        }
    }
}

fn read_limited<R: Read>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                let remaining = limit.saturating_sub(data.len());
                if remaining == 0 {
                    break;
                }
                let take = count.min(remaining);
                data.extend_from_slice(&buffer[..take]);
                if data.len() >= limit {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    data
}
