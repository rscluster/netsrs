// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::io::Read;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{NetError, Result};

/// Hides the console window when spawning PowerShell from a GUI process.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const POWERSHELL: &str = "powershell.exe";

const PREAMBLE: &str = "$ErrorActionPreference = 'Stop'; [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); ";

/// Runs a read-only PowerShell script with a timeout and a bounded stdout.
///
/// Scripts are static Rust string literals; nothing from the environment or
/// from callers is interpolated into them, so no shell evaluation happens.
pub(crate) fn run_script(script: &str, timeout_ms: u64, max_bytes: usize) -> Result<String> {
    let full_script = format!("{PREAMBLE}{script}");
    let mut command = Command::new(POWERSHELL);
    command
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &full_script,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = command
        .spawn()
        .map_err(|error| NetError::new(format!("cannot run {POWERSHELL}: {error}")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| NetError::new(format!("{POWERSHELL}: stdout unavailable")))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| NetError::new(format!("{POWERSHELL}: stderr unavailable")))?;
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
                        format!("{POWERSHELL} exited with {status}")
                    } else {
                        format!("{POWERSHELL} failed: {message}")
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
                    return Err(NetError::new(format!("{POWERSHELL} timed out")));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(NetError::new(format!("{POWERSHELL} wait failed: {error}")));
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
