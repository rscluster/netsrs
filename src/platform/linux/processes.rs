// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::HashMap;
use std::fs;

pub(crate) fn socket_processes() -> HashMap<u64, (u32, String)> {
    let mut map = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return map;
    };
    let mut scanned = 0usize;
    for entry in entries.flatten() {
        if scanned >= 4096 {
            break;
        }
        let name = entry.file_name();
        let Some(pid) = name.to_string_lossy().parse::<u32>().ok() else {
            continue;
        };
        scanned += 1;
        let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|value| value.trim().to_string())
            .unwrap_or_default();
        let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let text = target.to_string_lossy();
            let Some(rest) = text.strip_prefix("socket:[") else {
                continue;
            };
            let Some(inode) = rest
                .strip_suffix(']')
                .and_then(|value| value.parse::<u64>().ok())
            else {
                continue;
            };
            map.entry(inode).or_insert((pid, comm.clone()));
        }
    }
    map
}
