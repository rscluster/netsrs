// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::fs::File;
use std::io::Read;

use crate::error::{NetError, Result};

pub const DEFAULT_LIMIT: usize = 512 * 1024;

pub fn read_text(path: &str) -> Result<String> {
    read_bounded(path, DEFAULT_LIMIT)
}

pub fn read_bounded(path: &str, limit: usize) -> Result<String> {
    let file = File::open(path).map_err(|error| NetError::new(format!("{path}: {error}")))?;
    let mut data = Vec::new();
    file.take(limit as u64)
        .read_to_end(&mut data)
        .map_err(|error| NetError::new(format!("{path}: {error}")))?;
    Ok(String::from_utf8_lossy(&data).into_owned())
}

pub fn read_optional(path: &str) -> Option<String> {
    read_text(path).ok()
}

pub fn read_trimmed(path: &str) -> Option<String> {
    read_text(path).ok().map(|value| value.trim().to_string())
}
