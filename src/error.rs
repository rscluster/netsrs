// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::fmt;
use std::io;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetError {
    message: String,
}

impl NetError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for NetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for NetError {}

impl From<io::Error> for NetError {
    fn from(error: io::Error) -> Self {
        Self::new(error.to_string())
    }
}

impl From<std::net::AddrParseError> for NetError {
    fn from(error: std::net::AddrParseError) -> Self {
        Self::new(error.to_string())
    }
}

impl From<std::num::ParseIntError> for NetError {
    fn from(error: std::num::ParseIntError) -> Self {
        Self::new(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, NetError>;
