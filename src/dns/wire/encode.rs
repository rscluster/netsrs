// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::{NetError, Result};
use crate::model::RecordType;

pub fn build_query(id: u16, name: &str, record_type: RecordType) -> Result<Vec<u8>> {
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() {
        return Err(NetError::new("DNS name is required"));
    }
    if name.len() > 253 {
        return Err(NetError::new("DNS name is too long"));
    }
    let mut packet = Vec::with_capacity(64 + name.len());
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    for label in name.split('.') {
        if label.is_empty() {
            return Err(NetError::new(format!("invalid DNS name '{name}'")));
        }
        let bytes = label.as_bytes();
        if bytes.len() > 63 {
            return Err(NetError::new("DNS label is longer than 63 bytes"));
        }
        packet.push(bytes.len() as u8);
        packet.extend_from_slice(bytes);
    }
    packet.push(0);
    packet.extend_from_slice(&record_type.code().to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    Ok(packet)
}
