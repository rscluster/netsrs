// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::error::{NetError, Result};
use crate::model::{DnsRecord, RecordType};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedResponse {
    pub id: u16,
    pub rcode: u8,
    pub truncated: bool,
    pub records: Vec<DnsRecord>,
}

pub fn parse_response(bytes: &[u8]) -> Result<ParsedResponse> {
    if bytes.len() < 12 {
        return Err(NetError::new("DNS response is shorter than the header"));
    }
    let id = u16::from_be_bytes([bytes[0], bytes[1]]);
    let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
    let rcode = (flags & 0x000f) as u8;
    let truncated = flags & 0x0200 != 0;
    let questions = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    let answers = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;
    let mut offset = 12;
    for _ in 0..questions {
        let (_, next) = read_name(bytes, offset)?;
        if next + 4 > bytes.len() {
            return Err(NetError::new("truncated DNS question"));
        }
        offset = next + 4;
    }
    let mut records = Vec::new();
    for _ in 0..answers {
        let (name, next) = read_name(bytes, offset)?;
        if next + 10 > bytes.len() {
            return Err(NetError::new("truncated DNS answer"));
        }
        let record_type_code = u16::from_be_bytes([bytes[next], bytes[next + 1]]);
        let ttl = u32::from_be_bytes([
            bytes[next + 4],
            bytes[next + 5],
            bytes[next + 6],
            bytes[next + 7],
        ]);
        let length = u16::from_be_bytes([bytes[next + 8], bytes[next + 9]]) as usize;
        let data_start = next + 10;
        let data_end = data_start
            .checked_add(length)
            .ok_or_else(|| NetError::new("DNS answer length overflow"))?;
        if data_end > bytes.len() {
            return Err(NetError::new("truncated DNS answer data"));
        }
        let Some(record_type) = RecordType::from_code(record_type_code) else {
            offset = data_end;
            continue;
        };
        let data = decode_rdata(bytes, data_start, data_end, record_type)?;
        records.push(DnsRecord {
            name,
            record_type,
            ttl,
            data,
        });
        offset = data_end;
    }
    Ok(ParsedResponse {
        id,
        rcode,
        truncated,
        records,
    })
}

fn decode_rdata(bytes: &[u8], start: usize, end: usize, record_type: RecordType) -> Result<String> {
    let slice = &bytes[start..end];
    match record_type {
        RecordType::A => {
            if slice.len() != 4 {
                return Err(NetError::new("invalid A record length"));
            }
            Ok(Ipv4Addr::new(slice[0], slice[1], slice[2], slice[3]).to_string())
        }
        RecordType::Aaaa => {
            if slice.len() != 16 {
                return Err(NetError::new("invalid AAAA record length"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(slice);
            Ok(Ipv6Addr::from(octets).to_string())
        }
        RecordType::Cname | RecordType::Ns | RecordType::Ptr => {
            let (name, _) = read_name(bytes, start)?;
            Ok(name)
        }
        RecordType::Mx => {
            if slice.len() < 3 {
                return Err(NetError::new("invalid MX record length"));
            }
            let preference = u16::from_be_bytes([slice[0], slice[1]]);
            let (exchange, _) = read_name(bytes, start + 2)?;
            Ok(format!("{preference} {exchange}"))
        }
        RecordType::Txt => {
            let mut parts = Vec::new();
            let mut cursor = start;
            while cursor < end {
                let length = bytes[cursor] as usize;
                cursor += 1;
                if cursor + length > end {
                    return Err(NetError::new("truncated TXT record"));
                }
                parts.push(String::from_utf8_lossy(&bytes[cursor..cursor + length]).into_owned());
                cursor += length;
            }
            Ok(parts.join(""))
        }
    }
}

fn read_name(bytes: &[u8], start: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut position = start;
    let mut next = start;
    let mut jumped = false;
    let mut jumps = 0usize;
    loop {
        let Some(&length) = bytes.get(position) else {
            return Err(NetError::new("truncated DNS name"));
        };
        if length == 0 {
            if !jumped {
                next = position + 1;
            }
            break;
        }
        if length & 0xc0 == 0xc0 {
            let Some(&low) = bytes.get(position + 1) else {
                return Err(NetError::new("truncated DNS name pointer"));
            };
            let pointer = (((length as usize) & 0x3f) << 8) | (low as usize);
            if !jumped {
                next = position + 2;
                jumped = true;
            }
            jumps += 1;
            if jumps > 32 || pointer >= bytes.len() {
                return Err(NetError::new("invalid DNS name pointer"));
            }
            position = pointer;
            continue;
        }
        if length & 0xc0 != 0 {
            return Err(NetError::new("invalid DNS label length"));
        }
        let length = length as usize;
        position += 1;
        if position + length > bytes.len() {
            return Err(NetError::new("truncated DNS label"));
        }
        labels.push(String::from_utf8_lossy(&bytes[position..position + length]).into_owned());
        position += length;
    }
    let name = if labels.is_empty() {
        ".".to_string()
    } else {
        labels.join(".")
    };
    Ok((name, next))
}
