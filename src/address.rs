// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::error::{NetError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpVersion {
    V4,
    V6,
}

impl IpVersion {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "4" | "v4" | "ipv4" | "inet" => Ok(Self::V4),
            "6" | "v6" | "ipv6" | "inet6" => Ok(Self::V6),
            other => Err(NetError::new(format!(
                "invalid address family '{other}' (expected ipv4 or ipv6)"
            ))),
        }
    }

    pub const fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }
}

impl fmt::Display for IpVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    pub address: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn new(address: IpAddr, prefix: u8) -> Result<Self> {
        let maximum = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > maximum {
            return Err(NetError::new(format!(
                "invalid prefix /{prefix} for {}",
                IpVersion::of(address)
            )));
        }
        Ok(Self { address, prefix })
    }

    pub fn parse(value: &str) -> Result<Self> {
        let text = value.trim();
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address = IpAddr::from_str(address.trim())
            .map_err(|_| NetError::new(format!("invalid IP address '{address}'")))?;
        let prefix = match prefix {
            Some(prefix) => prefix
                .trim()
                .parse::<u8>()
                .map_err(|_| NetError::new(format!("invalid prefix '{prefix}'")))?,
            None => match address {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            },
        };
        Self::new(address, prefix)
    }

    pub const fn family(self) -> IpVersion {
        IpVersion::of(self.address)
    }

    pub const fn is_default(self) -> bool {
        self.prefix == 0
    }

    pub fn contains(self, address: IpAddr) -> bool {
        match (self.address, address) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                let mask = prefix_mask_u32(self.prefix);
                (u32::from(network) & mask) == (u32::from(candidate) & mask)
            }
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                let mask = prefix_mask_u128(self.prefix);
                (u128::from(network) & mask) == (u128::from(candidate) & mask)
            }
            _ => false,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.prefix)
    }
}

const fn prefix_mask_u32(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

const fn prefix_mask_u128(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

pub fn normalize_mac(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let separator = if trimmed.contains(':') {
        ':'
    } else if trimmed.contains('-') {
        '-'
    } else {
        return None;
    };
    let parts = trimmed.split(separator).collect::<Vec<_>>();
    if parts.len() != 6 {
        return None;
    }
    let mut bytes = Vec::with_capacity(6);
    for part in parts {
        if part.is_empty() || part.len() > 2 {
            return None;
        }
        let byte = u8::from_str_radix(part, 16).ok()?;
        bytes.push(byte);
    }
    Some(
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

pub fn is_zero_mac(mac: &str) -> bool {
    normalize_mac(mac).is_some_and(|value| value == "00:00:00:00:00:00")
}

pub fn ipv4_from_le_hex(value: &str) -> Option<Ipv4Addr> {
    let raw = u32::from_str_radix(value.trim(), 16).ok()?;
    Some(Ipv4Addr::from(raw.swap_bytes()))
}

pub fn ipv6_from_hex(value: &str) -> Option<Ipv6Addr> {
    let text = value.trim();
    if text.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let start = index * 2;
        *byte = u8::from_str_radix(&text[start..start + 2], 16).ok()?;
    }
    Some(Ipv6Addr::from(bytes))
}

pub fn ipv6_from_proc_hex(value: &str) -> Option<Ipv6Addr> {
    let text = value.trim();
    if text.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for word in 0..4 {
        let start = word * 8;
        let raw = u32::from_str_radix(&text[start..start + 8], 16).ok()?;
        let le = raw.to_le_bytes();
        bytes[word * 4..word * 4 + 4].copy_from_slice(&le);
    }
    Some(Ipv6Addr::from(bytes))
}

pub fn prefix_from_ipv4_mask_le_hex(value: &str) -> Option<u8> {
    let mask = ipv4_from_le_hex(value)?;
    let bits = u32::from(mask);
    Some(bits.leading_ones() as u8)
}
