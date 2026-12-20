// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use crate::address::{Cidr, IpVersion, ipv6_from_hex};
use crate::model::Interface;

pub fn parse_if_inet6(text: &str, interfaces: &mut [Interface]) {
    for line in text.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 6 {
            continue;
        }
        let Some(address) = ipv6_from_hex(fields[0]) else {
            continue;
        };
        let Ok(prefix) = u8::from_str_radix(fields[2], 16) else {
            continue;
        };
        let Ok(cidr) = Cidr::new(IpAddr::V6(address), prefix) else {
            continue;
        };
        let name = fields[5];
        if let Some(interface) = interfaces.iter_mut().find(|item| item.name == name)
            && !interface.addresses.contains(&cidr)
        {
            interface.addresses.push(cidr);
        }
    }
}

pub fn parse_proc_endpoint(value: &str, family: IpVersion) -> Option<SocketAddr> {
    let (address, port) = value.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = match family {
        IpVersion::V4 => {
            let raw = u32::from_str_radix(address, 16).ok()?;
            IpAddr::V4(std::net::Ipv4Addr::from(raw.swap_bytes()))
        }
        IpVersion::V6 => {
            let mut bytes = [0u8; 16];
            if address.len() != 32 {
                return None;
            }
            for word in 0..4 {
                let start = word * 8;
                let raw = u32::from_str_radix(&address[start..start + 8], 16).ok()?;
                bytes[word * 4..word * 4 + 4].copy_from_slice(&raw.to_le_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
    };
    Some(SocketAddr::new(ip, port))
}
