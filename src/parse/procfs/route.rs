// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::net::IpAddr;

use crate::address::{
    Cidr, IpVersion, ipv4_from_le_hex, ipv6_from_hex, prefix_from_ipv4_mask_le_hex,
};
use crate::model::Route;

pub fn parse_ipv4_routes(text: &str) -> Vec<Route> {
    let mut routes = Vec::new();
    for line in text.lines().skip(1) {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 8 {
            continue;
        }
        let Some(destination) = ipv4_from_le_hex(fields[1]) else {
            continue;
        };
        let Some(gateway) = ipv4_from_le_hex(fields[2]) else {
            continue;
        };
        let Some(prefix) = prefix_from_ipv4_mask_le_hex(fields[7]) else {
            continue;
        };
        let Ok(destination) = Cidr::new(IpAddr::V4(destination), prefix) else {
            continue;
        };
        let gateway = if gateway.is_unspecified() {
            None
        } else {
            Some(IpAddr::V4(gateway))
        };
        let route = Route {
            family: IpVersion::V4,
            destination,
            gateway,
            interface: fields[0].to_string(),
            metric: fields[6].parse::<u32>().ok(),
            scope: None,
        };
        if !routes.contains(&route) {
            routes.push(route);
        }
    }
    routes
}

pub fn parse_ipv6_routes(text: &str) -> Vec<Route> {
    let mut routes = Vec::new();
    for line in text.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 10 {
            continue;
        }
        let Some(destination) = ipv6_from_hex(fields[0]) else {
            continue;
        };
        let Ok(prefix) = u8::from_str_radix(fields[1], 16) else {
            continue;
        };
        let Some(gateway) = ipv6_from_hex(fields[4]) else {
            continue;
        };
        let Ok(destination) = Cidr::new(IpAddr::V6(destination), prefix) else {
            continue;
        };
        let gateway = if gateway.is_unspecified() {
            None
        } else {
            Some(IpAddr::V6(gateway))
        };
        let route = Route {
            family: IpVersion::V6,
            destination,
            gateway,
            interface: fields[9].to_string(),
            metric: u32::from_str_radix(fields[5], 16).ok(),
            scope: None,
        };
        if !routes.contains(&route) {
            routes.push(route);
        }
    }
    routes
}
