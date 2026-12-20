// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{align_of, size_of};
use std::ptr;

use crate::address::{Cidr, IpVersion};
use crate::error::Result;
use crate::model::{Neighbor, Route};

use super::adapters::interface_names;
use super::{
    AF_INET, AF_INET6, AF_UNSPEC, ERROR_SUCCESS, SockaddrInet, format_mac, ip_from_sockaddr_inet,
    is_broadcast_mac, win_error,
};

#[repr(C)]
#[derive(Clone, Copy)]
struct IpAddressPrefix {
    prefix: SockaddrInet,
    prefix_length: u8,
}

#[repr(C)]
#[allow(dead_code)]
struct MibIpforwardTable2 {
    num_entries: u32,
}

#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct MibIpforwardRow2 {
    interface_luid: u64,
    interface_index: u32,
    destination_prefix: IpAddressPrefix,
    next_hop: SockaddrInet,
    site_prefix_length: u8,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    metric: u32,
    protocol: i32,
    loopback: u8,
    autoconfigure_address: u8,
    publish: u8,
    immortal: u8,
    age: u32,
    origin: i32,
}

#[repr(C)]
#[allow(dead_code)]
struct MibIpnetTable2 {
    num_entries: u32,
}

#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct MibIpnetRow2 {
    address: SockaddrInet,
    interface_index: u32,
    interface_luid: u64,
    physical_address: [u8; 32],
    physical_address_length: u32,
    state: u32,
    flags: u8,
    reachability_time: u32,
}

#[repr(C)]
#[allow(dead_code)]
struct MibIpinterfaceRow {
    family: u16,
    interface_luid: u64,
    interface_index: u32,
    max_reassembly_size: u32,
    interface_identifier: u64,
    min_router_advertisement_interval: u32,
    max_router_advertisement_interval: u32,
    advertising_enabled: u8,
    forwarding_enabled: u8,
    weak_host_send: u8,
    weak_host_receive: u8,
    use_automatic_metric: u8,
    use_neighbor_unreachability_detection: u8,
    managed_address_configuration_supported: u8,
    other_stateful_configuration_supported: u8,
    advertise_default_route: u8,
    router_discovery_behavior: u32,
    dad_transmits: u32,
    base_reachable_time: u32,
    retransmit_time: u32,
    path_mtu_discovery_timeout: u32,
    link_local_address_behavior: u32,
    link_local_address_timeout: u32,
    zone_indices: [u32; 16],
    site_prefix_length: u32,
    metric: u32,
    nl_mtu: u32,
    connected: u8,
    supports_wake_up_patterns: u8,
    supports_neighbor_discovery: u8,
    supports_router_discovery: u8,
    reachable_time: u32,
    transmit_offload: u8,
    receive_offload: u8,
    disable_default_routes: u8,
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetIpForwardTable2(family: u16, table: *mut *mut MibIpforwardTable2) -> u32;
    fn GetIpNetTable2(family: u16, table: *mut *mut MibIpnetTable2) -> u32;
    fn GetIpInterfaceEntry(row: *mut MibIpinterfaceRow) -> u32;
    fn FreeMibTable(memory: *mut c_void);
}

fn row_offset<T>() -> usize {
    let header = size_of::<u32>();
    let alignment = align_of::<T>();
    (header + alignment - 1) & !(alignment - 1)
}

fn interface_metric(family: u16, luid: u64, index: u32) -> Option<u32> {
    unsafe {
        let mut row: MibIpinterfaceRow = std::mem::zeroed();
        row.family = family;
        row.interface_luid = luid;
        row.interface_index = index;
        let code = GetIpInterfaceEntry(&mut row);
        (code == ERROR_SUCCESS).then_some(row.metric)
    }
}

pub(crate) fn collect_routes() -> Result<Vec<Route>> {
    let names = interface_names();
    let mut table: *mut MibIpforwardTable2 = ptr::null_mut();
    let code = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
    if code != ERROR_SUCCESS {
        return Err(win_error("GetIpForwardTable2", code));
    }
    if table.is_null() {
        return Ok(Vec::new());
    }

    let mut routes: Vec<Route> = Vec::new();
    let mut metrics: HashMap<(u16, u32), Option<u32>> = HashMap::new();
    unsafe {
        let count = ((*table).num_entries as usize).min(100_000);
        let rows = std::slice::from_raw_parts(
            (table as *const u8).add(row_offset::<MibIpforwardRow2>()) as *const MibIpforwardRow2,
            count,
        );
        for row in rows {
            let family_code = row.destination_prefix.prefix.family;
            let family = match family_code {
                AF_INET => IpVersion::V4,
                AF_INET6 => IpVersion::V6,
                _ => continue,
            };
            let Some(destination_address) = ip_from_sockaddr_inet(&row.destination_prefix.prefix)
            else {
                continue;
            };
            let Ok(destination) =
                Cidr::new(destination_address, row.destination_prefix.prefix_length)
            else {
                continue;
            };
            if destination.family() != family {
                continue;
            }
            let gateway =
                ip_from_sockaddr_inet(&row.next_hop).filter(|address| !address.is_unspecified());
            let interface = names
                .get(&row.interface_index)
                .cloned()
                .unwrap_or_else(|| format!("if{}", row.interface_index));
            let interface_metric_value = *metrics
                .entry((family_code, row.interface_index))
                .or_insert_with(|| {
                    interface_metric(family_code, row.interface_luid, row.interface_index)
                });
            let metric = match interface_metric_value {
                Some(interface_metric) => row.metric.saturating_add(interface_metric),
                None => row.metric,
            };
            let route = Route {
                family,
                destination,
                gateway,
                interface,
                metric: Some(metric),
                scope: None,
            };
            if !routes.contains(&route) {
                routes.push(route);
            }
        }
        FreeMibTable(table.cast());
    }
    routes.sort_by(|left, right| {
        left.family
            .as_str()
            .cmp(right.family.as_str())
            .then_with(|| {
                left.destination
                    .to_string()
                    .cmp(&right.destination.to_string())
            })
            .then_with(|| left.metric.cmp(&right.metric))
            .then_with(|| left.interface.cmp(&right.interface))
    });
    Ok(routes)
}

fn neighbor_state(state: u32) -> &'static str {
    match state {
        0 => "unreachable",
        1 => "incomplete",
        2 => "probe",
        3 => "delay",
        4 => "stale",
        5 => "reachable",
        6 => "permanent",
        _ => "unknown",
    }
}

pub(crate) fn collect_neighbors() -> Result<Vec<Neighbor>> {
    let names = interface_names();
    let mut table: *mut MibIpnetTable2 = ptr::null_mut();
    let code = unsafe { GetIpNetTable2(AF_UNSPEC, &mut table) };
    if code != ERROR_SUCCESS {
        return Err(win_error("GetIpNetTable2", code));
    }
    if table.is_null() {
        return Ok(Vec::new());
    }

    let mut neighbors = Vec::new();
    unsafe {
        let count = ((*table).num_entries as usize).min(100_000);
        let rows = std::slice::from_raw_parts(
            (table as *const u8).add(row_offset::<MibIpnetRow2>()) as *const MibIpnetRow2,
            count,
        );
        for row in rows {
            let Some(address) = ip_from_sockaddr_inet(&row.address) else {
                continue;
            };
            if address.is_multicast() || address.is_unspecified() {
                continue;
            }
            if let std::net::IpAddr::V4(ipv4) = address
                && ipv4.is_broadcast()
            {
                continue;
            }
            let length = (row.physical_address_length as usize).min(row.physical_address.len());
            let mac = format_mac(&row.physical_address[..length]);
            if mac.as_deref().is_some_and(is_broadcast_mac) {
                continue;
            }
            let interface = names
                .get(&row.interface_index)
                .cloned()
                .unwrap_or_else(|| format!("if{}", row.interface_index));
            neighbors.push(Neighbor {
                family: IpVersion::of(address),
                address,
                mac,
                interface,
                state: neighbor_state(row.state).to_string(),
            });
        }
        FreeMibTable(table.cast());
    }
    neighbors.sort_by(|left, right| {
        left.interface
            .cmp(&right.interface)
            .then_with(|| left.address.to_string().cmp(&right.address.to_string()))
    });
    Ok(neighbors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_and_neighbor_layouts_match_windows_sdk_x64() {
        if cfg!(target_pointer_width = "64") {
            assert_eq!(size_of::<IpAddressPrefix>(), 32);
            assert_eq!(size_of::<MibIpforwardRow2>(), 104);
            assert_eq!(std::mem::offset_of!(MibIpforwardRow2, metric), 84);
            assert_eq!(size_of::<MibIpnetRow2>(), 88);
            assert_eq!(std::mem::offset_of!(MibIpnetRow2, state), 76);
            assert_eq!(std::mem::offset_of!(MibIpnetRow2, reachability_time), 84);
            assert_eq!(size_of::<MibIpinterfaceRow>(), 168);
            assert_eq!(std::mem::offset_of!(MibIpinterfaceRow, metric), 148);
        }
        assert_eq!(row_offset::<MibIpforwardRow2>(), 8);
        assert_eq!(row_offset::<MibIpnetRow2>(), 8);
    }
}
