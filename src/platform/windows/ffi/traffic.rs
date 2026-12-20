// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::ffi::c_void;
use std::mem::{align_of, size_of};
use std::ptr;

use crate::error::Result;
use crate::model::TrafficCounter;

use super::adapters::visible_adapter_luids;
use super::{ERROR_SUCCESS, Guid, wide_array_to_string, win_error};

const IF_MAX_STRING_SIZE: usize = 256;

#[repr(C)]
#[allow(dead_code)]
struct MibIfTable2 {
    num_entries: u32,
}

#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct MibIfRow2 {
    interface_luid: u64,
    interface_index: u32,
    interface_guid: Guid,
    alias: [u16; IF_MAX_STRING_SIZE + 1],
    description: [u16; IF_MAX_STRING_SIZE + 1],
    physical_address_length: u32,
    physical_address: [u8; 32],
    permanent_physical_address: [u8; 32],
    mtu: u32,
    if_type: u32,
    tunnel_type: u32,
    media_type: u32,
    physical_medium_type: u32,
    access_type: u32,
    direction_type: u32,
    interface_and_oper_status_flags: u8,
    oper_status: u32,
    admin_status: u32,
    media_connect_state: u32,
    network_guid: Guid,
    connection_type: u32,
    transmit_link_speed: u64,
    receive_link_speed: u64,
    in_octets: u64,
    in_ucast_pkts: u64,
    in_nucast_pkts: u64,
    in_discards: u64,
    in_errors: u64,
    in_unknown_protos: u64,
    in_ucast_octets: u64,
    in_multicast_octets: u64,
    in_broadcast_octets: u64,
    out_octets: u64,
    out_ucast_pkts: u64,
    out_nucast_pkts: u64,
    out_discards: u64,
    out_errors: u64,
    out_ucast_octets: u64,
    out_multicast_octets: u64,
    out_broadcast_octets: u64,
    out_q_len: u64,
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetIfTable2(table: *mut *mut MibIfTable2) -> u32;
    fn FreeMibTable(memory: *mut c_void);
}

fn row_offset<T>() -> usize {
    let header = size_of::<u32>();
    let alignment = align_of::<T>();
    (header + alignment - 1) & !(alignment - 1)
}

pub(crate) fn collect_traffic() -> Result<Vec<TrafficCounter>> {
    let mut table: *mut MibIfTable2 = ptr::null_mut();
    let code = unsafe { GetIfTable2(&mut table) };
    if code != ERROR_SUCCESS {
        return Err(win_error("GetIfTable2", code));
    }
    if table.is_null() {
        return Ok(Vec::new());
    }

    let visible_luids = visible_adapter_luids();
    let mut counters = Vec::new();
    unsafe {
        let count = ((*table).num_entries as usize).min(100_000);
        let rows = std::slice::from_raw_parts(
            (table as *const u8).add(row_offset::<MibIfRow2>()) as *const MibIfRow2,
            count,
        );
        for row in rows {
            // Skip NDIS filter drivers and pseudo/interfaces that are not
            // visible network adapters (tunnels, loopback, filter layers).
            if row.interface_and_oper_status_flags & 0x02 != 0 {
                continue;
            }
            if row.if_type == 24 || !visible_luids.contains(&row.interface_luid) {
                continue;
            }
            let interface = wide_array_to_string(&row.alias);
            if interface.is_empty() {
                continue;
            }
            counters.push(TrafficCounter {
                interface,
                rx_bytes: row.in_octets,
                rx_packets: row.in_ucast_pkts.saturating_add(row.in_nucast_pkts),
                rx_errors: row.in_errors,
                rx_dropped: row.in_discards,
                tx_bytes: row.out_octets,
                tx_packets: row.out_ucast_pkts.saturating_add(row.out_nucast_pkts),
                tx_errors: row.out_errors,
                tx_dropped: row.out_discards,
            });
        }
        FreeMibTable(table.cast());
    }
    counters.sort_by(|left, right| left.interface.cmp(&right.interface));
    Ok(counters)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn if_row_layout_matches_windows_sdk_x64() {
        if cfg!(target_pointer_width = "64") {
            assert_eq!(size_of::<MibIfRow2>(), 1352);
            assert_eq!(std::mem::offset_of!(MibIfRow2, alias), 28);
            assert_eq!(std::mem::offset_of!(MibIfRow2, mtu), 1124);
            assert_eq!(std::mem::offset_of!(MibIfRow2, in_octets), 1208);
            assert_eq!(std::mem::offset_of!(MibIfRow2, out_q_len), 1344);
        }
        assert_eq!(row_offset::<MibIfRow2>(), 8);
    }
}
