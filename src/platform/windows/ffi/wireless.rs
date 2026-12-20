// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;

use crate::error::Result;
use crate::model::WirelessLink;

use super::{Guid, Handle, wide_array_to_string};

const WLAN_CLIENT_VERSION: u32 = 2;
const WLAN_OPCODE_CURRENT_CONNECTION: u32 = 7;
const WLAN_OPCODE_CHANNEL_NUMBER: u32 = 8;
const WLAN_INTERFACE_STATE_CONNECTED: u32 = 1;

#[repr(C)]
#[allow(dead_code)]
struct WlanInterfaceInfo {
    interface_guid: Guid,
    interface_description: [u16; 256],
    is_state: u32,
}

#[repr(C)]
#[allow(dead_code)]
struct WlanInterfaceInfoList {
    number_of_items: u32,
    index: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Dot11Ssid {
    length: u32,
    ssid: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct WlanAssociationAttributes {
    dot11_ssid: Dot11Ssid,
    bss_type: u32,
    bssid: [u8; 6],
    phy_type: u32,
    phy_index: u32,
    signal_quality: u32,
    rx_rate: u32,
    tx_rate: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct WlanSecurityAttributes {
    security_enabled: i32,
    one_x_enabled: i32,
    auth_algorithm: u32,
    cipher_algorithm: u32,
}

#[repr(C)]
#[allow(dead_code)]
struct WlanConnectionAttributes {
    is_state: u32,
    connection_mode: u32,
    profile_name: [u16; 256],
    association: WlanAssociationAttributes,
    security: WlanSecurityAttributes,
}

#[link(name = "wlanapi")]
unsafe extern "system" {
    fn WlanOpenHandle(
        client_version: u32,
        reserved: *mut c_void,
        negotiated_version: *mut u32,
        client_handle: *mut Handle,
    ) -> u32;
    fn WlanCloseHandle(client_handle: Handle, reserved: *mut c_void) -> u32;
    fn WlanEnumInterfaces(
        client_handle: Handle,
        reserved: *mut c_void,
        interface_list: *mut *mut WlanInterfaceInfoList,
    ) -> u32;
    fn WlanQueryInterface(
        client_handle: Handle,
        interface_guid: *const Guid,
        opcode: u32,
        reserved: *mut c_void,
        data_size: *mut u32,
        data: *mut *mut c_void,
        value_type: *mut u32,
    ) -> u32;
    fn WlanFreeMemory(memory: *mut c_void);
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn ConvertInterfaceGuidToLuid(interface_guid: *const Guid, interface_luid: *mut u64) -> u32;
    fn ConvertInterfaceLuidToAlias(
        interface_luid: *const u64,
        interface_alias: *mut u16,
        length: usize,
    ) -> u32;
}

struct WlanHandle(Handle);

impl Drop for WlanHandle {
    fn drop(&mut self) {
        unsafe {
            WlanCloseHandle(self.0, ptr::null_mut());
        }
    }
}

fn state_text(state: u32) -> &'static str {
    match state {
        0 => "down",
        1 => "up",
        2 => "up",
        3 => "disconnecting",
        4 => "down",
        5 => "associating",
        6 => "discovering",
        7 => "authenticating",
        _ => "unknown",
    }
}

fn interface_name(guid: &Guid, description: &str) -> Option<String> {
    let mut luid: u64 = 0;
    let mut alias = [0u16; 257];
    let code = unsafe { ConvertInterfaceGuidToLuid(guid, &mut luid) };
    if code == 0 {
        let code = unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) };
        if code == 0 {
            let name = wide_array_to_string(&alias);
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    (!description.is_empty()).then(|| description.to_string())
}

fn query_channel(handle: Handle, guid: &Guid) -> Option<u32> {
    let mut size: u32 = 0;
    let mut data: *mut c_void = ptr::null_mut();
    let code = unsafe {
        WlanQueryInterface(
            handle,
            guid,
            WLAN_OPCODE_CHANNEL_NUMBER,
            ptr::null_mut(),
            &mut size,
            &mut data,
            ptr::null_mut(),
        )
    };
    if code != 0 || data.is_null() || size < 4 {
        if !data.is_null() {
            unsafe { WlanFreeMemory(data) };
        }
        return None;
    }
    let channel = unsafe { *(data as *const u32) };
    unsafe { WlanFreeMemory(data) };
    (channel > 0).then_some(channel)
}

pub(crate) fn collect_wireless() -> Result<Vec<WirelessLink>> {
    let mut negotiated: u32 = 0;
    let mut handle: Handle = ptr::null_mut();
    let code = unsafe {
        WlanOpenHandle(
            WLAN_CLIENT_VERSION,
            ptr::null_mut(),
            &mut negotiated,
            &mut handle,
        )
    };
    if code != 0 || handle.is_null() {
        return Ok(Vec::new());
    }
    let handle = WlanHandle(handle);

    let mut list: *mut WlanInterfaceInfoList = ptr::null_mut();
    let code = unsafe { WlanEnumInterfaces(handle.0, ptr::null_mut(), &mut list) };
    if code != 0 || list.is_null() {
        return Ok(Vec::new());
    }

    let mut links = Vec::new();
    unsafe {
        let count = ((*list).number_of_items as usize).min(1024);
        let interfaces = std::slice::from_raw_parts(
            (list as *const u8).add(8) as *const WlanInterfaceInfo,
            count,
        );
        for interface in interfaces {
            let description = wide_array_to_string(&interface.interface_description);
            let Some(name) = interface_name(&interface.interface_guid, &description) else {
                continue;
            };
            let mut state = interface.is_state;
            let mut link = WirelessLink {
                interface: name,
                status: state_text(state).to_string(),
                ..WirelessLink::default()
            };

            let mut size: u32 = 0;
            let mut data: *mut c_void = ptr::null_mut();
            let code = WlanQueryInterface(
                handle.0,
                &interface.interface_guid,
                WLAN_OPCODE_CURRENT_CONNECTION,
                ptr::null_mut(),
                &mut size,
                &mut data,
                ptr::null_mut(),
            );
            if code == 0
                && !data.is_null()
                && (size as usize) >= size_of::<WlanConnectionAttributes>()
            {
                let attributes = &*(data as *const WlanConnectionAttributes);
                state = attributes.is_state;
                link.status = state_text(state).to_string();
                if state == WLAN_INTERFACE_STATE_CONNECTED {
                    link.link_quality = Some(attributes.association.signal_quality as f64);
                    let length = (attributes.association.dot11_ssid.length as usize).min(32);
                    if length > 0 {
                        link.ssid = Some(
                            String::from_utf8_lossy(
                                &attributes.association.dot11_ssid.ssid[..length],
                            )
                            .into_owned(),
                        );
                    }
                }
                if link.ssid.is_none() {
                    let profile = wide_array_to_string(&attributes.profile_name);
                    if !profile.is_empty() {
                        link.ssid = Some(profile);
                    }
                }
            }
            if !data.is_null() {
                WlanFreeMemory(data);
            }
            if state == WLAN_INTERFACE_STATE_CONNECTED {
                link.channel = query_channel(handle.0, &interface.interface_guid);
            }
            links.push(link);
        }
        WlanFreeMemory(list.cast());
    }
    links.sort_by(|left, right| left.interface.cmp(&right.interface));
    Ok(links)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wlan_structs_match_windows_sdk_x64() {
        assert_eq!(size_of::<Dot11Ssid>(), 36);
        assert_eq!(size_of::<WlanAssociationAttributes>(), 68);
        assert_eq!(size_of::<WlanConnectionAttributes>(), 604);
        assert_eq!(size_of::<WlanInterfaceInfo>(), 532);
        assert_eq!(
            std::mem::offset_of!(WlanConnectionAttributes, association),
            520
        );
    }
}
