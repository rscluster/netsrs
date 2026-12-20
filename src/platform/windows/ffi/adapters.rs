// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::IpAddr;
use std::ptr;

use crate::address::Cidr;
use crate::error::{NetError, Result};
use crate::model::{DnsConfig, Interface, InterfaceKind};

use super::{
    AF_UNSPEC, ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA, ERROR_SUCCESS,
    Guid, Handle, SocketAddress, format_mac, ip_from_socket_address, wide_array_to_string,
    wide_null, wide_ptr_to_string, win_error,
};

const GAA_FLAG_SKIP_ANYCAST: u32 = 0x0002;
const GAA_FLAG_SKIP_MULTICAST: u32 = 0x0004;

const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_TYPE_PPP: u32 = 23;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_TYPE_IEEE80211: u32 = 71;
const IF_TYPE_TUNNEL: u32 = 131;

const IF_OPER_STATUS_UP: u32 = 1;

const HKEY_LOCAL_MACHINE: Handle = 0x8000_0000u32 as i32 as isize as Handle;
const KEY_READ: u32 = 0x0002_0019;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_MULTI_SZ: u32 = 7;

#[repr(C)]
struct IpAdapterAddresses {
    length: u32,
    if_index: u32,
    next: *mut IpAdapterAddresses,
    adapter_name: *mut u8,
    first_unicast_address: *mut IpAdapterUnicastAddress,
    first_anycast_address: *mut c_void,
    first_multicast_address: *mut c_void,
    first_dns_server_address: *mut IpAdapterDnsServerAddress,
    dns_suffix: *mut u16,
    description: *mut u16,
    friendly_name: *mut u16,
    physical_address: [u8; 8],
    physical_address_length: u32,
    flags: u32,
    mtu: u32,
    if_type: u32,
    oper_status: u32,
    ipv6_if_index: u32,
    zone_indices: [u32; 16],
    first_prefix: *mut c_void,
    transmit_link_speed: u64,
    receive_link_speed: u64,
    first_wins_server_address: *mut c_void,
    first_gateway_address: *mut c_void,
    ipv4_metric: u32,
    ipv6_metric: u32,
    luid: u64,
    dhcpv4_server: SocketAddress,
    compartment_id: u32,
    network_guid: Guid,
    connection_type: u32,
    tunnel_type: u32,
    dhcpv6_server: SocketAddress,
    dhcpv6_client_duid: [u8; 130],
    dhcpv6_client_duid_length: u32,
    dhcpv6_iaid: u32,
    first_dns_suffix: *mut c_void,
}

#[repr(C)]
struct IpAdapterUnicastAddress {
    length: u32,
    flags: u32,
    next: *mut IpAdapterUnicastAddress,
    address: SocketAddress,
    prefix_origin: u32,
    suffix_origin: u32,
    dad_state: u32,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    lease_lifetime: u32,
    on_link_prefix_length: u8,
}

#[repr(C)]
struct IpAdapterDnsServerAddress {
    length: u32,
    reserved: u32,
    next: *mut IpAdapterDnsServerAddress,
    address: SocketAddress,
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: *mut c_void,
        addresses: *mut IpAdapterAddresses,
        size: *mut u32,
    ) -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        key: Handle,
        sub_key: *const u16,
        options: u32,
        sam: u32,
        result: *mut Handle,
    ) -> i32;
    fn RegQueryValueExW(
        key: Handle,
        value_name: *const u16,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        size: *mut u32,
    ) -> i32;
    fn RegCloseKey(key: Handle) -> i32;
}

#[derive(Debug, Clone)]
struct AdapterInfo {
    friendly_name: String,
    description: String,
    if_index: u32,
    ipv6_if_index: u32,
    if_type: u32,
    oper_status: u32,
    mtu: u32,
    transmit_link_speed: u64,
    receive_link_speed: u64,
    physical_address: [u8; 8],
    physical_address_length: u32,
    luid: u64,
    addresses: Vec<(IpAddr, u8)>,
    dns_servers: Vec<IpAddr>,
    dns_suffix: String,
}

impl AdapterInfo {
    fn name(&self) -> String {
        if self.friendly_name.is_empty() {
            format!("if{}", self.if_index)
        } else {
            self.friendly_name.clone()
        }
    }

    fn is_loopback(&self) -> bool {
        self.if_type == IF_TYPE_SOFTWARE_LOOPBACK
            || self
                .friendly_name
                .to_ascii_lowercase()
                .starts_with("loopback")
            || self.description.to_ascii_lowercase().contains("loopback")
    }

    fn kind(&self) -> InterfaceKind {
        let loopback = self.is_loopback();
        if loopback {
            return InterfaceKind::Loopback;
        }
        let name = self.friendly_name.to_ascii_lowercase();
        let description = self.description.to_ascii_lowercase();
        let text = format!("{name} {description}");
        if self.if_type == IF_TYPE_IEEE80211
            || ["wi-fi", "wifi", "wireless", "wlan", "802.11"]
                .iter()
                .any(|needle| text.contains(needle))
        {
            return InterfaceKind::Wireless;
        }
        if ["bridge", "vethernet", "hyper-v virtual"]
            .iter()
            .any(|needle| text.contains(needle))
        {
            return InterfaceKind::Bridge;
        }
        if matches!(self.if_type, IF_TYPE_TUNNEL | IF_TYPE_PPP)
            || [
                "tunnel",
                "vpn",
                "wan miniport",
                "teredo",
                "ip-https",
                "6to4",
                "pppoe",
                "ppp",
                "l2tp",
                "ikev2",
                "sstp",
                "wireguard",
                "openvpn",
                "tap-windows",
            ]
            .iter()
            .any(|needle| text.contains(needle))
        {
            return InterfaceKind::Tun;
        }
        if self.if_type == IF_TYPE_ETHERNET_CSMACD || text.contains("802.3") {
            return InterfaceKind::Ethernet;
        }
        InterfaceKind::Unknown("unknown".to_string())
    }
}

fn fetch_adapters(flags: u32) -> Result<Vec<AdapterInfo>> {
    let mut size: u32 = 16 * 1024;
    for _ in 0..8 {
        let words = (size as usize).div_ceil(8).max(1);
        let mut buffer: Vec<u64> = vec![0; words];
        let mut length = (words * 8) as u32;
        let code = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut length,
            )
        };
        if code == ERROR_SUCCESS {
            let head = buffer.as_ptr() as *const IpAdapterAddresses;
            return Ok(unsafe { parse_adapters(head) });
        }
        if code == ERROR_BUFFER_OVERFLOW || code == ERROR_INSUFFICIENT_BUFFER {
            let next = length.max(size.saturating_mul(2));
            if next as usize > 8 * 1024 * 1024 {
                return Err(NetError::new("GetAdaptersAddresses buffer exceeded 8 MiB"));
            }
            size = next;
            continue;
        }
        if code == ERROR_NO_DATA {
            return Ok(Vec::new());
        }
        return Err(win_error("GetAdaptersAddresses", code));
    }
    Err(NetError::new(
        "GetAdaptersAddresses buffer size did not converge",
    ))
}

unsafe fn parse_adapters(mut current: *const IpAdapterAddresses) -> Vec<AdapterInfo> {
    let mut adapters = Vec::new();
    while !current.is_null() && adapters.len() < 1024 {
        let adapter = unsafe { &*current };
        let friendly_name = wide_ptr_to_string(adapter.friendly_name);
        let description = wide_ptr_to_string(adapter.description);
        let dns_suffix = wide_ptr_to_string(adapter.dns_suffix);

        let mut addresses = Vec::new();
        let mut unicast = adapter.first_unicast_address;
        let mut unicast_count = 0usize;
        while !unicast.is_null() && unicast_count < 4096 {
            let entry = unsafe { &*unicast };
            if let Some(address) = ip_from_socket_address(&entry.address)
                && let Ok(cidr) = Cidr::new(address, entry.on_link_prefix_length)
                && !addresses.contains(&(cidr.address, cidr.prefix))
            {
                addresses.push((cidr.address, cidr.prefix));
            }
            unicast = entry.next;
            unicast_count += 1;
        }

        let mut dns_servers = Vec::new();
        let mut dns = adapter.first_dns_server_address;
        let mut dns_count = 0usize;
        while !dns.is_null() && dns_count < 4096 {
            let entry = unsafe { &*dns };
            if let Some(address) = ip_from_socket_address(&entry.address)
                && !dns_servers.contains(&address)
            {
                dns_servers.push(address);
            }
            dns = entry.next;
            dns_count += 1;
        }

        let mut physical_address = [0u8; 8];
        let length = (adapter.physical_address_length as usize).min(physical_address.len());
        physical_address[..length].copy_from_slice(&adapter.physical_address[..length]);

        adapters.push(AdapterInfo {
            friendly_name,
            description,
            if_index: adapter.if_index,
            ipv6_if_index: adapter.ipv6_if_index,
            if_type: adapter.if_type,
            oper_status: adapter.oper_status,
            mtu: adapter.mtu,
            transmit_link_speed: adapter.transmit_link_speed,
            receive_link_speed: adapter.receive_link_speed,
            physical_address,
            physical_address_length: adapter.physical_address_length,
            luid: adapter.luid,
            addresses,
            dns_servers,
            dns_suffix,
        });
        current = adapter.next;
    }
    adapters
}

fn state_for(oper_status: u32) -> &'static str {
    match oper_status {
        IF_OPER_STATUS_UP => "up",
        2 => "down",
        3 => "testing",
        4 => "unknown",
        5 => "dormant",
        6 => "down",
        7 => "down",
        _ => "unknown",
    }
}

pub(crate) fn collect_interfaces() -> Result<Vec<Interface>> {
    let adapters = fetch_adapters(GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST)?;
    let mut interfaces = Vec::with_capacity(adapters.len());
    for adapter in &adapters {
        let loopback = adapter.is_loopback();
        let state = state_for(adapter.oper_status).to_string();
        let mut flags = Vec::new();
        if adapter.oper_status == IF_OPER_STATUS_UP {
            flags.push("UP".to_string());
        }
        if loopback {
            flags.push("LOOPBACK".to_string());
        }
        let mac = format_mac(
            &adapter.physical_address[..adapter.physical_address_length.min(8) as usize],
        );
        let mtu = (adapter.mtu > 0 && adapter.mtu != u32::MAX).then_some(adapter.mtu as u64);
        let speed_bits = if adapter.transmit_link_speed > 0 {
            adapter.transmit_link_speed
        } else {
            adapter.receive_link_speed
        };
        let speed_mbps = (!loopback && speed_bits >= 1_000_000).then_some(speed_bits / 1_000_000);
        let addresses = adapter
            .addresses
            .iter()
            .filter_map(|(address, prefix)| Cidr::new(*address, *prefix).ok())
            .collect();
        interfaces.push(Interface {
            name: adapter.name(),
            index: Some(adapter.if_index),
            kind: adapter.kind(),
            state,
            mac,
            mtu,
            addresses,
            flags,
            speed_mbps,
        });
    }
    interfaces.sort_by(|left, right| {
        left.index
            .cmp(&right.index)
            .then_with(|| left.name.cmp(&right.name))
    });
    Ok(interfaces)
}

pub(crate) fn interface_names() -> HashMap<u32, String> {
    let mut names = HashMap::new();
    let Ok(adapters) = fetch_adapters(
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | 0x0008, // skip DNS servers
    ) else {
        return names;
    };
    for adapter in adapters {
        let name = adapter.name();
        names.insert(adapter.if_index, name.clone());
        if adapter.ipv6_if_index != 0 {
            names.entry(adapter.ipv6_if_index).or_insert(name);
        }
    }
    names
}

/// LUIDs of the adapters visible through `GetAdaptersAddresses` (excluding the
/// loopback pseudo-interface), matching the set `Get-NetAdapter` exposes.
pub(crate) fn visible_adapter_luids() -> std::collections::HashSet<u64> {
    let mut luids = std::collections::HashSet::new();
    let Ok(adapters) = fetch_adapters(GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | 0x0008)
    else {
        return luids;
    };
    for adapter in adapters {
        if adapter.is_loopback() {
            continue;
        }
        luids.insert(adapter.luid);
    }
    luids
}

pub(crate) fn collect_dns() -> Result<DnsConfig> {
    let adapters = fetch_adapters(GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST)?;
    let mut config = DnsConfig::default();
    for adapter in &adapters {
        if adapter.is_loopback() {
            continue;
        }
        for server in &adapter.dns_servers {
            if !config.resolvers.contains(server) {
                config.resolvers.push(*server);
            }
        }
    }
    for suffix in read_global_search_list() {
        push_suffix(&mut config.search, &suffix);
    }
    for adapter in &adapters {
        if adapter.is_loopback() {
            continue;
        }
        push_suffix(&mut config.search, &adapter.dns_suffix);
    }
    Ok(config)
}

fn push_suffix(values: &mut Vec<String>, raw: &str) {
    let value = raw.trim().trim_matches('.');
    if value.is_empty() {
        return;
    }
    if values
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(value))
    {
        return;
    }
    values.push(value.to_string());
}

fn read_global_search_list() -> Vec<String> {
    let sub_key = wide_null(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters");
    let value_name = wide_null("SearchList");
    let mut key: Handle = ptr::null_mut();
    let status =
        unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_key.as_ptr(), 0, KEY_READ, &mut key) };
    if status != 0 {
        return Vec::new();
    }
    let mut kind: u32 = 0;
    let mut size: u32 = 0;
    let mut status = unsafe {
        RegQueryValueExW(
            key,
            value_name.as_ptr(),
            ptr::null_mut(),
            &mut kind,
            ptr::null_mut(),
            &mut size,
        )
    };
    if status != 0 || size == 0 || size > 64 * 1024 {
        unsafe { RegCloseKey(key) };
        return Vec::new();
    }
    let mut buffer = vec![0u8; size as usize];
    status = unsafe {
        RegQueryValueExW(
            key,
            value_name.as_ptr(),
            ptr::null_mut(),
            &mut kind,
            buffer.as_mut_ptr(),
            &mut size,
        )
    };
    unsafe { RegCloseKey(key) };
    if status != 0 {
        return Vec::new();
    }
    let used = (size as usize).min(buffer.len());
    let units = (0..used / 2)
        .map(|index| u16::from_le_bytes([buffer[index * 2], buffer[index * 2 + 1]]))
        .collect::<Vec<_>>();
    let mut suffixes = Vec::new();
    match kind {
        REG_SZ | REG_EXPAND_SZ => {
            let text = wide_array_to_string(&units);
            for part in text.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    suffixes.push(trimmed.to_string());
                }
            }
        }
        REG_MULTI_SZ => {
            for chunk in units.split(|value| *value == 0) {
                if chunk.is_empty() {
                    continue;
                }
                let text = String::from_utf16_lossy(chunk);
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    suffixes.push(trimmed.to_string());
                }
            }
        }
        _ => {}
    }
    suffixes
}

#[cfg(test)]
mod tests {
    use super::super::SockaddrInet;
    use super::*;

    #[test]
    fn ip_adapter_addresses_layout_matches_windows_sdk_x64() {
        if cfg!(target_pointer_width = "64") {
            assert_eq!(std::mem::size_of::<IpAdapterAddresses>(), 448);
            assert_eq!(
                std::mem::offset_of!(IpAdapterAddresses, first_dns_server_address),
                48
            );
            assert_eq!(std::mem::offset_of!(IpAdapterAddresses, dns_suffix), 56);
            assert_eq!(std::mem::offset_of!(IpAdapterAddresses, friendly_name), 72);
            assert_eq!(std::mem::offset_of!(IpAdapterAddresses, mtu), 96);
            assert_eq!(
                std::mem::offset_of!(IpAdapterAddresses, transmit_link_speed),
                184
            );
            assert_eq!(std::mem::offset_of!(IpAdapterAddresses, luid), 224);
        }
        assert_eq!(std::mem::size_of::<IpAdapterUnicastAddress>(), 64);
        assert_eq!(std::mem::size_of::<SockaddrInet>(), 28);
    }
}
