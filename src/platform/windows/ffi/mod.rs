// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

//! Native Windows FFI bindings.
//!
//! Every `unsafe` block of the crate lives under this module. Submodules wrap
//! the Win32 APIs and return the shared models, so the collectors in
//! `platform::windows` remain safe code.

#![allow(unsafe_code)]

pub(crate) mod adapters;
pub(crate) mod firewall;
pub(crate) mod routing;
pub(crate) mod sockets;
pub(crate) mod traffic;
pub(crate) mod wireless;

use std::ffi::{OsString, c_void};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::ffi::OsStringExt;

use crate::error::NetError;

pub(crate) type Handle = *mut c_void;
pub(crate) type Hresult = i32;

pub(crate) const AF_UNSPEC: u16 = 0;
pub(crate) const AF_INET: u16 = 2;
pub(crate) const AF_INET6: u16 = 23;

pub(crate) const ERROR_SUCCESS: u32 = 0;
pub(crate) const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
pub(crate) const ERROR_NO_DATA: u32 = 232;
pub(crate) const ERROR_BUFFER_OVERFLOW: u32 = 111;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub(crate) const fn zero() -> Self {
        Self {
            data1: 0,
            data2: 0,
            data3: 0,
            data4: [0; 8],
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct SockaddrIn {
    pub family: u16,
    pub port: u16,
    pub addr: [u8; 4],
    pub zero: [u8; 8],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct SockaddrIn6 {
    pub family: u16,
    pub port: u16,
    pub flowinfo: u32,
    pub addr: [u8; 16],
    pub scope_id: u32,
}

#[repr(C)]
pub(crate) union SockaddrInet {
    pub family: u16,
    pub ipv4: SockaddrIn,
    pub ipv6: SockaddrIn6,
}

impl Clone for SockaddrInet {
    fn clone(&self) -> Self {
        *self
    }
}

impl Copy for SockaddrInet {}

impl Default for SockaddrInet {
    fn default() -> Self {
        Self {
            ipv6: SockaddrIn6 {
                family: 0,
                port: 0,
                flowinfo: 0,
                addr: [0; 16],
                scope_id: 0,
            },
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct SocketAddress {
    pub sockaddr: *const c_void,
    pub sockaddr_length: i32,
}

pub(crate) fn ip_from_sockaddr_inet(storage: &SockaddrInet) -> Option<IpAddr> {
    let family = unsafe { storage.family };
    match family {
        AF_INET => {
            let address = unsafe { storage.ipv4 };
            Some(IpAddr::V4(Ipv4Addr::from(address.addr)))
        }
        AF_INET6 => {
            let address = unsafe { storage.ipv6 };
            Some(IpAddr::V6(Ipv6Addr::from(address.addr)))
        }
        _ => None,
    }
}

pub(crate) fn ip_from_socket_address(address: &SocketAddress) -> Option<IpAddr> {
    if address.sockaddr.is_null() || address.sockaddr_length < 2 {
        return None;
    }
    let family = unsafe { *(address.sockaddr as *const u16) };
    match family {
        AF_INET if address.sockaddr_length >= std::mem::size_of::<SockaddrIn>() as i32 => {
            let raw = unsafe { std::ptr::read_unaligned(address.sockaddr as *const SockaddrIn) };
            Some(IpAddr::V4(Ipv4Addr::from(raw.addr)))
        }
        AF_INET6 if address.sockaddr_length >= std::mem::size_of::<SockaddrIn6>() as i32 => {
            let raw = unsafe { std::ptr::read_unaligned(address.sockaddr as *const SockaddrIn6) };
            Some(IpAddr::V6(Ipv6Addr::from(raw.addr)))
        }
        _ => None,
    }
}

pub(crate) fn wide_array_to_string(chars: &[u16]) -> String {
    let length = chars
        .iter()
        .position(|value| *value == 0)
        .unwrap_or(chars.len());
    OsString::from_wide(&chars[..length])
        .to_string_lossy()
        .into_owned()
}

pub(crate) fn wide_ptr_to_string(pointer: *const u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut length = 0usize;
    unsafe {
        while length < 32_768 && *pointer.add(length) != 0 {
            length += 1;
        }
        let slice = std::slice::from_raw_parts(pointer, length);
        OsString::from_wide(slice).to_string_lossy().into_owned()
    }
}

pub(crate) fn wide_null(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn format_mac(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 6 {
        return None;
    }
    let mac = &bytes[..6];
    if mac.iter().all(|byte| *byte == 0) {
        return None;
    }
    Some(
        mac.iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

pub(crate) fn is_broadcast_mac(mac: &str) -> bool {
    mac == "ff:ff:ff:ff:ff:ff"
}

pub(crate) fn unspecified_endpoint(ip: IpAddr, port: u16) -> SocketAddr {
    match ip {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
    }
}

pub(crate) fn win_error(api: &str, code: u32) -> NetError {
    NetError::new(format!("{api} failed (error {code})"))
}

pub(crate) fn hresult_error(api: &str, code: Hresult) -> NetError {
    NetError::new(format!("{api} failed (HRESULT 0x{:08X})", code as u32))
}
