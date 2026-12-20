// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{align_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ptr;

use crate::address::IpVersion;
use crate::error::{NetError, Result};
use crate::model::{SocketEntry, SocketState, Transport};

use super::{
    AF_INET, AF_INET6, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA, ERROR_SUCCESS, Handle,
    unspecified_endpoint, wide_array_to_string, win_error,
};

const ERROR_MORE_DATA: u32 = 234;
const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
const UDP_TABLE_OWNER_PID: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcpRowOwnerPid {
    state: u32,
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
    owning_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcp6RowOwnerPid {
    local_addr: [u8; 16],
    local_scope_id: u32,
    local_port: u32,
    remote_addr: [u8; 16],
    remote_scope_id: u32,
    remote_port: u32,
    state: u32,
    owning_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibUdpRowOwnerPid {
    local_addr: u32,
    local_port: u32,
    owning_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibUdp6RowOwnerPid {
    local_addr: [u8; 16],
    local_scope_id: u32,
    local_port: u32,
    owning_pid: u32,
}

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetExtendedTcpTable(
        table: *mut c_void,
        size: *mut u32,
        order: i32,
        af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
    fn GetExtendedUdpTable(
        table: *mut c_void,
        size: *mut u32,
        order: i32,
        af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
    fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
    fn CloseHandle(handle: Handle) -> i32;
}

struct HandleGuard(Handle);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn fetch_table(
    query: unsafe extern "system" fn(*mut c_void, *mut u32, i32, u32, u32, u32) -> u32,
    af: u32,
    class: u32,
    name: &str,
) -> Result<Vec<u64>> {
    let mut size: u32 = 0;
    let code = unsafe { query(ptr::null_mut(), &mut size, 0, af, class, 0) };
    if code == ERROR_NO_DATA {
        return Ok(Vec::new());
    }
    if code != ERROR_SUCCESS && code != ERROR_INSUFFICIENT_BUFFER && code != ERROR_MORE_DATA {
        return Err(win_error(name, code));
    }
    let mut size = size.max(4);
    for _ in 0..4 {
        let words = (size as usize).div_ceil(8).max(1);
        let mut buffer = vec![0u64; words];
        let mut length = (words * 8) as u32;
        let code = unsafe { query(buffer.as_mut_ptr().cast(), &mut length, 0, af, class, 0) };
        if code == ERROR_SUCCESS {
            return Ok(buffer);
        }
        if code == ERROR_INSUFFICIENT_BUFFER {
            size = length.max(size);
            continue;
        }
        if code == ERROR_NO_DATA {
            return Ok(Vec::new());
        }
        return Err(win_error(name, code));
    }
    Err(NetError::new(format!(
        "{name} buffer size did not converge"
    )))
}

unsafe fn table_rows<'a, T: Copy>(buffer: &'a [u64], name: &str) -> Result<&'a [T]> {
    let bytes = buffer.len() * 8;
    if bytes < 4 {
        return Ok(&[]);
    }
    let pointer = buffer.as_ptr() as *const u8;
    let reported = unsafe { std::ptr::read_unaligned(pointer as *const u32) } as usize;
    let offset = (4usize + align_of::<T>() - 1) & !(align_of::<T>() - 1);
    let available = (bytes - offset) / size_of::<T>();
    let count = reported.min(available).min(200_000);
    if count == 0 {
        return Ok(&[]);
    }
    if count < reported {
        return Err(NetError::new(format!("{name} table is truncated")));
    }
    Ok(unsafe { std::slice::from_raw_parts(pointer.add(offset) as *const T, count) })
}

fn ipv4_from_mib(value: u32) -> Ipv4Addr {
    Ipv4Addr::from(value.to_le_bytes())
}

fn port_from_mib(value: u32) -> u16 {
    u16::from_be((value & 0xffff) as u16)
}

fn state_from_mib(state: u32) -> SocketState {
    match state {
        1 => SocketState::Closed,
        2 => SocketState::Listen,
        3 => SocketState::SynSent,
        4 => SocketState::SynRecv,
        5 => SocketState::Established,
        6 => SocketState::FinWait1,
        7 => SocketState::FinWait2,
        8 => SocketState::CloseWait,
        9 => SocketState::Closing,
        10 => SocketState::LastAck,
        11 => SocketState::Unknown(0x0c),
        _ => SocketState::Unknown(0xff),
    }
}

fn process_fields(
    pid: u32,
    include_processes: bool,
    processes: &HashMap<u32, String>,
) -> (Option<u32>, Option<String>) {
    if !include_processes || pid == 0 {
        return (None, None);
    }
    (Some(pid), processes.get(&pid).cloned())
}

fn strip_exe_suffix(name: &str) -> String {
    if name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".exe") {
        name[..name.len() - 4].to_string()
    } else {
        name.to_string()
    }
}

fn process_names() -> HashMap<u32, String> {
    let mut names = HashMap::new();
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
        return names;
    }
    let guard = HandleGuard(snapshot);
    let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
    entry.dw_size = size_of::<ProcessEntry32W>() as u32;
    let mut ok = unsafe { Process32FirstW(guard.0, &mut entry) } != 0;
    while ok {
        let raw = wide_array_to_string(&entry.sz_exe_file);
        let name = strip_exe_suffix(&raw);
        if !name.is_empty() {
            names.entry(entry.th32_process_id).or_insert(name);
        }
        entry.dw_size = size_of::<ProcessEntry32W>() as u32;
        ok = unsafe { Process32NextW(guard.0, &mut entry) } != 0;
    }
    names
}

pub(crate) fn collect_sockets(include_processes: bool) -> Result<Vec<SocketEntry>> {
    let processes = if include_processes {
        process_names()
    } else {
        HashMap::new()
    };
    let mut sockets = Vec::new();

    let tcp4 = fetch_table(
        GetExtendedTcpTable,
        AF_INET as u32,
        TCP_TABLE_OWNER_PID_ALL,
        "GetExtendedTcpTable",
    )?;
    for row in unsafe { table_rows::<MibTcpRowOwnerPid>(&tcp4, "GetExtendedTcpTable")? } {
        let local = SocketAddr::new(
            IpAddr::V4(ipv4_from_mib(row.local_addr)),
            port_from_mib(row.local_port),
        );
        let remote = SocketAddr::new(
            IpAddr::V4(ipv4_from_mib(row.remote_addr)),
            port_from_mib(row.remote_port),
        );
        let state = state_from_mib(row.state);
        let (pid, process) = process_fields(row.owning_pid, include_processes, &processes);
        sockets.push(SocketEntry {
            transport: Transport::Tcp,
            family: IpVersion::V4,
            local,
            remote,
            state,
            uid: None,
            inode: None,
            pid,
            process,
            listening: state == SocketState::Listen,
        });
    }

    let tcp6 = fetch_table(
        GetExtendedTcpTable,
        AF_INET6 as u32,
        TCP_TABLE_OWNER_PID_ALL,
        "GetExtendedTcpTable",
    )?;
    for row in unsafe { table_rows::<MibTcp6RowOwnerPid>(&tcp6, "GetExtendedTcpTable")? } {
        let local = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from(row.local_addr)),
            port_from_mib(row.local_port),
        );
        let remote = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from(row.remote_addr)),
            port_from_mib(row.remote_port),
        );
        let state = state_from_mib(row.state);
        let (pid, process) = process_fields(row.owning_pid, include_processes, &processes);
        sockets.push(SocketEntry {
            transport: Transport::Tcp,
            family: IpVersion::V6,
            local,
            remote,
            state,
            uid: None,
            inode: None,
            pid,
            process,
            listening: state == SocketState::Listen,
        });
    }

    let udp4 = fetch_table(
        GetExtendedUdpTable,
        AF_INET as u32,
        UDP_TABLE_OWNER_PID,
        "GetExtendedUdpTable",
    )?;
    for row in unsafe { table_rows::<MibUdpRowOwnerPid>(&udp4, "GetExtendedUdpTable")? } {
        let local = SocketAddr::new(
            IpAddr::V4(ipv4_from_mib(row.local_addr)),
            port_from_mib(row.local_port),
        );
        let (pid, process) = process_fields(row.owning_pid, include_processes, &processes);
        sockets.push(SocketEntry {
            transport: Transport::Udp,
            family: IpVersion::V4,
            local,
            remote: unspecified_endpoint(local.ip(), 0),
            state: SocketState::Closed,
            uid: None,
            inode: None,
            pid,
            process,
            listening: local.port() != 0,
        });
    }

    let udp6 = fetch_table(
        GetExtendedUdpTable,
        AF_INET6 as u32,
        UDP_TABLE_OWNER_PID,
        "GetExtendedUdpTable",
    )?;
    for row in unsafe { table_rows::<MibUdp6RowOwnerPid>(&udp6, "GetExtendedUdpTable")? } {
        let local = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from(row.local_addr)),
            port_from_mib(row.local_port),
        );
        let (pid, process) = process_fields(row.owning_pid, include_processes, &processes);
        sockets.push(SocketEntry {
            transport: Transport::Udp,
            family: IpVersion::V6,
            local,
            remote: unspecified_endpoint(local.ip(), 0),
            state: SocketState::Closed,
            uid: None,
            inode: None,
            pid,
            process,
            listening: local.port() != 0,
        });
    }

    sockets.sort_by(|left, right| {
        left.transport
            .as_str()
            .cmp(right.transport.as_str())
            .then_with(|| left.family.as_str().cmp(right.family.as_str()))
            .then_with(|| left.local.to_string().cmp(&right.local.to_string()))
            .then_with(|| left.remote.to_string().cmp(&right.remote.to_string()))
            .then_with(|| left.pid.cmp(&right.pid))
    });
    Ok(sockets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_structs_match_windows_sdk_x64() {
        assert_eq!(size_of::<MibTcpRowOwnerPid>(), 24);
        assert_eq!(size_of::<MibTcp6RowOwnerPid>(), 56);
        assert_eq!(size_of::<MibUdpRowOwnerPid>(), 12);
        assert_eq!(size_of::<MibUdp6RowOwnerPid>(), 28);
        assert_eq!(align_of::<MibTcpRowOwnerPid>(), 4);
        if cfg!(target_pointer_width = "64") {
            assert_eq!(size_of::<ProcessEntry32W>(), 568);
            assert_eq!(std::mem::offset_of!(ProcessEntry32W, th32_process_id), 8);
            assert_eq!(std::mem::offset_of!(ProcessEntry32W, sz_exe_file), 44);
        }
    }
}
