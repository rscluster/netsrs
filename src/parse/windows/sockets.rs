// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::address::IpVersion;
use crate::error::Result;
use crate::model::{SocketEntry, SocketState, Transport};

use super::json::Json;
use super::{items_of, parse_document, parse_ip, text_field};

/// Parses the combined JSON emitted by the Windows sockets collector.
pub fn parse_sockets(text: &str) -> Result<Vec<SocketEntry>> {
    let root = parse_document(text)?;
    let processes = parse_processes(&root);
    let mut sockets = Vec::new();

    for item in items_of(&root, "tcp") {
        let Some(local) = endpoint(item, "local", "lport") else {
            continue;
        };
        let remote = endpoint_from(item, "remote", "rport")
            .unwrap_or_else(|| unspecified_endpoint(local.ip(), 0));
        let state = text_field(item, "state")
            .map(|value| parse_state(&value))
            .unwrap_or(SocketState::Unknown(0xff));
        let listening = state == SocketState::Listen;
        let pid = item.get("pid").and_then(Json::as_u32);
        let (pid, process) = process_fields(pid, &processes);
        sockets.push(SocketEntry {
            transport: Transport::Tcp,
            family: IpVersion::of(local.ip()),
            local,
            remote,
            state,
            uid: None,
            inode: None,
            pid,
            process,
            listening,
        });
    }

    for item in items_of(&root, "udp") {
        let Some(local) = endpoint(item, "local", "lport") else {
            continue;
        };
        let pid = item.get("pid").and_then(Json::as_u32);
        let (pid, process) = process_fields(pid, &processes);
        sockets.push(SocketEntry {
            transport: Transport::Udp,
            family: IpVersion::of(local.ip()),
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

fn parse_processes(root: &Json) -> Option<HashMap<u32, String>> {
    let key = root.get("processes")?;
    if matches!(key, Json::Null) {
        return None;
    }
    let mut map = HashMap::new();
    for item in key.items() {
        let Some(id) = item.get("id").and_then(Json::as_u32) else {
            continue;
        };
        let name = text_field(item, "name").unwrap_or_default();
        if !name.is_empty() {
            map.entry(id).or_insert(name);
        }
    }
    Some(map)
}

fn process_fields(
    pid: Option<u32>,
    processes: &Option<HashMap<u32, String>>,
) -> (Option<u32>, Option<String>) {
    let Some(processes) = processes else {
        return (None, None);
    };
    let Some(pid) = pid.filter(|value| *value != 0) else {
        return (None, None);
    };
    (Some(pid), processes.get(&pid).cloned())
}

fn endpoint(item: &Json, address_key: &str, port_key: &str) -> Option<SocketAddr> {
    endpoint_from(item, address_key, port_key)
}

fn endpoint_from(item: &Json, address_key: &str, port_key: &str) -> Option<SocketAddr> {
    let ip = item
        .get(address_key)
        .and_then(Json::as_str)
        .and_then(parse_ip)?;
    let port = item
        .get(port_key)
        .and_then(Json::as_u64)
        .and_then(|value| u16::try_from(value).ok())?;
    Some(SocketAddr::new(ip, port))
}

fn unspecified_endpoint(ip: IpAddr, port: u16) -> SocketAddr {
    match ip {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
    }
}

/// Maps Windows `Get-NetTCPConnection` state names to the shared model.
pub fn parse_state(value: &str) -> SocketState {
    let normalized = value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    match normalized.as_str() {
        "established" => SocketState::Established,
        "synsent" => SocketState::SynSent,
        "synreceived" => SocketState::SynRecv,
        "finwait1" => SocketState::FinWait1,
        "finwait2" => SocketState::FinWait2,
        "timewait" => SocketState::TimeWait,
        "closed" | "close" | "bound" => SocketState::Closed,
        "closewait" => SocketState::CloseWait,
        "lastack" => SocketState::LastAck,
        "listen" => SocketState::Listen,
        "closing" => SocketState::Closing,
        "deletetcb" => SocketState::Unknown(0x0c),
        _ => SocketState::Unknown(0xff),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
        "tcp": [
            {"state":"Listen","rport":0,"lport":445,"local":"::","remote":"::","pid":4},
            {"state":"Listen","rport":0,"lport":135,"local":"0.0.0.0","remote":"0.0.0.0","pid":424},
            {"state":"Established","rport":443,"lport":65072,"local":"192.168.122.7","remote":"4.150.223.113","pid":1244},
            {"state":"TimeWait","rport":54985,"lport":28894,"local":"127.0.0.1","remote":"127.0.0.1","pid":0},
            {"state":"Bound","rport":0,"lport":59030,"local":"0.0.0.0","remote":"0.0.0.0","pid":4784}
        ],
        "udp": [
            {"lport":64549,"local":"fe80::5cb4:d36d:230c:27f7%10","pid":4028},
            {"lport":5353,"local":"0.0.0.0","pid":2040}
        ],
        "processes": [
            {"id":4,"name":"System"},
            {"id":424,"name":"svchost"},
            {"id":1244,"name":"msedge"}
        ]
    }"#;

    #[test]
    fn parses_tcp_udp_and_process_names() {
        let sockets = parse_sockets(SAMPLE).expect("parse");
        assert_eq!(sockets.len(), 7);
        let listen = sockets
            .iter()
            .find(|socket| socket.transport == Transport::Tcp && socket.local.port() == 445)
            .expect("listen");
        assert!(listen.listening);
        assert_eq!(listen.state, SocketState::Listen);
        assert_eq!(listen.family, IpVersion::V6);
        assert_eq!(listen.pid, Some(4));
        assert_eq!(listen.process.as_deref(), Some("System"));

        let established = sockets
            .iter()
            .find(|socket| socket.transport == Transport::Tcp && socket.local.port() == 65072)
            .expect("established");
        assert!(!established.listening);
        assert_eq!(established.state, SocketState::Established);
        assert_eq!(established.process.as_deref(), Some("msedge"));

        let bound = sockets
            .iter()
            .find(|socket| socket.transport == Transport::Tcp && socket.local.port() == 59030)
            .expect("bound");
        assert!(!bound.listening);
        assert_eq!(bound.state, SocketState::Closed);
        assert_eq!(bound.process, None);

        let udp = sockets
            .iter()
            .find(|socket| socket.transport == Transport::Udp && socket.local.port() == 64549)
            .expect("udp");
        assert!(udp.listening);
        assert_eq!(udp.family, IpVersion::V6);
        assert_eq!(udp.remote.port(), 0);
        assert_eq!(udp.local.ip().to_string(), "fe80::5cb4:d36d:230c:27f7");
        assert_eq!(udp.process, None);
    }

    #[test]
    fn omits_process_fields_without_process_table() {
        let sockets = parse_sockets(
            r#"{"tcp":[{"state":"Listen","lport":22,"local":"0.0.0.0","remote":"0.0.0.0","pid":100}],"udp":[]}"#,
        )
        .expect("parse");
        assert_eq!(sockets.len(), 1);
        assert_eq!(sockets[0].pid, None);
        assert_eq!(sockets[0].process, None);
        assert_eq!(parse_state("SynReceived"), SocketState::SynRecv);
        assert_eq!(parse_state("DeleteTcb"), SocketState::Unknown(0x0c));
        assert_eq!(parse_state("Weird"), SocketState::Unknown(0xff));
    }
}
