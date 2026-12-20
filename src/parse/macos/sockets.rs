// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::address::IpVersion;
use crate::model::{SocketEntry, SocketState, Transport};

use super::strip_zone;

/// Parses the combined `netstat -anv -p tcp` and `netstat -anv -p udp` output.
///
/// Each row is classified by its protocol token (`tcp4`, `tcp6`, `udp4`,
/// `udp6`, `udp46`). The `process:pid` column is parsed when present (process
/// names may contain spaces); rows without it keep `pid` and `process` as
/// `None`. Long scoped IPv6 endpoints truncated by `netstat`'s fixed-width
/// columns cannot be parsed and are skipped.
pub fn parse_sockets(text: &str) -> Vec<SocketEntry> {
    let mut sockets = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("Proto") || line.starts_with("Active") {
            continue;
        }
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        if tokens.len() < 5 {
            continue;
        }
        let Some((transport, proto_family)) = parse_proto(tokens[0]) else {
            continue;
        };
        let Some(local) = parse_endpoint(tokens[3], proto_family) else {
            continue;
        };
        let Some(remote) = parse_endpoint(tokens[4], proto_family) else {
            continue;
        };
        let family = IpVersion::of(local.ip());
        let (state, listening) = match transport {
            Transport::Tcp => {
                let state = tokens
                    .get(5)
                    .map(|value| parse_state(value))
                    .unwrap_or(SocketState::Unknown(0xff));
                (state, state == SocketState::Listen)
            }
            Transport::Udp => {
                let listening =
                    remote.port() == 0 && remote.ip().is_unspecified() && local.port() != 0;
                (SocketState::Closed, listening)
            }
        };
        let process_start = match transport {
            Transport::Tcp => 10,
            Transport::Udp => 9,
        };
        let (pid, process) = parse_process(&tokens, process_start)
            .map(|(pid, name)| (Some(pid), Some(name)))
            .unwrap_or((None, None));
        sockets.push(SocketEntry {
            transport,
            family,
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
    sockets.sort_by(|left, right| {
        left.transport
            .as_str()
            .cmp(right.transport.as_str())
            .then_with(|| left.family.as_str().cmp(right.family.as_str()))
            .then_with(|| left.local.to_string().cmp(&right.local.to_string()))
            .then_with(|| left.remote.to_string().cmp(&right.remote.to_string()))
            .then_with(|| left.pid.cmp(&right.pid))
    });
    sockets
}

fn parse_proto(token: &str) -> Option<(Transport, IpVersion)> {
    let lower = token.to_ascii_lowercase();
    let transport = if lower.starts_with("tcp") {
        Transport::Tcp
    } else if lower.starts_with("udp") {
        Transport::Udp
    } else {
        return None;
    };
    let family = if lower.contains('6') {
        IpVersion::V6
    } else {
        IpVersion::V4
    };
    Some((transport, family))
}

fn parse_endpoint(token: &str, family: IpVersion) -> Option<SocketAddr> {
    if token == "*.*" {
        return Some(unspecified_endpoint(family, 0));
    }
    let (host, port_text) = token.rsplit_once('.')?;
    let port = port_text.parse::<u16>().ok()?;
    if host == "*" {
        return Some(unspecified_endpoint(family, port));
    }
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let ip = strip_zone(host).parse::<IpAddr>().ok()?;
    Some(SocketAddr::new(ip, port))
}

fn unspecified_endpoint(family: IpVersion, port: u16) -> SocketAddr {
    match family {
        IpVersion::V4 => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
        IpVersion::V6 => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
    }
}

fn parse_process(tokens: &[&str], start: usize) -> Option<(u32, String)> {
    for index in start..tokens.len() {
        let Some((name_tail, pid_text)) = tokens[index].rsplit_once(':') else {
            continue;
        };
        if pid_text.is_empty() || !pid_text.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = pid_text.parse::<u32>() else {
            continue;
        };
        let mut parts = tokens.get(start..index)?.to_vec();
        if !name_tail.is_empty() {
            parts.push(name_tail);
        }
        return Some((pid, parts.join(" ")));
    }
    None
}

/// Maps macOS `netstat` TCP state names to the shared model.
pub fn parse_state(value: &str) -> SocketState {
    let normalized = value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase();
    match normalized.as_str() {
        "ESTABLISHED" => SocketState::Established,
        "SYNSENT" => SocketState::SynSent,
        "SYNRECEIVED" | "SYNRCVD" | "SYNRECV" => SocketState::SynRecv,
        "FINWAIT1" => SocketState::FinWait1,
        "FINWAIT2" => SocketState::FinWait2,
        "TIMEWAIT" => SocketState::TimeWait,
        "CLOSED" | "CLOSE" => SocketState::Closed,
        "CLOSEWAIT" => SocketState::CloseWait,
        "LASTACK" => SocketState::LastAck,
        "LISTEN" => SocketState::Listen,
        "CLOSING" => SocketState::Closing,
        _ => SocketState::Unknown(0xff),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "Active Internet connections (including servers)\n\
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs\n\
tcp4       0      0  192.168.0.98.49845     3.173.21.63.443        ESTABLISHED        10820       150898  131072  131072         opencode:1225   00102 00000008 000000000000f011 00000081 04000900      2      0 000000\n\
tcp4       0      0  192.168.0.98.56658     140.82.113.26.443      ESTABLISHED         8270         6491  131072  132432 Brave Browser He:809    00102 00000008 000000000000efa7 00000080 04000900      2      0 000000\n\
tcp6       0      0  fe80::10f5:3f10:.49152 fe80::1c94:cd14:.54279 ESTABLISHED       181258      4318925  131072  131072         rapportd:565    00102 00000004 000000000000e02c 00080083 01000800      2      0 000000\n\
tcp6       0      0  *.49152                *.*                    LISTEN                 0            0  131072  131072         rapportd:565    00100 00000006 0000000000000c44 00000001 00000800      1      0 000000\n\
tcp4       0      0  *.5000                 *.*                    LISTEN                 0            0  131072  131072    ControlCenter:651    00100 00000006 0000000000000b85 00000001 00000800      1      0 000000\n\
tcp4       0      0  127.0.0.1.8021         *.*                    LISTEN                 0            0  131072  131072          launchd:1      00180 00000006 0000000000000022 00000000 00000800      1      0 000000\n\
udp4       0      0  192.168.0.98.56754     64.233.167.84.443                         12692         6408 1048576   29040 Brave Browser He:809    00102 00000000 000000000000f197 00000000 04200900      1      0 000002\n\
udp6       0      0  *.3722                 *.*                                           0           68  786896    9216         rapportd:565    00100 00010200 000000000000e02d 00000001 00000800      1      0 000002\n\
udp46      0      0  *.58112                *.*                                           0            0  786896    9216      replicatord:616    00100 00000204 0000000000000d91 00000000 00080800      1      0 000000\n\
udp4       0      0  *.*                    *.*                                           0            0  786896    9216    identityservicesd:577    00000 00000000 0000000000000ba7 00000000 00000800      1      0 000000\n\
tcp4       0      0  127.0.0.1.12345        *.*                    LISTEN\n";

    #[test]
    fn parses_tcp_rows_processes_and_listeners() {
        let sockets = parse_sockets(SAMPLE);
        assert_eq!(sockets.len(), 10);

        let established = sockets
            .iter()
            .find(|socket| socket.transport == Transport::Tcp && socket.local.port() == 49845)
            .expect("established");
        assert_eq!(established.state, SocketState::Established);
        assert!(!established.listening);
        assert_eq!(established.family, IpVersion::V4);
        assert_eq!(established.pid, Some(1225));
        assert_eq!(established.process.as_deref(), Some("opencode"));
        assert_eq!(
            established.remote,
            "3.173.21.63:443".parse::<SocketAddr>().unwrap()
        );

        let spaced = sockets
            .iter()
            .find(|socket| socket.local.port() == 56658)
            .expect("spaced process");
        assert_eq!(spaced.pid, Some(809));
        assert_eq!(spaced.process.as_deref(), Some("Brave Browser He"));

        let listen_v6 = sockets
            .iter()
            .find(|socket| {
                socket.transport == Transport::Tcp
                    && socket.local.port() == 49152
                    && socket.listening
            })
            .expect("listen v6");
        assert_eq!(listen_v6.state, SocketState::Listen);
        assert_eq!(listen_v6.family, IpVersion::V6);
        assert_eq!(listen_v6.local.ip(), IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(listen_v6.remote.port(), 0);
        assert_eq!(listen_v6.process.as_deref(), Some("rapportd"));

        let loopback = sockets
            .iter()
            .find(|socket| socket.local.port() == 8021)
            .expect("loopback");
        assert_eq!(loopback.local.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());

        let truncated = sockets
            .iter()
            .find(|socket| socket.local.port() == 12345)
            .expect("listener without process columns");
        assert_eq!(truncated.pid, None);
        assert_eq!(truncated.process, None);
        assert!(truncated.listening);
    }

    #[test]
    fn parses_udp_rows_and_connected_sockets() {
        let sockets = parse_sockets(SAMPLE);
        let udp_connected = sockets
            .iter()
            .find(|socket| socket.transport == Transport::Udp && socket.local.port() == 56754)
            .expect("connected udp");
        assert!(!udp_connected.listening);
        assert_eq!(udp_connected.state, SocketState::Closed);
        assert_eq!(udp_connected.process.as_deref(), Some("Brave Browser He"));

        let udp_listen = sockets
            .iter()
            .find(|socket| socket.local.port() == 3722)
            .expect("udp listen");
        assert!(udp_listen.listening);
        assert_eq!(udp_listen.family, IpVersion::V6);

        let dual = sockets
            .iter()
            .find(|socket| socket.local.port() == 58112)
            .expect("udp46");
        assert_eq!(dual.family, IpVersion::V6);
        assert!(dual.listening);

        let wildcard = sockets
            .iter()
            .find(|socket| socket.process.as_deref() == Some("identityservicesd"))
            .expect("wildcard udp");
        assert_eq!(
            wildcard.local,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        );
        assert!(!wildcard.listening);
    }

    #[test]
    fn maps_state_names_and_skips_unparseable_endpoints() {
        assert_eq!(parse_state("ESTABLISHED"), SocketState::Established);
        assert_eq!(parse_state("SYN_SENT"), SocketState::SynSent);
        assert_eq!(parse_state("SYN_RCVD"), SocketState::SynRecv);
        assert_eq!(parse_state("FIN_WAIT_1"), SocketState::FinWait1);
        assert_eq!(parse_state("FIN_WAIT_2"), SocketState::FinWait2);
        assert_eq!(parse_state("TIME_WAIT"), SocketState::TimeWait);
        assert_eq!(parse_state("CLOSE_WAIT"), SocketState::CloseWait);
        assert_eq!(parse_state("LAST_ACK"), SocketState::LastAck);
        assert_eq!(parse_state("CLOSING"), SocketState::Closing);
        assert_eq!(parse_state("CLOSED"), SocketState::Closed);
        assert_eq!(parse_state("WEIRD"), SocketState::Unknown(0xff));

        let sockets = parse_sockets(
            "tcp6 0 0 fe80::10f5:3f10:.49152 fe80::1c94:cd14:.54279 ESTABLISHED 1 1 1 1\n",
        );
        assert!(sockets.is_empty());
    }
}
