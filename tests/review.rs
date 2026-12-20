use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use netsrs::address::{Cidr, IpVersion};
use netsrs::model::{
    DnsConfig, Interface, InterfaceKind, Neighbor, ReviewScope, Route, Severity, Snapshot,
    SocketEntry, SocketState, Transport,
};

#[test]
fn review_engine_reports_expected_findings() {
    let snapshot = Snapshot {
        interfaces: vec![Interface {
            name: "eth0".to_string(),
            kind: InterfaceKind::Ethernet,
            state: "up".to_string(),
            flags: vec!["UP".to_string(), "PROMISC".to_string()],
            ..Interface::default()
        }],
        neighbors: vec![
            Neighbor {
                family: IpVersion::V4,
                address: "192.168.1.9".parse().unwrap(),
                mac: Some("aa:bb:cc:dd:ee:ff".to_string()),
                interface: "eth0".to_string(),
                state: "reachable".to_string(),
            },
            Neighbor {
                family: IpVersion::V4,
                address: "192.168.1.9".parse().unwrap(),
                mac: Some("aa:bb:cc:dd:ee:00".to_string()),
                interface: "eth0".to_string(),
                state: "incomplete".to_string(),
            },
        ],
        sockets: vec![SocketEntry {
            transport: Transport::Tcp,
            family: IpVersion::V4,
            local: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 22),
            remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            state: SocketState::Listen,
            uid: Some(0),
            inode: None,
            pid: Some(1),
            process: Some("sshd".to_string()),
            listening: true,
        }],
        dns: DnsConfig::default(),
        routes: vec![Route {
            family: IpVersion::V4,
            destination: Cidr::parse("0.0.0.0/0").unwrap(),
            gateway: Some("192.168.1.1".parse().unwrap()),
            interface: "eth0".to_string(),
            metric: Some(100),
            scope: None,
        }],
        ..Snapshot::default()
    };
    let diagnostics = netsrs::review(&snapshot, ReviewScope::All);
    let codes = diagnostics
        .iter()
        .map(|item| item.code.as_str())
        .collect::<Vec<_>>();
    assert!(codes.contains(&"NET-LISTEN-001"));
    assert!(codes.contains(&"NET-LISTEN-002"));
    assert!(codes.contains(&"NET-CONFIG-003"));
    assert!(codes.contains(&"NET-CONFIG-004"));
    assert!(codes.contains(&"NET-CONFIG-005"));
    assert!(codes.contains(&"NET-HYG-001"));
    assert!(codes.contains(&"NET-HYG-003"));
    assert!(
        diagnostics
            .iter()
            .any(|item| item.severity == Severity::Warning)
    );
}
