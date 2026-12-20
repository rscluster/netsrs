#![cfg(target_os = "windows")]

use netsrs::FirewallBackend;
use netsrs::model::InterfaceKind;

#[test]
fn windows_collectors_return_live_data() {
    let snapshot = netsrs::collect_snapshot();
    assert!(snapshot.notes.is_empty(), "{:?}", snapshot.notes);

    assert!(!snapshot.interfaces.is_empty());
    assert!(
        snapshot
            .interfaces
            .iter()
            .any(|interface| interface.kind == InterfaceKind::Loopback && interface.is_loopback())
    );
    assert!(
        snapshot
            .interfaces
            .iter()
            .any(|interface| !interface.addresses.is_empty())
    );

    assert!(!snapshot.routes.is_empty());
    assert!(snapshot.routes.iter().any(|route| route.is_default()));
    assert!(
        snapshot
            .neighbors
            .iter()
            .all(|neighbor| neighbor.mac.as_deref() != Some("ff:ff:ff:ff:ff:ff"))
    );

    assert!(!snapshot.sockets.is_empty());
    assert!(snapshot.sockets.iter().any(|socket| socket.listening));

    assert!(!snapshot.dns.resolvers.is_empty());
    assert!(!snapshot.traffic.is_empty());

    assert_eq!(snapshot.firewall.backend, FirewallBackend::WindowsFirewall);
    assert!(snapshot.firewall.readable);
    assert!(snapshot.firewall.rule_count > 0);
    assert!(snapshot.firewall.rules.is_empty());

    let sockets = netsrs::collect_sockets(true).expect("sockets with processes");
    assert!(sockets.iter().any(|socket| socket.process.is_some()));

    let firewall = netsrs::collect_firewall(true).expect("firewall with rules");
    assert_eq!(firewall.rules.len(), firewall.rule_count);

    let summary = netsrs::summarize(&snapshot);
    assert_eq!(summary.interface_count, snapshot.interfaces.len());
    assert!(summary.listening_count > 0);
    let _ = netsrs::review(&snapshot, netsrs::ReviewScope::All);
}
