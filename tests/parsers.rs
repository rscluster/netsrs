use std::net::{IpAddr, SocketAddr};

use netsrs::address::IpVersion;
use netsrs::model::{FirewallBackend, SocketState};
use netsrs::parse::etc::hosts::parse_hosts;
use netsrs::parse::etc::resolv::parse_resolv_conf;
use netsrs::parse::firewall::iptables::parse_iptables_ruleset;
use netsrs::parse::firewall::nft::parse_nft_ruleset;
use netsrs::parse::iproute::addr::parse_ip_addr;
use netsrs::parse::iproute::iw::parse_iw_dev;
use netsrs::parse::iproute::neigh::parse_ip_neigh;
use netsrs::parse::procfs::arp::parse_arp;
use netsrs::parse::procfs::route::{parse_ipv4_routes, parse_ipv6_routes};
use netsrs::parse::procfs::sockets::{parse_tcp_table, parse_udp_table};
use netsrs::parse::procfs::traffic::parse_proc_net_dev;
use netsrs::parse::procfs::wireless::parse_proc_net_wireless;

#[test]
fn parses_ipv4_and_ipv6_routes() {
    let ipv4 = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
eth0\t00000000\t0101A8C0\t0003\t0\t100\t00000000\t0\t0\t0\n\
eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n";
    let routes = parse_ipv4_routes(ipv4);
    assert_eq!(routes.len(), 2);
    assert!(routes[0].is_default());
    assert_eq!(routes[0].gateway, Some("192.168.1.1".parse().unwrap()));
    assert_eq!(routes[1].destination.to_string(), "192.168.1.0/24");
    assert_eq!(routes[1].gateway, None);

    let ipv6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000064 00000000 00000000 00000003     wlan0\n";
    let routes = parse_ipv6_routes(ipv6);
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].interface, "wlan0");
    assert_eq!(routes[0].metric, Some(100));
    assert!(routes[0].is_default());
}

#[test]
fn parses_arp_and_ip_neigh() {
    let arp = "IP address       HW type     Flags       HW address            Mask     Device\n\
192.168.1.1      0x1         0x2         AA:BB:CC:DD:EE:FF     *        eth0\n\
192.168.1.2      0x1         0x0         00:00:00:00:00:00     *        eth0\n";
    let neighbors = parse_arp(arp);
    assert_eq!(neighbors.len(), 2);
    assert_eq!(neighbors[0].mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    assert_eq!(neighbors[0].state, "reachable");
    assert_eq!(neighbors[1].mac, None);
    assert_eq!(neighbors[1].state, "incomplete");

    let neigh = parse_ip_neigh(
        "192.168.1.1 dev eth0 lladdr AA:BB:CC:DD:EE:FF REACHABLE\nfe80::1 dev eth0 FAILED\n",
    );
    assert_eq!(neigh.len(), 2);
    assert_eq!(neigh[1].state, "failed");
    assert_eq!(neigh[1].family, IpVersion::V6);
}

#[test]
fn parses_tcp_and_udp_socket_tables() {
    let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0\n";
    let sockets = parse_tcp_table(tcp, IpVersion::V4);
    assert_eq!(sockets.len(), 1);
    assert!(sockets[0].listening);
    assert_eq!(
        sockets[0].local,
        "127.0.0.1:8000".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(sockets[0].uid, Some(1000));
    assert_eq!(sockets[0].inode, Some(12345));

    let udp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 999 2 0000000000000000 0\n";
    let sockets = parse_udp_table(udp, IpVersion::V4);
    assert_eq!(sockets.len(), 1);
    assert!(sockets[0].listening);
    assert_eq!(sockets[0].local.port(), 53);

    let tcp6 = "  sl  local_address rem_address   st\n\
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 10 1 0\n";
    let sockets = parse_tcp_table(tcp6, IpVersion::V6);
    assert_eq!(sockets[0].local.ip(), "::1".parse::<IpAddr>().unwrap());
    assert_eq!(sockets[0].local.port(), 8080);
    assert_eq!(sockets[0].state, SocketState::Listen);
}

#[test]
fn parses_traffic_and_wireless_tables() {
    let dev = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n  eth0: 1000 10 1 2 0 0 0 0 2000 20 3 4 0 0 0 0\n";
    let counters = parse_proc_net_dev(dev);
    assert_eq!(counters.len(), 1);
    assert_eq!(counters[0].rx_bytes, 1000);
    assert_eq!(counters[0].tx_bytes, 2000);
    assert_eq!(counters[0].tx_errors, 3);
    assert_eq!(counters[0].tx_dropped, 4);

    let wireless = "Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE\n face | tus | link level noise |  nwid  crypt   frag  retry   misc  beacon | beacon |\n wlan0: 0000   70.  -40.  -256 0 0 0 0 0 0 0\n";
    let links = parse_proc_net_wireless(wireless);
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].interface, "wlan0");
    assert_eq!(links[0].link_quality, Some(70.0));
    assert_eq!(links[0].signal_level_dbm, Some(-40.0));
    assert_eq!(links[0].noise_level_dbm, None);
}

#[test]
fn parses_resolvers_hosts_addr_neigh_and_iw() {
    let dns = parse_resolv_conf(
        "nameserver 1.1.1.1\nnameserver 8.8.8.8 # comment\nsearch lan local\noptions edns0\n",
    );
    assert_eq!(dns.resolvers.len(), 2);
    assert_eq!(dns.search, vec!["lan", "local"]);
    assert_eq!(dns.options, vec!["edns0"]);

    let hosts = parse_hosts("127.0.0.1 localhost localhost.localdomain # loop\n10.0.0.2 host\n");
    assert_eq!(hosts.len(), 2);
    assert_eq!(hosts[1].names, vec!["host"]);

    let addresses = parse_ip_addr(
        "2: eth0    inet 192.168.1.5/24 brd 192.168.1.255 scope global dynamic eth0\\ valid_lft 1\n",
    );
    assert_eq!(addresses["eth0"][0].to_string(), "192.168.1.5/24");

    let iw = parse_iw_dev(
        "phy#0\n\tInterface wlan0\n\t\tssid HomeNet\n\t\tchannel 36 (5180 MHz), width: 80 MHz\n\t\ttxpower 22.00 dBm\n",
    );
    assert_eq!(iw.len(), 1);
    assert_eq!(iw[0].ssid.as_deref(), Some("HomeNet"));
    assert_eq!(iw[0].channel, Some(36));
    assert_eq!(iw[0].tx_power_dbm, Some(22.0));
}

#[test]
fn parses_nftables_and_iptables_rulesets() {
    let nft = "table inet filter {\n  chain input {\n    type filter hook input priority filter; policy drop;\n    iif \"lo\" accept\n    tcp dport 22 accept\n  }\n}\n";
    let status = parse_nft_ruleset(nft);
    assert_eq!(status.backend, FirewallBackend::Nftables);
    assert_eq!(status.policies.len(), 1);
    assert_eq!(status.policies[0].verdict, "drop");
    assert_eq!(status.rule_count, 2);
    assert_eq!(status.rules[0].action.as_deref(), Some("accept"));

    let iptables = "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n";
    let status = parse_iptables_ruleset(iptables, FirewallBackend::Iptables);
    assert_eq!(status.policies[0].verdict, "DROP");
    assert_eq!(status.rule_count, 1);
    assert_eq!(status.rules[0].action.as_deref(), Some("accept"));
}
