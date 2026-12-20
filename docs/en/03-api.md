# 03 API

## Models

Public types live under `netsrs::model` and are re-exported at the crate root:
`Interface`, `InterfaceKind`, `Cidr`, `IpVersion`, `Route`, `Neighbor`,
`SocketEntry`, `Transport`, `SocketState`, `DnsConfig`, `HostEntry`,
`RecordType`, `DnsRecord`, `DnsQueryResult`, `TrafficCounter`, `TrafficRate`,
`FirewallStatus`, `FirewallBackend`, `FirewallPolicy`, `FirewallRule`,
`WirelessLink`, `Diagnostic`, `Severity`, `ReviewScope`, `Snapshot`.

## Parsers

`netsrs::parse` exposes pure functions:

- `parse::procfs::route::{parse_ipv4_routes, parse_ipv6_routes}`
- `parse::procfs::arp::parse_arp`
- `parse::procfs::sockets::{parse_tcp_table, parse_udp_table}`
- `parse::procfs::traffic::parse_proc_net_dev`
- `parse::procfs::wireless::parse_proc_net_wireless`
- `parse::procfs::ipv6::{parse_if_inet6, parse_proc_endpoint}`
- `parse::etc::resolv::parse_resolv_conf`, `parse::etc::hosts::parse_hosts`
- `parse::iproute::addr::parse_ip_addr`, `parse::iproute::neigh::parse_ip_neigh`,
  `parse::iproute::iw::parse_iw_dev`
- `parse::firewall::nft::parse_nft_ruleset`,
  `parse::firewall::iptables::parse_iptables_ruleset`
- `parse::windows::json::Json` and the pure Windows parsers:
  `interfaces::parse_interfaces`, `routes::parse_routes`,
  `neighbors::parse_neighbors`, `sockets::{parse_sockets, parse_state}`,
  `dns::parse_dns_config`, `traffic::parse_traffic`,
  `firewall::parse_firewall` and `wireless::parse_wireless`

## Summary, report, rates

- `netsrs::summarize(&snapshot) -> Summary`
- `netsrs::compact_summary(&summary) -> String`
- `netsrs::build_report(snapshot) -> Report` (`REPORT_SCHEMA_VERSION = 1`)
- `netsrs::traffic_rates(&before, &after, elapsed_ms) -> Vec<TrafficRate>`

## Review codes

- `NET-LISTEN-001`: listener bound to all interfaces.
- `NET-LISTEN-002`: privileged port (<1024) listener.
- `NET-LISTEN-003`: same transport/port bound on multiple addresses.
- `NET-CONFIG-001`: missing default route for a family.
- `NET-CONFIG-002`: multiple default routes for a family.
- `NET-CONFIG-003`: no DNS resolvers configured.
- `NET-CONFIG-004`: non-loopback up interface without addresses.
- `NET-CONFIG-005`: interface in promiscuous mode.
- `NET-HYG-001`: neighbor IP mapped to multiple MACs.
- `NET-HYG-002`: MAC mapped to multiple neighbor IPs.
- `NET-HYG-003`: incomplete or failed neighbor entry.
- `NET-REVIEW-001`: firewall state not fully readable.
- `NET-REVIEW-002`: collector note (all scope).

## DNS and probe

- `netsrs::dns_query(name, record_type, timeout_ms)`
- `netsrs::dns_query_with_resolver(resolver, name, record_type, timeout_ms)`
- `netsrs::probe(&ProbeTarget { host, port, timeout_ms })`
- `netsrs::dns::wire::{build_query, parse_response}`
