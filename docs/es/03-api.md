# 03 API

## Modelos

Los tipos públicos viven bajo `netsrs::model` y se reexportan en la raíz del
crate: `Interface`, `InterfaceKind`, `Cidr`, `IpVersion`, `Route`, `Neighbor`,
`SocketEntry`, `Transport`, `SocketState`, `DnsConfig`, `HostEntry`,
`RecordType`, `DnsRecord`, `DnsQueryResult`, `TrafficCounter`, `TrafficRate`,
`FirewallStatus`, `FirewallBackend`, `FirewallPolicy`, `FirewallRule`,
`WirelessLink`, `Diagnostic`, `Severity`, `ReviewScope`, `Snapshot`.

## Parsers

`netsrs::parse` expone funciones puras:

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
- `parse::windows::json::Json` y los parsers puros de Windows:
  `interfaces::parse_interfaces`, `routes::parse_routes`,
  `neighbors::parse_neighbors`, `sockets::{parse_sockets, parse_state}`,
  `dns::parse_dns_config`, `traffic::parse_traffic`,
  `firewall::parse_firewall` y `wireless::parse_wireless`
- Parsers de macOS bajo `parse::macos`:
  `interfaces::{parse_ifconfig, parse_hardware_ports, apply_hardware_ports, is_wireless_port}`,
  `routes::parse_routes`, `neighbors::{parse_arp_an, parse_ndp_an, parse_neighbors}`,
  `sockets::{parse_sockets, parse_state}`, `dns::parse_scutil_dns`,
  `traffic::{parse_netstat_ib, parse_link_indices}`,
  `firewall::{parse_application_firewall, parse_global_state, parse_stealth, parse_apps, parse_pf_info, parse_pf_ruleset}`
  y `wireless::{parse_ipconfig_summary, is_wifi_summary, parse_airport_network}`

Valores de `FirewallBackend`: `Unknown`, `Nftables`, `Iptables`, `Ufw`,
`Firewalld`, `WindowsFirewall` (`windows-firewall`) y `MacosFirewall`
(`macos-firewall`).

## Resumen, reporte y tasas

- `netsrs::summarize(&snapshot) -> Summary`
- `netsrs::compact_summary(&summary) -> String`
- `netsrs::build_report(snapshot) -> Report` (`REPORT_SCHEMA_VERSION = 1`)
- `netsrs::traffic_rates(&before, &after, elapsed_ms) -> Vec<TrafficRate>`

## Códigos de revisión

- `NET-LISTEN-001`: listener en todas las interfaces.
- `NET-LISTEN-002`: listener en puerto privilegiado (<1024).
- `NET-LISTEN-003`: mismo transporte/puerto en múltiples direcciones.
- `NET-CONFIG-001`: falta ruta por defecto para una familia.
- `NET-CONFIG-002`: múltiples rutas por defecto para una familia.
- `NET-CONFIG-003`: sin resolvers DNS configurados.
- `NET-CONFIG-004`: interfaz up no loopback sin direcciones.
- `NET-CONFIG-005`: interfaz en modo promiscuo.
- `NET-HYG-001`: IP de vecino mapeada a múltiples MACs.
- `NET-HYG-002`: MAC mapeada a múltiples IPs vecinas.
- `NET-HYG-003`: vecino incompleto o fallido.
- `NET-REVIEW-001`: estado de firewall no totalmente legible.
- `NET-REVIEW-002`: nota de recolector (alcance all).

## DNS y probe

- `netsrs::dns_query(name, record_type, timeout_ms)`
- `netsrs::dns_query_with_resolver(resolver, name, record_type, timeout_ms)`
- `netsrs::probe(&ProbeTarget { host, port, timeout_ms })`
- `netsrs::dns::wire::{build_query, parse_response}`
