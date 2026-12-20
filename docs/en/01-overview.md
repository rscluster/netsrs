# 01 Overview

`netsrs` owns the reusable logic for local network monitoring: shared models,
pure parsers for OS network snapshots, platform collectors, review rules,
summary/report builders, bounded TCP probes and a std-only DNS wire client.

## Responsibility split

| Layer | Responsibility |
| --- | --- |
| `rscluster/netsrs` | Models, parsers, platform collection, rules, probes, report schema |
| `xfetch-layers/net` | Layer protocol, CLI flags, progressive help, JSON/text rendering |

`netsrs` never depends on xfetch or on the layer crate. It has no external
crate dependencies and denies unsafe code outside the isolated
`platform/windows/ffi` module.

## Module map

- `address`: IP version, CIDR, MAC normalization and procfs hex helpers.
- `model`: interfaces, routes, neighbors, sockets, DNS, traffic, firewall,
  wireless, diagnostics, review scope and snapshot.
- `parse`: pure parsers for procfs, `/etc`, `ip`/`iw` output, firewall text,
  Windows JSON fixtures and macOS utility text (`ifconfig`, `netstat`,
  `scutil`, `arp`, `ndp`, `pfctl`, `socketfilterfw`, `ipconfig`).
- `platform`: per-OS collectors (`linux/`, `windows/`, `macos/`, `unsupported`).
- `review`: listener, configuration and hygiene rules.
- `dns`: DNS wire encode/decode and bounded UDP query.
- `probe`: host resolution and TCP connect attempt.
- `snapshot`, `summary`, `report`, `traffic`: assembly, aggregation and rates.

## Platform policy

Linux is implemented with procfs/sysfs, `/etc` and bounded calls to `ip`, `iw`,
`nft` and `iptables-save`. Windows 10+ is implemented with direct Win32 API
calls through the isolated `platform/windows/ffi` module: IP Helper
(`GetAdaptersAddresses`, `GetIpForwardTable2`, `GetIpNetTable2`,
`GetExtendedTcpTable`, `GetExtendedUdpTable`, `GetIfTable2`), WLAN
(`WlanOpenHandle`, `WlanEnumInterfaces`, `WlanQueryInterface`), COM
(`INetFwPolicy2`), Toolhelp process snapshots and the registry for DNS search
suffixes. macOS is implemented with bounded, read-only calls to `ifconfig`,
`netstat`, `scutil`, `arp`, `ndp`, `networksetup`, `ipconfig`, `pfctl` and
`socketfilterfw`, plus `/etc/hosts` and a `/etc/resolv.conf` DNS fallback,
parsed by pure parsers under `src/parse/macos/`. Other targets expose explicit
unsupported errors so callers collect notes and degrade gracefully.
