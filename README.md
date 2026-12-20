# netsrs

[![CI](https://github.com/rscluster/netsrs/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/rscluster/netsrs/actions/workflows/ci.yml)
[![Security](https://github.com/rscluster/netsrs/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/rscluster/netsrs/actions/workflows/security.yml)
[![Crates.io](https://img.shields.io/crates/v/netsrs.svg)](https://crates.io/crates/netsrs)
[![docs.rs](https://docs.rs/netsrs/badge.svg)](https://docs.rs/netsrs)
[![MSRV](https://img.shields.io/badge/MSRV-1.97.0-blue.svg)](https://www.rust-lang.org)
[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-blue.svg)](https://www.gnu.org/licenses/gpl-3.0.html)

Local network monitoring, inspection and review logic. Shared library backing
the `xfetch-layers/net` layer and reusable outside xfetch.

## Features

- Models for interfaces, CIDR addresses, routes, neighbors, sockets, DNS
  configuration, traffic counters, firewall state, wireless links, diagnostics
  and versioned snapshots.
- Pure parsers under `netsrs::parse` for procfs (`/proc/net/*`), sysfs helpers,
  `/etc/resolv.conf`, `/etc/hosts`, `ip -o`, `iw dev`, nftables and iptables
  text, PowerShell JSON output from the Windows collectors and macOS utility
  text (`ifconfig`, `netstat`, `scutil`, `arp`, `ndp`, `pfctl`,
  `socketfilterfw`, `ipconfig`), with unit-tested fixtures.
- Platform collectors under `netsrs::platform`, separated by target OS. Linux
  uses procfs/sysfs, `/etc` and bounded `ip`/`iw`/`nft`/`iptables-save` calls.
  Windows 10+ uses bounded, read-only PowerShell queries to the NetAdapter,
  NetTCPIP, DnsClient and NetSecurity CIM cmdlets. macOS uses bounded, read-only
  system utilities (`ifconfig`, `netstat`, `scutil`, `arp`, `ndp`,
  `networksetup`, `ipconfig`, `pfctl` and `socketfilterfw`) and `/etc` files.
  Other targets expose explicit unsupported errors so snapshots degrade with
  notes instead of panicking.
- Review engine under `netsrs::review` with listener, configuration and hygiene
  rules producing structured diagnostics.
- Opt-in active probes: host resolution, bounded TCP connect and a std-only DNS
  wire client supporting A, AAAA, CNAME, MX, NS, PTR and TXT.
- Summary and versioned report helpers (`schema_version: 1`).
- No external dependencies and `#![forbid(unsafe_code)]`.

## Installation

```toml
[dependencies]
netsrs = "0.1.0"
```

## Quick start

```rust
let snapshot = netsrs::collect_snapshot();
let summary = netsrs::summarize(&snapshot);
println!("{}", netsrs::compact_summary(&summary));

let diagnostics = netsrs::review(&snapshot, netsrs::ReviewScope::All);
for diagnostic in diagnostics {
    println!("{}: {}", diagnostic.code, diagnostic.message);
}
```

```rust
let report = netsrs::probe(&netsrs::ProbeTarget {
    host: "127.0.0.1".to_string(),
    port: Some(443),
    timeout_ms: 1000,
})?;
println!("{}", report.success);
```

## Platform model

```text
src/platform/
├── mod.rs        target selector and shared collector surface
├── linux/        procfs, sysfs, /etc and bounded ip/iw/nft/iptables helpers
├── macos/        ifconfig/netstat/scutil/arp/ndp/pfctl/socketfilterfw collectors
│                 split by domain + command.rs/fsutil.rs
├── windows/      PowerShell/CIM collectors split by domain + command.rs
└── unsupported.rs
```

Collectors return `Result`; snapshots collect section errors as notes. Linux,
Windows and macOS are the implemented platforms; other targets expose explicit
unsupported errors.

## Security notes

- Linux, Windows and macOS collectors are read-only and local by default.
- Subprocesses are bounded by timeout and output size; paths and formats are
  parsed without shell evaluation. Windows collectors spawn `powershell.exe`
  with `-NoLogo -NoProfile -NonInteractive` and `CREATE_NO_WINDOW` using only
  static scripts defined in the crate; no environment or caller data is
  interpolated into them. macOS collectors spawn system utilities by absolute
  path with static argument arrays and no shell; caller data is never passed to
  them.
- Active probes (`probe`, `dns::query`) are explicit calls and never run from
  snapshot collection.
- `WirelessLink.ssid` is returned as data; callers are responsible for
  redacting it by default when presenting to users.
- Library state is returned in memory; snapshot collection does not write to
  disk.

## Documentation

- [Documentation index](docs/README.md)
- [01 Overview](docs/en/01-overview.md)
- [02 Usage](docs/en/02-usage.md)
- [03 API](docs/en/03-api.md)
- [04 Development](docs/en/04-development.md)
- [Español](docs/es/01-vision-general.md)

## Notes and limitations

- Linux, Windows 10+ and macOS are implemented platforms. On other targets
  collectors return explicit unsupported errors; `collect_snapshot` records
  them in `Snapshot.notes` instead of panicking.
- Linux collection prefers procfs/sysfs and uses bounded `ip`, `iw`, `nft` and
  `iptables-save` calls when available. Missing tools or unreadable files
  degrade to notes or partial data.
- Windows collection queries the NetAdapter, NetTCPIP, DnsClient and
  NetSecurity CIM cmdlets through bounded PowerShell processes and reads the
  hosts file from `%SystemRoot%\System32\drivers\etc\hosts`. Each collector
  starts its own PowerShell process, so full snapshots take several seconds;
  missing cmdlets or unreadable data degrade to errors or empty sections.
  Windows neighbor states are lowercased to match the Linux vocabulary and
  synthetic multicast/broadcast entries are skipped. Wireless signal values
  are the `netsh` link-quality percentage (not dBm) and only expose SSID/channel
  when the adapter/profile data or the English/Spanish `netsh` labels are
  recognized.
- macOS collection uses `ifconfig -a`, `networksetup -listallhardwareports`,
  `netstat -rn -f inet|inet6`, `netstat -inb`, `netstat -anv -p tcp|udp`,
  `arp -an`, `ndp -an`, `scutil --dns`, `networksetup`/`ipconfig getsummary`
  and `socketfilterfw`/`pfctl`, all bounded and read-only. Interface kinds are
  refined from hardware-port names (Wi-Fi, Ethernet, Thunderbolt Bridge) with
  name-based fallbacks. DNS falls back to `/etc/resolv.conf` when `scutil`
  yields no configuration. `netstat` truncates long scoped IPv6 endpoints in
  its fixed-width columns, so rows whose endpoints cannot be parsed are
  skipped. Traffic drop counters are `0` because `netstat -inb` does not report
  drops separately. Wireless links expose status and SSID when macOS does not
  redact it (`ipconfig getsummary`, with a `networksetup -getairportnetwork`
  fallback); channel, signal, noise and link quality stay `None` because no
  fast unprivileged source exposes them.
- macOS firewall collection reports `backend = MacosFirewall`
  (`macos-firewall`). The Application Firewall global/stealth state and app
  list come from `socketfilterfw` (no privileges required) and PF policies and
  rules are added from `pfctl` when readable. PF usually requires root, so
  unprivileged snapshots still report the Application Firewall state;
  `readable = false` with a `note` is returned only when no source is readable.
  `collect_firewall(false)` keeps `rule_count` and omits `rules`;
  `collect_firewall(true)` fills `rules`.
- `collect_sockets(true)` is best effort: reading `/proc/<pid>/fd` may be denied
  without privileges, `Get-Process` may skip protected Windows processes and the
  macOS `netstat -anv` `process:pid` column may omit some rows, so `pid` and
  `process` can be `None` while the socket list is still returned.
- Firewall rules often require privileges (`nft list ruleset`,
  `iptables-save`, some `Get-NetFirewallRule` properties). When no backend is
  readable the status reports `readable = false`, `backend = Unknown` when
  undetectable and a `note`; Windows uses `backend = WindowsFirewall`
  (`windows-firewall`) with per-profile inbound/outbound default policies;
  macOS uses `backend = MacosFirewall` (`macos-firewall`) with Application
  Firewall state and PF rules when readable; the library never escalates
  privileges.
- `probe` and `dns::query` are explicit active network calls; snapshot
  collection never invokes them. `probe` reports `success = false` when all TCP
  attempts fail. `dns::query` returns the response rcode and may contain zero
  records (for example NXDOMAIN) without being an IO error.
- `WirelessLink.ssid` is returned raw; callers must redact it by default when
  presenting it to users.

## Development

```bash
bash scripts/ci.sh
```
