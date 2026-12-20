# 02 Usage

## Snapshot

```rust
let snapshot = netsrs::collect_snapshot();
let summary = netsrs::summarize(&snapshot);
println!("{}", netsrs::compact_summary(&summary));
```

`collect_basic_snapshot()` collects interfaces, routes, neighbors, sockets and
DNS for hooks. `collect_snapshot_with_processes(true)` resolves socket owners.

## Feature collectors

```rust
let interfaces = netsrs::collect_interfaces()?;
let routes = netsrs::collect_routes()?;
let neighbors = netsrs::collect_neighbors()?;
let sockets = netsrs::collect_sockets(false)?;
let dns = netsrs::collect_dns()?;
let hosts = netsrs::collect_hosts()?;
let traffic = netsrs::collect_traffic()?;
let firewall = netsrs::collect_firewall(false)?;
let wireless = netsrs::collect_wireless()?;
```

## Review

```rust
let diagnostics = netsrs::review(&snapshot, netsrs::ReviewScope::All);
```

Scopes: `Listeners`, `Config`, `Hygiene`, `All`. Findings carry stable codes,
severity, category, message and target.

## Rates

```rust
let before = netsrs::collect_traffic()?;
std::thread::sleep(std::time::Duration::from_millis(500));
let after = netsrs::collect_traffic()?;
let rates = netsrs::traffic_rates(&before, &after, 500);
```

## Opt-in active calls

```rust
let report = netsrs::probe(&netsrs::ProbeTarget {
    host: "127.0.0.1".to_string(),
    port: Some(443),
    timeout_ms: 1000,
})?;

let dns = netsrs::dns_query("example.com", netsrs::RecordType::A, 2000)?;
```

Both require an explicit caller action and never run during snapshot
collection.

## Notes and limitations

- Snapshot collection records per-collector failures in `Snapshot.notes`; it
  never panics when a platform source is unavailable.
- `collect_sockets(true)` resolves `pid`/`process` on a best-effort basis from
  `/proc/<pid>/fd` on Linux, from `Get-Process` names on Windows and from the
  `netstat -anv` `process:pid` column on macOS; without privileges or for
  protected processes those fields stay `None` while the socket list is still
  returned.
- Firewall collection tries bounded local commands and files on Linux,
  `INetFwPolicy2` via COM on Windows and `socketfilterfw` plus `pfctl` on
  macOS; unreadable rules produce `readable = false` and a `note`, never
  privilege escalation. Windows reports `backend = WindowsFirewall`
  (`windows-firewall`) and maps each profile to inbound/outbound policies.
  macOS reports `backend = MacosFirewall`
  (`macos-firewall`) with Application Firewall global/stealth policies and app
  rules, extended with PF policies and rules when `pfctl` is readable.
- `probe` returns `success = false` when resolution fails or all TCP attempts
  fail. `dns_query` is an explicit network call and reports the DNS `rcode` even
  when there are no records (for example NXDOMAIN).
- Linux, Windows 10+ and macOS are implemented platforms; other targets return
  explicit unsupported errors that snapshot assembly turns into notes.
- Windows collectors call native Win32 APIs (IP Helper, WLAN, COM firewall,
  Toolhelp and the registry) through `platform/windows/ffi`; they spawn no
  external commands, so snapshots complete in milliseconds. They read
  `%SystemRoot%\System32\drivers\etc\hosts` for host entries. Neighbor states
  are lowercased and synthetic multicast/broadcast entries are skipped. Wireless
  signal values are WLAN link-quality percentages; SSID and channel come from
  `WlanQueryInterface` when connected.
- macOS collection runs bounded, read-only system utilities by absolute path
  (`ifconfig`, `netstat`, `scutil`, `arp`, `ndp`, `networksetup`, `ipconfig`,
  `pfctl`, `socketfilterfw`) and reads `/etc/hosts` with a `/etc/resolv.conf`
  DNS fallback. `netstat -anv` truncates long scoped IPv6 endpoints in its
  fixed-width columns, so rows whose endpoints cannot be parsed are skipped;
  `netstat -inb` does not report dropped packets, so drop counters are `0`.
  Wireless links carry the status and the SSID when macOS does not redact it
  (`ipconfig getsummary`, with `networksetup -getairportnetwork` fallback);
  channel, signal, noise and link quality stay `None` without a slow or
  privileged source. PF rules usually require root, so unprivileged snapshots
  return the Application Firewall state and `readable = true`; `readable = false`
  with a `note` only happens when no firewall source is readable.
- `WirelessLink.ssid` is raw data and must be redacted by consumers by default.
