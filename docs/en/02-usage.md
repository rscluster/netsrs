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
  `/proc/<pid>/fd` on Linux and from `Get-Process` names on Windows; without
  privileges or for protected processes those fields stay `None` while the
  socket list is still returned.
- Firewall collection tries bounded local commands and files on Linux and
  `Get-NetFirewallProfile`/`Get-NetFirewallRule` on Windows; unreadable rules
  produce `readable = false` and a `note`, never privilege escalation. Windows
  reports `backend = WindowsFirewall` (`windows-firewall`) and maps each profile
  to inbound/outbound policies.
- `probe` returns `success = false` when resolution fails or all TCP attempts
  fail. `dns_query` is an explicit network call and reports the DNS `rcode` even
  when there are no records (for example NXDOMAIN).
- Linux and Windows 10+ are the implemented platforms; macOS and other targets
  return explicit unsupported errors that snapshot assembly turns into notes.
- Windows collectors run one bounded, read-only `powershell.exe` process per
  collector, so a full snapshot takes several seconds. They read
  `%SystemRoot%\System32\drivers\etc\hosts` for host entries. Neighbor states
  are lowercased and synthetic multicast/broadcast entries are skipped. Wireless
  signal values are `netsh` link-quality percentages and SSID/channel depend on
  adapter/profile data or recognized English/Spanish `netsh` labels.
- `WirelessLink.ssid` is raw data and must be redacted by consumers by default.
