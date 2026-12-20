# Changelog

All notable changes to `netsrs` are documented in this file.

## [Unreleased]

### Added

- macOS platform backend under `src/platform/macos/` split by concern
  (`interfaces`, `routes`, `neighbors`, `sockets`, `dns`, `traffic`, `firewall`,
  `wireless`, plus `command.rs` for the bounded utility runner and `fsutil.rs`
  for bounded `/etc` reads): read-only calls to `ifconfig`,
  `networksetup -listallhardwareports`, `netstat` (routes, link counters and
  TCP/UDP sockets with `process:pid`), `arp -an`, `ndp -an`, `scutil --dns`,
  `ipconfig getsummary`, `pfctl` and `socketfilterfw`, plus `/etc/hosts` and a
  `/etc/resolv.conf` DNS fallback.
- Pure macOS parsers under `src/parse/macos/` (`interfaces`, `routes`,
  `neighbors`, `sockets`, `dns`, `traffic`, `firewall`, `wireless`) with
  cross-platform unit tests.
- `FirewallBackend::MacosFirewall` (`macos-firewall`) for macOS Application
  Firewall global/stealth state and app rules, extended with PF policies and
  rules when `pfctl` is readable.
- Live macOS collector test under `tests/macos.rs`.
- Windows 10+ platform backend under `src/platform/windows/` split by concern
  (`interfaces`, `routes`, `neighbors`, `sockets`, `dns`, `traffic`, `firewall`,
  `wireless`), with all bindings and `unsafe` isolated in
  `src/platform/windows/ffi/`: native Win32 calls to IP Helper
  (`GetAdaptersAddresses`, `GetIpForwardTable2`, `GetIpInterfaceEntry`,
  `GetIpNetTable2`, `GetExtendedTcpTable`, `GetExtendedUdpTable`,
  `GetIfTable2`), WLAN (`WlanOpenHandle`, `WlanEnumInterfaces`,
  `WlanQueryInterface`), COM firewall (`INetFwPolicy2`), Toolhelp process
  snapshots, registry DNS search suffixes and the hosts file from
  `%SystemRoot%\System32\drivers\etc\hosts`.
- Pure Windows JSON parsers under `src/parse/windows/` (`json`, `interfaces`,
  `routes`, `neighbors`, `sockets`, `dns`, `traffic`, `firewall`, `wireless`)
  retained with cross-platform unit tests.
- `FirewallBackend::WindowsFirewall` (`windows-firewall`) for Windows Defender
  Firewall profiles and rules.
- Live Windows collector test under `tests/windows.rs`.

### Changed

- Windows collectors no longer spawn `powershell.exe`: snapshots gather native
  data directly in milliseconds, and the review resolver source label is
  `GetAdaptersAddresses`.
- Crate lint changed from `#![forbid(unsafe_code)]` to `#![deny(unsafe_code)]`
  with `unsafe` allowed only inside `platform/windows/ffi/`; no external
  dependencies are added.
- Review diagnostics use a platform-provided resolver source label instead of
  hardcoding `/etc/resolv.conf` (`scutil --dns` on macOS); neighbor state
  matching is case-insensitive.
- README and English/Spanish documentation describe Linux, Windows and macOS as
  implemented platforms; only other targets return unsupported errors.

## [0.1.0] - 2026-12-20

- Initial library release with shared network models, pure parsers, Linux
  platform collectors, review rules, summary/report builders, bounded TCP probes
  and a std-only DNS wire client.
- Platform modules separated by target OS; unsupported platforms return
  explicit errors instead of panicking.
