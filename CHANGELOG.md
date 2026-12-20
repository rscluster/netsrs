# Changelog

All notable changes to `netsrs` are documented in this file.

## [Unreleased]

### Added

- Windows 10+ platform backend under `src/platform/windows/` split by concern
  (`interfaces`, `routes`, `neighbors`, `sockets`, `dns`, `traffic`, `firewall`,
  `wireless`, plus `command.rs`): bounded, read-only PowerShell queries to the
  NetAdapter, NetTCPIP, DnsClient and NetSecurity CIM cmdlets and the hosts file
  from `%SystemRoot%\System32\drivers\etc\hosts`.
- Pure PowerShell JSON parsers under `src/parse/windows/` (`json`, `interfaces`,
  `routes`, `neighbors`, `sockets`, `dns`, `traffic`, `firewall`, `wireless`)
  with cross-platform unit tests.
- `FirewallBackend::WindowsFirewall` (`windows-firewall`) for Windows Defender
  Firewall profiles and rules.
- Live Windows collector test under `tests/windows.rs`.

### Changed

- Review diagnostics use a platform-provided resolver source label instead of
  hardcoding `/etc/resolv.conf`; neighbor state matching is case-insensitive.

## [0.1.0] - 2026-12-20

- Initial library release with shared network models, pure parsers, Linux
  platform collectors, review rules, summary/report builders, bounded TCP probes
  and a std-only DNS wire client.
- Platform modules separated by target OS; unsupported platforms return
  explicit errors instead of panicking.
