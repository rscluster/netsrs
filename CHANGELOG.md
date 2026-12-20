# Changelog

All notable changes to `netsrs` are documented in this file.

## [0.1.0] - 2026-12-20

- Initial library release with shared network models, pure parsers, Linux
  platform collectors, review rules, summary/report builders, bounded TCP probes
  and a std-only DNS wire client.
- Platform modules separated by target OS; unsupported platforms return
  explicit errors instead of panicking.
