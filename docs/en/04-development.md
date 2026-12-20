# 04 Development

## Layout rules

- Pure parsing lives under `src/parse/<source>/<concern>.rs` (`procfs`, `etc`,
  `iproute`, `firewall`, `windows`).
- Platform-specific collection lives under `src/platform/<os>/`; each OS module
  exposes the same collector functions. Windows is split by concern
  (`interfaces`, `routes`, `neighbors`, `sockets`, `dns`, `traffic`, `firewall`,
  `wireless`) plus `command.rs` for the bounded PowerShell runner; Linux keeps
  its existing per-concern files. `platform/mod.rs` selects the backend and
  exposes the resolver source label used by review diagnostics.
- Shared models live under `src/model/<concern>.rs`.
- Rules live under `src/review/<concern>.rs`.
- Active network calls live under `src/probe/` and `src/dns/`.
- Keep files small and add sibling `tests.rs` beside the module when adding
  focused unit tests. Integration fixtures can live in `tests/`.

## Local checks

```bash
bash scripts/ci.sh
```

The gate runs formatting, clippy with warnings denied, tests, package and a
zero-dependency check; `cargo-audit` runs when installed.

## Dependencies

`netsrs` has no external dependencies and `#![forbid(unsafe_code)]`. Adding a
dependency requires an explicit decision; platform code uses bounded std
process calls and file reads instead of extra crates.
