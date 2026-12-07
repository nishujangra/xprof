# Changelog

All notable changes to xprof are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [SemVer](https://semver.org/). Before 1.0, a minor bump may break the CLI or JSON output.

## [0.1.0] - 2026-12-07

### Added

- `xprof list`: every interface with an XDP program attached, with mode, program name and ID.
- `xprof info <iface>`: program ID, name, type, load time, BTF ID, func and line info.
- `--json` output for `list` and `info`.
- Rejects non-XDP programs and generic- or offload-mode XDP, with a clear error.
- Permission errors name the likely missing capability or sysctl.
- Exit codes: `0` success, `1` user or environment error, `2` internal error.
