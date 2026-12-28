# Licensing

TotalDrop uses a three-tier open-source licensing model across the `totaldrop-app` ecosystem so protocol libraries stay easy to embed while applications and hosted servers remain copyleft.

| Tier | Repositories / Directories | License |
| --- | --- | --- |
| **Core libraries, catalogs & core fuzzers** | `totaldrop-core` (`crates/totaldrop-crypto`, `crates/totaldrop-proto`, `crates/totaldrop-core`, `crates/totaldrop-l10n`, `l10n/`), `totaldrop/fuzz/` (core-only harnesses), `totaldrop-formal-fuzz` core crates & `totaldrop-windows-bridge` | `MIT OR Apache-2.0` |
| **Applications, CLI, site, governance & GPL fuzzers** | `totaldrop-cli`, `totaldrop-cli-bsd` (`crates/totaldrop-cli` and packaging; core crates remain `MIT OR Apache-2.0`), `totaldrop-linux`, `totaldrop-android`, `totaldrop-android-tv`, `totaldrop-wearos`, `totaldrop-windows`, `totaldrop-macos`, `totaldrop-ios`, `totaldrop-ipados`, `totaldrop-tvos`, `totaldrop-ios-tvos` (transitional), `totaldrop-web-wasm` (reserved/shelved), `totaldrop-site`, `totaldrop-formal`, `totaldrop/formal/`, `totaldrop-formal-fuzz/fuzz/` & GPL platform bridges (`totaldrop-macos-bridge`, `totaldrop-apple-mobile-bridge`), `totaldrop-app/.github`, `homebrew-tap` | `GPL-3.0-or-later` |
| **Servers, Workers & server fuzzers** | `totaldrop-servers`, `totaldrop/server/` (`totaldrop-rendezvous`, `totaldrop-relay`, Cloudflare Workers, `mail-worker`), `totaldrop/server/fuzz/` (`totaldrop-cli-bsd/server/` is dev-dependency only) | `AGPL-3.0-or-later` (linking `totaldrop-proto` under `MIT OR Apache-2.0`) |

Per-file machine-readable annotations live in `REUSE.toml`, and full license texts live under `LICENSES/` in each repository.

In this repository (`totaldrop-core`), all protocol crates, localization catalogs, and canonical specifications are dual-licensed under `MIT OR Apache-2.0` (`LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`). Contributions follow an inbound = outbound policy.
