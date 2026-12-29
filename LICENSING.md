# Licensing

TotalDrop uses a three-tier open-source licensing model across the `totaldrop-app` ecosystem so protocol libraries stay easy to embed while applications and hosted servers remain copyleft.

| Tier | Repositories / Directories | License |
| --- | --- | --- |
| **Core libraries, catalogs & core fuzzers** | `totaldrop-core` (`crates/totaldrop-crypto`, `crates/totaldrop-proto`, `crates/totaldrop-core`, `crates/totaldrop-l10n`, `l10n/`), `totaldrop` (core crates, `l10n/`, and `fuzz/` core-only harnesses), `totaldrop-fuzz`, `totaldrop-formal-fuzz` core crates, `totaldrop-windows-bridge`, and `totaldrop-formal-fuzz/fuzz/` *(currently `MIT OR Apache-2.0` on `main`; transition to `GPL-3.0-or-later` is pending in `totaldrop-formal-fuzz#36`)* | `MIT OR Apache-2.0` |
| **Applications, CLI, site, governance & formal models** | `totaldrop` (`app/`, `linux/`, `crates/totaldrop-cli`, `site/`, `formal/`, packaging, tools, docs, CI), `totaldrop-cli`, `totaldrop-cli-bsd` (`crates/totaldrop-cli` and packaging; core crates remain `MIT OR Apache-2.0`), `totaldrop-freebsd`, `totaldrop-openbsd`, `totaldrop-linux`, `totaldrop-android`, `totaldrop-android-tv`, `totaldrop-wearos`, `totaldrop-watchos`, `totaldrop-windows`, `totaldrop-macos`, `totaldrop-ios`, `totaldrop-ipados`, `totaldrop-tvos`, `totaldrop-visionos`, `totaldrop-ios-tvos` (transitional), `totaldrop-web-wasm` (reserved/shelved), `totaldrop-site`, `totaldrop-formal`, `totaldrop-formal-fuzz` (`formal/`, `totaldrop-macos-bridge`, `totaldrop-apple-mobile-bridge`), `totaldrop-app/.github`, `homebrew-tap` | `GPL-3.0-or-later` |
| **Servers, Workers & server fuzzers** | `totaldrop-servers`, `totaldrop/server/` (`totaldrop-rendezvous`, `totaldrop-relay`, Cloudflare Workers, `mail-worker`), `totaldrop/server/fuzz/` (`totaldrop-cli-bsd/server/` is dev-dependency only) | `AGPL-3.0-or-later` (linking `totaldrop-proto` under `MIT OR Apache-2.0`) |

Bundled third-party fonts (`OFL-1.1` in `totaldrop-site` and `totaldrop-android`), copied code (`MIT OR Apache-2.0`, such as Cargokit in `totaldrop-android`), embedded `MIT OR Apache-2.0` core crates/catalogs, and the team profile pictures (`LicenseRef-TotalDrop-Team-Avatars` in `totaldrop-site`) keep their own licenses; see `totaldrop/LICENSING.md` and each repository's `REUSE.toml`.

Per-file machine-readable annotations live in `REUSE.toml` and full license texts live under `LICENSES/` in each repository where present (`.github` has neither `REUSE.toml` nor `LICENSES/`, and `homebrew-tap` has `LICENSES/GPL-3.0-or-later.txt` without `REUSE.toml`).

In this repository (`totaldrop-core`), all protocol crates, localization catalogs, and canonical specifications are dual-licensed under `MIT OR Apache-2.0` (`LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`). Contributions follow an inbound = outbound policy.
