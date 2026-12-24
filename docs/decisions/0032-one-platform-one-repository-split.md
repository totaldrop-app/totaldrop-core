# 0032: One-platform-one-repository split and wearable/spatial platform repositories

- **Status:** Proposed, 24 December 2026 (`#12`)
- **Amends:** [0020](0020-modular-subplatform-matrix.md) (coordinated with `totaldrop` ADR `0025`, *Modular Repositories*, and [0029](0029-google-wear-os.md), *Google Wear OS*)
- **Context:** [0020](0020-modular-subplatform-matrix.md) decomposed TotalDrop from a single monorepo into 11 modular repositories (`53` active sub-platform × CPU units plus reserved `totaldrop-web-wasm`). While that isolated desktop and server toolchains cleanly, four repositories still bundled distinct platform lifecycles, store listings, or CI matrices:
  - `totaldrop-ios-tvos` combined iOS, iPadOS, and tvOS apps and store tracks.
  - `totaldrop-android` combined mobile/tablet/foldable Flutter UI with the separate Android TV client.
  - `totaldrop-cli-bsd` combined the cross-platform headless CLI with FreeBSD and OpenBSD Ports packaging.
  - `totaldrop-formal-fuzz` combined symbolic Tamarin Prover models (`formal/`) with continuous `cargo-fuzz` harnesses (`fuzz/`).

  In parallel, three new form-factor repositories were initialized for dedicated wearable and spatial targets: Google Wear OS ([0029](0029-google-wear-os.md)), Apple watchOS, and Apple visionOS.

  The core question is whether to keep those four combined repositories or complete a strict **one-platform-one-repository** split while documenting the real maintenance and bus-factor trade-offs raised during review of `totaldrop-app/totaldrop#553`.

- **Options Considered:**
  1. **Keep the 11-repository layout from [0020](0020-modular-subplatform-matrix.md):** Lower repository count, but couples unrelated Apple/Android/BSD store cadences, mixes Tamarin CI dependencies with `cargo-fuzz` nightly builds, and blurs issue ownership for new contributors.
  2. **Merge everything back into one monorepo:** Single atomic PR across platforms, but loses per-platform CI/toolchain isolation, store release autonomy, and least-privilege GitHub environment boundaries.
  3. **Adopt a one-platform-one-repository layout with non-destructive transitions and shared guardrails (Selected):** Split the four combined repositories into single-purpose repositories and keep new wearable/spatial platforms isolated from day one.

- **Decision:** Option 3.

  ### Split Repositories
  | Legacy Combined Repository | Standalone Target Repositories | Notes |
  | --- | --- | --- |
  | `totaldrop-ios-tvos` | `totaldrop-ios`, `totaldrop-ipados`, `totaldrop-tvos` | Code migration PRs (`#2`) merged; legacy repo stays non-destructively open until remaining PRs/issues close or transfer (`totaldrop-ios-tvos#19`). |
  | `totaldrop-android` | `totaldrop-android` (mobile/tablet/foldable), `totaldrop-android-tv` | Non-destructive transition tracked in `totaldrop-android#9` and `totaldrop-android-tv#1`. |
  | `totaldrop-cli-bsd` | `totaldrop-cli`, `totaldrop-freebsd`, `totaldrop-openbsd` | Non-destructive transition tracked in `totaldrop-cli-bsd#9`, `totaldrop-cli#1`, `totaldrop-freebsd#1`, and `totaldrop-openbsd#1`. |
  | `totaldrop-formal-fuzz` | `totaldrop-formal`, `totaldrop-fuzz` | Non-destructive transition tracked in `totaldrop-formal-fuzz#13`, `totaldrop-formal#1`, and `totaldrop-fuzz#1`. |

  ### Newly Initialized Platform Repositories
  - **`totaldrop-wearos`:** Native Kotlin / Jetpack Compose Material 3 Google Wear OS client sharing the `app.totaldrop` Play listing ([0029](0029-google-wear-os.md)).
  - **`totaldrop-watchos`:** Apple watchOS companion client (Milestone M0 planning).
  - **`totaldrop-visionos`:** Apple visionOS spatial client (Milestone M0 planning).

  ### Shared Cross-Repository Governance & Safety Guardrails
  - **Single Source of Truth (`totaldrop-core`):** All cryptography, wire protocol parsers, `totaldrop-l10n`, 35-language catalogs, and canonical ADRs live exclusively in `totaldrop-core` (`unsafe_code = "forbid"`). Client and fuzz repositories sync from it rather than forking crypto.
  - **Mandatory Mutual Review (`CODEOWNERS`):** Every repository carries `.github/CODEOWNERS` (`* @sadikkuzu @ozdil`), enforces linear rebase-only merges with zero bypass actors, and requires green `CI` plus co-maintainer `APPROVED` review before merging onto `main`.
  - **Mandatory Fuzzing (`totaldrop-fuzz`):** Every new wire, manifest, IPC, or config parser requires unit tests asserting exact error variants and a corresponding `cargo-fuzz` harness (landing in `totaldrop-formal-fuzz` during transition, then `totaldrop-fuzz` post-cutover).
  - **Unified Tracking (Project #1 Kanban):** `totaldrop-app/.github`'s `project-board.yml` discovers organization repositories dynamically via `repository_dispatch` (`sync-project-board`) and a 15-minute schedule cron — no hard-coded repository count is assumed.
  - **Non-Destructive Cutover:** No legacy combined repository is archived or deleted until its standalone replacements carry green CI, migrated code, and resolved or transferred PRs/issues.

- **Trade-Offs & Mitigations (per `totaldrop#553` review):**
  - **Higher cross-repo drift & sync overhead:** More repositories mean core/dependency bumps and security fixes (e.g., `serde_json`, `curve25519-dalek`, `CODEOWNERS`, SPDX headers) must fan out across more trees. *Mitigation:* `tools/sync_upstream_delta.py`, automated Dependabot alerts, pinned toolchain versions (`docs/development.md`), and periodic org-wide security/CI audits.
  - **Bus-factor & maintainer review load:** Two Core Maintainers reviewing across ~20 repositories increases context-switching cost and risks stale satellite PRs. *Mitigation:* Keep unstarted platforms (`watchos`, `visionos`, `web-wasm`) lightweight/shelved until staffed, batch routine governance PRs, and never create premature empty-repo references.
  - **No atomic multi-repo PRs:** Protocol changes cannot commit server + core + all clients in one SHA. *Mitigation:* Preserve wire compatibility via additive versioning, land `totaldrop-core` first, and sync downstream clients explicitly with versioned pins.
  - **Duplicated vendored bridges during transition:** Transitional copies (e.g., `totaldrop-apple-mobile-bridge` in `totaldrop-formal-fuzz`, `totaldrop-ios`, `totaldrop-ipados`, and `totaldrop-tvos`) can drift silently if edited independently. *Mitigation:* Treat platform repos as canonical sources for bridge code and verify SHA parity when syncing fuzz harnesses (see `totaldrop-formal-fuzz#16`).

- **Consequences:**
  - Every shipping platform and verification suite gains an isolated repository, issue queue, store/packaging workflow, and least-privilege secret environment.
  - Contributor onboarding and Project #1 Kanban assignment map 1:1 to a single platform without pulling unrelated SDKs or CI failures.
  - Cross-repo documentation updates (`docs/architecture.md`, [0020](0020-modular-subplatform-matrix.md), `docs/development.md`) stay incremental as each migration PR lands (coordinated with `totaldrop-core#28` for the Apple split).
