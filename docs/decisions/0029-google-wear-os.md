# 0029: Native Google Wear OS client in a standalone repository sharing the `app.totaldrop` Play listing

- **Status:** Proposed, 7 December 2026 (`#11`)
- **Context:** TotalDrop provides native clients across Linux/SteamOS, Android
  phones/foldables/tablets, Android TV, Windows, macOS, iOS/iPadOS/tvOS, and
  CLI/BSD, all sharing the safe Rust protocol and cryptographic core (`TD0`:
  `CPace` + `Noise XXpsk3` + `ML-KEM-768` + `STREAM`) and the 35-language
  `totaldrop-l10n` catalog. Smartwatches running Google Wear OS are an
  increasingly standalone endpoint (Wi-Fi, LTE, and Bluetooth-proxied IP)
  where users frequently need quick, accountless, post-quantum encrypted
  handoff of short text notes, one-time links, verification codes, and small
  files without pulling out a phone or trusting cloud clipboard services.

  Three architectural questions must be decided before shipping code:
  1. **Repository boundary:** Host Wear OS inside `totaldrop-android` or create
     an isolated `totaldrop-app/totaldrop-wearos` repository under
     [0020](0020-modular-subplatform-matrix.md).
  2. **UI stack, OS floor, and Play distribution:** How to build the watch UI,
     support background transfers under
     [0010](0010-android-background-transfer.md), avoid proprietary Google Play
     Services (GMS), and ship on Google Play alongside `totaldrop-android`.
  3. **Native Rust bridge:** How Kotlin on Wear OS invokes `totaldrop-core`,
     `totaldrop-proto`, and `totaldrop-l10n` without violating the
     `unsafe_code = "forbid"` core invariant.

- **Options Considered:**
  1. **Add `ui-wear-os/` inside `totaldrop-android`:** Shares the Gradle/NDK
     CI tree, but couples Wear OS Compose Material 3 / Tiles / Wear Emulator
     workflows and releases to Flutter (`ui-m3-expressive`) and Android TV
     (`ui-android-tv`), slowing CI and conflating release cadences.
  2. **Separate `totaldrop-app/totaldrop-wearos` repository with separate
     `applicationId = "app.totaldrop.wear"`:** Clean toolchain isolation, but
     splits Play Store discoverability/ratings and requires maintaining a
     second `assetlinks.json` App Links entry.
  3. **Separate `totaldrop-app/totaldrop-wearos` repository sharing
     `applicationId = "app.totaldrop"` on Google Play's Wear OS form-factor
     track (Selected):** Combines full CI/toolchain/release isolation with a
     unified Google Play listing, automatic App Links verification against the
     existing `totaldrop.app/.well-known/assetlinks.json` (requiring a Wear OS
     `AndroidManifest.xml` `VIEW` / `DEFAULT` / `BROWSABLE` intent filter for
     `https://totaldrop.app` with `android:autoVerify="true"`), and a dedicated
     non-overlapping `versionCode` range (`30_000_000+`).

- **Decision:**
  1. **Standalone Repository (`totaldrop-app/totaldrop-wearos`):**
     Provision `totaldrop-wearos` as the 12th modular repository under
     `totaldrop-app`, amending [0020](0020-modular-subplatform-matrix.md) with
     four isolated sub-platform × CPU units (`wear-play-aab/universal`,
     `wear-apk/arm64-v8a`, `wear-apk/armeabi-v7a`, `wear-apk/x86_64`), bringing
     the modular ecosystem to `12` repositories and `57` active client targets
     (`+1` reserved `totaldrop-web-wasm`).
  2. **Single Google Play Listing (`applicationId = "app.totaldrop"`):**
     - Declare `<uses-feature android:name="android.hardware.type.watch" />`
       (never `android:required="false"`) and
       `<meta-data android:name="com.google.android.wearable.standalone" android:value="true" />`.
     - Declare an App Links `VIEW` / `DEFAULT` / `BROWSABLE` intent filter
       (`android.intent.action.VIEW` with both
       `android.intent.category.DEFAULT` and
       `android.intent.category.BROWSABLE`) for host
       `totaldrop.app` (`https://totaldrop.app`) with
       `android:autoVerify="true"` in the Wear OS `AndroidManifest.xml` so
       Android verifies against `https://totaldrop.app/.well-known/assetlinks.json`
       instead of falling back to the system chooser.
     - Reserve a dedicated build-major monotonic `versionCode` encoding that
       cannot collide with `totaldrop-android` phone/foldable/tablet builds
       (`< 10_000_000`) and remains strictly increasing across every release
       channel (`30_000_000 + wearBuild * 10 + channelDigit`):
       - Play Wear OS `.aab` (`channelDigit = 0`): `30_000_000 + wearBuild * 10`
         (starting at `30_000_010` for `0.1.0-beta.1+1`).
       - Standalone split `.apk`: `30_000_000 + wearBuild * 10 + abiDigit`
         (`armeabi-v7a` = `1`, `arm64-v8a` = `2`, `x86_64` = `4`), so every
         build `N + 1` on Play or split APK sorts strictly above every build `N`
         package.
     - Maintain an independent component SemVer (`wearos-v0.1.0-beta.1`,
       tracked in `versions.json`).
  3. **100% Native Wear OS Material 3 Expressive UI & SDK Floor:**
     - Build exclusively with Kotlin and official Jetpack Compose for Wear OS
       Material 3 (`androidx.wear.compose:compose-material3`,
       `compose-foundation`, `compose-navigation`), Wear Tiles
       (`Material3TileService` + `androidx.wear.protolayout:protolayout-material3`),
       Watch Face shortcut complication, and `androidx.wear:wear-ongoing`.
     - Set `minSdk = 34` (Wear OS 5 / Android 14), `compileSdk = 36`, and
       `targetSdk = 36` (Wear OS 6 / Android 16). Setting `minSdk = 34`
       enables [0010](0010-android-background-transfer.md) user-initiated
       data-transfer jobs (`RUN_USER_INITIATED_JOBS`) without needing a
       `dataSync` foreground service Play declaration, while exceeding Google
       Play's August 2026 Wear OS `targetSdk >= 35` floor.
     - Adhere strictly to [design.md](../design.md): true black OLED `#000000`
       surfaces, system dynamic accent with Aurora dark fallback (`#A68BFF`),
       zero shadows or gradients, unmirrored Monochrome Ink **Beam Drop** mark
       with `reduceMotion`-aware **2.4 s Beam Pulse** transfer motion (per
       `totaldrop` ADR 0030, `totaldrop#839`, which replaced the retired Köşe
       mark and 3.2 s quarter-turn motion while retaining the brand rules of
       [0012](0012-name-and-mark.md)), rotary crown/bezel scrolling, and
       round-screen safe insets (including inscribed square framing for QR
       codes).
  4. **Zero GMS & Standalone Encrypted Transport:**
     - Exclude all proprietary Google Play Services libraries (no
       `play-services-wearable`, no `play-services-basement`, no Firebase, no
       `AD_ID`, and no `androidx.wear:wear-remote-interactions`, whose runtime
       POM pulls in `play-services-wearable` and `play-services-basement`).
       Verify the resolved release dependency graph contains zero
       `com.google.android.gms:*` artifacts in CI.
     - Cross-device handoff with a phone or desktop uses TotalDrop's own
       zero-GMS `TD0` protocol directly (short one-time code, watch-displayed
       QR code, or standard `https://totaldrop.app/...` links) with no
       Play Services Wearable Data Layer bridge.
     - Communicate directly over Watch Wi-Fi, LTE, or Bluetooth-proxied IP
       using TotalDrop's standard `TD0` protocol. During active transfers,
       temporarily request a high-bandwidth Wi-Fi network via
       `ConnectivityManager.requestNetwork` and release it immediately on
       completion or stop to preserve battery.
     - Strip `RECORD_AUDIO`, `CAMERA`, location, `BODY_SENSORS`, Bluetooth
       scan/connect, and advertising ID permissions via `tools:node="remove"`
       and assert the merged manifest in CI.
  5. **Audited Rust JNI Boundary (`crates/totaldrop-wear-jni`):**
     - Core crates (`totaldrop-crypto`, `totaldrop-proto`, `totaldrop-core`,
       `totaldrop-l10n`) remain `unsafe_code = "forbid"` (`MIT OR Apache-2.0`).
     - A thin `crates/totaldrop-wear-jni` crate (`GPL-3.0-or-later`) with
       `unsafe_op_in_unsafe_fn = "deny"` and `undocumented_unsafe_blocks = "deny"`
       exposes transfer sessions, link parsing, BiDi sanitization, and all 35
       `totaldrop-l10n` catalogs via an opaque monotonic `u64` handle table
       (never passing raw pointers across JNI) wrapped in
       `std::panic::catch_unwind`.
     - Compile 16 KB ELF page-aligned (`-Wl,-z,max-page-size=16384`) `.so`
       libraries for `arm64-v8a` and `x86_64` (plus 4 KB NEON `armeabi-v7a`)
       with `useLegacyPackaging = false`, verified by `llvm-readelf` and
       16 KB zip-alignment checks in CI.
  6. **Wear-Specific Security Hardening (External Link/Intent Safety + Wrist Privacy):**
     - Enforce explicit-intent filtering, Rust `TransferCode::from_link`
       parsing, no auto-connect, and active-session isolation so untrusted
       external links or intents can only pre-fill a code or draft and never
       auto-connect or disrupt an active transfer (tracked as `T19` in the
       upstream `totaldrop` threat model,
       [`docs/tehdit-modeli.md`](https://github.com/totaldrop-app/totaldrop/blob/main/docs/tehdit-modeli.md),
       rather than in `totaldrop-core/docs/threat-model.md`).
     - Apply `FLAG_SECURE` to code, QR, SAS verification, and received-text
       screens so secrets never leak into recents snapshots.
     - Redact transfer codes, QR codes, filenames, and received text in
       Always-On Ambient Mode (`LocalAmbientModeManager`), showing only the
       static Beam Drop mark and floor-rounded regional percentage.
     - Default incoming offer focus to **Decline** and prohibit binding
       one-handed gestures (`Modifier.oneHandedGesture`) to offer acceptance.

- **Consequences:**
  - `totaldrop-app/totaldrop-wearos` requires standard organization governance:
    co-maintainer `CODEOWNERS` (`@ozdil`, `@sadikkuzu`), `main` + `main review`
    rulesets, `play-release` approval-gated environment, and Organization
    Project #1 (`totaldrop-kanban`) integration.
  - [0020](0020-modular-subplatform-matrix.md), [design.md](../design.md), and
    [versioning.md](../versioning.md) are updated in this change to include
    `totaldrop-wearos`; updating `totaldrop-app/.github/profile/README.md` is
    tracked separately in the organization profile repository.
  - Wear OS 3 (API 30) and Wear OS 4 (API 33) devices that have not upgraded
    to Wear OS 5+ are not targeted, matching TotalDrop's security-supported OS
    floor policy.

- **Review Condition:** Revisit if Google Play changes multi-form-factor
  `versionCode` policies, introduces Wear OS 7 API changes requiring
  `compileSdk 37+`, or if `totaldrop-android/ui-android-tv` consolidates onto a
  shared `totaldrop-android-jni` crate published from `totaldrop-core`.
