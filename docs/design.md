# Design rules

The full brand book lives in the TotalDrop design system. This file holds the binding rules to follow when writing code. Its public summary is the site's brand page (`site/public/brand/`, totaldrop.app/brand); when a rule for the mark, colour, type or buttons changes, that page and the downloadable files (`site/tools/brand-files.mjs --png`) are updated in the same PR.

## 1. Match the system one hundred percent

On every platform, TotalDrop looks like part of that system. Colour, the light or dark theme, the accent colour, the text scale, icons and window behaviour come from the system. The Aurora palette is used only when the system gives no colour at all. On the website, the Mineral surface and colour system is used ([`totaldrop` ADR 0022](https://github.com/totaldrop-app/totaldrop/blob/main/docs/kararlar/0022-mineral-web-design-system.md)) rather than as a fallback. The only thing that does not change is the mark (**Beam Drop**) and its Monochrome Ink colours (per [`totaldrop` ADR 0030](https://github.com/totaldrop-app/totaldrop/blob/main/docs/kararlar/0030-monochrome-beam-drop-mark.md), [`totaldrop#839`](https://github.com/totaldrop-app/totaldrop/issues/839), replacing the retired Köşe mark).

When you change the system theme, the app switches to the new theme without a restart.

| Environment | Colour source | Control style and icons | Window |
|---|---|---|---|
| Android 15 and later | Material You (dynamic_color) | Material 3; Expressive pieces as the official `material_ui` package brings them ([decision 0011](decisions/0011-android-material-3-expressive.md)). Enabled today: the icon buttons (Settings, Paste, Remove, Back): pressing turns them into a rounded square, and with "Remove animations" on, the change is instant. The icon buttons in a text field and in a list row are wrapped with `KeepIconButtonVariant`; `material_ui` 1.8.0 drops the variant in these places ([#259](https://github.com/totaldrop-app/totaldrop/issues/259)) | System |
| Google Wear OS 5 and later | Wear OS dynamic colour (`dynamicColorScheme`) on true black OLED `#000000`, falling back to Aurora dark (`#A68BFF`) | Native Jetpack Compose for Wear OS Material 3 (`androidx.wear.compose:compose-material3`, rotary crown/bezel scrolling, round-screen safe insets, ambient redaction; [decision 0029](decisions/0029-google-wear-os.md)) | Full-screen watch surface (`AppScaffold` / `ScreenScaffold`) |
| Omarchy | `~/.local/state/omarchy/current/theme/colors.toml`; read again live when the theme changes | Fusion, colours from the theme | Hyprland draws it; the app draws no frame of its own |
| Hyprland (without Omarchy) | The Qt palette if there is one (hyprqt6engine or qt6ct); otherwise the GTK theme (`gtk.css` by the `gtk-theme` name, with `~/.config/gtk-4.0/gtk.css` on top), light/dark and the accent from the portal (the theme's own accent wins if it has one) | The system Qt style, otherwise Fusion in the GTK manner | Hyprland draws it |
| KDE Plasma | Plasma's Qt palette and `kdeglobals` (accent included) | `org.kde.desktop` (qqc2-desktop-style), Breeze icons | KWin draws it (server-side decorations) |
| GNOME and others | On GNOME the libadwaita palette, elsewhere the GTK theme; on both, `~/.config/gtk-4.0/gtk.css` on top. Light/dark and the accent from the portal; if `gtk.css` gives an accent, it wins. Read again live when the theme or `gtk.css` changes | Fusion in the GTK manner (buttons, fields and switches are drawn like GTK, icons in the text colour) | System |
| Windows 11 *(planned — `totaldrop-windows`, [decision 0016](decisions/0016-windows-microsoft-store.md))* | WinUI 3 / Windows App SDK 1.8: Fluent 2 system brushes, live accent and high contrast (`UISettings`, `ThemeSettings`) | Native WinUI 3 Fluent 2 controls, `Segoe UI Variable`, `Segoe Fluent Icons`, dual-theme File Explorer context menu icons | `MicaBackdrop` with `DesktopAcrylicBackdrop` and solid Fluent 2 fallback; `AppWindowTitleBar` custom title bar with dynamic LTR/RTL DPI insets and neutral Fluent 2 caption buttons |

After every change, this is checked with screenshots in all of these environments, in the light and the dark theme.

### Language and region

The language, the regional formats and the text direction also come from the system ([decision 0008](decisions/0008-languages-and-regions.md)):

- The interface opens in the system's preferred language; if there is no translation, it falls back to the closest variant, and if there is none, to English.
- Numbers and sizes are formatted by the regional setting, plurals by the rules of the language shown. The code does not use `toStringAsFixed`, a hand-written decimal separator, or hand-written plurals such as "1 file / 2 files".
- In right-to-left languages (Arabic, Persian, Hebrew, Urdu) the layout is mirrored. Icons that show a direction (the back arrow) are mirrored; the mark (**Beam Drop**) and logos are not.
- Text boxes grow with long translations: in German and Finnish, text can be 30–40% longer than in English; no fixed width is given.
- The transfer code and the verification words are shown in English in every language and isolated left to right (in Flutter `Directionality(textDirection: ltr)` and FSI…PDI inside a sentence; in Qt kept out of `LayoutMirroring`). Automatic capitalisation and correction are off in the code field.
- File names from the other side enter a sentence with direction isolation; the directional control characters in them are made visible.

Besides the light and the dark theme, interface changes are tried in at least one right-to-left language (Arabic) and one CJK language (Japanese).

## 2. The mark: Beam Drop

Per [`totaldrop` ADR 0030](https://github.com/totaldrop-app/totaldrop/blob/main/docs/kararlar/0030-monochrome-beam-drop-mark.md) ([`totaldrop#839`](https://github.com/totaldrop-app/totaldrop/issues/839), superseding the retired Köşe mark and 3.2 s quarter-turn motion while retaining the brand rules of [decision 0012](decisions/0012-name-and-mark.md)), the mark is **Beam Drop**: an upright geometric droplet cleanly bisected by a 45° diagonal negative-space beam separating the upper-left sender half from the lower-right receiver half. The master file is `app/assets/logo.svg`; Android icons are generated from it by `packaging/render-icons.sh`, and the site's `favicon.ico`, `apple-touch-icon.png`, and downloadable brand assets (`site/public/brand/`) by `site/tools/favicons.mjs` and `site/tools/brand-files.mjs --png`.

- **Construction (a `0 0 112 112` canvas):** an upright droplet (`70 × 84.5` units: circular belly centred at `(56, 62.5)` with radius `35`, 90° tangents rising from `(31.25, 37.75)` and `(80.75, 37.75)` to apex `(56, 13.00)`) bisected by a 45° diagonal negative-space beam (`x + y = 118.5`, `9.5` units perpendicular width). Canonical path (two disjoint closed subpaths requiring no special fill rule): `M56.00 13.00L77.39 34.39L28.12 83.66A35.00 35.00 0 0 1 31.25 37.75ZM83.88 41.34A35.00 35.00 0 0 1 34.84 90.38Z`.
- **Colours (Monochrome Ink):** Obsidian Ink `#14161D` on light grounds (`#F7F7F5` Mineral Alabaster, `16.8:1` contrast) and Chalk White `#F2F4F8` on dark grounds (`#0F1116` Mineral Obsidian, `17.2:1` contrast). A single flat colour; no shadow, gradient, blur, or outline.
- **App icon:** Chalk White mark (`#F2F4F8`) on an Obsidian Ink (`#14161D`) rounded squircle (`0.68` scale on a `128 × 128` desktop squircle; `0.59` scale on Android's `108 dp` adaptive icon canvas, keeping max apex reach at `25.37 dp`, inside the `72 dp` circle mask).
- **Done badge:** in the completed (`done`) state, the two halves unite into the intact droplet (`M56.00 13.00L80.75 37.75A35.00 35.00 0 1 1 31.25 37.75Z`) with a centred inverse check (`M41 63L52 74L72 52`).
- **Clear space and minimum size:** at least `21` units of clear space on every side; minimum size `16 px`. No separate simplified drawing is needed for small sizes. Do not frame or ring the droplet.
- **Never:** fill in or delete the 45° diagonal beam, stretch or squash the droplet out of proportion, rotate the upright droplet, paint it another colour outside Monochrome Ink / monochrome system layers, add shadows or gradients, put it inside a frame or ring, or animate it while resting.
- **Direction:** not mirrored in right-to-left languages.

### Motion

#### In-app active transfer motion: Beam Pulse ([`totaldrop#840`](https://github.com/totaldrop-app/totaldrop/issues/840))

Inside client apps (Android and Linux per [`totaldrop` ADR 0030](https://github.com/totaldrop-app/totaldrop/blob/main/docs/kararlar/0030-monochrome-beam-drop-mark.md); Wear OS per proposed [decision 0029](decisions/0029-google-wear-os.md); Apple and Windows planned) while a transfer is actively running, the upright droplet never rotates; instead, its two halves breathe apart and back together diagonally across the 45° transfer beam:

- **Cycle:** `2.4 s`, endless while actively transferring.
- **Phases:** `800 ms` open to `2.0` units per axis, `800 ms` close to `0`, `800 ms` rest (`cubic-bezier(0.65, 0, 0.35, 1)`).
- **Idle / Done / Reduce motion:** stays completely motionless when idle, in the `done` state, or when the system reduced-motion setting is enabled.

#### Website hero motion (`Phone ↓ PC` → motionless mark)

On `totaldrop.app`, a zero-dependency 60 fps analytical SVG fluid solver (`site/public/app.js`, strict CSP with zero inline styles) plays a one-shot `3.55 s` sequence where a droplet pinches off from a minimalist phone, falls directly into a minimalist desktop display with recoil/crown/ripple/rebound physics, and settles into the centered, motionless **Beam Drop** mark (`0%` idle CPU; `requestAnimationFrame` stops at `3.55 s`, replayable on click/tap or keyboard). No brand logos (platform or manufacturer logos such as Apple, Android, or Windows) are used: the minimalist phone and desktop silhouettes use neutral geometric hardware outlines. Under `prefers-reduced-motion: reduce` or with JavaScript disabled, the motionless **Beam Drop** mark renders immediately with zero layout shift.
