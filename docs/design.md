# Design rules

The full brand book lives in the TotalDrop design system. This file holds the binding rules to follow when writing code. Its public summary is the site's brand page (`site/public/brand/`, totaldrop.app/brand); when a rule for the mark, colour, type or buttons changes, that page and the downloadable files (`site/tools/brand-files.mjs --png`) are updated in the same PR.

## 1. Match the system one hundred percent

On every platform, TotalDrop looks like part of that system. Colour, the light or dark theme, the accent colour, the text scale, icons and window behaviour come from the system. The only thing that stays Monochrome Ink is the mark (Beam Drop, ADR 0030) and its Obsidian Ink / Chalk White colours.

When you change the system theme, the app switches to the new theme without a restart.

| Environment | Colour source | Control style and icons | Window |
|---|---|---|---|
| Android 15 and later | Material You (dynamic_color) | Material 3; Expressive pieces as the official `material_ui` package brings them ([decision 0011](decisions/0011-android-material-3-expressive.md)). Enabled today: the icon buttons (Settings, Paste, Remove, Back): pressing turns them into a rounded square, and with "Remove animations" on, the change is instant. The icon buttons in a text field and in a list row are wrapped with `KeepIconButtonVariant`; `material_ui` 1.8.0 drops the variant in these places ([#259](https://github.com/totaldrop-app/totaldrop/issues/259)) | System |
| Omarchy | `~/.local/state/omarchy/current/theme/colors.toml`; read again live when the theme changes | Fusion, colours from the theme | Hyprland draws it; the app draws no frame of its own |
| Hyprland (without Omarchy) | The Qt palette if there is one (hyprqt6engine or qt6ct); otherwise the GTK theme (`gtk.css` by the `gtk-theme` name, with `~/.config/gtk-4.0/gtk.css` on top), light/dark and the accent from the portal (the theme's own accent wins if it has one) | The system Qt style, otherwise Fusion in the GTK manner | Hyprland draws it |
| KDE Plasma | Plasma's Qt palette and `kdeglobals` (accent included) | `org.kde.desktop` (qqc2-desktop-style), Breeze icons | KWin draws it (server-side decorations) |
| GNOME and others | On GNOME the libadwaita palette, elsewhere the GTK theme; on both, `~/.config/gtk-4.0/gtk.css` on top. Light/dark and the accent from the portal; if `gtk.css` gives an accent, it wins. Read again live when the theme or `gtk.css` changes | Fusion in the GTK manner (buttons, fields and switches are drawn like GTK, icons in the text colour) | System |
| Windows 11 (Home & Pro, x86-64 & ARM64) | WinUI 3 / Windows App SDK 1.8 Fluent 2 system resources (`CardBackgroundFillColorDefaultBrush`, `CardStrokeColorDefaultBrush`, `SolidBackgroundFillColorBaseBrush`), live `UISettings` Accent Color, `AdvancedEffectsEnabled`, and `AccessibilitySettings.HighContrast` | Native WinUI 3 Fluent 2 controls, `Segoe UI Variable`, `Segoe Fluent Icons` (`SymbolThemeFontFamily`), dual-theme File Explorer context menu icons (IDs `101`/`102`) | `MicaBackdrop` with `DesktopAcrylicBackdrop` and solid Fluent 2 fallback; `AppWindowTitleBar` tall custom title bar with dynamic LTR/RTL DPI insets and neutral Fluent 2 caption buttons |

After every change, this is checked with screenshots in all of these environments, in the light and the dark theme.

### Language and region

The language, the regional formats and the text direction also come from the system ([decision 0008](decisions/0008-languages-and-regions.md)):

- The interface opens in the system's preferred language; if there is no translation, it falls back to the closest variant, and if there is none, to English.
- Numbers and sizes are formatted by the regional setting, plurals by the rules of the language shown. The code does not use `toStringAsFixed`, a hand-written decimal separator, or hand-written plurals such as "1 file / 2 files".
- In right-to-left languages (Arabic, Persian, Hebrew, Urdu) the layout is mirrored. Icons that show a direction (the back arrow) are mirrored; the mark (Beam Drop) and logos are not.
- Text boxes grow with long translations: in German and Finnish, text can be 30–40% longer than in English; no fixed width is given.
- The transfer code and the verification words are shown in English in every language and isolated left to right (in Flutter `Directionality(textDirection: ltr)` and FSI…PDI inside a sentence; in Qt kept out of `LayoutMirroring`). Automatic capitalisation and correction are off in the code field.
- File names from the other side enter a sentence with direction isolation; the directional control characters in them are made visible.

Besides the light and the dark theme, interface changes are tried in at least one right-to-left language (Arabic) and one CJK language (Japanese).

## 2. The mark: Beam Drop (ADR 0030)

A monochrome droplet bisected by a 45° diagonal beam slit on a 112-unit canvas. The unified silhouette is wholeness (*Total*); the diagonal beam slit conveys direct point-to-point transfer (*Drop*). While a transfer runs, the two halves breathe gently apart diagonally (**Beam Pulse**) with zero rotation.

- **Construction (a 112-unit canvas):**
  - Upper-left half: `M56.00 13.00L77.39 34.39L28.12 83.66A35.00 35.00 0 0 1 31.25 37.75Z`
  - Lower-right half: `M83.88 41.34A35.00 35.00 0 0 1 34.84 90.38Z`
  - Completion droplet: `M56.00 13.00L80.75 37.75A35.00 35.00 0 1 1 31.25 37.75Z`
  - Completion checkmark: `M41 63L52 74L72 52` (stroke width `9`, round caps and joins)
- **Colours (Monochrome Ink):** Obsidian Ink (`#14161D`) on light backgrounds, Chalk White (`#F2F4F8`) on dark backgrounds, and `SystemColorWindowTextColor` / `SystemColorWindowColor` in High Contrast. Single flat tone; no shadow, gradient, outline, or legacy violet fills.
- **Direction:** Never mirrored in right-to-left languages (`FlowDirection="LeftToRight"`); the 45° diagonal beam slit always runs from lower-left to upper-right.

### Motion (Beam Pulse)

While a transfer runs, the upper-left half translates `(-2, -2)` and the lower-right half translates `(+2, +2)` on the 112-unit canvas with **0° rotation**. Web, Android (`mark.dart`), Linux (`Mark.qml`), and Windows 11 (`MainWindow.xaml`, `SendPage.xaml`, `ReceivePage.xaml`) use the same curve and timings:

- **Cycle:** 2.4 seconds, endless (`0.8 s` open on `cubic-bezier(0.65, 0, 0.35, 1)`, `0.8 s` close on `cubic-bezier(0.65, 0, 0.35, 1)`, `0.8 s` rest).
- **Reduce motion:** When system animations are disabled (`UISettings.AnimationsEnabled == false` on Windows 11), the mark stays completely at rest.
