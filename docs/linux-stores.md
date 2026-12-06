# Linux Stores and Package Repositories

This document summarizes how TotalDrop prepares, validates, and publishes
submissions for every major Linux software store and package repository
(Epic `totaldrop-app/totaldrop#726`, `totaldrop-app/totaldrop#789`,
[ADR 0012](decisions/0012-name-and-mark.md),
[ADR 0014](decisions/0014-steam-deck.md), and
[ADR 0015](decisions/0015-package-managers.md)).

## Distribution Policy (ADR 0015)

- **CI-built binary channels (Option 3):** GitHub Actions release workflows
  are the single source of binaries, `SHA256SUMS`, and Sigstore OIDC build
  provenance (`.sigstore.json`). AUR `totaldrop-bin` (4 arches), self-hosted
  signed APT/RPM repositories (`pkg.totaldrop.app`), Snap Store uploads,
  `totaldrop-app/homebrew-tap`, and AppImageHub/AM distribute those exact
  CI-built artifacts.
- **User-built source channels:** AUR `totaldrop`, the root Nix Flake
  (`flake.nix`), Nixpkgs (`pkgs/by-name/to/totaldrop/package.nix`), and
  `crates.io` distribute pinned source metadata.
- **Named distribution build-farm channels (threat model T15):** Flathub
  (`app.totaldrop.TotalDrop`), Omarchy Package Repository
  (`omacom/omarchy-pkgs`), Fedora COPR, openSUSE Build Service (OBS), and
  Alpine `aports` build from pinned GitHub release tags on their own
  infrastructure and sign with their own repository keys. Every recipe owned
  by TotalDrop is also built or linted in our CI on every PR.

## Store and Repository Matrix

| Store / Repository | Target Distributions / Software Centers | Architectures | Build Source |
| --- | --- | --- | --- |
| **AUR (`totaldrop`, `totaldrop-bin`)** | Arch, EndeavourOS, Manjaro, CachyOS, Garuda, Chaotic-AUR, **Omarchy (`Install > AUR`)** | `x86_64`, `aarch64`, `armv7h`, `riscv64` | Source / CI binary |
| **Omarchy Package Repo (`omacom/omarchy-pkgs`)** | **Omarchy (`Install > Package` / `omarchy pkg add totaldrop`)** | `x86_64`, `aarch64` | Omarchy build farm (`pkgs.omarchy.org`) |
| **Flathub (`app.totaldrop.TotalDrop`)** | GNOME Software, KDE Discover, Steam Deck / SteamOS Discover, Linux Mint, Pop!\_OS COSMIC Store, Universal Blue Bazaar | `x86_64`, `aarch64` | Flathub buildbot (ADR 0014) |
| **Snap Store (`snapcraft.io/totaldrop`)** | Ubuntu App Center, Kubuntu, Ubuntu flavors | `amd64` | CI-built strict `core24` `.snap` |
| **Self-Hosted Signed APT Repo (`pkg.totaldrop.app/apt`)** | Debian, Ubuntu, Mint, Pop!\_OS, Zorin, Elementary, Kali, Raspberry Pi OS, MX Linux | `amd64`, `arm64`, `armhf`, `ppc64el`, `riscv64`, `s390x` | CI-built `.deb` + GPG `InRelease` |
| **Self-Hosted Signed RPM Repo (`pkg.totaldrop.app/rpm`)** | Fedora, RHEL/Rocky/Alma, Nobara, openSUSE Tumbleweed/Leap | Fedora: 4 arches; openSUSE: 6 arches | CI-built `.rpm` + GPG `repomd.xml.asc` |
| **Fedora COPR & openSUSE OBS** | `dnf copr enable` / `software.opensuse.org` one-click install | Distro-native matrix | COPR / OBS build farm |
| **Homebrew / Linuxbrew Tap (`totaldrop-app/homebrew-tap`)** | Linuxbrew (Silverblue, Bazzite, Bluefin, WSL, Ubuntu) & macOS | `x86_64`, `aarch64` Linux musl + universal macOS | CI-built `cli-v*` archives |
| **Nixpkgs (`pkgs/by-name/to/totaldrop/package.nix`)** | NixOS, Home Manager, `search.nixos.org` | Linux Qt 6 platforms | Nixpkgs / Hydra source build |
| **Alpine `aports` (`testing/totaldrop/APKBUILD`)** | Alpine Linux, postmarketOS | `x86_64`, `aarch64`, `armv7`, `ppc64le`, `riscv64`, `loongarch64` | Alpine builders |
| **AppImageHub & Gear Lever / AM (AppMan)** | AppImageHub catalog, Gear Lever, AppImageLauncher, `am -i totaldrop` | `x86_64`, `aarch64`, `armhf` | CI-built `.AppImage` |
| **crates.io & `cargo-binstall`** | Rust toolchain users (`cargo binstall totaldrop-cli`) | All 8 Linux CLI arches + macOS + Windows | CI-built (`binstall`) / source (`crates.io`) |
