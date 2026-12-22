# Changelog

All notable changes to **AmneziaVPN Exclusion Watcher** are documented in this file.

## [v1.8.0] — 2026-12-22
### Added
- **Expanded Game & Launcher Auto-Discovery (`scanner.py`):** added automatic detection for **Ubisoft Connect** (via Registry `Ubisoft\Launcher\Installs`), **Battlestate Games / BSG Launcher (Escape from Tarkov)**, **EA Games**, **Battle.net / Blizzard**, **Wuthering Waves / Kuro Games**, **Gaijin / War Thunder**, and **Minecraft / TLauncher**, plus corresponding app-grouping root markers.
- **About & Security Card in Settings (`ui_settings.py`, `ui.py`):** displays app version, embedded Ed25519 signing public key fingerprint, active Windows hardening status (`DLL & NTFS ACL Hardening ✓`), and a verified GitHub repository button.

### Changed
- **Code & Documentation Cleanup:** removed ~350+ unused duplicate imports across all modular UI files (`ui*.py`), switched DWM titlebar calls in `ui_helpers.py` to System32-only DLL loading, and updated both `README.md` and `README.en.md` with full security & privacy documentation.

## [v1.7.1] — 2026-12-13
### Security
- **Ed25519 Cryptographic Update Verification (`update_security.py`, `scripts/release_sign.py`):** implemented pure-Python RFC 8032 Ed25519 signature verification with an embedded public key, trusted GitHub HTTPS domain & redirect enforcement, strict TLS >= 1.2, 1–150 MB size limits, full PE (`MZ` + `PE\0\0`) validation, interrupted download detection, anti-downgrade check, and automatic `.sig` generation in CI releases.
- **CMD-Free Self-Updater with Automatic Rollback:** replaced `%TEMP%\amnezia_self_update.cmd` with a direct `--apply-update` helper process (no `cmd.exe`, no shell interpolation), Win32 `WaitForSingleObject` timeout, SHA-256 re-verification, symlink/reparse-point blocking, and automatic `.bak` rollback on failure.
- **Strict JSON Profile Validation:** enforced 2 MB file size limits, strict type/range checks (`poll_interval_seconds` 60–86400), Path Traversal/UNC blocking, SSRF host filtering in `ping_servers`, and guaranteed preservation of AmneziaVPN system protection rules.
- **GeoIP Privacy Controls:** added `geo_ip_enabled` toggle in Settings and explicit user notice when external IP is queried via `ipwho.is` / `ipapi.co`; disabling it skips all third-party GeoIP requests while keeping VPN ping and split-tunnel diagnostics working.
- **Windows Defense-in-Depth (`security_hardening.py`):** added DLL Search-Order Hijacking protection (`SetDllDirectoryW("")`, `LOAD_LIBRARY_SEARCH_SYSTEM32`), native Win32 NTFS ACL hardening on `%LOCALAPPDATA%\AmneziaExclusionWatcher`, ReDoS protection for `noise_regex`, strict `AmneziaVPN.exe` filename/reparse-point verification, environment-variable passing for `.lnk` shortcut resolution, full System32 paths for `tasklist`/`taskkill`, and atomic JSON writes.
- **CI/CD Supply-Chain Hardening (`.github/workflows/build.yml`):** pinned all GitHub Actions to 40-char commit SHAs, enforced least-privilege permissions (`contents: read` globally, `contents: write` only on tag releases), added SHA-256 locked dependencies (`requirements-lock.txt`), `pip-audit`, `bandit`, and automated Ed25519 release signing.

## [v1.7.0] — 2026-12-13
### Added
- **Active Scenario Persistence & Auto-Switch:** tracks `active_scenario` in `config.json`, highlights active scenarios with a Home badge and tray radio checkmarks, and optionally auto-switches to **🎬 Streaming** when `obs64.exe` / Streamlabs / XSplit starts (`auto_switch_streaming`), restoring the previous profile when it exits.
- **Route Inspector (`Routes`):** lists running visible Windows apps with real-time route badges (`Direct` vs `Via VPN`) and reasons (`ExceptApps`, `VPN Rule`, `Default`), allowing 1-click route toggling.
- **Scenario Diff Preview & 1-Click Undo:** previews `+added` / `-removed` bypass changes and VPN rule counts before applying any scenario, and adds an **↩ Undo** button to roll back to the latest timestamped backup.
- **Smart Noise Cleanup (`Clean Noise`):** scans `ExceptApps` for leftover crash reporters, updaters, and helpers and offers a checkbox cleanup modal.
- **Deferred AmneziaVPN Restart (`defer_amnezia_restart`):** writes registry changes without interrupting active calls or games immediately, showing a yellow **Restart Now** banner on Home until convenient.
- **Dynamic Tray Status Badge & Tooltip:** overlays a colored status dot (`connected`, `no_tunnel`, `stopped`, `pending`) onto the tray icon and shows active profile, tunnel, bypass count, and pending state in the tray tooltip.
- **Ping Monitor Alerts & Report Export:** adds a configurable latency alert threshold line (`Alert (ms)`) + alert highlight in **Live Monitor**, plus **Copy Report** across all Ping Test modes.
- **Repository Polish:** modularized UI (`ui_helpers.py`, `ui_dialogs.py`, `ui_home.py`, `ui_bypass.py`, `ui_vpn.py`, `ui_ping.py`, `ui_settings.py`, `ui.py`), added screenshots gallery, automated tag-triggered GitHub Releases with `SHA256SUMS.txt`, Issue templates, and SmartScreen FAQ.

## [v1.6.0] — 2026-12-11
### Added
- **5 Built-in Smart Routing Scenarios + Custom Profiles:** `🎮 Gaming`, `🎬 Streaming`, `⚡ Everyday`, `💼 Work & AI`, and `🛡️ All via VPN` with per-store automatic app discovery.
- **1-Click Self-Updater:** downloads the latest `.exe` from GitHub Releases and performs a clean swap + restart.
- **Network Diagnostics & Split-Tunnel Health Check:** validates `appsSplitTunnelingEnabled` / `appsRouteMode` with a 1-click **Fix** banner and diagnostics modal (external IP/country, DNS servers, client/tunnel state).
- **Native Win32 Drag-and-Drop (`.exe` & `.lnk`)** in Bypass List and Apps via VPN.
- **Grouped Confirmations & Reactive Install Detector** for newly created folders in `watch_dirs`.
- **Extended Game Store Discovery:** GOG Galaxy, Xbox Game Pass (`XboxGames`), VK Play, Lesta, Wargaming, Rockstar, HoYoPlay, PrismLauncher, ModrinthApp, CurseForge.
- **Live Ping Monitor** (sparkline chart + min/avg/max/Jitter + packet loss %).
- **VPN Drop Tray Notification**, dead bypass path highlighting (`⚠` + **Clean Dead**), **Activity Log** (`events.json`), and **`Ctrl+Alt+B` global hotkey**.

## [v1.5.0] — 2026-12-11
### Added
- **Bypass List Manager (`ExceptApps`) & Running Apps Picker** with 1-click **Move to VPN**.
- **Fullscreen DND** using Windows `SHQueryUserNotificationState` + deferred review banner.
- **Live AmneziaVPN Status & Restart Button** on Home.
- **Server Ping Test Overhaul:** Current VPN probe history, Jitter calculation, `★` fastest highlight, Gaming EU/US presets, and VPN quick presets.
- **Directory & Ignore Editors**, timestamped backups (`backups\except_apps_*.json`), JSON profile export/import, and GitHub update checker.

## [v1.4.0] — 2026-12-10
### Added
- Modern **`customtkinter`** UI with Windows DWM titlebar styling and **3 live-switchable themes** (`Amnezia Dark`, `Cyber Neon`, `Windows 11 Fluent`).

## [v1.3.0] — 2026-12-10
### Added
- Unified **5-tab Dashboard** window with **Home** KPI summary cards and navigation pills.

## [v1.2.0] — 2026-12-10
### Added
- Server **Ping Test** (Current VPN & custom servers / `.conf` import) and **RU / EN** bilingual UI.

## [v1.0.0] – [v1.1.0] — 2026-12-09
### Added
- Initial portable AmneziaVPN `ExceptApps` watcher, auto-cleanup of uninstalled apps, single-file `.exe` packaging, and **Apps via VPN** manager.
