# AmneziaVPN Exclusion Watcher

[![Windows 10/11](https://img.shields.io/badge/Windows-10%20%2F%2011-0078D6?logo=windows&logoColor=white)](https://github.com/tvepz33/amnezia-exclusion-watcher)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Build Windows EXE](https://github.com/tvepz33/amnezia-exclusion-watcher/actions/workflows/build.yml/badge.svg)](https://github.com/tvepz33/amnezia-exclusion-watcher/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981.svg)](LICENSE)
[![Latest Release](https://img.shields.io/github/v/release/tvepz33/amnezia-exclusion-watcher?label=Release&color=2DD4BF)](https://github.com/tvepz33/amnezia-exclusion-watcher/releases/latest)

[🇷🇺 Русский](README.md) | **🇬🇧 English**

A lightweight, portable single-file Windows utility (`.exe`) that automates application-based split tunneling in **AmneziaVPN**.

---

## Screenshots

| Home (Cyber Neon, RU) | Home (Windows 11 Fluent, EN) |
| :---: | :---: |
| ![Home Cyber Neon](assets/screenshots/home_cyber.png) | ![Home Windows 11 Fluent](assets/screenshots/home_fluent.png) |

| Live Ping Monitor (Amnezia Dark) |
| :---: |
| ![Live Ping Monitor](assets/screenshots/ping_live.png) |

---

## Why This Tool Exists

In **AmneziaVPN for Windows**, application-based split tunneling only works in bypass/exclusion mode (*"apps from the list work without VPN"*). If you want only specific apps (for example, **Chrome, Telegram, Discord**) to go through the VPN while keeping all games and other desktop apps direct for lowest latency, you otherwise have to manually add every newly installed or updated game and clean up uninstalled ones.

**AmneziaVPN Exclusion Watcher** automates this workflow:

- **Detects newly installed & updated apps/games** (hourly by default + real-time **reactive install detector**) and always asks for your confirmation before adding them to AmneziaVPN's bypass list (with **smart per-game/folder grouping**).
- **Smart update handling:** detects versioned-folder updates (such as `EA Desktop`) and offers to replace the outdated path with the new one.
- **Automatic cleanup, dead-path detection & Smart Noise Cleanup:** removes uninstalled/deleted apps from both AmneziaVPN's `ExceptApps` list and the local state cache (with safeguards against temporarily unmounted/offline drives), highlights dead paths with `⚠` (**Clean Dead** button), and finds leftover crash reporters/updaters via **Clean Noise**.
- **Unified Main Window (Modular Architecture, 5 Tabs):** a clean **Home** hub with KPI summary cards, **live AmneziaVPN status** (client, service, active tunnel), **Route Inspector (`Routes`)** showing whether each running app is going Direct or via VPN with 1-click toggling, **Activity Log**, and one-click restart button, plus **Bypass List**, **Apps via VPN**, **Ping Test**, and **Settings** (closing `✕` minimizes to the system tray).
- **5 Built-in Scenario Profiles + Diff Preview, 1-Click Undo & Streaming Auto-Switch:** switch in 1 click from Home or the tray **Scenarios** submenu between built-in routing presets (**🎮 Gaming**, **🎬 Streaming**, **⚡ Everyday**, **💼 Work & AI**, **🛡️ All via VPN**) or custom profiles with an **✓ Active** badge, **Diff Preview** modal (`+added` / `-removed`), **↩ Undo** rollback button, and optional auto-switching to **🎬 Streaming** when OBS / Streamlabs / XSplit launches.
- **Deferred AmneziaVPN Restart:** `defer_amnezia_restart` lets you save registry edits silently without interrupting an active voice call or match, surfacing a **Restart Now** banner on Home until you are ready.
- **Dynamic Tray Status Badge & Detailed Tooltip:** overlays a live status dot on the tray icon (🟢 VPN active, 🟡 no tunnel, 🔴 stopped / split-tunnel error, 🔵 pending DND items) and displays the active profile, tunnel, and bypass count on hover.
- **Network Diagnostics & Split-Tunneling Integrity Check:** automatically checks AmneziaVPN registry settings (`appsSplitTunnelingEnabled` / `appsRouteMode`) with a 1-click **Fix** banner, plus a **Network Diagnostics** dialog (external IP/country, active DNS servers, client/service & tunnel state).
- **Do Not Disturb (DND) & VPN Drop Alerts:** detects fullscreen apps via Windows API (`SHQueryUserNotificationState`), defers popup prompts until exit with a **Review Now** banner, and notifies you in the system tray if the active VPN tunnel drops unexpectedly.
- **Bypass List Manager (`ExceptApps`), Running Picker & Drag-and-Drop:** live search across current AmneziaVPN exclusions, drag-and-drop `.exe` files or `.lnk` shortcuts directly into the window, **From Running...** picker from visible Windows apps, global hotkey **`Ctrl+Alt+B`** to add the active foreground app, remove entries, or move selected apps to **Route via VPN** in one click.
- **3 Live-Switchable Visual Themes** (**Amnezia Dark**, **Cyber Neon**, **Windows 11 Fluent**): modern UI built on `customtkinter` + Windows DWM titlebar theming with instant switching from the window header, Settings tab, or tray menu, persisted in `config.json`.
- **Convenient "Apps via VPN" Tab:** add apps by name, `.exe`, Drag-and-Drop, **From Running...** picker, or one-click presets (**+ Browsers**, **+ Messengers**, **+ Music & AI**) so selected apps always route through VPN.
- **Server Ping Test (3 Modes, Jitter & Live Monitor):**
  - *Current VPN* — detects external IP/country, measures latency and **Jitter** to Cloudflare, Google, Discord, and Telegram, highlights `★` fastest location, and saves history to `state.json`;
  - *My Servers / `.conf`* — imports AmneziaWG `.conf` files or custom IP/domain/`vless://` servers, includes **+ Gaming EU/US** presets, runs parallel ICMP/TCP pings with **Jitter**, and sorts fastest-first;
  - *Live Monitor* — continuous real-time latency probing with a live sparkline chart, configurable threshold alert line (`Alert (ms)`), spike/loss highlight, and **Copy Report** export across all Ping Test tabs.
- **Settings, Timestamped Backups, Profiles & Cryptographically Verified Self-Updater:** built-in UI editors for `watch_dirs` and `ignored` apps, timestamped backup history (`backups\except_apps_*.json`) with one-click restore, strictly validated JSON profile export/import, and automatic checking plus **1-click self-update** from **GitHub Releases** with **Ed25519 (`.exe.sig`) signature verification**, CMD-free EXE swap, and automatic rollback on failure.
- **Extended Zero-Config Portability:** on first launch, automatically locates `AmneziaVPN.exe`, all **Steam** libraries (via Registry & `libraryfolders.vdf`), **Epic Games**, **GOG Galaxy**, **Ubisoft Connect** (via Registry), **Xbox Game Pass (`XboxGames`)**, **VK Play**, **Lesta / Wargaming**, **EA Desktop / EA Games**, **Battle.net / Blizzard**, **Riot Games**, **Battlestate Games (BSG Launcher / Tarkov)**, **Wuthering Waves / Kuro Games**, **Gaijin / War Thunder**, **Rockstar**, **HoYoPlay**, Minecraft launchers (`PrismLauncher`, `ModrinthApp`, `CurseForge`, `.minecraft`, `.tlauncher`), `Program Files`, `AppData\Local\Programs`, and other standard directories.
- **Bilingual UI (Russian / English):** auto-detects Windows UI language on first run; switch anytime in the first-run wizard or via the tray **Язык / Language** submenu.
- **Security & Privacy (Defense-in-Depth):**
  - **Ed25519 Signed Releases (RFC 8032):** the public key is embedded in the app (its fingerprint is displayed under *Settings → About & Security*); unsigned/tampered `.exe` files, plain HTTP, and untrusted domains/redirects are strictly rejected;
  - **CMD-Free Self-Updater:** the verified binary replaces the running `.exe` directly via `--apply-update` with Win32 PID wait timeout, SHA-256 re-verification, and automatic `.bak` rollback;
  - **OS & Data Hardening:** DLL Search-Order Hijacking protection (`SetDllDirectoryW("")` + `LOAD_LIBRARY_SEARCH_SYSTEM32`), owner-only NTFS ACLs on `%LOCALAPPDATA%\AmneziaExclusionWatcher`, ReDoS/Path Traversal/SSRF validation for imported profiles, and automatic `ExceptApps` backups before every registry write;
  - **GeoIP Privacy Control:** toggle `geo_ip_enabled` in Settings to completely disable external IP lookups (`ipwho.is` / `ipapi.co`) while keeping VPN latency probing and split-tunnel diagnostics functional;
  - **Hardened CI/CD:** GitHub Actions pinned by full commit SHAs, SHA-256 locked dependencies (`requirements-lock.txt`), and automated `pip-audit` + `bandit` checks on every build.

---

## Quick Start (No Python Required)

1. Go to **[Releases](https://github.com/tvepz33/amnezia-exclusion-watcher/releases/latest)** and download **`AmneziaExclusionWatcher.exe`**.
2. Run the executable to open the first-run setup wizard:
   - keep **Start with Windows** enabled if desired;
   - check **Scan already installed games and launchers** to immediately add existing games to AmneziaVPN's bypass list.
3. Once configured, the app stays in the Windows System Tray (near the clock).

---

## System Tray Menu

| Menu Item | Action |
| :--- | :--- |
| **Open Main Window** *(double-click)* | Opens the unified dashboard on the **Home** page with live AmneziaVPN status, KPIs, and quick-navigation cards. |
| **Pending Apps (N)** | Shown when scans were deferred by DND — opens the confirmation prompt for detected apps. |
| **Bypass Apps (Direct)...** | Opens the tab to search, inspect, remove, or manage `ExceptApps` exclusions. |
| **Apps via VPN...** | Opens the tab for managing apps that must always route through VPN. |
| **Server Ping Test...** | Opens the Ping Test tab: compare active VPN locations or ping custom / `.conf` servers with Jitter. |
| **Settings** | Opens Settings (interval, DND, updates, `watch_dirs`, `ignored`, backups, profile, theme, language). |
| **Check Now** | Immediately scans watched folders for new, updated, or deleted executables. |
| **Find Installed Games & Launchers** | Targeted scan for existing games and launchers (Steam, Epic, EA, Ubisoft, Battle.net, Riot, etc.). |
| **Start with Windows** | Toggles Windows startup entry in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`. |
| **Язык / Language** | Switches UI language on the fly (`Русский` / `English`). |
| **Theme** | Switches the visual theme on the fly (`Amnezia Dark` / `Cyber Neon` / `Windows 11 Fluent`). |
| **Scenarios** | Quickly switches between built-in (`🎮 Gaming`, `🎬 Streaming`, `⚡ Everyday`, `💼 Work & AI`, `🛡️ All via VPN`) and custom routing profiles. |
| **Exit** | Gracefully stops the background watcher. |

---

## Data Location & `config.json`

- When running the compiled **`AmneziaExclusionWatcher.exe`**, runtime files (`config.json`, `state.json`, `events.json`, `watcher.log`, `backups\`) are stored in **`%LOCALAPPDATA%\AmneziaExclusionWatcher`**.
- When running from source (`pythonw app_entry.py`), files are stored next to the script.

Key `config.json` options:
- `language` — UI language (`"ru"` or `"en"`, auto-detected on first run).
- `theme` — UI visual theme (`"amnezia"`, `"cyber"`, or `"fluent"`, default: `"cyber"`).
- `poll_interval_seconds` — background check interval in seconds (default: `3600` — once per hour).
- `auto_remove_deleted` — automatically remove deleted executables from AmneziaVPN's bypass list (`true` / `false`).
- `restart_on_auto_remove` — restart `AmneziaVPN.exe` immediately after silent cleanup (default: `false`, so an active VPN tunnel is not interrupted unexpectedly).
- `dnd_fullscreen` — defer confirmation dialogs while a fullscreen game/app is running (`true` / `false`).
- `check_updates` — automatically check GitHub Releases for new versions at startup (`true` / `false`).
- `reactive_watch` — reactive detector for newly created folders/installs inside `watch_dirs` with a settle delay (`true` / `false`).
- `notify_vpn_drop` — send a tray notification if the active AmneziaVPN tunnel drops (`true` / `false`).
- `global_hotkey_enabled` — enable the `Ctrl+Alt+B` global hotkey to quickly add the foreground app to the bypass list (`true` / `false`).
- `active_scenario` — last applied scenario profile (highlighted on Home and in the tray submenu).
- `auto_switch_streaming` — automatically switch to `🎬 Streaming` when OBS / Streamlabs / XSplit is running (`true` / `false`).
- `defer_amnezia_restart` — defer restarting `AmneziaVPN.exe` after registry updates and show a reminder banner instead (`true` / `false`).
- `scenario_profiles` — saved custom routing scenario profiles.
- `watch_dirs` — list of monitored directories (auto-generated on first run).
- `protected_exe_names`, `protected_keywords`, `protected_path_substrings` — apps and keywords that must always use VPN.
- `ping_servers` — saved server list for the ping tester window.
- `noise_regex` — regex pattern used to filter out installers, crash reporters, and redistributables.

Command-line flags:
- `--background` — start silently in the system tray without the first-run wizard (used by autostart).
- `--vpn-apps` — open the "Apps via VPN..." dialog directly.
- `--ping` — open the Server Ping Test dialog directly.
- `--lang ru|en` — override the UI language for that launch.
- `--theme amnezia|cyber|fluent` — override the visual theme for that launch.
- `--scan-now` — run a single manual scan and exit.
- `--init-baseline` — create the initial executable snapshot without prompts and exit.

---

## Build From Source

Requires Windows 10/11 and Python 3.12+ (with `tkinter`).

```powershell
pip install -r requirements.txt
python -m unittest test_watcher.py -v
python make_icon.py
python -m PyInstaller --noconfirm --clean --onefile --windowed --name AmneziaExclusionWatcher --icon assets\app_icon.ico --add-data "assets\app_icon.ico;assets" --hidden-import pystray._win32 --collect-all customtkinter app_entry.py
```

The built executable will be placed at `dist\AmneziaExclusionWatcher.exe`. Automated builds and tag releases with `SHA256SUMS.txt` also run via GitHub Actions ([build.yml](.github/workflows/build.yml)). Full version history is available in [CHANGELOG.md](CHANGELOG.md).

---

## FAQ

### Why does Windows SmartScreen show a warning on first launch?
Because this is an open-source MIT-licensed utility distributed without a paid commercial EV code-signing certificate, **Windows Defender SmartScreen** may prompt on a newly downloaded release (*"More info → Run anyway"*). You can always verify integrity by:
1. Checking the SHA-256 hash of `AmneziaExclusionWatcher.exe` against `SHA256SUMS.txt` in the corresponding [Release](https://github.com/tvepz33/amnezia-exclusion-watcher/releases):
   ```powershell
   Get-FileHash .\AmneziaExclusionWatcher.exe -Algorithm SHA256
   ```
2. Inspecting the source code or building locally from source / downloading build artifacts directly from [GitHub Actions](https://github.com/tvepz33/amnezia-exclusion-watcher/actions).

---

## License

This project is licensed under the [MIT License](LICENSE).
