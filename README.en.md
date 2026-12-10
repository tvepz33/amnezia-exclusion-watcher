# AmneziaVPN Exclusion Watcher

[![Windows 10/11](https://img.shields.io/badge/Windows-10%20%2F%2011-0078D6?logo=windows&logoColor=white)](https://github.com/tvepz33/amnezia-exclusion-watcher)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Build Windows EXE](https://github.com/tvepz33/amnezia-exclusion-watcher/actions/workflows/build.yml/badge.svg)](https://github.com/tvepz33/amnezia-exclusion-watcher/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981.svg)](LICENSE)
[![Latest Release](https://img.shields.io/github/v/release/tvepz33/amnezia-exclusion-watcher?label=Release&color=2DD4BF)](https://github.com/tvepz33/amnezia-exclusion-watcher/releases/latest)

[🇷🇺 Русский](README.md) | **🇬🇧 English**

A lightweight, portable single-file Windows utility (`.exe`) that automates application-based split tunneling in **AmneziaVPN**.

---

## Why This Tool Exists

In **AmneziaVPN for Windows**, application-based split tunneling only works in bypass/exclusion mode (*"apps from the list work without VPN"*). If you want only specific apps (for example, **Chrome, Telegram, Discord**) to go through the VPN while keeping all games and other desktop apps direct for lowest latency, you otherwise have to manually add every newly installed or updated game and clean up uninstalled ones.

**AmneziaVPN Exclusion Watcher** automates this workflow:

- **Detects newly installed & updated apps/games** (hourly by default) and always asks for your confirmation before adding them to AmneziaVPN's bypass list.
- **Smart update handling:** detects versioned-folder updates (such as `EA Desktop`) and offers to replace the outdated path with the new one.
- **Automatic cleanup:** removes uninstalled/deleted apps from both AmneziaVPN's `ExceptApps` list and the local state cache (with safeguards against temporarily unmounted/offline drives).
- **Unified Main Window with Tabs:** a clean **Home** hub page for one-click navigation to **Apps via VPN**, **Ping Test**, **Settings**, and quick actions (closing `✕` minimizes to the system tray).
- **3 Live-Switchable Visual Themes** (**Amnezia Dark**, **Cyber Neon**, **Windows 11 Fluent**): modern UI built on `customtkinter` + Windows DWM titlebar theming with KPI summary cards and instant switching from the window header, Settings tab, or tray menu, persisted in `config.json`.
- **Convenient "Apps via VPN" tab:** type any app name (e.g. `spotify`, `firefox`, `opera`) or pick an `.exe` file to keep it routed through VPN (just like Chrome, Telegram, and Discord) and optionally strip matching entries already in AmneziaVPN's bypass list.
- **Server Ping Test (2 modes):**
  - *Current VPN* — detects current external IP/country and measures latency to Cloudflare, Google, Discord, and Telegram with a comparison history table for Amnezia Premium locations;
  - *My Servers / `.conf`* — imports AmneziaWG `.conf` files (or custom IP/domain/`vless://` servers), runs parallel ICMP/TCP pings, and sorts fastest-first.
- **Zero-config portability:** on first launch, automatically locates `AmneziaVPN.exe`, all Steam libraries (via Registry & `libraryfolders.vdf`), Epic Games installs, `Program Files`, `AppData\Local\Programs`, and other standard directories.
- **Bilingual UI (Russian / English):** auto-detects Windows UI language on first run; switch anytime in the first-run wizard or via the tray **Язык / Language** submenu.
- **Safe by design:** writes a JSON backup (`backups\except_apps_backup.json`) before modifying `HKCU\Software\AmneziaVPN.ORG\AmneziaVPN\Conf\ExceptApps` and filters out installers, crash reporters, and redistributables (`unins*`, `vcredist*`, `crash*`, `updater*`, etc.).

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
| **Open Main Window** *(double-click)* | Opens the unified dashboard on the **Home** page with quick-navigation cards to all tabs and actions. |
| **Apps via VPN...** | Opens the tab for managing apps that must always route through VPN. |
| **Server Ping Test...** | Opens the Ping Test tab: compare active VPN locations or ping custom / `.conf` servers in parallel. |
| **Settings** | Opens the Settings tab (polling interval, auto-cleanup, Windows startup, theme, and language). |
| **Check Now** | Immediately scans watched folders for new, updated, or deleted executables. |
| **Find Installed Games & Launchers** | Targeted scan for existing games and launchers (Steam, Epic, EA, Ubisoft, Battle.net, Riot, etc.). |
| **Start with Windows** | Toggles Windows startup entry in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`. |
| **Язык / Language** | Switches UI language on the fly (`Русский` / `English`). |
| **Theme** | Switches the visual theme on the fly (`Amnezia Dark` / `Cyber Neon` / `Windows 11 Fluent`). |
| **Exit** | Gracefully stops the background watcher. |

---

## Data Location & `config.json`

- When running the compiled **`AmneziaExclusionWatcher.exe`**, runtime files (`config.json`, `state.json`, `watcher.log`, `backups\`) are stored in **`%LOCALAPPDATA%\AmneziaExclusionWatcher`**.
- When running from source (`pythonw app_entry.py`), files are stored next to the script.

Key `config.json` options:
- `language` — UI language (`"ru"` or `"en"`, auto-detected on first run).
- `theme` — UI visual theme (`"amnezia"`, `"cyber"`, or `"fluent"`, default: `"cyber"`).
- `poll_interval_seconds` — background check interval in seconds (default: `3600` — once per hour).
- `auto_remove_deleted` — automatically remove deleted executables from AmneziaVPN's bypass list (`true` / `false`).
- `restart_on_auto_remove` — restart `AmneziaVPN.exe` immediately after silent cleanup (default: `false`, so an active VPN tunnel is not interrupted unexpectedly).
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

The built executable will be placed at `dist\AmneziaExclusionWatcher.exe`. Automated builds also run via GitHub Actions ([build.yml](.github/workflows/build.yml)).

---

## License

This project is licensed under the [MIT License](LICENSE).
