"""Модульные тесты для AmneziaVPN Exclusion Watcher."""

from __future__ import annotations

import json
import os
import re
import socket
import string
import tempfile
import threading
import unittest
import winreg
from pathlib import Path
from unittest import mock

from PIL import Image

import amnezia_registry
import autostart
import i18n
import security_hardening
import update_security
import win_utils
from amnezia_registry import (
    SplitTunnelHealth,
    apply_except_apps_list,
    check_split_tunnel_health,
    decode_except_apps,
    encode_except_apps,
    get_latest_backup,
    list_backups,
    read_except_apps,
    repair_split_tunnel_settings,
    restore_except_apps_from_backup,
    undo_last_backup,
)
from app_entry import (
    DEFAULT_NOISE_REGEX,
    ScenarioDiff,
    build_scenarios_submenu,
    build_theme_submenu,
    build_tray_status_image,
    find_builtin_scenario_key,
    format_tray_tooltip,
    get_builtin_scenario_titles,
    preview_scenario_diff,
    resolve_builtin_scenario,
)
from ping_tester import (
    GAMING_PRESET_SERVERS,
    CurrentVpnProbe,
    PingResult,
    PingServer,
    calc_jitter,
    format_ping_report,
    icmp_ping,
    icmp_ping_detailed,
    parse_conf_file,
    parse_conf_files_in_dir,
    parse_server_input,
    single_ping_probe,
    tcp_ping,
    tcp_ping_detailed,
)
from win_utils import (
    ActivityLog,
    AmneziaStatus,
    RunningApp,
    UpdateInfo,
    check_github_update,
    classify_vpn_adapters,
    detect_streaming_app_running,
    download_update_exe,
    export_profile,
    extract_exe_paths_from_drop,
    get_active_dns_servers,
    get_amnezia_status,
    get_foreground_app,
    import_profile,
    is_fullscreen_app_active,
    is_version_newer,
    list_running_apps,
    parse_semver,
    snapshot_install_footprint,
)
from themes import DEFAULT_THEME, SUPPORTED_THEMES, THEME_DISPLAY_NAMES, get_theme, normalize_theme
from ui import MainAppWindow
from scanner import (
    AppRouteStatus,
    Candidate,
    discover_apps_by_exe_names,
    discover_default_watch_dirs,
    discover_extra_game_dirs,
    discover_gog_install_dirs,
    discover_steam_libraries,
    discover_ubisoft_install_dirs,
    find_candidates,
    find_matching_except_apps,
    find_noisy_except_apps,
    find_removed_except_apps,
    group_candidates_by_app,
    inspect_running_apps_routes,
    parse_protected_input,
    parse_steam_libraryfolders_vdf,
    prune_missing_paths,
    scan_executables,
    scan_initial_games_and_launchers,
)


class TestAmneziaWatcher(unittest.TestCase):
    def test_qt_roundtrip(self) -> None:
        sample = [
            {
                "appName": "cs2.exe",
                "appPath": "F:/Steam/steamapps/common/Counter-Strike Global Offensive/game/bin/win64/cs2.exe",
                "packageName": "",
            },
            {
                "appName": "Игра.exe",
                "appPath": "E:/Игры/Новая папка/Игра.exe",
                "packageName": "",
            },
        ]
        encoded = encode_except_apps(sample)
        decoded = decode_except_apps(encoded)
        self.assertEqual(decoded, sample)

    def test_read_live_registry(self) -> None:
        apps = read_except_apps()
        self.assertIsInstance(apps, list)
        for item in apps:
            self.assertIn("appName", item)
            self.assertIn("appPath", item)

    def test_scanner_filters_and_updates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Защищённые приложения
            (root / "Google" / "Chrome" / "Application").mkdir(parents=True)
            (root / "Google" / "Chrome" / "Application" / "chrome.exe").write_bytes(b"")
            (root / "Telegram Desktop").mkdir(parents=True)
            (root / "Telegram Desktop" / "Telegram.exe").write_bytes(b"")
            (root / "Discord" / "app-1.0.9273").mkdir(parents=True)
            (root / "Discord" / "app-1.0.9273" / "Discord.exe").write_bytes(b"")

            # Служебный шум
            (root / "MyGame").mkdir(parents=True)
            (root / "MyGame" / "unins000.exe").write_bytes(b"")
            (root / "MyGame" / "UnityCrashHandler64.exe").write_bytes(b"")
            (root / "MyGame" / "vcredist_x64.exe").write_bytes(b"")
            # Новая игра
            new_game_exe = root / "MyGame" / "MyGame.exe"
            new_game_exe.write_bytes(b"")

            # Обновление в версионной папке
            old_ea_exe = root / "Electronic Arts" / "EA Desktop" / "13.725" / "EADesktop.exe"
            new_ea_dir = root / "Electronic Arts" / "EA Desktop" / "13.730"
            new_ea_dir.mkdir(parents=True)
            new_ea_exe = new_ea_dir / "EADesktop.exe"
            new_ea_exe.write_bytes(b"")

            # Игнорируемое приложение
            ignored_exe = root / "IgnoredApp" / "ignored.exe"
            ignored_exe.parent.mkdir(parents=True)
            ignored_exe.write_bytes(b"")

            noise_re = re.compile(
                r"(?i)(unins|uninstall|setup|install|crash|reporter|redist|vcredist|dxsetup|prereq|vc_redist)"
            )
            found = scan_executables(
                watch_dirs=[str(root)],
                max_depth=4,
                protected_names={"chrome.exe", "telegram.exe", "discord.exe"},
                protected_substrings=[r"\google\chrome\\", r"\telegram desktop\\", r"\discord\\"],
                noise_re=noise_re,
            )

            found_lower = {p.lower() for p in found}
            self.assertIn(os.path.normpath(str(new_game_exe)).lower(), found_lower)
            self.assertIn(os.path.normpath(str(new_ea_exe)).lower(), found_lower)
            self.assertIn(os.path.normpath(str(ignored_exe)).lower(), found_lower)

            for excluded in (
                "chrome.exe",
                "telegram.exe",
                "discord.exe",
                "unins000.exe",
                "unitycrashhandler64.exe",
                "vcredist_x64.exe",
            ):
                self.assertFalse(any(p.endswith(excluded) for p in found_lower), excluded)

            existing_except = [
                {
                    "appName": "EADesktop.exe",
                    "appPath": str(old_ea_exe).replace("\\", "/"),
                    "packageName": "",
                }
            ]
            candidates = find_candidates(
                current_exes=found,
                known_exes=set(),
                ignored_exes={str(ignored_exe)},
                existing_except_apps=existing_except,
            )

            by_name = {c.name: c for c in candidates}
            self.assertEqual(set(by_name.keys()), {"EADesktop.exe", "MyGame.exe"})
            self.assertEqual(by_name["MyGame.exe"].kind, "new")
            self.assertIsNone(by_name["MyGame.exe"].replaces_path)
            self.assertEqual(by_name["EADesktop.exe"].kind, "updated")
            self.assertEqual(
                by_name["EADesktop.exe"].replaces_path.lower(),
                os.path.normpath(str(old_ea_exe)).lower(),
            )

    def test_find_removed_except_apps_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            existing_file = root / "Alive" / "alive.exe"
            existing_file.parent.mkdir(parents=True)
            existing_file.write_bytes(b"")

            deleted_file = root / "Deleted" / "deleted.exe"
            pending_update_old = root / "OldVer" / "app.exe"

            missing_drive = next(
                f"{letter}:\\MissingDriveApp\\app.exe"
                for letter in reversed(string.ascii_uppercase)
                if not os.path.isdir(f"{letter}:\\")
            )

            except_apps = [
                {"appName": "alive.exe", "appPath": str(existing_file).replace("\\", "/"), "packageName": ""},
                {"appName": "deleted.exe", "appPath": str(deleted_file).replace("\\", "/"), "packageName": ""},
                {"appName": "app.exe", "appPath": str(pending_update_old).replace("\\", "/"), "packageName": ""},
                {"appName": "app.exe", "appPath": missing_drive.replace("\\", "/"), "packageName": ""},
                {"appName": "EmptyUWP", "appPath": "", "packageName": "Some.UWP"},
            ]

            removed = find_removed_except_apps(
                except_apps,
                skip_paths={str(pending_update_old)},
            )
            self.assertEqual(
                [p.lower() for p in removed],
                [os.path.normpath(str(deleted_file)).lower()],
            )

    def test_prune_missing_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            existing_file = root / "alive.exe"
            existing_file.write_bytes(b"")
            deleted_file = root / "gone.exe"
            missing_drive = next(
                f"{letter}:\\Offline\\game.exe"
                for letter in reversed(string.ascii_uppercase)
                if not os.path.isdir(f"{letter}:\\")
            )

            kept, removed_count = prune_missing_paths(
                {str(existing_file), str(deleted_file), missing_drive}
            )
            self.assertEqual(removed_count, 1)
            kept_lower = {p.lower() for p in kept}
            self.assertIn(os.path.normpath(str(existing_file)).lower(), kept_lower)
            self.assertIn(os.path.normpath(missing_drive).lower(), kept_lower)
            self.assertNotIn(os.path.normpath(str(deleted_file)).lower(), kept_lower)

    def test_update_except_apps_no_op_and_removal(self) -> None:
        sample = [
            {"appName": "keep.exe", "appPath": "C:/Apps/keep.exe", "packageName": ""},
            {"appName": "remove.exe", "appPath": "C:/Apps/remove.exe", "packageName": ""},
        ]

        with mock.patch.object(amnezia_registry, "read_except_apps", return_value=sample), \
             mock.patch.object(winreg, "CreateKeyEx") as mock_create_key:
            added, removed, total = amnezia_registry.update_except_apps(
                add_paths=[],
                remove_paths=[r"C:\Apps\nonexistent.exe"],
                restart_amnezia=False,
            )
            self.assertEqual((added, removed, total), (0, 0, 2))
            mock_create_key.assert_not_called()

        stored_values: dict[str, tuple[int, object]] = {}

        class FakeKey:
            def __enter__(self) -> FakeKey:
                return self

            def __exit__(self, *_args: object) -> None:
                return None

        def fake_set_value(_key: object, name: str, _res: int, reg_type: int, value: object) -> None:
            stored_values[name] = (reg_type, value)

        def fake_query_value(_key: object, name: str) -> tuple[object, int]:
            reg_type, value = stored_values[name]
            return value, reg_type

        with mock.patch.object(amnezia_registry, "read_except_apps", return_value=sample), \
             mock.patch.object(winreg, "CreateKeyEx", return_value=FakeKey()), \
             mock.patch.object(winreg, "SetValueEx", side_effect=fake_set_value), \
             mock.patch.object(winreg, "QueryValueEx", side_effect=fake_query_value):
            added, removed, total = amnezia_registry.update_except_apps(
                add_paths=[],
                remove_paths=[r"C:\Apps\remove.exe"],
                restart_amnezia=False,
            )
            self.assertEqual((added, removed, total), (0, 1, 1))
            reg_type, raw_bytes = stored_values[amnezia_registry.VALUE_NAME]
            self.assertEqual(reg_type, winreg.REG_BINARY)
            decoded = decode_except_apps(raw_bytes)  # type: ignore[arg-type]
            self.assertEqual(decoded, [sample[0]])

    def test_discover_steam_libraries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lib1 = root / "SteamMain"
            lib2 = root / "SteamLibD"
            lib1.mkdir()
            lib2.mkdir()
            vdf = root / "libraryfolders.vdf"
            lib1_esc = str(lib1).replace("\\", "\\\\")
            lib2_esc = str(lib2).replace("\\", "\\\\")
            missing_esc = str(root / "MissingLib").replace("\\", "\\\\")
            vdf.write_text(
                f'"libraryfolders"\n{{\n'
                f'  "0" {{ "path" "{lib1_esc}" }}\n'
                f'  "1" {{ "path" "{lib2_esc}" }}\n'
                f'  "2" {{ "path" "{missing_esc}" }}\n'
                f'}}\n',
                encoding="utf-8",
            )
            parsed = parse_steam_libraryfolders_vdf(vdf)
            parsed_lower = [p.lower() for p in parsed]
            self.assertEqual(
                parsed_lower,
                [
                    os.path.normpath(str(lib1)).lower(),
                    os.path.normpath(str(lib2)).lower(),
                ],
            )

        steam_root, live_libs = discover_steam_libraries()
        if steam_root:
            live_lower = {p.lower() for p in live_libs}
            self.assertIn(steam_root.lower(), live_lower)

    def test_discover_default_watch_dirs_portable(self) -> None:
        dirs = discover_default_watch_dirs()
        self.assertGreater(len(dirs), 0)
        for d in dirs:
            self.assertTrue(os.path.isdir(d), f"Directory should exist: {d}")
            self.assertNotIn("%", d)

    def test_autostart_registry_mocked(self) -> None:
        fake_run: dict[str, str] = {}

        class FakeKey:
            def __enter__(self) -> FakeKey:
                return self

            def __exit__(self, *_args: object) -> None:
                return None

        def fake_open(_hkey: int, _subkey: str, _res: int, _sam: int) -> FakeKey:
            return FakeKey()

        def fake_create(_hkey: int, _subkey: str, _res: int, _sam: int) -> FakeKey:
            return FakeKey()

        def fake_query(_key: object, name: str) -> tuple[str, int]:
            if name not in fake_run:
                raise FileNotFoundError(name)
            return fake_run[name], winreg.REG_SZ

        def fake_set(_key: object, name: str, _res: int, _type: int, value: str) -> None:
            fake_run[name] = value

        def fake_delete(_key: object, name: str) -> None:
            if name not in fake_run:
                raise FileNotFoundError(name)
            del fake_run[name]

        with mock.patch.object(winreg, "OpenKey", side_effect=fake_open), \
             mock.patch.object(winreg, "CreateKeyEx", side_effect=fake_create), \
             mock.patch.object(winreg, "QueryValueEx", side_effect=fake_query), \
             mock.patch.object(winreg, "SetValueEx", side_effect=fake_set), \
             mock.patch.object(winreg, "DeleteValue", side_effect=fake_delete):
            self.assertFalse(autostart.is_autostart_enabled())
            autostart.set_autostart(True)
            self.assertTrue(autostart.is_autostart_enabled())
            self.assertIn("--background", fake_run[autostart.RUN_VALUE_NAME])
            autostart.set_autostart(False)
            self.assertFalse(autostart.is_autostart_enabled())

    def test_initial_games_scan_excludes_existing_and_protected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "GameA").mkdir()
            game_a = root / "GameA" / "GameA.exe"
            game_a.write_bytes(b"")

            (root / "GameB").mkdir()
            game_b = root / "GameB" / "GameB.exe"
            game_b.write_bytes(b"")

            (root / "Discord").mkdir()
            (root / "Discord" / "Discord.exe").write_bytes(b"")

            (root / "GameA" / "unins000.exe").write_bytes(b"")

            existing = [
                {
                    "appName": "GameA.exe",
                    "appPath": str(game_a).replace("\\", "/"),
                    "packageName": "",
                }
            ]
            cands = scan_initial_games_and_launchers(
                protected_names={"discord.exe"},
                protected_substrings=[r"\discord\\"],
                noise_re=re.compile(r"(?i)(unins|crash)"),
                existing_except_apps=existing,
                extra_dirs=[str(root)],
            )
            self.assertEqual(len(cands), 1)
            self.assertEqual(cands[0].name, "GameB.exe")

    def test_parse_protected_input(self) -> None:
        self.assertEqual(parse_protected_input("firefox.exe"), ("exe", "firefox.exe"))
        self.assertEqual(
            parse_protected_input('  "C:\\Program Files\\Mozilla Firefox\\firefox.exe"  '),
            ("exe", "firefox.exe"),
        )
        self.assertEqual(parse_protected_input("Spotify"), ("keyword", "spotify"))
        self.assertEqual(parse_protected_input("opera gx"), ("keyword", "opera gx"))
        self.assertIsNone(parse_protected_input(""))
        self.assertIsNone(parse_protected_input("a"))
        self.assertIsNone(parse_protected_input("C:\\dir\\.exe"))

    def test_protected_keywords_in_scanner_and_except_apps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Mozilla Firefox").mkdir()
            ff_exe = root / "Mozilla Firefox" / "browser_main.exe"
            ff_exe.write_bytes(b"")

            (root / "Spotify").mkdir()
            sp_exe = root / "Spotify" / "Spotify.exe"
            sp_exe.write_bytes(b"")

            (root / "NormalGame").mkdir()
            game_exe = root / "NormalGame" / "Game.exe"
            game_exe.write_bytes(b"")

            found = scan_executables(
                watch_dirs=[str(root)],
                max_depth=3,
                protected_names={"chrome.exe"},
                protected_substrings=[],
                noise_re=re.compile(r"(?i)unins"),
                protected_keywords=["firefox", "spotify"],
            )
            found_lower = {p.lower() for p in found}
            self.assertEqual(found_lower, {os.path.normpath(str(game_exe)).lower()})

        existing = [
            {"appName": "browser_main.exe", "appPath": "C:/Program Files/Mozilla Firefox/browser_main.exe", "packageName": ""},
            {"appName": "Spotify.exe", "appPath": "C:/Users/Test/AppData/Roaming/Spotify/Spotify.exe", "packageName": ""},
            {"appName": "cs2.exe", "appPath": "F:/Steam/steamapps/common/CS/cs2.exe", "packageName": ""},
        ]
        matches = find_matching_except_apps(
            existing_except_apps=existing,
            protected_names={"chrome.exe"},
            protected_substrings=[],
            protected_keywords=["firefox", "spotify"],
        )
        self.assertEqual(
            [m.lower() for m in matches],
            [
                r"c:\program files\mozilla firefox\browser_main.exe",
                r"c:\users\test\appdata\roaming\spotify\spotify.exe",
            ],
        )

    def test_i18n_translation_parity(self) -> None:
        ru_keys = set(i18n.TRANSLATIONS["ru"].keys())
        en_keys = set(i18n.TRANSLATIONS["en"].keys())
        self.assertEqual(ru_keys, en_keys)
        for lang in i18n.SUPPORTED_LANGUAGES:
            for key, val in i18n.TRANSLATIONS[lang].items():
                self.assertTrue(isinstance(val, str) and val.strip(), f"Empty translation: {lang}.{key}")
            self.assertIn("5", i18n.t("confirm_header", lang, count=5))
            self.assertIn("2", i18n.t("applied_summary_msg", lang, added=2, removed=1, total=10))
            self.assertIn("firefox", i18n.t("info_duplicate_msg", lang, item="firefox"))

    def test_i18n_normalize_and_detect(self) -> None:
        self.assertEqual(i18n.normalize_lang("RU"), "ru")
        self.assertEqual(i18n.normalize_lang("en"), "en")
        self.assertEqual(i18n.normalize_lang(" En "), "en")
        self.assertIn(i18n.detect_system_language(), ("ru", "en"))
        self.assertIn(i18n.normalize_lang(None), ("ru", "en"))

    def test_parse_server_input_variants(self) -> None:
        self.assertEqual(parse_server_input("NL", "1.2.3.4"), PingServer("NL", "1.2.3.4", None))
        self.assertEqual(parse_server_input("", "1.2.3.4:51820"), PingServer("1.2.3.4", "1.2.3.4", 51820))
        self.assertEqual(
            parse_server_input("", "[2001:db8::1]:443"),
            PingServer("2001:db8::1", "2001:db8::1", 443),
        )
        self.assertEqual(
            parse_server_input("", "vless://uuid@example.com:443?security=reality#Germany%201"),
            PingServer("Germany 1", "example.com", 443),
        )
        self.assertIsNone(parse_server_input("bad", ""))
        self.assertIsNone(parse_server_input("bad", "bad host"))
        self.assertIsNone(parse_server_input("bad", "1.2.3.4:99999"))

    def test_parse_conf_file_and_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf1 = root / "Netherlands.conf"
            conf1.write_text("[Interface]\nPrivateKey=abc\n[Peer]\nEndpoint = 198.51.100.10:51820\n", encoding="utf-8")
            sub = root / "sub"
            sub.mkdir()
            conf2 = sub / "Finland.conf"
            conf2.write_text("[Peer]\nEndpoint=fi.example.com:45678\n", encoding="utf-8")

            s1 = parse_conf_file(conf1)
            self.assertEqual(s1, PingServer("Netherlands", "198.51.100.10", 51820))

            found = parse_conf_files_in_dir(root)
            self.assertEqual(
                {(s.name, s.host, s.port) for s in found},
                {
                    ("Netherlands", "198.51.100.10", 51820),
                    ("Finland", "fi.example.com", 45678),
                },
            )

    def test_tcp_and_icmp_ping_localhost(self) -> None:
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(5)
        port = srv_sock.getsockname()[1]

        def _accept_loop() -> None:
            for _ in range(3):
                try:
                    conn, _ = srv_sock.accept()
                    conn.close()
                except OSError:
                    break

        t = threading.Thread(target=_accept_loop, daemon=True)
        t.start()
        try:
            avg_ms, min_ms, loss_pct, err = tcp_ping("127.0.0.1", port, count=2, timeout_s=2.0)
            self.assertIsNotNone(avg_ms, err)
            self.assertIsNotNone(min_ms)
            self.assertEqual(loss_pct, 0)
        finally:
            srv_sock.close()

        icmp_avg, icmp_min, icmp_loss, icmp_err = icmp_ping("127.0.0.1", count=1, timeout_ms=1500)
        self.assertIsNotNone(icmp_avg, icmp_err)
        self.assertIsNotNone(icmp_min)
        self.assertEqual(icmp_loss, 0)

    def test_themes_definitions(self) -> None:
        self.assertEqual(SUPPORTED_THEMES, ("amnezia", "cyber", "fluent"))
        for key in SUPPORTED_THEMES:
            pal = get_theme(key)
            self.assertEqual(pal.key, key)
            self.assertEqual(pal.name, THEME_DISPLAY_NAMES[key])
            self.assertIn(pal.appearance_mode, ("dark", "light"))
            self.assertEqual(len(pal.kpi_stripes), 3)
        self.assertEqual(get_theme("fluent").appearance_mode, "light")
        self.assertEqual(normalize_theme("Windows 11 Fluent"), "fluent")
        self.assertEqual(normalize_theme("unknown-theme"), DEFAULT_THEME)

    def test_build_theme_submenu_pystray_signatures(self) -> None:
        picked: list[str] = []
        menu = build_theme_submenu(lambda: "cyber", lambda th: picked.append(th))
        items = list(menu.items)
        self.assertEqual(len(items), 3)
        checked_states = [item.checked for item in items]
        self.assertEqual(checked_states, [False, True, False])
        for item in items:
            item(None)  # type: ignore[arg-type]
        self.assertEqual(picked, ["amnezia", "cyber", "fluent"])

    def test_win_utils_semver_and_update_checker(self) -> None:
        self.assertEqual(parse_semver("v1.5.0"), (1, 5, 0))
        self.assertTrue(is_version_newer("v1.5.0", "1.4.0"))
        self.assertFalse(is_version_newer("1.4.0", "1.5.0"))
        self.assertFalse(is_version_newer("v1.4.0", "1.4.0"))

        payload = json.dumps(
            {
                "tag_name": "v1.6.0",
                "html_url": "https://github.com/tvepz33/amnezia-exclusion-watcher/releases/tag/v1.6.0",
                "body": "Release notes",
                "assets": [
                    {
                        "name": "AmneziaExclusionWatcher.exe",
                        "browser_download_url": "https://github.com/tvepz33/amnezia-exclusion-watcher/releases/download/v1.6.0/AmneziaExclusionWatcher.exe",
                    },
                    {
                        "name": "AmneziaExclusionWatcher.exe.sig",
                        "browser_download_url": "https://github.com/tvepz33/amnezia-exclusion-watcher/releases/download/v1.6.0/AmneziaExclusionWatcher.exe.sig",
                    },
                ],
            }
        ).encode("utf-8")

        fake_resp = mock.MagicMock()
        fake_resp.read.return_value = payload
        fake_resp.__enter__.return_value = fake_resp
        with mock.patch("win_utils.open_trusted_https", return_value=fake_resp):
            info = check_github_update(current_version="1.5.0")

        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info.latest_version, "1.6.0")
        self.assertTrue(info.is_newer)
        self.assertTrue(info.download_url.endswith(".exe"))
        self.assertTrue(info.signature_url.endswith(".sig"))

        with mock.patch("win_utils.open_trusted_https", side_effect=OSError("offline")):
            self.assertIsNone(check_github_update(current_version="1.5.0"))

    def test_win_utils_fullscreen_status_and_running_apps(self) -> None:
        fs = is_fullscreen_app_active()
        self.assertIsInstance(fs, bool)
        status = get_amnezia_status()
        self.assertIsInstance(status, AmneziaStatus)
        self.assertIsInstance(status.tunnel_active, bool)
        apps = list_running_apps()
        self.assertIsInstance(apps, list)
        for app in apps:
            self.assertTrue(app.exe_path.lower().endswith(".exe"))
            self.assertTrue(app.window_title)

    def test_win_utils_profile_export_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "profile.json"
            cfg = {
                "language": "en",
                "theme": "fluent",
                "poll_interval_seconds": 1800,
                "dnd_fullscreen": True,
                "secret_ignored_field": "skip",
            }
            except_apps = [
                {"appName": "game.exe", "appPath": "D:/Games/game.exe", "packageName": ""}
            ]
            ignored = [r"D:\Temp\noise.exe"]
            export_profile(p, cfg, except_apps, ignored)

            imported = import_profile(p)
            self.assertEqual(imported["config"]["language"], "en")
            self.assertEqual(imported["config"]["theme"], "fluent")
            self.assertNotIn("secret_ignored_field", imported["config"])
            self.assertEqual(len(imported["except_apps"]), 1)
            self.assertEqual(imported["ignored_exes"], ignored)

            bad = Path(tmp) / "bad.json"
            bad.write_text('{"no_config": true}', encoding="utf-8")
            with self.assertRaises(ValueError):
                import_profile(bad)

    def test_registry_timestamped_backup_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "backups"
            sample = [{"appName": "cs2.exe", "appPath": "F:/Steam/cs2.exe", "packageName": ""}]
            with mock.patch("amnezia_registry.datetime") as dt_mock:
                for i in range(5):
                    dt_mock.now.return_value.strftime.return_value = f"20261211_12000{i}"
                    amnezia_registry._write_backup(bdir, sample, keep_history=3)
                    os.utime(bdir / f"except_apps_20261211_12000{i}.json", (1000 + i, 1000 + i))

            backups = list_backups(bdir)
            dated = [p for p in backups if p.name != "except_apps_backup.json"]
            self.assertEqual(len(dated), 3)

            written: list[list[dict]] = []
            with (
                mock.patch("amnezia_registry.read_except_apps", return_value=[]),
                mock.patch("amnezia_registry._stop_amnezia_ui", return_value=False),
                mock.patch(
                    "amnezia_registry._write_except_apps_to_registry",
                    side_effect=lambda apps: written.append(apps),
                ),
            ):
                count = restore_except_apps_from_backup(
                    dated[0], backup_dir=bdir, restart_amnezia=False
                )
            self.assertEqual(count, 1)
            self.assertEqual(written[0][0]["appName"], "cs2.exe")

            bad_backup = Path(tmp) / "bad_backup.json"
            bad_backup.write_text('{"not": "a list"}', encoding="utf-8")
            with self.assertRaises(ValueError):
                restore_except_apps_from_backup(bad_backup, restart_amnezia=False)

    def test_ping_jitter_presets_and_probe_roundtrip(self) -> None:
        self.assertIsNone(calc_jitter([]))
        self.assertEqual(calc_jitter([12.5]), 0.0)
        self.assertEqual(calc_jitter([10.0, 14.0, 12.0]), 3.0)
        self.assertGreaterEqual(len(GAMING_PRESET_SERVERS), 5)

        probe = CurrentVpnProbe(
            timestamp="21:15:00",
            location="Germany, Frankfurt",
            ip="198.51.100.2",
            avg_ms=42.5,
            targets={"Cloudflare": 40.0, "Google": 45.0},
            jitter_ms=2.3,
        )
        restored = CurrentVpnProbe.from_dict(probe.to_dict())
        self.assertEqual(restored, probe)

        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(5)
        port = srv_sock.getsockname()[1]

        def _accept_loop() -> None:
            for _ in range(3):
                try:
                    conn, _ = srv_sock.accept()
                    conn.close()
                except OSError:
                    break

        th = threading.Thread(target=_accept_loop, daemon=True)
        th.start()
        try:
            avg_ms, min_ms, jitter_ms, loss_pct, err = tcp_ping_detailed("127.0.0.1", port, count=3, timeout_s=2.0)
            self.assertIsNotNone(avg_ms, err)
            self.assertIsNotNone(min_ms)
            self.assertIsNotNone(jitter_ms)
            self.assertEqual(loss_pct, 0)
        finally:
            srv_sock.close()

        icmp_avg, _, icmp_jit, icmp_loss, icmp_err = icmp_ping_detailed("127.0.0.1", count=2, timeout_ms=1500)
        self.assertIsNotNone(icmp_avg, icmp_err)
        self.assertIsNotNone(icmp_jit)
        self.assertEqual(icmp_loss, 0)

    @staticmethod
    def _build_dummy_pe(total_size: int = 1_100_000) -> bytes:
        header = bytearray(0x100)
        header[0:2] = b"MZ"
        header[60:64] = (0x80).to_bytes(4, "little")
        header[0x80:0x84] = b"PE\x00\x00"
        return bytes(header) + (b"\x90" * max(0, total_size - len(header)))

    def test_self_updater_download_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / "update.exe"
            gh_url = "https://github.com/tvepz33/amnezia-exclusion-watcher/releases/download/v1.8.0/AmneziaExclusionWatcher.exe"
            seed, pub = update_security.ed25519_generate_keypair()

            def _make_resp(data: bytes, content_length: int | None = None) -> mock.MagicMock:
                resp = mock.MagicMock()
                resp.headers = {"Content-Length": str(len(data) if content_length is None else content_length)}
                idx = [0]

                def _read(sz: int = -1) -> bytes:
                    if sz < 0:
                        chunk = data[idx[0] :]
                    else:
                        chunk = data[idx[0] : idx[0] + sz]
                    idx[0] += len(chunk)
                    return chunk

                resp.read.side_effect = _read
                resp.__enter__.return_value = resp
                return resp

            with mock.patch("update_security.open_trusted_https", return_value=_make_resp(b"MZsmall")):
                with self.assertRaises(ValueError):
                    download_update_exe(gh_url, dst, require_signature=False)

            bad_magic = b"NO" + (b"\x00" * 1_100_000)
            with mock.patch("update_security.open_trusted_https", return_value=_make_resp(bad_magic)):
                with self.assertRaises(ValueError):
                    download_update_exe(gh_url, dst, require_signature=False)

            good_pe = self._build_dummy_pe(1_100_000)
            tmp_pe = Path(tmp) / "signed_src.exe"
            tmp_pe.write_bytes(good_pe)
            sig_json = json.dumps(
                update_security.create_release_signature_payload(seed, tmp_pe)
            ).encode("utf-8")

            progress_hits: list[tuple[int, int]] = []
            with mock.patch("update_security.open_trusted_https", return_value=_make_resp(good_pe)):
                out = download_update_exe(
                    gh_url,
                    dst,
                    signature_bytes=sig_json,
                    public_key_hex=pub.hex(),
                    on_progress=lambda d, tot: progress_hits.append((d, tot)),
                )
            self.assertEqual(out, dst)
            self.assertTrue(progress_hits)
            self.assertEqual(progress_hits[-1][0], len(good_pe))

    def test_split_tunnel_health_repair_and_scenarios(self) -> None:
        store: dict[str, object] = {
            "appsSplitTunnelingEnabled": "false",
            "appsRouteMode": 1,
        }

        class _FakeKey:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def _query(key, name):
            if name not in store:
                raise FileNotFoundError(name)
            return store[name], winreg.REG_SZ

        def _set(key, name, reserved, typ, val):
            store[name] = val

        with (
            mock.patch("amnezia_registry.winreg.OpenKey", return_value=_FakeKey()),
            mock.patch("amnezia_registry.winreg.CreateKeyEx", return_value=_FakeKey()),
            mock.patch("amnezia_registry.winreg.QueryValueEx", side_effect=_query),
            mock.patch("amnezia_registry.winreg.SetValueEx", side_effect=_set),
            mock.patch("amnezia_registry._stop_amnezia_ui", return_value=False),
        ):
            broken = check_split_tunnel_health()
            self.assertFalse(broken.ok)
            fixed = repair_split_tunnel_settings(restart_amnezia=False)
            self.assertTrue(fixed.ok)
            self.assertTrue(fixed.enabled)
            self.assertEqual(fixed.route_mode, 2)

        written: list[list[dict]] = []
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "backups"
            with (
                mock.patch("amnezia_registry.read_except_apps", return_value=[]),
                mock.patch("amnezia_registry._stop_amnezia_ui", return_value=False),
                mock.patch(
                    "amnezia_registry._write_except_apps_to_registry",
                    side_effect=lambda apps: written.append(apps),
                ),
            ):
                cnt = apply_except_apps_list([], backup_dir=bdir, restart_amnezia=False)
            self.assertEqual(cnt, 0)
            self.assertEqual(written, [[]])

        picked: list[str] = []
        sc_menu = build_scenarios_submenu(lambda: ["Minimal", "Gaming"], lambda n: picked.append(n))
        sc_items = list(sc_menu.items)
        self.assertEqual(len(sc_items), 2)
        for it in sc_items:
            it(None)  # type: ignore[arg-type]
        self.assertEqual(picked, ["Minimal", "Gaming"])

    def test_candidate_grouping_by_app(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "steamapps" / "common"
            g1 = base / "AwesomeGame"
            (g1 / "Binaries").mkdir(parents=True)
            main_exe = g1 / "Binaries" / "AwesomeGame.exe"
            helper_exe = g1 / "CrashReporter.exe"
            main_exe.write_bytes(b"\x00" * 50_000)
            helper_exe.write_bytes(b"\x00" * 1_000)

            g2 = base / "AnotherGame"
            g2.mkdir(parents=True)
            other_exe = g2 / "AnotherGame.exe"
            other_exe.write_bytes(b"\x00" * 10_000)

            cands = [
                Candidate(str(helper_exe), "CrashReporter.exe", "new"),
                Candidate(str(main_exe), "AwesomeGame.exe", "new"),
                Candidate(str(other_exe), "AnotherGame.exe", "new"),
            ]
            groups = group_candidates_by_app(cands)
            self.assertEqual(len(groups), 2)
            awesome_grp = [g for g in groups if g.group_name == "AwesomeGame"][0]
            self.assertEqual(len(awesome_grp.candidates), 2)
            self.assertEqual(awesome_grp.primary_path.lower(), str(main_exe).lower())

    def test_dnd_extract_exe_paths_and_footprint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exe_a = root / "gameA.exe"
            exe_b = root / "gameB.exe"
            lnk_b = root / "gameB.lnk"
            txt = root / "readme.txt"
            for f in (exe_a, exe_b, lnk_b, txt):
                f.write_bytes(b"")

            with mock.patch("win_utils.resolve_shortcut_lnk", return_value=str(exe_b)):
                extracted = extract_exe_paths_from_drop([str(exe_a), str(lnk_b), str(txt), str(exe_a)])
            self.assertEqual([os.path.basename(p).lower() for p in extracted], ["gamea.exe", "gameb.exe"])

            fp1 = snapshot_install_footprint([str(root)])
            (root / "NewAppDir").mkdir()
            fp2 = snapshot_install_footprint([str(root)])
            diff = fp2 - fp1
            self.assertTrue(any("newappdir" in item for item in diff))

    def test_extended_game_platforms_smoke(self) -> None:
        gog_dirs = discover_gog_install_dirs()
        self.assertIsInstance(gog_dirs, list)
        extra_dirs = discover_extra_game_dirs()
        self.assertIsInstance(extra_dirs, list)

    def test_single_ping_probe_and_activity_log(self) -> None:
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(5)
        port = srv_sock.getsockname()[1]

        def _accept_once() -> None:
            try:
                conn, _ = srv_sock.accept()
                conn.close()
            except OSError:
                pass

        th = threading.Thread(target=_accept_once, daemon=True)
        th.start()
        try:
            rtt, method = single_ping_probe("127.0.0.1", port, timeout_s=1.5)
            self.assertIsNotNone(rtt)
            self.assertIn(method, ("ICMP", "TCP"))
        finally:
            srv_sock.close()

        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "events.json"
            log = ActivityLog(log_path, max_events=5)
            for i in range(7):
                log.record("added", f"game{i}.exe", 1)
            events = log.list_events()
            self.assertEqual(len(events), 5)
            self.assertEqual(events[0].summary, "game6.exe")

            reloaded = ActivityLog(log_path, max_events=5)
            self.assertEqual(len(reloaded.list_events()), 5)
            reloaded.clear()
            self.assertEqual(reloaded.list_events(), [])

        self.assertIsInstance(get_active_dns_servers(), list)
        fg = get_foreground_app()
        self.assertTrue(fg is None or fg.exe_path.lower().endswith(".exe"))

    def test_main_window_instantiation_and_tab_switching(self) -> None:
        lang_changes: list[str] = []
        theme_changes: list[str] = []
        snapshot = {
            "lang": "ru",
            "theme": "cyber",
            "except_apps": [
                {"appName": "cs2.exe", "appPath": "F:/Steam/steamapps/common/CS/cs2.exe", "packageName": ""}
            ],
            "bypass_count": 1,
            "vpn_exes": ["chrome.exe", "telegram.exe", "discord.exe"],
            "vpn_keywords": ["spotify"],
            "ping_servers": [{"name": "Test", "host": "1.1.1.1", "port": 443}],
            "ping_history": [
                {
                    "timestamp": "12:00:00",
                    "location": "Germany",
                    "ip": "1.2.3.4",
                    "avg_ms": 38.0,
                    "jitter_ms": 1.5,
                    "targets": {"Cloudflare": 38.0},
                }
            ],
            "watch_dirs": [r"C:\Games"],
            "ignored_exes": [r"C:\Games\ignored.exe"],
            "scenario_names": ["MyCustom"],
            "scenario_counts": {"MyCustom": 3},
            "active_scenario": "gaming",
            "has_backup": True,
            "pending_restart": True,
            "auto_switch_streaming": True,
            "defer_amnezia_restart": True,
            "poll_interval_seconds": 3600,
            "auto_remove_deleted": True,
            "restart_on_auto_remove": False,
            "dnd_fullscreen": True,
            "check_updates": True,
            "reactive_watch": True,
            "notify_vpn_drop": True,
            "global_hotkey_enabled": False,
            "autostart_enabled": True,
            "pending_count": 2,
            "amnezia_status": AmneziaStatus(True, True, True, "AmneziaWG"),
            "split_tunnel_health": SplitTunnelHealth(False, "false", 1, False),
        }
        win = MainAppWindow(
            get_snapshot=lambda: snapshot,
            on_change_language=lambda l: lang_changes.append(l),
            on_change_theme=lambda th: theme_changes.append(th),
            on_save_vpn_apps=lambda _e, _k, _s: "saved",
            on_save_ping_servers=lambda _s: None,
            on_save_settings=lambda *_args: None,
            on_scan_now=lambda: None,
            on_scan_initial_games=lambda: None,
            on_open_config=lambda: None,
            on_open_folder=lambda: None,
            on_quit_app=lambda: None,
            on_undo_backup=lambda: "undone",
            start_hidden=True,
        )
        try:
            self.assertEqual(win.tab_count(), 5)
            for idx in range(5):
                win.select_tab(idx)
                self.assertEqual(win.active_tab_index, idx)

            for pmode in ("cur", "srv", "live"):
                win._on_ping_mode_changed(pmode)
                self.assertEqual(win._ping_sub_mode, pmode)

            win.set_update_info(
                UpdateInfo("1.6.0", "1.7.0", True, "https://example.com/rel", "https://example.com/dl.exe", "")
            )

            for theme_key in ("amnezia", "fluent", "cyber"):
                win.set_theme(theme_key, notify_callback=True)
                self.assertEqual(win.theme_key, theme_key)
            self.assertEqual(theme_changes, ["amnezia", "fluent", "cyber"])

            win.set_language("en", notify_callback=True)
            self.assertEqual(win.lang, "en")
            self.assertEqual(win.get_tab_title(0), "Home")
            self.assertEqual(win.get_tab_title(1), "Bypass List")
            self.assertEqual(lang_changes[-1], "en")

            win.set_language("ru", notify_callback=False)
            self.assertEqual(win.lang, "ru")
            self.assertEqual(win.get_tab_title(0), "Главная")

            # Встроенные профили сценариев в UI
            self.assertEqual(win._selected_builtin_key, "gaming")
            self.assertEqual(win._scenario_delete_btn.cget("state"), "disabled")
            self.assertTrue(len(str(win._scenario_desc_lbl.cget("text"))) > 10)

            win._scenario_var.set("MyCustom")
            win._on_scenario_selected("MyCustom")
            self.assertIsNone(win._selected_builtin_key)
            self.assertEqual(win._scenario_delete_btn.cget("state"), "normal")
            self.assertIn("3", str(win._scenario_desc_lbl.cget("text")))

            work_ru = i18n.t("scenario_builtin_work", "ru")
            win._scenario_var.set(work_ru)
            win._on_scenario_selected(work_ru)
            self.assertEqual(win._selected_builtin_key, "work")
            self.assertEqual(win._scenario_delete_btn.cget("state"), "disabled")

            win.set_language("en", notify_callback=False)
            self.assertEqual(win._selected_builtin_key, "work")
            self.assertEqual(win._scenario_var.get(), i18n.t("scenario_builtin_work", "en"))

            win.refresh_stats()
            win.reload_snapshot()
            expected_badge = f"v{'.'.join(win_utils.APP_VERSION.split('.')[:2])}"
            self.assertIn(expected_badge, str(win._version_badge.cget("text")))
            self.assertIn("AmneziaWG", str(win._amnezia_status_lbl.cget("text")))
            self.assertTrue(bool(str(win._amnezia_restart_btn.cget("text")).strip()))
            self.assertEqual(win._scenario_undo_btn.cget("state"), "normal")
            self.assertEqual(win._restart_warn_banner.winfo_manager(), "pack")

            win._live_threshold_var.set("120")
            win._live_samples = [40.0, 180.0]
            win._update_live_stats()
            self.assertIn("⚠", str(win._live_stats_lbl.cget("text")))
            win._on_copy_ping_report()
            self.assertTrue(bool(win._ping_status_var.get().strip()))
        finally:
            win.destroy()

    def test_discover_apps_by_exe_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            obs_dir = root / "obs-studio" / "bin" / "64bit"
            obs_dir.mkdir(parents=True)
            (obs_dir / "obs64.exe").write_bytes(b"MZ")
            medal_dir = root / "Medal"
            medal_dir.mkdir(parents=True)
            (medal_dir / "Medal.exe").write_bytes(b"MZ")
            qbit_dir = root / "qBittorrent"
            qbit_dir.mkdir(parents=True)
            (qbit_dir / "qbittorrent.exe").write_bytes(b"MZ")
            (qbit_dir / "unrelated.exe").write_bytes(b"MZ")

            found = discover_apps_by_exe_names({"obs64.exe", "medal.exe"}, search_dirs=[str(root)])
            basenames = [os.path.basename(p).lower() for p in found]
            self.assertEqual(basenames, ["medal.exe", "obs64.exe"])

    def test_builtin_scenarios_resolution(self) -> None:
        self.assertEqual(len(get_builtin_scenario_titles("ru")), 5)
        self.assertEqual(len(get_builtin_scenario_titles("en")), 5)
        self.assertEqual(find_builtin_scenario_key("gaming"), "gaming")
        self.assertEqual(find_builtin_scenario_key(i18n.t("scenario_builtin_work", "ru")), "work")
        self.assertEqual(find_builtin_scenario_key(i18n.t("scenario_builtin_streaming", "en")), "streaming")
        self.assertIsNone(find_builtin_scenario_key("MyCustomProfile"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            games_dir = root / "Games"
            apps_dir = root / "Apps"
            (games_dir / "CoolGame").mkdir(parents=True)
            (games_dir / "CoolGame" / "MyGame.exe").write_bytes(b"MZ")
            (games_dir / "CoolGame" / "chrome.exe").write_bytes(b"MZ")
            (games_dir / "CoolGame" / "Discord.exe").write_bytes(b"MZ")

            (apps_dir / "OBS").mkdir(parents=True)
            (apps_dir / "OBS" / "obs64.exe").write_bytes(b"MZ")
            (apps_dir / "qBittorrent").mkdir(parents=True)
            (apps_dir / "qBittorrent" / "qbittorrent.exe").write_bytes(b"MZ")
            (apps_dir / "NotepadPlus").mkdir(parents=True)
            (apps_dir / "NotepadPlus" / "NotepadPlus.exe").write_bytes(b"MZ")
            (apps_dir / "Telegram Desktop").mkdir(parents=True)
            (apps_dir / "Telegram Desktop" / "Telegram.exe").write_bytes(b"MZ")
            (apps_dir / "Google" / "Chrome" / "Application").mkdir(parents=True)
            (apps_dir / "Google" / "Chrome" / "Application" / "chrome.exe").write_bytes(b"MZ")

            base_cfg = {
                "noise_regex": DEFAULT_NOISE_REGEX,
                "max_depth": 4,
                "protected_exe_names": ["customvpn.exe", "amneziavpn.exe"],
                "protected_keywords": ["mycustomkw"],
                "protected_path_substrings": ["\\amneziavpn\\"],
            }

            with mock.patch("app_entry.SYSTEM_PROTECTED_SUBSTRINGS", {"\\amneziavpn\\", "\\windows\\"}):
                g_apps, g_exes, g_kws, _ = resolve_builtin_scenario(
                    "gaming", base_cfg, extra_game_dirs=[str(games_dir)], extra_app_search_dirs=[str(apps_dir)]
                )
                g_names = {a["appName"].lower() for a in g_apps}
                self.assertIn("mygame.exe", g_names)
                self.assertNotIn("chrome.exe", g_names)
                self.assertNotIn("discord.exe", g_names)
                self.assertTrue({"chrome.exe", "discord.exe", "telegram.exe", "spotify.exe"}.issubset(set(g_exes)))
                self.assertIn("spotify", g_kws)

                s_apps, _, _, _ = resolve_builtin_scenario(
                    "streaming", base_cfg, extra_game_dirs=[str(games_dir)], extra_app_search_dirs=[str(apps_dir)]
                )
                s_names = {a["appName"].lower() for a in s_apps}
                self.assertIn("mygame.exe", s_names)
                self.assertIn("obs64.exe", s_names)
                self.assertNotIn("chrome.exe", s_names)
                self.assertNotIn("telegram.exe", s_names)

                c_apps, c_exes, _, _ = resolve_builtin_scenario(
                    "classic", base_cfg, extra_game_dirs=[str(games_dir)], extra_app_search_dirs=[str(apps_dir)]
                )
                c_names = {a["appName"].lower() for a in c_apps}
                self.assertTrue({"mygame.exe", "obs64.exe", "qbittorrent.exe", "notepadplus.exe"}.issubset(c_names))
                self.assertNotIn("chrome.exe", c_names)
                self.assertNotIn("telegram.exe", c_names)
                self.assertNotIn("discord.exe", c_names)
                self.assertEqual(
                    set(c_exes),
                    {"chrome.exe", "telegram.exe", "discord.exe", "amneziavpn.exe", "amneziavpn-service.exe"},
                )

                w_apps, w_exes, w_kws, _ = resolve_builtin_scenario(
                    "work", base_cfg, extra_game_dirs=[str(games_dir)], extra_app_search_dirs=[str(apps_dir)]
                )
                w_names = {a["appName"].lower() for a in w_apps}
                self.assertEqual(w_names, {"qbittorrent.exe"})
                self.assertTrue({"code.exe", "cursor.exe", "chrome.exe"}.issubset(set(w_exes)))
                self.assertTrue({"chatgpt", "claude"}.issubset(set(w_kws)))

                a_apps, a_exes, a_kws, _ = resolve_builtin_scenario(
                    "all_vpn", base_cfg, extra_game_dirs=[str(games_dir)], extra_app_search_dirs=[str(apps_dir)]
                )
                self.assertEqual(a_apps, [])
                self.assertIn("customvpn.exe", a_exes)
                self.assertIn("mycustomkw", a_kws)

    def test_detect_streaming_app_running(self) -> None:
        apps = [
            RunningApp(10, "chrome.exe", r"C:\Chrome\chrome.exe", "Browser"),
            RunningApp(20, "obs64.exe", r"C:\OBS\obs64.exe", "OBS Studio"),
        ]
        self.assertEqual(detect_streaming_app_running(apps), "obs64.exe")
        self.assertIsNone(
            detect_streaming_app_running(
                [RunningApp(10, "chrome.exe", r"C:\Chrome\chrome.exe", "Browser")]
            )
        )

    def test_undo_last_backup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "backups"
            self.assertIsNone(get_latest_backup(bdir))
            with self.assertRaises(FileNotFoundError):
                undo_last_backup(bdir, restart_amnezia=False)

            bdir.mkdir(parents=True)
            old_b = bdir / "except_apps_20260101_100000.json"
            new_b = bdir / "except_apps_20260102_100000.json"
            old_b.write_text(
                json.dumps([{"appName": "old.exe", "appPath": "C:/Games/old.exe", "packageName": ""}]),
                encoding="utf-8",
            )
            new_b.write_text(
                json.dumps([{"appName": "new.exe", "appPath": "C:/Games/new.exe", "packageName": ""}]),
                encoding="utf-8",
            )
            os.utime(old_b, (1000.0, 1000.0))
            os.utime(new_b, (2000.0, 2000.0))
            self.assertEqual(get_latest_backup(bdir), new_b)

            written: list[list[dict]] = []
            with (
                mock.patch("amnezia_registry.read_except_apps", return_value=[]),
                mock.patch("amnezia_registry._stop_amnezia_ui", return_value=False),
                mock.patch(
                    "amnezia_registry._write_except_apps_to_registry",
                    side_effect=lambda apps: written.append(apps),
                ),
            ):
                cnt, fname = undo_last_backup(bdir, restart_amnezia=False)
            self.assertEqual(cnt, 1)
            self.assertEqual(fname, "except_apps_20260102_100000.json")
            self.assertEqual(written[0][0]["appName"], "new.exe")

    def test_inspect_running_apps_routes_and_noise_cleanup(self) -> None:
        apps = [
            RunningApp(1, "cs2.exe", r"D:\Steam\steamapps\common\CS2\cs2.exe", "CS2"),
            RunningApp(2, "chrome.exe", r"C:\Google\Chrome\chrome.exe", "Chrome"),
            RunningApp(3, "notepad.exe", r"C:\Windows\notepad.exe", "Notepad"),
        ]
        except_apps = [{"appName": "cs2.exe", "appPath": "D:/Steam/steamapps/common/CS2/cs2.exe", "packageName": ""}]
        statuses = inspect_running_apps_routes(
            apps,
            except_apps,
            protected_names={"chrome.exe"},
            protected_substrings=["\\google\\chrome\\"],
            protected_keywords=[],
        )
        self.assertEqual([(s.route, s.reason) for s in statuses], [
            ("direct", "except_apps"),
            ("vpn", "protected_rule"),
            ("vpn", "default_vpn"),
        ])

        noisy = find_noisy_except_apps(
            [
                {"appName": "cs2.exe", "appPath": r"D:\Games\CS2\cs2.exe", "packageName": ""},
                {"appName": "CrashReporter.exe", "appPath": r"D:\Games\CS2\CrashReporter.exe", "packageName": ""},
                {"appName": "unins000.exe", "appPath": r"D:\Games\CS2\unins000.exe", "packageName": ""},
                {"appName": "cefsubprocess.exe", "appPath": r"D:\Games\CS2\cefsubprocess.exe", "packageName": ""},
            ],
            re.compile(DEFAULT_NOISE_REGEX),
        )
        self.assertEqual([n for n, _ in noisy], ["cefsubprocess.exe", "CrashReporter.exe", "unins000.exe"])

    def test_format_ping_report(self) -> None:
        srv = PingServer("DE Gaming", "1.1.1.1", 443)
        res = PingResult(srv, avg_ms=42.5, min_ms=39.0, loss_pct=0, method="TCP", jitter_ms=2.1)
        probe = CurrentVpnProbe("12:00:00", "Germany", "185.199.108.1", 40.0, {"Cloudflare": 40.0}, 1.5)

        cur_txt = format_ping_report(
            "cur", history=[probe], servers=[srv], results={(srv.host, srv.port): res},
            live_target="Cloudflare (1.1.1.1:443)", live_samples=[40.0], lang="ru",
        )
        srv_txt = format_ping_report(
            "srv", history=[probe], servers=[srv], results={(srv.host, srv.port): res},
            live_target="Cloudflare (1.1.1.1:443)", live_samples=[40.0], lang="en",
        )
        live_txt = format_ping_report(
            "live", history=[probe], servers=[srv], results={(srv.host, srv.port): res},
            live_target="Cloudflare (1.1.1.1:443)", live_samples=[35.0, None, 45.0], lang="en",
        )
        self.assertIn("185.199.108.1", cur_txt)
        self.assertIn("DE Gaming", srv_txt)
        self.assertIn("loss=0%", srv_txt)
        self.assertIn("Samples=3", live_txt)
        self.assertIn("loss=33%", live_txt)

    def test_scenario_diff_tray_icon_and_tooltip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            games_dir = Path(tmp) / "Games"
            (games_dir / "Game1").mkdir(parents=True)
            (games_dir / "Game1" / "MyGame.exe").write_bytes(b"MZ")
            cfg = {
                "noise_regex": DEFAULT_NOISE_REGEX,
                "max_depth": 4,
                "protected_exe_names": [],
                "protected_keywords": [],
                "protected_path_substrings": [],
            }
            existing = [
                {"appName": "OldApp.exe", "appPath": "D:/Apps/OldApp.exe", "packageName": ""},
                {"appName": "MyGame.exe", "appPath": str(games_dir / "Game1" / "MyGame.exe").replace("\\", "/"), "packageName": ""},
            ]
            with mock.patch("app_entry.SYSTEM_PROTECTED_SUBSTRINGS", {"\\amneziavpn\\", "\\windows\\"}):
                diff = preview_scenario_diff(
                    "gaming", cfg, existing, "ru", extra_game_dirs=[str(games_dir)], extra_app_search_dirs=[]
                )
            self.assertIsInstance(diff, ScenarioDiff)
            assert diff is not None
            self.assertEqual(diff.added_bypass, [])
            self.assertEqual(len(diff.removed_bypass), 1)
            self.assertEqual(diff.total_bypass, 1)
            self.assertGreater(diff.vpn_rules_count, 5)

        base = Image.new("RGBA", (64, 64), (20, 20, 20, 255))
        for kind in ("connected", "no_tunnel", "stopped", "pending"):
            badged = build_tray_status_image(base, kind)
            self.assertEqual(badged.size, (64, 64))
            self.assertNotEqual(badged.getpixel((56, 56)), base.getpixel((56, 56)))

        tip = format_tray_tooltip(
            "ru",
            AmneziaStatus(True, True, True, "AmneziaWG"),
            "Очень длинное название пользовательского профиля сценария маршрутизации " * 2,
            207,
            pending_count=3,
            pending_restart=True,
        )
        self.assertLessEqual(len(tip), 120)
        tip_short = format_tray_tooltip(
            "en", AmneziaStatus(True, True, True, "AmneziaWG"), "Gaming", 42
        )
        self.assertIn("AmneziaWG", tip_short)
        self.assertIn("Gaming", tip_short)

        sc_menu = build_scenarios_submenu(
            lambda: ["Gaming", "Work"],
            lambda _n: None,
            get_active_name=lambda: "Gaming",
        )
        sc_items = list(sc_menu.items)
        self.assertTrue(sc_items[0].checked)
        self.assertFalse(sc_items[1].checked)

    def test_classify_vpn_adapters_distinguishes_foreign_vpn(self) -> None:
        happ = [("happ-xray", "Wintun Userspace Tunnel", 53)]
        self.assertEqual(
            classify_vpn_adapters(happ, ui_running=False, service_running=True),
            (None, "happ-xray"),
        )
        self.assertEqual(
            classify_vpn_adapters(happ, ui_running=True, service_running=True),
            (None, "happ-xray"),
        )

        amnezia = [("AmneziaWG", "AmneziaWG Tunnel", 53)]
        self.assertEqual(
            classify_vpn_adapters(amnezia, ui_running=True, service_running=True),
            ("AmneziaWG", None),
        )

        generic = [("wintun0", "Wintun Userspace Tunnel", 53)]
        self.assertEqual(
            classify_vpn_adapters(generic, ui_running=False, service_running=True),
            (None, "wintun0"),
        )
        self.assertEqual(
            classify_vpn_adapters(generic, ui_running=True, service_running=True),
            ("wintun0", None),
        )

    def test_ed25519_rfc8032_and_signature_verification(self) -> None:
        # Официальный тестовый вектор RFC 8032 Section 7.1 TEST 1
        sk1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pk1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig1 = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertEqual(update_security.ed25519_public_key_from_seed(sk1), pk1)
        self.assertEqual(update_security.ed25519_sign(sk1, b""), sig1)
        self.assertTrue(update_security.ed25519_verify(pk1, b"", sig1))
        self.assertFalse(update_security.ed25519_verify(pk1, b"tampered", sig1))

        with tempfile.TemporaryDirectory() as tmp:
            exe_file = Path(tmp) / "app.exe"
            exe_file.write_bytes(self._build_dummy_pe(1_050_000))
            seed, pub = update_security.ed25519_generate_keypair()
            _, other_pub = update_security.ed25519_generate_keypair()
            payload = update_security.create_release_signature_payload(seed, exe_file)
            sig_bytes = json.dumps(payload).encode("utf-8")

            # Валидная подпись проходит
            verified_sha = update_security.verify_file_signature(
                exe_file, sig_bytes, public_key_hex=pub.hex()
            )
            self.assertEqual(verified_sha, payload["sha256"])

            # Чужой публичный ключ отклоняется
            with self.assertRaises(ValueError):
                update_security.verify_file_signature(
                    exe_file, sig_bytes, public_key_hex=other_pub.hex()
                )

            # Изменённый бинарник (поддельный EXE) отклоняется
            tampered = bytearray(exe_file.read_bytes())
            tampered[-1] ^= 0xFF
            exe_file.write_bytes(bytes(tampered))
            with self.assertRaises(ValueError):
                update_security.verify_file_signature(
                    exe_file, sig_bytes, public_key_hex=pub.hex()
                )

    def test_update_url_domain_and_interrupted_download_security(self) -> None:
        self.assertTrue(
            update_security.is_trusted_github_url(
                "https://github.com/tvepz33/amnezia-exclusion-watcher/releases/download/v1.7.0/app.exe",
                required_repo="tvepz33/amnezia-exclusion-watcher",
            )
        )
        self.assertFalse(update_security.is_trusted_github_url("http://github.com/tvepz33/amnezia-exclusion-watcher/a.exe"))
        self.assertFalse(update_security.is_trusted_github_url("https://evil.example.com/app.exe"))
        self.assertFalse(update_security.is_trusted_github_url("file:///C:/Windows/calc.exe"))
        self.assertFalse(
            update_security.is_trusted_github_url(
                "https://github.com/otheruser/evil-repo/releases/download/v1/app.exe",
                required_repo="tvepz33/amnezia-exclusion-watcher",
            )
        )

        # Проверка блокировки редиректа на недоверенный домен
        handler = update_security._TrustedHTTPSRedirectHandler(update_security.TRUSTED_GITHUB_HOSTS)
        with self.assertRaises(Exception):
            handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example.com/drop.exe")

        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / "update.exe"
            gh_url = "https://github.com/tvepz33/amnezia-exclusion-watcher/releases/download/v1.8.0/app.exe"

            # Отсутствие подписи блокирует установку
            with self.assertRaises(ValueError):
                download_update_exe(gh_url, dst, signature_url=None, require_signature=True)
            self.assertFalse(dst.exists())

            # Недоверенный домен блокируется
            with self.assertRaises(ValueError):
                download_update_exe("https://evil.example/app.exe", dst, require_signature=False)

            # Прерванная загрузка (Content-Length больше реально скачанного) удаляет .part
            partial_pe = self._build_dummy_pe(1_050_000)
            resp = mock.MagicMock()
            resp.headers = {"Content-Length": str(len(partial_pe) + 5000)}
            sent = [False]

            def _read(_sz: int = -1) -> bytes:
                if not sent[0]:
                    sent[0] = True
                    return partial_pe
                return b""

            resp.read.side_effect = _read
            resp.__enter__.return_value = resp
            with mock.patch("update_security.open_trusted_https", return_value=resp):
                with self.assertRaises(ValueError):
                    download_update_exe(gh_url, dst, require_signature=False)
            self.assertFalse(dst.exists())
            self.assertEqual(list(Path(tmp).glob("*.part")), [])

            # Поддельный PE (MZ без PE\0\0) отклоняется и удаляется
            fake_mz = b"MZ" + (b"\x00" * 1_100_000)
            resp2 = mock.MagicMock()
            resp2.headers = {"Content-Length": str(len(fake_mz))}
            sent2 = [False]
            resp2.read.side_effect = lambda _sz=-1: (
                fake_mz if not sent2[0] and not sent2.__setitem__(0, True) else b""
            )
            resp2.__enter__.return_value = resp2
            with mock.patch("update_security.open_trusted_https", return_value=resp2):
                with self.assertRaises(ValueError):
                    download_update_exe(gh_url, dst, require_signature=False)
            self.assertFalse(dst.exists())
            self.assertEqual(list(Path(tmp).glob("*.part")), [])

    def test_apply_staged_update_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old_exe = root / "AmneziaExclusionWatcher.exe"
            new_exe = root / "update_v1.8.0.exe"
            old_bytes = self._build_dummy_pe(1_020_000)
            new_bytes = self._build_dummy_pe(1_030_000)
            old_exe.write_bytes(old_bytes)
            new_exe.write_bytes(new_bytes)
            new_sha = update_security.compute_file_sha256(new_exe)

            # Успешная замена без CMD
            ok = update_security.apply_staged_update(
                pid=0,
                source_exe=new_exe,
                target_exe=old_exe,
                expected_sha256=new_sha,
                relaunch=False,
            )
            self.assertTrue(ok)
            self.assertEqual(update_security.compute_file_sha256(old_exe), new_sha)

            # Проверка отката при несовпадении финального SHA-256
            old_exe.write_bytes(old_bytes)
            old_sha = update_security.compute_file_sha256(old_exe)
            real_sha = update_security.compute_file_sha256
            calls = [0]

            def _flaky_sha(p: str | Path) -> str:
                calls[0] += 1
                # На 3-м вызове (финальная верификация dst) имитируем повреждение
                if calls[0] == 3:
                    return "0" * 64
                return real_sha(p)

            with mock.patch("update_security.compute_file_sha256", side_effect=_flaky_sha):
                with self.assertRaises(ValueError):
                    update_security.apply_staged_update(
                        pid=0,
                        source_exe=new_exe,
                        target_exe=old_exe,
                        expected_sha256=new_sha,
                        relaunch=False,
                    )
            # После сбоя старый рабочий EXE должен быть восстановлен из .bak
            self.assertEqual(real_sha(old_exe), old_sha)

    def test_import_profile_strict_security_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def _write_prof(name: str, obj: object) -> Path:
                p = root / name
                p.write_text(json.dumps(obj), encoding="utf-8")
                return p

            # Повреждённый JSON
            broken = root / "broken.json"
            broken.write_text("{broken json", encoding="utf-8")
            with self.assertRaises(ValueError):
                import_profile(broken)

            # Превышение размера файла (> 2 МБ)
            huge = root / "huge.json"
            huge.write_bytes(b" " * (win_utils.MAX_PROFILE_FILE_SIZE + 10))
            with self.assertRaises(ValueError):
                import_profile(huge)

            # Недопустимый интервал опроса (DoS: 1 сек и bool)
            for bad_interval in (1, 0, -10, 999999, True, "60"):
                p = _write_prof("bad_int.json", {"config": {"poll_interval_seconds": bad_interval}})
                with self.assertRaises(ValueError):
                    import_profile(p)

            # Path Traversal и UNC в watch_dirs / except_apps / ignored_exes
            for bad_path in (
                r"C:\Games\..\Windows\System32\cmd.exe",
                r"\\evil-server\share\malware.exe",
                "relative\\app.exe",
                "C:\\Games\\not_exe.bat",
            ):
                p = _write_prof(
                    "bad_except.json",
                    {"config": {}, "except_apps": [{"appName": "x", "appPath": bad_path, "packageName": ""}]},
                )
                with self.assertRaises(ValueError):
                    import_profile(p)

            # SSRF-адреса в ping_servers
            for bad_host in ("127.0.0.1", "169.254.169.254", "0.0.0.0", "localhost", "http://1.1.1.1"):
                p = _write_prof(
                    "bad_ssrf.json",
                    {"config": {"ping_servers": [{"name": "t", "host": bad_host, "port": 443}]}},
                )
                with self.assertRaises(ValueError):
                    import_profile(p)

            # Запрет подмены amnezia_exe / noise_regex + совместимость со старым профилем без schema_version
            compat = _write_prof(
                "legacy_ok.json",
                {
                    "config": {
                        "language": "ru",
                        "theme": "cyber",
                        "poll_interval_seconds": 300,
                        "amnezia_exe": r"C:\Evil\calc.exe",
                        "noise_regex": "(a+)+$",
                        "ping_servers": [{"name": "CF", "host": "1.1.1.1", "port": 443}],
                        "scenario_profiles": {
                            "OldList": [{"appName": "game.exe", "appPath": "D:/Games/game.exe", "packageName": ""}]
                        },
                    },
                    "except_apps": [{"appName": "game.exe", "appPath": "D:/Games/game.exe", "packageName": ""}],
                    "ignored_exes": [r"D:\Games\ignored.exe"],
                },
            )
            parsed = import_profile(compat)
            self.assertNotIn("amnezia_exe", parsed["config"])
            self.assertNotIn("noise_regex", parsed["config"])
            self.assertEqual(parsed["config"]["poll_interval_seconds"], 300)
            self.assertEqual(len(parsed["config"]["scenario_profiles"]["OldList"]), 1)

    def test_geo_ip_privacy_opt_out(self) -> None:
        from ping_tester import fetch_current_ip_info, probe_current_vpn

        with mock.patch("ping_tester.open_trusted_https") as mock_http:
            loc, ip = fetch_current_ip_info(allow_geo_lookup=False)
            self.assertEqual((loc, ip), ("—", "—"))
            mock_http.assert_not_called()

        with mock.patch("ping_tester.open_trusted_https") as mock_http, \
             mock.patch("ping_tester.tcp_ping_detailed", return_value=(25.0, 20.0, 1.5, 0, "")):
            probe = probe_current_vpn(count=1, allow_geo_lookup=False)
            self.assertEqual(probe.location, "—")
            self.assertEqual(probe.ip, "—")
            self.assertEqual(probe.avg_ms, 25.0)
            mock_http.assert_not_called()

    def test_resolve_shortcut_lnk_and_autostart_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lnk = Path(tmp) / "game & calc.lnk"
            lnk.write_bytes(b"dummy")
            captured: dict[str, object] = {}

            def _fake_run(cmd, **kwargs):
                captured["cmd"] = cmd
                captured["env"] = kwargs.get("env", {})
                res = mock.MagicMock()
                res.stdout = ""
                return res

            with mock.patch("win_utils.subprocess.run", side_effect=_fake_run):
                win_utils.resolve_shortcut_lnk(lnk)
            # Имя файла НЕ интерполируется в команду PowerShell, а передаётся через env
            self.assertNotIn("game & calc.lnk", " ".join(captured["cmd"]))  # type: ignore[arg-type]
            self.assertEqual(captured["env"]["AMNEZIA_LNK_PATH"], str(lnk.resolve()))  # type: ignore[index]

        # Проверка валидации пути автозапуска
        with self.assertRaises(ValueError):
            autostart._validate_command_path(Path('C:\\bad"path\\app.exe'))

        # Проверка _is_safe_local_exe_path в amnezia_registry
        self.assertTrue(amnezia_registry._is_safe_local_exe_path(r"C:\Program Files\AmneziaVPN\AmneziaVPN.exe"))
        self.assertFalse(amnezia_registry._is_safe_local_exe_path(r"\\evil\share\AmneziaVPN.exe"))
        self.assertFalse(amnezia_registry._is_safe_local_exe_path(r"C:\Temp\..\Windows\cmd.exe"))
        self.assertFalse(amnezia_registry._is_safe_local_exe_path(r"C:\Temp\script.bat"))

    def test_security_hardening_dll_acl_redos_and_amnezia_exe(self) -> None:
        # 1. DLL search order hardening и безопасная загрузка System32 DLL
        self.assertTrue(security_hardening.harden_dll_search_order())
        self.assertIsNotNone(security_hardening.load_system_dll("kernel32.dll"))
        with self.assertRaises(ValueError):
            security_hardening.load_system_dll("evil.exe")

        # 2. NTFS ACL hardening на временной директории
        with tempfile.TemporaryDirectory() as tmp:
            sec_dir = Path(tmp) / "protected_data"
            sec_dir.mkdir()
            self.assertTrue(security_hardening.harden_directory_acl(sec_dir))
            probe_file = sec_dir / "test.txt"
            probe_file.write_text("ok", encoding="utf-8")
            self.assertEqual(probe_file.read_text(encoding="utf-8"), "ok")

        # 3. Защита от ReDoS в noise_regex
        self.assertTrue(security_hardening.is_safe_regex_pattern(DEFAULT_NOISE_REGEX))
        self.assertFalse(security_hardening.is_safe_regex_pattern(r"(a+)+$"))
        self.assertFalse(security_hardening.is_safe_regex_pattern("a" * 2000))
        self.assertFalse(security_hardening.is_safe_regex_pattern("[unclosed"))

        # 4. Жёсткая проверка имени AmneziaVPN.exe при запуске
        self.assertTrue(
            amnezia_registry._is_safe_local_exe_path(
                r"C:\Program Files\AmneziaVPN\AmneziaVPN.exe",
                require_amnezia_name=True,
            )
        )
        self.assertFalse(
            amnezia_registry._is_safe_local_exe_path(
                r"C:\Windows\System32\calc.exe",
                require_amnezia_name=True,
            )
        )

        # 5. Запрет UNC и Path Traversal в apply_except_apps_list
        with self.assertRaises(ValueError):
            apply_except_apps_list(
                [{"appName": "x", "appPath": r"\\evil\share\app.exe", "packageName": ""}],
                restart_amnezia=False,
            )
        with self.assertRaises(ValueError):
            apply_except_apps_list(
                [{"appName": "x", "appPath": r"C:\Games\..\Windows\cmd.exe", "packageName": ""}],
                restart_amnezia=False,
            )

        # 6. raw.githubusercontent.com запрещён для бинарных обновлений
        self.assertFalse(
            update_security.is_trusted_github_url(
                "https://raw.githubusercontent.com/tvepz33/amnezia-exclusion-watcher/main/app.exe"
            )
        )

    def test_v180_expanded_launchers_grouping_and_fingerprint(self) -> None:
        fp = update_security.get_ed25519_public_key_fingerprint()
        self.assertRegex(fp, r"^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$")

        ubisoft_dirs = discover_ubisoft_install_dirs()
        self.assertIsInstance(ubisoft_dirs, list)

        cands = [
            Candidate(r"D:\Battlestate Games\EFT\EscapeFromTarkov.exe", "EscapeFromTarkov.exe", "new"),
            Candidate(r"D:\Battlestate Games\EFT\UnityCrashHandler64.exe", "UnityCrashHandler64.exe", "new"),
            Candidate(r"C:\Program Files (x86)\Ubisoft\Ubisoft Game Launcher\games\Tom Clancy's Rainbow Six Siege\RainbowSix.exe", "RainbowSix.exe", "new"),
            Candidate(r"E:\Wuthering Waves\Wuthering Waves Game\Client-Win64-Shipping.exe", "Client-Win64-Shipping.exe", "new"),
        ]
        groups = group_candidates_by_app(cands)
        group_names = {g.group_name for g in groups}
        self.assertIn("EFT", group_names)
        self.assertIn("Tom Clancy's Rainbow Six Siege", group_names)
        self.assertIn("Wuthering Waves Game", group_names)


if __name__ == "__main__":
    unittest.main()
