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

import amnezia_registry
import autostart
import i18n
from amnezia_registry import (
    decode_except_apps,
    encode_except_apps,
    list_backups,
    read_except_apps,
    restore_except_apps_from_backup,
)
from app_entry import build_theme_submenu
from ping_tester import (
    GAMING_PRESET_SERVERS,
    CurrentVpnProbe,
    PingServer,
    calc_jitter,
    icmp_ping,
    icmp_ping_detailed,
    parse_conf_file,
    parse_conf_files_in_dir,
    parse_server_input,
    tcp_ping,
    tcp_ping_detailed,
)
from win_utils import (
    AmneziaStatus,
    UpdateInfo,
    check_github_update,
    export_profile,
    get_amnezia_status,
    import_profile,
    is_fullscreen_app_active,
    is_version_newer,
    list_running_apps,
    parse_semver,
)
from themes import DEFAULT_THEME, SUPPORTED_THEMES, THEME_DISPLAY_NAMES, get_theme, normalize_theme
from ui import MainAppWindow
from scanner import (
    discover_default_watch_dirs,
    discover_steam_libraries,
    find_candidates,
    find_matching_except_apps,
    find_removed_except_apps,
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
                        "browser_download_url": "https://example.com/AmneziaExclusionWatcher.exe",
                    }
                ],
            }
        ).encode("utf-8")

        fake_resp = mock.MagicMock()
        fake_resp.read.return_value = payload
        fake_resp.__enter__.return_value = fake_resp
        with mock.patch("win_utils.urllib.request.urlopen", return_value=fake_resp):
            info = check_github_update(current_version="1.5.0")

        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info.latest_version, "1.6.0")
        self.assertTrue(info.is_newer)
        self.assertTrue(info.download_url.endswith(".exe"))

        with mock.patch("win_utils.urllib.request.urlopen", side_effect=OSError("offline")):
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
            "poll_interval_seconds": 3600,
            "auto_remove_deleted": True,
            "restart_on_auto_remove": False,
            "dnd_fullscreen": True,
            "check_updates": True,
            "autostart_enabled": True,
            "pending_count": 2,
            "amnezia_status": AmneziaStatus(True, True, True, "AmneziaWG"),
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
            start_hidden=True,
        )
        try:
            self.assertEqual(win.tab_count(), 5)
            for idx in range(5):
                win.select_tab(idx)
                self.assertEqual(win.active_tab_index, idx)

            win.set_update_info(
                UpdateInfo("1.5.0", "1.6.0", True, "https://example.com/rel", "https://example.com/dl.exe", "")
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

            win.refresh_stats()
        finally:
            win.destroy()


if __name__ == "__main__":
    unittest.main()
