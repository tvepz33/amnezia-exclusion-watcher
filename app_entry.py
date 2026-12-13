"""Портативная точка входа и системный трей для AmneziaVPN Exclusion Watcher."""

from __future__ import annotations

import argparse
import ctypes
import json
import logging
import os
import queue
import re
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from logging.handlers import RotatingFileHandler
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Callable

from PIL import Image, ImageDraw
import pystray

from amnezia_registry import (
    DEFAULT_AMNEZIA_EXE,
    apply_except_apps_list,
    check_split_tunnel_health,
    get_latest_backup,
    list_backups,
    read_except_apps,
    repair_split_tunnel_settings,
    restart_amnezia_ui,
    restore_except_apps_from_backup,
    undo_last_backup,
    update_except_apps,
)
from autostart import is_autostart_enabled, set_autostart
from i18n import detect_system_language, normalize_lang, t
from ping_tester import CurrentVpnProbe, PingServer, fetch_current_ip_info
from themes import DEFAULT_THEME, SUPPORTED_THEMES, THEME_DISPLAY_NAMES, normalize_theme
from security_hardening import (
    harden_directory_acl,
    harden_dll_search_order,
    is_reparse_point,
    is_safe_regex_pattern,
)
from update_security import apply_staged_update, cleanup_update_artifacts
from win_utils import (
    BUILTIN_SCENARIO_KEYS,
    BUILTIN_SCENARIOS,
    DOWNLOADER_BYPASS_EXES,
    STREAMING_BYPASS_EXES,
    ActivityLog,
    AmneziaStatus,
    GlobalHotkeyListener,
    NetworkDiagnostics,
    UpdateInfo,
    check_github_update,
    detect_streaming_app_running,
    download_update_exe,
    download_verified_update_exe,
    export_profile,
    get_active_dns_servers,
    get_amnezia_status,
    get_foreground_app,
    import_profile,
    is_fullscreen_app_active,
    launch_self_update_script,
    list_running_apps,
    snapshot_install_footprint,
)
from scanner import (
    AppRouteStatus,
    Candidate,
    discover_amnezia_exe,
    discover_apps_by_exe_names,
    discover_default_watch_dirs,
    find_candidates,
    find_matching_except_apps,
    find_noisy_except_apps,
    find_removed_except_apps,
    inspect_running_apps_routes,
    normalize_win_path,
    prune_missing_paths,
    scan_executables,
    scan_initial_games_and_launchers,
)
from ui import (
    MainAppWindow,
    ask_first_run_setup,
    ask_user_confirmation,
    manage_vpn_apps_dialog,
    ping_tester_dialog,
    show_info,
)

MUTEX_NAME = "Local\\AmneziaExclusionWatcherMutex"
ERROR_ALREADY_EXISTS = 183
DEFER_COOLDOWN_SECONDS = 900  # 15 минут

SYSTEM_PROTECTED_EXE_NAMES = {"amneziavpn.exe", "amneziavpn-service.exe"}
SYSTEM_PROTECTED_SUBSTRINGS = {"\\amneziavpn\\", "\\windows\\", "\\temp\\"}
PAIRED_DEFAULT_SUBSTRINGS = {
    "chrome.exe": "\\google\\chrome\\",
    "telegram.exe": "\\telegram desktop\\",
    "discord.exe": "\\discord\\",
}

DEFAULT_PROTECTED_EXE_NAMES = [
    "chrome.exe",
    "telegram.exe",
    "discord.exe",
    "amneziavpn.exe",
    "amneziavpn-service.exe",
]
DEFAULT_PROTECTED_PATH_SUBSTRINGS = [
    "\\google\\chrome\\",
    "\\telegram desktop\\",
    "\\discord\\",
    "\\amneziavpn\\",
    "\\windows\\",
    "\\temp\\",
]
DEFAULT_NOISE_REGEX = (
    r"(?i)(unins|uninstall|setup|install|crash|reporter|redist|vcredist|"
    r"dxsetup|prereq|vc_redist|dotnet|directx|physx|openal|7za|7zg|elevate|"
    r"updater|cefsubprocess|qtwebengine|webview2|minidump|diag|tcping|"
    r"vconsole|squirrel|update\.exe)"
)


def get_data_dir() -> Path:
    """Определить каталог хранения конфига, состояния, логов и бэкапов."""
    if getattr(sys, "frozen", False):
        local_app = os.environ.get("LOCALAPPDATA", str(Path.home()))
        data_dir = Path(local_app) / "AmneziaExclusionWatcher"
        data_dir.mkdir(parents=True, exist_ok=True)
        harden_directory_acl(data_dir)
        return data_dir
    return Path(__file__).resolve().parent


DATA_DIR = get_data_dir()
CONFIG_PATH = DATA_DIR / "config.json"
STATE_PATH = DATA_DIR / "state.json"
EVENTS_PATH = DATA_DIR / "events.json"
LOG_PATH = DATA_DIR / "watcher.log"
BACKUP_DIR = DATA_DIR / "backups"


def _get_resource_path(relative_path: str) -> Path:
    base = getattr(sys, "_MEIPASS", None)
    if base:
        return Path(base) / relative_path
    return Path(__file__).resolve().parent / relative_path


def setup_logging() -> logging.Logger:
    logger = logging.getLogger("amnezia_watcher")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(
        LOG_PATH,
        maxBytes=1_048_576,
        backupCount=3,
        encoding="utf-8",
    )
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    return logger


def acquire_single_instance_mutex() -> int | None:
    """Создать именованный Windows mutex; вернуть handle или None, если уже запущено."""
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.CreateMutexW(None, False, MUTEX_NAME)
    if not handle:
        return None
    if kernel32.GetLastError() == ERROR_ALREADY_EXISTS:
        kernel32.CloseHandle(handle)
        return None
    return int(handle)


def release_mutex(handle: int | None) -> None:
    if handle:
        ctypes.windll.kernel32.CloseHandle(handle)


def build_default_config() -> dict:
    """Сгенерировать портативную конфигурацию по умолчанию для текущего ПК."""
    return {
        "language": detect_system_language(),
        "theme": DEFAULT_THEME,
        "poll_interval_seconds": 3600,
        "auto_remove_deleted": True,
        "restart_on_auto_remove": False,
        "dnd_fullscreen": True,
        "check_updates": True,
        "geo_ip_enabled": True,
        "reactive_watch": True,
        "notify_vpn_drop": True,
        "global_hotkey_enabled": False,
        "active_scenario": "",
        "auto_switch_streaming": False,
        "defer_amnezia_restart": False,
        "scenario_profiles": {},
        "max_depth": 4,
        "amnezia_exe": discover_amnezia_exe(),
        "watch_dirs": discover_default_watch_dirs(),
        "protected_exe_names": list(DEFAULT_PROTECTED_EXE_NAMES),
        "protected_keywords": [],
        "protected_path_substrings": list(DEFAULT_PROTECTED_PATH_SUBSTRINGS),
        "noise_regex": DEFAULT_NOISE_REGEX,
        "ping_servers": [],
    }


def get_config_language(cfg: dict) -> str:
    """Вернуть активный язык интерфейса из конфига ('ru' или 'en')."""
    return normalize_lang(cfg.get("language"))


def get_config_theme(cfg: dict) -> str:
    """Вернуть активную тему интерфейса из конфига."""
    return normalize_theme(cfg.get("theme"))


def build_theme_submenu(
    get_current_theme: Callable[[], str],
    on_select_theme: Callable[[str], None],
) -> pystray.Menu:
    """Собрать подменю выбора темы с корректными сигнатурами для pystray."""

    def _make_action(theme_key: str) -> Callable[[pystray.Icon, pystray.MenuItem], None]:
        def _action(_icon: pystray.Icon, _item: pystray.MenuItem) -> None:
            on_select_theme(theme_key)

        return _action

    def _make_checked(theme_key: str) -> Callable[[pystray.MenuItem], bool]:
        def _checked(_item: pystray.MenuItem) -> bool:
            return get_current_theme() == theme_key

        return _checked

    return pystray.Menu(
        *[
            pystray.MenuItem(
                THEME_DISPLAY_NAMES[key],
                _make_action(key),
                checked=_make_checked(key),
                radio=True,
            )
            for key in SUPPORTED_THEMES
        ]
    )


def build_scenarios_submenu(
    get_names: Callable[[], list[str]],
    on_apply: Callable[[str], None],
    get_active_name: Callable[[], str] | None = None,
) -> pystray.Menu:
    """Собрать динамическое подменю сценариев с корректными сигнатурами для pystray."""

    def _make_action(sc_name: str) -> Callable[[pystray.Icon, pystray.MenuItem], None]:
        def _action(_icon: pystray.Icon, _item: pystray.MenuItem) -> None:
            on_apply(sc_name)

        return _action

    def _make_checked(sc_name: str) -> Callable[[pystray.MenuItem], bool]:
        def _checked(_item: pystray.MenuItem) -> bool:
            return bool(get_active_name is not None and get_active_name() == sc_name)

        return _checked

    def _items() -> list[pystray.MenuItem]:
        out: list[pystray.MenuItem] = []
        for name in get_names():
            if get_active_name is not None:
                out.append(
                    pystray.MenuItem(
                        name,
                        _make_action(name),
                        checked=_make_checked(name),
                        radio=True,
                    )
                )
            else:
                out.append(pystray.MenuItem(name, _make_action(name)))
        return out

    return pystray.Menu(_items)


@dataclass(frozen=True)
class ScenarioDiff:
    """Сводка изменений при предпросмотре сценария маршрутизации."""

    scenario_name: str
    added_bypass: list[str]
    removed_bypass: list[str]
    total_bypass: int
    vpn_rules_count: int
    vpn_exes_preview: list[str]


def _extract_scenario_payload(
    name: str,
    cfg: dict,
    lang: str,
    *,
    extra_game_dirs: list[str] | None = None,
    extra_app_search_dirs: list[str] | None = None,
) -> tuple[str, list[dict], list[str], list[str]] | None:
    builtin_key = find_builtin_scenario_key(name)
    if builtin_key is not None:
        target_apps, new_exes, new_keywords, _ = resolve_builtin_scenario(
            builtin_key,
            cfg,
            extra_game_dirs=extra_game_dirs,
            extra_app_search_dirs=extra_app_search_dirs,
        )
        disp = t(BUILTIN_SCENARIOS[builtin_key]["title_key"], lang)
        return disp, target_apps, new_exes, new_keywords

    profiles = cfg.get("scenario_profiles", {})
    raw = profiles.get(name) if isinstance(profiles, dict) else None
    if isinstance(raw, list):
        exes = list(cfg.get("protected_exe_names", []))
        kws = list(cfg.get("protected_keywords", []))
        return name.strip(), raw, exes, kws
    if isinstance(raw, dict) and isinstance(raw.get("except_apps"), list):
        exes = list(raw.get("protected_exe_names", cfg.get("protected_exe_names", [])))
        kws = list(raw.get("protected_keywords", cfg.get("protected_keywords", [])))
        return name.strip(), raw["except_apps"], exes, kws
    return None


def preview_scenario_diff(
    name: str,
    cfg: dict,
    existing_except_apps: list[dict],
    lang: str = "ru",
    *,
    extra_game_dirs: list[str] | None = None,
    extra_app_search_dirs: list[str] | None = None,
) -> ScenarioDiff | None:
    """Рассчитать разницу между текущим ExceptApps и выбранным профилем сценария."""
    resolved = _extract_scenario_payload(
        name,
        cfg,
        lang,
        extra_game_dirs=extra_game_dirs,
        extra_app_search_dirs=extra_app_search_dirs,
    )
    if resolved is None:
        return None
    disp_name, target_apps, new_exes, new_keywords = resolved

    cur_map = {
        normalize_win_path(str(e.get("appPath", ""))).lower(): normalize_win_path(
            str(e.get("appPath", ""))
        )
        for e in existing_except_apps
        if str(e.get("appPath", "")).strip()
    }
    tgt_map = {
        normalize_win_path(str(e.get("appPath", ""))).lower(): normalize_win_path(
            str(e.get("appPath", ""))
        )
        for e in target_apps
        if str(e.get("appPath", "")).strip()
    }

    added = sorted((p for k, p in tgt_map.items() if k not in cur_map), key=str.lower)
    removed = sorted((p for k, p in cur_map.items() if k not in tgt_map), key=str.lower)
    vpn_exes_clean = sorted(
        {str(e).lower() for e in new_exes if str(e).lower() not in SYSTEM_PROTECTED_EXE_NAMES}
    )
    vpn_kws_clean = {str(k).lower() for k in new_keywords if str(k).strip()}
    return ScenarioDiff(
        scenario_name=disp_name,
        added_bypass=added,
        removed_bypass=removed,
        total_bypass=len(tgt_map),
        vpn_rules_count=len(vpn_exes_clean) + len(vpn_kws_clean),
        vpn_exes_preview=vpn_exes_clean[:8],
    )


_TRAY_STATUS_COLORS: dict[str, tuple[int, int, int, int]] = {
    "connected": (16, 185, 129, 255),
    "no_tunnel": (245, 158, 11, 255),
    "stopped": (239, 68, 68, 255),
    "pending": (59, 130, 246, 255),
}


def build_tray_status_image(base_img: Image.Image, status_kind: str) -> Image.Image:
    """Наложить цветной индикатор состояния VPN/очереди на иконку трея."""
    img = base_img.convert("RGBA").copy()
    color = _TRAY_STATUS_COLORS.get(status_kind)
    if color is None:
        return img
    w, h = img.size
    diam = max(12, round(min(w, h) * 0.36))
    margin = max(1, round(min(w, h) * 0.03))
    x0 = max(0, w - diam - margin)
    y0 = max(0, h - diam - margin)
    x1 = min(w - 1, x0 + diam)
    y1 = min(h - 1, y0 + diam)
    draw = ImageDraw.Draw(img)
    pad_ring = max(1, round(diam * 0.14))
    draw.ellipse(
        (max(0, x0 - pad_ring), max(0, y0 - pad_ring), min(w - 1, x1 + pad_ring), min(h - 1, y1 + pad_ring)),
        fill=(12, 16, 26, 245),
    )
    draw.ellipse((x0, y0, x1, y1), fill=color)
    return img


def format_tray_tooltip(
    lang: str,
    status: AmneziaStatus,
    active_scenario_label: str,
    bypass_count: int,
    pending_count: int = 0,
    pending_restart: bool = False,
) -> str:
    """Сформировать компактную подсказку трея (до 120 символов для Windows NotifyIcon)."""
    norm = normalize_lang(lang)
    if status.tunnel_active:
        vpn_part = t("tray_tooltip_vpn_on", norm, tunnel=status.tunnel_name or "VPN")
    elif status.other_vpn_active:
        vpn_part = t("tray_tooltip_other_vpn", norm, other=status.other_vpn_name or "VPN")
    elif status.ui_running or status.service_running:
        vpn_part = t("tray_tooltip_vpn_no_tunnel", norm)
    else:
        vpn_part = t("tray_tooltip_vpn_off", norm)

    parts = ["AmneziaVPN Watcher"]
    if active_scenario_label.strip():
        parts.append(active_scenario_label.strip())
    parts.append(vpn_part)
    parts.append(t("tray_tooltip_bypass", norm, count=bypass_count))
    if pending_count > 0:
        parts.append(f"+{pending_count}")
    if pending_restart:
        parts.append("⟳")
    full = " • ".join(parts)
    if len(full) <= 120:
        return full
    return full[:117] + "..."


def get_builtin_scenario_titles(lang: str) -> list[str]:
    """Вернуть локализованные названия встроенных профилей сценариев."""
    norm = normalize_lang(lang)
    return [t(BUILTIN_SCENARIOS[k]["title_key"], norm) for k in BUILTIN_SCENARIO_KEYS]


def find_builtin_scenario_key(name: str) -> str | None:
    """Найти ключ встроенного сценария по ключу или локализованному названию."""
    cleaned = name.strip()
    if not cleaned:
        return None
    if cleaned in BUILTIN_SCENARIOS:
        return cleaned
    for key in BUILTIN_SCENARIO_KEYS:
        title_key = BUILTIN_SCENARIOS[key]["title_key"]
        for lang_code in ("ru", "en"):
            if cleaned == t(title_key, lang_code):
                return key
    return None


def _dedupe_lower_list(items: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in items:
        val = str(raw).strip().lower()
        if val and val not in seen:
            seen.add(val)
            out.append(val)
    return out


def _is_path_protected_by_rules(
    exe_path: str,
    protected_exes: set[str],
    protected_substrings: list[str],
    protected_keywords: list[str],
) -> bool:
    norm = normalize_win_path(exe_path).lower()
    base = os.path.basename(norm)
    if base in protected_exes:
        return True
    if any(sub and sub in norm for sub in protected_substrings):
        return True
    if any(kw and kw in norm for kw in protected_keywords):
        return True
    return False


def resolve_builtin_scenario(
    scenario_key: str,
    cfg: dict,
    *,
    extra_game_dirs: list[str] | None = None,
    extra_app_search_dirs: list[str] | None = None,
) -> tuple[list[dict], list[str], list[str], list[str]]:
    """Рассчитать ExceptApps и VPN-правила для встроенного сценария на текущем ПК."""
    if scenario_key not in BUILTIN_SCENARIOS:
        raise KeyError(f"Неизвестный встроенный сценарий: {scenario_key}")

    spec = BUILTIN_SCENARIOS[scenario_key]
    if spec["vpn_exes"] is None:
        new_exes = _dedupe_lower_list(
            list(cfg.get("protected_exe_names", [])) + sorted(SYSTEM_PROTECTED_EXE_NAMES)
        )
        new_keywords = _dedupe_lower_list(list(cfg.get("protected_keywords", [])))
        new_substrings = _dedupe_lower_list(
            [str(s).replace("/", "\\") for s in cfg.get("protected_path_substrings", [])]
            + sorted(SYSTEM_PROTECTED_SUBSTRINGS)
        )
    else:
        new_exes = _dedupe_lower_list(list(spec["vpn_exes"]) + sorted(SYSTEM_PROTECTED_EXE_NAMES))
        new_keywords = _dedupe_lower_list(list(spec["vpn_keywords"] or []))
        new_substrings = _dedupe_lower_list(
            list(spec["vpn_substrings"] or []) + sorted(SYSTEM_PROTECTED_SUBSTRINGS)
        )

    protected_set = set(new_exes)
    noise_re = _compile_noise_regex(cfg)
    bypass_mode = str(spec["bypass_mode"])
    paths: set[str] = set()

    if bypass_mode in ("games", "games_and_streaming", "all_watch_dirs"):
        game_cands = scan_initial_games_and_launchers(
            protected_names=protected_set,
            protected_substrings=new_substrings,
            noise_re=noise_re,
            existing_except_apps=[],
            extra_dirs=extra_game_dirs,
            protected_keywords=new_keywords,
        )
        paths.update(c.path for c in game_cands)

    if bypass_mode == "games_and_streaming":
        for p in discover_apps_by_exe_names(
            STREAMING_BYPASS_EXES,
            search_dirs=extra_app_search_dirs,
        ):
            if not _is_path_protected_by_rules(p, protected_set, new_substrings, new_keywords):
                paths.add(p)
    elif bypass_mode == "all_watch_dirs":
        watch = (
            list(extra_app_search_dirs)
            if extra_app_search_dirs is not None
            else list(cfg.get("watch_dirs", []))
        )
        paths.update(
            scan_executables(
                watch_dirs=watch,
                max_depth=int(cfg.get("max_depth", 4)),
                protected_names=protected_set,
                protected_substrings=new_substrings,
                noise_re=noise_re,
                protected_keywords=new_keywords,
            )
        )
    elif bypass_mode == "downloaders_only":
        for p in discover_apps_by_exe_names(
            DOWNLOADER_BYPASS_EXES,
            search_dirs=extra_app_search_dirs,
        ):
            if not _is_path_protected_by_rules(p, protected_set, new_substrings, new_keywords):
                paths.add(p)

    target_apps = [
        {"appName": os.path.basename(p), "appPath": p, "packageName": ""}
        for p in sorted(paths, key=str.lower)
    ]
    return target_apps, new_exes, new_keywords, new_substrings


def _compile_noise_regex(cfg: dict) -> re.Pattern[str]:
    raw = cfg.get("noise_regex", DEFAULT_NOISE_REGEX)
    if isinstance(raw, str) and is_safe_regex_pattern(raw):
        return re.compile(raw)
    return re.compile(DEFAULT_NOISE_REGEX)


def _atomic_write_json_file(target: Path, payload: object) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.stem}_", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def save_config(cfg: dict) -> None:
    """Атомарно сохранить config.json через уникальный временный файл."""
    _atomic_write_json_file(CONFIG_PATH, cfg)


def ensure_config(logger: logging.Logger | None = None) -> dict:
    """Загрузить config.json или автоматически создать его на первом запуске / при повреждении."""
    if not CONFIG_PATH.is_file():
        cfg = build_default_config()
        _atomic_write_json_file(CONFIG_PATH, cfg)
        if logger is not None:
            logger.info(
                "Создан config.json по умолчанию (%d отслеживаемых папок)",
                len(cfg.get("watch_dirs", [])),
            )
        return cfg
    try:
        with CONFIG_PATH.open("r", encoding="utf-8") as fh:
            loaded = json.load(fh)
        if isinstance(loaded, dict):
            return loaded
    except Exception as exc:
        if logger is not None:
            logger.warning("Повреждённый config.json, используется конфигурация по умолчанию: %s", exc)
    return build_default_config()


def load_state() -> dict[str, list]:
    if not STATE_PATH.is_file():
        return {"known_exes": [], "ignored_exes": [], "ping_history": []}
    try:
        with STATE_PATH.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            return {"known_exes": [], "ignored_exes": [], "ping_history": []}
    except Exception:
        return {"known_exes": [], "ignored_exes": [], "ping_history": []}
    raw_history = data.get("ping_history", [])
    return {
        "known_exes": list(data.get("known_exes", [])) if isinstance(data.get("known_exes"), list) else [],
        "ignored_exes": list(data.get("ignored_exes", [])) if isinstance(data.get("ignored_exes"), list) else [],
        "ping_history": list(raw_history) if isinstance(raw_history, list) else [],
    }


def save_state(
    known_exes: set[str],
    ignored_exes: set[str],
    ping_history: list[dict[str, object]] | None = None,
) -> None:
    if ping_history is None:
        try:
            existing_history = load_state().get("ping_history", [])
        except Exception:
            existing_history = []
    else:
        existing_history = list(ping_history)[:30]
    payload = {
        "known_exes": sorted(known_exes),
        "ignored_exes": sorted(ignored_exes),
        "ping_history": existing_history,
    }
    _atomic_write_json_file(STATE_PATH, payload)


def scan_with_config(cfg: dict) -> set[str]:
    noise_re = _compile_noise_regex(cfg)
    return scan_executables(
        watch_dirs=cfg.get("watch_dirs", []),
        max_depth=int(cfg.get("max_depth", 4)),
        protected_names=set(cfg.get("protected_exe_names", [])),
        protected_substrings=list(cfg.get("protected_path_substrings", [])),
        noise_re=noise_re,
        protected_keywords=list(cfg.get("protected_keywords", [])),
    )


def init_baseline(cfg: dict, logger: logging.Logger) -> tuple[set[str], set[str]]:
    current = scan_with_config(cfg)
    state = load_state()
    ignored = {normalize_win_path(p) for p in state["ignored_exes"]}
    save_state(current, ignored)
    logger.info("Инициализирован baseline: %d исполняемых файлов", len(current))
    return current, ignored


def _cleanup_deleted_apps(
    existing_apps: list[dict],
    candidates: list[Candidate],
    known_exes: set[str],
    ignored_exes: set[str],
    cfg: dict,
    logger: logging.Logger,
    activity_log: ActivityLog | None = None,
) -> tuple[list[str], int]:
    """Удалить несуществующие файлы из state.json и списка ExceptApps AmneziaVPN."""
    replaced_lower = {
        normalize_win_path(c.replaces_path).lower() for c in candidates if c.replaces_path
    }

    pruned_known, known_removed = prune_missing_paths(known_exes)
    pruned_ignored, ignored_removed = prune_missing_paths(ignored_exes)
    if known_removed > 0 or ignored_removed > 0:
        known_exes.clear()
        known_exes.update(pruned_known)
        ignored_exes.clear()
        ignored_exes.update(pruned_ignored)
        save_state(known_exes, ignored_exes)
        logger.info(
            "Очищено устаревших записей из state.json: known=%d, ignored=%d",
            known_removed,
            ignored_removed,
        )

    if cfg.get("auto_remove_deleted", True):
        removed_paths = find_removed_except_apps(existing_apps, skip_paths=replaced_lower)
        if removed_paths:
            _, removed_count, total = update_except_apps(
                add_paths=[],
                remove_paths=removed_paths,
                backup_dir=BACKUP_DIR,
                restart_amnezia=bool(cfg.get("restart_on_auto_remove", False)),
                amnezia_exe=cfg.get("amnezia_exe", DEFAULT_AMNEZIA_EXE),
            )
            logger.info(
                "Автоматически удалено несуществующих исключений из AmneziaVPN: %d (осталось %d): %s",
                removed_count,
                total,
                ", ".join(removed_paths),
            )
            if activity_log is not None and removed_count > 0:
                names = ", ".join(os.path.basename(p) for p in removed_paths[:5])
                if len(removed_paths) > 5:
                    names += f" (+{len(removed_paths) - 5})"
                activity_log.record("cleanup", names, removed_count)
            return removed_paths, total

    return [], len(existing_apps)


def _handle_candidates(
    candidates: list[Candidate],
    known_exes: set[str],
    ignored_exes: set[str],
    cfg: dict,
    logger: logging.Logger,
    deferred_until: dict[str, float] | None = None,
    notify_on_apply: bool = False,
    parent: object | None = None,
    activity_log: ActivityLog | None = None,
) -> None:
    lang = get_config_language(cfg)
    theme = get_config_theme(cfg)
    action, selected, unselected, restart_flag = ask_user_confirmation(
        candidates, lang=lang, parent=parent, theme=theme  # type: ignore[arg-type]
    )
    logger.info(
        "Выбор пользователя: action=%s, selected=%d, unselected=%d, restart=%s",
        action,
        len(selected),
        len(unselected),
        restart_flag,
    )

    if action == "apply":
        add_paths = [c.path for c in selected]
        remove_paths = [c.replaces_path for c in selected if c.replaces_path]
        if add_paths or remove_paths:
            added, removed, total = update_except_apps(
                add_paths=add_paths,
                remove_paths=remove_paths,
                backup_dir=BACKUP_DIR,
                restart_amnezia=restart_flag,
                amnezia_exe=cfg.get("amnezia_exe", DEFAULT_AMNEZIA_EXE),
            )
            logger.info(
                "Обновлено ExceptApps: добавлено %d, удалено %d, всего %d",
                added,
                removed,
                total,
            )
            if activity_log is not None and added > 0:
                names = ", ".join(c.name for c in selected[:5])
                if len(selected) > 5:
                    names += f" (+{len(selected) - 5})"
                activity_log.record("added", names, added)
            if notify_on_apply:
                show_info(
                    t("app_title", lang),
                    t("applied_summary_msg", lang, added=added, removed=removed, total=total),
                    parent=parent,  # type: ignore[arg-type]
                )
        for c in selected:
            known_exes.add(c.path)
        for c in unselected:
            ignored_exes.add(c.path)
        save_state(known_exes, ignored_exes)
    elif action == "ignore":
        for c in candidates:
            ignored_exes.add(c.path)
        save_state(known_exes, ignored_exes)
    else:
        if deferred_until is not None:
            until = time.monotonic() + DEFER_COOLDOWN_SECONDS
            for c in candidates:
                deferred_until[c.path.lower()] = until


def run_scan_once(cfg: dict, logger: logging.Logger) -> None:
    lang = get_config_language(cfg)
    if not STATE_PATH.is_file():
        known_exes, ignored_exes = init_baseline(cfg, logger)
    else:
        state = load_state()
        known_exes = {normalize_win_path(p) for p in state["known_exes"]}
        ignored_exes = {normalize_win_path(p) for p in state["ignored_exes"]}

    current = scan_with_config(cfg)
    existing_apps = read_except_apps()
    candidates = find_candidates(current, known_exes, ignored_exes, existing_apps)
    removed_paths, _ = _cleanup_deleted_apps(
        existing_apps, candidates, known_exes, ignored_exes, cfg, logger
    )

    if not candidates:
        if removed_paths:
            show_info(
                t("app_title", lang),
                t("scan_cleaned_only_msg", lang, removed=len(removed_paths)),
            )
        else:
            logger.info("Ручное сканирование: новых, обновлённых или удалённых приложений не найдено")
            show_info(
                t("app_title", lang),
                t("scan_none_msg", lang),
            )
        return

    _handle_candidates(
        candidates,
        known_exes,
        ignored_exes,
        cfg,
        logger,
        deferred_until=None,
        notify_on_apply=True,
    )


def _load_tray_image() -> Image.Image:
    ico_path = _get_resource_path(os.path.join("assets", "app_icon.ico"))
    if ico_path.is_file():
        try:
            return Image.open(ico_path)
        except Exception:
            pass
    img = Image.new("RGBA", (64, 64), (18, 24, 38, 255))
    draw = ImageDraw.Draw(img)
    draw.polygon(
        [(16, 14), (32, 10), (48, 14), (48, 34), (32, 54), (16, 34)],
        fill=(16, 185, 129, 255),
    )
    return img


def _run_initial_games_scan(
    cfg: dict,
    known_exes: set[str],
    ignored_exes: set[str],
    logger: logging.Logger,
    show_empty_msg: bool,
    parent: object | None = None,
) -> None:
    lang = get_config_language(cfg)
    noise_re = _compile_noise_regex(cfg)
    existing_apps = read_except_apps()
    candidates = scan_initial_games_and_launchers(
        protected_names=set(cfg.get("protected_exe_names", [])),
        protected_substrings=list(cfg.get("protected_path_substrings", [])),
        noise_re=noise_re,
        existing_except_apps=existing_apps,
        protected_keywords=list(cfg.get("protected_keywords", [])),
    )
    if not candidates:
        logger.info("Поиск установленных игр и лаунчеров: новых кандидатов не найдено")
        if show_empty_msg:
            show_info(
                t("app_title", lang),
                t("initial_scan_empty_msg", lang),
                parent=parent,  # type: ignore[arg-type]
            )
        return

    logger.info("Найдено игр и лаунчеров для первичной настройки: %d", len(candidates))
    _handle_candidates(
        candidates,
        known_exes,
        ignored_exes,
        cfg,
        logger,
        deferred_until=None,
        notify_on_apply=True,
        parent=parent,
    )


def _apply_vpn_apps_update(
    new_exes: list[str],
    new_keywords: list[str],
    sync_amnezia: bool,
    logger: logging.Logger,
    override_lang: str | None = None,
    on_deferred_restart: Callable[[], None] | None = None,
) -> str:
    """Сохранить обновлённый список VPN-приложений в config.json и при необходимости очистить обход."""
    cfg = ensure_config(logger)
    if override_lang:
        cfg["language"] = normalize_lang(override_lang)
    lang = get_config_language(cfg)

    new_exes_set = {e.lower() for e in new_exes}
    cfg["protected_exe_names"] = sorted(new_exes_set | SYSTEM_PROTECTED_EXE_NAMES)
    cfg["protected_keywords"] = sorted({k.lower() for k in new_keywords})

    paired_values = {v.lower() for v in PAIRED_DEFAULT_SUBSTRINGS.values()}
    kept_substrings = [
        str(s)
        for s in cfg.get("protected_path_substrings", [])
        if str(s).lower() not in SYSTEM_PROTECTED_SUBSTRINGS
        and str(s).lower() not in paired_values
    ]
    for exe, sub in PAIRED_DEFAULT_SUBSTRINGS.items():
        if exe in new_exes_set:
            kept_substrings.append(sub)
    for sys_sub in sorted(SYSTEM_PROTECTED_SUBSTRINGS):
        kept_substrings.append(sys_sub)
    cfg["protected_path_substrings"] = kept_substrings

    save_config(cfg)
    logger.info(
        "Обновлён список приложений через VPN: exes=%d, keywords=%d",
        len(new_exes_set),
        len(cfg["protected_keywords"]),
    )

    if sync_amnezia:
        user_substrings = [
            s for s in kept_substrings if s.lower() not in SYSTEM_PROTECTED_SUBSTRINGS
        ]
        to_remove = find_matching_except_apps(
            read_except_apps(),
            new_exes_set,
            user_substrings,
            cfg["protected_keywords"],
        )
        if to_remove:
            defer = bool(cfg.get("defer_amnezia_restart", False))
            _, removed_count, total = update_except_apps(
                add_paths=[],
                remove_paths=to_remove,
                backup_dir=BACKUP_DIR,
                restart_amnezia=not defer,
                amnezia_exe=cfg.get("amnezia_exe", DEFAULT_AMNEZIA_EXE),
            )
            if defer and removed_count > 0 and on_deferred_restart is not None:
                on_deferred_restart()
            logger.info(
                "Удалено из обхода AmneziaVPN для работы через VPN (%d): %s",
                removed_count,
                ", ".join(to_remove),
            )
            return t("vpn_apps_saved_synced_msg", lang, removed=removed_count, total=total)

    return t("vpn_apps_saved_msg", lang)


def _open_vpn_apps_manager(
    logger: logging.Logger,
    override_lang: str | None = None,
    override_theme: str | None = None,
) -> None:
    """Открыть окно управления приложениями через VPN и синхронизировать AmneziaVPN."""
    cfg = ensure_config(logger)
    if override_lang:
        cfg["language"] = normalize_lang(override_lang)
    if override_theme:
        cfg["theme"] = normalize_theme(override_theme)
    lang = get_config_language(cfg)
    theme = get_config_theme(cfg)

    current_exes = [
        str(e).lower()
        for e in cfg.get("protected_exe_names", [])
        if str(e).lower() not in SYSTEM_PROTECTED_EXE_NAMES
    ]
    current_keywords = [str(k).lower() for k in cfg.get("protected_keywords", [])]

    saved, new_exes, new_keywords, sync_amnezia = manage_vpn_apps_dialog(
        current_exes, current_keywords, lang=lang, theme=theme
    )
    if not saved:
        return

    msg = _apply_vpn_apps_update(
        new_exes, new_keywords, sync_amnezia, logger, override_lang=lang
    )
    show_info(t("app_title", lang), msg)


def _open_ping_tester(
    logger: logging.Logger,
    override_lang: str | None = None,
    override_theme: str | None = None,
) -> None:
    """Открыть окно тестирования пинга серверов."""
    cfg = ensure_config(logger)
    if override_lang:
        cfg["language"] = normalize_lang(override_lang)
    if override_theme:
        cfg["theme"] = normalize_theme(override_theme)
    lang = get_config_language(cfg)
    theme = get_config_theme(cfg)

    servers: list[PingServer] = []
    for raw in cfg.get("ping_servers", []):
        if isinstance(raw, dict):
            srv = PingServer.from_dict(raw)
            if srv is not None:
                servers.append(srv)

    def _save_servers(updated: list[PingServer]) -> None:
        latest_cfg = ensure_config(logger)
        latest_cfg["ping_servers"] = [s.to_dict() for s in updated]
        save_config(latest_cfg)
        logger.info("Сохранено серверов для пинга: %d", len(updated))

    ping_tester_dialog(servers, _save_servers, lang=lang, theme=theme)


def run_tray_app(cfg: dict, logger: logging.Logger, background_mode: bool) -> None:
    current_lang = [get_config_language(cfg)]
    current_theme = [get_config_theme(cfg)]
    mutex = acquire_single_instance_mutex()
    if mutex is None:
        logger.info("Экземпляр AmneziaExclusionWatcher уже запущен, выход.")
        if not background_mode:
            show_info(
                t("tray_tooltip", current_lang[0]),
                t("already_running_msg", current_lang[0]),
            )
        return

    try:
        state_lock = threading.Lock()
        first_run = not STATE_PATH.is_file()
        ping_history: list[CurrentVpnProbe] = []

        if first_run and not background_mode:
            existing_apps = read_except_apps()
            confirmed, enable_auto, run_init_games, chosen_lang = ask_first_run_setup(
                autostart_default=True,
                initial_scan_default=len(existing_apps) < 5,
                initial_lang=current_lang[0],
                theme=current_theme[0],
            )
            if not confirmed:
                logger.info("Пользователь отменил мастер первого запуска.")
                return
            current_lang[0] = chosen_lang
            cfg["language"] = chosen_lang
            save_config(cfg)
            set_autostart(enable_auto)
            logger.info(
                "Первый запуск: язык=%s, автозапуск=%s, поиск игр=%s",
                chosen_lang,
                enable_auto,
                run_init_games,
            )
            known_exes, ignored_exes = init_baseline(cfg, logger)
            if run_init_games:
                _run_initial_games_scan(cfg, known_exes, ignored_exes, logger, show_empty_msg=True)
        elif first_run:
            known_exes, ignored_exes = init_baseline(cfg, logger)
        else:
            state = load_state()
            known_exes = {normalize_win_path(p) for p in state["known_exes"]}
            ignored_exes = {normalize_win_path(p) for p in state["ignored_exes"]}
            ping_history = [
                pr
                for raw in state.get("ping_history", [])
                if isinstance(raw, dict) and (pr := CurrentVpnProbe.from_dict(raw)) is not None
            ]

        stop_event = threading.Event()
        wake_event = threading.Event()
        manual_scan_flag = {"requested": False, "initial_games": False}
        flag_lock = threading.Lock()
        ui_queue: queue.Queue[Callable[[], None]] = queue.Queue()
        deferred_until: dict[str, float] = {}
        pending_candidates: list[Candidate] = []
        tray_holder: dict[str, pystray.Icon | None] = {"icon": None}
        activity_log = ActivityLog(EVENTS_PATH)
        hotkey_holder: dict[str, GlobalHotkeyListener | None] = {"listener": None}
        pending_restart_flag = {"needed": False}
        auto_stream_prev_scenario: list[str | None] = [None]
        tray_cache: dict[str, str] = {"kind": "", "title": ""}
        base_tray_image = _load_tray_image()

        def _active_scenario_display(cfg_obj: dict, lang_code: str) -> str:
            raw = str(cfg_obj.get("active_scenario", "")).strip()
            if not raw:
                return ""
            if raw in BUILTIN_SCENARIOS:
                return t(BUILTIN_SCENARIOS[raw]["title_key"], lang_code)
            return raw

        def _sync_tray_visuals() -> None:
            ic = tray_holder["icon"]
            if ic is None:
                return
            try:
                cur_cfg = ensure_config(logger)
                st = get_amnezia_status()
                health = check_split_tunnel_health()
                cur_except = read_except_apps()
                with flag_lock:
                    pend_cnt = len(pending_candidates)
                if not health.ok or not st.ui_running:
                    kind = "stopped"
                elif pend_cnt > 0:
                    kind = "pending"
                elif st.tunnel_active:
                    kind = "connected"
                else:
                    kind = "no_tunnel"
                tip = format_tray_tooltip(
                    current_lang[0],
                    st,
                    _active_scenario_display(cur_cfg, current_lang[0]),
                    len(cur_except),
                    pending_count=pend_cnt,
                    pending_restart=pending_restart_flag["needed"],
                )
                if tray_cache["kind"] != kind:
                    tray_cache["kind"] = kind
                    ic.icon = build_tray_status_image(base_tray_image, kind)
                if tray_cache["title"] != tip:
                    tray_cache["title"] = tip
                    ic.title = tip
            except Exception:
                pass

        def _should_restart_now(requested: bool, cfg_obj: dict) -> bool:
            if not requested:
                return False
            if bool(cfg_obj.get("defer_amnezia_restart", False)):
                pending_restart_flag["needed"] = True
                return False
            return True

        def _get_scenario_names() -> list[str]:
            cur_cfg = ensure_config(logger)
            raw = cur_cfg.get("scenario_profiles", {})
            if not isinstance(raw, dict):
                return []
            return sorted(str(k) for k in raw.keys() if str(k).strip())

        def _get_scenario_counts() -> dict[str, int]:
            cur_cfg = ensure_config(logger)
            raw = cur_cfg.get("scenario_profiles", {})
            if not isinstance(raw, dict):
                return {}
            counts: dict[str, int] = {}
            for k, v in raw.items():
                name_k = str(k).strip()
                if not name_k:
                    continue
                if isinstance(v, list):
                    counts[name_k] = len(v)
                elif isinstance(v, dict) and isinstance(v.get("except_apps"), list):
                    counts[name_k] = len(v["except_apps"])
            return counts

        def _build_snapshot() -> dict[str, object]:
            cur_cfg = ensure_config(logger)
            cur_except = read_except_apps()
            exes = [
                str(e).lower()
                for e in cur_cfg.get("protected_exe_names", [])
                if str(e).lower() not in SYSTEM_PROTECTED_EXE_NAMES
            ]
            kws = [str(k).lower() for k in cur_cfg.get("protected_keywords", [])]
            return {
                "lang": current_lang[0],
                "theme": current_theme[0],
                "except_apps": cur_except,
                "bypass_count": len(cur_except),
                "vpn_exes": exes,
                "vpn_keywords": kws,
                "ping_servers": cur_cfg.get("ping_servers", []),
                "ping_history": [p.to_dict() for p in ping_history],
                "watch_dirs": list(cur_cfg.get("watch_dirs", [])),
                "ignored_exes": sorted(ignored_exes, key=str.lower),
                "scenario_names": _get_scenario_names(),
                "scenario_counts": _get_scenario_counts(),
                "active_scenario": str(cur_cfg.get("active_scenario", "")).strip(),
                "has_backup": get_latest_backup(BACKUP_DIR) is not None,
                "pending_restart": pending_restart_flag["needed"],
                "poll_interval_seconds": int(cur_cfg.get("poll_interval_seconds", 3600)),
                "auto_remove_deleted": bool(cur_cfg.get("auto_remove_deleted", True)),
                "restart_on_auto_remove": bool(cur_cfg.get("restart_on_auto_remove", False)),
                "dnd_fullscreen": bool(cur_cfg.get("dnd_fullscreen", True)),
                "check_updates": bool(cur_cfg.get("check_updates", True)),
                "geo_ip_enabled": bool(cur_cfg.get("geo_ip_enabled", True)),
                "reactive_watch": bool(cur_cfg.get("reactive_watch", True)),
                "notify_vpn_drop": bool(cur_cfg.get("notify_vpn_drop", True)),
                "global_hotkey_enabled": bool(cur_cfg.get("global_hotkey_enabled", False)),
                "auto_switch_streaming": bool(cur_cfg.get("auto_switch_streaming", False)),
                "defer_amnezia_restart": bool(cur_cfg.get("defer_amnezia_restart", False)),
                "autostart_enabled": is_autostart_enabled(),
                "pending_count": len(pending_candidates),
                "amnezia_status": get_amnezia_status(),
                "split_tunnel_health": check_split_tunnel_health(),
            }

        def _sync_language(new_lang: str, from_window: bool) -> None:
            norm = normalize_lang(new_lang)
            current_lang[0] = norm
            latest_cfg = ensure_config(logger)
            latest_cfg["language"] = norm
            save_config(latest_cfg)
            logger.info("Язык интерфейса переключён на: %s", norm)
            if not from_window:
                window.set_language(norm, notify_callback=False)
            if tray_holder["icon"] is not None:
                tray_holder["icon"].update_menu()

        def _sync_theme(new_theme: str, from_window: bool) -> None:
            norm = normalize_theme(new_theme)
            current_theme[0] = norm
            latest_cfg = ensure_config(logger)
            latest_cfg["theme"] = norm
            save_config(latest_cfg)
            logger.info("Тема оформления переключена на: %s", norm)
            if not from_window:
                window.set_theme(norm, notify_callback=False)
            if tray_holder["icon"] is not None:
                tray_holder["icon"].update_menu()

        def _save_ping_servers_cb(updated: list[PingServer]) -> None:
            latest_cfg = ensure_config(logger)
            latest_cfg["ping_servers"] = [s.to_dict() for s in updated]
            save_config(latest_cfg)
            logger.info("Сохранено серверов для пинга: %d", len(updated))

        def _save_ping_history_cb(history: list[CurrentVpnProbe]) -> None:
            nonlocal ping_history
            ping_history = list(history)[:30]
            save_state(known_exes, ignored_exes, [p.to_dict() for p in ping_history])

        def _save_settings_cb(
            poll_seconds: int,
            auto_remove: bool,
            restart_on_auto_remove: bool,
            autostart_val: bool,
            lang_val: str,
            dnd_fullscreen: bool = True,
            check_updates: bool = True,
            reactive_watch: bool = True,
            notify_vpn_drop: bool = True,
            global_hotkey_enabled: bool = False,
            auto_switch_streaming: bool = False,
            defer_amnezia_restart: bool = False,
            geo_ip_enabled: bool = True,
        ) -> None:
            latest_cfg = ensure_config(logger)
            latest_cfg["poll_interval_seconds"] = max(60, int(poll_seconds))
            latest_cfg["auto_remove_deleted"] = bool(auto_remove)
            latest_cfg["restart_on_auto_remove"] = bool(restart_on_auto_remove)
            latest_cfg["language"] = normalize_lang(lang_val)
            latest_cfg["theme"] = current_theme[0]
            latest_cfg["dnd_fullscreen"] = bool(dnd_fullscreen)
            latest_cfg["check_updates"] = bool(check_updates)
            latest_cfg["geo_ip_enabled"] = bool(geo_ip_enabled)
            latest_cfg["reactive_watch"] = bool(reactive_watch)
            latest_cfg["notify_vpn_drop"] = bool(notify_vpn_drop)
            latest_cfg["global_hotkey_enabled"] = bool(global_hotkey_enabled)
            latest_cfg["auto_switch_streaming"] = bool(auto_switch_streaming)
            latest_cfg["defer_amnezia_restart"] = bool(defer_amnezia_restart)
            save_config(latest_cfg)
            set_autostart(bool(autostart_val))
            _sync_hotkey(bool(global_hotkey_enabled))
            current_lang[0] = latest_cfg["language"]
            if tray_holder["icon"] is not None:
                tray_holder["icon"].update_menu()
            _sync_tray_visuals()
            wake_event.set()
            logger.info(
                "Настройки сохранены: interval=%d, auto_remove=%s, autostart=%s, dnd=%s, reactive=%s, hotkey=%s, auto_stream=%s, defer=%s",
                latest_cfg["poll_interval_seconds"],
                auto_remove,
                autostart_val,
                dnd_fullscreen,
                reactive_watch,
                global_hotkey_enabled,
                auto_switch_streaming,
                defer_amnezia_restart,
            )

        def _restart_amnezia_cb() -> tuple[bool, str]:
            latest_cfg = ensure_config(logger)
            exe = str(latest_cfg.get("amnezia_exe", DEFAULT_AMNEZIA_EXE))
            ok = restart_amnezia_ui(exe)
            cur_l = current_lang[0]
            if ok:
                pending_restart_flag["needed"] = False
                _sync_tray_visuals()
                logger.info("AmneziaVPN перезапущен пользователем: %s", exe)
                return True, t("amnezia_restarted_msg", cur_l)
            return False, t("amnezia_not_found_msg", cur_l)

        def _review_pending_cb() -> None:
            with flag_lock:
                if not pending_candidates:
                    return
                to_review = list(pending_candidates)
                pending_candidates.clear()
            cur_cfg = ensure_config(logger)
            cur_cfg["language"] = current_lang[0]
            cur_cfg["theme"] = current_theme[0]
            _handle_candidates(
                to_review,
                known_exes,
                ignored_exes,
                cur_cfg,
                logger,
                deferred_until=deferred_until,
                notify_on_apply=True,
                parent=window.root,
                activity_log=activity_log,
            )
            window.refresh_stats()
            if tray_holder["icon"] is not None:
                tray_holder["icon"].update_menu()

        def _add_bypass_paths_cb(paths: list[str], restart: bool) -> tuple[int, int]:
            latest_cfg = ensure_config(logger)
            norm_paths = [normalize_win_path(p) for p in paths if str(p).strip()]
            do_restart = _should_restart_now(restart, latest_cfg)
            added, _, total = update_except_apps(
                add_paths=norm_paths,
                remove_paths=[],
                backup_dir=BACKUP_DIR,
                restart_amnezia=do_restart,
                amnezia_exe=latest_cfg.get("amnezia_exe", DEFAULT_AMNEZIA_EXE),
            )
            if added > 0:
                norm_lower = {p.lower() for p in norm_paths}
                ignored_exes.difference_update(
                    {p for p in ignored_exes if p.lower() in norm_lower}
                )
                known_exes.update(norm_paths)
                save_state(known_exes, ignored_exes)
                logger.info("Вручную добавлено в обход ExceptApps: %d (всего %d)", added, total)
                activity_log.record(
                    "added",
                    ", ".join(os.path.basename(p) for p in norm_paths[:5]),
                    added,
                )
            _sync_tray_visuals()
            return added, total

        def _remove_bypass_paths_cb(paths: list[str], restart: bool) -> tuple[int, int]:
            latest_cfg = ensure_config(logger)
            do_restart = _should_restart_now(restart, latest_cfg)
            _, removed, total = update_except_apps(
                add_paths=[],
                remove_paths=paths,
                backup_dir=BACKUP_DIR,
                restart_amnezia=do_restart,
                amnezia_exe=latest_cfg.get("amnezia_exe", DEFAULT_AMNEZIA_EXE),
            )
            logger.info("Вручную удалено из обхода ExceptApps: %d (осталось %d)", removed, total)
            if removed > 0:
                activity_log.record(
                    "removed",
                    ", ".join(os.path.basename(p) for p in paths[:5]),
                    removed,
                )
            _sync_tray_visuals()
            return removed, total

        def _clean_dead_bypass_cb() -> tuple[int, int]:
            cur_except = read_except_apps()
            dead = find_removed_except_apps(cur_except)
            if not dead:
                return 0, len(cur_except)
            latest_cfg = ensure_config(logger)
            do_restart = _should_restart_now(
                bool(latest_cfg.get("restart_on_auto_remove", False)), latest_cfg
            )
            _, removed, total = update_except_apps(
                add_paths=[],
                remove_paths=dead,
                backup_dir=BACKUP_DIR,
                restart_amnezia=do_restart,
                amnezia_exe=latest_cfg.get("amnezia_exe", DEFAULT_AMNEZIA_EXE),
            )
            if removed > 0:
                activity_log.record(
                    "cleanup",
                    ", ".join(os.path.basename(p) for p in dead[:5]),
                    removed,
                )
            _sync_tray_visuals()
            return removed, total

        def _move_bypass_to_vpn_cb(paths: list[str], restart: bool) -> tuple[int, int]:
            latest_cfg = ensure_config(logger)
            cur_exes = {
                str(e).lower()
                for e in latest_cfg.get("protected_exe_names", [])
                if str(e).lower() not in SYSTEM_PROTECTED_EXE_NAMES
            }
            before = len(cur_exes)
            for p in paths:
                name = os.path.basename(normalize_win_path(p)).strip().lower()
                if name and name not in SYSTEM_PROTECTED_EXE_NAMES:
                    cur_exes.add(name)
            moved = max(0, len(cur_exes) - before)
            latest_cfg["protected_exe_names"] = sorted(cur_exes | SYSTEM_PROTECTED_EXE_NAMES)
            save_config(latest_cfg)
            do_restart = _should_restart_now(restart, latest_cfg)
            _, removed, _ = update_except_apps(
                add_paths=[],
                remove_paths=paths,
                backup_dir=BACKUP_DIR,
                restart_amnezia=do_restart,
                amnezia_exe=latest_cfg.get("amnezia_exe", DEFAULT_AMNEZIA_EXE),
            )
            logger.info("Перенесено из обхода в VPN: exe=%d, удалено из ExceptApps=%d", len(paths), removed)
            activity_log.record(
                "vpn_updated",
                ", ".join(os.path.basename(p) for p in paths[:5]),
                len(paths),
            )
            _sync_tray_visuals()
            return max(moved, len(paths)), removed

        def _find_noisy_bypass_cb() -> list[tuple[str, str]]:
            latest_cfg = ensure_config(logger)
            noise_re = _compile_noise_regex(latest_cfg)
            return find_noisy_except_apps(read_except_apps(), noise_re)

        def _inspect_routes_cb() -> list[AppRouteStatus]:
            latest_cfg = ensure_config(logger)
            return inspect_running_apps_routes(
                list_running_apps(),
                read_except_apps(),
                protected_names=set(latest_cfg.get("protected_exe_names", [])),
                protected_substrings=list(latest_cfg.get("protected_path_substrings", [])),
                protected_keywords=list(latest_cfg.get("protected_keywords", [])),
            )

        def _toggle_app_route_cb(item: AppRouteStatus) -> str:
            cur_l = current_lang[0]
            app = item.app
            exe_path = normalize_win_path(str(getattr(app, "exe_path", "")))
            app_name = str(getattr(app, "name", "")).strip() or os.path.basename(exe_path)
            latest_cfg = ensure_config(logger)
            if item.route == "direct":
                _move_bypass_to_vpn_cb([exe_path], True)
                activity_log.record("route_toggled", f"{app_name} -> VPN", 1)
                return t("route_toggled_vpn_msg", cur_l, name=app_name)

            # Переводим в direct: убираем защищающее exe-правило (если есть) и добавляем путь в ExceptApps
            base_low = os.path.basename(exe_path).lower()
            cur_exes = [
                str(e).lower()
                for e in latest_cfg.get("protected_exe_names", [])
                if str(e).lower() != base_low
            ]
            latest_cfg["protected_exe_names"] = sorted(set(cur_exes) | SYSTEM_PROTECTED_EXE_NAMES)
            save_config(latest_cfg)
            _add_bypass_paths_cb([exe_path], True)
            activity_log.record("route_toggled", f"{app_name} -> Direct", 1)
            return t("route_toggled_direct_msg", cur_l, name=app_name)

        def _save_watch_dirs_cb(dirs: list[str]) -> None:
            latest_cfg = ensure_config(logger)
            latest_cfg["watch_dirs"] = list(dirs)
            save_config(latest_cfg)
            logger.info("Обновлён список watch_dirs: %d", len(dirs))

        def _reset_watch_dirs_cb() -> list[str]:
            defaults = discover_default_watch_dirs()
            _save_watch_dirs_cb(defaults)
            return defaults

        def _remove_ignored_cb(paths: list[str]) -> None:
            drop_lower = {normalize_win_path(p).lower() for p in paths}
            ignored_exes.difference_update(
                {p for p in ignored_exes if normalize_win_path(p).lower() in drop_lower}
            )
            save_state(known_exes, ignored_exes)
            logger.info("Удалено из ignored_exes: %d", len(paths))

        def _clear_ignored_cb() -> None:
            ignored_exes.clear()
            save_state(known_exes, ignored_exes)
            logger.info("Список ignored_exes полностью очищен.")

        def _check_updates_cb() -> UpdateInfo | None:
            return check_github_update()

        def _install_update_cb(
            info: UpdateInfo, on_progress: Callable[[int, int], None]
        ) -> tuple[bool, str]:
            cur_l = current_lang[0]
            if not getattr(sys, "frozen", False):
                return False, t("update_source_mode_msg", cur_l)
            if not info.is_newer:
                return False, t("update_uptodate_msg", cur_l, current=info.current_version)
            try:
                dl_url = info.download_url or info.release_url
                safe_ver = re.sub(r"[^0-9A-Za-z._-]", "_", info.latest_version)[:32] or "latest"
                staged = DATA_DIR / f"update_v{safe_ver}.exe"
                staged_path, verified_sha = download_verified_update_exe(
                    dl_url,
                    staged,
                    signature_url=info.signature_url or None,
                    on_progress=on_progress,
                )
                launch_self_update_script(
                    staged_path,
                    sys.executable,
                    os.getpid(),
                    expected_sha256=verified_sha,
                )
                activity_log.record("update", f"v{info.latest_version}", 1)
                logger.info(
                    "Обновление v%s прошло проверку подписи Ed25519 (sha256=%s...), выполняется перезапуск.",
                    info.latest_version,
                    verified_sha[:12],
                )
                ui_queue.put(_quit_all)
                return True, t("update_restarting_msg", cur_l)
            except Exception as exc:
                logger.exception("Ошибка установки обновления")
                return False, t("update_install_error_msg", cur_l, error=str(exc))

        def _fix_split_tunnel_cb() -> bool:
            latest_cfg = ensure_config(logger)
            health = repair_split_tunnel_settings(
                restart_amnezia=True,
                amnezia_exe=latest_cfg.get("amnezia_exe", DEFAULT_AMNEZIA_EXE),
            )
            if health.ok:
                activity_log.record("repaired", "appsSplitTunnelingEnabled=true, routeMode=2")
                logger.info("Split-tunneling настройки в реестре восстановлены.")
            return health.ok

        def _collect_diagnostics_cb() -> NetworkDiagnostics:
            cur_cfg = ensure_config(logger)
            geo_enabled = bool(cur_cfg.get("geo_ip_enabled", True))
            if geo_enabled:
                loc, ip = fetch_current_ip_info(allow_geo_lookup=True)
            else:
                loc = t("geo_ip_disabled_value", current_lang[0])
                ip = "—"
            dns = get_active_dns_servers()
            st = get_amnezia_status()
            health = check_split_tunnel_health()
            return NetworkDiagnostics(
                ip=ip,
                location=loc,
                dns_servers=dns,
                amnezia_status=st,
                split_tunnel_ok=health.ok,
                split_tunnel_enabled=health.raw_enabled,
                route_mode=health.route_mode,
            )

        def _preview_scenario_cb(name: str) -> ScenarioDiff | None:
            latest_cfg = ensure_config(logger)
            return preview_scenario_diff(name, latest_cfg, read_except_apps(), current_lang[0])

        def _undo_backup_cb() -> str:
            cur_l = current_lang[0]
            latest_b = get_latest_backup(BACKUP_DIR)
            if latest_b is None:
                return t("scenario_undo_none_msg", cur_l)
            ok = messagebox.askyesno(
                t("app_title", cur_l),
                t("scenario_undo_confirm", cur_l, file=latest_b.name),
                parent=window.root,
            )
            if not ok:
                return ""
            latest_cfg = ensure_config(logger)
            cnt, fname = undo_last_backup(
                BACKUP_DIR,
                restart_amnezia=_should_restart_now(True, latest_cfg),
                amnezia_exe=latest_cfg.get("amnezia_exe", DEFAULT_AMNEZIA_EXE),
            )
            activity_log.record("undo_backup", f"{fname} ({cnt})", cnt)
            _sync_tray_visuals()
            logger.info("Откат ExceptApps из %s (%d записей)", fname, cnt)
            return t("scenario_undo_done_msg", cur_l, count=cnt, file=fname)

        def _apply_scenario_cb(name: str) -> str:
            cur_l = current_lang[0]
            latest_cfg = ensure_config(logger)
            builtin_key = find_builtin_scenario_key(name)
            display_name = name.strip()
            if builtin_key is not None:
                target_apps, new_exes, new_keywords, new_substrings = resolve_builtin_scenario(
                    builtin_key, latest_cfg
                )
                latest_cfg["protected_exe_names"] = new_exes
                latest_cfg["protected_keywords"] = new_keywords
                latest_cfg["protected_path_substrings"] = new_substrings
                latest_cfg["active_scenario"] = builtin_key
                save_config(latest_cfg)
                display_name = t(BUILTIN_SCENARIOS[builtin_key]["title_key"], cur_l)
            else:
                profiles = latest_cfg.get("scenario_profiles", {})
                raw = profiles.get(name) if isinstance(profiles, dict) else None
                if isinstance(raw, list):
                    target_apps = raw
                    latest_cfg["active_scenario"] = name.strip()
                    save_config(latest_cfg)
                elif isinstance(raw, dict) and isinstance(raw.get("except_apps"), list):
                    target_apps = raw["except_apps"]
                    if isinstance(raw.get("protected_exe_names"), list):
                        latest_cfg["protected_exe_names"] = sorted(
                            {str(e).strip().lower() for e in raw["protected_exe_names"] if str(e).strip()}
                            | SYSTEM_PROTECTED_EXE_NAMES
                        )
                    if isinstance(raw.get("protected_keywords"), list):
                        latest_cfg["protected_keywords"] = sorted(
                            {str(k).strip().lower() for k in raw["protected_keywords"] if str(k).strip()}
                        )
                    if isinstance(raw.get("protected_path_substrings"), list):
                        latest_cfg["protected_path_substrings"] = sorted(
                            {
                                str(s).strip().lower()
                                for s in raw["protected_path_substrings"]
                                if str(s).strip()
                            }
                            | SYSTEM_PROTECTED_SUBSTRINGS
                        )
                    latest_cfg["active_scenario"] = name.strip()
                    save_config(latest_cfg)
                else:
                    return ""
            cnt = apply_except_apps_list(
                target_apps,
                backup_dir=BACKUP_DIR,
                restart_amnezia=_should_restart_now(True, latest_cfg),
                amnezia_exe=latest_cfg.get("amnezia_exe", DEFAULT_AMNEZIA_EXE),
            )
            for item in target_apps:
                raw_p = str(item.get("appPath", "")).strip()
                if raw_p:
                    known_exes.add(normalize_win_path(raw_p))
            save_state(known_exes, ignored_exes)
            vpn_exes_cnt = len(
                {
                    str(e).lower()
                    for e in latest_cfg.get("protected_exe_names", [])
                    if str(e).lower() not in SYSTEM_PROTECTED_EXE_NAMES
                }
            )
            vpn_kws_cnt = len(
                {str(k).lower() for k in latest_cfg.get("protected_keywords", []) if str(k).strip()}
            )
            vpn_cnt = vpn_exes_cnt + vpn_kws_cnt
            activity_log.record("profile_switched", f"{display_name} ({cnt})", cnt)
            if tray_holder["icon"] is not None:
                tray_holder["icon"].update_menu()
            _sync_tray_visuals()
            logger.info("Применён профиль '%s' (обход: %d, VPN: %d)", display_name, cnt, vpn_cnt)
            return t(
                "scenario_applied_msg",
                cur_l,
                name=display_name,
                count=cnt,
                vpn_count=vpn_cnt,
            )

        def _save_scenario_cb(name: str) -> str:
            cur_l = current_lang[0]
            if find_builtin_scenario_key(name) is not None:
                return t("scenario_reserved_name_msg", cur_l)
            latest_cfg = ensure_config(logger)
            profiles = latest_cfg.get("scenario_profiles", {})
            if not isinstance(profiles, dict):
                profiles = {}
            cur_apps = read_except_apps()
            profiles[name] = {
                "except_apps": cur_apps,
                "protected_exe_names": list(latest_cfg.get("protected_exe_names", [])),
                "protected_keywords": list(latest_cfg.get("protected_keywords", [])),
                "protected_path_substrings": list(latest_cfg.get("protected_path_substrings", [])),
            }
            latest_cfg["scenario_profiles"] = profiles
            save_config(latest_cfg)
            if tray_holder["icon"] is not None:
                tray_holder["icon"].update_menu()
            logger.info("Сохранён сценарий '%s' (%d записей)", name, len(cur_apps))
            return t("scenario_saved_msg", cur_l, name=name, count=len(cur_apps))

        def _delete_scenario_cb(name: str) -> str:
            cur_l = current_lang[0]
            if find_builtin_scenario_key(name) is not None:
                return ""
            latest_cfg = ensure_config(logger)
            profiles = latest_cfg.get("scenario_profiles", {})
            if isinstance(profiles, dict) and name in profiles:
                profiles.pop(name, None)
                latest_cfg["scenario_profiles"] = profiles
                save_config(latest_cfg)
                if tray_holder["icon"] is not None:
                    tray_holder["icon"].update_menu()
                logger.info("Удалён сценарий '%s'", name)
            return t("scenario_deleted_msg", cur_l, name=name)

        def _hotkey_add_cb() -> None:
            cur_l = current_lang[0]
            app = get_foreground_app()
            if app is None:
                show_info(t("hotkey_added_title", cur_l), t("hotkey_no_app_msg", cur_l), parent=window.root)
                return
            ok = messagebox.askyesno(
                t("hotkey_added_title", cur_l),
                t("hotkey_confirm_add_msg", cur_l, name=app.name, title=app.window_title, path=app.exe_path),
                parent=window.root,
            )
            if ok:
                _add_bypass_paths_cb([app.exe_path], True)
                window.refresh_stats()

        def _sync_hotkey(enabled: bool) -> None:
            cur_listener = hotkey_holder["listener"]
            if enabled:
                if cur_listener is None or not cur_listener.registered:
                    listener = GlobalHotkeyListener(lambda: ui_queue.put(_hotkey_add_cb))
                    if listener.start():
                        hotkey_holder["listener"] = listener
                        logger.info("Глобальная горячая клавиша Ctrl+Alt+B зарегистрирована.")
            elif cur_listener is not None:
                cur_listener.stop()
                hotkey_holder["listener"] = None
                logger.info("Глобальная горячая клавиша Ctrl+Alt+B отключена.")

        def _restore_backup_cb() -> str | None:
            cur_l = current_lang[0]
            backups = list_backups(BACKUP_DIR)
            if not backups:
                messagebox.showinfo(t("app_title", cur_l), t("backup_none_msg", cur_l), parent=window.root)
                return None
            fp = filedialog.askopenfilename(
                parent=window.root,
                title=t("backup_restore_title", cur_l),
                initialdir=str(BACKUP_DIR),
                filetypes=[(t("profile_filter_json", cur_l), "*.json")],
            )
            if not fp:
                return None
            ok = messagebox.askyesno(
                t("backup_restore_title", cur_l),
                t("backup_confirm_msg", cur_l, name=os.path.basename(fp)),
                parent=window.root,
            )
            if not ok:
                return None
            try:
                latest_cfg = ensure_config(logger)
                count = restore_except_apps_from_backup(
                    fp,
                    backup_dir=BACKUP_DIR,
                    restart_amnezia=_should_restart_now(True, latest_cfg),
                    amnezia_exe=latest_cfg.get("amnezia_exe", DEFAULT_AMNEZIA_EXE),
                )
                msg = t("backup_restored_msg", cur_l, count=count)
                activity_log.record("backup_restored", f"{os.path.basename(fp)} ({count})", count)
                _sync_tray_visuals()
                logger.info("Список ExceptApps восстановлен из %s (%d записей)", fp, count)
                return msg
            except Exception as exc:
                err_msg = t("backup_error_msg", cur_l, error=str(exc))
                messagebox.showerror(t("app_title", cur_l), err_msg, parent=window.root)
                return None

        def _export_profile_cb() -> str | None:
            cur_l = current_lang[0]
            fp = filedialog.asksaveasfilename(
                parent=window.root,
                title=t("profile_export_title", cur_l),
                defaultextension=".json",
                initialfile="amnezia_watcher_profile.json",
                filetypes=[(t("profile_filter_json", cur_l), "*.json")],
            )
            if not fp:
                return None
            try:
                export_profile(
                    fp,
                    ensure_config(logger),
                    read_except_apps(),
                    sorted(ignored_exes, key=str.lower),
                )
                msg = t("profile_exported_msg", cur_l, path=fp)
                messagebox.showinfo(t("profile_export_title", cur_l), msg, parent=window.root)
                return msg
            except Exception as exc:
                messagebox.showerror(
                    t("app_title", cur_l), t("profile_error_msg", cur_l, error=str(exc)), parent=window.root
                )
                return None

        def _import_profile_cb() -> str | None:
            cur_l = current_lang[0]
            fp = filedialog.askopenfilename(
                parent=window.root,
                title=t("profile_import_title", cur_l),
                filetypes=[(t("profile_filter_json", cur_l), "*.json")],
            )
            if not fp:
                return None
            try:
                data = import_profile(fp)
                latest_cfg = ensure_config(logger)
                merged_cfg = dict(latest_cfg)
                merged_cfg.update(data["config"])
                # Гарантируем сохранение системной защиты AmneziaVPN после импорта профиля
                merged_cfg["protected_exe_names"] = sorted(
                    {str(e).lower() for e in merged_cfg.get("protected_exe_names", []) if str(e).strip()}
                    | SYSTEM_PROTECTED_EXE_NAMES
                )
                merged_cfg["protected_path_substrings"] = sorted(
                    {str(s).lower() for s in merged_cfg.get("protected_path_substrings", []) if str(s).strip()}
                    | SYSTEM_PROTECTED_SUBSTRINGS
                )
                current_lang[0] = get_config_language(merged_cfg)
                current_theme[0] = get_config_theme(merged_cfg)
                save_config(merged_cfg)
                latest_cfg = merged_cfg
                if data["ignored_exes"]:
                    ignored_exes.update(normalize_win_path(p) for p in data["ignored_exes"])
                    save_state(known_exes, ignored_exes)

                imported_except = data["except_apps"]
                if imported_except:
                    replace = messagebox.askyesno(
                        t("profile_import_title", cur_l),
                        t("profile_import_except_prompt", cur_l, count=len(imported_except)),
                        parent=window.root,
                    )
                    if replace:
                        apply_except_apps_list(
                            imported_except,
                            backup_dir=BACKUP_DIR,
                            restart_amnezia=_should_restart_now(True, latest_cfg),
                            amnezia_exe=latest_cfg.get("amnezia_exe", DEFAULT_AMNEZIA_EXE),
                        )
                        activity_log.record("backup_restored", os.path.basename(fp), len(imported_except))
                        _sync_tray_visuals()

                if tray_holder["icon"] is not None:
                    tray_holder["icon"].update_menu()
                msg = t("profile_imported_msg", current_lang[0])
                messagebox.showinfo(t("profile_import_title", current_lang[0]), msg, parent=window.root)
                return msg
            except Exception as exc:
                messagebox.showerror(
                    t("app_title", cur_l), t("profile_error_msg", cur_l, error=str(exc)), parent=window.root
                )
                return None

        def _trigger_scan_now() -> None:
            with flag_lock:
                manual_scan_flag["requested"] = True
            wake_event.set()

        def _trigger_scan_initial() -> None:
            with flag_lock:
                manual_scan_flag["initial_games"] = True
            wake_event.set()

        def _quit_all() -> None:
            logger.info("Завершение работы пользователем.")
            stop_event.set()
            wake_event.set()
            if tray_holder["icon"] is not None:
                try:
                    tray_holder["icon"].stop()
                except Exception:
                    pass
            ui_queue.put(window.destroy)

        window = MainAppWindow(
            get_snapshot=_build_snapshot,
            on_change_language=lambda lang_val: _sync_language(lang_val, from_window=True),
            on_change_theme=lambda theme_val: _sync_theme(theme_val, from_window=True),
            on_save_vpn_apps=lambda exes, kws, sync: _apply_vpn_apps_update(
                exes,
                kws,
                sync,
                logger,
                override_lang=current_lang[0],
                on_deferred_restart=lambda: (
                    pending_restart_flag.__setitem__("needed", True),
                    _sync_tray_visuals(),
                ),
            ),
            on_save_ping_servers=_save_ping_servers_cb,
            on_save_settings=_save_settings_cb,
            on_scan_now=_trigger_scan_now,
            on_scan_initial_games=_trigger_scan_initial,
            on_open_config=lambda: (
                ensure_config(logger),
                os.startfile(str(CONFIG_PATH)) if not is_reparse_point(CONFIG_PATH) else None,
            ),
            on_open_folder=lambda: (
                os.startfile(str(DATA_DIR)) if not is_reparse_point(DATA_DIR) else None
            ),
            on_quit_app=_quit_all,
            on_restart_amnezia=_restart_amnezia_cb,
            on_review_pending=_review_pending_cb,
            on_add_bypass_paths=_add_bypass_paths_cb,
            on_remove_bypass_paths=_remove_bypass_paths_cb,
            on_move_bypass_to_vpn=_move_bypass_to_vpn_cb,
            on_clean_dead_bypass=_clean_dead_bypass_cb,
            on_save_watch_dirs=_save_watch_dirs_cb,
            on_reset_watch_dirs=_reset_watch_dirs_cb,
            on_remove_ignored=_remove_ignored_cb,
            on_clear_ignored=_clear_ignored_cb,
            on_check_updates=_check_updates_cb,
            on_install_update=_install_update_cb,
            on_fix_split_tunnel=_fix_split_tunnel_cb,
            on_collect_diagnostics=_collect_diagnostics_cb,
            on_apply_scenario=_apply_scenario_cb,
            on_save_scenario=_save_scenario_cb,
            on_delete_scenario=_delete_scenario_cb,
            on_get_activity_events=activity_log.list_events,
            on_clear_activity_events=activity_log.clear,
            on_restore_backup=_restore_backup_cb,
            on_export_profile=_export_profile_cb,
            on_import_profile=_import_profile_cb,
            on_save_ping_history=_save_ping_history_cb,
            on_list_running_apps=list_running_apps,
            on_preview_scenario=_preview_scenario_cb,
            on_undo_backup=_undo_backup_cb,
            on_inspect_routes=_inspect_routes_cb,
            on_toggle_app_route=_toggle_app_route_cb,
            on_find_noisy_bypass=_find_noisy_bypass_cb,
            icon_path=_get_resource_path(os.path.join("assets", "app_icon.ico")),
            initial_tab=0,
            start_hidden=background_mode,
        )

        def _perform_cycle(is_manual: bool, is_initial_games: bool) -> None:
            try:
                cur_cfg = ensure_config(logger)
                cur_cfg["language"] = current_lang[0]
                cur_cfg["theme"] = current_theme[0]
                cur_lang = current_lang[0]
                with state_lock:
                    if is_initial_games:
                        done = threading.Event()

                        def _ui_task() -> None:
                            try:
                                _run_initial_games_scan(
                                    cur_cfg,
                                    known_exes,
                                    ignored_exes,
                                    logger,
                                    show_empty_msg=True,
                                    parent=window.root,
                                )
                                window.refresh_stats()
                            finally:
                                done.set()

                        ui_queue.put(_ui_task)
                        done.wait()
                        return

                    current = scan_with_config(cur_cfg)
                    existing_apps = read_except_apps()
                    candidates = find_candidates(current, known_exes, ignored_exes, existing_apps)
                    removed_paths, _ = _cleanup_deleted_apps(
                        existing_apps,
                        candidates,
                        known_exes,
                        ignored_exes,
                        cur_cfg,
                        logger,
                        activity_log=activity_log,
                    )
                    if removed_paths:
                        ui_queue.put(window.refresh_stats)

                    now = time.monotonic()
                    if is_manual:
                        active_candidates = candidates
                    else:
                        active_candidates = [
                            c for c in candidates if deferred_until.get(c.path.lower(), 0.0) <= now
                        ]

                    if active_candidates:
                        logger.info("Обнаружено кандидатов: %d", len(active_candidates))
                        if not is_manual and cur_cfg.get("dnd_fullscreen", True) and is_fullscreen_app_active():
                            with flag_lock:
                                pending_candidates[:] = active_candidates
                            logger.info(
                                "Полноэкранный режим активен — отложено до завершения (%d шт.)",
                                len(active_candidates),
                            )
                            ui_queue.put(window.refresh_stats)
                            if tray_holder["icon"] is not None:
                                try:
                                    tray_holder["icon"].update_menu()
                                    tray_holder["icon"].notify(
                                        t("dnd_notify_msg", cur_lang),
                                        t("dnd_notify_title", cur_lang, count=len(active_candidates)),
                                    )
                                except Exception:
                                    pass
                            return

                        done = threading.Event()

                        def _prompt_task() -> None:
                            try:
                                _handle_candidates(
                                    active_candidates,
                                    known_exes,
                                    ignored_exes,
                                    cur_cfg,
                                    logger,
                                    deferred_until=None if is_manual else deferred_until,
                                    notify_on_apply=is_manual,
                                    parent=window.root,
                                    activity_log=activity_log,
                                )
                                window.refresh_stats()
                            finally:
                                done.set()

                        ui_queue.put(_prompt_task)
                        done.wait()
                    elif is_manual:
                        done = threading.Event()

                        def _info_task() -> None:
                            try:
                                if removed_paths:
                                    show_info(
                                        t("app_title", cur_lang),
                                        t(
                                            "scan_cleaned_only_msg",
                                            cur_lang,
                                            removed=len(removed_paths),
                                        ),
                                        parent=window.root,
                                    )
                                else:
                                    show_info(
                                        t("app_title", cur_lang),
                                        t("scan_none_msg", cur_lang),
                                        parent=window.root,
                                    )
                            finally:
                                done.set()

                        ui_queue.put(_info_task)
                        done.wait()
            except Exception:
                logger.exception("Ошибка в цикле мониторинга")

        def _worker_loop() -> None:
            poll_interval = max(5, int(cfg.get("poll_interval_seconds", 3600)))
            logger.info("Запущен фоновый мониторинг (интервал %d сек.)", poll_interval)
            _perform_cycle(is_manual=False, is_initial_games=False)
            last_full_scan = time.monotonic()
            last_status = get_amnezia_status()
            last_footprint = snapshot_install_footprint(cfg.get("watch_dirs", []))

            while not stop_event.is_set():
                cur_cfg = ensure_config(logger)
                poll_interval = max(5, int(cur_cfg.get("poll_interval_seconds", 3600)))
                reactive = bool(cur_cfg.get("reactive_watch", True))
                vpn_drop_watch = bool(cur_cfg.get("notify_vpn_drop", True))
                auto_stream = bool(cur_cfg.get("auto_switch_streaming", False))
                with flag_lock:
                    has_pending = bool(pending_candidates)

                _sync_tray_visuals()
                tick_wait = (
                    15
                    if (reactive or vpn_drop_watch or has_pending or auto_stream)
                    else poll_interval
                )
                wake_event.wait(timeout=min(tick_wait, poll_interval))
                wake_event.clear()
                if stop_event.is_set():
                    break

                with flag_lock:
                    is_manual = manual_scan_flag["requested"]
                    is_initial_games = manual_scan_flag["initial_games"]
                    manual_scan_flag["requested"] = False
                    manual_scan_flag["initial_games"] = False
                    has_pending = bool(pending_candidates)

                if is_manual or is_initial_games:
                    _perform_cycle(is_manual=is_manual, is_initial_games=is_initial_games)
                    _sync_tray_visuals()
                    last_full_scan = time.monotonic()
                    last_footprint = snapshot_install_footprint(cur_cfg.get("watch_dirs", []))
                    continue

                if auto_stream:
                    stream_app = detect_streaming_app_running()
                    cur_active = str(cur_cfg.get("active_scenario", "")).strip()
                    if (
                        stream_app is not None
                        and cur_active != "streaming"
                        and auto_stream_prev_scenario[0] is None
                    ):
                        auto_stream_prev_scenario[0] = cur_active or "gaming"
                        _apply_scenario_cb("streaming")
                        stream_label = t(BUILTIN_SCENARIOS["streaming"]["title_key"], current_lang[0])
                        activity_log.record("auto_scenario", f"streaming <- {stream_app}", 1)
                        ui_queue.put(window.reload_snapshot)
                        if tray_holder["icon"] is not None:
                            try:
                                tray_holder["icon"].notify(
                                    t(
                                        "auto_scenario_switched_msg",
                                        current_lang[0],
                                        name=stream_label,
                                        reason=stream_app,
                                    ),
                                    t("app_title", current_lang[0]),
                                )
                            except Exception:
                                pass
                    elif stream_app is None and auto_stream_prev_scenario[0] is not None:
                        restore_sc = auto_stream_prev_scenario[0]
                        auto_stream_prev_scenario[0] = None
                        if cur_active == "streaming" and restore_sc:
                            _apply_scenario_cb(restore_sc)
                            restored_lbl = _active_scenario_display(
                                ensure_config(logger), current_lang[0]
                            ) or restore_sc
                            activity_log.record("auto_scenario", f"{restore_sc} (stream ended)", 1)
                            ui_queue.put(window.reload_snapshot)
                            if tray_holder["icon"] is not None:
                                try:
                                    tray_holder["icon"].notify(
                                        t(
                                            "auto_scenario_switched_msg",
                                            current_lang[0],
                                            name=restored_lbl,
                                            reason="stream ended",
                                        ),
                                        t("app_title", current_lang[0]),
                                    )
                                except Exception:
                                    pass

                if vpn_drop_watch:
                    cur_status = get_amnezia_status()
                    if last_status.tunnel_active and not cur_status.tunnel_active:
                        tunnel_lbl = last_status.tunnel_name or "VPN"
                        activity_log.record("vpn_drop", tunnel_lbl)
                        logger.warning("Зафиксирован обрыв активного VPN-туннеля: %s", tunnel_lbl)
                        ui_queue.put(window.refresh_stats)
                        if tray_holder["icon"] is not None:
                            try:
                                cur_l = current_lang[0]
                                tray_holder["icon"].notify(
                                    t("vpn_drop_notify_msg", cur_l, tunnel=tunnel_lbl),
                                    t("vpn_drop_notify_title", cur_l),
                                )
                            except Exception:
                                pass
                    last_status = cur_status

                if has_pending and not is_fullscreen_app_active():
                    ui_queue.put(_review_pending_cb)
                    continue

                now_mono = time.monotonic()
                if reactive:
                    cur_fp = snapshot_install_footprint(cur_cfg.get("watch_dirs", []))
                    if cur_fp - last_footprint:
                        logger.info("Реактивный детектор: обнаружена новая установка/папка.")
                        stop_event.wait(timeout=15)
                        if stop_event.is_set():
                            break
                        last_footprint = snapshot_install_footprint(cur_cfg.get("watch_dirs", []))
                        _perform_cycle(is_manual=False, is_initial_games=False)
                        last_full_scan = time.monotonic()
                        continue

                if now_mono - last_full_scan >= poll_interval:
                    _perform_cycle(is_manual=False, is_initial_games=False)
                    last_full_scan = time.monotonic()
                    last_footprint = snapshot_install_footprint(cur_cfg.get("watch_dirs", []))

        def _on_open_tab(tab_idx: int) -> None:
            ui_queue.put(lambda: window.show(tab_idx))

        def _on_scan_now(_icon: pystray.Icon, _item: pystray.MenuItem) -> None:
            _trigger_scan_now()

        def _on_scan_initial(_icon: pystray.Icon, _item: pystray.MenuItem) -> None:
            _trigger_scan_initial()

        def _on_toggle_autostart(_icon: pystray.Icon, _item: pystray.MenuItem) -> None:
            new_state = not is_autostart_enabled()
            set_autostart(new_state)
            logger.info("Автозапуск с Windows переключён: %s", new_state)
            ui_queue.put(window.refresh_stats)

        def _set_language(new_lang: str) -> None:
            ui_queue.put(lambda: _sync_language(new_lang, from_window=False))

        def _set_theme(new_theme: str) -> None:
            ui_queue.put(lambda th=new_theme: _sync_theme(th, from_window=False))

        def _on_exit(icon: pystray.Icon, _item: pystray.MenuItem) -> None:
            _quit_all()

        language_submenu = pystray.Menu(
            pystray.MenuItem(
                "Русский",
                lambda _i, _m: _set_language("ru"),
                checked=lambda _i: current_lang[0] == "ru",
                radio=True,
            ),
            pystray.MenuItem(
                "English",
                lambda _i, _m: _set_language("en"),
                checked=lambda _i: current_lang[0] == "en",
                radio=True,
            ),
        )

        theme_submenu = build_theme_submenu(lambda: current_theme[0], _set_theme)

        def _get_tray_scenario_names() -> list[str]:
            return [*get_builtin_scenario_titles(current_lang[0]), *_get_scenario_names()]

        def _on_tray_scenario_apply(sc_name: str) -> None:
            def _bg() -> None:
                try:
                    msg = _apply_scenario_cb(sc_name)
                    ui_queue.put(window.reload_snapshot)
                    if msg and tray_holder["icon"] is not None:
                        try:
                            tray_holder["icon"].notify(msg, t("app_title", current_lang[0]))
                        except Exception:
                            pass
                except Exception:
                    logger.exception("Ошибка применения профиля '%s' из трея", sc_name)

            threading.Thread(target=_bg, daemon=True).start()

        def _get_tray_active_scenario() -> str:
            return _active_scenario_display(ensure_config(logger), current_lang[0])

        scenarios_submenu = build_scenarios_submenu(
            _get_tray_scenario_names,
            _on_tray_scenario_apply,
            get_active_name=_get_tray_active_scenario,
        )

        menu = pystray.Menu(
            pystray.MenuItem(
                lambda _i: t("tray_open_main", current_lang[0]),
                lambda _i, _m: _on_open_tab(0),
                default=True,
            ),
            pystray.MenuItem(
                lambda _i: t("tray_review_pending", current_lang[0], count=len(pending_candidates)),
                lambda _i, _m: ui_queue.put(_review_pending_cb),
                visible=lambda _i: len(pending_candidates) > 0,
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                lambda _i: t("tray_bypass", current_lang[0]),
                lambda _i, _m: _on_open_tab(1),
            ),
            pystray.MenuItem(
                lambda _i: t("tray_vpn_apps", current_lang[0]),
                lambda _i, _m: _on_open_tab(2),
            ),
            pystray.MenuItem(
                lambda _i: t("tray_ping_test", current_lang[0]),
                lambda _i, _m: _on_open_tab(3),
            ),
            pystray.MenuItem(
                lambda _i: t("tray_settings", current_lang[0]),
                lambda _i, _m: _on_open_tab(4),
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                lambda _i: t("tray_scan_now", current_lang[0]),
                _on_scan_now,
            ),
            pystray.MenuItem(
                lambda _i: t("tray_scan_initial", current_lang[0]),
                _on_scan_initial,
            ),
            pystray.MenuItem(
                lambda _i: t("tray_autostart", current_lang[0]),
                _on_toggle_autostart,
                checked=lambda _item: is_autostart_enabled(),
            ),
            pystray.MenuItem(
                lambda _i: t("tray_language", current_lang[0]),
                language_submenu,
            ),
            pystray.MenuItem(
                lambda _i: t("tray_theme", current_lang[0]),
                theme_submenu,
            ),
            pystray.MenuItem(
                lambda _i: t("tray_scenarios", current_lang[0]),
                scenarios_submenu,
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                lambda _i: t("tray_exit", current_lang[0]),
                _on_exit,
            ),
        )

        tray_icon = pystray.Icon(
            "AmneziaExclusionWatcher",
            build_tray_status_image(base_tray_image, "no_tunnel"),
            "AmneziaVPN Exclusion Watcher",
            menu,
        )
        tray_holder["icon"] = tray_icon
        tray_icon.run_detached()
        _sync_tray_visuals()

        worker = threading.Thread(target=_worker_loop, daemon=True)
        worker.start()

        if cfg.get("global_hotkey_enabled", False):
            _sync_hotkey(True)

        if cfg.get("check_updates", True):
            def _startup_update_check() -> None:
                info = check_github_update()
                if info is not None and info.is_newer:
                    logger.info("Доступна новая версия на GitHub: v%s", info.latest_version)
                    ui_queue.put(lambda inf=info: window.set_update_info(inf))

            threading.Thread(target=_startup_update_check, daemon=True).start()

        def _drain_ui_queue() -> None:
            while True:
                try:
                    task = ui_queue.get_nowait()
                except queue.Empty:
                    break
                try:
                    task()
                except Exception:
                    logger.exception("Ошибка выполнения UI-задачи в главном потоке")
            if not stop_event.is_set() and window._alive:
                window.root.after(150, _drain_ui_queue)

        window.root.after(150, _drain_ui_queue)
        try:
            window.run()
        finally:
            stop_event.set()
            wake_event.set()
            _sync_hotkey(False)
            try:
                tray_icon.stop()
            except Exception:
                pass
            window.destroy()
    finally:
        release_mutex(mutex)


def main() -> None:
    harden_dll_search_order()
    parser = argparse.ArgumentParser(description="Мониторинг приложений для исключений AmneziaVPN")
    parser.add_argument(
        "--background",
        action="store_true",
        help="Тихий запуск в системном трее без мастера первого запуска",
    )
    parser.add_argument(
        "--init-baseline",
        action="store_true",
        help="Сформировать начальный снимок установленных приложений без диалога и выйти",
    )
    parser.add_argument(
        "--scan-now",
        action="store_true",
        help="Выполнить однократную проверку сейчас и показать результат",
    )
    parser.add_argument(
        "--vpn-apps",
        action="store_true",
        help="Открыть окно управления приложениями, работающими через VPN",
    )
    parser.add_argument(
        "--ping",
        action="store_true",
        help="Открыть окно тестирования пинга серверов",
    )
    parser.add_argument(
        "--lang",
        choices=["ru", "en"],
        default=None,
        help="Переопределить язык интерфейса (ru или en)",
    )
    parser.add_argument(
        "--theme",
        choices=list(SUPPORTED_THEMES),
        default=None,
        help="Переопределить тему интерфейса (amnezia, cyber, fluent)",
    )
    parser.add_argument("--apply-update", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--pid", type=int, default=0, help=argparse.SUPPRESS)
    parser.add_argument("--source", default="", help=argparse.SUPPRESS)
    parser.add_argument("--target", default="", help=argparse.SUPPRESS)
    parser.add_argument("--sha256", default="", help=argparse.SUPPRESS)
    parser.add_argument("--cleanup-update", default="", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.apply_update:
        apply_staged_update(
            pid=args.pid,
            source_exe=args.source,
            target_exe=args.target,
            expected_sha256=args.sha256,
        )
        return

    if args.cleanup_update:
        cleanup_update_artifacts(args.cleanup_update, DATA_DIR, sys.executable)

    logger = setup_logging()
    cfg = ensure_config(logger)
    if args.lang:
        cfg["language"] = args.lang
    if args.theme:
        cfg["theme"] = args.theme

    if args.init_baseline:
        init_baseline(cfg, logger)
        return
    if args.scan_now:
        run_scan_once(cfg, logger)
        return
    if args.vpn_apps:
        _open_vpn_apps_manager(logger, override_lang=args.lang, override_theme=args.theme)
        return
    if args.ping:
        _open_ping_tester(logger, override_lang=args.lang, override_theme=args.theme)
        return
    run_tray_app(cfg, logger, background_mode=args.background)


if __name__ == "__main__":
    main()
