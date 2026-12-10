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
import threading
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Callable

from PIL import Image, ImageDraw
import pystray

from amnezia_registry import DEFAULT_AMNEZIA_EXE, read_except_apps, update_except_apps
from autostart import is_autostart_enabled, set_autostart
from i18n import detect_system_language, normalize_lang, t
from ping_tester import PingServer
from themes import DEFAULT_THEME, SUPPORTED_THEMES, THEME_DISPLAY_NAMES, normalize_theme
from scanner import (
    Candidate,
    discover_amnezia_exe,
    discover_default_watch_dirs,
    find_candidates,
    find_matching_except_apps,
    find_removed_except_apps,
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
        return data_dir
    return Path(__file__).resolve().parent


DATA_DIR = get_data_dir()
CONFIG_PATH = DATA_DIR / "config.json"
STATE_PATH = DATA_DIR / "state.json"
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


def save_config(cfg: dict) -> None:
    """Атомарно сохранить config.json."""
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = CONFIG_PATH.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp_path.replace(CONFIG_PATH)


def ensure_config(logger: logging.Logger | None = None) -> dict:
    """Загрузить config.json или автоматически создать его на первом запуске."""
    if not CONFIG_PATH.is_file():
        cfg = build_default_config()
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        CONFIG_PATH.write_text(
            json.dumps(cfg, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        if logger is not None:
            logger.info(
                "Создан config.json по умолчанию (%d отслеживаемых папок)",
                len(cfg.get("watch_dirs", [])),
            )
        return cfg
    with CONFIG_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def load_state() -> dict[str, list[str]]:
    if not STATE_PATH.is_file():
        return {"known_exes": [], "ignored_exes": []}
    with STATE_PATH.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    return {
        "known_exes": list(data.get("known_exes", [])),
        "ignored_exes": list(data.get("ignored_exes", [])),
    }


def save_state(known_exes: set[str], ignored_exes: set[str]) -> None:
    payload = {
        "known_exes": sorted(known_exes),
        "ignored_exes": sorted(ignored_exes),
    }
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = STATE_PATH.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp_path.replace(STATE_PATH)


def scan_with_config(cfg: dict) -> set[str]:
    noise_re = re.compile(cfg["noise_regex"])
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


def _open_vpn_apps_manager(logger: logging.Logger) -> None:
    """Открыть окно управления приложениями через VPN и синхронизировать AmneziaVPN."""
    cfg = ensure_config(logger)
    current_exes = [
        str(e).lower()
        for e in cfg.get("protected_exe_names", [])
        if str(e).lower() not in SYSTEM_PROTECTED_EXE_NAMES
    ]
    current_keywords = [str(k).lower() for k in cfg.get("protected_keywords", [])]

    saved, new_exes, new_keywords, sync_amnezia = manage_vpn_apps_dialog(
        current_exes, current_keywords
    )
    if not saved:
        return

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
            _, removed_count, total = update_except_apps(
                add_paths=[],
                remove_paths=to_remove,
                backup_dir=BACKUP_DIR,
                restart_amnezia=True,
                amnezia_exe=cfg.get("amnezia_exe", DEFAULT_AMNEZIA_EXE),
            )
            logger.info(
                "Удалено из обхода AmneziaVPN для работы через VPN (%d): %s",
                removed_count,
                ", ".join(to_remove),
            )
            show_info(
                "AmneziaVPN Watcher",
                f"Список сохранён.\nУбрано из обхода AmneziaVPN: {removed_count} "
                f"(теперь идут через VPN).\nВсего в списке обхода: {total}.",
            )
            return

    show_info("AmneziaVPN Watcher", "Список приложений через VPN сохранён.")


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
    noise_re = re.compile(cfg["noise_regex"])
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
            _, removed_count, total = update_except_apps(
                add_paths=[],
                remove_paths=to_remove,
                backup_dir=BACKUP_DIR,
                restart_amnezia=True,
                amnezia_exe=cfg.get("amnezia_exe", DEFAULT_AMNEZIA_EXE),
            )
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

        stop_event = threading.Event()
        wake_event = threading.Event()
        manual_scan_flag = {"requested": False, "initial_games": False}
        flag_lock = threading.Lock()
        ui_queue: queue.Queue[Callable[[], None]] = queue.Queue()
        deferred_until: dict[str, float] = {}
        tray_holder: dict[str, pystray.Icon | None] = {"icon": None}

        def _build_snapshot() -> dict[str, object]:
            cur_cfg = ensure_config(logger)
            exes = [
                str(e).lower()
                for e in cur_cfg.get("protected_exe_names", [])
                if str(e).lower() not in SYSTEM_PROTECTED_EXE_NAMES
            ]
            kws = [str(k).lower() for k in cur_cfg.get("protected_keywords", [])]
            return {
                "lang": current_lang[0],
                "theme": current_theme[0],
                "bypass_count": len(read_except_apps()),
                "vpn_exes": exes,
                "vpn_keywords": kws,
                "ping_servers": cur_cfg.get("ping_servers", []),
                "poll_interval_seconds": int(cur_cfg.get("poll_interval_seconds", 3600)),
                "auto_remove_deleted": bool(cur_cfg.get("auto_remove_deleted", True)),
                "restart_on_auto_remove": bool(cur_cfg.get("restart_on_auto_remove", False)),
                "autostart_enabled": is_autostart_enabled(),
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

        def _save_settings_cb(
            poll_seconds: int,
            auto_remove: bool,
            restart_on_auto_remove: bool,
            autostart_val: bool,
            lang_val: str,
        ) -> None:
            latest_cfg = ensure_config(logger)
            latest_cfg["poll_interval_seconds"] = max(60, int(poll_seconds))
            latest_cfg["auto_remove_deleted"] = bool(auto_remove)
            latest_cfg["restart_on_auto_remove"] = bool(restart_on_auto_remove)
            latest_cfg["language"] = normalize_lang(lang_val)
            latest_cfg["theme"] = current_theme[0]
            save_config(latest_cfg)
            set_autostart(bool(autostart_val))
            current_lang[0] = latest_cfg["language"]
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
            wake_event.set()
            logger.info(
                "Настройки сохранены: interval=%d, auto_remove=%s, autostart=%s",
                latest_cfg["poll_interval_seconds"],
                auto_remove,
                autostart_val,
            )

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
                exes, kws, sync, logger, override_lang=current_lang[0]
            ),
            on_save_ping_servers=_save_ping_servers_cb,
            on_save_settings=_save_settings_cb,
            on_scan_now=_trigger_scan_now,
            on_scan_initial_games=_trigger_scan_initial,
            on_open_config=lambda: (ensure_config(logger), os.startfile(str(CONFIG_PATH))),
            on_open_folder=lambda: os.startfile(str(DATA_DIR)),
            on_quit_app=_quit_all,
            icon_path=_get_resource_path(os.path.join("assets", "app_icon.ico")),
            initial_tab=0,
            start_hidden=background_mode,
        )

        def _perform_cycle(is_manual: bool, is_initial_games: bool) -> None:
            try:
                cur_cfg = ensure_config(logger)
                cur_cfg["language"] = current_lang[0]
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
                        existing_apps, candidates, known_exes, ignored_exes, cur_cfg, logger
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
            first_pass = True
            while not stop_event.is_set():
                if not first_pass:
                    with flag_lock:
                        is_manual = manual_scan_flag["requested"]
                        is_initial_games = manual_scan_flag["initial_games"]
                        manual_scan_flag["requested"] = False
                        manual_scan_flag["initial_games"] = False
                    _perform_cycle(is_manual=is_manual, is_initial_games=is_initial_games)
                else:
                    first_pass = False
                    # При первом проходе сразу чистим удалённые, не дожидаясь часа
                    _perform_cycle(is_manual=False, is_initial_games=False)

                cur_cfg = ensure_config(logger)
                poll_interval = max(5, int(cur_cfg.get("poll_interval_seconds", 3600)))
                wake_event.wait(timeout=poll_interval)
                wake_event.clear()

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

        menu = pystray.Menu(
            pystray.MenuItem(
                lambda _i: t("tray_open_main", current_lang[0]),
                lambda _i, _m: _on_open_tab(0),
                default=True,
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                lambda _i: t("tray_vpn_apps", current_lang[0]),
                lambda _i, _m: _on_open_tab(1),
            ),
            pystray.MenuItem(
                lambda _i: t("tray_ping_test", current_lang[0]),
                lambda _i, _m: _on_open_tab(2),
            ),
            pystray.MenuItem(
                lambda _i: t("tray_settings", current_lang[0]),
                lambda _i, _m: _on_open_tab(3),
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
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                lambda _i: t("tray_exit", current_lang[0]),
                _on_exit,
            ),
        )

        tray_icon = pystray.Icon(
            "AmneziaExclusionWatcher",
            _load_tray_image(),
            "AmneziaVPN Exclusion Watcher",
            menu,
        )
        tray_holder["icon"] = tray_icon
        tray_icon.run_detached()

        worker = threading.Thread(target=_worker_loop, daemon=True)
        worker.start()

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
            try:
                tray_icon.stop()
            except Exception:
                pass
            window.destroy()
    finally:
        release_mutex(mutex)


def main() -> None:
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
    args = parser.parse_args()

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
