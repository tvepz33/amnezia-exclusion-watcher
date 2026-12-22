"""Windows-утилиты: полноэкранный DND, список окон, статус AmneziaVPN, обновления GitHub и профили."""

from __future__ import annotations

import ctypes
import ipaddress
import json
import os
import re
import subprocess
import tempfile
import threading
import urllib.request
import winreg
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from update_security import (
    MAX_API_RESPONSE_SIZE,
    RELEASE_ED25519_PUBLIC_KEY_HEX,
    download_and_verify_update,
    is_trusted_github_url,
    launch_self_update_helper,
    open_trusted_https,
)

APP_VERSION = "1.8.0"
GITHUB_REPO = "tvepz33/amnezia-exclusion-watcher"

VPN_APP_PRESETS: dict[str, dict[str, list[str]]] = {
    "browsers": {
        "exes": [
            "chrome.exe",
            "firefox.exe",
            "msedge.exe",
            "opera.exe",
            "brave.exe",
            "vivaldi.exe",
            "browser.exe",
        ],
        "keywords": [],
    },
    "messengers": {
        "exes": [
            "telegram.exe",
            "discord.exe",
            "whatsapp.exe",
            "viber.exe",
            "slack.exe",
        ],
        "keywords": [],
    },
    "media_ai": {
        "exes": ["spotify.exe"],
        "keywords": ["spotify", "chatgpt", "claude", "notion", "soundcloud"],
    },
}

STREAMING_BYPASS_EXES: frozenset[str] = frozenset(
    {
        "obs64.exe",
        "obs32.exe",
        "streamlabs obs.exe",
        "streamlabs desktop.exe",
        "xsplit.core.exe",
        "medal.exe",
        "action.exe",
        "bandicam.exe",
        "voicemeeter.exe",
        "voicemeeterpro.exe",
        "voicemeeter8.exe",
        "voicemeeter8x64.exe",
        "streamdeck.exe",
        "nvidia broadcast.exe",
        "nvidia share.exe",
    }
)

STREAMING_TRIGGER_EXES: frozenset[str] = frozenset(
    {
        "obs64.exe",
        "obs32.exe",
        "streamlabs obs.exe",
        "streamlabs desktop.exe",
        "xsplit.core.exe",
    }
)

DOWNLOADER_BYPASS_EXES: frozenset[str] = frozenset(
    {
        "qbittorrent.exe",
        "utorrent.exe",
        "bittorrent.exe",
        "deluge.exe",
        "transmission-qt.exe",
        "onedrive.exe",
        "yandexdisk2.exe",
        "yandexdisk.exe",
        "cloudmailru.exe",
        "disk-o.exe",
        "megasync.exe",
        "idm.exe",
        "idman.exe",
        "fdm.exe",
    }
)

_GAMING_VPN_EXES = [
    "chrome.exe",
    "firefox.exe",
    "msedge.exe",
    "opera.exe",
    "brave.exe",
    "vivaldi.exe",
    "browser.exe",
    "telegram.exe",
    "discord.exe",
    "whatsapp.exe",
    "spotify.exe",
]
_GAMING_VPN_SUBSTRINGS = [
    "\\google\\chrome\\",
    "\\telegram desktop\\",
    "\\discord\\",
    "\\mozilla firefox\\",
    "\\microsoft\\edge\\",
    "\\brave-browser\\",
    "\\opera\\",
    "\\vivaldi\\",
    "\\yandexbrowser\\",
    "\\spotify\\",
]

BUILTIN_SCENARIO_KEYS: tuple[str, ...] = ("gaming", "streaming", "classic", "work", "all_vpn")

BUILTIN_SCENARIOS: dict[str, dict[str, Any]] = {
    "gaming": {
        "title_key": "scenario_builtin_gaming",
        "desc_key": "scenario_builtin_gaming_desc",
        "bypass_mode": "games",
        "vpn_exes": list(_GAMING_VPN_EXES),
        "vpn_keywords": ["spotify"],
        "vpn_substrings": list(_GAMING_VPN_SUBSTRINGS),
    },
    "streaming": {
        "title_key": "scenario_builtin_streaming",
        "desc_key": "scenario_builtin_streaming_desc",
        "bypass_mode": "games_and_streaming",
        "vpn_exes": list(_GAMING_VPN_EXES),
        "vpn_keywords": ["spotify"],
        "vpn_substrings": list(_GAMING_VPN_SUBSTRINGS),
    },
    "classic": {
        "title_key": "scenario_builtin_classic",
        "desc_key": "scenario_builtin_classic_desc",
        "bypass_mode": "all_watch_dirs",
        "vpn_exes": ["chrome.exe", "telegram.exe", "discord.exe"],
        "vpn_keywords": [],
        "vpn_substrings": ["\\google\\chrome\\", "\\telegram desktop\\", "\\discord\\"],
    },
    "work": {
        "title_key": "scenario_builtin_work",
        "desc_key": "scenario_builtin_work_desc",
        "bypass_mode": "downloaders_only",
        "vpn_exes": [
            "chrome.exe",
            "firefox.exe",
            "msedge.exe",
            "opera.exe",
            "brave.exe",
            "vivaldi.exe",
            "browser.exe",
            "telegram.exe",
            "discord.exe",
            "whatsapp.exe",
            "slack.exe",
            "notion.exe",
            "zoom.exe",
            "teams.exe",
            "ms-teams.exe",
            "code.exe",
            "cursor.exe",
            "spotify.exe",
        ],
        "vpn_keywords": ["chatgpt", "claude", "notion", "figma", "github", "cursor", "openai"],
        "vpn_substrings": [
            "\\google\\chrome\\",
            "\\telegram desktop\\",
            "\\discord\\",
            "\\mozilla firefox\\",
            "\\microsoft\\edge\\",
            "\\brave-browser\\",
            "\\opera\\",
            "\\vivaldi\\",
            "\\yandexbrowser\\",
            "\\spotify\\",
            "\\microsoft vs code\\",
            "\\cursor\\",
        ],
    },
    "all_vpn": {
        "title_key": "scenario_builtin_all_vpn",
        "desc_key": "scenario_builtin_all_vpn_desc",
        "bypass_mode": "empty",
        "vpn_exes": None,
        "vpn_keywords": None,
        "vpn_substrings": None,
    },
}

PROFILE_CONFIG_KEYS = (
    "language",
    "theme",
    "poll_interval_seconds",
    "auto_remove_deleted",
    "restart_on_auto_remove",
    "dnd_fullscreen",
    "check_updates",
    "geo_ip_enabled",
    "reactive_watch",
    "notify_vpn_drop",
    "global_hotkey_enabled",
    "active_scenario",
    "auto_switch_streaming",
    "defer_amnezia_restart",
    "scenario_profiles",
    "watch_dirs",
    "protected_exe_names",
    "protected_keywords",
    "protected_path_substrings",
    "ping_servers",
)

PROFILE_BOOL_KEYS = frozenset(
    {
        "auto_remove_deleted",
        "restart_on_auto_remove",
        "dnd_fullscreen",
        "check_updates",
        "geo_ip_enabled",
        "reactive_watch",
        "notify_vpn_drop",
        "global_hotkey_enabled",
        "auto_switch_streaming",
        "defer_amnezia_restart",
    }
)

MAX_PROFILE_FILE_SIZE = 2 * 1024 * 1024  # 2 МБ
MAX_WATCH_DIRS = 64
MAX_PROTECTED_ITEMS = 500
MAX_PING_SERVERS = 200
MAX_SCENARIO_PROFILES = 50
MAX_EXCEPT_APPS = 5000
MAX_IGNORED_EXES = 5000
MIN_POLL_INTERVAL_SECONDS = 60
MAX_POLL_INTERVAL_SECONDS = 86400
_SUPPORTED_PROFILE_LANGUAGES = frozenset({"ru", "en"})
_SUPPORTED_PROFILE_THEMES = frozenset({"amnezia", "cyber", "fluent"})
_WIN_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)

_SYSTEM_WINDOW_EXES = {
    "explorer.exe",
    "applicationframehost.exe",
    "textinputhost.exe",
    "shellexperiencehost.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "systemsettings.exe",
    "lockapp.exe",
    "amneziaexclusionwatcher.exe",
}

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TH32CS_SNAPPROCESS = 0x00000002

_ADAPTER_NOISE_SUBSTRINGS = (
    "wfp",
    "qos",
    "filter",
    "miniport",
    "hyper-v",
    "vethernet",
    "vswitch",
    "virtualbox",
    "vmware",
    "bluetooth",
)
_AMNEZIA_STRICT_KEYWORDS = ("amnezia", "amn", "awg")
_FOREIGN_VPN_KEYWORDS = (
    "happ",
    "hiddify",
    "nekoray",
    "nekobox",
    "v2ray",
    "sing-box",
    "singbox",
    "clash",
    "mihomo",
    "flclash",
    "throne",
    "xray",
    "outline",
    "mullvad",
    "proton",
    "nordlynx",
    "tailscale",
    "zerotier",
    "radmin",
    "hamachi",
    "cloudflare",
    "warp",
)
_GENERIC_TUNNEL_KEYWORDS = ("wintun", "wireguard", "openvpn", "tap-windows", "tun", "vpn")


@dataclass(frozen=True)
class RunningApp:
    """Запущенное приложение с видимым окном."""

    pid: int
    name: str
    exe_path: str
    window_title: str


@dataclass(frozen=True)
class AmneziaStatus:
    """Текущее состояние клиента, сервиса и VPN-туннеля AmneziaVPN."""

    ui_running: bool
    service_running: bool
    tunnel_active: bool
    tunnel_name: str
    other_vpn_active: bool = False
    other_vpn_name: str = ""


@dataclass(frozen=True)
class UpdateInfo:
    """Результат проверки последнего релиза на GitHub."""

    current_version: str
    latest_version: str
    is_newer: bool
    release_url: str
    download_url: str
    notes: str
    signature_url: str = ""


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


class _MIB_IF_ROW2(ctypes.Structure):
    # Точная раскладка Windows MIB_IF_ROW2 (1352 байта на x64)
    _fields_ = [
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", wintypes.DWORD),
        ("InterfaceGuid", ctypes.c_byte * 16),
        ("Alias", ctypes.c_wchar * 257),
        ("Description", ctypes.c_wchar * 257),
        ("PhysicalAddressLength", wintypes.DWORD),
        ("PhysicalAddress", ctypes.c_ubyte * 32),
        ("PermanentPhysicalAddress", ctypes.c_ubyte * 32),
        ("Mtu", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TunnelType", wintypes.DWORD),
        ("MediaType", wintypes.DWORD),
        ("PhysicalMediumType", wintypes.DWORD),
        ("AccessType", wintypes.DWORD),
        ("DirectionType", wintypes.DWORD),
        ("InterfaceAndOperStatusFlags", wintypes.DWORD),
        ("OperStatus", wintypes.DWORD),
        ("AdminStatus", wintypes.DWORD),
        ("MediaConnectState", wintypes.DWORD),
        ("NetworkGuid", ctypes.c_byte * 16),
        ("ConnectionType", wintypes.DWORD),
        ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64),
        ("InOctets", ctypes.c_uint64),
        ("InUcastPkts", ctypes.c_uint64),
        ("InNUcastPkts", ctypes.c_uint64),
        ("InDiscards", ctypes.c_uint64),
        ("InErrors", ctypes.c_uint64),
        ("InUnknownProtos", ctypes.c_uint64),
        ("InUcastOctets", ctypes.c_uint64),
        ("InMulticastOctets", ctypes.c_uint64),
        ("InBroadcastOctets", ctypes.c_uint64),
        ("OutOctets", ctypes.c_uint64),
        ("OutUcastPkts", ctypes.c_uint64),
        ("OutNUcastPkts", ctypes.c_uint64),
        ("OutDiscards", ctypes.c_uint64),
        ("OutErrors", ctypes.c_uint64),
        ("OutUcastOctets", ctypes.c_uint64),
        ("OutMulticastOctets", ctypes.c_uint64),
        ("OutBroadcastOctets", ctypes.c_uint64),
        ("OutQLen", ctypes.c_uint64),
    ]


def is_fullscreen_app_active() -> bool:
    """Определить через Windows Shell API, активно ли сейчас полноэкранное окно (игра/презентация)."""
    try:
        state = ctypes.c_int(0)
        hr = ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(state))
        if hr != 0:
            return False
        # QUNS_BUSY (2), QUNS_RUNNING_D3D_FULL_SCREEN (3), QUNS_PRESENTATION_MODE (4)
        return state.value in (2, 3, 4)
    except Exception:
        return False


def _query_process_exe_path(pid: int) -> str | None:
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        buf_len = wintypes.DWORD(1024)
        buf = ctypes.create_unicode_buffer(buf_len.value)
        ok = kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len))
        if ok and buf.value:
            return os.path.normpath(buf.value).replace("/", "\\")
        return None
    finally:
        kernel32.CloseHandle(handle)


def list_running_apps() -> list[RunningApp]:
    """Вернуть список уникальных запущенных приложений с видимыми окнами."""
    user32 = ctypes.windll.user32
    seen_paths: dict[str, RunningApp] = {}

    EnumWindowsProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _callback(hwnd: int, _lparam: int) -> bool:
        try:
            if not user32.IsWindowVisible(hwnd):
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            if length <= 0:
                return True
            title_buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, title_buf, length + 1)
            title = title_buf.value.strip()
            if not title:
                return True

            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if not pid.value:
                return True

            exe_path = _query_process_exe_path(int(pid.value))
            if not exe_path or not os.path.isfile(exe_path):
                return True

            exe_name = os.path.basename(exe_path)
            if exe_name.lower() in _SYSTEM_WINDOW_EXES:
                return True

            key = exe_path.lower()
            if key not in seen_paths:
                seen_paths[key] = RunningApp(
                    pid=int(pid.value),
                    name=exe_name,
                    exe_path=exe_path,
                    window_title=title,
                )
        except Exception:
            pass
        return True

    try:
        user32.EnumWindows(EnumWindowsProc(_callback), 0)
    except Exception:
        return []

    apps = list(seen_paths.values())
    apps.sort(key=lambda a: (a.name.lower(), a.window_title.lower()))
    return apps


def _list_running_exe_names() -> set[str]:
    """Быстро получить имена запущенных .exe процессов в нижнем регистре через Toolhelp32."""
    kernel32 = ctypes.windll.kernel32
    snap = kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    invalid = wintypes.HANDLE(-1).value
    if not snap or snap == invalid:
        return set()

    names: set[str] = set()
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            if entry.szExeFile:
                names.add(str(entry.szExeFile).lower())
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    except Exception:
        pass
    finally:
        kernel32.CloseHandle(snap)
    return names


def _list_active_adapters() -> list[tuple[str, str, int]]:
    """Получить список активных (Up, не Loopback) сетевых адаптеров (alias, desc, if_type)."""
    iphlpapi = ctypes.windll.iphlpapi
    tbl_ptr = ctypes.c_void_p()
    try:
        res = iphlpapi.GetIfTable2(ctypes.byref(tbl_ptr))
    except Exception:
        return []
    if res != 0 or not tbl_ptr.value:
        return []

    row_size = ctypes.sizeof(_MIB_IF_ROW2)
    adapters: list[tuple[str, str, int]] = []
    try:
        num_entries = ctypes.c_ulong.from_address(tbl_ptr.value).value
        base = tbl_ptr.value + 8
        for idx in range(num_entries):
            row = _MIB_IF_ROW2.from_address(base + idx * row_size)
            if row.OperStatus != 1 or row.Type == 24:  # только активные (Up) и не Loopback
                continue
            alias = (row.Alias or "").strip()
            desc = (row.Description or "").strip()
            adapters.append((alias, desc, int(row.Type)))
    except Exception:
        return []
    finally:
        try:
            iphlpapi.FreeMibTable(tbl_ptr)
        except Exception:
            pass
    return adapters


def classify_vpn_adapters(
    adapters: list[tuple[str, str, int]],
    ui_running: bool,
    service_running: bool,
) -> tuple[str | None, str | None]:
    """Разделить активные туннели на (туннель_AmneziaVPN, туннель_другого_VPN)."""
    amnezia_matches: list[str] = []
    foreign_matches: list[str] = []
    generic_matches: list[str] = []

    for alias, desc, if_type in adapters:
        combined = f"{alias} {desc}".lower()
        if any(noise in combined for noise in _ADAPTER_NOISE_SUBSTRINGS):
            continue
        label = alias or desc or f"IF-{if_type}"
        if any(kw in combined for kw in _AMNEZIA_STRICT_KEYWORDS):
            amnezia_matches.append(label)
        elif any(kw in combined for kw in _FOREIGN_VPN_KEYWORDS):
            foreign_matches.append(label)
        elif if_type in (53, 131) or any(kw in combined for kw in _GENERIC_TUNNEL_KEYWORDS):
            generic_matches.append(label)

    amnezia_tunnel: str | None = None
    if amnezia_matches and (ui_running or service_running):
        amnezia_tunnel = amnezia_matches[0]
    elif ui_running and generic_matches:
        amnezia_tunnel = generic_matches[0]

    other_vpn: str | None = None
    if foreign_matches:
        other_vpn = foreign_matches[0]
    elif not ui_running and amnezia_tunnel is None and generic_matches:
        other_vpn = generic_matches[0]

    return amnezia_tunnel, other_vpn


def get_amnezia_status() -> AmneziaStatus:
    """Получить статус AmneziaVPN (клиент, служба, активный туннель) без ложного срабатывания на другие VPN."""
    exes = _list_running_exe_names()
    ui_running = "amneziavpn.exe" in exes
    service_running = "amneziavpn-service.exe" in exes
    amnezia_tunnel, other_vpn = classify_vpn_adapters(
        _list_active_adapters(), ui_running, service_running
    )
    return AmneziaStatus(
        ui_running=ui_running,
        service_running=service_running,
        tunnel_active=amnezia_tunnel is not None,
        tunnel_name=amnezia_tunnel or "",
        other_vpn_active=other_vpn is not None,
        other_vpn_name=other_vpn or "",
    )


def parse_semver(version: str) -> tuple[int, ...]:
    """Разобрать строку версии ('v1.5.0' -> (1, 5, 0))."""
    cleaned = version.strip().lstrip("vV")
    nums = [int(part) for part in re.findall(r"\d+", cleaned)]
    return tuple(nums) if nums else (0,)


def is_version_newer(latest: str, current: str) -> bool:
    """Вернуть True, если версия latest строго новее current."""
    a = parse_semver(latest)
    b = parse_semver(current)
    max_len = max(len(a), len(b))
    a_pad = a + (0,) * (max_len - len(a))
    b_pad = b + (0,) * (max_len - len(b))
    return a_pad > b_pad


def check_github_update(
    current_version: str = APP_VERSION,
    repo: str = GITHUB_REPO,
    timeout_s: float = 5.0,
) -> UpdateInfo | None:
    """Проверить последний релиз репозитория на GitHub Releases API с проверкой доменов."""
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": f"AmneziaExclusionWatcher/{current_version}",
    }
    try:
        with open_trusted_https(url, headers=headers, timeout_s=timeout_s) as resp:
            raw = resp.read(MAX_API_RESPONSE_SIZE + 1)
        if len(raw) > MAX_API_RESPONSE_SIZE:
            return None
        data = json.loads(raw.decode("utf-8", errors="ignore"))
    except Exception:
        return None

    if not isinstance(data, dict):
        return None
    tag_name = str(data.get("tag_name", "")).strip()
    release_url = str(data.get("html_url", "")).strip()
    if not tag_name or not is_trusted_github_url(release_url, required_repo=repo):
        return None

    download_url = ""
    signature_url = ""
    exe_asset_name = ""
    assets = data.get("assets", [])
    if isinstance(assets, list):
        sig_by_name: dict[str, str] = {}
        for asset in assets:
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name", "")).strip()
            low = name.lower()
            dl = str(asset.get("browser_download_url", "")).strip()
            if not dl or not is_trusted_github_url(dl, required_repo=repo):
                continue
            if low.endswith(".exe") and not download_url:
                download_url = dl
                exe_asset_name = low
            elif low.endswith(".sig"):
                sig_by_name[low] = dl

        if exe_asset_name and f"{exe_asset_name}.sig" in sig_by_name:
            signature_url = sig_by_name[f"{exe_asset_name}.sig"]
        elif sig_by_name:
            signature_url = next(iter(sig_by_name.values()))

    if not download_url:
        download_url = release_url

    latest_clean = tag_name.lstrip("vV")
    return UpdateInfo(
        current_version=current_version.lstrip("vV"),
        latest_version=latest_clean,
        is_newer=is_version_newer(latest_clean, current_version),
        release_url=release_url,
        download_url=download_url,
        notes=str(data.get("body", "")).strip(),
        signature_url=signature_url,
    )


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_windows_abs_path(
    raw: Any,
    *,
    field_name: str,
    require_exe: bool = False,
) -> str:
    if not isinstance(raw, str):
        raise ValueError(f"Поле '{field_name}' должно содержать строковый путь")
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > 260 or _has_control_chars(cleaned):
        raise ValueError(f"Некорректный путь в '{field_name}'")
    if cleaned.startswith("\\\\") or cleaned.startswith("//"):
        raise ValueError(f"Сетевые UNC-пути запрещены в '{field_name}'")
    if not _WIN_DRIVE_PATH_RE.match(cleaned):
        raise ValueError(f"Путь в '{field_name}' должен быть абсолютным с буквой диска")
    parts = re.split(r"[\\/]+", cleaned)
    if ".." in parts:
        raise ValueError(f"Обнаружен недопустимый переход '..' в '{field_name}'")
    norm = os.path.normpath(cleaned).replace("/", "\\")
    if require_exe and not norm.lower().endswith(".exe"):
        raise ValueError(f"Ожидался путь к .exe файлу в '{field_name}'")
    return norm


def _validate_exe_name(raw: Any, *, field_name: str) -> str:
    if not isinstance(raw, str):
        raise ValueError(f"Поле '{field_name}' должно содержать строковые имена .exe")
    cleaned = raw.strip().lower()
    if (
        len(cleaned) < 5
        or len(cleaned) > 128
        or _has_control_chars(cleaned)
        or "\\" in cleaned
        or "/" in cleaned
        or ".." in cleaned
        or not cleaned.endswith(".exe")
    ):
        raise ValueError(f"Некорректное имя .exe в '{field_name}': {raw!r}")
    return cleaned


def _validate_ping_server_entry(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise ValueError("Элемент 'ping_servers' должен быть объектом")
    raw_host = item.get("host")
    if not isinstance(raw_host, str):
        raise ValueError("В 'ping_servers' поле 'host' должно быть строкой")
    host = raw_host.strip()
    if not host or len(host) > 253 or _has_control_chars(host) or any(ch.isspace() for ch in host):
        raise ValueError(f"Некорректный адрес сервера в 'ping_servers': {raw_host!r}")
    if "://" in host or "/" in host or "\\" in host:
        raise ValueError(f"Адрес сервера в 'ping_servers' не должен содержать схему/путь: {host!r}")

    # Проверка IP или hostname + защита от SSRF на локальные/служебные адреса
    try:
        ip_obj = ipaddress.ip_address(host)
        if (
            ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_unspecified
            or ip_obj.is_multicast
        ):
            raise ValueError(f"Запрещённый локальный/служебный IP в 'ping_servers': {host}")
    except ValueError as exc:
        if "Запрещённый" in str(exc):
            raise
        low_host = host.lower().rstrip(".")
        if low_host in ("localhost", "ip6-localhost") or low_host.endswith((".localhost", ".local")):
            raise ValueError(f"Запрещённый локальный хост в 'ping_servers': {host}")
        if not _HOSTNAME_RE.match(low_host):
            raise ValueError(f"Некорректное имя хоста в 'ping_servers': {host}")

    raw_name = item.get("name", host)
    if not isinstance(raw_name, str) or _has_control_chars(raw_name) or len(raw_name.strip()) > 100:
        raise ValueError("Некорректное имя сервера в 'ping_servers'")
    name = raw_name.strip() or host

    out: dict[str, Any] = {"name": name, "host": host}
    raw_port = item.get("port")
    if raw_port is not None and raw_port != "":
        if isinstance(raw_port, bool) or not isinstance(raw_port, int) or not (1 <= raw_port <= 65535):
            raise ValueError(f"Некорректный порт в 'ping_servers': {raw_port!r}")
        out["port"] = raw_port
    return out


def _validate_except_app_entry(item: Any, *, field_name: str = "except_apps") -> dict[str, str]:
    if not isinstance(item, dict):
        raise ValueError(f"Элемент '{field_name}' должен быть объектом")
    raw_path = item.get("appPath")
    norm_path = _validate_windows_abs_path(raw_path, field_name=f"{field_name}.appPath", require_exe=True)
    qt_path = norm_path.replace("\\", "/")

    raw_name = item.get("appName", "")
    if not isinstance(raw_name, str) or _has_control_chars(raw_name) or len(raw_name.strip()) > 128:
        raise ValueError(f"Некорректное поле 'appName' в '{field_name}'")
    app_name = raw_name.strip() or os.path.basename(norm_path)

    raw_pkg = item.get("packageName", "")
    if not isinstance(raw_pkg, str) or _has_control_chars(raw_pkg) or len(raw_pkg) > 200:
        raise ValueError(f"Некорректное поле 'packageName' в '{field_name}'")

    return {"appName": app_name, "appPath": qt_path, "packageName": raw_pkg}


def _atomic_write_json(target: Path, payload: Any) -> None:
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


def export_profile(
    path: str | Path,
    cfg: dict[str, Any],
    except_apps: list[dict],
    ignored_exes: list[str],
) -> None:
    """Атомарно экспортировать настройки, список обхода и игнорируемые приложения в JSON-профиль."""
    cfg_subset = {key: cfg[key] for key in PROFILE_CONFIG_KEYS if key in cfg}
    payload = {
        "schema_version": 1,
        "app_version": APP_VERSION,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "config": cfg_subset,
        "except_apps": list(except_apps),
        "ignored_exes": list(ignored_exes),
    }
    _atomic_write_json(Path(path), payload)


def import_profile(path: str | Path) -> dict[str, Any]:
    """Прочитать и строго провалидировать JSON-профиль настроек (с защитой от DoS и инъекций)."""
    src = Path(path)
    if not src.is_file():
        raise ValueError("Файл профиля не найден")
    size = src.stat().st_size
    if size == 0 or size > MAX_PROFILE_FILE_SIZE:
        raise ValueError(
            f"Размер файла профиля ({size} байт) превышает допустимый предел ({MAX_PROFILE_FILE_SIZE} байт)"
        )

    try:
        raw = json.loads(src.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Повреждённый JSON-файл профиля: {exc}") from exc

    if not isinstance(raw, dict) or not isinstance(raw.get("config"), dict):
        raise ValueError("Некорректный формат файла профиля: отсутствует секция 'config'")

    schema_ver = raw.get("schema_version", 1)
    if isinstance(schema_ver, bool) or not isinstance(schema_ver, int) or schema_ver < 1 or schema_ver > 1:
        raise ValueError(f"Неподдерживаемая версия схемы профиля: {schema_ver!r}")

    cfg_in = raw["config"]
    cfg_out: dict[str, Any] = {}

    if "language" in cfg_in:
        lang = cfg_in["language"]
        if not isinstance(lang, str) or lang.strip().lower() not in _SUPPORTED_PROFILE_LANGUAGES:
            raise ValueError(f"Недопустимое значение 'language': {lang!r}")
        cfg_out["language"] = lang.strip().lower()

    if "theme" in cfg_in:
        theme = cfg_in["theme"]
        if not isinstance(theme, str) or theme.strip().lower() not in _SUPPORTED_PROFILE_THEMES:
            raise ValueError(f"Недопустимое значение 'theme': {theme!r}")
        cfg_out["theme"] = theme.strip().lower()

    if "poll_interval_seconds" in cfg_in:
        interval = cfg_in["poll_interval_seconds"]
        if (
            isinstance(interval, bool)
            or not isinstance(interval, int)
            or not (MIN_POLL_INTERVAL_SECONDS <= interval <= MAX_POLL_INTERVAL_SECONDS)
        ):
            raise ValueError(
                f"Значение 'poll_interval_seconds' должно быть от {MIN_POLL_INTERVAL_SECONDS} "
                f"до {MAX_POLL_INTERVAL_SECONDS}"
            )
        cfg_out["poll_interval_seconds"] = interval

    for bkey in PROFILE_BOOL_KEYS:
        if bkey in cfg_in:
            bval = cfg_in[bkey]
            if not isinstance(bval, bool):
                raise ValueError(f"Параметр '{bkey}' должен иметь булево значение")
            cfg_out[bkey] = bval

    if "active_scenario" in cfg_in:
        sc_val = cfg_in["active_scenario"]
        if not isinstance(sc_val, str) or len(sc_val.strip()) > 128 or _has_control_chars(sc_val):
            raise ValueError("Некорректное значение 'active_scenario'")
        cfg_out["active_scenario"] = sc_val.strip()

    if "watch_dirs" in cfg_in:
        raw_dirs = cfg_in["watch_dirs"]
        if not isinstance(raw_dirs, list) or len(raw_dirs) > MAX_WATCH_DIRS:
            raise ValueError(f"Поле 'watch_dirs' должно быть списком до {MAX_WATCH_DIRS} каталогов")
        cfg_out["watch_dirs"] = [
            _validate_windows_abs_path(d, field_name="watch_dirs", require_exe=False)
            for d in raw_dirs
        ]

    if "protected_exe_names" in cfg_in:
        raw_exes = cfg_in["protected_exe_names"]
        if not isinstance(raw_exes, list) or len(raw_exes) > MAX_PROTECTED_ITEMS:
            raise ValueError(f"Поле 'protected_exe_names' должно быть списком до {MAX_PROTECTED_ITEMS} записей")
        cfg_out["protected_exe_names"] = [
            _validate_exe_name(e, field_name="protected_exe_names") for e in raw_exes
        ]

    if "protected_keywords" in cfg_in:
        raw_kws = cfg_in["protected_keywords"]
        if not isinstance(raw_kws, list) or len(raw_kws) > MAX_PROTECTED_ITEMS:
            raise ValueError(f"Поле 'protected_keywords' должно быть списком до {MAX_PROTECTED_ITEMS} записей")
        clean_kws: list[str] = []
        for kw in raw_kws:
            if not isinstance(kw, str) or _has_control_chars(kw) or not (2 <= len(kw.strip()) <= 100):
                raise ValueError(f"Некорректное ключевое слово в 'protected_keywords': {kw!r}")
            clean_kws.append(kw.strip().lower())
        cfg_out["protected_keywords"] = clean_kws

    if "protected_path_substrings" in cfg_in:
        raw_subs = cfg_in["protected_path_substrings"]
        if not isinstance(raw_subs, list) or len(raw_subs) > MAX_PROTECTED_ITEMS:
            raise ValueError(
                f"Поле 'protected_path_substrings' должно быть списком до {MAX_PROTECTED_ITEMS} записей"
            )
        clean_subs: list[str] = []
        for sub in raw_subs:
            if not isinstance(sub, str) or _has_control_chars(sub) or not (2 <= len(sub.strip()) <= 260):
                raise ValueError(f"Некорректная подстрока пути в 'protected_path_substrings': {sub!r}")
            clean_subs.append(sub.strip().lower().replace("/", "\\"))
        cfg_out["protected_path_substrings"] = clean_subs

    if "ping_servers" in cfg_in:
        raw_srvs = cfg_in["ping_servers"]
        if not isinstance(raw_srvs, list) or len(raw_srvs) > MAX_PING_SERVERS:
            raise ValueError(f"Поле 'ping_servers' должно быть списком до {MAX_PING_SERVERS} серверов")
        cfg_out["ping_servers"] = [_validate_ping_server_entry(s) for s in raw_srvs]

    if "scenario_profiles" in cfg_in:
        raw_profs = cfg_in["scenario_profiles"]
        if not isinstance(raw_profs, dict) or len(raw_profs) > MAX_SCENARIO_PROFILES:
            raise ValueError(
                f"Поле 'scenario_profiles' должно быть объектом до {MAX_SCENARIO_PROFILES} профилей"
            )
        clean_profs: dict[str, Any] = {}
        for pname, pval in raw_profs.items():
            if not isinstance(pname, str) or not (1 <= len(pname.strip()) <= 100) or _has_control_chars(pname):
                raise ValueError(f"Некорректное имя сценария в 'scenario_profiles': {pname!r}")
            key_name = pname.strip()
            if isinstance(pval, list):
                if len(pval) > MAX_EXCEPT_APPS:
                    raise ValueError(f"Слишком много записей в сценарии '{key_name}'")
                clean_profs[key_name] = [
                    _validate_except_app_entry(it, field_name=f"scenario_profiles.{key_name}")
                    for it in pval
                ]
            elif isinstance(pval, dict):
                sc_apps_raw = pval.get("except_apps", [])
                if not isinstance(sc_apps_raw, list) or len(sc_apps_raw) > MAX_EXCEPT_APPS:
                    raise ValueError(f"Некорректный список 'except_apps' в сценарии '{key_name}'")
                sc_entry: dict[str, Any] = {
                    "except_apps": [
                        _validate_except_app_entry(it, field_name=f"scenario_profiles.{key_name}")
                        for it in sc_apps_raw
                    ]
                }
                if "protected_exe_names" in pval:
                    sc_exes = pval["protected_exe_names"]
                    if not isinstance(sc_exes, list) or len(sc_exes) > MAX_PROTECTED_ITEMS:
                        raise ValueError(f"Некорректный 'protected_exe_names' в сценарии '{key_name}'")
                    sc_entry["protected_exe_names"] = [
                        _validate_exe_name(e, field_name=f"scenario_profiles.{key_name}.protected_exe_names")
                        for e in sc_exes
                    ]
                if "protected_keywords" in pval:
                    sc_kws = pval["protected_keywords"]
                    if not isinstance(sc_kws, list) or len(sc_kws) > MAX_PROTECTED_ITEMS:
                        raise ValueError(f"Некорректный 'protected_keywords' в сценарии '{key_name}'")
                    for kw in sc_kws:
                        if not isinstance(kw, str) or _has_control_chars(kw) or not (2 <= len(kw.strip()) <= 100):
                            raise ValueError(f"Некорректный 'protected_keywords' в сценарии '{key_name}'")
                    sc_entry["protected_keywords"] = [kw.strip().lower() for kw in sc_kws]
                if "protected_path_substrings" in pval:
                    sc_subs = pval["protected_path_substrings"]
                    if not isinstance(sc_subs, list) or len(sc_subs) > MAX_PROTECTED_ITEMS:
                        raise ValueError(f"Некорректный 'protected_path_substrings' в сценарии '{key_name}'")
                    for sub in sc_subs:
                        if not isinstance(sub, str) or _has_control_chars(sub) or not (2 <= len(sub.strip()) <= 260):
                            raise ValueError(f"Некорректный 'protected_path_substrings' в сценарии '{key_name}'")
                    sc_entry["protected_path_substrings"] = [
                        sub.strip().lower().replace("/", "\\") for sub in sc_subs
                    ]
                clean_profs[key_name] = sc_entry
            else:
                raise ValueError(f"Некорректный формат сценария '{key_name}'")
        cfg_out["scenario_profiles"] = clean_profs

    except_raw = raw.get("except_apps", [])
    if not isinstance(except_raw, list) or len(except_raw) > MAX_EXCEPT_APPS:
        raise ValueError(f"Некорректный формат секции 'except_apps' (до {MAX_EXCEPT_APPS} записей)")
    except_out = [_validate_except_app_entry(item) for item in except_raw]

    ignored_raw = raw.get("ignored_exes", [])
    if not isinstance(ignored_raw, list) or len(ignored_raw) > MAX_IGNORED_EXES:
        raise ValueError(f"Некорректный формат секции 'ignored_exes' (до {MAX_IGNORED_EXES} записей)")
    ignored_out = [
        _validate_windows_abs_path(p, field_name="ignored_exes", require_exe=True)
        for p in ignored_raw
    ]

    return {
        "config": cfg_out,
        "except_apps": except_out,
        "ignored_exes": ignored_out,
    }


@dataclass(frozen=True)
class NetworkDiagnostics:
    """Сводка сетевой диагностики и статуса split-tunneling."""

    ip: str
    location: str
    dns_servers: list[str]
    amnezia_status: AmneziaStatus
    split_tunnel_ok: bool
    split_tunnel_enabled: str
    route_mode: int | None


@dataclass(frozen=True)
class ActivityEvent:
    """Событие журнала активности утилиты."""

    timestamp: str
    kind: str
    summary: str
    count: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "timestamp": self.timestamp,
            "kind": self.kind,
            "summary": self.summary,
            "count": self.count,
        }

    @classmethod
    def from_dict(cls, data: dict) -> ActivityEvent | None:
        if not isinstance(data, dict):
            return None
        ts = str(data.get("timestamp", "")).strip()
        kind = str(data.get("kind", "")).strip()
        summary = str(data.get("summary", "")).strip()
        if not ts or not kind:
            return None
        try:
            count = int(data.get("count", 0))
        except (TypeError, ValueError):
            count = 0
        return cls(timestamp=ts, kind=kind, summary=summary, count=count)


class ActivityLog:
    """Потокобезопасный кольцевой журнал событий, сохраняемый в events.json."""

    def __init__(self, path: str | Path, max_events: int = 200) -> None:
        self.path = Path(path)
        self.max_events = max(1, int(max_events))
        self._lock = threading.Lock()
        self._events: list[ActivityEvent] = self._load_initial()

    def _load_initial(self) -> list[ActivityEvent]:
        if not self.path.is_file():
            return []
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            return []
        if not isinstance(raw, list):
            return []
        parsed: list[ActivityEvent] = []
        for item in raw:
            ev = ActivityEvent.from_dict(item)
            if ev is not None:
                parsed.append(ev)
        return parsed[: self.max_events]

    def _save_locked(self) -> None:
        payload = [ev.to_dict() for ev in self._events[: self.max_events]]
        _atomic_write_json(self.path, payload)

    def record(self, kind: str, summary: str, count: int = 0) -> ActivityEvent:
        """Записать новое событие в начало журнала."""
        ev = ActivityEvent(
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            kind=str(kind),
            summary=str(summary),
            count=int(count),
        )
        with self._lock:
            self._events.insert(0, ev)
            del self._events[self.max_events :]
            self._save_locked()
        return ev

    def list_events(self) -> list[ActivityEvent]:
        with self._lock:
            return list(self._events)

    def clear(self) -> None:
        with self._lock:
            self._events.clear()
            self._save_locked()


def download_verified_update_exe(
    download_url: str,
    dest_path: str | Path,
    *,
    signature_url: str | None = None,
    signature_bytes: bytes | None = None,
    public_key_hex: str = RELEASE_ED25519_PUBLIC_KEY_HEX,
    on_progress: Callable[[int, int], None] | None = None,
    timeout_s: float = 60.0,
    require_signature: bool = True,
) -> tuple[Path, str]:
    """Скачать новый .exe релиз с проверкой домена, размера, PE-заголовка и подписи Ed25519."""
    return download_and_verify_update(
        download_url,
        dest_path,
        signature_url=signature_url,
        signature_bytes=signature_bytes,
        public_key_hex=public_key_hex,
        user_agent=f"AmneziaExclusionWatcher/{APP_VERSION}",
        on_progress=on_progress,
        timeout_s=timeout_s,
        require_signature=require_signature,
    )


def download_update_exe(
    download_url: str,
    dest_path: str | Path,
    on_progress: Callable[[int, int], None] | None = None,
    timeout_s: float = 60.0,
    *,
    signature_url: str | None = None,
    signature_bytes: bytes | None = None,
    public_key_hex: str = RELEASE_ED25519_PUBLIC_KEY_HEX,
    require_signature: bool = True,
) -> Path:
    """Скачать новый .exe релиз, проверить подпись Ed25519 и целостность, вернуть путь."""
    path, _ = download_verified_update_exe(
        download_url,
        dest_path,
        signature_url=signature_url,
        signature_bytes=signature_bytes,
        public_key_hex=public_key_hex,
        on_progress=on_progress,
        timeout_s=timeout_s,
        require_signature=require_signature,
    )
    return path


def launch_self_update_script(
    new_exe: str | Path,
    current_exe: str | Path,
    pid: int,
    expected_sha256: str | None = None,
) -> Path:
    """Безопасно запустить верифицированный новый EXE в режиме --apply-update без CMD-скрипта."""
    return launch_self_update_helper(
        new_exe,
        current_exe,
        pid,
        expected_sha256=expected_sha256,
    )


def get_active_dns_servers() -> list[str]:
    """Прочитать настроенные DNS-серверы из интерфейсов Tcpip в реестре Windows."""
    reg_root = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    servers: list[str] = []
    seen: set[str] = set()
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_root, 0, winreg.KEY_READ) as root_key:
            idx = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(root_key, idx)
                except OSError:
                    break
                idx += 1
                try:
                    with winreg.OpenKey(root_key, sub_name, 0, winreg.KEY_READ) as iface_key:
                        for val_name in ("NameServer", "DhcpNameServer"):
                            try:
                                raw, _ = winreg.QueryValueEx(iface_key, val_name)
                            except OSError:
                                continue
                            if not isinstance(raw, str):
                                continue
                            for token in re.split(r"[\s,;]+", raw.strip()):
                                addr = token.strip()
                                if not addr or addr == "0.0.0.0":  # nosec B104 - DNS filter, not bind
                                    continue
                                if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", addr) or ":" in addr:
                                    low = addr.lower()
                                    if low not in seen:
                                        seen.add(low)
                                        servers.append(addr)
                except OSError:
                    continue
    except OSError:
        return []
    return servers


def resolve_shortcut_lnk(lnk_path: str | Path) -> str | None:
    """Безопасно извлечь путь к целевому .exe из Windows-ярлыка (.lnk) без интерполяции в команду."""
    raw_str = str(lnk_path).strip()
    if not raw_str or _has_control_chars(raw_str):
        return None
    src = Path(raw_str)
    if not src.is_file() or src.suffix.lower() != ".lnk":
        return None
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    ps_exe = os.path.join(sys_root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    if not os.path.isfile(ps_exe):
        return None
    # Путь передаётся исключительно через переменную окружения (без интерполяции в скрипт)
    ps_cmd = (
        "$sh = New-Object -ComObject WScript.Shell; "
        "$sc = $sh.CreateShortcut($env:AMNEZIA_LNK_PATH); "
        "[Console]::Out.Write($sc.TargetPath)"
    )
    env = os.environ.copy()
    env["AMNEZIA_LNK_PATH"] = str(src.resolve())
    try:
        res = subprocess.run(
            [ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            env=env,
            creationflags=subprocess.CREATE_NO_WINDOW,
            timeout=5,
            check=False,
        )
    except Exception:
        return None
    target = res.stdout.strip()
    if target and target.lower().endswith(".exe") and os.path.isfile(target):
        return os.path.normpath(target).replace("/", "\\")
    return None


def extract_exe_paths_from_drop(paths: list[str]) -> list[str]:
    """Преобразовать список перетащенных файлов (.exe / .lnk) в уникальные пути .exe."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in paths:
        item = raw.strip().strip('"')
        if not item:
            continue
        low = item.lower()
        exe_path: str | None = None
        if low.endswith(".lnk"):
            exe_path = resolve_shortcut_lnk(item)
        elif low.endswith(".exe") and os.path.isfile(item):
            exe_path = os.path.normpath(item).replace("/", "\\")
        if exe_path:
            key = exe_path.lower()
            if key not in seen:
                seen.add(key)
                out.append(exe_path)
    return out


class Win32DropTarget:
    """Поддержка нативного Win32 Drag-and-Drop (WM_DROPFILES) для окна tkinter/CTk."""

    _GWLP_WNDPROC = -4
    _WM_DROPFILES = 0x0233

    def __init__(self, tk_win: Any, on_drop: Callable[[list[str]], None]) -> None:
        self._tk_win = tk_win
        self._on_drop = on_drop
        self._hwnd = 0
        self._orig_proc: Any = None
        self._wndproc_ref: Any = None
        self._attached = False
        self._attach()

    def _attach(self) -> None:
        try:
            self._tk_win.update_idletasks()
            u32 = ctypes.windll.user32
            s32 = ctypes.windll.shell32

            LRESULT = ctypes.c_ssize_t
            WPARAM = ctypes.c_size_t
            LPARAM = ctypes.c_ssize_t
            WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, WPARAM, LPARAM)

            u32.SetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
            u32.SetWindowLongPtrW.restype = ctypes.c_void_p
            u32.CallWindowProcW.argtypes = [
                ctypes.c_void_p,
                wintypes.HWND,
                wintypes.UINT,
                WPARAM,
                LPARAM,
            ]
            u32.CallWindowProcW.restype = LRESULT
            s32.DragAcceptFiles.argtypes = [wintypes.HWND, wintypes.BOOL]
            s32.DragQueryFileW.argtypes = [
                ctypes.c_void_p,
                wintypes.UINT,
                wintypes.LPWSTR,
                wintypes.UINT,
            ]
            s32.DragQueryFileW.restype = wintypes.UINT
            s32.DragFinish.argtypes = [ctypes.c_void_p]

            hwnd = u32.GetParent(self._tk_win.winfo_id()) or self._tk_win.winfo_id()
            if not hwnd:
                return

            def _wndproc(h: int, msg: int, wp: int, lp: int) -> int:
                if msg == self._WM_DROPFILES:
                    hdrop = ctypes.c_void_p(wp)
                    dropped: list[str] = []
                    try:
                        count = s32.DragQueryFileW(hdrop, 0xFFFFFFFF, None, 0)
                        for idx in range(count):
                            length = s32.DragQueryFileW(hdrop, idx, None, 0)
                            buf = ctypes.create_unicode_buffer(length + 1)
                            s32.DragQueryFileW(hdrop, idx, buf, length + 1)
                            if buf.value:
                                dropped.append(buf.value)
                    finally:
                        s32.DragFinish(hdrop)
                    if dropped:
                        try:
                            self._tk_win.after(0, lambda p=dropped: self._on_drop(p))
                        except Exception:
                            pass
                    return 0
                return u32.CallWindowProcW(self._orig_proc, h, msg, wp, lp)

            self._wndproc_ref = WNDPROC(_wndproc)
            orig = u32.SetWindowLongPtrW(
                hwnd, self._GWLP_WNDPROC, ctypes.cast(self._wndproc_ref, ctypes.c_void_p)
            )
            if orig:
                self._hwnd = hwnd
                self._orig_proc = orig
                s32.DragAcceptFiles(hwnd, True)
                self._attached = True
        except Exception:
            self._attached = False

    def detach(self) -> None:
        if not self._attached or not self._hwnd or not self._orig_proc:
            return
        try:
            ctypes.windll.shell32.DragAcceptFiles(self._hwnd, False)
            ctypes.windll.user32.SetWindowLongPtrW(
                self._hwnd, self._GWLP_WNDPROC, self._orig_proc
            )
        except Exception:
            pass
        self._attached = False
        self._wndproc_ref = None
        self._orig_proc = None


def snapshot_install_footprint(watch_dirs: list[str]) -> frozenset[str]:
    """Снять быстрый отпечаток верхнеуровневых папок watch_dirs и Uninstall-ключей."""
    items: set[str] = set()
    for raw_dir in watch_dirs:
        expanded = os.path.expandvars(str(raw_dir))
        if not os.path.isdir(expanded):
            continue
        try:
            with os.scandir(expanded) as it:
                for entry in it:
                    items.add(f"dir:{expanded.lower()}\\{entry.name.lower()}")
        except OSError:
            continue

    uninstall_roots = (
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
    )
    for hive, subkey in uninstall_roots:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                idx = 0
                while True:
                    try:
                        name = winreg.EnumKey(key, idx)
                    except OSError:
                        break
                    idx += 1
                    items.add(f"reg:{hive}:{name.lower()}")
        except OSError:
            continue
    return frozenset(items)


def get_foreground_app() -> RunningApp | None:
    """Получить активное в данный момент окно и путь к его .exe."""
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return None
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if not pid.value:
            return None
        exe_path = _query_process_exe_path(int(pid.value))
        if not exe_path or not os.path.isfile(exe_path):
            return None
        exe_name = os.path.basename(exe_path)
        if exe_name.lower() in _SYSTEM_WINDOW_EXES:
            return None
        length = user32.GetWindowTextLengthW(hwnd)
        title = exe_name
        if length > 0:
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            if buf.value.strip():
                title = buf.value.strip()
        return RunningApp(
            pid=int(pid.value),
            name=exe_name,
            exe_path=exe_path,
            window_title=title,
        )
    except Exception:
        return None


class GlobalHotkeyListener:
    """Глобальная горячая клавиша Ctrl+Alt+B в отдельном потоке сообщений Windows."""

    _WM_HOTKEY = 0x0312
    _WM_QUIT = 0x0012
    _MOD_ALT = 0x0001
    _MOD_CONTROL = 0x0002
    _MOD_NOREPEAT = 0x4000

    def __init__(self, on_trigger: Callable[[], None], vk_code: int = ord("B")) -> None:
        self._on_trigger = on_trigger
        self._vk_code = int(vk_code)
        self._thread: threading.Thread | None = None
        self._tid: int | None = None
        self._ready = threading.Event()
        self.registered = False

    def start(self) -> bool:
        if self._thread is not None and self._thread.is_alive():
            return self.registered
        self._ready.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        self._ready.wait(timeout=2.0)
        return self.registered

    def _run(self) -> None:
        u32 = ctypes.windll.user32
        k32 = ctypes.windll.kernel32
        self._tid = int(k32.GetCurrentThreadId())
        mods = self._MOD_CONTROL | self._MOD_ALT | self._MOD_NOREPEAT
        self.registered = bool(u32.RegisterHotKey(None, 1, mods, self._vk_code))
        self._ready.set()
        if not self.registered:
            return
        msg = wintypes.MSG()
        try:
            while u32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                if msg.message == self._WM_HOTKEY and msg.wParam == 1:
                    try:
                        self._on_trigger()
                    except Exception:
                        pass
        finally:
            try:
                u32.UnregisterHotKey(None, 1)
            except Exception:
                pass
            self.registered = False

    def stop(self) -> None:
        if self._tid is not None:
            try:
                ctypes.windll.user32.PostThreadMessageW(self._tid, self._WM_QUIT, 0, 0)
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None
        self._tid = None
        self.registered = False


def detect_streaming_app_running(
    running_apps: list[RunningApp] | None = None,
) -> str | None:
    """Определить, запущен ли софт для стриминга (OBS, Streamlabs, XSplit)."""
    if running_apps is not None:
        for app in running_apps:
            if app.name.strip().lower() in STREAMING_TRIGGER_EXES:
                return app.name.strip()
        return None

    proc_names = _list_running_exe_names()
    for candidate in sorted(STREAMING_TRIGGER_EXES):
        if candidate in proc_names:
            return candidate
    return None
