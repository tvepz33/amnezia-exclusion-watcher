"""Windows-утилиты: полноэкранный DND, список окон, статус AmneziaVPN, обновления GitHub и профили."""

from __future__ import annotations

import ctypes
import json
import os
import re
import urllib.request
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

APP_VERSION = "1.5.0"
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

PROFILE_CONFIG_KEYS = (
    "language",
    "theme",
    "poll_interval_seconds",
    "auto_remove_deleted",
    "restart_on_auto_remove",
    "dnd_fullscreen",
    "check_updates",
    "watch_dirs",
    "protected_exe_names",
    "protected_keywords",
    "protected_path_substrings",
    "ping_servers",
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
_AMNEZIA_PRIORITY_KEYWORDS = ("amnezia", "wintun", "wireguard")
_OTHER_VPN_KEYWORDS = ("openvpn", "tap-windows", "xray", "sing-box", "happ", "tun", "vpn")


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


@dataclass(frozen=True)
class UpdateInfo:
    """Результат проверки последнего релиза на GitHub."""

    current_version: str
    latest_version: str
    is_newer: bool
    release_url: str
    download_url: str
    notes: str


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


def _find_active_vpn_tunnel() -> str | None:
    """Найти активный VPN-туннель среди сетевых адаптеров через iphlpapi.GetIfTable2."""
    iphlpapi = ctypes.windll.iphlpapi
    tbl_ptr = ctypes.c_void_p()
    try:
        res = iphlpapi.GetIfTable2(ctypes.byref(tbl_ptr))
    except Exception:
        return None
    if res != 0 or not tbl_ptr.value:
        return None

    row_size = ctypes.sizeof(_MIB_IF_ROW2)
    priority_matches: list[str] = []
    other_matches: list[str] = []

    try:
        num_entries = ctypes.c_ulong.from_address(tbl_ptr.value).value
        base = tbl_ptr.value + 8
        for idx in range(num_entries):
            row = _MIB_IF_ROW2.from_address(base + idx * row_size)
            if row.OperStatus != 1 or row.Type == 24:  # только активные (Up) и не Loopback
                continue
            alias = (row.Alias or "").strip()
            desc = (row.Description or "").strip()
            combined = f"{alias} {desc}".lower()
            if any(noise in combined for noise in _ADAPTER_NOISE_SUBSTRINGS):
                continue

            label = alias or desc or f"IF-{row.InterfaceIndex}"
            if any(kw in combined for kw in _AMNEZIA_PRIORITY_KEYWORDS):
                priority_matches.append(label)
            elif row.Type in (53, 131) or any(kw in combined for kw in _OTHER_VPN_KEYWORDS):
                other_matches.append(label)
    except Exception:
        return None
    finally:
        try:
            iphlpapi.FreeMibTable(tbl_ptr)
        except Exception:
            pass

    if priority_matches:
        return priority_matches[0]
    if other_matches:
        return other_matches[0]
    return None


def get_amnezia_status() -> AmneziaStatus:
    """Получить статус AmneziaVPN (клиент, служба, активный туннель) без запуска подпроцессов."""
    exes = _list_running_exe_names()
    ui_running = "amneziavpn.exe" in exes
    service_running = "amneziavpn-service.exe" in exes
    tunnel_name = _find_active_vpn_tunnel()
    return AmneziaStatus(
        ui_running=ui_running,
        service_running=service_running,
        tunnel_active=tunnel_name is not None,
        tunnel_name=tunnel_name or "",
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
    """Проверить последний релиз репозитория на GitHub Releases API."""
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"AmneziaExclusionWatcher/{current_version}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
    except Exception:
        return None

    if not isinstance(data, dict):
        return None
    tag_name = str(data.get("tag_name", "")).strip()
    release_url = str(data.get("html_url", "")).strip()
    if not tag_name or not release_url:
        return None

    download_url = release_url
    assets = data.get("assets", [])
    if isinstance(assets, list):
        for asset in assets:
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name", "")).lower()
            dl = str(asset.get("browser_download_url", "")).strip()
            if name.endswith(".exe") and dl:
                download_url = dl
                break

    latest_clean = tag_name.lstrip("vV")
    return UpdateInfo(
        current_version=current_version.lstrip("vV"),
        latest_version=latest_clean,
        is_newer=is_version_newer(latest_clean, current_version),
        release_url=release_url,
        download_url=download_url,
        notes=str(data.get("body", "")).strip(),
    )


def export_profile(
    path: str | Path,
    cfg: dict[str, Any],
    except_apps: list[dict],
    ignored_exes: list[str],
) -> None:
    """Экспортировать настройки, список обхода и игнорируемые приложения в JSON-профиль."""
    cfg_subset = {key: cfg[key] for key in PROFILE_CONFIG_KEYS if key in cfg}
    payload = {
        "schema_version": 1,
        "app_version": APP_VERSION,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "config": cfg_subset,
        "except_apps": list(except_apps),
        "ignored_exes": list(ignored_exes),
    }
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def import_profile(path: str | Path) -> dict[str, Any]:
    """Прочитать и проверить JSON-профиль настроек."""
    src = Path(path)
    raw = json.loads(src.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("config"), dict):
        raise ValueError("Некорректный формат файла профиля: отсутствует секция 'config'")

    cfg_in = raw["config"]
    cfg_out = {key: cfg_in[key] for key in PROFILE_CONFIG_KEYS if key in cfg_in}

    except_raw = raw.get("except_apps", [])
    if not isinstance(except_raw, list):
        raise ValueError("Некорректный формат секции 'except_apps'")
    except_out = [
        item for item in except_raw if isinstance(item, dict) and str(item.get("appPath", "")).strip()
    ]

    ignored_raw = raw.get("ignored_exes", [])
    if not isinstance(ignored_raw, list):
        ignored_raw = []
    ignored_out = [str(p).strip() for p in ignored_raw if str(p).strip()]

    return {
        "config": cfg_out,
        "except_apps": except_out,
        "ignored_exes": ignored_out,
    }
