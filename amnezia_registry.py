"""Чтение и запись списка исключений приложений AmneziaVPN в реестре Windows."""

from __future__ import annotations

import json
import os
import re
import struct
import subprocess
import tempfile
import time
import winreg
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from security_hardening import is_reparse_point

REG_PATH = r"Software\AmneziaVPN.ORG\AmneziaVPN\Conf"
VALUE_NAME = "ExceptApps"
DEFAULT_AMNEZIA_EXE = r"C:\Program Files\AmneziaVPN\AmneziaVPN.exe"
MAX_BACKUP_FILE_SIZE = 2 * 1024 * 1024  # 2 МБ
_WIN_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")

# QDataStream::Qt_4_0: QMetaType::QJsonArray (47) + 97 = 144; байт is_null отсутствует в Qt_4_0.
QT_QJSONARRAY_TYPE_ID = 144


def _normalize_qt_path(path: str) -> str:
    return os.path.normpath(path).replace("\\", "/")


def encode_except_apps(apps: list[dict]) -> bytes:
    """Сериализовать QVariant(QJsonArray) в формат Qt 6.7 QSettings REG_BINARY."""
    json_bytes = json.dumps(apps, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    qdatastream = struct.pack(">II", QT_QJSONARRAY_TYPE_ID, len(json_bytes)) + json_bytes
    variant_str = "@Variant(" + qdatastream.decode("latin-1") + ")"
    return variant_str.encode("utf-16-le")


def decode_except_apps(data: bytes) -> list[dict]:
    """Десериализовать REG_BINARY значение ExceptApps из реестра Windows."""
    if not data:
        return []
    text = data.decode("utf-16-le")
    if not (text.startswith("@Variant(") and text.endswith(")")):
        raise ValueError("Некорректная обёртка @Variant(...) в значении ExceptApps")
    raw = text[9:-1].encode("latin-1")
    if len(raw) < 8:
        raise ValueError("Слишком короткие данные QDataStream для ExceptApps")
    type_id, json_len = struct.unpack(">II", raw[:8])
    if type_id != QT_QJSONARRAY_TYPE_ID:
        raise ValueError(f"Неожиданный type_id QVariant: {type_id}")
    payload = raw[8 : 8 + json_len]
    if len(payload) != json_len:
        raise ValueError("Повреждённые или усечённые JSON-данные в ExceptApps")
    parsed = json.loads(payload.decode("utf-8"))
    if not isinstance(parsed, list):
        raise ValueError("Ожидался JSON-массив в ExceptApps")
    return parsed


def read_except_apps() -> list[dict]:
    """Прочитать текущий список ExceptApps из HKCU реестра."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_READ) as key:
            data, reg_type = winreg.QueryValueEx(key, VALUE_NAME)
            if reg_type != winreg.REG_BINARY:
                raise ValueError(f"Неожиданный тип реестра для {VALUE_NAME}: {reg_type}")
            return decode_except_apps(data)
    except FileNotFoundError:
        return []


def _system32_exe(name: str) -> str:
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    full = os.path.join(sys_root, "System32", name)
    return full if os.path.isfile(full) else name


def _is_safe_local_exe_path(path: str, *, require_amnezia_name: bool = False) -> bool:
    cleaned = str(path).strip()
    if not cleaned or len(cleaned) > 260 or any(ord(c) < 32 or ord(c) == 127 for c in cleaned):
        return False
    if cleaned.startswith("\\\\") or cleaned.startswith("//"):
        return False
    if not _WIN_DRIVE_PATH_RE.match(cleaned):
        return False
    if ".." in re.split(r"[\\/]+", cleaned):
        return False
    if not cleaned.lower().endswith(".exe"):
        return False
    if require_amnezia_name and os.path.basename(cleaned).lower() != "amneziavpn.exe":
        return False
    return True


def is_amnezia_running() -> bool:
    """Проверить, запущен ли клиент AmneziaVPN.exe."""
    result = subprocess.run(
        [_system32_exe("tasklist.exe"), "/FI", "IMAGENAME eq AmneziaVPN.exe", "/NH"],
        capture_output=True,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
        timeout=10,
        check=False,
    )
    return "AmneziaVPN.exe" in result.stdout


def _is_amnezia_running() -> bool:
    return is_amnezia_running()


def _stop_amnezia_ui() -> bool:
    if not is_amnezia_running():
        return False
    subprocess.run(
        [_system32_exe("taskkill.exe"), "/IM", "AmneziaVPN.exe", "/F"],
        capture_output=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
        timeout=10,
        check=False,
    )
    time.sleep(1.5)
    return True


def _launch_amnezia_ui(amnezia_exe: str) -> None:
    if (
        not _is_safe_local_exe_path(amnezia_exe, require_amnezia_name=True)
        or not os.path.isfile(amnezia_exe)
        or is_reparse_point(amnezia_exe)
    ):
        return
    flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
    subprocess.Popen(
        [os.path.normpath(amnezia_exe)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
        creationflags=flags,
        close_fds=True,
    )


def restart_amnezia_ui(amnezia_exe: str = DEFAULT_AMNEZIA_EXE) -> bool:
    """Перезапустить (или запустить) AmneziaVPN.exe. Возвращает True, если запуск выполнен."""
    _stop_amnezia_ui()
    if (
        not _is_safe_local_exe_path(amnezia_exe, require_amnezia_name=True)
        or not os.path.isfile(amnezia_exe)
        or is_reparse_point(amnezia_exe)
    ):
        return False
    _launch_amnezia_ui(amnezia_exe)
    return True


def _atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.stem}_", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _write_backup(backup_dir: Path, apps: list[dict], keep_history: int = 15) -> Path:
    """Атомарно сохранить актуальный backup-файл и резервную копию с меткой времени."""
    backup_dir.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(apps, ensure_ascii=False, indent=2)

    latest_file = backup_dir / "except_apps_backup.json"
    _atomic_write_text(latest_file, payload)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    dated_file = backup_dir / f"except_apps_{stamp}.json"
    _atomic_write_text(dated_file, payload)

    dated_backups = sorted(
        (
            p
            for p in backup_dir.glob("except_apps_*.json")
            if p.name != "except_apps_backup.json"
        ),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for stale in dated_backups[max(1, keep_history) :]:
        try:
            stale.unlink()
        except OSError:
            pass
    return dated_file


def list_backups(backup_dir: Path) -> list[Path]:
    """Вернуть доступные файлы резервных копий ExceptApps от новых к старым."""
    if not backup_dir.is_dir():
        return []
    files = list(backup_dir.glob("except_apps_*.json"))
    files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return files


def get_latest_backup(backup_dir: Path) -> Path | None:
    """Вернуть самый свежий файл резервной копии ExceptApps (или None)."""
    files = list_backups(backup_dir)
    if not files:
        return None
    dated = [p for p in files if p.name != "except_apps_backup.json"]
    return dated[0] if dated else files[0]


def undo_last_backup(
    backup_dir: Path,
    restart_amnezia: bool = True,
    amnezia_exe: str = DEFAULT_AMNEZIA_EXE,
) -> tuple[int, str]:
    """Откатить ExceptApps к последнему бэкапу и вернуть (число_записей, имя_файла)."""
    latest = get_latest_backup(backup_dir)
    if latest is None:
        raise FileNotFoundError("Нет доступных резервных копий ExceptApps")
    count = restore_except_apps_from_backup(
        latest,
        backup_dir=backup_dir,
        restart_amnezia=restart_amnezia,
        amnezia_exe=amnezia_exe,
    )
    return count, latest.name


def _write_except_apps_to_registry(updated_apps: list[dict]) -> None:
    encoded = encode_except_apps(updated_apps)
    if decode_except_apps(encoded) != updated_apps:
        raise RuntimeError("Ошибка проверки сериализации ExceptApps перед записью")

    with winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER,
        REG_PATH,
        0,
        winreg.KEY_SET_VALUE | winreg.KEY_READ,
    ) as key:
        winreg.SetValueEx(key, VALUE_NAME, 0, winreg.REG_BINARY, encoded)
        winreg.SetValueEx(key, "appsSplitTunnelingEnabled", 0, winreg.REG_SZ, "true")
        winreg.SetValueEx(key, "appsRouteMode", 0, winreg.REG_DWORD, 2)

        read_back, read_type = winreg.QueryValueEx(key, VALUE_NAME)
        if read_type != winreg.REG_BINARY or len(decode_except_apps(read_back)) != len(updated_apps):
            raise RuntimeError("Не удалось верифицировать записанный список ExceptApps в реестре")


def apply_except_apps_list(
    apps: list[dict],
    backup_dir: Path | None = None,
    restart_amnezia: bool = True,
    amnezia_exe: str = DEFAULT_AMNEZIA_EXE,
) -> int:
    """Полностью заменить список ExceptApps в реестре (сценарии и восстановление бэкапа)."""
    if not isinstance(apps, list):
        raise ValueError("Список приложений должен быть list[dict]")

    normalized: list[dict] = []
    seen: set[str] = set()
    for item in apps:
        if not isinstance(item, dict):
            raise ValueError("Некорректный элемент в списке приложений")
        raw_path = str(item.get("appPath", "")).strip()
        if not raw_path:
            raise ValueError("В элементе отсутствует 'appPath'")
        if not _is_safe_local_exe_path(raw_path):
            raise ValueError(f"Небезопасный или некорректный путь в 'appPath': {raw_path!r}")
        qt_path = _normalize_qt_path(raw_path)
        key = qt_path.lower()
        if key in seen:
            continue
        seen.add(key)
        app_name = str(item.get("appName", "")).strip() or os.path.basename(qt_path)
        pkg_name = str(item.get("packageName", ""))
        normalized.append({"appName": app_name, "appPath": qt_path, "packageName": pkg_name})

    current_apps = read_except_apps()
    if backup_dir is not None:
        _write_backup(backup_dir, current_apps)

    was_running = False
    if restart_amnezia:
        was_running = _stop_amnezia_ui()

    _write_except_apps_to_registry(normalized)

    if restart_amnezia and was_running:
        _launch_amnezia_ui(amnezia_exe)

    return len(normalized)


def restore_except_apps_from_backup(
    backup_file: str | Path,
    backup_dir: Path | None = None,
    restart_amnezia: bool = True,
    amnezia_exe: str = DEFAULT_AMNEZIA_EXE,
) -> int:
    """Восстановить список ExceptApps из JSON-бэкапа с проверкой размера и структуры."""
    src = Path(backup_file)
    if not src.is_file():
        raise FileNotFoundError(f"Файл резервной копии не найден: {src}")
    size = src.stat().st_size
    if size == 0 or size > MAX_BACKUP_FILE_SIZE:
        raise ValueError(f"Недопустимый размер файла резервной копии: {size} байт")
    data = json.loads(src.read_text(encoding="utf-8"))
    if not isinstance(data, list) or len(data) > 5000:
        raise ValueError("Файл резервной копии должен содержать JSON-массив (до 5000 записей)")
    return apply_except_apps_list(
        data,
        backup_dir=backup_dir,
        restart_amnezia=restart_amnezia,
        amnezia_exe=amnezia_exe,
    )


@dataclass(frozen=True)
class SplitTunnelHealth:
    """Состояние настроек раздельного туннелирования в реестре AmneziaVPN."""

    enabled: bool
    raw_enabled: str
    route_mode: int | None
    ok: bool


def check_split_tunnel_health() -> SplitTunnelHealth:
    """Проверить, включён ли режим 'Приложения из списка работают без VPN' (routeMode=2)."""
    raw_enabled = ""
    enabled = False
    route_mode: int | None = None
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_READ) as key:
            try:
                val, _ = winreg.QueryValueEx(key, "appsSplitTunnelingEnabled")
                raw_enabled = str(val).strip()
                enabled = raw_enabled.lower() == "true" or raw_enabled == "1"
            except OSError:
                pass
            try:
                rm, _ = winreg.QueryValueEx(key, "appsRouteMode")
                route_mode = int(rm)
            except (OSError, TypeError, ValueError):
                pass
    except OSError:
        return SplitTunnelHealth(enabled=False, raw_enabled="", route_mode=None, ok=False)

    return SplitTunnelHealth(
        enabled=enabled,
        raw_enabled=raw_enabled,
        route_mode=route_mode,
        ok=bool(enabled and route_mode == 2),
    )


def repair_split_tunnel_settings(
    restart_amnezia: bool = True,
    amnezia_exe: str = DEFAULT_AMNEZIA_EXE,
) -> SplitTunnelHealth:
    """Восстановить параметры split-tunneling в реестре AmneziaVPN без изменения ExceptApps."""
    was_running = False
    if restart_amnezia:
        was_running = _stop_amnezia_ui()

    with winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER,
        REG_PATH,
        0,
        winreg.KEY_SET_VALUE | winreg.KEY_READ,
    ) as key:
        winreg.SetValueEx(key, "appsSplitTunnelingEnabled", 0, winreg.REG_SZ, "true")
        winreg.SetValueEx(key, "appsRouteMode", 0, winreg.REG_DWORD, 2)

    if restart_amnezia and was_running:
        _launch_amnezia_ui(amnezia_exe)

    return check_split_tunnel_health()


def update_except_apps(
    add_paths: list[str],
    remove_paths: list[str] | None = None,
    backup_dir: Path | None = None,
    restart_amnezia: bool = True,
    amnezia_exe: str = DEFAULT_AMNEZIA_EXE,
) -> tuple[int, int, int]:
    """Обновить ExceptApps в реестре: удалить устаревшие и добавить новые пути."""
    current_apps = read_except_apps()

    remove_set = {_normalize_qt_path(p).lower() for p in (remove_paths or [])}
    updated_apps: list[dict] = []
    seen_paths: set[str] = set()
    removed_count = 0

    for entry in current_apps:
        app_path = entry.get("appPath", "")
        norm = _normalize_qt_path(app_path).lower() if app_path else ""
        if norm and norm in remove_set:
            removed_count += 1
            continue
        if norm and norm in seen_paths:
            continue
        if norm:
            seen_paths.add(norm)
        updated_apps.append(entry)

    added_count = 0
    for path in add_paths:
        qt_path = _normalize_qt_path(path)
        key = qt_path.lower()
        if key in seen_paths:
            continue
        seen_paths.add(key)
        updated_apps.append(
            {
                "appName": os.path.basename(path),
                "appPath": qt_path,
                "packageName": "",
            }
        )
        added_count += 1

    if added_count == 0 and removed_count == 0:
        return 0, 0, len(current_apps)

    if backup_dir is not None:
        _write_backup(backup_dir, current_apps)

    was_running = False
    if restart_amnezia:
        was_running = _stop_amnezia_ui()

    _write_except_apps_to_registry(updated_apps)

    if restart_amnezia and was_running:
        _launch_amnezia_ui(amnezia_exe)

    return added_count, removed_count, len(updated_apps)
