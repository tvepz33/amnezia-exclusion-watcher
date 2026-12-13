"""Управление автозапуском AmneziaVPN Exclusion Watcher через реестр Windows."""

from __future__ import annotations

import os
import sys
import winreg
from pathlib import Path

RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE_NAME = "AmneziaExclusionWatcher"


def _validate_command_path(path: Path) -> str:
    resolved = str(path.resolve())
    if not resolved or '"' in resolved or any(ord(ch) < 32 or ord(ch) == 127 for ch in resolved):
        raise ValueError(f"Небезопасный путь для автозапуска: {resolved!r}")
    return resolved


def get_autostart_command() -> str:
    """Сформировать безопасную командную строку для автозапуска текущей сборки (.exe или .pyw)."""
    if getattr(sys, "frozen", False):
        exe_str = _validate_command_path(Path(sys.executable))
        return f'"{exe_str}" --background'

    exe_path = Path(sys.executable)
    pythonw = exe_path.with_name("pythonw.exe")
    if not pythonw.is_file():
        pythonw = exe_path

    entry_script = Path(__file__).resolve().with_name("app_entry.py")
    return f'"{_validate_command_path(pythonw)}" "{_validate_command_path(entry_script)}" --background'


def is_autostart_enabled() -> bool:
    """Проверить, включён ли автозапуск в HKCU Run."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_READ) as key:
            value, reg_type = winreg.QueryValueEx(key, RUN_VALUE_NAME)
            return reg_type == winreg.REG_SZ and isinstance(value, str) and bool(value.strip())
    except FileNotFoundError:
        return False


def set_autostart(enabled: bool) -> None:
    """Включить или отключить запись автозапуска в HKCU Run."""
    if enabled:
        cmd = get_autostart_command()
        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER,
            RUN_KEY_PATH,
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(key, RUN_VALUE_NAME, 0, winreg.REG_SZ, cmd)
    else:
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                RUN_KEY_PATH,
                0,
                winreg.KEY_SET_VALUE,
            ) as key:
                winreg.DeleteValue(key, RUN_VALUE_NAME)
        except FileNotFoundError:
            pass
