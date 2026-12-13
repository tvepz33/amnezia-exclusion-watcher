"""Системные механизмы защиты Windows: защита от DLL Hijacking и ограничение NTFS ACL."""

from __future__ import annotations

import ctypes
import os
import re
from ctypes import wintypes
from pathlib import Path

LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
LOAD_LIBRARY_SEARCH_DEFAULT_DIRS = 0x00001000

_SE_FILE_OBJECT = 1
_DACL_SECURITY_INFORMATION = 0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_SDDL_REVISION_1 = 1

# Защищённый DACL без наследования: полный доступ только Владельцу (OW), SYSTEM (SY) и Administrators (BA)
_OWNER_ONLY_DIR_SDDL = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

_NESTED_QUANTIFIER_RE = re.compile(r"\([^()]*[+*][^()]*\)[+*?{]")
MAX_REGEX_LENGTH = 1024


def harden_dll_search_order() -> bool:
    """Отключить поиск DLL в текущей рабочей директории (защита от DLL Hijacking)."""
    try:
        k32 = ctypes.WinDLL("kernel32.dll", winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)
        k32.SetDllDirectoryW.argtypes = [wintypes.LPCWSTR]
        k32.SetDllDirectoryW.restype = wintypes.BOOL
        k32.SetDefaultDllDirectories.argtypes = [wintypes.DWORD]
        k32.SetDefaultDllDirectories.restype = wintypes.BOOL
        ok1 = bool(k32.SetDllDirectoryW(""))
        ok2 = bool(k32.SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS))
        return ok1 and ok2
    except Exception:
        return False


def load_system_dll(dll_name: str) -> ctypes.WinDLL:
    """Безопасно загрузить системную DLL строго из System32 (без поиска в CWD/папке EXE)."""
    clean = os.path.basename(str(dll_name).strip())
    if not clean or not clean.lower().endswith(".dll"):
        raise ValueError(f"Недопустимое имя системной DLL: {dll_name!r}")
    return ctypes.WinDLL(clean, winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)


def is_reparse_point(path: str | Path) -> bool:
    """Проверить через Win32 GetFileAttributesW, является ли путь симлинком или junction."""
    try:
        k32 = load_system_dll("kernel32.dll")
        k32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
        k32.GetFileAttributesW.restype = wintypes.DWORD
        attrs = int(k32.GetFileAttributesW(str(path)))
        if attrs == 0xFFFFFFFF:
            return False
        return bool(attrs & 0x0400)  # FILE_ATTRIBUTE_REPARSE_POINT
    except Exception:
        return Path(path).is_symlink()


def harden_directory_acl(path: str | Path) -> bool:
    """Ограничить NTFS ACL каталога только для владельца, SYSTEM и Administrators (без subprocess)."""
    target = Path(path)
    if not target.exists() or is_reparse_point(target):
        return False
    try:
        advapi32 = load_system_dll("advapi32.dll")
        k32 = load_system_dll("kernel32.dll")

        sd_ptr = ctypes.c_void_p()
        sd_size = wintypes.ULONG(0)
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.ULONG),
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

        ok = advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            _OWNER_ONLY_DIR_SDDL,
            _SDDL_REVISION_1,
            ctypes.byref(sd_ptr),
            ctypes.byref(sd_size),
        )
        if not ok or not sd_ptr.value:
            return False

        try:
            dacl_present = wintypes.BOOL(0)
            dacl_ptr = ctypes.c_void_p()
            dacl_defaulted = wintypes.BOOL(0)
            advapi32.GetSecurityDescriptorDacl.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(wintypes.BOOL),
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(wintypes.BOOL),
            ]
            advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
            if not advapi32.GetSecurityDescriptorDacl(
                sd_ptr,
                ctypes.byref(dacl_present),
                ctypes.byref(dacl_ptr),
                ctypes.byref(dacl_defaulted),
            ):
                return False

            advapi32.SetNamedSecurityInfoW.argtypes = [
                wintypes.LPWSTR,
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
            ]
            advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD
            res = advapi32.SetNamedSecurityInfoW(
                str(target.resolve()),
                _SE_FILE_OBJECT,
                _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                dacl_ptr,
                None,
            )
            return res == 0
        finally:
            k32.LocalFree.argtypes = [ctypes.c_void_p]
            k32.LocalFree(sd_ptr)
    except Exception:
        return False


def is_safe_regex_pattern(pattern: str) -> bool:
    """Проверить регулярное выражение на длину и очевидные ReDoS-конструкции."""
    if not isinstance(pattern, str):
        return False
    if not pattern.strip() or len(pattern) > MAX_REGEX_LENGTH:
        return False
    if _NESTED_QUANTIFIER_RE.search(pattern):
        return False
    try:
        re.compile(pattern)
    except re.error:
        return False
    return True
