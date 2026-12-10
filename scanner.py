"""Сканирование директорий на наличие новых и обновлённых исполняемых файлов."""

from __future__ import annotations

import json
import os
import re
import winreg
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Candidate:
    """Найденный кандидат на добавление в исключения AmneziaVPN."""

    path: str
    name: str
    kind: str  # "updated" или "new"
    replaces_path: str | None = None


def normalize_win_path(path: str) -> str:
    """Привести путь к нормализованному виду с обратными слэшами."""
    return os.path.normpath(path).replace("/", "\\")


def parse_protected_input(raw: str) -> tuple[str, str] | None:
    """Разобрать ввод пользователя в пару ('exe' | 'keyword', значение) или None."""
    cleaned = raw.strip().strip('"').strip("'").strip()
    if len(cleaned) < 2:
        return None
    if cleaned.lower().endswith(".exe"):
        if "\\" in cleaned or "/" in cleaned:
            base = os.path.basename(normalize_win_path(cleaned)).strip().lower()
            return ("exe", base) if len(base) >= 5 else None
        return ("exe", cleaned.lower())
    return ("keyword", cleaned.lower())


def _is_filtered(
    full_path: str,
    file_name: str,
    protected_names: set[str],
    protected_substrings: list[str],
    noise_re: re.Pattern[str],
    protected_keywords: list[str] | None = None,
) -> bool:
    name_lower = file_name.lower()
    if name_lower in protected_names:
        return True
    path_lower = full_path.lower()
    for sub in protected_substrings:
        if sub in path_lower:
            return True
    if protected_keywords:
        for kw in protected_keywords:
            if kw and kw.lower() in path_lower:
                return True
    if noise_re.search(file_name):
        return True
    return False


def scan_executables(
    watch_dirs: list[str],
    max_depth: int,
    protected_names: set[str],
    protected_substrings: list[str],
    noise_re: re.Pattern[str],
    protected_keywords: list[str] | None = None,
) -> set[str]:
    """Обойти отслеживаемые каталоги до max_depth и вернуть набор путей к .exe."""
    found: set[str] = set()
    norm_protected_names = {n.lower() for n in protected_names}
    norm_substrings = [s.lower().replace("/", "\\") for s in protected_substrings]
    norm_keywords = [k.lower() for k in (protected_keywords or []) if k]

    for root_dir in watch_dirs:
        expanded_dir = os.path.expandvars(root_dir)
        if not os.path.isdir(expanded_dir):
            continue
        root_norm = normalize_win_path(expanded_dir).rstrip("\\")
        root_depth = root_norm.count("\\")

        for current_root, dirs, files in os.walk(root_norm, onerror=lambda _err: None):
            cur_norm = normalize_win_path(current_root).rstrip("\\")
            depth = cur_norm.count("\\") - root_depth
            if depth >= max_depth:
                dirs[:] = []

            for fname in files:
                if not fname.lower().endswith(".exe"):
                    continue
                full_path = os.path.join(cur_norm, fname)
                if _is_filtered(
                    full_path,
                    fname,
                    norm_protected_names,
                    norm_substrings,
                    noise_re,
                    protected_keywords=norm_keywords,
                ):
                    continue
                found.add(normalize_win_path(full_path))

    return found


def _common_prefix_components(path_a: str, path_b: str) -> int:
    parts_a = normalize_win_path(os.path.dirname(path_a)).lower().split("\\")
    parts_b = normalize_win_path(os.path.dirname(path_b)).lower().split("\\")
    common = 0
    for a, b in zip(parts_a, parts_b):
        if a != b:
            break
        common += 1
    return common


def find_candidates(
    current_exes: set[str],
    known_exes: set[str],
    ignored_exes: set[str],
    existing_except_apps: list[dict],
) -> list[Candidate]:
    """Определить новые и обновлённые приложения относительно известного состояния."""
    known_lower = {normalize_win_path(p).lower() for p in known_exes}
    ignored_lower = {normalize_win_path(p).lower() for p in ignored_exes}

    existing_by_name: dict[str, list[str]] = {}
    existing_lower: set[str] = set()
    for entry in existing_except_apps:
        raw_path = entry.get("appPath", "")
        if not raw_path:
            continue
        win_path = normalize_win_path(raw_path)
        existing_lower.add(win_path.lower())
        base = os.path.basename(win_path).lower()
        existing_by_name.setdefault(base, []).append(win_path)

    candidates: list[Candidate] = []
    for exe in current_exes:
        norm_exe = normalize_win_path(exe)
        key = norm_exe.lower()
        if key in known_lower or key in ignored_lower or key in existing_lower:
            continue

        base = os.path.basename(norm_exe).lower()
        replaces: str | None = None
        for old_path in existing_by_name.get(base, []):
            if _common_prefix_components(norm_exe, old_path) >= 2:
                old_dir = os.path.dirname(old_path).lower()
                new_dir = os.path.dirname(norm_exe).lower()
                if not os.path.exists(old_path) or old_dir != new_dir:
                    replaces = old_path
                    break

        kind = "updated" if replaces else "new"
        candidates.append(
            Candidate(
                path=norm_exe,
                name=os.path.basename(norm_exe),
                kind=kind,
                replaces_path=replaces,
            )
        )

    candidates.sort(key=lambda c: (0 if c.kind == "updated" else 1, c.name.lower(), c.path.lower()))
    return candidates


def _is_drive_accessible(win_path: str) -> bool:
    """Проверить, смонтирован ли диск (чтобы не удалять программы с отключённых дисков)."""
    drive, _ = os.path.splitdrive(win_path)
    if drive:
        return os.path.isdir(drive + "\\")
    return True


def find_removed_except_apps(
    existing_except_apps: list[dict],
    skip_paths: set[str] | None = None,
) -> list[str]:
    """Найти пути из ExceptApps, которые больше не существуют на доступных дисках."""
    skip_lower = {normalize_win_path(p).lower() for p in (skip_paths or set())}
    removed: set[str] = set()

    for entry in existing_except_apps:
        raw_path = entry.get("appPath", "")
        if not raw_path:
            continue
        win_path = normalize_win_path(raw_path)
        if win_path.lower() in skip_lower:
            continue
        if not _is_drive_accessible(win_path):
            continue
        if not os.path.isfile(win_path):
            removed.add(win_path)

    return sorted(removed, key=str.lower)


def prune_missing_paths(paths: set[str]) -> tuple[set[str], int]:
    """Отфильтровать отсутствующие на доступных дисках пути и вернуть (оставшиеся, число_удалённых)."""
    kept: set[str] = set()
    removed_count = 0
    for path in paths:
        win_path = normalize_win_path(path)
        if not _is_drive_accessible(win_path) or os.path.isfile(win_path):
            kept.add(win_path)
        else:
            removed_count += 1
    return kept, removed_count


def parse_steam_libraryfolders_vdf(vdf_path: str | Path) -> list[str]:
    """Извлечь пути библиотек Steam из файла libraryfolders.vdf."""
    path_obj = Path(vdf_path)
    if not path_obj.is_file():
        return []
    text = path_obj.read_text(encoding="utf-8", errors="ignore")
    libs: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(r'"path"\s+"([^"]+)"', text):
        raw = match.group(1).replace("\\\\", "\\")
        norm = normalize_win_path(raw)
        key = norm.lower()
        if key not in seen and os.path.isdir(norm):
            seen.add(key)
            libs.append(norm)
    return libs


def discover_steam_libraries() -> tuple[str | None, list[str]]:
    """Найти корневую папку Steam и все подключённые библиотеки игр."""
    steam_root: str | None = None
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Valve\Steam",
            0,
            winreg.KEY_READ,
        ) as key:
            val, _ = winreg.QueryValueEx(key, "SteamPath")
            if isinstance(val, str) and val.strip():
                candidate = normalize_win_path(val.strip())
                if os.path.isdir(candidate):
                    steam_root = candidate
    except OSError:
        pass

    if steam_root is None:
        for fallback in (
            os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "Steam"),
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Steam"),
        ):
            norm = normalize_win_path(fallback)
            if os.path.isdir(norm):
                steam_root = norm
                break

    if steam_root is None:
        return None, []

    vdf_path = os.path.join(steam_root, "steamapps", "libraryfolders.vdf")
    libs = parse_steam_libraryfolders_vdf(vdf_path)
    if steam_root.lower() not in {p.lower() for p in libs}:
        libs.insert(0, steam_root)
    return steam_root, libs


def discover_epic_install_dirs() -> list[str]:
    """Найти папки установленных игр Epic Games из манифестов."""
    manifests_dir = Path(
        os.environ.get("ProgramData", r"C:\ProgramData")
    ) / "Epic" / "EpicGamesLauncher" / "Data" / "Manifests"
    if not manifests_dir.is_dir():
        return []

    dirs: list[str] = []
    seen: set[str] = set()
    for item_file in manifests_dir.glob("*.item"):
        try:
            data = json.loads(item_file.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        loc = data.get("InstallLocation")
        if isinstance(loc, str) and loc.strip():
            norm = normalize_win_path(loc.strip())
            if os.path.isdir(norm) and norm.lower() not in seen:
                seen.add(norm.lower())
                dirs.append(norm)
    return dirs


def discover_default_watch_dirs() -> list[str]:
    """Динамически собрать существующие каталоги игр и программ на текущем ПК."""
    candidates: list[str] = []

    _, steam_libs = discover_steam_libraries()
    for lib in steam_libs:
        common_dir = os.path.join(lib, "steamapps", "common")
        if os.path.isdir(common_dir):
            candidates.append(common_dir)

    candidates.extend(discover_epic_install_dirs())

    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    local_app = os.environ.get("LOCALAPPDATA", "")

    candidates.extend([pf, pf86])
    if local_app:
        candidates.append(os.path.join(local_app, "Programs"))
    candidates.append(os.path.join(pf, "Electronic Arts", "EA Desktop"))
    if local_app:
        candidates.append(os.path.join(local_app, "Microsoft", "OneDrive"))

    result: list[str] = []
    seen: set[str] = set()
    for path in candidates:
        if not path:
            continue
        norm = normalize_win_path(path)
        key = norm.lower()
        if key not in seen and os.path.isdir(norm):
            seen.add(key)
            result.append(norm)
    return result


def discover_amnezia_exe() -> str:
    """Найти путь к AmneziaVPN.exe на текущем ПК."""
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    local_app = os.environ.get("LOCALAPPDATA", "")

    candidates = [
        os.path.join(pf, "AmneziaVPN", "AmneziaVPN.exe"),
        os.path.join(pf86, "AmneziaVPN", "AmneziaVPN.exe"),
    ]
    if local_app:
        candidates.append(os.path.join(local_app, "Programs", "AmneziaVPN", "AmneziaVPN.exe"))

    for c in candidates:
        if os.path.isfile(c):
            return normalize_win_path(c)
    return normalize_win_path(candidates[0])


def find_matching_except_apps(
    existing_except_apps: list[dict],
    protected_names: set[str],
    protected_substrings: list[str],
    protected_keywords: list[str] | None = None,
) -> list[str]:
    """Найти пути в ExceptApps, совпадающие с пользовательскими VPN-приложениями."""
    norm_names = {n.lower() for n in protected_names if n}
    norm_substrings = [s.lower().replace("/", "\\") for s in protected_substrings if s]
    norm_keywords = [k.lower() for k in (protected_keywords or []) if k]

    matches: set[str] = set()
    for entry in existing_except_apps:
        raw_path = entry.get("appPath", "")
        if not raw_path:
            continue
        win_path = normalize_win_path(raw_path)
        file_name = os.path.basename(win_path).lower()
        path_lower = win_path.lower()

        if file_name in norm_names:
            matches.add(win_path)
            continue
        if any(sub in path_lower for sub in norm_substrings):
            matches.add(win_path)
            continue
        if any(kw in path_lower for kw in norm_keywords):
            matches.add(win_path)

    return sorted(matches, key=str.lower)


def scan_initial_games_and_launchers(
    protected_names: set[str],
    protected_substrings: list[str],
    noise_re: re.Pattern[str],
    existing_except_apps: list[dict],
    extra_dirs: list[str] | None = None,
    protected_keywords: list[str] | None = None,
) -> list[Candidate]:
    """Целевое сканирование уже установленных игр и лаунчеров для первого запуска."""
    norm_protected = {n.lower() for n in protected_names}
    norm_substrings = [s.lower().replace("/", "\\") for s in protected_substrings]
    norm_keywords = [k.lower() for k in (protected_keywords or []) if k]

    existing_lower: set[str] = set()
    for entry in existing_except_apps:
        raw_path = entry.get("appPath", "")
        if raw_path:
            existing_lower.add(normalize_win_path(raw_path).lower())

    found_paths: set[str] = set()

    if extra_dirs is not None:
        target_dirs = list(extra_dirs)
        steam_root = None
    else:
        steam_root, steam_libs = discover_steam_libraries()
        target_dirs = [os.path.join(lib, "steamapps", "common") for lib in steam_libs]
        target_dirs.extend(discover_epic_install_dirs())

        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        target_dirs.extend(
            [
                os.path.join(pf, "Electronic Arts", "EA Desktop"),
                os.path.join(pf86, "Ubisoft", "Ubisoft Game Launcher"),
                os.path.join(pf86, "Battle.net"),
                r"C:\Riot Games",
                os.path.join(pf, "qBittorrent"),
            ]
        )

    found_paths.update(
        scan_executables(
            watch_dirs=target_dirs,
            max_depth=4,
            protected_names=norm_protected,
            protected_substrings=norm_substrings,
            noise_re=noise_re,
            protected_keywords=norm_keywords,
        )
    )

    if steam_root:
        steam_core_files = [
            os.path.join(steam_root, "steam.exe"),
            os.path.join(steam_root, "bin", "cef", "cef.win64", "steamwebhelper.exe"),
            os.path.join(steam_root, "bin", "SteamService.exe"),
        ]
        for s_exe in steam_core_files:
            if os.path.isfile(s_exe):
                norm_s = normalize_win_path(s_exe)
                if not _is_filtered(
                    norm_s,
                    os.path.basename(norm_s),
                    norm_protected,
                    norm_substrings,
                    noise_re,
                    protected_keywords=norm_keywords,
                ):
                    found_paths.add(norm_s)

    candidates: list[Candidate] = []
    for exe in found_paths:
        if exe.lower() in existing_lower:
            continue
        candidates.append(
            Candidate(
                path=exe,
                name=os.path.basename(exe),
                kind="new",
                replaces_path=None,
            )
        )

    candidates.sort(key=lambda c: (c.name.lower(), c.path.lower()))
    return candidates
