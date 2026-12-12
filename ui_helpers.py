"""Вспомогательные UI-утилиты (DWM, Treeview, pill-переключатели, формат миллисекунд)."""

from __future__ import annotations

import ctypes
import os
import sys
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Any, Callable

import customtkinter as ctk

from amnezia_registry import SplitTunnelHealth
from i18n import normalize_lang, t
from ping_tester import (
    GAMING_PRESET_SERVERS,
    CurrentVpnProbe,
    PingResult,
    PingServer,
    calc_jitter,
    format_ping_report,
    measure_servers_parallel,
    parse_conf_file,
    parse_conf_files_in_dir,
    parse_server_input,
    probe_current_vpn,
    single_ping_probe,
)
from scanner import (
    Candidate,
    find_removed_except_apps,
    group_candidates_by_app,
    normalize_win_path,
    parse_protected_input,
)
from themes import (
    DEFAULT_THEME,
    SUPPORTED_THEMES,
    THEME_DISPLAY_NAMES,
    ThemePalette,
    get_theme,
)
from win_utils import (
    APP_VERSION,
    BUILTIN_SCENARIO_KEYS,
    BUILTIN_SCENARIOS,
    ActivityEvent,
    AmneziaStatus,
    NetworkDiagnostics,
    RunningApp,
    UpdateInfo,
    VPN_APP_PRESETS,
    Win32DropTarget,
    extract_exe_paths_from_drop,
    list_running_apps,
)



def _apply_windows_titlebar_theme(win: tk.Misc, pal: ThemePalette) -> None:
    """Применить светлый/тёмный режим и цвет заголовка Windows (DWM)."""
    try:
        win.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(win.winfo_id()) or win.winfo_id()
        dwmapi = ctypes.windll.dwmapi
        dark_val = ctypes.c_int(1 if pal.dwm_dark else 0)
        for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE
            dwmapi.DwmSetWindowAttribute(
                hwnd, attr, ctypes.byref(dark_val), ctypes.sizeof(dark_val)
            )
        caption_bgr = ctypes.c_int(pal.dwm_caption_bgr)
        dwmapi.DwmSetWindowAttribute(
            hwnd, 35, ctypes.byref(caption_bgr), ctypes.sizeof(caption_bgr)
        )
    except Exception:
        pass


def _configure_treeview_style(root: tk.Misc, pal: ThemePalette) -> None:
    """Настроить ttk.Treeview в цветах активной темы."""
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure(
        "Cyber.Treeview",
        background=pal.card_bg,
        fieldbackground=pal.card_bg,
        foreground=pal.text_primary,
        borderwidth=0,
        relief="flat",
        rowheight=28,
        font=("Segoe UI", 10),
    )
    style.map(
        "Cyber.Treeview",
        background=[("selected", pal.row_sel)],
        foreground=[("selected", pal.text_primary)],
    )
    style.configure(
        "Cyber.Treeview.Heading",
        background=pal.nav_bg,
        foreground=pal.text_muted,
        borderwidth=0,
        relief="flat",
        font=("Segoe UI", 9, "bold"),
        padding=(6, 6),
    )
    style.map(
        "Cyber.Treeview.Heading",
        background=[("active", pal.card_hover)],
        foreground=[("active", pal.accent)],
    )


def _create_pill_group(
    parent: tk.Misc,
    options: list[tuple[str, str]],
    active_key: str,
    on_select: Callable[[str], None],
    pal: ThemePalette,
    *,
    height: int = 28,
    font_size: int = 11,
    width: int = 0,
    use_secondary: bool = False,
) -> tuple[ctk.CTkFrame, dict[str, ctk.CTkButton]]:
    """Создать контейнер с переключаемыми pill-кнопками."""
    shell = ctk.CTkFrame(
        parent,
        fg_color=pal.input_bg,
        border_color=pal.border,
        border_width=1,
        corner_radius=8,
    )
    buttons: dict[str, ctk.CTkButton] = {}
    for key, label in options:
        btn = ctk.CTkButton(
            shell,
            text=label,
            height=height,
            width=width,
            corner_radius=6,
            border_width=0,
            font=("Segoe UI", font_size, "bold"),
            command=lambda k=key: on_select(k),
        )
        btn.pack(side="left", padx=2, pady=2)
        buttons[key] = btn
    _style_pill_group(shell, buttons, active_key, pal, use_secondary=use_secondary)
    return shell, buttons


def _style_pill_group(
    shell: ctk.CTkFrame,
    buttons: dict[str, ctk.CTkButton],
    active_key: str,
    pal: ThemePalette,
    *,
    use_secondary: bool = False,
) -> None:
    """Обновить цвета pill-переключателя под активную тему и выбранный ключ."""
    shell.configure(fg_color=pal.input_bg, border_color=pal.border)
    active_bg = pal.secondary if use_secondary else pal.accent
    active_hover = pal.secondary_hover if use_secondary else pal.accent_hover
    active_fg = pal.secondary_text if use_secondary else pal.accent_text
    for key, btn in buttons.items():
        if key == active_key:
            btn.configure(fg_color=active_bg, hover_color=active_hover, text_color=active_fg)
        else:
            btn.configure(fg_color="transparent", hover_color=pal.card_hover, text_color=pal.text_muted)


def _latency_tag(ms: float | None) -> str:
    if ms is None:
        return "ping_bad"
    if ms < 70.0:
        return "ping_good"
    if ms < 150.0:
        return "ping_medium"
    return "ping_bad"


def _fmt_ms(ms: float | None) -> str:
    if ms is None:
        return "—"
    return f"{ms:.0f} ms"


