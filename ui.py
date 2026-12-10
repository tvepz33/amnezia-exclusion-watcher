"""Современный интерфейс (3 темы) на базе customtkinter + Windows DWM."""

from __future__ import annotations

import ctypes
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable

import customtkinter as ctk

from i18n import normalize_lang, t
from ping_tester import (
    CurrentVpnProbe,
    PingResult,
    PingServer,
    measure_servers_parallel,
    parse_conf_file,
    parse_conf_files_in_dir,
    parse_server_input,
    probe_current_vpn,
)
from scanner import Candidate, parse_protected_input
from themes import (
    DEFAULT_THEME,
    SUPPORTED_THEMES,
    THEME_DISPLAY_NAMES,
    ThemePalette,
    get_theme,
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
    """Создать контейнер с переключаемыми pill-кнопками вместо CTkSegmentedButton."""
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


def ask_user_confirmation(
    candidates: list[Candidate],
    lang: str = "ru",
    parent: tk.Misc | None = None,
    theme: str = DEFAULT_THEME,
) -> tuple[str, list[Candidate], list[Candidate], bool]:
    """Показать окно выбора кандидатов и вернуть (действие, выбранные, невыбранные, перезапуск)."""
    lang = normalize_lang(lang)
    pal = get_theme(theme)
    owns_root = parent is None
    if owns_root:
        ctk.set_appearance_mode(pal.appearance_mode)

    result: dict[str, object] = {
        "action": "defer",
        "selected": [],
        "unselected": [],
        "restart": False,
    }

    win: ctk.CTk | ctk.CTkToplevel = (
        ctk.CTk(fg_color=pal.win_bg) if owns_root else ctk.CTkToplevel(parent, fg_color=pal.win_bg)
    )
    win.title(t("confirm_title", lang))
    win.geometry("780x500")
    win.minsize(660, 400)
    if not owns_root and parent is not None:
        try:
            if parent.winfo_viewable():
                win.transient(parent)
        except tk.TclError:
            pass
    _apply_windows_titlebar_theme(win, pal)
    win.attributes("-topmost", True)

    ctk.CTkLabel(
        win,
        text=t("confirm_header", lang, count=len(candidates)),
        text_color=pal.text_primary,
        font=("Segoe UI", 13),
        wraplength=730,
        justify="left",
        anchor="w",
    ).pack(fill="x", padx=16, pady=(14, 8))

    scroll = ctk.CTkScrollableFrame(
        win,
        fg_color=pal.card_bg,
        border_color=pal.border,
        border_width=1,
        corner_radius=12,
    )
    scroll.pack(fill="both", expand=True, padx=16, pady=4)

    vars_and_candidates: list[tuple[tk.BooleanVar, Candidate]] = []
    for cand in candidates:
        var = tk.BooleanVar(value=True)
        vars_and_candidates.append((var, cand))

        row = ctk.CTkFrame(scroll, fg_color=pal.row_bg, corner_radius=8)
        row.pack(fill="x", padx=6, pady=4)

        tag = t("tag_updated", lang) if cand.kind == "updated" else t("tag_new", lang)
        ctk.CTkCheckBox(
            row,
            text=f"{tag}  {cand.name}",
            variable=var,
            fg_color=pal.accent,
            hover_color=pal.accent_hover,
            checkmark_color=pal.accent_text,
            text_color=pal.text_primary,
            font=("Segoe UI", 12, "bold"),
        ).pack(anchor="w", padx=10, pady=(8, 2))

        detail_text = t("detail_path", lang, path=cand.path)
        if cand.replaces_path:
            detail_text += t("detail_replaces", lang, old_path=cand.replaces_path)
        ctk.CTkLabel(
            row,
            text=detail_text,
            text_color=pal.text_muted,
            font=("Consolas", 11),
            justify="left",
            anchor="w",
        ).pack(anchor="w", padx=34, pady=(0, 8))

    opts = ctk.CTkFrame(win, fg_color="transparent")
    opts.pack(fill="x", padx=16, pady=(8, 4))

    restart_var = tk.BooleanVar(value=True)
    ctk.CTkCheckBox(
        opts,
        text=t("confirm_restart_cb", lang),
        variable=restart_var,
        fg_color=pal.accent,
        hover_color=pal.accent_hover,
        checkmark_color=pal.accent_text,
        text_color=pal.text_primary,
        font=("Segoe UI", 12),
    ).pack(side="left")

    def _set_all(val: bool) -> None:
        for v, _ in vars_and_candidates:
            v.set(val)

    ctk.CTkButton(
        opts,
        text=t("btn_deselect_all", lang),
        width=110,
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_primary,
        command=lambda: _set_all(False),
    ).pack(side="right", padx=(6, 0))
    ctk.CTkButton(
        opts,
        text=t("btn_select_all", lang),
        width=110,
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_primary,
        command=lambda: _set_all(True),
    ).pack(side="right")

    btns = ctk.CTkFrame(win, fg_color="transparent")
    btns.pack(fill="x", padx=16, pady=(8, 14))

    def _apply() -> None:
        result["action"] = "apply"
        result["selected"] = [c for v, c in vars_and_candidates if v.get()]
        result["unselected"] = [c for v, c in vars_and_candidates if not v.get()]
        result["restart"] = bool(restart_var.get())
        win.destroy()

    def _ignore_all() -> None:
        result["action"] = "ignore"
        result["selected"] = []
        result["unselected"] = list(candidates)
        result["restart"] = False
        win.destroy()

    def _defer() -> None:
        result["action"] = "defer"
        result["selected"] = []
        result["unselected"] = []
        result["restart"] = False
        win.destroy()

    ctk.CTkButton(
        btns,
        text=t("btn_add_selected", lang),
        fg_color=pal.accent,
        hover_color=pal.accent_hover,
        text_color=pal.accent_text,
        font=("Segoe UI", 12, "bold"),
        command=_apply,
    ).pack(side="left", padx=(0, 8))
    ctk.CTkButton(
        btns,
        text=t("btn_ignore_all", lang),
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_muted,
        command=_ignore_all,
    ).pack(side="left")
    ctk.CTkButton(
        btns,
        text=t("btn_defer", lang),
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_primary,
        command=_defer,
    ).pack(side="right")

    win.protocol("WM_DELETE_WINDOW", _defer)
    win.lift()
    win.focus_force()
    if owns_root:
        win.mainloop()
    elif parent is not None:
        win.grab_set()
        parent.wait_window(win)

    return (
        str(result["action"]),
        list(result["selected"]),  # type: ignore[arg-type]
        list(result["unselected"]),  # type: ignore[arg-type]
        bool(result["restart"]),
    )


def show_info(title: str, message: str, parent: tk.Misc | None = None) -> None:
    """Показать простое информационное сообщение пользователю."""
    if parent is not None:
        try:
            if parent.winfo_viewable():
                messagebox.showinfo(title, message, parent=parent)
                return
        except tk.TclError:
            pass
        messagebox.showinfo(title, message)
        return

    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    messagebox.showinfo(title, message, parent=root)
    root.destroy()


def ask_first_run_setup(
    autostart_default: bool = True,
    initial_scan_default: bool = True,
    initial_lang: str | None = None,
    theme: str = DEFAULT_THEME,
) -> tuple[bool, bool, bool, str]:
    """Показать приветственное окно при первом запуске и вернуть (подтверждено, автозапуск, поиск_игр, язык)."""
    start_lang = normalize_lang(initial_lang)
    pal = get_theme(theme)
    ctk.set_appearance_mode(pal.appearance_mode)

    result: dict[str, object] = {
        "confirmed": False,
        "autostart": autostart_default,
        "initial_scan": initial_scan_default,
        "lang": start_lang,
    }

    root = ctk.CTk(fg_color=pal.win_bg)
    root.geometry("600x370")
    root.resizable(False, False)
    _apply_windows_titlebar_theme(root, pal)
    root.attributes("-topmost", True)

    top_bar = ctk.CTkFrame(root, fg_color=pal.nav_bg, corner_radius=0)
    top_bar.pack(fill="x")
    lang_lbl = ctk.CTkLabel(
        top_bar,
        text=t("first_run_lang_label", start_lang),
        text_color=pal.text_muted,
        font=("Segoe UI", 12),
    )
    lang_lbl.pack(side="left", padx=(18, 10), pady=10)

    cur_lang = [start_lang]

    def _on_lang_pick(code: str) -> None:
        _apply_language(code)

    lang_shell, lang_btns = _create_pill_group(
        top_bar,
        [("ru", "Русский"), ("en", "English")],
        start_lang,
        _on_lang_pick,
        pal,
        height=26,
        font_size=11,
        width=82,
    )
    lang_shell.pack(side="left", pady=10)

    card = ctk.CTkFrame(
        root, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
    )
    card.pack(fill="both", expand=True, padx=16, pady=14)

    desc = ctk.CTkLabel(
        card,
        text="",
        text_color=pal.text_primary,
        font=("Segoe UI", 12),
        wraplength=530,
        justify="left",
        anchor="w",
    )
    desc.pack(fill="x", padx=16, pady=(14, 12))

    autostart_var = tk.BooleanVar(value=autostart_default)
    autostart_cb = ctk.CTkCheckBox(
        card,
        text="",
        variable=autostart_var,
        fg_color=pal.accent,
        hover_color=pal.accent_hover,
        checkmark_color=pal.accent_text,
        text_color=pal.text_primary,
    )
    autostart_cb.pack(anchor="w", padx=16, pady=(0, 10))

    initial_scan_var = tk.BooleanVar(value=initial_scan_default)
    initial_scan_cb = ctk.CTkCheckBox(
        card,
        text="",
        variable=initial_scan_var,
        fg_color=pal.accent,
        hover_color=pal.accent_hover,
        checkmark_color=pal.accent_text,
        text_color=pal.text_primary,
    )
    initial_scan_cb.pack(anchor="w", padx=16, pady=(0, 10))

    btns = ctk.CTkFrame(root, fg_color="transparent")
    btns.pack(fill="x", padx=16, pady=(0, 16))

    def _apply_language(lang_code: str) -> None:
        cur = normalize_lang(lang_code)
        cur_lang[0] = cur
        _style_pill_group(lang_shell, lang_btns, cur, pal)
        root.title(t("first_run_title", cur))
        lang_lbl.configure(text=t("first_run_lang_label", cur))
        desc.configure(text=t("first_run_desc", cur))
        autostart_cb.configure(text=t("first_run_autostart", cur))
        initial_scan_cb.configure(text=t("first_run_initial_scan", cur))
        start_btn.configure(text=t("first_run_start_btn", cur))

    def _start() -> None:
        result["confirmed"] = True
        result["autostart"] = bool(autostart_var.get())
        result["initial_scan"] = bool(initial_scan_var.get())
        result["lang"] = cur_lang[0]
        root.destroy()

    def _cancel() -> None:
        result["confirmed"] = False
        root.destroy()

    start_btn = ctk.CTkButton(
        btns,
        text="",
        fg_color=pal.accent,
        hover_color=pal.accent_hover,
        text_color=pal.accent_text,
        font=("Segoe UI", 12, "bold"),
        width=140,
        command=_start,
    )
    start_btn.pack(side="right")
    _apply_language(start_lang)

    root.protocol("WM_DELETE_WINDOW", _cancel)
    root.lift()
    root.focus_force()
    root.mainloop()

    return (
        bool(result["confirmed"]),
        bool(result["autostart"]),
        bool(result["initial_scan"]),
        str(result["lang"]),
    )


def manage_vpn_apps_dialog(
    exe_names: list[str],
    keywords: list[str],
    lang: str = "ru",
    theme: str = DEFAULT_THEME,
) -> tuple[bool, list[str], list[str], bool]:
    """Автономное окно управления приложениями через VPN (для CLI --vpn-apps)."""
    lang = normalize_lang(lang)
    pal = get_theme(theme)
    ctk.set_appearance_mode(pal.appearance_mode)

    entries: list[tuple[str, str]] = [
        ("exe", e) for e in sorted({x.strip().lower() for x in exe_names if x.strip()})
    ] + [
        ("keyword", k) for k in sorted({x.strip().lower() for x in keywords if x.strip()})
    ]

    result: dict[str, object] = {
        "saved": False,
        "exes": list(exe_names),
        "keywords": list(keywords),
        "sync_amnezia": False,
    }

    root = ctk.CTk(fg_color=pal.win_bg)
    root.title(t("vpn_apps_title", lang))
    root.geometry("660x520")
    root.minsize(560, 420)
    _apply_windows_titlebar_theme(root, pal)
    root.attributes("-topmost", True)

    ctk.CTkLabel(
        root,
        text=t("vpn_apps_header", lang),
        text_color=pal.text_primary,
        font=("Segoe UI", 12),
        wraplength=620,
        justify="left",
        anchor="w",
    ).pack(fill="x", padx=16, pady=(14, 8))

    in_row = ctk.CTkFrame(root, fg_color="transparent")
    in_row.pack(fill="x", padx=16, pady=(0, 4))

    entry_var = tk.StringVar()
    entry_box = ctk.CTkEntry(
        in_row,
        textvariable=entry_var,
        fg_color=pal.input_bg,
        border_color=pal.border,
        text_color=pal.text_primary,
        height=34,
    )
    entry_box.pack(side="left", fill="x", expand=True, padx=(0, 8))

    ctk.CTkLabel(
        root,
        text=t("vpn_apps_hint", lang),
        text_color=pal.text_muted,
        font=("Segoe UI", 11),
        wraplength=620,
        justify="left",
        anchor="w",
    ).pack(fill="x", padx=16, pady=(0, 8))

    scroll = ctk.CTkScrollableFrame(
        root,
        fg_color=pal.card_bg,
        border_color=pal.border,
        border_width=1,
        corner_radius=12,
    )
    scroll.pack(fill="both", expand=True, padx=16, pady=(0, 8))

    def _refresh() -> None:
        for child in scroll.winfo_children():
            child.destroy()
        for idx, (kind, val) in enumerate(entries):
            row = ctk.CTkFrame(scroll, fg_color=pal.row_bg, corner_radius=8)
            row.pack(fill="x", padx=6, pady=3)
            ctk.CTkLabel(
                row,
                text=val,
                font=("Consolas", 12, "bold"),
                text_color=pal.text_primary,
            ).pack(side="left", padx=(10, 8), pady=6)
            badge_bg = pal.badge_primary_bg if kind == "exe" else pal.badge_secondary_bg
            badge_fg = pal.badge_primary_fg if kind == "exe" else pal.badge_secondary_fg
            badge_txt = t("badge_exe", lang) if kind == "exe" else t("badge_keyword", lang)
            ctk.CTkLabel(
                row,
                text=badge_txt,
                fg_color=badge_bg,
                text_color=badge_fg,
                corner_radius=6,
                font=("Segoe UI", 10, "bold"),
                padx=8,
                pady=2,
            ).pack(side="left")
            ctk.CTkButton(
                row,
                text="✕",
                width=28,
                height=24,
                fg_color="transparent",
                hover_color=pal.danger,
                text_color=pal.ping_bad,
                command=lambda i=idx: _remove_at(i),
            ).pack(side="right", padx=6)

    def _remove_at(idx: int) -> None:
        if 0 <= idx < len(entries):
            entries.pop(idx)
            _refresh()

    def _add_raw(raw_text: str) -> None:
        parsed = parse_protected_input(raw_text)
        if parsed is None:
            messagebox.showwarning(
                t("warn_invalid_title", lang), t("warn_invalid_msg", lang), parent=root
            )
            return
        if parsed in entries:
            messagebox.showinfo(
                t("info_duplicate_title", lang),
                t("info_duplicate_msg", lang, item=parsed[1]),
                parent=root,
            )
            entry_var.set("")
            return
        entries.append(parsed)
        entries.sort(key=lambda item: (0 if item[0] == "exe" else 1, item[1]))
        _refresh()
        entry_var.set("")

    def _on_add() -> None:
        _add_raw(entry_var.get())
        entry_box.focus_set()

    def _on_browse() -> None:
        fp = filedialog.askopenfilename(
            parent=root,
            title=t("browse_exe_title", lang),
            filetypes=[(t("browse_filter_exe", lang), "*.exe"), (t("browse_filter_all", lang), "*.*")],
        )
        if fp:
            _add_raw(fp)

    ctk.CTkButton(
        in_row,
        text=t("btn_add", lang),
        fg_color=pal.accent,
        hover_color=pal.accent_hover,
        text_color=pal.accent_text,
        font=("Segoe UI", 12, "bold"),
        width=96,
        height=34,
        command=_on_add,
    ).pack(side="left", padx=(0, 6))
    ctk.CTkButton(
        in_row,
        text=t("btn_browse_exe", lang),
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_primary,
        width=116,
        height=34,
        command=_on_browse,
    ).pack(side="left")

    entry_box.bind("<Return>", lambda _e: _on_add())
    _refresh()

    sync_var = tk.BooleanVar(value=True)
    ctk.CTkSwitch(
        root,
        text=t("vpn_apps_sync_cb", lang),
        variable=sync_var,
        progress_color=pal.accent,
        button_color=pal.text_primary,
        text_color=pal.text_primary,
    ).pack(anchor="w", padx=16, pady=(2, 8))

    btns = ctk.CTkFrame(root, fg_color="transparent")
    btns.pack(fill="x", padx=16, pady=(4, 14))

    def _save() -> None:
        result["saved"] = True
        result["exes"] = [v for k, v in entries if k == "exe"]
        result["keywords"] = [v for k, v in entries if k == "keyword"]
        result["sync_amnezia"] = bool(sync_var.get())
        root.destroy()

    def _cancel() -> None:
        result["saved"] = False
        root.destroy()

    ctk.CTkButton(
        btns,
        text=t("btn_cancel", lang),
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_primary,
        command=_cancel,
    ).pack(side="right")
    ctk.CTkButton(
        btns,
        text=t("btn_save", lang),
        fg_color=pal.success,
        hover_color=pal.success_hover,
        text_color="#FFFFFF",
        font=("Segoe UI", 12, "bold"),
        command=_save,
    ).pack(side="right", padx=(0, 8))

    root.protocol("WM_DELETE_WINDOW", _cancel)
    root.lift()
    root.focus_force()
    entry_box.focus_set()
    root.mainloop()

    return (
        bool(result["saved"]),
        list(result["exes"]),  # type: ignore[arg-type]
        list(result["keywords"]),  # type: ignore[arg-type]
        bool(result["sync_amnezia"]),
    )


def ping_tester_dialog(
    servers: list[PingServer],
    on_save_servers: Callable[[list[PingServer]], None],
    lang: str = "ru",
    theme: str = DEFAULT_THEME,
) -> None:
    """Автономное окно тестирования пинга (для CLI --ping)."""
    lang = normalize_lang(lang)
    pal = get_theme(theme)
    ctk.set_appearance_mode(pal.appearance_mode)

    current_servers: list[PingServer] = list(servers)
    last_results: dict[tuple[str, int | None], PingResult] = {}
    current_history: list[CurrentVpnProbe] = []
    alive = [True]

    root = ctk.CTk(fg_color=pal.win_bg)
    root.title(t("ping_title", lang))
    root.geometry("820x560")
    root.minsize(700, 480)
    _apply_windows_titlebar_theme(root, pal)
    _configure_treeview_style(root, pal)
    root.attributes("-topmost", True)

    status_var = tk.StringVar(value=t("ping_status_idle", lang))

    def _safe_after(fn: Callable[[], None]) -> None:
        if not alive[0]:
            return
        try:
            root.after(0, fn)
        except tk.TclError:
            pass

    top_row = ctk.CTkFrame(root, fg_color="transparent")
    top_row.pack(fill="x", padx=16, pady=(14, 8))

    stack = ctk.CTkFrame(root, fg_color="transparent")
    frame_cur = ctk.CTkFrame(stack, fg_color="transparent")
    frame_srv = ctk.CTkFrame(stack, fg_color="transparent")

    def _switch_mode(mode_key: str) -> None:
        _style_pill_group(mode_shell, mode_btns, mode_key, pal, use_secondary=True)
        if mode_key == "cur":
            frame_srv.pack_forget()
            frame_cur.pack(fill="both", expand=True)
        else:
            frame_cur.pack_forget()
            frame_srv.pack(fill="both", expand=True)

    mode_shell, mode_btns = _create_pill_group(
        top_row,
        [("cur", t("ping_tab_current", lang)), ("srv", t("ping_tab_servers", lang))],
        "cur",
        _switch_mode,
        pal,
        height=28,
        font_size=11,
        use_secondary=True,
    )
    mode_shell.pack(side="left")

    ctk.CTkLabel(top_row, textvariable=status_var, text_color=pal.text_muted).pack(side="right")

    stack.pack(fill="both", expand=True, padx=16, pady=(0, 6))
    frame_cur.pack(fill="both", expand=True)

    # Вкладка 1: Текущий VPN
    ctk.CTkLabel(
        frame_cur,
        text=t("ping_current_desc", lang),
        text_color=pal.text_muted,
        wraplength=760,
        justify="left",
        anchor="w",
    ).pack(fill="x", pady=(0, 8))

    cur_bar = ctk.CTkFrame(frame_cur, fg_color="transparent")
    cur_bar.pack(fill="x", pady=(0, 8))

    cur_wrap = ctk.CTkFrame(
        frame_cur, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
    )
    cur_wrap.pack(fill="both", expand=True)

    cur_cols = ("time", "location", "ip", "avg", "cf", "google", "discord", "telegram")
    cur_tree = ttk.Treeview(cur_wrap, columns=cur_cols, show="headings", style="Cyber.Treeview")
    cur_scroll = ttk.Scrollbar(cur_wrap, orient=tk.VERTICAL, command=cur_tree.yview)
    cur_tree.configure(yscrollcommand=cur_scroll.set)
    cur_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 0), pady=4)
    cur_scroll.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 4), pady=4)

    cur_tree.tag_configure("ping_good", foreground=pal.ping_good)
    cur_tree.tag_configure("ping_medium", foreground=pal.ping_med)
    cur_tree.tag_configure("ping_bad", foreground=pal.ping_bad)

    cur_headings = {
        "time": (t("ping_col_time", lang), 72, tk.CENTER),
        "location": (t("ping_col_location", lang), 160, tk.W),
        "ip": (t("ping_col_ip", lang), 115, tk.W),
        "avg": (t("ping_col_avg", lang) + " ▼", 85, tk.CENTER),
        "cf": ("Cloudflare", 80, tk.CENTER),
        "google": ("Google", 75, tk.CENTER),
        "discord": ("Discord", 75, tk.CENTER),
        "telegram": ("Telegram", 80, tk.CENTER),
    }
    for col, (title_txt, width, anchor) in cur_headings.items():
        cur_tree.heading(col, text=title_txt)
        cur_tree.column(col, width=width, minwidth=60, anchor=anchor)

    def _render_cur() -> None:
        cur_tree.delete(*cur_tree.get_children())
        for probe in current_history:
            avg_txt = _fmt_ms(probe.avg_ms) if probe.avg_ms is not None else t("ping_unreachable", lang)
            vals = (
                probe.timestamp,
                probe.location,
                probe.ip,
                avg_txt,
                _fmt_ms(probe.targets.get("Cloudflare")),
                _fmt_ms(probe.targets.get("Google")),
                _fmt_ms(probe.targets.get("Discord")),
                _fmt_ms(probe.targets.get("Telegram")),
            )
            cur_tree.insert("", tk.END, values=vals, tags=(_latency_tag(probe.avg_ms),))

    def _sort_cur() -> None:
        current_history.sort(
            key=lambda p: (
                1 if p.avg_ms is None else 0,
                p.avg_ms if p.avg_ms is not None else float("inf"),
            )
        )
        _render_cur()

    cur_tree.heading("avg", command=_sort_cur)

    def _run_cur_probe() -> None:
        test_cur_btn.configure(state="disabled")
        status_var.set(t("ping_status_testing_current", lang))

        def _worker() -> None:
            probe = probe_current_vpn(count=3)

            def _apply() -> None:
                if not alive[0]:
                    return
                current_history.insert(0, probe)
                _render_cur()
                test_cur_btn.configure(state="normal")
                status_var.set(t("ping_status_done", lang))

            _safe_after(_apply)

        threading.Thread(target=_worker, daemon=True).start()

    test_cur_btn = ctk.CTkButton(
        cur_bar,
        text=t("ping_btn_test_current", lang),
        fg_color=pal.accent,
        hover_color=pal.accent_hover,
        text_color=pal.accent_text,
        font=("Segoe UI", 12, "bold"),
        command=_run_cur_probe,
    )
    test_cur_btn.pack(side="left", padx=(0, 8))
    ctk.CTkButton(
        cur_bar,
        text=t("ping_btn_clear_history", lang),
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_primary,
        command=lambda: (current_history.clear(), _render_cur()),
    ).pack(side="left")

    # Вкладка 2: Мои серверы / .conf
    ctk.CTkLabel(
        frame_srv,
        text=t("ping_servers_desc", lang),
        text_color=pal.text_muted,
        wraplength=760,
        justify="left",
        anchor="w",
    ).pack(fill="x", pady=(0, 8))

    add_row = ctk.CTkFrame(frame_srv, fg_color="transparent")
    add_row.pack(fill="x", pady=(0, 4))
    name_var = tk.StringVar()
    addr_var = tk.StringVar()

    ctk.CTkEntry(
        add_row,
        textvariable=name_var,
        placeholder_text=t("ping_lbl_name", lang).rstrip(":"),
        fg_color=pal.input_bg,
        border_color=pal.border,
        text_color=pal.text_primary,
        width=150,
    ).pack(side="left", padx=(0, 6))
    addr_entry = ctk.CTkEntry(
        add_row,
        textvariable=addr_var,
        placeholder_text=t("ping_lbl_addr", lang).rstrip(":"),
        fg_color=pal.input_bg,
        border_color=pal.border,
        text_color=pal.text_primary,
    )
    addr_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))

    srv_tools = ctk.CTkFrame(frame_srv, fg_color="transparent")
    srv_tools.pack(fill="x", pady=(2, 8))

    srv_wrap = ctk.CTkFrame(
        frame_srv, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
    )
    srv_wrap.pack(fill="both", expand=True)

    srv_cols = ("name", "address", "ping", "min", "loss", "method")
    srv_tree = ttk.Treeview(
        srv_wrap, columns=srv_cols, show="headings", style="Cyber.Treeview", selectmode="extended"
    )
    srv_scroll = ttk.Scrollbar(srv_wrap, orient=tk.VERTICAL, command=srv_tree.yview)
    srv_tree.configure(yscrollcommand=srv_scroll.set)
    srv_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 0), pady=4)
    srv_scroll.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 4), pady=4)

    srv_tree.tag_configure("ping_good", foreground=pal.ping_good)
    srv_tree.tag_configure("ping_medium", foreground=pal.ping_med)
    srv_tree.tag_configure("ping_bad", foreground=pal.ping_bad)
    srv_tree.tag_configure("ping_idle", foreground=pal.text_muted)

    for col, (title_txt, width, anchor) in {
        "name": (t("ping_col_server", lang), 185, tk.W),
        "address": (t("ping_col_address", lang), 215, tk.W),
        "ping": (t("ping_col_ping", lang), 95, tk.CENTER),
        "min": (t("ping_col_min", lang), 80, tk.CENTER),
        "loss": (t("ping_col_loss", lang), 75, tk.CENTER),
        "method": (t("ping_col_method", lang), 75, tk.CENTER),
    }.items():
        srv_tree.heading(col, text=title_txt)
        srv_tree.column(col, width=width, minwidth=60, anchor=anchor)

    def _skey(srv: PingServer) -> tuple[str, int | None]:
        return (srv.host.lower(), srv.port)

    def _render_srv() -> None:
        srv_tree.delete(*srv_tree.get_children())
        for idx, srv in enumerate(current_servers):
            res = last_results.get(_skey(srv))
            if res is None:
                vals = (srv.name, srv.address_label(), "—", "—", "—", "—")
                tag = "ping_idle"
            else:
                ptxt = _fmt_ms(res.avg_ms) if res.avg_ms is not None else t("ping_unreachable", lang)
                vals = (
                    srv.name,
                    srv.address_label(),
                    ptxt,
                    _fmt_ms(res.min_ms),
                    f"{res.loss_pct}%",
                    res.method,
                )
                tag = _latency_tag(res.avg_ms)
            srv_tree.insert("", tk.END, iid=str(idx), values=vals, tags=(tag,))

    def _add_unique(items: list[PingServer]) -> int:
        keys = {_skey(s) for s in current_servers}
        added = 0
        for item in items:
            if _skey(item) not in keys:
                keys.add(_skey(item))
                current_servers.append(item)
                added += 1
        if added > 0:
            on_save_servers(list(current_servers))
            _render_srv()
        return added

    def _on_add_srv() -> None:
        parsed = parse_server_input(name_var.get(), addr_var.get())
        if parsed is None:
            messagebox.showwarning(
                t("ping_warn_bad_server_title", lang), t("ping_warn_bad_server_msg", lang), parent=root
            )
            return
        _add_unique([parsed])
        name_var.set("")
        addr_var.set("")

    def _on_import_files() -> None:
        paths = filedialog.askopenfilenames(
            parent=root,
            title=t("ping_browse_conf_title", lang),
            filetypes=[(t("ping_filter_conf", lang), "*.conf"), (t("browse_filter_all", lang), "*.*")],
        )
        if not paths:
            return
        added = _add_unique([s for p in paths if (s := parse_conf_file(p)) is not None])
        msg = t("ping_info_imported_msg", lang, added=added) if added else t("ping_info_no_conf_msg", lang)
        messagebox.showinfo(t("ping_info_imported_title", lang), msg, parent=root)

    def _on_import_dir() -> None:
        dp = filedialog.askdirectory(parent=root, title=t("ping_browse_dir_title", lang))
        if not dp:
            return
        added = _add_unique(parse_conf_files_in_dir(dp))
        msg = t("ping_info_imported_msg", lang, added=added) if added else t("ping_info_no_conf_msg", lang)
        messagebox.showinfo(t("ping_info_imported_title", lang), msg, parent=root)

    def _on_remove_srv() -> None:
        sel = srv_tree.selection()
        if not sel:
            return
        for idx in sorted({int(i) for i in sel}, reverse=True):
            if 0 <= idx < len(current_servers):
                rem = current_servers.pop(idx)
                last_results.pop(_skey(rem), None)
        on_save_servers(list(current_servers))
        _render_srv()

    def _on_ping_all() -> None:
        if not current_servers:
            messagebox.showinfo(t("app_title", lang), t("ping_no_servers_msg", lang), parent=root)
            return
        snap = list(current_servers)
        ping_all_btn.configure(state="disabled")
        status_var.set(t("ping_status_testing_servers", lang, count=len(snap)))

        def _worker() -> None:
            results = measure_servers_parallel(snap, count=3)

            def _apply() -> None:
                if not alive[0]:
                    return
                for res in results:
                    last_results[_skey(res.server)] = res
                current_servers.sort(
                    key=lambda s: (
                        1 if (r := last_results.get(_skey(s))) is None or r.avg_ms is None else 0,
                        r.avg_ms
                        if (r := last_results.get(_skey(s))) and r.avg_ms is not None
                        else float("inf"),
                        s.name.lower(),
                    )
                )
                _render_srv()
                ping_all_btn.configure(state="normal")
                status_var.set(t("ping_status_done", lang))

            _safe_after(_apply)

        threading.Thread(target=_worker, daemon=True).start()

    ctk.CTkButton(
        add_row,
        text=t("ping_btn_add_server", lang),
        fg_color=pal.accent,
        hover_color=pal.accent_hover,
        text_color=pal.accent_text,
        font=("Segoe UI", 12, "bold"),
        width=90,
        command=_on_add_srv,
    ).pack(side="left")
    addr_entry.bind("<Return>", lambda _e: _on_add_srv())

    for txt_key, cmd in [
        ("ping_btn_import_conf", _on_import_files),
        ("ping_btn_import_dir", _on_import_dir),
        ("ping_btn_remove_server", _on_remove_srv),
    ]:
        ctk.CTkButton(
            srv_tools,
            text=t(txt_key, lang),
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            command=cmd,
        ).pack(side="left", padx=(0, 6))

    ping_all_btn = ctk.CTkButton(
        srv_tools,
        text=t("ping_btn_test_all", lang),
        fg_color=pal.accent,
        hover_color=pal.accent_hover,
        text_color=pal.accent_text,
        font=("Segoe UI", 12, "bold"),
        command=_on_ping_all,
    )
    ping_all_btn.pack(side="right")
    _render_srv()

    bottom = ctk.CTkFrame(root, fg_color="transparent")
    bottom.pack(fill="x", padx=16, pady=(4, 14))

    def _close() -> None:
        alive[0] = False
        root.destroy()

    ctk.CTkButton(
        bottom,
        text=t("ping_btn_close", lang),
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_primary,
        command=_close,
    ).pack(side="right")
    root.protocol("WM_DELETE_WINDOW", _close)
    root.lift()
    root.focus_force()
    root.mainloop()


class MainAppWindow:
    """Единое главное окно с домашней страницей, 4 вкладками и живым переключением тем."""

    def __init__(
        self,
        *,
        get_snapshot: Callable[[], dict[str, Any]],
        on_change_language: Callable[[str], None],
        on_save_vpn_apps: Callable[[list[str], list[str], bool], str],
        on_save_ping_servers: Callable[[list[PingServer]], None],
        on_save_settings: Callable[[int, bool, bool, bool, str], None],
        on_scan_now: Callable[[], None],
        on_scan_initial_games: Callable[[], None],
        on_open_config: Callable[[], None],
        on_open_folder: Callable[[], None],
        on_quit_app: Callable[[], None],
        on_change_theme: Callable[[str], None] | None = None,
        icon_path: Path | None = None,
        initial_tab: int = 0,
        start_hidden: bool = False,
    ) -> None:
        self._get_snapshot = get_snapshot
        self._on_change_language = on_change_language
        self._on_change_theme = on_change_theme
        self._on_save_vpn_apps = on_save_vpn_apps
        self._on_save_ping_servers = on_save_ping_servers
        self._on_save_settings = on_save_settings
        self._on_scan_now = on_scan_now
        self._on_scan_initial_games = on_scan_initial_games
        self._on_open_config = on_open_config
        self._on_open_folder = on_open_folder
        self._on_quit_app = on_quit_app

        self._alive = True
        self.active_tab_index = 0
        snap = self._get_snapshot()
        self.lang = normalize_lang(snap.get("lang"))
        self.pal = get_theme(snap.get("theme"))
        self.theme_key = self.pal.key

        ctk.set_appearance_mode(self.pal.appearance_mode)
        self.root = ctk.CTk(fg_color=self.pal.win_bg)
        self.root.geometry("900x635")
        self.root.minsize(800, 560)
        if icon_path is not None and icon_path.is_file():
            try:
                self.root.iconbitmap(str(icon_path))
            except tk.TclError:
                pass
        _apply_windows_titlebar_theme(self.root, self.pal)
        _configure_treeview_style(self.root, self.pal)

        self._autostart_var = tk.BooleanVar(value=bool(snap.get("autostart_enabled", False)))
        self._auto_remove_var = tk.BooleanVar(value=bool(snap.get("auto_remove_deleted", True)))
        self._restart_auto_remove_var = tk.BooleanVar(
            value=bool(snap.get("restart_on_auto_remove", False))
        )
        interval_min = max(1, round(int(snap.get("poll_interval_seconds", 3600)) / 60))
        self._interval_var = tk.StringVar(value=str(interval_min))
        self._theme_display_var = tk.StringVar(value=self.pal.name)

        self._vpn_entries: list[tuple[str, str]] = []
        self._ping_servers: list[PingServer] = []
        self._ping_results: dict[tuple[str, int | None], PingResult] = {}
        self._current_vpn_history: list[CurrentVpnProbe] = []
        self._ping_sub_mode = "cur"

        self._build_header_and_nav()

        self._pages_container = ctk.CTkFrame(self.root, fg_color="transparent")
        self._pages_container.pack(fill="both", expand=True, padx=16, pady=(10, 14))

        self._pages: list[ctk.CTkFrame] = [
            ctk.CTkFrame(self._pages_container, fg_color="transparent"),
            ctk.CTkFrame(self._pages_container, fg_color="transparent"),
            ctk.CTkFrame(self._pages_container, fg_color="transparent"),
            ctk.CTkFrame(self._pages_container, fg_color="transparent"),
        ]

        self._build_home_tab()
        self._build_vpn_tab()
        self._build_ping_tab()
        self._build_settings_tab()

        self.root.protocol("WM_DELETE_WINDOW", self.hide)

        self._load_snapshot_into_widgets(snap)
        self.set_language(self.lang, notify_callback=False)
        self._apply_theme()
        self.select_tab(initial_tab)

        if start_hidden:
            self.root.withdraw()

    def tab_count(self) -> int:
        return len(self._pages)

    def get_tab_title(self, index: int) -> str:
        if 0 <= index < len(self._nav_buttons):
            return str(self._nav_buttons[index].cget("text"))
        return ""

    def _build_header_and_nav(self) -> None:
        pal = self.pal
        self._top_shell = ctk.CTkFrame(self.root, fg_color=pal.nav_bg, corner_radius=0)
        self._top_shell.pack(fill="x")

        title_row = ctk.CTkFrame(self._top_shell, fg_color="transparent")
        title_row.pack(fill="x", padx=18, pady=(12, 6))

        left = ctk.CTkFrame(title_row, fg_color="transparent")
        left.pack(side="left", fill="x", expand=True)

        title_inner = ctk.CTkFrame(left, fg_color="transparent")
        title_inner.pack(anchor="w")

        self._header_title_lbl = ctk.CTkLabel(
            title_inner,
            text="AmneziaVPN Exclusion Watcher",
            font=("Segoe UI", 16, "bold"),
            text_color=pal.text_primary,
        )
        self._header_title_lbl.pack(side="left")

        self._version_badge = ctk.CTkLabel(
            title_inner,
            text="v1.4",
            fg_color=pal.badge_primary_bg,
            text_color=pal.badge_primary_fg,
            corner_radius=10,
            font=("Segoe UI", 10, "bold"),
            padx=8,
            pady=2,
        )
        self._version_badge.pack(side="left", padx=(8, 0))

        right_controls = ctk.CTkFrame(title_row, fg_color="transparent")
        right_controls.pack(side="right")

        self._header_theme_lbl = ctk.CTkLabel(
            right_controls,
            text="",
            text_color=pal.text_muted,
            font=("Segoe UI", 11),
        )
        self._header_theme_lbl.pack(side="left", padx=(0, 6))

        self._header_theme_menu = ctk.CTkOptionMenu(
            right_controls,
            values=[THEME_DISPLAY_NAMES[k] for k in SUPPORTED_THEMES],
            variable=self._theme_display_var,
            width=155,
            height=28,
            font=("Segoe UI", 11, "bold"),
            fg_color=pal.card_bg,
            button_color=pal.border,
            button_hover_color=pal.card_hover,
            dropdown_fg_color=pal.card_bg,
            dropdown_hover_color=pal.card_hover,
            dropdown_text_color=pal.text_primary,
            text_color=pal.text_primary,
            command=lambda val: self.set_theme(val, notify_callback=True),
        )
        self._header_theme_menu.pack(side="left", padx=(0, 10))

        self._header_lang_shell, self._header_lang_btns = _create_pill_group(
            right_controls,
            [("ru", "RU"), ("en", "EN")],
            self.lang,
            lambda code: self.set_language(code, notify_callback=True),
            pal,
            height=24,
            font_size=11,
            width=38,
        )
        self._header_lang_shell.pack(side="left")

        pill_row = ctk.CTkFrame(self._top_shell, fg_color="transparent")
        pill_row.pack(fill="x", padx=18, pady=(4, 12))

        self._nav_buttons: list[ctk.CTkButton] = []
        for idx in range(4):
            btn = ctk.CTkButton(
                pill_row,
                text="",
                corner_radius=16,
                height=32,
                font=("Segoe UI", 12, "bold"),
                command=lambda i=idx: self.select_tab(i),
            )
            btn.pack(side="left", padx=(0, 8))
            self._nav_buttons.append(btn)

        self._nav_divider = ctk.CTkFrame(
            self._top_shell, fg_color=pal.border, height=1, corner_radius=0
        )
        self._nav_divider.pack(fill="x")

    def _update_nav_pills(self) -> None:
        pal = self.pal
        tab_keys = ("tab_home", "tab_vpn_apps", "tab_ping", "tab_settings")
        for idx, btn in enumerate(self._nav_buttons):
            active = idx == self.active_tab_index
            btn.configure(
                text=t(tab_keys[idx], self.lang),
                fg_color=pal.accent if active else pal.card_bg,
                hover_color=pal.accent_hover if active else pal.card_hover,
                text_color=pal.accent_text if active else pal.text_muted,
                border_width=0 if active else 1,
                border_color=pal.border,
            )

    def _build_home_tab(self) -> None:
        page = self._pages[0]
        pal = self.pal

        kpi_grid = ctk.CTkFrame(page, fg_color="transparent")
        kpi_grid.pack(fill="x", pady=(0, 10))
        kpi_grid.columnconfigure((0, 1, 2), weight=1, uniform="kpi")

        self._kpi_cards: list[ctk.CTkFrame] = []
        self._kpi_stripes: list[ctk.CTkFrame] = []
        self._kpi_title_labels: list[tuple[str, ctk.CTkLabel]] = []
        self._kpi_value_labels: list[ctk.CTkLabel] = []

        kpi_keys = ("kpi_bypass", "kpi_vpn", "kpi_servers")
        for idx, key in enumerate(kpi_keys):
            card = ctk.CTkFrame(
                kpi_grid, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
            )
            card.grid(
                row=0, column=idx, sticky="nsew", padx=(0 if idx == 0 else 6, 6 if idx < 2 else 0)
            )
            stripe = ctk.CTkFrame(card, fg_color=pal.kpi_stripes[idx], height=3, corner_radius=2)
            stripe.pack(fill="x", padx=12, pady=(8, 4))

            lbl = ctk.CTkLabel(card, text="", text_color=pal.text_muted, font=("Segoe UI", 11))
            lbl.pack(anchor="w", padx=14)
            val = ctk.CTkLabel(
                card,
                text="0",
                text_color=pal.success if idx == 1 else pal.text_primary,
                font=("Segoe UI", 24, "bold"),
            )
            val.pack(anchor="w", padx=14, pady=(0, 10))

            self._kpi_cards.append(card)
            self._kpi_stripes.append(stripe)
            self._kpi_title_labels.append((key, lbl))
            self._kpi_value_labels.append(val)

        self._home_status_card = ctk.CTkFrame(
            page, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
        )
        self._home_status_card.pack(fill="x", pady=(0, 12))

        self._home_status_dot = ctk.CTkLabel(
            self._home_status_card, text="●", text_color=pal.success, font=("Segoe UI", 13)
        )
        self._home_status_dot.pack(side="left", padx=(14, 6), pady=10)

        self._home_status_lbl = ctk.CTkLabel(
            self._home_status_card, text="", text_color=pal.text_primary, font=("Segoe UI", 12)
        )
        self._home_status_lbl.pack(side="left", pady=10)

        self._home_autostart_sw = ctk.CTkSwitch(
            self._home_status_card,
            text="",
            variable=self._autostart_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_muted,
            font=("Segoe UI", 11),
            command=lambda: self._on_save_settings_clicked(show_feedback=False),
        )
        self._home_autostart_sw.pack(side="right", padx=14, pady=10)

        self._home_actions_title_lbl = ctk.CTkLabel(
            page, text="", text_color=pal.text_muted, font=("Segoe UI", 11, "bold")
        )
        self._home_actions_title_lbl.pack(anchor="w", pady=(0, 6))

        cards_grid = ctk.CTkFrame(page, fg_color="transparent")
        cards_grid.pack(fill="both", expand=True)
        cards_grid.columnconfigure((0, 1), weight=1, uniform="cards")
        cards_grid.rowconfigure((0, 1, 2), weight=1)

        # slot_role: "primary" | "secondary" | "success"
        card_specs: list[tuple[str, str, str, str, Callable[[], None]]] = [
            ("home_go_vpn_apps", "home_go_vpn_apps_desc", "btn_open_card", "primary", lambda: self.select_tab(1)),
            ("home_go_ping", "home_go_ping_desc", "btn_open_card", "secondary", lambda: self.select_tab(2)),
            ("home_go_settings", "home_go_settings_desc", "btn_open_card", "primary", lambda: self.select_tab(3)),
            ("home_btn_scan_now", "home_btn_scan_now_desc", "btn_scan_card", "success", self._on_scan_now),
            ("home_btn_scan_games", "home_btn_scan_games_desc", "btn_scan_card", "secondary", self._on_scan_initial_games),
            ("home_btn_open_folder", "home_btn_open_folder_desc", "btn_open_card", "primary", self._on_open_folder),
        ]

        self._home_cards: list[
            tuple[str, str, str, str, ctk.CTkFrame, ctk.CTkFrame, ctk.CTkLabel, ctk.CTkLabel, ctk.CTkButton]
        ] = []
        for idx, (t_key, d_key, b_key, role, cmd) in enumerate(card_specs):
            r, c = divmod(idx, 2)
            box = ctk.CTkFrame(
                cards_grid, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
            )
            box.grid(
                row=r, column=c, sticky="nsew", padx=(0 if c == 0 else 6, 6 if c == 0 else 0), pady=4
            )

            bar = ctk.CTkFrame(box, fg_color=pal.accent, width=4, corner_radius=2)
            bar.pack(side="left", fill="y", padx=(8, 10), pady=10)

            txt_col = ctk.CTkFrame(box, fg_color="transparent")
            txt_col.pack(side="left", fill="both", expand=True, pady=8)

            t_lbl = ctk.CTkLabel(
                txt_col, text="", text_color=pal.text_primary, font=("Segoe UI", 12, "bold"), anchor="w"
            )
            t_lbl.pack(anchor="w")
            d_lbl = ctk.CTkLabel(
                txt_col,
                text="",
                text_color=pal.text_muted,
                font=("Segoe UI", 11),
                wraplength=240,
                justify="left",
                anchor="w",
            )
            d_lbl.pack(anchor="w", pady=(2, 0))

            cta = ctk.CTkButton(
                box,
                text="",
                width=84,
                height=28,
                corner_radius=8,
                font=("Segoe UI", 11, "bold"),
                command=cmd,
            )
            cta.pack(side="right", padx=12)

            self._home_cards.append((t_key, d_key, b_key, role, box, bar, t_lbl, d_lbl, cta))

        self._home_hint_lbl = ctk.CTkLabel(
            page, text="", text_color=pal.text_muted, font=("Segoe UI", 11)
        )
        self._home_hint_lbl.pack(anchor="w", pady=(6, 0))

    def _build_vpn_tab(self) -> None:
        page = self._pages[1]
        pal = self.pal

        self._vpn_header_lbl = ctk.CTkLabel(
            page,
            text="",
            text_color=pal.text_primary,
            font=("Segoe UI", 12),
            wraplength=820,
            justify="left",
            anchor="w",
        )
        self._vpn_header_lbl.pack(fill="x", pady=(0, 8))

        in_row = ctk.CTkFrame(page, fg_color="transparent")
        in_row.pack(fill="x", pady=(0, 4))

        self._vpn_entry_var = tk.StringVar()
        self._vpn_entry = ctk.CTkEntry(
            in_row,
            textvariable=self._vpn_entry_var,
            fg_color=pal.input_bg,
            border_color=pal.border,
            text_color=pal.text_primary,
            height=34,
        )
        self._vpn_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self._vpn_entry.bind("<Return>", lambda _e: self._vpn_add_clicked())

        self._vpn_add_btn = ctk.CTkButton(
            in_row,
            text="",
            fg_color=pal.accent,
            hover_color=pal.accent_hover,
            text_color=pal.accent_text,
            font=("Segoe UI", 12, "bold"),
            width=100,
            height=34,
            command=self._vpn_add_clicked,
        )
        self._vpn_add_btn.pack(side="left", padx=(0, 6))

        self._vpn_browse_btn = ctk.CTkButton(
            in_row,
            text="",
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            width=120,
            height=34,
            command=self._vpn_browse_clicked,
        )
        self._vpn_browse_btn.pack(side="left")

        self._vpn_hint_lbl = ctk.CTkLabel(
            page,
            text="",
            text_color=pal.text_muted,
            font=("Segoe UI", 11),
            wraplength=820,
            justify="left",
            anchor="w",
        )
        self._vpn_hint_lbl.pack(fill="x", pady=(0, 8))

        self._vpn_scroll = ctk.CTkScrollableFrame(
            page,
            fg_color=pal.card_bg,
            border_color=pal.border,
            border_width=1,
            corner_radius=12,
        )
        self._vpn_scroll.pack(fill="both", expand=True, pady=(0, 8))

        bottom_row = ctk.CTkFrame(page, fg_color="transparent")
        bottom_row.pack(fill="x")

        self._vpn_sync_var = tk.BooleanVar(value=True)
        self._vpn_sync_sw = ctk.CTkSwitch(
            bottom_row,
            text="",
            variable=self._vpn_sync_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._vpn_sync_sw.pack(side="left")

        self._vpn_save_btn = ctk.CTkButton(
            bottom_row,
            text="",
            fg_color=pal.success,
            hover_color=pal.success_hover,
            text_color="#FFFFFF",
            font=("Segoe UI", 12, "bold"),
            height=34,
            command=self._vpn_save_clicked,
        )
        self._vpn_save_btn.pack(side="right")

        self._vpn_status_lbl = ctk.CTkLabel(
            page, text="", text_color=pal.ping_good, font=("Segoe UI", 11), anchor="w"
        )
        self._vpn_status_lbl.pack(fill="x", pady=(4, 0))

    def _build_ping_tab(self) -> None:
        page = self._pages[2]
        pal = self.pal

        top_bar = ctk.CTkFrame(page, fg_color="transparent")
        top_bar.pack(fill="x", pady=(0, 8))

        self._ping_mode_shell, self._ping_mode_btns = _create_pill_group(
            top_bar,
            [("cur", ""), ("srv", "")],
            self._ping_sub_mode,
            self._on_ping_mode_changed,
            pal,
            height=28,
            font_size=11,
            use_secondary=True,
        )
        self._ping_mode_shell.pack(side="left")

        self._ping_status_var = tk.StringVar(value="")
        self._ping_status_lbl = ctk.CTkLabel(
            top_bar, textvariable=self._ping_status_var, text_color=pal.text_muted, font=("Segoe UI", 11)
        )
        self._ping_status_lbl.pack(side="right")

        self._ping_stack = ctk.CTkFrame(page, fg_color="transparent")
        self._ping_stack.pack(fill="both", expand=True)

        self._ping_frame_cur = ctk.CTkFrame(self._ping_stack, fg_color="transparent")
        self._ping_frame_srv = ctk.CTkFrame(self._ping_stack, fg_color="transparent")
        self._ping_frame_cur.pack(fill="both", expand=True)

        # Подвкладка 1: Текущий VPN
        self._ping_cur_desc_lbl = ctk.CTkLabel(
            self._ping_frame_cur,
            text="",
            text_color=pal.text_muted,
            wraplength=820,
            justify="left",
            anchor="w",
        )
        self._ping_cur_desc_lbl.pack(fill="x", pady=(0, 8))

        cur_bar = ctk.CTkFrame(self._ping_frame_cur, fg_color="transparent")
        cur_bar.pack(fill="x", pady=(0, 8))

        self._ping_cur_btn = ctk.CTkButton(
            cur_bar,
            text="",
            fg_color=pal.accent,
            hover_color=pal.accent_hover,
            text_color=pal.accent_text,
            font=("Segoe UI", 12, "bold"),
            command=self._run_current_probe,
        )
        self._ping_cur_btn.pack(side="left", padx=(0, 8))

        self._ping_cur_clear_btn = ctk.CTkButton(
            cur_bar,
            text="",
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            command=self._clear_current_history,
        )
        self._ping_cur_clear_btn.pack(side="left")

        self._cur_wrap = ctk.CTkFrame(
            self._ping_frame_cur,
            fg_color=pal.card_bg,
            border_color=pal.border,
            border_width=1,
            corner_radius=12,
        )
        self._cur_wrap.pack(fill="both", expand=True)

        cur_cols = ("time", "location", "ip", "avg", "cf", "google", "discord", "telegram")
        self._cur_tree = ttk.Treeview(
            self._cur_wrap,
            columns=cur_cols,
            show="headings",
            style="Cyber.Treeview",
            selectmode="browse",
        )
        cur_scroll = ttk.Scrollbar(self._cur_wrap, orient=tk.VERTICAL, command=self._cur_tree.yview)
        self._cur_tree.configure(yscrollcommand=cur_scroll.set)
        self._cur_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 0), pady=4)
        cur_scroll.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 4), pady=4)

        for col, (w, anc) in {
            "time": (72, tk.CENTER),
            "location": (160, tk.W),
            "ip": (115, tk.W),
            "avg": (85, tk.CENTER),
            "cf": (80, tk.CENTER),
            "google": (75, tk.CENTER),
            "discord": (75, tk.CENTER),
            "telegram": (80, tk.CENTER),
        }.items():
            self._cur_tree.column(col, width=w, minwidth=60, anchor=anc)

        # Подвкладка 2: Мои серверы / .conf
        self._ping_srv_desc_lbl = ctk.CTkLabel(
            self._ping_frame_srv,
            text="",
            text_color=pal.text_muted,
            wraplength=820,
            justify="left",
            anchor="w",
        )
        self._ping_srv_desc_lbl.pack(fill="x", pady=(0, 8))

        add_row = ctk.CTkFrame(self._ping_frame_srv, fg_color="transparent")
        add_row.pack(fill="x", pady=(0, 4))

        self._srv_name_var = tk.StringVar()
        self._srv_addr_var = tk.StringVar()

        self._srv_name_entry = ctk.CTkEntry(
            add_row,
            textvariable=self._srv_name_var,
            fg_color=pal.input_bg,
            border_color=pal.border,
            text_color=pal.text_primary,
            width=160,
        )
        self._srv_name_entry.pack(side="left", padx=(0, 6))

        self._srv_addr_entry = ctk.CTkEntry(
            add_row,
            textvariable=self._srv_addr_var,
            fg_color=pal.input_bg,
            border_color=pal.border,
            text_color=pal.text_primary,
        )
        self._srv_addr_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))

        self._srv_add_btn = ctk.CTkButton(
            add_row,
            text="",
            fg_color=pal.accent,
            hover_color=pal.accent_hover,
            text_color=pal.accent_text,
            font=("Segoe UI", 12, "bold"),
            width=95,
            command=self._on_add_ping_server,
        )
        self._srv_add_btn.pack(side="left")

        self._srv_hint_lbl = ctk.CTkLabel(
            self._ping_frame_srv, text="", text_color=pal.text_muted, font=("Segoe UI", 11), anchor="w"
        )
        self._srv_hint_lbl.pack(fill="x", pady=(0, 6))

        srv_tools = ctk.CTkFrame(self._ping_frame_srv, fg_color="transparent")
        srv_tools.pack(fill="x", pady=(0, 8))

        self._srv_import_conf_btn = ctk.CTkButton(
            srv_tools,
            text="",
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            command=self._on_import_conf_files,
        )
        self._srv_import_conf_btn.pack(side="left", padx=(0, 6))

        self._srv_import_dir_btn = ctk.CTkButton(
            srv_tools,
            text="",
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            command=self._on_import_conf_dir,
        )
        self._srv_import_dir_btn.pack(side="left", padx=(0, 6))

        self._srv_remove_btn = ctk.CTkButton(
            srv_tools,
            text="",
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.ping_bad,
            command=self._on_remove_ping_servers,
        )
        self._srv_remove_btn.pack(side="left")

        self._srv_ping_all_btn = ctk.CTkButton(
            srv_tools,
            text="",
            fg_color=pal.accent,
            hover_color=pal.accent_hover,
            text_color=pal.accent_text,
            font=("Segoe UI", 12, "bold"),
            command=self._on_ping_all_servers,
        )
        self._srv_ping_all_btn.pack(side="right")

        self._srv_wrap = ctk.CTkFrame(
            self._ping_frame_srv,
            fg_color=pal.card_bg,
            border_color=pal.border,
            border_width=1,
            corner_radius=12,
        )
        self._srv_wrap.pack(fill="both", expand=True)

        srv_cols = ("name", "address", "ping", "min", "loss", "method")
        self._srv_tree = ttk.Treeview(
            self._srv_wrap,
            columns=srv_cols,
            show="headings",
            style="Cyber.Treeview",
            selectmode="extended",
        )
        srv_scroll = ttk.Scrollbar(self._srv_wrap, orient=tk.VERTICAL, command=self._srv_tree.yview)
        self._srv_tree.configure(yscrollcommand=srv_scroll.set)
        self._srv_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 0), pady=4)
        srv_scroll.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 4), pady=4)

        for col, (w, anc) in {
            "name": (185, tk.W),
            "address": (215, tk.W),
            "ping": (95, tk.CENTER),
            "min": (80, tk.CENTER),
            "loss": (75, tk.CENTER),
            "method": (75, tk.CENTER),
        }.items():
            self._srv_tree.column(col, width=w, minwidth=60, anchor=anc)

        self._srv_addr_entry.bind("<Return>", lambda _e: self._on_add_ping_server())
        self._srv_name_entry.bind("<Return>", lambda _e: self._on_add_ping_server())
        self._srv_tree.bind("<Delete>", lambda _e: self._on_remove_ping_servers())

    def _build_settings_tab(self) -> None:
        page = self._pages[3]
        pal = self.pal

        self._settings_header_lbl = ctk.CTkLabel(
            page, text="", text_color=pal.text_muted, font=("Segoe UI", 12), anchor="w"
        )
        self._settings_header_lbl.pack(fill="x", pady=(0, 10))

        self._settings_card = ctk.CTkFrame(
            page, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
        )
        self._settings_card.pack(fill="x", pady=(0, 14))

        self._settings_autostart_sw = ctk.CTkSwitch(
            self._settings_card,
            text="",
            variable=self._autostart_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._settings_autostart_sw.pack(anchor="w", padx=16, pady=(14, 10))

        int_row = ctk.CTkFrame(self._settings_card, fg_color="transparent")
        int_row.pack(fill="x", padx=16, pady=(0, 10))
        self._settings_interval_lbl = ctk.CTkLabel(int_row, text="", text_color=pal.text_primary)
        self._settings_interval_lbl.pack(side="left", padx=(0, 10))
        self._settings_interval_menu = ctk.CTkOptionMenu(
            int_row,
            variable=self._interval_var,
            values=["15", "30", "60", "180", "360"],
            fg_color=pal.input_bg,
            button_color=pal.border,
            button_hover_color=pal.card_hover,
            dropdown_fg_color=pal.card_bg,
            dropdown_hover_color=pal.card_hover,
            dropdown_text_color=pal.text_primary,
            text_color=pal.text_primary,
            width=90,
        )
        self._settings_interval_menu.pack(side="left", padx=(0, 8))
        self._settings_interval_unit_lbl = ctk.CTkLabel(int_row, text="", text_color=pal.text_muted)
        self._settings_interval_unit_lbl.pack(side="left")

        self._settings_auto_remove_sw = ctk.CTkSwitch(
            self._settings_card,
            text="",
            variable=self._auto_remove_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._settings_auto_remove_sw.pack(anchor="w", padx=16, pady=(0, 10))

        self._settings_restart_auto_remove_sw = ctk.CTkSwitch(
            self._settings_card,
            text="",
            variable=self._restart_auto_remove_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._settings_restart_auto_remove_sw.pack(anchor="w", padx=16, pady=(0, 10))

        lang_row = ctk.CTkFrame(self._settings_card, fg_color="transparent")
        lang_row.pack(fill="x", padx=16, pady=(0, 10))
        self._settings_lang_lbl = ctk.CTkLabel(lang_row, text="", text_color=pal.text_primary)
        self._settings_lang_lbl.pack(side="left", padx=(0, 12))
        self._settings_lang_shell, self._settings_lang_btns = _create_pill_group(
            lang_row,
            [("ru", "Русский"), ("en", "English")],
            self.lang,
            lambda code: self.set_language(code, notify_callback=True),
            pal,
            height=26,
            font_size=11,
            width=84,
        )
        self._settings_lang_shell.pack(side="left")

        theme_row = ctk.CTkFrame(self._settings_card, fg_color="transparent")
        theme_row.pack(fill="x", padx=16, pady=(0, 14))
        self._settings_theme_lbl = ctk.CTkLabel(theme_row, text="", text_color=pal.text_primary)
        self._settings_theme_lbl.pack(side="left", padx=(0, 12))
        self._settings_theme_shell, self._settings_theme_btns = _create_pill_group(
            theme_row,
            [(k, THEME_DISPLAY_NAMES[k]) for k in SUPPORTED_THEMES],
            self.theme_key,
            lambda th: self.set_theme(th, notify_callback=True),
            pal,
            height=26,
            font_size=11,
            width=128,
        )
        self._settings_theme_shell.pack(side="left")

        save_row = ctk.CTkFrame(page, fg_color="transparent")
        save_row.pack(fill="x", pady=(0, 14))
        self._settings_save_btn = ctk.CTkButton(
            save_row,
            text="",
            fg_color=pal.accent,
            hover_color=pal.accent_hover,
            text_color=pal.accent_text,
            font=("Segoe UI", 12, "bold"),
            height=34,
            command=self._on_save_settings_clicked,
        )
        self._settings_save_btn.pack(side="left")
        self._settings_status_lbl = ctk.CTkLabel(
            save_row, text="", text_color=pal.ping_good, font=("Segoe UI", 11)
        )
        self._settings_status_lbl.pack(side="left", padx=(12, 0))

        bottom_btns = ctk.CTkFrame(page, fg_color="transparent")
        bottom_btns.pack(fill="x", pady=(4, 0))

        self._settings_open_cfg_btn = ctk.CTkButton(
            bottom_btns,
            text="",
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            command=self._on_open_config,
        )
        self._settings_open_cfg_btn.pack(side="left", padx=(0, 8))

        self._settings_open_dir_btn = ctk.CTkButton(
            bottom_btns,
            text="",
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            command=self._on_open_folder,
        )
        self._settings_open_dir_btn.pack(side="left")

        self._settings_quit_btn = ctk.CTkButton(
            bottom_btns,
            text="",
            fg_color=pal.danger,
            hover_color=pal.danger_hover,
            text_color="#FFFFFF",
            font=("Segoe UI", 12, "bold"),
            command=self._on_quit_app,
        )
        self._settings_quit_btn.pack(side="right")

    def _safe_after(self, fn: Callable[[], None]) -> None:
        if not self._alive:
            return
        try:
            self.root.after(0, fn)
        except tk.TclError:
            pass

    def _on_ping_mode_changed(self, mode_key: str) -> None:
        self._ping_sub_mode = "cur" if mode_key == "cur" else "srv"
        _style_pill_group(
            self._ping_mode_shell,
            self._ping_mode_btns,
            self._ping_sub_mode,
            self.pal,
            use_secondary=True,
        )
        if self._ping_sub_mode == "cur":
            self._ping_frame_srv.pack_forget()
            self._ping_frame_cur.pack(fill="both", expand=True)
        else:
            self._ping_frame_cur.pack_forget()
            self._ping_frame_srv.pack(fill="both", expand=True)

    def _load_snapshot_into_widgets(self, snap: dict[str, Any]) -> None:
        exes = sorted({str(e).strip().lower() for e in snap.get("vpn_exes", []) if str(e).strip()})
        kws = sorted({str(k).strip().lower() for k in snap.get("vpn_keywords", []) if str(k).strip()})
        self._vpn_entries = [("exe", e) for e in exes] + [("keyword", k) for k in kws]
        self._vpn_entries.sort(key=lambda item: (0 if item[0] == "exe" else 1, item[1]))
        self._refresh_vpn_list()

        servers: list[PingServer] = []
        for raw in snap.get("ping_servers", []):
            if isinstance(raw, PingServer):
                servers.append(raw)
            elif isinstance(raw, dict):
                srv = PingServer.from_dict(raw)
                if srv is not None:
                    servers.append(srv)
        self._ping_servers = servers
        self._render_ping_servers()

        self._autostart_var.set(bool(snap.get("autostart_enabled", False)))
        self._auto_remove_var.set(bool(snap.get("auto_remove_deleted", True)))
        self._restart_auto_remove_var.set(bool(snap.get("restart_on_auto_remove", False)))
        interval_min = max(1, round(int(snap.get("poll_interval_seconds", 3600)) / 60))
        self._interval_var.set(str(interval_min))

    def _refresh_vpn_list(self) -> None:
        pal = self.pal
        for child in self._vpn_scroll.winfo_children():
            child.destroy()
        for idx, (kind, val) in enumerate(self._vpn_entries):
            row = ctk.CTkFrame(self._vpn_scroll, fg_color=pal.row_bg, corner_radius=8)
            row.pack(fill="x", padx=6, pady=3)
            ctk.CTkLabel(
                row, text=val, font=("Consolas", 12, "bold"), text_color=pal.text_primary
            ).pack(side="left", padx=(10, 8), pady=6)
            badge_bg = pal.badge_primary_bg if kind == "exe" else pal.badge_secondary_bg
            badge_fg = pal.badge_primary_fg if kind == "exe" else pal.badge_secondary_fg
            badge_txt = t("badge_exe", self.lang) if kind == "exe" else t("badge_keyword", self.lang)
            ctk.CTkLabel(
                row,
                text=badge_txt,
                fg_color=badge_bg,
                text_color=badge_fg,
                corner_radius=6,
                font=("Segoe UI", 10, "bold"),
                padx=8,
                pady=2,
            ).pack(side="left")
            ctk.CTkButton(
                row,
                text="✕",
                width=28,
                height=24,
                fg_color="transparent",
                hover_color=pal.danger,
                text_color=pal.ping_bad,
                command=lambda i=idx: self._vpn_remove_at(i),
            ).pack(side="right", padx=6)

    def _vpn_remove_at(self, idx: int) -> None:
        if 0 <= idx < len(self._vpn_entries):
            self._vpn_entries.pop(idx)
            self._refresh_vpn_list()
            self._vpn_status_lbl.configure(text="")

    def _vpn_add_raw(self, raw_text: str) -> None:
        parsed = parse_protected_input(raw_text)
        if parsed is None:
            messagebox.showwarning(
                t("warn_invalid_title", self.lang),
                t("warn_invalid_msg", self.lang),
                parent=self.root,
            )
            return
        if parsed in self._vpn_entries:
            messagebox.showinfo(
                t("info_duplicate_title", self.lang),
                t("info_duplicate_msg", self.lang, item=parsed[1]),
                parent=self.root,
            )
            self._vpn_entry_var.set("")
            return
        self._vpn_entries.append(parsed)
        self._vpn_entries.sort(key=lambda item: (0 if item[0] == "exe" else 1, item[1]))
        self._refresh_vpn_list()
        self._vpn_entry_var.set("")
        self._vpn_status_lbl.configure(text="")

    def _vpn_add_clicked(self) -> None:
        self._vpn_add_raw(self._vpn_entry_var.get())
        self._vpn_entry.focus_set()

    def _vpn_browse_clicked(self) -> None:
        fp = filedialog.askopenfilename(
            parent=self.root,
            title=t("browse_exe_title", self.lang),
            filetypes=[
                (t("browse_filter_exe", self.lang), "*.exe"),
                (t("browse_filter_all", self.lang), "*.*"),
            ],
        )
        if fp:
            self._vpn_add_raw(fp)

    def _vpn_save_clicked(self) -> None:
        exes = [val for kind, val in self._vpn_entries if kind == "exe"]
        keywords = [val for kind, val in self._vpn_entries if kind == "keyword"]
        msg = self._on_save_vpn_apps(exes, keywords, bool(self._vpn_sync_var.get()))
        self._vpn_status_lbl.configure(text=msg.replace("\n", "  "))
        self.refresh_stats()

    @staticmethod
    def _srv_key(srv: PingServer) -> tuple[str, int | None]:
        return (srv.host.lower(), srv.port)

    def _render_current_history(self) -> None:
        self._cur_tree.delete(*self._cur_tree.get_children())
        for probe in self._current_vpn_history:
            avg_txt = (
                _fmt_ms(probe.avg_ms)
                if probe.avg_ms is not None
                else t("ping_unreachable", self.lang)
            )
            vals = (
                probe.timestamp,
                probe.location,
                probe.ip,
                avg_txt,
                _fmt_ms(probe.targets.get("Cloudflare")),
                _fmt_ms(probe.targets.get("Google")),
                _fmt_ms(probe.targets.get("Discord")),
                _fmt_ms(probe.targets.get("Telegram")),
            )
            self._cur_tree.insert("", tk.END, values=vals, tags=(_latency_tag(probe.avg_ms),))

    def _sort_current_by_avg(self) -> None:
        self._current_vpn_history.sort(
            key=lambda p: (
                1 if p.avg_ms is None else 0,
                p.avg_ms if p.avg_ms is not None else float("inf"),
            )
        )
        self._render_current_history()

    def _clear_current_history(self) -> None:
        self._current_vpn_history.clear()
        self._render_current_history()

    def _run_current_probe(self) -> None:
        self._ping_cur_btn.configure(state="disabled")
        self._ping_status_var.set(t("ping_status_testing_current", self.lang))

        def _worker() -> None:
            probe = probe_current_vpn(count=3)

            def _apply() -> None:
                if not self._alive:
                    return
                self._current_vpn_history.insert(0, probe)
                self._render_current_history()
                self._ping_cur_btn.configure(state="normal")
                self._ping_status_var.set(t("ping_status_done", self.lang))

            self._safe_after(_apply)

        threading.Thread(target=_worker, daemon=True).start()

    def _render_ping_servers(self) -> None:
        self._srv_tree.delete(*self._srv_tree.get_children())
        for idx, srv in enumerate(self._ping_servers):
            res = self._ping_results.get(self._srv_key(srv))
            if res is None:
                vals = (srv.name, srv.address_label(), "—", "—", "—", "—")
                tag = "ping_idle"
            else:
                ptxt = (
                    _fmt_ms(res.avg_ms)
                    if res.avg_ms is not None
                    else t("ping_unreachable", self.lang)
                )
                vals = (
                    srv.name,
                    srv.address_label(),
                    ptxt,
                    _fmt_ms(res.min_ms),
                    f"{res.loss_pct}%",
                    res.method,
                )
                tag = _latency_tag(res.avg_ms)
            self._srv_tree.insert("", tk.END, iid=str(idx), values=vals, tags=(tag,))

    def _add_ping_servers_unique(self, items: list[PingServer]) -> int:
        existing_keys = {self._srv_key(s) for s in self._ping_servers}
        added = 0
        for item in items:
            k = self._srv_key(item)
            if k not in existing_keys:
                existing_keys.add(k)
                self._ping_servers.append(item)
                added += 1
        if added > 0:
            self._on_save_ping_servers(list(self._ping_servers))
            self._render_ping_servers()
            self.refresh_stats()
        return added

    def _on_add_ping_server(self) -> None:
        parsed = parse_server_input(self._srv_name_var.get(), self._srv_addr_var.get())
        if parsed is None:
            messagebox.showwarning(
                t("ping_warn_bad_server_title", self.lang),
                t("ping_warn_bad_server_msg", self.lang),
                parent=self.root,
            )
            return
        self._add_ping_servers_unique([parsed])
        self._srv_name_var.set("")
        self._srv_addr_var.set("")
        self._srv_addr_entry.focus_set()

    def _on_import_conf_files(self) -> None:
        paths = filedialog.askopenfilenames(
            parent=self.root,
            title=t("ping_browse_conf_title", self.lang),
            filetypes=[
                (t("ping_filter_conf", self.lang), "*.conf"),
                (t("browse_filter_all", self.lang), "*.*"),
            ],
        )
        if not paths:
            return
        parsed = [srv for p in paths if (srv := parse_conf_file(p)) is not None]
        added = self._add_ping_servers_unique(parsed)
        msg = (
            t("ping_info_imported_msg", self.lang, added=added)
            if added > 0
            else t("ping_info_no_conf_msg", self.lang)
        )
        messagebox.showinfo(t("ping_info_imported_title", self.lang), msg, parent=self.root)

    def _on_import_conf_dir(self) -> None:
        dir_path = filedialog.askdirectory(
            parent=self.root,
            title=t("ping_browse_dir_title", self.lang),
        )
        if not dir_path:
            return
        parsed = parse_conf_files_in_dir(dir_path)
        added = self._add_ping_servers_unique(parsed)
        msg = (
            t("ping_info_imported_msg", self.lang, added=added)
            if added > 0
            else t("ping_info_no_conf_msg", self.lang)
        )
        messagebox.showinfo(t("ping_info_imported_title", self.lang), msg, parent=self.root)

    def _on_remove_ping_servers(self) -> None:
        sel = self._srv_tree.selection()
        if not sel:
            return
        for idx in sorted({int(i) for i in sel}, reverse=True):
            if 0 <= idx < len(self._ping_servers):
                removed = self._ping_servers.pop(idx)
                self._ping_results.pop(self._srv_key(removed), None)
        self._on_save_ping_servers(list(self._ping_servers))
        self._render_ping_servers()
        self.refresh_stats()

    def _on_ping_all_servers(self) -> None:
        if not self._ping_servers:
            messagebox.showinfo(
                t("app_title", self.lang), t("ping_no_servers_msg", self.lang), parent=self.root
            )
            return
        snapshot = list(self._ping_servers)
        self._srv_ping_all_btn.configure(state="disabled")
        self._ping_status_var.set(t("ping_status_testing_servers", self.lang, count=len(snapshot)))

        def _worker() -> None:
            results = measure_servers_parallel(snapshot, count=3)

            def _apply() -> None:
                if not self._alive:
                    return
                for res in results:
                    self._ping_results[self._srv_key(res.server)] = res
                self._ping_servers.sort(
                    key=lambda s: (
                        1
                        if (r := self._ping_results.get(self._srv_key(s))) is None
                        or r.avg_ms is None
                        else 0,
                        (
                            r.avg_ms
                            if (r := self._ping_results.get(self._srv_key(s)))
                            and r.avg_ms is not None
                            else float("inf")
                        ),
                        s.name.lower(),
                    )
                )
                self._render_ping_servers()
                self._srv_ping_all_btn.configure(state="normal")
                self._ping_status_var.set(t("ping_status_done", self.lang))

            self._safe_after(_apply)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_save_settings_clicked(self, show_feedback: bool = True) -> None:
        try:
            minutes = max(1, int(self._interval_var.get()))
        except ValueError:
            minutes = 60
        self._on_save_settings(
            minutes * 60,
            bool(self._auto_remove_var.get()),
            bool(self._restart_auto_remove_var.get()),
            bool(self._autostart_var.get()),
            self.lang,
        )
        if show_feedback:
            self._settings_status_lbl.configure(text=t("settings_saved_msg", self.lang))
        self.refresh_stats()

    def _apply_theme(self) -> None:
        """Перекрасить все элементы главного окна под текущую палитру self.pal."""
        if not self._alive:
            return
        pal = self.pal
        ctk.set_appearance_mode(pal.appearance_mode)
        self.root.configure(fg_color=pal.win_bg)
        _apply_windows_titlebar_theme(self.root, pal)
        _configure_treeview_style(self.root, pal)

        # Заголовок и навигация
        self._top_shell.configure(fg_color=pal.nav_bg)
        self._nav_divider.configure(fg_color=pal.border)
        self._header_title_lbl.configure(text_color=pal.text_primary)
        self._version_badge.configure(fg_color=pal.badge_primary_bg, text_color=pal.badge_primary_fg)
        self._header_theme_lbl.configure(text_color=pal.text_muted)
        self._header_theme_menu.configure(
            fg_color=pal.card_bg,
            button_color=pal.border,
            button_hover_color=pal.card_hover,
            dropdown_fg_color=pal.card_bg,
            dropdown_hover_color=pal.card_hover,
            dropdown_text_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        _style_pill_group(self._header_lang_shell, self._header_lang_btns, self.lang, pal)
        self._update_nav_pills()

        # Вкладка 0: Главная
        for idx, card in enumerate(self._kpi_cards):
            card.configure(fg_color=pal.card_bg, border_color=pal.border)
            self._kpi_stripes[idx].configure(fg_color=pal.kpi_stripes[idx])
            self._kpi_title_labels[idx][1].configure(text_color=pal.text_muted)
            self._kpi_value_labels[idx].configure(
                text_color=pal.success if idx == 1 else pal.text_primary
            )

        self._home_status_card.configure(fg_color=pal.card_bg, border_color=pal.border)
        self._home_status_dot.configure(text_color=pal.success)
        self._home_status_lbl.configure(text_color=pal.text_primary)
        self._home_autostart_sw.configure(
            progress_color=pal.accent, button_color=pal.text_primary, text_color=pal.text_muted
        )
        self._home_actions_title_lbl.configure(text_color=pal.text_muted)
        self._home_hint_lbl.configure(text_color=pal.text_muted)

        for _, _, _, role, box, bar, t_lbl, d_lbl, cta in self._home_cards:
            box.configure(fg_color=pal.card_bg, border_color=pal.border)
            if role == "secondary":
                bar_col = pal.secondary
                cta_bg = pal.badge_secondary_bg
                cta_fg = pal.badge_secondary_fg
            elif role == "success":
                bar_col = pal.success
                cta_bg = pal.badge_primary_bg
                cta_fg = pal.success
            else:
                bar_col = pal.accent
                cta_bg = pal.badge_primary_bg
                cta_fg = pal.badge_primary_fg
            bar.configure(fg_color=bar_col)
            t_lbl.configure(text_color=pal.text_primary)
            d_lbl.configure(text_color=pal.text_muted)
            cta.configure(fg_color=cta_bg, hover_color=pal.card_hover, text_color=cta_fg)

        # Вкладка 1: Через VPN
        self._vpn_header_lbl.configure(text_color=pal.text_primary)
        self._vpn_entry.configure(fg_color=pal.input_bg, border_color=pal.border, text_color=pal.text_primary)
        self._vpn_add_btn.configure(fg_color=pal.accent, hover_color=pal.accent_hover, text_color=pal.accent_text)
        self._vpn_browse_btn.configure(
            fg_color=pal.card_bg, hover_color=pal.card_hover, border_color=pal.border, text_color=pal.text_primary
        )
        self._vpn_hint_lbl.configure(text_color=pal.text_muted)
        self._vpn_scroll.configure(fg_color=pal.card_bg, border_color=pal.border)
        self._vpn_sync_sw.configure(
            progress_color=pal.accent, button_color=pal.text_primary, text_color=pal.text_primary
        )
        self._vpn_save_btn.configure(fg_color=pal.success, hover_color=pal.success_hover)
        self._vpn_status_lbl.configure(text_color=pal.ping_good)
        self._refresh_vpn_list()

        # Вкладка 2: Тест пинга
        _style_pill_group(
            self._ping_mode_shell,
            self._ping_mode_btns,
            self._ping_sub_mode,
            pal,
            use_secondary=True,
        )
        self._ping_status_lbl.configure(text_color=pal.text_muted)
        self._ping_cur_desc_lbl.configure(text_color=pal.text_muted)
        self._ping_cur_btn.configure(
            fg_color=pal.accent, hover_color=pal.accent_hover, text_color=pal.accent_text
        )
        self._ping_cur_clear_btn.configure(
            fg_color=pal.card_bg, hover_color=pal.card_hover, border_color=pal.border, text_color=pal.text_primary
        )
        self._cur_wrap.configure(fg_color=pal.card_bg, border_color=pal.border)
        self._cur_tree.tag_configure("ping_good", foreground=pal.ping_good)
        self._cur_tree.tag_configure("ping_medium", foreground=pal.ping_med)
        self._cur_tree.tag_configure("ping_bad", foreground=pal.ping_bad)

        self._ping_srv_desc_lbl.configure(text_color=pal.text_muted)
        self._srv_name_entry.configure(
            fg_color=pal.input_bg, border_color=pal.border, text_color=pal.text_primary
        )
        self._srv_addr_entry.configure(
            fg_color=pal.input_bg, border_color=pal.border, text_color=pal.text_primary
        )
        self._srv_add_btn.configure(
            fg_color=pal.accent, hover_color=pal.accent_hover, text_color=pal.accent_text
        )
        self._srv_hint_lbl.configure(text_color=pal.text_muted)
        for btn in (self._srv_import_conf_btn, self._srv_import_dir_btn):
            btn.configure(
                fg_color=pal.card_bg,
                hover_color=pal.card_hover,
                border_color=pal.border,
                text_color=pal.text_primary,
            )
        self._srv_remove_btn.configure(
            fg_color=pal.card_bg, hover_color=pal.card_hover, border_color=pal.border, text_color=pal.ping_bad
        )
        self._srv_ping_all_btn.configure(
            fg_color=pal.accent, hover_color=pal.accent_hover, text_color=pal.accent_text
        )
        self._srv_wrap.configure(fg_color=pal.card_bg, border_color=pal.border)
        self._srv_tree.tag_configure("ping_good", foreground=pal.ping_good)
        self._srv_tree.tag_configure("ping_medium", foreground=pal.ping_med)
        self._srv_tree.tag_configure("ping_bad", foreground=pal.ping_bad)
        self._srv_tree.tag_configure("ping_idle", foreground=pal.text_muted)

        # Вкладка 3: Настройки
        self._settings_header_lbl.configure(text_color=pal.text_muted)
        self._settings_card.configure(fg_color=pal.card_bg, border_color=pal.border)
        for sw in (
            self._settings_autostart_sw,
            self._settings_auto_remove_sw,
            self._settings_restart_auto_remove_sw,
        ):
            sw.configure(
                progress_color=pal.accent, button_color=pal.text_primary, text_color=pal.text_primary
            )
        self._settings_interval_lbl.configure(text_color=pal.text_primary)
        self._settings_interval_unit_lbl.configure(text_color=pal.text_muted)
        self._settings_interval_menu.configure(
            fg_color=pal.input_bg,
            button_color=pal.border,
            button_hover_color=pal.card_hover,
            dropdown_fg_color=pal.card_bg,
            dropdown_hover_color=pal.card_hover,
            dropdown_text_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._settings_lang_lbl.configure(text_color=pal.text_primary)
        _style_pill_group(self._settings_lang_shell, self._settings_lang_btns, self.lang, pal)
        self._settings_theme_lbl.configure(text_color=pal.text_primary)
        _style_pill_group(self._settings_theme_shell, self._settings_theme_btns, self.theme_key, pal)

        self._settings_save_btn.configure(
            fg_color=pal.accent, hover_color=pal.accent_hover, text_color=pal.accent_text
        )
        self._settings_status_lbl.configure(text_color=pal.ping_good)
        for btn in (self._settings_open_cfg_btn, self._settings_open_dir_btn):
            btn.configure(
                fg_color=pal.card_bg,
                hover_color=pal.card_hover,
                border_color=pal.border,
                text_color=pal.text_primary,
            )
        self._settings_quit_btn.configure(fg_color=pal.danger, hover_color=pal.danger_hover)

    def set_theme(self, theme: str, notify_callback: bool = True) -> None:
        """Мгновенно переключить визуальную тему без перезапуска окна."""
        pal = get_theme(theme)
        self.pal = pal
        self.theme_key = pal.key
        self._theme_display_var.set(pal.name)
        self._apply_theme()
        if notify_callback and self._on_change_theme is not None:
            self._on_change_theme(self.theme_key)

    def set_language(self, lang: str, notify_callback: bool = True) -> None:
        """Мгновенно обновить язык во всех вкладках главного окна."""
        self.lang = normalize_lang(lang)
        _style_pill_group(self._header_lang_shell, self._header_lang_btns, self.lang, self.pal)
        _style_pill_group(self._settings_lang_shell, self._settings_lang_btns, self.lang, self.pal)

        self.root.title(t("main_title", self.lang))
        self._header_title_lbl.configure(text=t("main_title", self.lang))
        self._header_theme_lbl.configure(text=t("header_theme_lbl", self.lang))
        self._update_nav_pills()

        # Вкладка 0: Главная
        self._home_autostart_sw.configure(text=t("settings_autostart_cb", self.lang))
        self._home_actions_title_lbl.configure(text=t("home_actions_group", self.lang).upper())
        for key, lbl in self._kpi_title_labels:
            lbl.configure(text=t(key, self.lang))
        for t_key, d_key, b_key, _, _, _, t_lbl, d_lbl, cta in self._home_cards:
            t_lbl.configure(text=t(t_key, self.lang))
            d_lbl.configure(text=t(d_key, self.lang))
            cta.configure(text=t(b_key, self.lang))
        self._home_hint_lbl.configure(text=t("home_hide_hint", self.lang))

        # Вкладка 1: Через VPN
        self._vpn_header_lbl.configure(text=t("vpn_apps_header", self.lang))
        self._vpn_add_btn.configure(text=t("btn_add", self.lang))
        self._vpn_browse_btn.configure(text=t("btn_browse_exe", self.lang))
        self._vpn_hint_lbl.configure(text=t("vpn_apps_hint", self.lang))
        self._vpn_sync_sw.configure(text=t("vpn_apps_sync_cb", self.lang))
        self._vpn_save_btn.configure(text=t("btn_save", self.lang))
        self._vpn_status_lbl.configure(text="")
        self._refresh_vpn_list()

        # Вкладка 2: Тест пинга
        self._ping_mode_btns["cur"].configure(text=t("ping_tab_current", self.lang))
        self._ping_mode_btns["srv"].configure(text=t("ping_tab_servers", self.lang))
        _style_pill_group(
            self._ping_mode_shell,
            self._ping_mode_btns,
            self._ping_sub_mode,
            self.pal,
            use_secondary=True,
        )
        self._ping_cur_desc_lbl.configure(text=t("ping_current_desc", self.lang))
        self._ping_cur_btn.configure(text=t("ping_btn_test_current", self.lang))
        self._ping_cur_clear_btn.configure(text=t("ping_btn_clear_history", self.lang))
        self._ping_status_var.set(t("ping_status_idle", self.lang))

        self._cur_tree.heading("time", text=t("ping_col_time", self.lang))
        self._cur_tree.heading("location", text=t("ping_col_location", self.lang))
        self._cur_tree.heading("ip", text=t("ping_col_ip", self.lang))
        self._cur_tree.heading(
            "avg",
            text=t("ping_col_avg", self.lang) + " ▼",
            command=self._sort_current_by_avg,
        )
        self._cur_tree.heading("cf", text="Cloudflare")
        self._cur_tree.heading("google", text="Google")
        self._cur_tree.heading("discord", text="Discord")
        self._cur_tree.heading("telegram", text="Telegram")
        self._render_current_history()

        self._ping_srv_desc_lbl.configure(text=t("ping_servers_desc", self.lang))
        self._srv_name_entry.configure(placeholder_text=t("ping_lbl_name", self.lang).rstrip(":"))
        self._srv_addr_entry.configure(placeholder_text=t("ping_lbl_addr", self.lang).rstrip(":"))
        self._srv_add_btn.configure(text=t("ping_btn_add_server", self.lang))
        self._srv_hint_lbl.configure(text=t("ping_addr_hint", self.lang))
        self._srv_import_conf_btn.configure(text=t("ping_btn_import_conf", self.lang))
        self._srv_import_dir_btn.configure(text=t("ping_btn_import_dir", self.lang))
        self._srv_remove_btn.configure(text=t("ping_btn_remove_server", self.lang))
        self._srv_ping_all_btn.configure(text=t("ping_btn_test_all", self.lang))

        self._srv_tree.heading("name", text=t("ping_col_server", self.lang))
        self._srv_tree.heading("address", text=t("ping_col_address", self.lang))
        self._srv_tree.heading("ping", text=t("ping_col_ping", self.lang))
        self._srv_tree.heading("min", text=t("ping_col_min", self.lang))
        self._srv_tree.heading("loss", text=t("ping_col_loss", self.lang))
        self._srv_tree.heading("method", text=t("ping_col_method", self.lang))
        self._render_ping_servers()

        # Вкладка 3: Настройки
        self._settings_header_lbl.configure(text=t("settings_header", self.lang))
        self._settings_autostart_sw.configure(text=t("settings_autostart_cb", self.lang))
        self._settings_interval_lbl.configure(text=t("settings_interval_lbl", self.lang))
        self._settings_interval_unit_lbl.configure(text=t("settings_interval_unit", self.lang))
        self._settings_auto_remove_sw.configure(text=t("settings_auto_remove_cb", self.lang))
        self._settings_restart_auto_remove_sw.configure(
            text=t("settings_restart_auto_remove_cb", self.lang)
        )
        self._settings_lang_lbl.configure(text=t("settings_lang_lbl", self.lang))
        self._settings_theme_lbl.configure(text=t("settings_theme_lbl", self.lang))
        self._settings_save_btn.configure(text=t("settings_btn_save", self.lang))
        self._settings_status_lbl.configure(text="")
        self._settings_open_cfg_btn.configure(text=t("settings_btn_open_config", self.lang))
        self._settings_open_dir_btn.configure(text=t("settings_btn_open_folder", self.lang))
        self._settings_quit_btn.configure(text=t("settings_btn_quit_app", self.lang))

        self.refresh_stats()
        if notify_callback:
            self._on_change_language(self.lang)

    def refresh_stats(self) -> None:
        """Обновить KPI-карточки и строку состояния."""
        if not self._alive:
            return
        snap = self._get_snapshot()
        bypass_cnt = int(snap.get("bypass_count", 0))
        vpn_cnt = len(self._vpn_entries)
        srv_cnt = len(self._ping_servers)

        self._kpi_value_labels[0].configure(text=str(bypass_cnt))
        self._kpi_value_labels[1].configure(text=str(vpn_cnt))
        self._kpi_value_labels[2].configure(text=str(srv_cnt))

        self._autostart_var.set(bool(snap.get("autostart_enabled", False)))
        minutes = max(1, round(int(snap.get("poll_interval_seconds", 3600)) / 60))
        cleanup_txt = (
            t("state_on", self.lang)
            if snap.get("auto_remove_deleted", True)
            else t("state_off", self.lang)
        )
        self._home_status_lbl.configure(
            text=t("home_status_line", self.lang, minutes=minutes, cleanup=cleanup_txt)
        )

    def select_tab(self, index: int) -> None:
        if not (0 <= index < len(self._pages)):
            return
        self.active_tab_index = index
        for idx, page in enumerate(self._pages):
            if idx == index:
                page.pack(fill="both", expand=True)
            else:
                page.pack_forget()
        self._update_nav_pills()
        self.refresh_stats()

    def show(self, tab_index: int | None = None) -> None:
        if not self._alive:
            return
        self._load_snapshot_into_widgets(self._get_snapshot())
        self.refresh_stats()
        if tab_index is not None:
            self.select_tab(tab_index)
        self.root.deiconify()
        _apply_windows_titlebar_theme(self.root, self.pal)
        self.root.lift()
        self.root.focus_force()

    def hide(self) -> None:
        if not self._alive:
            return
        self.root.withdraw()

    def run(self) -> None:
        self.root.mainloop()

    def destroy(self) -> None:
        if not self._alive:
            return
        self._alive = False
        try:
            self.root.quit()
        except tk.TclError:
            pass
        try:
            self.root.destroy()
        except tk.TclError:
            pass
