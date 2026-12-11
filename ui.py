"""Современный интерфейс (3 темы) на базе customtkinter + Windows DWM."""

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


def ask_user_confirmation(
    candidates: list[Candidate],
    lang: str = "ru",
    parent: tk.Misc | None = None,
    theme: str = DEFAULT_THEME,
) -> tuple[str, list[Candidate], list[Candidate], bool]:
    """Показать сгруппированное по играм/папкам окно выбора кандидатов."""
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
    win.geometry("800x530")
    win.minsize(680, 420)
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
        wraplength=750,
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
    groups = group_candidates_by_app(candidates)

    for grp in groups:
        if len(grp.candidates) == 1:
            cand = grp.candidates[0]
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
            continue

        # Группа из нескольких .exe (1 игра / папка = 1 главный чекбокс)
        grp_box = ctk.CTkFrame(
            scroll, fg_color=pal.row_bg, border_color=pal.border, border_width=1, corner_radius=10
        )
        grp_box.pack(fill="x", padx=6, pady=5)

        hdr_row = ctk.CTkFrame(grp_box, fg_color="transparent")
        hdr_row.pack(fill="x", padx=10, pady=(8, 4))

        grp_var = tk.BooleanVar(value=True)
        child_vars: list[tk.BooleanVar] = []

        def _toggle_group(gv: tk.BooleanVar = grp_var, cvs: list[tk.BooleanVar] = child_vars) -> None:
            val = bool(gv.get())
            for cv in cvs:
                cv.set(val)

        ctk.CTkCheckBox(
            hdr_row,
            text=grp.group_name,
            variable=grp_var,
            fg_color=pal.accent,
            hover_color=pal.accent_hover,
            checkmark_color=pal.accent_text,
            text_color=pal.text_primary,
            font=("Segoe UI", 12, "bold"),
            command=_toggle_group,
        ).pack(side="left")

        ctk.CTkLabel(
            hdr_row,
            text=t("confirm_group_badge", lang, count=len(grp.candidates)),
            fg_color=pal.badge_secondary_bg,
            text_color=pal.badge_secondary_fg,
            corner_radius=6,
            font=("Segoe UI", 10, "bold"),
            padx=8,
            pady=2,
        ).pack(side="left", padx=(8, 0))

        for cand in grp.candidates:
            cvar = tk.BooleanVar(value=True)
            child_vars.append(cvar)
            vars_and_candidates.append((cvar, cand))

            def _sync_master(gv: tk.BooleanVar = grp_var, cvs: list[tk.BooleanVar] = child_vars) -> None:
                gv.set(any(v.get() for v in cvs))

            sub = ctk.CTkFrame(grp_box, fg_color="transparent")
            sub.pack(fill="x", padx=(28, 10), pady=2)
            tag = t("tag_updated", lang) if cand.kind == "updated" else t("tag_new", lang)
            ctk.CTkCheckBox(
                sub,
                text=f"{tag}  {cand.name}",
                variable=cvar,
                fg_color=pal.accent,
                hover_color=pal.accent_hover,
                checkmark_color=pal.accent_text,
                text_color=pal.text_primary,
                font=("Segoe UI", 11, "bold" if cand.path == grp.primary_path else "normal"),
                command=_sync_master,
            ).pack(side="left")

            if cand.path == grp.primary_path:
                ctk.CTkLabel(
                    sub,
                    text=t("confirm_primary_badge", lang),
                    fg_color=pal.badge_primary_bg,
                    text_color=pal.badge_primary_fg,
                    corner_radius=6,
                    font=("Segoe UI", 10, "bold"),
                    padx=6,
                    pady=1,
                ).pack(side="left", padx=(8, 0))

        ctk.CTkLabel(
            grp_box,
            text=grp.folder,
            text_color=pal.text_muted,
            font=("Consolas", 10),
            anchor="w",
        ).pack(fill="x", padx=32, pady=(2, 8))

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


def show_diagnostics_dialog(
    on_collect: Callable[[], NetworkDiagnostics],
    on_fix_split: Callable[[], bool],
    lang: str = "ru",
    parent: tk.Misc | None = None,
    theme: str = DEFAULT_THEME,
) -> None:
    """Показать окно диагностики сети, DNS, AmneziaVPN и целостности split-tunnel."""
    lang = normalize_lang(lang)
    pal = get_theme(theme)
    owns_root = parent is None
    if owns_root:
        ctk.set_appearance_mode(pal.appearance_mode)

    win: ctk.CTk | ctk.CTkToplevel = (
        ctk.CTk(fg_color=pal.win_bg) if owns_root else ctk.CTkToplevel(parent, fg_color=pal.win_bg)
    )
    win.title(t("diag_title", lang))
    win.geometry("620x360")
    win.resizable(False, False)
    if not owns_root and parent is not None:
        try:
            if parent.winfo_viewable():
                win.transient(parent)
        except tk.TclError:
            pass
    _apply_windows_titlebar_theme(win, pal)
    win.attributes("-topmost", True)

    alive = [True]
    card = ctk.CTkFrame(
        win, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
    )
    card.pack(fill="both", expand=True, padx=16, pady=(16, 10))

    status_lbl = ctk.CTkLabel(
        card, text=t("diag_running", lang), text_color=pal.text_muted, font=("Segoe UI", 11)
    )
    status_lbl.pack(anchor="w", padx=16, pady=(12, 8))

    rows: dict[str, ctk.CTkLabel] = {}
    for key, title_key in (
        ("ip", "diag_ip_lbl"),
        ("loc", "diag_loc_lbl"),
        ("dns", "diag_dns_lbl"),
        ("amnezia", "diag_amnezia_lbl"),
        ("split", "diag_split_lbl"),
    ):
        r = ctk.CTkFrame(card, fg_color="transparent")
        r.pack(fill="x", padx=16, pady=4)
        ctk.CTkLabel(
            r, text=t(title_key, lang), text_color=pal.text_muted, width=155, anchor="w", font=("Segoe UI", 12)
        ).pack(side="left")
        val_lbl = ctk.CTkLabel(
            r, text="…", text_color=pal.text_primary, anchor="w", wraplength=400, justify="left", font=("Segoe UI", 12, "bold")
        )
        val_lbl.pack(side="left", fill="x", expand=True)
        rows[key] = val_lbl

    btns = ctk.CTkFrame(win, fg_color="transparent")
    btns.pack(fill="x", padx=16, pady=(0, 14))

    fix_btn = ctk.CTkButton(
        btns,
        text=t("diag_btn_fix_split", lang),
        fg_color=pal.danger,
        hover_color=pal.danger_hover,
        text_color="#FFFFFF",
        font=("Segoe UI", 12, "bold"),
        command=lambda: _do_fix(),
    )

    def _load() -> None:
        recheck_btn.configure(state="disabled")
        status_lbl.configure(text=t("diag_running", lang))

        def _worker() -> None:
            diag = on_collect()

            def _apply() -> None:
                if not alive[0]:
                    return
                recheck_btn.configure(state="normal")
                status_lbl.configure(text="")
                rows["ip"].configure(text=diag.ip or "—")
                rows["loc"].configure(text=diag.location or "—")
                rows["dns"].configure(text=", ".join(diag.dns_servers) if diag.dns_servers else "Auto / DHCP")

                st = diag.amnezia_status
                if st.tunnel_active:
                    amn_txt = t("vpn_status_connected", lang, tunnel=st.tunnel_name or "VPN")
                    amn_col = pal.ping_good
                elif st.ui_running:
                    amn_txt = t("vpn_status_running_no_tunnel", lang)
                    amn_col = pal.ping_med
                elif st.service_running:
                    amn_txt = t("vpn_status_service_only", lang)
                    amn_col = pal.ping_med
                else:
                    amn_txt = t("vpn_status_stopped", lang)
                    amn_col = pal.ping_bad
                rows["amnezia"].configure(text=amn_txt, text_color=amn_col)

                if diag.split_tunnel_ok:
                    rows["split"].configure(text=t("diag_split_ok", lang), text_color=pal.ping_good)
                    fix_btn.pack_forget()
                else:
                    rows["split"].configure(
                        text=t(
                            "diag_split_broken",
                            lang,
                            raw=diag.split_tunnel_enabled or "unset",
                            mode=diag.route_mode if diag.route_mode is not None else "unset",
                        ),
                        text_color=pal.ping_bad,
                    )
                    if not fix_btn.winfo_ismapped():
                        fix_btn.pack(side="left", padx=(8, 0))

            try:
                win.after(0, _apply)
            except tk.TclError:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    def _do_fix() -> None:
        if on_fix_split():
            messagebox.showinfo(t("app_title", lang), t("split_repaired_msg", lang), parent=win)
        _load()

    recheck_btn = ctk.CTkButton(
        btns,
        text=t("diag_btn_recheck", lang),
        fg_color=pal.accent,
        hover_color=pal.accent_hover,
        text_color=pal.accent_text,
        font=("Segoe UI", 12, "bold"),
        command=_load,
    )
    recheck_btn.pack(side="left")

    ctk.CTkButton(
        btns,
        text=t("ping_btn_close", lang),
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_primary,
        command=lambda: (alive.__setitem__(0, False), win.destroy()),
    ).pack(side="right")

    win.protocol("WM_DELETE_WINDOW", lambda: (alive.__setitem__(0, False), win.destroy()))
    _load()
    win.lift()
    win.focus_force()
    if owns_root:
        win.mainloop()
    elif parent is not None:
        win.grab_set()
        parent.wait_window(win)


def show_activity_log_dialog(
    events: list[ActivityEvent],
    on_clear: Callable[[], None] | None = None,
    lang: str = "ru",
    parent: tk.Misc | None = None,
    theme: str = DEFAULT_THEME,
) -> None:
    """Показать окно журнала событий (Activity Log)."""
    lang = normalize_lang(lang)
    pal = get_theme(theme)
    owns_root = parent is None
    if owns_root:
        ctk.set_appearance_mode(pal.appearance_mode)

    win: ctk.CTk | ctk.CTkToplevel = (
        ctk.CTk(fg_color=pal.win_bg) if owns_root else ctk.CTkToplevel(parent, fg_color=pal.win_bg)
    )
    win.title(t("activity_title", lang))
    win.geometry("760x460")
    win.minsize(640, 360)
    if not owns_root and parent is not None:
        try:
            if parent.winfo_viewable():
                win.transient(parent)
        except tk.TclError:
            pass
    _apply_windows_titlebar_theme(win, pal)
    _configure_treeview_style(win, pal)
    win.attributes("-topmost", True)

    wrap = ctk.CTkFrame(
        win, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
    )
    wrap.pack(fill="both", expand=True, padx=16, pady=(16, 10))

    tree = ttk.Treeview(
        wrap, columns=("time", "type", "details"), show="headings", style="Cyber.Treeview"
    )
    scroll = ttk.Scrollbar(wrap, orient=tk.VERTICAL, command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 0), pady=4)
    scroll.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 4), pady=4)

    for col, (title_txt, w, anc) in {
        "time": (t("activity_col_time", lang), 145, tk.CENTER),
        "type": (t("activity_col_type", lang), 130, tk.W),
        "details": (t("activity_col_details", lang), 430, tk.W),
    }.items():
        tree.heading(col, text=title_txt)
        tree.column(col, width=w, minwidth=80, anchor=anc)

    def _populate(items: list[ActivityEvent]) -> None:
        tree.delete(*tree.get_children())
        if not items:
            tree.insert("", tk.END, values=("—", "—", t("activity_empty_msg", lang)))
            return
        for ev in items:
            kind_key = f"activity_kind_{ev.kind}"
            try:
                kind_lbl = t(kind_key, lang)
            except KeyError:
                kind_lbl = ev.kind
            tree.insert("", tk.END, values=(ev.timestamp, kind_lbl, ev.summary))

    _populate(events)

    btns = ctk.CTkFrame(win, fg_color="transparent")
    btns.pack(fill="x", padx=16, pady=(0, 14))
    if on_clear is not None:
        ctk.CTkButton(
            btns,
            text=t("activity_btn_clear", lang),
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.ping_bad,
            command=lambda: (on_clear(), _populate([])),
        ).pack(side="left")

    ctk.CTkButton(
        btns,
        text=t("ping_btn_close", lang),
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_primary,
        command=win.destroy,
    ).pack(side="right")

    win.lift()
    win.focus_force()
    if owns_root:
        win.mainloop()
    elif parent is not None:
        win.grab_set()
        parent.wait_window(win)


def pick_running_app_dialog(
    apps: list[RunningApp],
    lang: str = "ru",
    parent: tk.Misc | None = None,
    theme: str = DEFAULT_THEME,
    on_refresh: Callable[[], list[RunningApp]] | None = None,
) -> RunningApp | None:
    """Показать диалог выбора запущенного приложения по открытым окнам Windows."""
    lang = normalize_lang(lang)
    pal = get_theme(theme)
    owns_root = parent is None
    if owns_root:
        ctk.set_appearance_mode(pal.appearance_mode)

    all_apps: list[RunningApp] = list(apps)
    shown_apps: list[RunningApp] = []
    chosen: dict[str, RunningApp | None] = {"app": None}

    win: ctk.CTk | ctk.CTkToplevel = (
        ctk.CTk(fg_color=pal.win_bg) if owns_root else ctk.CTkToplevel(parent, fg_color=pal.win_bg)
    )
    win.title(t("picker_title", lang))
    win.geometry("760x480")
    win.minsize(640, 380)
    if not owns_root and parent is not None:
        try:
            if parent.winfo_viewable():
                win.transient(parent)
        except tk.TclError:
            pass
    _apply_windows_titlebar_theme(win, pal)
    _configure_treeview_style(win, pal)
    win.attributes("-topmost", True)

    ctk.CTkLabel(
        win,
        text=t("picker_header", lang),
        text_color=pal.text_primary,
        font=("Segoe UI", 12),
        anchor="w",
    ).pack(fill="x", padx=16, pady=(14, 6))

    search_row = ctk.CTkFrame(win, fg_color="transparent")
    search_row.pack(fill="x", padx=16, pady=(0, 8))

    search_var = tk.StringVar()
    search_entry = ctk.CTkEntry(
        search_row,
        textvariable=search_var,
        placeholder_text=t("picker_search_placeholder", lang),
        fg_color=pal.input_bg,
        border_color=pal.border,
        text_color=pal.text_primary,
        height=32,
    )
    search_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

    wrap = ctk.CTkFrame(
        win, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
    )
    wrap.pack(fill="both", expand=True, padx=16, pady=(0, 10))

    tree = ttk.Treeview(
        wrap,
        columns=("window", "exe", "path"),
        show="headings",
        style="Cyber.Treeview",
        selectmode="browse",
    )
    scroll = ttk.Scrollbar(wrap, orient=tk.VERTICAL, command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 0), pady=4)
    scroll.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 4), pady=4)

    for col, (title_txt, w, anc) in {
        "window": (t("picker_col_window", lang), 220, tk.W),
        "exe": (t("picker_col_exe", lang), 140, tk.W),
        "path": (t("picker_col_path", lang), 340, tk.W),
    }.items():
        tree.heading(col, text=title_txt)
        tree.column(col, width=w, minwidth=80, anchor=anc)

    def _render_list(*_args: object) -> None:
        query = search_var.get().strip().lower()
        tree.delete(*tree.get_children())
        shown_apps.clear()
        for app in all_apps:
            if query and (
                query not in app.window_title.lower()
                and query not in app.name.lower()
                and query not in app.exe_path.lower()
            ):
                continue
            idx = len(shown_apps)
            shown_apps.append(app)
            tree.insert(
                "",
                tk.END,
                iid=str(idx),
                values=(app.window_title, app.name, app.exe_path),
            )

    def _refresh() -> None:
        nonlocal all_apps
        all_apps = list(on_refresh()) if on_refresh is not None else list_running_apps()
        _render_list()

    def _accept() -> None:
        sel = tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if 0 <= idx < len(shown_apps):
            chosen["app"] = shown_apps[idx]
            win.destroy()

    def _cancel() -> None:
        chosen["app"] = None
        win.destroy()

    ctk.CTkButton(
        search_row,
        text=t("picker_btn_refresh", lang),
        width=100,
        height=32,
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_primary,
        command=_refresh,
    ).pack(side="right")

    search_var.trace_add("write", _render_list)
    tree.bind("<Double-1>", lambda _e: _accept())
    tree.bind("<Return>", lambda _e: _accept())
    _render_list()

    btns = ctk.CTkFrame(win, fg_color="transparent")
    btns.pack(fill="x", padx=16, pady=(0, 14))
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
        text=t("picker_btn_select", lang),
        fg_color=pal.accent,
        hover_color=pal.accent_hover,
        text_color=pal.accent_text,
        font=("Segoe UI", 12, "bold"),
        command=_accept,
    ).pack(side="right", padx=(0, 8))

    win.protocol("WM_DELETE_WINDOW", _cancel)
    win.lift()
    win.focus_force()
    search_entry.focus_set()
    if owns_root:
        win.mainloop()
    elif parent is not None:
        win.grab_set()
        parent.wait_window(win)

    return chosen["app"]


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
    """Показать приветственное окно при первом запуске."""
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

    lang_shell, lang_btns = _create_pill_group(
        top_bar,
        [("ru", "Русский"), ("en", "English")],
        start_lang,
        lambda code: _apply_language(code),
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
                row, text=val, font=("Consolas", 12, "bold"), text_color=pal.text_primary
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
    root.geometry("860x560")
    root.minsize(720, 480)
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

    ctk.CTkLabel(
        frame_cur,
        text=t("ping_current_desc", lang),
        text_color=pal.text_muted,
        wraplength=780,
        justify="left",
        anchor="w",
    ).pack(fill="x", pady=(0, 8))

    cur_bar = ctk.CTkFrame(frame_cur, fg_color="transparent")
    cur_bar.pack(fill="x", pady=(0, 8))

    cur_wrap = ctk.CTkFrame(
        frame_cur, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
    )
    cur_wrap.pack(fill="both", expand=True)

    cur_cols = ("time", "location", "ip", "avg", "jitter", "cf", "google", "discord", "telegram")
    cur_tree = ttk.Treeview(cur_wrap, columns=cur_cols, show="headings", style="Cyber.Treeview")
    cur_scroll = ttk.Scrollbar(cur_wrap, orient=tk.VERTICAL, command=cur_tree.yview)
    cur_tree.configure(yscrollcommand=cur_scroll.set)
    cur_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 0), pady=4)
    cur_scroll.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 4), pady=4)

    cur_tree.tag_configure("ping_good", foreground=pal.ping_good)
    cur_tree.tag_configure("ping_medium", foreground=pal.ping_med)
    cur_tree.tag_configure("ping_bad", foreground=pal.ping_bad)

    for col, (title_txt, width, anchor) in {
        "time": (t("ping_col_time", lang), 70, tk.CENTER),
        "location": (t("ping_col_location", lang), 150, tk.W),
        "ip": (t("ping_col_ip", lang), 110, tk.W),
        "avg": (t("ping_col_avg", lang) + " ▼", 80, tk.CENTER),
        "jitter": (t("ping_col_jitter", lang), 68, tk.CENTER),
        "cf": ("Cloudflare", 78, tk.CENTER),
        "google": ("Google", 72, tk.CENTER),
        "discord": ("Discord", 72, tk.CENTER),
        "telegram": ("Telegram", 78, tk.CENTER),
    }.items():
        cur_tree.heading(col, text=title_txt)
        cur_tree.column(col, width=width, minwidth=55, anchor=anchor)

    def _render_cur() -> None:
        cur_tree.delete(*cur_tree.get_children())
        for probe in current_history:
            avg_txt = _fmt_ms(probe.avg_ms) if probe.avg_ms is not None else t("ping_unreachable", lang)
            vals = (
                probe.timestamp,
                probe.location,
                probe.ip,
                avg_txt,
                _fmt_ms(probe.jitter_ms),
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
            probe = probe_current_vpn(count=4)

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

    ctk.CTkLabel(
        frame_srv,
        text=t("ping_servers_desc", lang),
        text_color=pal.text_muted,
        wraplength=780,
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

    srv_cols = ("name", "address", "ping", "min", "jitter", "loss", "method")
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
        "name": (t("ping_col_server", lang), 175, tk.W),
        "address": (t("ping_col_address", lang), 200, tk.W),
        "ping": (t("ping_col_ping", lang), 85, tk.CENTER),
        "min": (t("ping_col_min", lang), 75, tk.CENTER),
        "jitter": (t("ping_col_jitter", lang), 70, tk.CENTER),
        "loss": (t("ping_col_loss", lang), 65, tk.CENTER),
        "method": (t("ping_col_method", lang), 70, tk.CENTER),
    }.items():
        srv_tree.heading(col, text=title_txt)
        srv_tree.column(col, width=width, minwidth=55, anchor=anchor)

    def _skey(srv: PingServer) -> tuple[str, int | None]:
        return (srv.host.lower(), srv.port)

    def _render_srv() -> None:
        srv_tree.delete(*srv_tree.get_children())
        for idx, srv in enumerate(current_servers):
            res = last_results.get(_skey(srv))
            if res is None:
                vals = (srv.name, srv.address_label(), "—", "—", "—", "—", "—")
                tag = "ping_idle"
            else:
                ptxt = _fmt_ms(res.avg_ms) if res.avg_ms is not None else t("ping_unreachable", lang)
                vals = (
                    srv.name,
                    srv.address_label(),
                    ptxt,
                    _fmt_ms(res.min_ms),
                    _fmt_ms(res.jitter_ms),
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
            results = measure_servers_parallel(snap, count=4)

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
    """Единое главное окно с 5 вкладками, DnD, живым графиком пинга и 3 темами."""

    def __init__(
        self,
        *,
        get_snapshot: Callable[[], dict[str, Any]],
        on_change_language: Callable[[str], None],
        on_save_vpn_apps: Callable[[list[str], list[str], bool], str],
        on_save_ping_servers: Callable[[list[PingServer]], None],
        on_save_settings: Callable[..., None],
        on_scan_now: Callable[[], None],
        on_scan_initial_games: Callable[[], None],
        on_open_config: Callable[[], None],
        on_open_folder: Callable[[], None],
        on_quit_app: Callable[[], None],
        on_change_theme: Callable[[str], None] | None = None,
        on_restart_amnezia: Callable[[], tuple[bool, str]] | None = None,
        on_review_pending: Callable[[], None] | None = None,
        on_add_bypass_paths: Callable[[list[str], bool], tuple[int, int]] | None = None,
        on_remove_bypass_paths: Callable[[list[str], bool], tuple[int, int]] | None = None,
        on_move_bypass_to_vpn: Callable[[list[str], bool], tuple[int, int]] | None = None,
        on_clean_dead_bypass: Callable[[], tuple[int, int]] | None = None,
        on_save_watch_dirs: Callable[[list[str]], None] | None = None,
        on_reset_watch_dirs: Callable[[], list[str]] | None = None,
        on_remove_ignored: Callable[[list[str]], None] | None = None,
        on_clear_ignored: Callable[[], None] | None = None,
        on_check_updates: Callable[[], UpdateInfo | None] | None = None,
        on_install_update: Callable[[UpdateInfo, Callable[[int, int], None]], tuple[bool, str]] | None = None,
        on_fix_split_tunnel: Callable[[], bool] | None = None,
        on_collect_diagnostics: Callable[[], NetworkDiagnostics] | None = None,
        on_apply_scenario: Callable[[str], str] | None = None,
        on_save_scenario: Callable[[str], str] | None = None,
        on_delete_scenario: Callable[[str], str] | None = None,
        on_get_activity_events: Callable[[], list[ActivityEvent]] | None = None,
        on_clear_activity_events: Callable[[], None] | None = None,
        on_restore_backup: Callable[[], str | None] | None = None,
        on_export_profile: Callable[[], str | None] | None = None,
        on_import_profile: Callable[[], str | None] | None = None,
        on_save_ping_history: Callable[[list[CurrentVpnProbe]], None] | None = None,
        on_list_running_apps: Callable[[], list[RunningApp]] | None = None,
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
        self._on_restart_amnezia = on_restart_amnezia
        self._on_review_pending = on_review_pending
        self._on_add_bypass_paths = on_add_bypass_paths
        self._on_remove_bypass_paths = on_remove_bypass_paths
        self._on_move_bypass_to_vpn = on_move_bypass_to_vpn
        self._on_clean_dead_bypass = on_clean_dead_bypass
        self._on_save_watch_dirs = on_save_watch_dirs
        self._on_reset_watch_dirs = on_reset_watch_dirs
        self._on_remove_ignored = on_remove_ignored
        self._on_clear_ignored = on_clear_ignored
        self._on_check_updates = on_check_updates
        self._on_install_update = on_install_update
        self._on_fix_split_tunnel = on_fix_split_tunnel
        self._on_collect_diagnostics = on_collect_diagnostics
        self._on_apply_scenario = on_apply_scenario
        self._on_save_scenario = on_save_scenario
        self._on_delete_scenario = on_delete_scenario
        self._on_get_activity_events = on_get_activity_events
        self._on_clear_activity_events = on_clear_activity_events
        self._on_restore_backup = on_restore_backup
        self._on_export_profile = on_export_profile
        self._on_import_profile = on_import_profile
        self._on_save_ping_history = on_save_ping_history
        self._on_list_running_apps = on_list_running_apps

        self._alive = True
        self.active_tab_index = 0
        snap = self._get_snapshot()
        self.lang = normalize_lang(snap.get("lang"))
        self.pal = get_theme(snap.get("theme"))
        self.theme_key = self.pal.key
        self._update_info: UpdateInfo | None = None

        ctk.set_appearance_mode(self.pal.appearance_mode)
        self.root = ctk.CTk(fg_color=self.pal.win_bg)
        self.root.geometry("960x735")
        self.root.minsize(860, 680)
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
        self._dnd_var = tk.BooleanVar(value=bool(snap.get("dnd_fullscreen", True)))
        self._check_updates_var = tk.BooleanVar(value=bool(snap.get("check_updates", True)))
        self._reactive_watch_var = tk.BooleanVar(value=bool(snap.get("reactive_watch", True)))
        self._vpn_drop_var = tk.BooleanVar(value=bool(snap.get("notify_vpn_drop", True)))
        self._hotkey_var = tk.BooleanVar(value=bool(snap.get("global_hotkey_enabled", False)))
        interval_min = max(1, round(int(snap.get("poll_interval_seconds", 3600)) / 60))
        self._interval_var = tk.StringVar(value=str(interval_min))
        self._theme_display_var = tk.StringVar(value=self.pal.name)
        self._scenario_var = tk.StringVar(value="")

        self._except_apps: list[dict[str, str]] = []
        self._shown_bypass_paths: list[str] = []
        self._vpn_entries: list[tuple[str, str]] = []
        self._ping_servers: list[PingServer] = []
        self._ping_results: dict[tuple[str, int | None], PingResult] = {}
        self._current_vpn_history: list[CurrentVpnProbe] = []
        self._watch_dirs: list[str] = []
        self._ignored_exes: list[str] = []
        self._scenario_names: list[str] = []
        self._scenario_counts: dict[str, int] = {}
        self._selected_builtin_key: str | None = "gaming"
        self._scenario_applying = False
        self._ping_sub_mode = "cur"

        # Состояние живого монитора пинга
        self._live_stop_event = threading.Event()
        self._live_running = False
        self._live_samples: list[float | None] = []
        self._live_targets_map: dict[str, tuple[str, int | None]] = {}

        self._build_header_and_nav()

        self._pages_container = ctk.CTkFrame(self.root, fg_color="transparent")
        self._pages_container.pack(fill="both", expand=True, padx=16, pady=(10, 14))

        self._pages: list[ctk.CTkFrame] = [
            ctk.CTkFrame(self._pages_container, fg_color="transparent"),
            ctk.CTkFrame(self._pages_container, fg_color="transparent"),
            ctk.CTkFrame(self._pages_container, fg_color="transparent"),
            ctk.CTkFrame(self._pages_container, fg_color="transparent"),
            ctk.CTkFrame(self._pages_container, fg_color="transparent"),
        ]

        self._build_home_tab()
        self._build_bypass_tab()
        self._build_vpn_tab()
        self._build_ping_tab()
        self._build_settings_tab()

        self.root.protocol("WM_DELETE_WINDOW", self.hide)
        self._drop_target = Win32DropTarget(self.root, self._on_files_dropped)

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
            text="v1.6",
            fg_color=pal.badge_primary_bg,
            text_color=pal.badge_primary_fg,
            corner_radius=10,
            font=("Segoe UI", 10, "bold"),
            padx=8,
            pady=2,
        )
        self._version_badge.pack(side="left", padx=(8, 0))

        self._update_badge_btn = ctk.CTkButton(
            title_inner,
            text="",
            height=22,
            width=76,
            corner_radius=10,
            fg_color=pal.success,
            hover_color=pal.success_hover,
            text_color="#FFFFFF",
            font=("Segoe UI", 10, "bold"),
            command=self._on_update_badge_clicked,
        )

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
        for idx in range(5):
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
        tab_keys = ("tab_home", "tab_bypass", "tab_vpn_apps", "tab_ping", "tab_settings")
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
        kpi_grid.pack(fill="x", pady=(0, 8))
        kpi_grid.columnconfigure((0, 1, 2), weight=1, uniform="kpi")

        self._kpi_cards: list[ctk.CTkFrame] = []
        self._kpi_stripes: list[ctk.CTkFrame] = []
        self._kpi_title_labels: list[tuple[str, ctk.CTkLabel]] = []
        self._kpi_value_labels: list[ctk.CTkLabel] = []

        for idx, key in enumerate(("kpi_bypass", "kpi_vpn", "kpi_servers")):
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
            val.pack(anchor="w", padx=14, pady=(0, 8))

            self._kpi_cards.append(card)
            self._kpi_stripes.append(stripe)
            self._kpi_title_labels.append((key, lbl))
            self._kpi_value_labels.append(val)

        # Баннер нарушения целостности split-tunneling
        self._split_warn_banner = ctk.CTkFrame(
            page, fg_color=pal.badge_primary_bg, border_color=pal.danger, border_width=1, corner_radius=10
        )
        self._split_warn_lbl = ctk.CTkLabel(
            self._split_warn_banner,
            text="",
            text_color=pal.ping_bad,
            font=("Segoe UI", 12, "bold"),
        )
        self._split_warn_lbl.pack(side="left", padx=(14, 8), pady=7)
        self._split_warn_btn = ctk.CTkButton(
            self._split_warn_banner,
            text="",
            height=26,
            fg_color=pal.danger,
            hover_color=pal.danger_hover,
            text_color="#FFFFFF",
            font=("Segoe UI", 11, "bold"),
            command=self._on_fix_split_banner_clicked,
        )
        self._split_warn_btn.pack(side="right", padx=12, pady=6)

        # Баннер отложенных кандидатов (DND)
        self._pending_banner = ctk.CTkFrame(
            page, fg_color=pal.badge_secondary_bg, border_color=pal.secondary, border_width=1, corner_radius=10
        )
        self._pending_banner_lbl = ctk.CTkLabel(
            self._pending_banner,
            text="",
            text_color=pal.text_primary,
            font=("Segoe UI", 12, "bold"),
        )
        self._pending_banner_lbl.pack(side="left", padx=(14, 8), pady=7)
        self._pending_banner_btn = ctk.CTkButton(
            self._pending_banner,
            text="",
            height=26,
            fg_color=pal.secondary,
            hover_color=pal.secondary_hover,
            text_color=pal.secondary_text,
            font=("Segoe UI", 11, "bold"),
            command=self._on_review_pending_clicked,
        )
        self._pending_banner_btn.pack(side="right", padx=12, pady=6)

        # Статус-карта (мониторинг + AmneziaVPN + Диагностика + Журнал)
        self._home_status_card = ctk.CTkFrame(
            page, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
        )
        self._home_status_card.pack(fill="x", pady=(0, 8))

        status_row1 = ctk.CTkFrame(self._home_status_card, fg_color="transparent")
        status_row1.pack(fill="x", padx=14, pady=(8, 4))

        self._home_status_dot = ctk.CTkLabel(
            status_row1, text="●", text_color=pal.success, font=("Segoe UI", 13)
        )
        self._home_status_dot.pack(side="left", padx=(0, 6))
        self._home_status_lbl = ctk.CTkLabel(
            status_row1, text="", text_color=pal.text_primary, font=("Segoe UI", 12)
        )
        self._home_status_lbl.pack(side="left")

        self._home_autostart_sw = ctk.CTkSwitch(
            status_row1,
            text="",
            variable=self._autostart_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_muted,
            font=("Segoe UI", 11),
            command=lambda: self._on_save_settings_clicked(show_feedback=False),
        )
        self._home_autostart_sw.pack(side="right")

        self._home_status_sep = ctk.CTkFrame(
            self._home_status_card, fg_color=pal.border, height=1, corner_radius=0
        )
        self._home_status_sep.pack(fill="x", padx=14, pady=2)

        status_row2 = ctk.CTkFrame(self._home_status_card, fg_color="transparent")
        status_row2.pack(fill="x", padx=14, pady=(4, 8))

        self._amnezia_dot = ctk.CTkLabel(
            status_row2, text="●", text_color=pal.text_muted, font=("Segoe UI", 13)
        )
        self._amnezia_dot.pack(side="left", padx=(0, 6))
        self._amnezia_status_lbl = ctk.CTkLabel(
            status_row2, text="", text_color=pal.text_primary, font=("Segoe UI", 12)
        )
        self._amnezia_status_lbl.pack(side="left")

        self._amnezia_restart_btn = ctk.CTkButton(
            status_row2,
            text="",
            height=26,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            font=("Segoe UI", 11, "bold"),
            command=self._on_restart_amnezia_clicked,
        )
        self._amnezia_restart_btn.pack(side="right")

        self._home_activity_btn = ctk.CTkButton(
            status_row2,
            text="",
            height=26,
            width=118,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            font=("Segoe UI", 11),
            command=self._on_open_activity_log,
        )
        self._home_activity_btn.pack(side="right", padx=(0, 6))

        self._home_diag_btn = ctk.CTkButton(
            status_row2,
            text="",
            height=26,
            width=126,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.secondary,
            font=("Segoe UI", 11, "bold"),
            command=self._on_open_diagnostics,
        )
        self._home_diag_btn.pack(side="right", padx=(0, 6))

        # Полоса сценариев на Главной
        self._scenario_card = ctk.CTkFrame(
            page, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=10
        )
        self._scenario_card.pack(fill="x", pady=(0, 10))

        sc_top = ctk.CTkFrame(self._scenario_card, fg_color="transparent")
        sc_top.pack(fill="x", padx=12, pady=(7, 2))

        self._scenario_lbl = ctk.CTkLabel(
            sc_top, text="", text_color=pal.text_muted, font=("Segoe UI", 11, "bold")
        )
        self._scenario_lbl.pack(side="left", padx=(2, 8))

        self._scenario_menu = ctk.CTkOptionMenu(
            sc_top,
            variable=self._scenario_var,
            values=["—"],
            width=245,
            height=26,
            font=("Segoe UI", 11),
            fg_color=pal.input_bg,
            button_color=pal.border,
            button_hover_color=pal.card_hover,
            dropdown_fg_color=pal.card_bg,
            dropdown_hover_color=pal.card_hover,
            dropdown_text_color=pal.text_primary,
            text_color=pal.text_primary,
            command=self._on_scenario_selected,
        )
        self._scenario_menu.pack(side="left", padx=(0, 8))

        self._scenario_apply_btn = ctk.CTkButton(
            sc_top,
            text="",
            height=26,
            width=92,
            fg_color=pal.accent,
            hover_color=pal.accent_hover,
            text_color=pal.accent_text,
            font=("Segoe UI", 11, "bold"),
            command=self._on_apply_scenario_clicked,
        )
        self._scenario_apply_btn.pack(side="left", padx=(0, 6))

        self._scenario_save_btn = ctk.CTkButton(
            sc_top,
            text="",
            height=26,
            width=136,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            font=("Segoe UI", 11),
            command=self._on_save_scenario_clicked,
        )
        self._scenario_save_btn.pack(side="left", padx=(0, 6))

        self._scenario_delete_btn = ctk.CTkButton(
            sc_top,
            text="",
            height=26,
            width=76,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.ping_bad,
            font=("Segoe UI", 11),
            command=self._on_delete_scenario_clicked,
        )
        self._scenario_delete_btn.pack(side="left")

        self._scenario_desc_lbl = ctk.CTkLabel(
            self._scenario_card,
            text="",
            text_color=pal.text_muted,
            font=("Segoe UI", 10),
            anchor="w",
            justify="left",
        )
        self._scenario_desc_lbl.pack(fill="x", padx=14, pady=(0, 7))

        self._home_actions_title_lbl = ctk.CTkLabel(
            page, text="", text_color=pal.text_muted, font=("Segoe UI", 11, "bold")
        )
        self._home_actions_title_lbl.pack(anchor="w", pady=(0, 4))

        cards_grid = ctk.CTkFrame(page, fg_color="transparent")
        cards_grid.pack(fill="both", expand=True)
        cards_grid.columnconfigure((0, 1), weight=1, uniform="cards")
        cards_grid.rowconfigure((0, 1, 2), weight=1)

        card_specs: list[tuple[str, str, str, str, Callable[[], None]]] = [
            ("home_go_bypass", "home_go_bypass_desc", "btn_open_card", "primary", lambda: self.select_tab(1)),
            ("home_go_vpn_apps", "home_go_vpn_apps_desc", "btn_open_card", "success", lambda: self.select_tab(2)),
            ("home_go_ping", "home_go_ping_desc", "btn_open_card", "secondary", lambda: self.select_tab(3)),
            ("home_go_settings", "home_go_settings_desc", "btn_open_card", "primary", lambda: self.select_tab(4)),
            ("home_btn_scan_now", "home_btn_scan_now_desc", "btn_scan_card", "success", self._on_scan_now),
            ("home_btn_scan_games", "home_btn_scan_games_desc", "btn_scan_card", "secondary", self._on_scan_initial_games),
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
            bar.pack(side="left", fill="y", padx=(8, 10), pady=8)

            txt_col = ctk.CTkFrame(box, fg_color="transparent")
            txt_col.pack(side="left", fill="both", expand=True, pady=6)

            t_lbl = ctk.CTkLabel(
                txt_col, text="", text_color=pal.text_primary, font=("Segoe UI", 12, "bold"), anchor="w"
            )
            t_lbl.pack(anchor="w")
            d_lbl = ctk.CTkLabel(
                txt_col,
                text="",
                text_color=pal.text_muted,
                font=("Segoe UI", 11),
                wraplength=260,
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
        self._home_hint_lbl.pack(anchor="w", pady=(4, 0))

    def _build_bypass_tab(self) -> None:
        """Вкладка 1: просмотр, поиск и очистка списка обхода (ExceptApps)."""
        page = self._pages[1]
        pal = self.pal

        self._bypass_header_lbl = ctk.CTkLabel(
            page,
            text="",
            text_color=pal.text_primary,
            font=("Segoe UI", 12),
            wraplength=880,
            justify="left",
            anchor="w",
        )
        self._bypass_header_lbl.pack(fill="x", pady=(0, 6))

        search_row = ctk.CTkFrame(page, fg_color="transparent")
        search_row.pack(fill="x", pady=(0, 6))

        self._bypass_search_var = tk.StringVar()
        self._bypass_search_entry = ctk.CTkEntry(
            search_row,
            textvariable=self._bypass_search_var,
            fg_color=pal.input_bg,
            border_color=pal.border,
            text_color=pal.text_primary,
            height=32,
        )
        self._bypass_search_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))
        self._bypass_search_var.trace_add("write", lambda *_args: self._render_bypass_table())

        self._bypass_count_lbl = ctk.CTkLabel(
            search_row, text="", text_color=pal.text_muted, font=("Segoe UI", 11)
        )
        self._bypass_count_lbl.pack(side="right")

        tools = ctk.CTkFrame(page, fg_color="transparent")
        tools.pack(fill="x", pady=(0, 6))

        self._bypass_add_exe_btn = ctk.CTkButton(
            tools,
            text="",
            fg_color=pal.accent,
            hover_color=pal.accent_hover,
            text_color=pal.accent_text,
            font=("Segoe UI", 12, "bold"),
            height=30,
            command=self._on_bypass_add_exe,
        )
        self._bypass_add_exe_btn.pack(side="left", padx=(0, 6))

        self._bypass_from_running_btn = ctk.CTkButton(
            tools,
            text="",
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            height=30,
            command=self._on_bypass_pick_running,
        )
        self._bypass_from_running_btn.pack(side="left", padx=(0, 6))

        self._bypass_clean_dead_btn = ctk.CTkButton(
            tools,
            text="",
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.ping_med,
            height=30,
            command=self._on_bypass_clean_dead_clicked,
        )
        self._bypass_clean_dead_btn.pack(side="left")

        self._bypass_move_vpn_btn = ctk.CTkButton(
            tools,
            text="",
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.secondary,
            height=30,
            command=self._on_bypass_move_to_vpn,
        )
        self._bypass_move_vpn_btn.pack(side="right", padx=(6, 0))

        self._bypass_remove_btn = ctk.CTkButton(
            tools,
            text="",
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.ping_bad,
            height=30,
            command=self._on_bypass_remove_selected,
        )
        self._bypass_remove_btn.pack(side="right")

        self._bypass_dnd_lbl = ctk.CTkLabel(
            page, text="", text_color=pal.text_muted, font=("Segoe UI", 11), anchor="w"
        )
        self._bypass_dnd_lbl.pack(fill="x", pady=(0, 6))

        self._bypass_wrap = ctk.CTkFrame(
            page, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
        )
        self._bypass_wrap.pack(fill="both", expand=True, pady=(0, 8))

        self._bypass_tree = ttk.Treeview(
            self._bypass_wrap,
            columns=("app", "path"),
            show="headings",
            style="Cyber.Treeview",
            selectmode="extended",
        )
        bypass_scroll = ttk.Scrollbar(
            self._bypass_wrap, orient=tk.VERTICAL, command=self._bypass_tree.yview
        )
        self._bypass_tree.configure(yscrollcommand=bypass_scroll.set)
        self._bypass_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 0), pady=4)
        bypass_scroll.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 4), pady=4)
        self._bypass_tree.column("app", width=220, minwidth=110, anchor=tk.W)
        self._bypass_tree.column("path", width=630, minwidth=220, anchor=tk.W)
        self._bypass_tree.bind("<Delete>", lambda _e: self._on_bypass_remove_selected())

        bottom = ctk.CTkFrame(page, fg_color="transparent")
        bottom.pack(fill="x")
        self._bypass_restart_var = tk.BooleanVar(value=True)
        self._bypass_restart_sw = ctk.CTkSwitch(
            bottom,
            text="",
            variable=self._bypass_restart_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._bypass_restart_sw.pack(side="left")

        self._bypass_status_lbl = ctk.CTkLabel(
            bottom, text="", text_color=pal.ping_good, font=("Segoe UI", 11)
        )
        self._bypass_status_lbl.pack(side="right")

    def _build_vpn_tab(self) -> None:
        page = self._pages[2]
        pal = self.pal

        self._vpn_header_lbl = ctk.CTkLabel(
            page,
            text="",
            text_color=pal.text_primary,
            font=("Segoe UI", 12),
            wraplength=880,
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
            width=96,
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
            width=116,
            height=34,
            command=self._vpn_browse_clicked,
        )
        self._vpn_browse_btn.pack(side="left", padx=(0, 6))

        self._vpn_running_btn = ctk.CTkButton(
            in_row,
            text="",
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            width=130,
            height=34,
            command=self._vpn_pick_running_clicked,
        )
        self._vpn_running_btn.pack(side="left")

        preset_row = ctk.CTkFrame(page, fg_color="transparent")
        preset_row.pack(fill="x", pady=(4, 4))

        self._vpn_presets_lbl = ctk.CTkLabel(
            preset_row, text="", text_color=pal.text_muted, font=("Segoe UI", 11)
        )
        self._vpn_presets_lbl.pack(side="left", padx=(0, 8))

        self._vpn_preset_btns: dict[str, ctk.CTkButton] = {}
        for pkey in ("browsers", "messengers", "media_ai"):
            btn = ctk.CTkButton(
                preset_row,
                text="",
                height=26,
                corner_radius=8,
                fg_color=pal.card_bg,
                hover_color=pal.card_hover,
                border_color=pal.border,
                border_width=1,
                text_color=pal.text_primary,
                font=("Segoe UI", 11),
                command=lambda k=pkey: self._vpn_apply_preset(k),
            )
            btn.pack(side="left", padx=(0, 6))
            self._vpn_preset_btns[pkey] = btn

        self._vpn_hint_lbl = ctk.CTkLabel(
            page,
            text="",
            text_color=pal.text_muted,
            font=("Segoe UI", 11),
            wraplength=880,
            justify="left",
            anchor="w",
        )
        self._vpn_hint_lbl.pack(fill="x", pady=(0, 6))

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
        page = self._pages[3]
        pal = self.pal

        top_bar = ctk.CTkFrame(page, fg_color="transparent")
        top_bar.pack(fill="x", pady=(0, 8))

        self._ping_mode_shell, self._ping_mode_btns = _create_pill_group(
            top_bar,
            [("cur", ""), ("srv", ""), ("live", "")],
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
        self._ping_frame_live = ctk.CTkFrame(self._ping_stack, fg_color="transparent")
        self._ping_frame_cur.pack(fill="both", expand=True)

        # Подвкладка 1: Текущий VPN
        self._ping_cur_desc_lbl = ctk.CTkLabel(
            self._ping_frame_cur,
            text="",
            text_color=pal.text_muted,
            wraplength=880,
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

        cur_cols = ("time", "location", "ip", "avg", "jitter", "cf", "google", "discord", "telegram")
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
            "time": (68, tk.CENTER),
            "location": (155, tk.W),
            "ip": (110, tk.W),
            "avg": (80, tk.CENTER),
            "jitter": (68, tk.CENTER),
            "cf": (76, tk.CENTER),
            "google": (72, tk.CENTER),
            "discord": (72, tk.CENTER),
            "telegram": (78, tk.CENTER),
        }.items():
            self._cur_tree.column(col, width=w, minwidth=55, anchor=anc)

        # Подвкладка 2: Мои серверы / .conf
        self._ping_srv_desc_lbl = ctk.CTkLabel(
            self._ping_frame_srv,
            text="",
            text_color=pal.text_muted,
            wraplength=880,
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

        self._srv_presets_btn = ctk.CTkButton(
            srv_tools,
            text="",
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.secondary,
            command=self._on_add_gaming_presets,
        )
        self._srv_presets_btn.pack(side="left", padx=(0, 6))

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

        srv_cols = ("name", "address", "ping", "min", "jitter", "loss", "method")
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
            "name": (180, tk.W),
            "address": (205, tk.W),
            "ping": (85, tk.CENTER),
            "min": (75, tk.CENTER),
            "jitter": (68, tk.CENTER),
            "loss": (65, tk.CENTER),
            "method": (70, tk.CENTER),
        }.items():
            self._srv_tree.column(col, width=w, minwidth=55, anchor=anc)

        self._srv_addr_entry.bind("<Return>", lambda _e: self._on_add_ping_server())
        self._srv_name_entry.bind("<Return>", lambda _e: self._on_add_ping_server())
        self._srv_tree.bind("<Delete>", lambda _e: self._on_remove_ping_servers())

        # Подвкладка 3: Живой монитор пинга (Canvas sparkline)
        self._ping_live_desc_lbl = ctk.CTkLabel(
            self._ping_frame_live,
            text="",
            text_color=pal.text_muted,
            wraplength=880,
            justify="left",
            anchor="w",
        )
        self._ping_live_desc_lbl.pack(fill="x", pady=(0, 8))

        live_bar = ctk.CTkFrame(self._ping_frame_live, fg_color="transparent")
        live_bar.pack(fill="x", pady=(0, 8))

        self._live_target_var = tk.StringVar(value="Cloudflare (1.1.1.1:443)")
        self._live_target_combo = ctk.CTkComboBox(
            live_bar,
            variable=self._live_target_var,
            values=["Cloudflare (1.1.1.1:443)"],
            width=330,
            height=32,
            fg_color=pal.input_bg,
            border_color=pal.border,
            button_color=pal.border,
            button_hover_color=pal.card_hover,
            dropdown_fg_color=pal.card_bg,
            dropdown_hover_color=pal.card_hover,
            dropdown_text_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._live_target_combo.pack(side="left", padx=(0, 8))

        self._live_toggle_btn = ctk.CTkButton(
            live_bar,
            text="",
            width=105,
            height=32,
            fg_color=pal.accent,
            hover_color=pal.accent_hover,
            text_color=pal.accent_text,
            font=("Segoe UI", 12, "bold"),
            command=self._toggle_live_monitor,
        )
        self._live_toggle_btn.pack(side="left", padx=(0, 6))

        self._live_clear_btn = ctk.CTkButton(
            live_bar,
            text="",
            width=95,
            height=32,
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            command=self._clear_live_monitor,
        )
        self._live_clear_btn.pack(side="left")

        self._live_wrap = ctk.CTkFrame(
            self._ping_frame_live,
            fg_color=pal.card_bg,
            border_color=pal.border,
            border_width=1,
            corner_radius=12,
        )
        self._live_wrap.pack(fill="both", expand=True, pady=(0, 8))

        self._live_canvas = tk.Canvas(
            self._live_wrap,
            bg=pal.card_bg,
            highlightthickness=0,
            height=240,
        )
        self._live_canvas.pack(fill="both", expand=True, padx=10, pady=10)
        self._live_canvas.bind("<Configure>", lambda _e: self._draw_live_chart())

        self._live_stats_lbl = ctk.CTkLabel(
            self._ping_frame_live,
            text="",
            text_color=pal.text_primary,
            font=("Consolas", 12),
            anchor="w",
        )
        self._live_stats_lbl.pack(fill="x")

    def _build_settings_tab(self) -> None:
        page = self._pages[4]
        pal = self.pal

        self._settings_scroll = ctk.CTkScrollableFrame(page, fg_color="transparent")
        self._settings_scroll.pack(fill="both", expand=True)

        # Секция 1: Общие параметры и оформление
        self._settings_general_title = ctk.CTkLabel(
            self._settings_scroll, text="", text_color=pal.text_muted, font=("Segoe UI", 11, "bold"), anchor="w"
        )
        self._settings_general_title.pack(fill="x", pady=(0, 6))

        self._settings_card = ctk.CTkFrame(
            self._settings_scroll, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
        )
        self._settings_card.pack(fill="x", pady=(0, 12))

        self._settings_autostart_sw = ctk.CTkSwitch(
            self._settings_card,
            text="",
            variable=self._autostart_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._settings_autostart_sw.pack(anchor="w", padx=16, pady=(12, 8))

        int_row = ctk.CTkFrame(self._settings_card, fg_color="transparent")
        int_row.pack(fill="x", padx=16, pady=(0, 8))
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
        self._settings_auto_remove_sw.pack(anchor="w", padx=16, pady=(0, 8))

        self._settings_restart_auto_remove_sw = ctk.CTkSwitch(
            self._settings_card,
            text="",
            variable=self._restart_auto_remove_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._settings_restart_auto_remove_sw.pack(anchor="w", padx=16, pady=(0, 8))

        self._settings_dnd_sw = ctk.CTkSwitch(
            self._settings_card,
            text="",
            variable=self._dnd_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._settings_dnd_sw.pack(anchor="w", padx=16, pady=(0, 8))

        self._settings_reactive_sw = ctk.CTkSwitch(
            self._settings_card,
            text="",
            variable=self._reactive_watch_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._settings_reactive_sw.pack(anchor="w", padx=16, pady=(0, 8))

        self._settings_vpn_drop_sw = ctk.CTkSwitch(
            self._settings_card,
            text="",
            variable=self._vpn_drop_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._settings_vpn_drop_sw.pack(anchor="w", padx=16, pady=(0, 8))

        self._settings_hotkey_sw = ctk.CTkSwitch(
            self._settings_card,
            text="",
            variable=self._hotkey_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._settings_hotkey_sw.pack(anchor="w", padx=16, pady=(0, 8))

        self._settings_check_updates_sw = ctk.CTkSwitch(
            self._settings_card,
            text="",
            variable=self._check_updates_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._settings_check_updates_sw.pack(anchor="w", padx=16, pady=(0, 10))

        lang_row = ctk.CTkFrame(self._settings_card, fg_color="transparent")
        lang_row.pack(fill="x", padx=16, pady=(0, 8))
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
        theme_row.pack(fill="x", padx=16, pady=(0, 12))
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

        save_row = ctk.CTkFrame(self._settings_card, fg_color="transparent")
        save_row.pack(fill="x", padx=16, pady=(0, 14))
        self._settings_save_btn = ctk.CTkButton(
            save_row,
            text="",
            fg_color=pal.accent,
            hover_color=pal.accent_hover,
            text_color=pal.accent_text,
            font=("Segoe UI", 12, "bold"),
            height=32,
            command=self._on_save_settings_clicked,
        )
        self._settings_save_btn.pack(side="left")
        self._settings_status_lbl = ctk.CTkLabel(
            save_row, text="", text_color=pal.ping_good, font=("Segoe UI", 11)
        )
        self._settings_status_lbl.pack(side="left", padx=(12, 0))

        # Секция 2: Отслеживаемые папки (watch_dirs)
        self._settings_dirs_title = ctk.CTkLabel(
            self._settings_scroll, text="", text_color=pal.text_muted, font=("Segoe UI", 11, "bold"), anchor="w"
        )
        self._settings_dirs_title.pack(fill="x", pady=(0, 6))

        self._settings_dirs_card = ctk.CTkFrame(
            self._settings_scroll, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
        )
        self._settings_dirs_card.pack(fill="x", pady=(0, 12))

        self._dirs_tree = ttk.Treeview(
            self._settings_dirs_card,
            columns=("dir",),
            show="headings",
            style="Cyber.Treeview",
            height=4,
            selectmode="extended",
        )
        self._dirs_tree.column("dir", width=780, anchor=tk.W)
        self._dirs_tree.pack(fill="x", padx=12, pady=(10, 6))

        dirs_btns = ctk.CTkFrame(self._settings_dirs_card, fg_color="transparent")
        dirs_btns.pack(fill="x", padx=12, pady=(0, 10))
        self._dirs_add_btn = ctk.CTkButton(
            dirs_btns,
            text="",
            height=28,
            fg_color=pal.accent,
            hover_color=pal.accent_hover,
            text_color=pal.accent_text,
            font=("Segoe UI", 11, "bold"),
            command=self._on_add_watch_dir,
        )
        self._dirs_add_btn.pack(side="left", padx=(0, 6))
        self._dirs_remove_btn = ctk.CTkButton(
            dirs_btns,
            text="",
            height=28,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.ping_bad,
            command=self._on_remove_watch_dirs,
        )
        self._dirs_remove_btn.pack(side="left", padx=(0, 6))
        self._dirs_reset_btn = ctk.CTkButton(
            dirs_btns,
            text="",
            height=28,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            command=self._on_reset_watch_dirs_clicked,
        )
        self._dirs_reset_btn.pack(side="right")

        # Секция 3: Игнорируемые программы
        self._settings_ignored_title = ctk.CTkLabel(
            self._settings_scroll, text="", text_color=pal.text_muted, font=("Segoe UI", 11, "bold"), anchor="w"
        )
        self._settings_ignored_title.pack(fill="x", pady=(0, 6))

        self._settings_ignored_card = ctk.CTkFrame(
            self._settings_scroll, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
        )
        self._settings_ignored_card.pack(fill="x", pady=(0, 12))

        self._ignored_tree = ttk.Treeview(
            self._settings_ignored_card,
            columns=("path",),
            show="headings",
            style="Cyber.Treeview",
            height=4,
            selectmode="extended",
        )
        self._ignored_tree.column("path", width=780, anchor=tk.W)
        self._ignored_tree.pack(fill="x", padx=12, pady=(10, 6))

        ignored_btns = ctk.CTkFrame(self._settings_ignored_card, fg_color="transparent")
        ignored_btns.pack(fill="x", padx=12, pady=(0, 10))
        self._ignored_restore_btn = ctk.CTkButton(
            ignored_btns,
            text="",
            height=28,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            command=self._on_remove_ignored_clicked,
        )
        self._ignored_restore_btn.pack(side="left", padx=(0, 6))
        self._ignored_clear_btn = ctk.CTkButton(
            ignored_btns,
            text="",
            height=28,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.ping_bad,
            command=self._on_clear_ignored_clicked,
        )
        self._ignored_clear_btn.pack(side="left")

        # Секция 4: Резервные копии, профиль и обновления
        self._settings_tools_title = ctk.CTkLabel(
            self._settings_scroll, text="", text_color=pal.text_muted, font=("Segoe UI", 11, "bold"), anchor="w"
        )
        self._settings_tools_title.pack(fill="x", pady=(0, 6))

        self._settings_tools_card = ctk.CTkFrame(
            self._settings_scroll, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
        )
        self._settings_tools_card.pack(fill="x", pady=(0, 12))

        tools_row1 = ctk.CTkFrame(self._settings_tools_card, fg_color="transparent")
        tools_row1.pack(fill="x", padx=12, pady=(10, 6))

        self._btn_restore_backup = ctk.CTkButton(
            tools_row1,
            text="",
            height=30,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            command=self._on_restore_backup_clicked,
        )
        self._btn_restore_backup.pack(side="left", padx=(0, 6))

        self._btn_export_profile = ctk.CTkButton(
            tools_row1,
            text="",
            height=30,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            command=self._on_export_profile_clicked,
        )
        self._btn_export_profile.pack(side="left", padx=(0, 6))

        self._btn_import_profile = ctk.CTkButton(
            tools_row1,
            text="",
            height=30,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            command=self._on_import_profile_clicked,
        )
        self._btn_import_profile.pack(side="left", padx=(0, 6))

        self._btn_check_updates = ctk.CTkButton(
            tools_row1,
            text="",
            height=30,
            fg_color=pal.secondary,
            hover_color=pal.secondary_hover,
            text_color=pal.secondary_text,
            font=("Segoe UI", 11, "bold"),
            command=self._on_check_updates_clicked,
        )
        self._btn_check_updates.pack(side="right")

        self._btn_install_update = ctk.CTkButton(
            tools_row1,
            text="",
            height=30,
            fg_color=pal.success,
            hover_color=pal.success_hover,
            text_color="#FFFFFF",
            font=("Segoe UI", 11, "bold"),
            command=self._on_update_badge_clicked,
        )

        tools_row2 = ctk.CTkFrame(self._settings_tools_card, fg_color="transparent")
        tools_row2.pack(fill="x", padx=12, pady=(4, 10))

        self._settings_open_cfg_btn = ctk.CTkButton(
            tools_row2,
            text="",
            height=30,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            command=self._on_open_config,
        )
        self._settings_open_cfg_btn.pack(side="left", padx=(0, 6))

        self._settings_open_dir_btn = ctk.CTkButton(
            tools_row2,
            text="",
            height=30,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            command=self._on_open_folder,
        )
        self._settings_open_dir_btn.pack(side="left", padx=(0, 6))

        self._btn_activity_log = ctk.CTkButton(
            tools_row2,
            text="",
            height=30,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            command=self._on_open_activity_log,
        )
        self._btn_activity_log.pack(side="left")

        self._settings_quit_btn = ctk.CTkButton(
            tools_row2,
            text="",
            height=30,
            fg_color=pal.danger,
            hover_color=pal.danger_hover,
            text_color="#FFFFFF",
            font=("Segoe UI", 12, "bold"),
            command=self._on_quit_app,
        )
        self._settings_quit_btn.pack(side="right")

        self._tools_status_lbl = ctk.CTkLabel(
            self._settings_tools_card, text="", text_color=pal.text_muted, font=("Segoe UI", 11), anchor="w"
        )
        self._tools_status_lbl.pack(fill="x", padx=14, pady=(0, 8))

    def _safe_after(self, fn: Callable[[], None]) -> None:
        if not self._alive:
            return
        try:
            self.root.after(0, fn)
        except tk.TclError:
            pass

    def _on_files_dropped(self, raw_paths: list[str]) -> None:
        if not self._alive:
            return
        exes = extract_exe_paths_from_drop(raw_paths)
        if not exes:
            msg = t("dnd_drop_none_valid", self.lang)
            self._bypass_status_lbl.configure(text=msg)
            self._vpn_status_lbl.configure(text=msg)
            return

        if self.active_tab_index == 2:
            added = 0
            for exe in exes:
                item = ("exe", os.path.basename(exe).lower())
                if item not in self._vpn_entries:
                    self._vpn_entries.append(item)
                    added += 1
            if added > 0:
                self._vpn_entries.sort(key=lambda it: (0 if it[0] == "exe" else 1, it[1]))
                self._refresh_vpn_list()
            self._vpn_status_lbl.configure(text=t("dnd_drop_added_vpn", self.lang, added=added))
            return

        if self._on_add_bypass_paths is not None:
            added, total = self._on_add_bypass_paths(exes, bool(self._bypass_restart_var.get()))
            self._bypass_status_lbl.configure(
                text=t("dnd_drop_added_bypass", self.lang, added=added, total=total)
            )
            self._reload_except_apps_from_snapshot()
            if self.active_tab_index == 0:
                self.select_tab(1)

    def set_update_info(self, info: UpdateInfo | None) -> None:
        """Показать или скрыть бейдж новой версии и кнопку автообновления."""
        self._update_info = info
        if not self._alive:
            return
        if info is not None and info.is_newer:
            self._update_badge_btn.configure(
                text=t("update_badge_text", self.lang, version=info.latest_version)
            )
            if not self._update_badge_btn.winfo_ismapped():
                self._update_badge_btn.pack(side="left", padx=(6, 0))
            self._btn_install_update.configure(text=t("update_btn_install_now", self.lang))
            if not self._btn_install_update.winfo_ismapped():
                self._btn_install_update.pack(side="right", padx=(0, 6))
        else:
            self._update_badge_btn.pack_forget()
            self._btn_install_update.pack_forget()

    def _on_update_badge_clicked(self) -> None:
        info = self._update_info
        if info is None or not info.is_newer:
            return
        if self._on_install_update is not None and getattr(sys, "frozen", False):
            ok = messagebox.askyesno(
                t("app_title", self.lang),
                t(
                    "update_open_release_prompt",
                    self.lang,
                    latest=info.latest_version,
                    current=info.current_version,
                ),
                parent=self.root,
            )
            if not ok:
                return
            self._btn_install_update.configure(state="disabled")
            self._update_badge_btn.configure(state="disabled")

            def _progress(dl: int, total: int) -> None:
                pct = min(100, round(dl * 100 / total)) if total > 0 else 0
                self._safe_after(
                    lambda p=pct: self._tools_status_lbl.configure(
                        text=t("update_downloading_msg", self.lang, pct=p)
                    )
                )

            def _worker() -> None:
                ok_inst, msg = self._on_install_update(info, _progress)  # type: ignore[misc]

                def _done() -> None:
                    if not self._alive:
                        return
                    self._btn_install_update.configure(state="normal")
                    self._update_badge_btn.configure(state="normal")
                    self._tools_status_lbl.configure(text=msg)
                    if not ok_inst:
                        messagebox.showerror(t("app_title", self.lang), msg, parent=self.root)

                self._safe_after(_done)

            threading.Thread(target=_worker, daemon=True).start()
            return

        ok = messagebox.askyesno(
            t("app_title", self.lang),
            t(
                "update_open_release_prompt",
                self.lang,
                latest=info.latest_version,
                current=info.current_version,
            ),
            parent=self.root,
        )
        if ok:
            webbrowser.open(info.release_url or info.download_url)

    def _on_restart_amnezia_clicked(self) -> None:
        if self._on_restart_amnezia is None:
            return
        self._amnezia_restart_btn.configure(state="disabled")

        def _worker() -> None:
            ok, msg = self._on_restart_amnezia()  # type: ignore[misc]

            def _apply() -> None:
                if not self._alive:
                    return
                self._amnezia_restart_btn.configure(state="normal")
                self.refresh_stats()
                if not ok and msg:
                    messagebox.showwarning(t("app_title", self.lang), msg, parent=self.root)
                elif msg:
                    messagebox.showinfo(t("app_title", self.lang), msg, parent=self.root)

            self._safe_after(_apply)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_fix_split_banner_clicked(self) -> None:
        if self._on_fix_split_tunnel is None:
            return
        if self._on_fix_split_tunnel():
            messagebox.showinfo(t("app_title", self.lang), t("split_repaired_msg", self.lang), parent=self.root)
        self.refresh_stats()

    def _on_open_diagnostics(self) -> None:
        if self._on_collect_diagnostics is None:
            return
        show_diagnostics_dialog(
            self._on_collect_diagnostics,
            self._on_fix_split_tunnel or (lambda: False),
            lang=self.lang,
            parent=self.root,
            theme=self.theme_key,
        )
        self.refresh_stats()

    def _on_open_activity_log(self) -> None:
        if self._on_get_activity_events is None:
            return
        events = self._on_get_activity_events()
        show_activity_log_dialog(
            events,
            on_clear=self._on_clear_activity_events,
            lang=self.lang,
            parent=self.root,
            theme=self.theme_key,
        )

    def _on_review_pending_clicked(self) -> None:
        if self._on_review_pending is not None:
            self._on_review_pending()

    def _match_builtin_scenario_key(self, label: str) -> str | None:
        cleaned = label.strip()
        if not cleaned:
            return None
        for key in BUILTIN_SCENARIO_KEYS:
            title_key = BUILTIN_SCENARIOS[key]["title_key"]
            for lang_code in (self.lang, "ru", "en"):
                if cleaned == t(title_key, lang_code):
                    return key
        return None

    def _on_scenario_selected(self, choice: str) -> None:
        self._selected_builtin_key = self._match_builtin_scenario_key(choice)
        self._update_scenario_description()

    def _update_scenario_description(self) -> None:
        if self._scenario_applying:
            return
        cur = self._scenario_var.get().strip()
        builtin_key = self._selected_builtin_key or self._match_builtin_scenario_key(cur)
        if builtin_key is not None and builtin_key in BUILTIN_SCENARIOS:
            self._selected_builtin_key = builtin_key
            self._scenario_desc_lbl.configure(
                text=t(BUILTIN_SCENARIOS[builtin_key]["desc_key"], self.lang)
            )
            self._scenario_delete_btn.configure(state="disabled")
        else:
            self._selected_builtin_key = None
            cnt = self._scenario_counts.get(cur, 0)
            self._scenario_desc_lbl.configure(
                text=t("scenario_custom_desc", self.lang, count=cnt)
            )
            self._scenario_delete_btn.configure(
                state="normal" if (cur and cur != "—") else "disabled"
            )

    def _on_apply_scenario_clicked(self) -> None:
        if self._on_apply_scenario is None or self._scenario_applying:
            return
        name = self._scenario_var.get().strip()
        if not name or name == "—":
            return

        self._scenario_applying = True
        self._scenario_apply_btn.configure(state="disabled")
        self._scenario_save_btn.configure(state="disabled")
        self._scenario_delete_btn.configure(state="disabled")
        self._scenario_menu.configure(state="disabled")
        self._scenario_desc_lbl.configure(
            text=t("scenario_applying_msg", self.lang, name=name)
        )

        apply_cb = self._on_apply_scenario

        def _worker() -> None:
            err_msg = ""
            ok_msg = ""
            try:
                ok_msg = apply_cb(name)
            except Exception as exc:
                err_msg = str(exc)

            def _done() -> None:
                if not self._alive:
                    return
                self._scenario_applying = False
                self._scenario_apply_btn.configure(state="normal")
                self._scenario_save_btn.configure(state="normal")
                self._scenario_menu.configure(state="normal")
                self.reload_snapshot()
                self._update_scenario_description()
                if err_msg:
                    messagebox.showerror(t("app_title", self.lang), err_msg, parent=self.root)
                elif ok_msg:
                    messagebox.showinfo(t("app_title", self.lang), ok_msg, parent=self.root)

            self.root.after(0, _done)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_save_scenario_clicked(self) -> None:
        if self._on_save_scenario is None or self._scenario_applying:
            return
        name = simpledialog.askstring(
            t("scenario_lbl", self.lang),
            t("scenario_save_prompt", self.lang),
            parent=self.root,
        )
        if not name or not name.strip():
            return
        cleaned = name.strip()
        msg = self._on_save_scenario(cleaned)
        if self._match_builtin_scenario_key(cleaned) is None:
            self._selected_builtin_key = None
            self._scenario_var.set(cleaned)
        self.reload_snapshot()
        if msg:
            messagebox.showinfo(t("app_title", self.lang), msg, parent=self.root)

    def _on_delete_scenario_clicked(self) -> None:
        if self._on_delete_scenario is None or self._scenario_applying:
            return
        name = self._scenario_var.get().strip()
        if not name or name == "—" or self._match_builtin_scenario_key(name) is not None:
            return
        msg = self._on_delete_scenario(name)
        self._selected_builtin_key = "gaming"
        self.reload_snapshot()
        if msg:
            messagebox.showinfo(t("app_title", self.lang), msg, parent=self.root)

    def _on_ping_mode_changed(self, mode_key: str) -> None:
        if mode_key in ("cur", "srv", "live"):
            self._ping_sub_mode = mode_key
        _style_pill_group(
            self._ping_mode_shell,
            self._ping_mode_btns,
            self._ping_sub_mode,
            self.pal,
            use_secondary=True,
        )
        for frame in (self._ping_frame_cur, self._ping_frame_srv, self._ping_frame_live):
            frame.pack_forget()
        if self._ping_sub_mode == "cur":
            self._ping_frame_cur.pack(fill="both", expand=True)
        elif self._ping_sub_mode == "srv":
            self._ping_frame_srv.pack(fill="both", expand=True)
        else:
            self._refresh_live_targets()
            self._ping_frame_live.pack(fill="both", expand=True)
            self._draw_live_chart()

    def _refresh_live_targets(self) -> None:
        choices: dict[str, tuple[str, int | None]] = {
            "Cloudflare (1.1.1.1:443)": ("1.1.1.1", 443),
            "Google (8.8.8.8:443)": ("8.8.8.8", 443),
            "Discord (discord.com:443)": ("discord.com", 443),
        }
        for srv in self._ping_servers:
            lbl = f"{srv.name} ({srv.address_label()})"
            choices[lbl] = (srv.host, srv.port)
        self._live_targets_map = choices
        vals = list(choices.keys())
        self._live_target_combo.configure(values=vals)
        if self._live_target_var.get() not in choices and vals:
            self._live_target_var.set(vals[0])

    def _toggle_live_monitor(self) -> None:
        if self._live_running:
            self._stop_live_monitor()
        else:
            self._start_live_monitor()

    def _start_live_monitor(self) -> None:
        sel = self._live_target_var.get().strip()
        if sel in self._live_targets_map:
            host, port = self._live_targets_map[sel]
        else:
            parsed = parse_server_input(sel, sel)
            if parsed is None:
                return
            host, port = parsed.host, parsed.port

        self._live_running = True
        self._live_stop_event.clear()
        self._live_toggle_btn.configure(
            text=t("ping_live_stop", self.lang),
            fg_color=pal.danger if (pal := self.pal) else "#EF4444",
            hover_color=self.pal.danger_hover,
            text_color="#FFFFFF",
        )

        def _worker() -> None:
            while not self._live_stop_event.is_set() and self._alive:
                rtt, _ = single_ping_probe(host, port, timeout_s=1.5)
                if self._live_stop_event.is_set() or not self._alive:
                    break

                def _push(val: float | None = rtt) -> None:
                    if not self._alive:
                        return
                    self._live_samples.append(val)
                    del self._live_samples[:-60]
                    self._draw_live_chart()
                    self._update_live_stats()

                self._safe_after(_push)
                self._live_stop_event.wait(timeout=1.0)

        threading.Thread(target=_worker, daemon=True).start()

    def _stop_live_monitor(self) -> None:
        self._live_running = False
        self._live_stop_event.set()
        if self._alive:
            self._live_toggle_btn.configure(
                text=t("ping_live_start", self.lang),
                fg_color=self.pal.accent,
                hover_color=self.pal.accent_hover,
                text_color=self.pal.accent_text,
            )

    def _clear_live_monitor(self) -> None:
        self._live_samples.clear()
        self._draw_live_chart()
        self._update_live_stats()

    def _update_live_stats(self) -> None:
        if not self._live_samples:
            self._live_stats_lbl.configure(text=t("ping_live_waiting", self.lang))
            return
        total = len(self._live_samples)
        valid = [v for v in self._live_samples if v is not None]
        loss_pct = round((total - len(valid)) * 100 / total)
        last_val = self._live_samples[-1]
        last_txt = _fmt_ms(last_val) if last_val is not None else t("ping_live_timeout", self.lang)
        if valid:
            mn = _fmt_ms(min(valid))
            av = _fmt_ms(sum(valid) / len(valid))
            mx = _fmt_ms(max(valid))
            jt = _fmt_ms(calc_jitter(valid))
        else:
            mn = av = mx = jt = "—"
        self._live_stats_lbl.configure(
            text=t(
                "ping_live_stats_fmt",
                self.lang,
                last=last_txt,
                min=mn,
                avg=av,
                max=mx,
                jitter=jt,
                loss=loss_pct,
            )
        )

    def _draw_live_chart(self) -> None:
        if not self._alive:
            return
        c = self._live_canvas
        pal = self.pal
        c.configure(bg=pal.card_bg)
        c.delete("all")
        w = max(200, int(c.winfo_width() or 760))
        h = max(140, int(c.winfo_height() or 220))
        pad_l, pad_r, pad_t, pad_b = 46, 14, 14, 22
        plot_w = max(40, w - pad_l - pad_r)
        plot_h = max(40, h - pad_t - pad_b)

        valid = [v for v in self._live_samples if v is not None]
        max_ms = max(100.0, max(valid) * 1.2) if valid else 120.0
        for frac in (0.0, 0.5, 1.0):
            y = pad_t + plot_h * frac
            c.create_line(pad_l, y, w - pad_r, y, fill=pal.border, dash=(3, 3))
            lbl_ms = round(max_ms * (1.0 - frac))
            c.create_text(pad_l - 6, y, text=f"{lbl_ms}", fill=pal.text_muted, anchor="e", font=("Consolas", 9))

        n = len(self._live_samples)
        if n == 0:
            return
        slots = max(n - 1, 1)
        prev_pt: tuple[float, float] | None = None
        for idx, val in enumerate(self._live_samples):
            x = pad_l + (idx / max(59, slots)) * plot_w
            if val is None:
                c.create_oval(x - 3, pad_t + plot_h - 3, x + 3, pad_t + plot_h + 3, fill=pal.ping_bad, outline="")
                prev_pt = None
                continue
            ratio = min(1.0, max(0.0, val / max_ms))
            y = pad_t + plot_h * (1.0 - ratio)
            if prev_pt is not None:
                c.create_line(prev_pt[0], prev_pt[1], x, y, fill=pal.accent, width=2)
            dot_col = pal.ping_good if val < 70 else (pal.ping_med if val < 150 else pal.ping_bad)
            c.create_oval(x - 2.5, y - 2.5, x + 2.5, y + 2.5, fill=dot_col, outline="")
            prev_pt = (x, y)

    def _load_snapshot_into_widgets(self, snap: dict[str, Any]) -> None:
        self._except_apps = [
            dict(entry)
            for entry in snap.get("except_apps", [])
            if isinstance(entry, dict) and str(entry.get("appPath", "")).strip()
        ]
        self._render_bypass_table()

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
        self._refresh_live_targets()

        history: list[CurrentVpnProbe] = []
        for raw in snap.get("ping_history", []):
            if isinstance(raw, CurrentVpnProbe):
                history.append(raw)
            elif isinstance(raw, dict):
                pr = CurrentVpnProbe.from_dict(raw)
                if pr is not None:
                    history.append(pr)
        if history or not self._current_vpn_history:
            self._current_vpn_history = history
        self._render_current_history()

        self._watch_dirs = [str(d) for d in snap.get("watch_dirs", []) if str(d).strip()]
        self._render_watch_dirs()

        self._ignored_exes = [str(p) for p in snap.get("ignored_exes", []) if str(p).strip()]
        self._render_ignored_list()

        self._scenario_names = [str(n) for n in snap.get("scenario_names", []) if str(n).strip()]
        raw_counts = snap.get("scenario_counts", {})
        self._scenario_counts = (
            {str(k): int(v) for k, v in raw_counts.items()}
            if isinstance(raw_counts, dict)
            else {}
        )
        self._refresh_scenario_menu()

        self._autostart_var.set(bool(snap.get("autostart_enabled", False)))
        self._auto_remove_var.set(bool(snap.get("auto_remove_deleted", True)))
        self._restart_auto_remove_var.set(bool(snap.get("restart_on_auto_remove", False)))
        self._dnd_var.set(bool(snap.get("dnd_fullscreen", True)))
        self._check_updates_var.set(bool(snap.get("check_updates", True)))
        self._reactive_watch_var.set(bool(snap.get("reactive_watch", True)))
        self._vpn_drop_var.set(bool(snap.get("notify_vpn_drop", True)))
        self._hotkey_var.set(bool(snap.get("global_hotkey_enabled", False)))
        interval_min = max(1, round(int(snap.get("poll_interval_seconds", 3600)) / 60))
        self._interval_var.set(str(interval_min))

    def _refresh_scenario_menu(self) -> None:
        builtin_labels = [t(BUILTIN_SCENARIOS[k]["title_key"], self.lang) for k in BUILTIN_SCENARIO_KEYS]
        options = [*builtin_labels, *self._scenario_names]
        self._scenario_menu.configure(values=options)
        if self._selected_builtin_key in BUILTIN_SCENARIOS:
            target = t(BUILTIN_SCENARIOS[self._selected_builtin_key]["title_key"], self.lang)
            if self._scenario_var.get() != target:
                self._scenario_var.set(target)
        else:
            cur = self._scenario_var.get()
            if cur not in options:
                self._selected_builtin_key = "gaming"
                self._scenario_var.set(options[0])
            else:
                self._selected_builtin_key = self._match_builtin_scenario_key(cur)
        self._update_scenario_description()

    def _render_bypass_table(self) -> None:
        self._bypass_tree.delete(*self._bypass_tree.get_children())
        self._shown_bypass_paths.clear()
        dead_set = {p.lower() for p in find_removed_except_apps(self._except_apps)}
        query = self._bypass_search_var.get().strip().lower()
        sorted_entries = sorted(
            self._except_apps,
            key=lambda e: (
                (str(e.get("appName", "")) or os.path.basename(str(e.get("appPath", "")))).lower(),
                str(e.get("appPath", "")).lower(),
            ),
        )
        for entry in sorted_entries:
            raw_path = str(entry.get("appPath", "")).strip()
            win_path = normalize_win_path(raw_path)
            app_name = str(entry.get("appName", "")).strip() or os.path.basename(win_path)
            if query and query not in app_name.lower() and query not in win_path.lower():
                continue
            is_dead = win_path.lower() in dead_set
            idx = len(self._shown_bypass_paths)
            self._shown_bypass_paths.append(win_path)
            disp_name = f"⚠ {app_name}" if is_dead else app_name
            tags = ("dead_path",) if is_dead else ()
            self._bypass_tree.insert("", tk.END, iid=str(idx), values=(disp_name, win_path), tags=tags)
        self._bypass_count_lbl.configure(
            text=t(
                "bypass_count_lbl",
                self.lang,
                shown=len(self._shown_bypass_paths),
                total=len(self._except_apps),
            )
        )

    def _selected_bypass_paths(self) -> list[str]:
        paths: list[str] = []
        for iid in self._bypass_tree.selection():
            idx = int(iid)
            if 0 <= idx < len(self._shown_bypass_paths):
                paths.append(self._shown_bypass_paths[idx])
        return paths

    def _on_bypass_add_exe(self) -> None:
        if self._on_add_bypass_paths is None:
            return
        fps = filedialog.askopenfilenames(
            parent=self.root,
            title=t("browse_exe_title", self.lang),
            filetypes=[
                (t("browse_filter_exe", self.lang), "*.exe"),
                (t("browse_filter_all", self.lang), "*.*"),
            ],
        )
        if not fps:
            return
        added, total = self._on_add_bypass_paths(list(fps), bool(self._bypass_restart_var.get()))
        self._bypass_status_lbl.configure(
            text=t("bypass_added_msg", self.lang, added=added, total=total)
        )
        self._reload_except_apps_from_snapshot()

    def _on_bypass_pick_running(self) -> None:
        if self._on_add_bypass_paths is None:
            return
        apps = (
            self._on_list_running_apps()
            if self._on_list_running_apps is not None
            else list_running_apps()
        )
        picked = pick_running_app_dialog(
            apps,
            lang=self.lang,
            parent=self.root,
            theme=self.theme_key,
            on_refresh=self._on_list_running_apps or list_running_apps,
        )
        if picked is None:
            return
        added, total = self._on_add_bypass_paths(
            [picked.exe_path], bool(self._bypass_restart_var.get())
        )
        self._bypass_status_lbl.configure(
            text=t("bypass_added_msg", self.lang, added=added, total=total)
        )
        self._reload_except_apps_from_snapshot()

    def _on_bypass_clean_dead_clicked(self) -> None:
        if self._on_clean_dead_bypass is None:
            return
        removed, total = self._on_clean_dead_bypass()
        if removed > 0:
            self._bypass_status_lbl.configure(
                text=t("bypass_dead_cleaned_msg", self.lang, removed=removed, total=total)
            )
            self._reload_except_apps_from_snapshot()
        else:
            self._bypass_status_lbl.configure(text=t("bypass_no_dead_msg", self.lang))

    def _on_bypass_remove_selected(self) -> None:
        if self._on_remove_bypass_paths is None:
            return
        paths = self._selected_bypass_paths()
        if not paths:
            messagebox.showinfo(
                t("app_title", self.lang), t("bypass_empty_sel_msg", self.lang), parent=self.root
            )
            return
        removed, total = self._on_remove_bypass_paths(paths, bool(self._bypass_restart_var.get()))
        self._bypass_status_lbl.configure(
            text=t("bypass_removed_msg", self.lang, removed=removed, total=total)
        )
        self._reload_except_apps_from_snapshot()

    def _on_bypass_move_to_vpn(self) -> None:
        if self._on_move_bypass_to_vpn is None:
            return
        paths = self._selected_bypass_paths()
        if not paths:
            messagebox.showinfo(
                t("app_title", self.lang), t("bypass_empty_sel_msg", self.lang), parent=self.root
            )
            return
        moved, removed = self._on_move_bypass_to_vpn(paths, bool(self._bypass_restart_var.get()))
        self._bypass_status_lbl.configure(
            text=t("bypass_moved_to_vpn_msg", self.lang, moved=moved, removed=removed)
        )
        self._load_snapshot_into_widgets(self._get_snapshot())
        self.refresh_stats()

    def _reload_except_apps_from_snapshot(self) -> None:
        snap = self._get_snapshot()
        self._except_apps = [
            dict(entry)
            for entry in snap.get("except_apps", [])
            if isinstance(entry, dict) and str(entry.get("appPath", "")).strip()
        ]
        self._render_bypass_table()
        self.refresh_stats()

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

    def _vpn_pick_running_clicked(self) -> None:
        apps = (
            self._on_list_running_apps()
            if self._on_list_running_apps is not None
            else list_running_apps()
        )
        picked = pick_running_app_dialog(
            apps,
            lang=self.lang,
            parent=self.root,
            theme=self.theme_key,
            on_refresh=self._on_list_running_apps or list_running_apps,
        )
        if picked is not None:
            self._vpn_add_raw(picked.name)

    def _vpn_apply_preset(self, preset_key: str) -> None:
        preset = VPN_APP_PRESETS.get(preset_key)
        if not preset:
            return
        added = 0
        for exe in preset.get("exes", []):
            item = ("exe", exe.lower())
            if item not in self._vpn_entries:
                self._vpn_entries.append(item)
                added += 1
        for kw in preset.get("keywords", []):
            item = ("keyword", kw.lower())
            if item not in self._vpn_entries:
                self._vpn_entries.append(item)
                added += 1
        if added > 0:
            self._vpn_entries.sort(key=lambda it: (0 if it[0] == "exe" else 1, it[1]))
            self._refresh_vpn_list()
            self._vpn_status_lbl.configure(text=t("preset_added_msg", self.lang, added=added))
        else:
            self._vpn_status_lbl.configure(text=t("preset_none_added_msg", self.lang))

    def _vpn_save_clicked(self) -> None:
        exes = [val for kind, val in self._vpn_entries if kind == "exe"]
        keywords = [val for kind, val in self._vpn_entries if kind == "keyword"]
        msg = self._on_save_vpn_apps(exes, keywords, bool(self._vpn_sync_var.get()))
        self._vpn_status_lbl.configure(text=msg.replace("\n", "  "))
        self._reload_except_apps_from_snapshot()

    @staticmethod
    def _srv_key(srv: PingServer) -> tuple[str, int | None]:
        return (srv.host.lower(), srv.port)

    def _render_current_history(self) -> None:
        self._cur_tree.delete(*self._cur_tree.get_children())
        reachable = [p.avg_ms for p in self._current_vpn_history if p.avg_ms is not None]
        best_avg = min(reachable) if reachable else None
        for probe in self._current_vpn_history:
            avg_txt = (
                _fmt_ms(probe.avg_ms)
                if probe.avg_ms is not None
                else t("ping_unreachable", self.lang)
            )
            prefix = "★ " if best_avg is not None and probe.avg_ms == best_avg else ""
            vals = (
                probe.timestamp,
                f"{prefix}{probe.location}",
                probe.ip,
                avg_txt,
                _fmt_ms(probe.jitter_ms),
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
        if self._on_save_ping_history is not None:
            self._on_save_ping_history([])

    def _run_current_probe(self) -> None:
        self._ping_cur_btn.configure(state="disabled")
        self._ping_status_var.set(t("ping_status_testing_current", self.lang))

        def _worker() -> None:
            probe = probe_current_vpn(count=4)

            def _apply() -> None:
                if not self._alive:
                    return
                self._current_vpn_history.insert(0, probe)
                del self._current_vpn_history[30:]
                self._render_current_history()
                if self._on_save_ping_history is not None:
                    self._on_save_ping_history(list(self._current_vpn_history))
                self._ping_cur_btn.configure(state="normal")
                self._ping_status_var.set(t("ping_status_done", self.lang))

            self._safe_after(_apply)

        threading.Thread(target=_worker, daemon=True).start()

    def _render_ping_servers(self) -> None:
        self._srv_tree.delete(*self._srv_tree.get_children())
        reachable = [
            r.avg_ms
            for srv in self._ping_servers
            if (r := self._ping_results.get(self._srv_key(srv))) is not None and r.avg_ms is not None
        ]
        best_avg = min(reachable) if reachable else None
        for idx, srv in enumerate(self._ping_servers):
            res = self._ping_results.get(self._srv_key(srv))
            if res is None:
                vals = (srv.name, srv.address_label(), "—", "—", "—", "—", "—")
                tag = "ping_idle"
            else:
                prefix = "★ " if best_avg is not None and res.avg_ms == best_avg else ""
                ptxt = (
                    _fmt_ms(res.avg_ms)
                    if res.avg_ms is not None
                    else t("ping_unreachable", self.lang)
                )
                vals = (
                    f"{prefix}{srv.name}",
                    srv.address_label(),
                    ptxt,
                    _fmt_ms(res.min_ms),
                    _fmt_ms(res.jitter_ms),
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
            self._refresh_live_targets()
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

    def _on_add_gaming_presets(self) -> None:
        added = self._add_ping_servers_unique(GAMING_PRESET_SERVERS)
        self._ping_status_var.set(t("ping_presets_added_msg", self.lang, added=added))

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
        self._refresh_live_targets()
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
            results = measure_servers_parallel(snapshot, count=4)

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

    def _render_watch_dirs(self) -> None:
        self._dirs_tree.delete(*self._dirs_tree.get_children())
        for idx, d in enumerate(self._watch_dirs):
            self._dirs_tree.insert("", tk.END, iid=str(idx), values=(d,))

    def _on_add_watch_dir(self) -> None:
        if self._on_save_watch_dirs is None:
            return
        dp = filedialog.askdirectory(parent=self.root, title=t("settings_section_watch_dirs", self.lang))
        if not dp:
            return
        norm = normalize_win_path(dp)
        if norm.lower() not in {d.lower() for d in self._watch_dirs}:
            self._watch_dirs.append(norm)
            self._on_save_watch_dirs(list(self._watch_dirs))
            self._render_watch_dirs()

    def _on_remove_watch_dirs(self) -> None:
        if self._on_save_watch_dirs is None:
            return
        sel = self._dirs_tree.selection()
        if not sel:
            return
        for idx in sorted({int(i) for i in sel}, reverse=True):
            if 0 <= idx < len(self._watch_dirs):
                self._watch_dirs.pop(idx)
        self._on_save_watch_dirs(list(self._watch_dirs))
        self._render_watch_dirs()

    def _on_reset_watch_dirs_clicked(self) -> None:
        if self._on_reset_watch_dirs is None:
            return
        self._watch_dirs = list(self._on_reset_watch_dirs())
        self._render_watch_dirs()

    def _render_ignored_list(self) -> None:
        self._ignored_tree.delete(*self._ignored_tree.get_children())
        for idx, path in enumerate(self._ignored_exes):
            self._ignored_tree.insert("", tk.END, iid=str(idx), values=(path,))

    def _on_remove_ignored_clicked(self) -> None:
        if self._on_remove_ignored is None:
            return
        sel = self._ignored_tree.selection()
        if not sel:
            return
        chosen = [self._ignored_exes[int(i)] for i in sel if 0 <= int(i) < len(self._ignored_exes)]
        if not chosen:
            return
        self._on_remove_ignored(chosen)
        chosen_lower = {p.lower() for p in chosen}
        self._ignored_exes = [p for p in self._ignored_exes if p.lower() not in chosen_lower]
        self._render_ignored_list()

    def _on_clear_ignored_clicked(self) -> None:
        if self._on_clear_ignored is None:
            return
        self._on_clear_ignored()
        self._ignored_exes.clear()
        self._render_ignored_list()

    def _on_restore_backup_clicked(self) -> None:
        if self._on_restore_backup is None:
            return
        msg = self._on_restore_backup()
        if msg:
            self._tools_status_lbl.configure(text=msg.replace("\n", " "))
            self._reload_except_apps_from_snapshot()

    def _on_export_profile_clicked(self) -> None:
        if self._on_export_profile is None:
            return
        msg = self._on_export_profile()
        if msg:
            self._tools_status_lbl.configure(text=msg.replace("\n", " "))

    def _on_import_profile_clicked(self) -> None:
        if self._on_import_profile is None:
            return
        msg = self._on_import_profile()
        if msg:
            self._tools_status_lbl.configure(text=msg.replace("\n", " "))
            snap = self._get_snapshot()
            self.lang = normalize_lang(snap.get("lang"))
            self.set_theme(str(snap.get("theme", self.theme_key)), notify_callback=False)
            self._load_snapshot_into_widgets(snap)
            self.set_language(self.lang, notify_callback=False)

    def _on_check_updates_clicked(self) -> None:
        if self._on_check_updates is None:
            return
        self._btn_check_updates.configure(state="disabled")
        self._tools_status_lbl.configure(text=t("update_checking_msg", self.lang))

        def _worker() -> None:
            info = self._on_check_updates()  # type: ignore[misc]

            def _apply() -> None:
                if not self._alive:
                    return
                self._btn_check_updates.configure(state="normal")
                self.set_update_info(info)
                if info is None:
                    self._tools_status_lbl.configure(text=t("update_failed_msg", self.lang))
                elif info.is_newer:
                    self._tools_status_lbl.configure(
                        text=t(
                            "update_available_msg",
                            self.lang,
                            latest=info.latest_version,
                            current=info.current_version,
                        )
                    )
                    self._on_update_badge_clicked()
                else:
                    self._tools_status_lbl.configure(
                        text=t("update_uptodate_msg", self.lang, current=info.current_version)
                    )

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
            bool(self._dnd_var.get()),
            bool(self._check_updates_var.get()),
            bool(self._reactive_watch_var.get()),
            bool(self._vpn_drop_var.get()),
            bool(self._hotkey_var.get()),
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
        self._update_badge_btn.configure(fg_color=pal.success, hover_color=pal.success_hover)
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

        self._split_warn_banner.configure(fg_color=pal.badge_primary_bg, border_color=pal.danger)
        self._split_warn_lbl.configure(text_color=pal.ping_bad)
        self._split_warn_btn.configure(fg_color=pal.danger, hover_color=pal.danger_hover)

        self._pending_banner.configure(fg_color=pal.badge_secondary_bg, border_color=pal.secondary)
        self._pending_banner_lbl.configure(text_color=pal.text_primary)
        self._pending_banner_btn.configure(
            fg_color=pal.secondary, hover_color=pal.secondary_hover, text_color=pal.secondary_text
        )

        self._home_status_card.configure(fg_color=pal.card_bg, border_color=pal.border)
        self._home_status_dot.configure(text_color=pal.success)
        self._home_status_lbl.configure(text_color=pal.text_primary)
        self._home_autostart_sw.configure(
            progress_color=pal.accent, button_color=pal.text_primary, text_color=pal.text_muted
        )
        self._home_status_sep.configure(fg_color=pal.border)
        self._amnezia_status_lbl.configure(text_color=pal.text_primary)
        for btn in (self._amnezia_restart_btn, self._home_activity_btn):
            btn.configure(
                fg_color=pal.input_bg,
                hover_color=pal.card_hover,
                border_color=pal.border,
                text_color=pal.text_primary,
            )
        self._home_diag_btn.configure(
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            text_color=pal.secondary,
        )

        self._scenario_card.configure(fg_color=pal.card_bg, border_color=pal.border)
        self._scenario_lbl.configure(text_color=pal.text_muted)
        self._scenario_menu.configure(
            fg_color=pal.input_bg,
            button_color=pal.border,
            button_hover_color=pal.card_hover,
            dropdown_fg_color=pal.card_bg,
            dropdown_hover_color=pal.card_hover,
            dropdown_text_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._scenario_apply_btn.configure(
            fg_color=pal.accent, hover_color=pal.accent_hover, text_color=pal.accent_text
        )
        self._scenario_save_btn.configure(
            fg_color=pal.input_bg, hover_color=pal.card_hover, border_color=pal.border, text_color=pal.text_primary
        )
        self._scenario_delete_btn.configure(
            fg_color=pal.input_bg, hover_color=pal.card_hover, border_color=pal.border, text_color=pal.ping_bad
        )
        self._scenario_desc_lbl.configure(text_color=pal.text_muted)

        self._home_actions_title_lbl.configure(text_color=pal.text_muted)
        self._home_hint_lbl.configure(text_color=pal.text_muted)

        for _, _, _, role, box, bar, t_lbl, d_lbl, cta in self._home_cards:
            box.configure(fg_color=pal.card_bg, border_color=pal.border)
            if role == "secondary":
                bar_col, cta_bg, cta_fg = pal.secondary, pal.badge_secondary_bg, pal.badge_secondary_fg
            elif role == "success":
                bar_col, cta_bg, cta_fg = pal.success, pal.badge_primary_bg, pal.success
            else:
                bar_col, cta_bg, cta_fg = pal.accent, pal.badge_primary_bg, pal.badge_primary_fg
            bar.configure(fg_color=bar_col)
            t_lbl.configure(text_color=pal.text_primary)
            d_lbl.configure(text_color=pal.text_muted)
            cta.configure(fg_color=cta_bg, hover_color=pal.card_hover, text_color=cta_fg)

        # Вкладка 1: Без VPN
        self._bypass_header_lbl.configure(text_color=pal.text_primary)
        self._bypass_search_entry.configure(
            fg_color=pal.input_bg, border_color=pal.border, text_color=pal.text_primary
        )
        for lbl in (self._bypass_count_lbl, self._bypass_dnd_lbl):
            lbl.configure(text_color=pal.text_muted)
        self._bypass_add_exe_btn.configure(
            fg_color=pal.accent, hover_color=pal.accent_hover, text_color=pal.accent_text
        )
        self._bypass_from_running_btn.configure(
            fg_color=pal.card_bg, hover_color=pal.card_hover, border_color=pal.border, text_color=pal.text_primary
        )
        self._bypass_clean_dead_btn.configure(
            fg_color=pal.card_bg, hover_color=pal.card_hover, border_color=pal.border, text_color=pal.ping_med
        )
        self._bypass_move_vpn_btn.configure(
            fg_color=pal.card_bg, hover_color=pal.card_hover, border_color=pal.border, text_color=pal.secondary
        )
        self._bypass_remove_btn.configure(
            fg_color=pal.card_bg, hover_color=pal.card_hover, border_color=pal.border, text_color=pal.ping_bad
        )
        self._bypass_wrap.configure(fg_color=pal.card_bg, border_color=pal.border)
        self._bypass_tree.tag_configure("dead_path", foreground=pal.ping_bad)
        self._bypass_restart_sw.configure(
            progress_color=pal.accent, button_color=pal.text_primary, text_color=pal.text_primary
        )
        self._bypass_status_lbl.configure(text_color=pal.ping_good)

        # Вкладка 2: Через VPN
        self._vpn_header_lbl.configure(text_color=pal.text_primary)
        self._vpn_entry.configure(fg_color=pal.input_bg, border_color=pal.border, text_color=pal.text_primary)
        self._vpn_add_btn.configure(fg_color=pal.accent, hover_color=pal.accent_hover, text_color=pal.accent_text)
        for btn in (self._vpn_browse_btn, self._vpn_running_btn):
            btn.configure(
                fg_color=pal.card_bg, hover_color=pal.card_hover, border_color=pal.border, text_color=pal.text_primary
            )
        self._vpn_presets_lbl.configure(text_color=pal.text_muted)
        for btn in self._vpn_preset_btns.values():
            btn.configure(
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

        # Вкладка 3: Тест пинга
        _style_pill_group(
            self._ping_mode_shell,
            self._ping_mode_btns,
            self._ping_sub_mode,
            pal,
            use_secondary=True,
        )
        for lbl in (self._ping_status_lbl, self._ping_cur_desc_lbl, self._ping_srv_desc_lbl, self._srv_hint_lbl, self._ping_live_desc_lbl):
            lbl.configure(text_color=pal.text_muted)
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

        self._srv_name_entry.configure(
            fg_color=pal.input_bg, border_color=pal.border, text_color=pal.text_primary
        )
        self._srv_addr_entry.configure(
            fg_color=pal.input_bg, border_color=pal.border, text_color=pal.text_primary
        )
        self._srv_add_btn.configure(
            fg_color=pal.accent, hover_color=pal.accent_hover, text_color=pal.accent_text
        )
        for btn in (self._srv_import_conf_btn, self._srv_import_dir_btn, self._live_clear_btn):
            btn.configure(
                fg_color=pal.card_bg,
                hover_color=pal.card_hover,
                border_color=pal.border,
                text_color=pal.text_primary,
            )
        self._srv_presets_btn.configure(
            fg_color=pal.card_bg, hover_color=pal.card_hover, border_color=pal.border, text_color=pal.secondary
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

        self._live_target_combo.configure(
            fg_color=pal.input_bg,
            border_color=pal.border,
            button_color=pal.border,
            button_hover_color=pal.card_hover,
            dropdown_fg_color=pal.card_bg,
            dropdown_hover_color=pal.card_hover,
            dropdown_text_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        if self._live_running:
            self._live_toggle_btn.configure(
                fg_color=pal.danger, hover_color=pal.danger_hover, text_color="#FFFFFF"
            )
        else:
            self._live_toggle_btn.configure(
                fg_color=pal.accent, hover_color=pal.accent_hover, text_color=pal.accent_text
            )
        self._live_wrap.configure(fg_color=pal.card_bg, border_color=pal.border)
        self._live_stats_lbl.configure(text_color=pal.text_primary)
        self._draw_live_chart()

        # Вкладка 4: Настройки
        for lbl in (
            self._settings_general_title,
            self._settings_dirs_title,
            self._settings_ignored_title,
            self._settings_tools_title,
            self._settings_interval_unit_lbl,
            self._tools_status_lbl,
        ):
            lbl.configure(text_color=pal.text_muted)
        for card in (
            self._settings_card,
            self._settings_dirs_card,
            self._settings_ignored_card,
            self._settings_tools_card,
        ):
            card.configure(fg_color=pal.card_bg, border_color=pal.border)

        for sw in (
            self._settings_autostart_sw,
            self._settings_auto_remove_sw,
            self._settings_restart_auto_remove_sw,
            self._settings_dnd_sw,
            self._settings_reactive_sw,
            self._settings_vpn_drop_sw,
            self._settings_hotkey_sw,
            self._settings_check_updates_sw,
        ):
            sw.configure(
                progress_color=pal.accent, button_color=pal.text_primary, text_color=pal.text_primary
            )
        for lbl in (self._settings_interval_lbl, self._settings_lang_lbl, self._settings_theme_lbl):
            lbl.configure(text_color=pal.text_primary)
        self._settings_interval_menu.configure(
            fg_color=pal.input_bg,
            button_color=pal.border,
            button_hover_color=pal.card_hover,
            dropdown_fg_color=pal.card_bg,
            dropdown_hover_color=pal.card_hover,
            dropdown_text_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        _style_pill_group(self._settings_lang_shell, self._settings_lang_btns, self.lang, pal)
        _style_pill_group(self._settings_theme_shell, self._settings_theme_btns, self.theme_key, pal)
        self._settings_save_btn.configure(
            fg_color=pal.accent, hover_color=pal.accent_hover, text_color=pal.accent_text
        )
        self._settings_status_lbl.configure(text_color=pal.ping_good)

        self._dirs_add_btn.configure(
            fg_color=pal.accent, hover_color=pal.accent_hover, text_color=pal.accent_text
        )
        for btn in (self._dirs_remove_btn, self._ignored_clear_btn):
            btn.configure(
                fg_color=pal.input_bg, hover_color=pal.card_hover, border_color=pal.border, text_color=pal.ping_bad
            )
        for btn in (
            self._dirs_reset_btn,
            self._ignored_restore_btn,
            self._btn_restore_backup,
            self._btn_export_profile,
            self._btn_import_profile,
            self._settings_open_cfg_btn,
            self._settings_open_dir_btn,
            self._btn_activity_log,
        ):
            btn.configure(
                fg_color=pal.input_bg,
                hover_color=pal.card_hover,
                border_color=pal.border,
                text_color=pal.text_primary,
            )
        self._btn_check_updates.configure(
            fg_color=pal.secondary, hover_color=pal.secondary_hover, text_color=pal.secondary_text
        )
        self._btn_install_update.configure(fg_color=pal.success, hover_color=pal.success_hover)
        self._settings_quit_btn.configure(fg_color=pal.danger, hover_color=pal.danger_hover)

    def set_theme(self, theme: str, notify_callback: bool = True) -> None:
        """Мгновенно переключить визуальную тему без перезапуска окна."""
        pal = get_theme(theme)
        self.pal = pal
        self.theme_key = pal.key
        self._theme_display_var.set(pal.name)
        self._apply_theme()
        self.refresh_stats()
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
        self.set_update_info(self._update_info)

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
        self._pending_banner_btn.configure(text=t("pending_banner_btn", self.lang))
        self._split_warn_lbl.configure(text=t("split_warn_text", self.lang))
        self._split_warn_btn.configure(text=t("split_warn_fix_btn", self.lang))
        self._home_diag_btn.configure(text=t("btn_diagnostics", self.lang))
        self._home_activity_btn.configure(text=t("btn_activity_log", self.lang))
        self._scenario_lbl.configure(text=t("scenario_lbl", self.lang))
        self._scenario_apply_btn.configure(text=t("scenario_btn_apply", self.lang))
        self._scenario_save_btn.configure(text=t("scenario_btn_save", self.lang))
        self._scenario_delete_btn.configure(text=t("scenario_btn_delete", self.lang))
        self._refresh_scenario_menu()

        # Вкладка 1: Без VPN
        self._bypass_header_lbl.configure(text=t("bypass_header", self.lang))
        self._bypass_search_entry.configure(placeholder_text=t("bypass_search_placeholder", self.lang))
        self._bypass_add_exe_btn.configure(text=t("bypass_btn_add_exe", self.lang))
        self._bypass_from_running_btn.configure(text=t("bypass_btn_from_running", self.lang))
        self._bypass_clean_dead_btn.configure(text=t("bypass_btn_clean_dead", self.lang))
        self._bypass_move_vpn_btn.configure(text=t("bypass_btn_move_to_vpn", self.lang))
        self._bypass_remove_btn.configure(text=t("bypass_btn_remove", self.lang))
        self._bypass_dnd_lbl.configure(text=t("dnd_drop_hint", self.lang))
        self._bypass_restart_sw.configure(text=t("bypass_restart_cb", self.lang))
        self._bypass_tree.heading("app", text=t("bypass_col_app", self.lang))
        self._bypass_tree.heading("path", text=t("bypass_col_path", self.lang))
        self._bypass_status_lbl.configure(text="")
        self._render_bypass_table()

        # Вкладка 2: Через VPN
        self._vpn_header_lbl.configure(text=t("vpn_apps_header", self.lang))
        self._vpn_add_btn.configure(text=t("btn_add", self.lang))
        self._vpn_browse_btn.configure(text=t("btn_browse_exe", self.lang))
        self._vpn_running_btn.configure(text=t("vpn_btn_from_running", self.lang))
        self._vpn_presets_lbl.configure(text=t("vpn_presets_lbl", self.lang))
        self._vpn_preset_btns["browsers"].configure(text=t("preset_browsers", self.lang))
        self._vpn_preset_btns["messengers"].configure(text=t("preset_messengers", self.lang))
        self._vpn_preset_btns["media_ai"].configure(text=t("preset_media_ai", self.lang))
        self._vpn_hint_lbl.configure(text=t("vpn_apps_hint", self.lang))
        self._vpn_sync_sw.configure(text=t("vpn_apps_sync_cb", self.lang))
        self._vpn_save_btn.configure(text=t("btn_save", self.lang))
        self._vpn_status_lbl.configure(text="")
        self._refresh_vpn_list()

        # Вкладка 3: Тест пинга
        self._ping_mode_btns["cur"].configure(text=t("ping_tab_current", self.lang))
        self._ping_mode_btns["srv"].configure(text=t("ping_tab_servers", self.lang))
        self._ping_mode_btns["live"].configure(text=t("ping_tab_live", self.lang))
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
        self._cur_tree.heading("jitter", text=t("ping_col_jitter", self.lang))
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
        self._srv_presets_btn.configure(text=t("ping_btn_gaming_presets", self.lang))
        self._srv_remove_btn.configure(text=t("ping_btn_remove_server", self.lang))
        self._srv_ping_all_btn.configure(text=t("ping_btn_test_all", self.lang))

        self._srv_tree.heading("name", text=t("ping_col_server", self.lang))
        self._srv_tree.heading("address", text=t("ping_col_address", self.lang))
        self._srv_tree.heading("ping", text=t("ping_col_ping", self.lang))
        self._srv_tree.heading("min", text=t("ping_col_min", self.lang))
        self._srv_tree.heading("jitter", text=t("ping_col_jitter", self.lang))
        self._srv_tree.heading("loss", text=t("ping_col_loss", self.lang))
        self._srv_tree.heading("method", text=t("ping_col_method", self.lang))
        self._render_ping_servers()

        self._ping_live_desc_lbl.configure(text=t("ping_live_desc", self.lang))
        self._live_toggle_btn.configure(
            text=t("ping_live_stop", self.lang) if self._live_running else t("ping_live_start", self.lang)
        )
        self._live_clear_btn.configure(text=t("ping_live_clear", self.lang))
        self._update_live_stats()

        # Вкладка 4: Настройки
        self._settings_general_title.configure(text=t("settings_section_general", self.lang).upper())
        self._settings_autostart_sw.configure(text=t("settings_autostart_cb", self.lang))
        self._settings_interval_lbl.configure(text=t("settings_interval_lbl", self.lang))
        self._settings_interval_unit_lbl.configure(text=t("settings_interval_unit", self.lang))
        self._settings_auto_remove_sw.configure(text=t("settings_auto_remove_cb", self.lang))
        self._settings_restart_auto_remove_sw.configure(
            text=t("settings_restart_auto_remove_cb", self.lang)
        )
        self._settings_dnd_sw.configure(text=t("settings_dnd_cb", self.lang))
        self._settings_reactive_sw.configure(text=t("settings_reactive_watch_cb", self.lang))
        self._settings_vpn_drop_sw.configure(text=t("settings_vpn_drop_cb", self.lang))
        self._settings_hotkey_sw.configure(text=t("settings_hotkey_cb", self.lang))
        self._settings_check_updates_sw.configure(text=t("settings_check_updates_cb", self.lang))
        self._settings_lang_lbl.configure(text=t("settings_lang_lbl", self.lang))
        self._settings_theme_lbl.configure(text=t("settings_theme_lbl", self.lang))
        self._settings_save_btn.configure(text=t("settings_btn_save", self.lang))
        self._settings_status_lbl.configure(text="")

        self._settings_dirs_title.configure(text=t("settings_section_watch_dirs", self.lang).upper())
        self._dirs_tree.heading("dir", text=t("settings_dirs_col", self.lang))
        self._dirs_add_btn.configure(text=t("settings_btn_add_dir", self.lang))
        self._dirs_remove_btn.configure(text=t("settings_btn_remove_dir", self.lang))
        self._dirs_reset_btn.configure(text=t("settings_btn_reset_dirs", self.lang))

        self._settings_ignored_title.configure(text=t("settings_section_ignored", self.lang).upper())
        self._ignored_tree.heading("path", text=t("settings_ignored_col", self.lang))
        self._ignored_restore_btn.configure(text=t("settings_btn_unignore", self.lang))
        self._ignored_clear_btn.configure(text=t("settings_btn_clear_ignored", self.lang))

        self._settings_tools_title.configure(text=t("settings_section_backup_profile", self.lang).upper())
        self._btn_restore_backup.configure(text=t("settings_btn_restore_backup", self.lang))
        self._btn_export_profile.configure(text=t("settings_btn_export_profile", self.lang))
        self._btn_import_profile.configure(text=t("settings_btn_import_profile", self.lang))
        self._btn_check_updates.configure(text=t("settings_btn_check_updates", self.lang))
        self._btn_install_update.configure(text=t("update_btn_install_now", self.lang))
        self._settings_open_cfg_btn.configure(text=t("settings_btn_open_config", self.lang))
        self._settings_open_dir_btn.configure(text=t("settings_btn_open_folder", self.lang))
        self._btn_activity_log.configure(text=t("btn_activity_log", self.lang))
        self._settings_quit_btn.configure(text=t("settings_btn_quit_app", self.lang))
        self._tools_status_lbl.configure(text="")

        self.refresh_stats()
        if notify_callback:
            self._on_change_language(self.lang)

    def refresh_stats(self) -> None:
        """Обновить KPI-карточки, баннеры DND/Split-Tunnel и живой статус AmneziaVPN."""
        if not self._alive:
            return
        snap = self._get_snapshot()
        bypass_cnt = int(snap.get("bypass_count", len(self._except_apps)))
        vpn_cnt = len(self._vpn_entries)
        srv_cnt = len(self._ping_servers)

        self._kpi_value_labels[0].configure(text=str(bypass_cnt))
        self._kpi_value_labels[1].configure(text=str(vpn_cnt))
        self._kpi_value_labels[2].configure(text=str(srv_cnt))

        health = snap.get("split_tunnel_health")
        if isinstance(health, SplitTunnelHealth) and not health.ok:
            if not self._split_warn_banner.winfo_ismapped():
                self._split_warn_banner.pack(
                    fill="x", pady=(0, 8), before=self._home_status_card
                )
        else:
            self._split_warn_banner.pack_forget()

        pending_cnt = int(snap.get("pending_count", 0))
        if pending_cnt > 0:
            self._pending_banner_lbl.configure(
                text=t("pending_banner_text", self.lang, count=pending_cnt)
            )
            if not self._pending_banner.winfo_ismapped():
                self._pending_banner.pack(
                    fill="x", pady=(0, 8), before=self._home_status_card
                )
        else:
            self._pending_banner.pack_forget()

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

        raw_status = snap.get("amnezia_status")
        if isinstance(raw_status, AmneziaStatus):
            st = raw_status
        else:
            st = AmneziaStatus(False, False, False, "")

        if st.tunnel_active:
            dot_col = self.pal.ping_good
            status_txt = t("vpn_status_connected", self.lang, tunnel=st.tunnel_name or "VPN")
            btn_txt = t("btn_restart_amnezia", self.lang)
        elif st.ui_running:
            dot_col = self.pal.ping_med
            status_txt = t("vpn_status_running_no_tunnel", self.lang)
            btn_txt = t("btn_restart_amnezia", self.lang)
        elif st.service_running:
            dot_col = self.pal.ping_med
            status_txt = t("vpn_status_service_only", self.lang)
            btn_txt = t("btn_start_amnezia", self.lang)
        else:
            dot_col = self.pal.ping_bad
            status_txt = t("vpn_status_stopped", self.lang)
            btn_txt = t("btn_start_amnezia", self.lang)

        self._amnezia_dot.configure(text_color=dot_col)
        self._amnezia_status_lbl.configure(text=status_txt)
        self._amnezia_restart_btn.configure(text=btn_txt)

    def reload_snapshot(self) -> None:
        """Перечитать снимок состояния во все виджеты и обновить главную страницу."""
        if not self._alive:
            return
        self._load_snapshot_into_widgets(self._get_snapshot())
        self.refresh_stats()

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
        self._stop_live_monitor()
        self.root.withdraw()

    def run(self) -> None:
        self.root.mainloop()

    def destroy(self) -> None:
        if not self._alive:
            return
        self._alive = False
        self._live_stop_event.set()
        try:
            self._drop_target.detach()
        except Exception:
            pass
        try:
            self.root.quit()
        except tk.TclError:
            pass
        try:
            self.root.destroy()
        except tk.TclError:
            pass
