"""Модальные диалоги подтверждения, диагностики, журнала, выбора окон, VPN и пинга."""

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
    AppRouteStatus,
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
from ui_helpers import (
    _apply_windows_titlebar_theme,
    _configure_treeview_style,
    _create_pill_group,
    _fmt_ms,
    _latency_tag,
    _style_pill_group,
)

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
                    amn_txt = (
                        t("vpn_status_running_other_vpn", lang, other=st.other_vpn_name)
                        if st.other_vpn_active
                        else t("vpn_status_running_no_tunnel", lang)
                    )
                    amn_col = pal.ping_med
                elif st.other_vpn_active:
                    amn_txt = t("vpn_status_other_vpn", lang, other=st.other_vpn_name)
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


def show_route_inspector_dialog(
    parent: tk.Misc,
    get_routes: Callable[[], list[AppRouteStatus]],
    on_toggle_route: Callable[[AppRouteStatus], str],
    lang: str = "ru",
    theme: str = DEFAULT_THEME,
) -> None:
    """Показать окно Инспектора маршрутов (кто идёт через VPN, а кто напрямую)."""
    pal = get_theme(theme)
    win = ctk.CTkToplevel(parent, fg_color=pal.win_bg)
    win.title(t("route_inspector_title", lang))
    win.geometry("860x540")
    win.minsize(720, 420)
    try:
        if parent.winfo_viewable():
            win.transient(parent)
    except tk.TclError:
        pass
    _apply_windows_titlebar_theme(win, pal)
    _configure_treeview_style(win, pal)

    ctk.CTkLabel(
        win,
        text=t("route_inspector_desc", lang),
        text_color=pal.text_primary,
        font=("Segoe UI", 12),
        wraplength=810,
        justify="left",
        anchor="w",
    ).pack(fill="x", padx=16, pady=(14, 8))

    bar = ctk.CTkFrame(win, fg_color="transparent")
    bar.pack(fill="x", padx=16, pady=(0, 8))

    search_var = tk.StringVar()
    search_entry = ctk.CTkEntry(
        bar,
        textvariable=search_var,
        placeholder_text=t("picker_search_placeholder", lang),
        fg_color=pal.input_bg,
        border_color=pal.border,
        text_color=pal.text_primary,
        height=32,
    )
    search_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

    routes_cache: list[AppRouteStatus] = []
    shown_routes: list[AppRouteStatus] = []

    wrap = ctk.CTkFrame(
        win, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
    )
    wrap.pack(fill="both", expand=True, padx=16, pady=(0, 8))

    tree = ttk.Treeview(
        wrap,
        columns=("app", "route", "reason", "path"),
        show="headings",
        style="Cyber.Treeview",
        selectmode="browse",
    )
    scroll = ttk.Scrollbar(wrap, orient=tk.VERTICAL, command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 0), pady=4)
    scroll.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 4), pady=4)

    for col, (head, w) in {
        "app": (t("bypass_col_app", lang), 150),
        "route": (t("route_col_route", lang), 165),
        "reason": (t("route_col_reason", lang), 150),
        "path": (t("bypass_col_path", lang), 340),
    }.items():
        tree.heading(col, text=head)
        tree.column(col, width=w, minwidth=80, anchor=tk.W)
    tree.tag_configure("route_direct", foreground=pal.ping_good)
    tree.tag_configure("route_vpn", foreground=pal.secondary)

    status_var = tk.StringVar(value="")

    def _render(*_args: object) -> None:
        query = search_var.get().strip().lower()
        tree.delete(*tree.get_children())
        shown_routes.clear()
        for item in routes_cache:
            app = item.app
            name = str(getattr(app, "name", ""))
            exe_path = str(getattr(app, "exe_path", ""))
            win_title = str(getattr(app, "window_title", ""))
            if query and (
                query not in name.lower()
                and query not in exe_path.lower()
                and query not in win_title.lower()
            ):
                continue
            route_txt = (
                t("route_badge_direct", lang)
                if item.route == "direct"
                else t("route_badge_vpn", lang)
            )
            reason_key = (
                "route_reason_except"
                if item.reason == "except_apps"
                else (
                    "route_reason_protected"
                    if item.reason == "protected_rule"
                    else "route_reason_default"
                )
            )
            tag = "route_direct" if item.route == "direct" else "route_vpn"
            idx = len(shown_routes)
            shown_routes.append(item)
            tree.insert(
                "",
                tk.END,
                iid=str(idx),
                values=(name, route_txt, t(reason_key, lang), exe_path),
                tags=(tag,),
            )

    def _reload() -> None:
        nonlocal routes_cache
        routes_cache = list(get_routes())
        _render()

    def _toggle_selected() -> None:
        sel = tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if 0 <= idx < len(shown_routes):
            msg = on_toggle_route(shown_routes[idx])
            if msg:
                status_var.set(msg)
            _reload()

    ctk.CTkButton(
        bar,
        text=t("btn_refresh", lang),
        width=100,
        height=32,
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_primary,
        command=_reload,
    ).pack(side="right")

    search_var.trace_add("write", _render)
    tree.bind("<Double-1>", lambda _e: _toggle_selected())
    _reload()

    bottom = ctk.CTkFrame(win, fg_color="transparent")
    bottom.pack(fill="x", padx=16, pady=(0, 14))
    ctk.CTkLabel(
        bottom, textvariable=status_var, text_color=pal.ping_good, font=("Segoe UI", 11), anchor="w"
    ).pack(side="left", fill="x", expand=True)
    ctk.CTkButton(
        bottom,
        text=t("btn_close", lang),
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_primary,
        width=96,
        command=win.destroy,
    ).pack(side="right")
    ctk.CTkButton(
        bottom,
        text=t("route_btn_toggle", lang),
        fg_color=pal.accent,
        hover_color=pal.accent_hover,
        text_color=pal.accent_text,
        font=("Segoe UI", 12, "bold"),
        command=_toggle_selected,
    ).pack(side="right", padx=(0, 8))

    win.protocol("WM_DELETE_WINDOW", win.destroy)
    win.lift()
    win.focus_force()
    try:
        win.grab_set()
        parent.wait_window(win)
    except tk.TclError:
        pass


def show_noise_cleanup_dialog(
    parent: tk.Misc,
    noisy_items: list[tuple[str, str]],
    lang: str = "ru",
    theme: str = DEFAULT_THEME,
) -> list[str] | None:
    """Показать чеклист служебного шума в списке «Без VPN» для удаления."""
    if not noisy_items:
        return None
    pal = get_theme(theme)
    win = ctk.CTkToplevel(parent, fg_color=pal.win_bg)
    win.title(t("noise_clean_title", lang))
    win.geometry("760x480")
    win.minsize(620, 360)
    try:
        if parent.winfo_viewable():
            win.transient(parent)
    except tk.TclError:
        pass
    _apply_windows_titlebar_theme(win, pal)

    ctk.CTkLabel(
        win,
        text=t("noise_clean_desc", lang, count=len(noisy_items)),
        text_color=pal.text_primary,
        font=("Segoe UI", 12),
        wraplength=710,
        justify="left",
        anchor="w",
    ).pack(fill="x", padx=16, pady=(14, 8))

    scroll = ctk.CTkScrollableFrame(
        win, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
    )
    scroll.pack(fill="both", expand=True, padx=16, pady=(0, 10))

    vars_map: list[tuple[tk.BooleanVar, str]] = []
    for name, path in noisy_items:
        var = tk.BooleanVar(value=True)
        vars_map.append((var, path))
        cb = ctk.CTkCheckBox(
            scroll,
            text=f"{name}   ({path})",
            variable=var,
            fg_color=pal.danger,
            hover_color=pal.danger_hover,
            checkmark_color="#FFFFFF",
            text_color=pal.text_primary,
            font=("Consolas", 11),
        )
        cb.pack(anchor="w", padx=10, pady=3)

    chosen: dict[str, list[str] | None] = {"paths": None}

    def _set_all(state: bool) -> None:
        for v, _ in vars_map:
            v.set(state)

    def _confirm() -> None:
        sel = [p for v, p in vars_map if v.get()]
        chosen["paths"] = sel if sel else None
        win.destroy()

    btns = ctk.CTkFrame(win, fg_color="transparent")
    btns.pack(fill="x", padx=16, pady=(0, 14))
    ctk.CTkButton(
        btns,
        text=t("btn_select_all", lang),
        width=105,
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_primary,
        command=lambda: _set_all(True),
    ).pack(side="left", padx=(0, 6))
    ctk.CTkButton(
        btns,
        text=t("btn_deselect_all", lang),
        width=105,
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_primary,
        command=lambda: _set_all(False),
    ).pack(side="left")
    ctk.CTkButton(
        btns,
        text=t("btn_cancel", lang),
        width=95,
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_primary,
        command=win.destroy,
    ).pack(side="right")
    ctk.CTkButton(
        btns,
        text=t("noise_clean_btn_remove", lang),
        fg_color=pal.danger,
        hover_color=pal.danger_hover,
        text_color="#FFFFFF",
        font=("Segoe UI", 12, "bold"),
        command=_confirm,
    ).pack(side="right", padx=(0, 8))

    win.protocol("WM_DELETE_WINDOW", win.destroy)
    win.lift()
    win.focus_force()
    try:
        win.grab_set()
        parent.wait_window(win)
    except tk.TclError:
        pass
    return chosen["paths"]


def show_scenario_diff_dialog(
    parent: tk.Misc,
    diff: Any,
    lang: str = "ru",
    theme: str = DEFAULT_THEME,
) -> bool:
    """Показать сводку изменений перед применением профиля сценария."""
    pal = get_theme(theme)
    win = ctk.CTkToplevel(parent, fg_color=pal.win_bg)
    win.title(t("scenario_diff_title", lang, name=getattr(diff, "scenario_name", "")))
    win.geometry("680x440")
    win.minsize(560, 340)
    try:
        if parent.winfo_viewable():
            win.transient(parent)
    except tk.TclError:
        pass
    _apply_windows_titlebar_theme(win, pal)

    added: list[str] = list(getattr(diff, "added_bypass", []))
    removed: list[str] = list(getattr(diff, "removed_bypass", []))
    total = int(getattr(diff, "total_bypass", 0))
    vpn_cnt = int(getattr(diff, "vpn_rules_count", 0))

    summary_card = ctk.CTkFrame(
        win, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=10
    )
    summary_card.pack(fill="x", padx=16, pady=(14, 10))
    ctk.CTkLabel(
        summary_card,
        text=t(
            "scenario_diff_summary",
            lang,
            added=len(added),
            removed=len(removed),
            total=total,
            vpn=vpn_cnt,
        ),
        text_color=pal.text_primary,
        font=("Segoe UI", 12, "bold"),
        anchor="w",
    ).pack(fill="x", padx=14, pady=10)

    scroll = ctk.CTkScrollableFrame(
        win, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=10
    )
    scroll.pack(fill="both", expand=True, padx=16, pady=(0, 10))

    if not added and not removed:
        ctk.CTkLabel(
            scroll,
            text=t("scenario_diff_no_changes", lang),
            text_color=pal.text_muted,
            font=("Segoe UI", 12),
            anchor="w",
        ).pack(anchor="w", padx=10, pady=10)
    else:
        for p in added[:30]:
            ctk.CTkLabel(
                scroll,
                text=f"+  {os.path.basename(p)}   ({p})",
                text_color=pal.ping_good,
                font=("Consolas", 11),
                anchor="w",
            ).pack(anchor="w", padx=10, pady=1)
        if len(added) > 30:
            ctk.CTkLabel(
                scroll,
                text=t("scenario_diff_more", lang, count=len(added) - 30),
                text_color=pal.text_muted,
                font=("Segoe UI", 10),
            ).pack(anchor="w", padx=10, pady=(2, 6))
        for p in removed[:30]:
            ctk.CTkLabel(
                scroll,
                text=f"-  {os.path.basename(p)}   ({p})",
                text_color=pal.ping_bad,
                font=("Consolas", 11),
                anchor="w",
            ).pack(anchor="w", padx=10, pady=1)
        if len(removed) > 30:
            ctk.CTkLabel(
                scroll,
                text=t("scenario_diff_more", lang, count=len(removed) - 30),
                text_color=pal.text_muted,
                font=("Segoe UI", 10),
            ).pack(anchor="w", padx=10, pady=(2, 6))

    accepted = {"ok": False}

    def _apply() -> None:
        accepted["ok"] = True
        win.destroy()

    btns = ctk.CTkFrame(win, fg_color="transparent")
    btns.pack(fill="x", padx=16, pady=(0, 14))
    ctk.CTkButton(
        btns,
        text=t("btn_cancel", lang),
        width=96,
        fg_color=pal.card_bg,
        hover_color=pal.card_hover,
        border_color=pal.border,
        border_width=1,
        text_color=pal.text_primary,
        command=win.destroy,
    ).pack(side="right")
    ctk.CTkButton(
        btns,
        text=t("scenario_diff_apply_btn", lang),
        fg_color=pal.accent,
        hover_color=pal.accent_hover,
        text_color=pal.accent_text,
        font=("Segoe UI", 12, "bold"),
        command=_apply,
    ).pack(side="right", padx=(0, 8))

    win.protocol("WM_DELETE_WINDOW", win.destroy)
    win.lift()
    win.focus_force()
    try:
        win.grab_set()
        parent.wait_window(win)
    except tk.TclError:
        pass
    return accepted["ok"]


