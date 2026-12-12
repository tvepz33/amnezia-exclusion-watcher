"""Миксин вкладки «Без VPN» (таблица ExceptApps, поиск, очистка и перенос)."""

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
from ui_helpers import (
    _apply_windows_titlebar_theme,
    _configure_treeview_style,
    _create_pill_group,
    _fmt_ms,
    _latency_tag,
    _style_pill_group,
)
from ui_dialogs import (
    ask_first_run_setup,
    ask_user_confirmation,
    manage_vpn_apps_dialog,
    pick_running_app_dialog,
    ping_tester_dialog,
    show_activity_log_dialog,
    show_diagnostics_dialog,
    show_info,
    show_noise_cleanup_dialog,
)


class BypassTabMixin:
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
        self._bypass_clean_dead_btn.pack(side="left", padx=(0, 6))

        self._bypass_clean_noise_btn = ctk.CTkButton(
            tools,
            text="",
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.secondary,
            height=30,
            command=self._on_bypass_clean_noise_clicked,
        )
        self._bypass_clean_noise_btn.pack(side="left")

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

    def _on_bypass_clean_noise_clicked(self) -> None:
        if self._on_find_noisy_bypass is None or self._on_remove_bypass_paths is None:
            return
        noisy_items = self._on_find_noisy_bypass()
        if not noisy_items:
            messagebox.showinfo(
                t("noise_clean_title", self.lang),
                t("noise_clean_none_msg", self.lang),
                parent=self.root,
            )
            return
        to_remove = show_noise_cleanup_dialog(
            self.root, noisy_items, lang=self.lang, theme=self.theme_key
        )
        if not to_remove:
            return
        removed, total = self._on_remove_bypass_paths(
            to_remove, bool(self._bypass_restart_var.get())
        )
        self._bypass_status_lbl.configure(
            text=t("noise_clean_done_msg", self.lang, removed=removed, total=total)
        )
        self._reload_except_apps_from_snapshot()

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

