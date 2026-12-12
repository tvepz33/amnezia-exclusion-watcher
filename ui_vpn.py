"""Миксин вкладки «Через VPN» (защищённые exe/ключевые слова и пресеты)."""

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
)


class VpnTabMixin:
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
