"""Миксин вкладки Главная (KPI, статус AmneziaVPN, баннеры и профили сценариев)."""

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
    show_route_inspector_dialog,
    show_scenario_diff_dialog,
)


class HomeTabMixin:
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

        # Баннер отложенного перезапуска AmneziaVPN
        self._restart_warn_banner = ctk.CTkFrame(
            page, fg_color=pal.badge_secondary_bg, border_color=pal.ping_med, border_width=1, corner_radius=10
        )
        self._restart_warn_lbl = ctk.CTkLabel(
            self._restart_warn_banner,
            text="",
            text_color=pal.ping_med,
            font=("Segoe UI", 12, "bold"),
        )
        self._restart_warn_lbl.pack(side="left", padx=(14, 8), pady=7)
        self._restart_warn_btn = ctk.CTkButton(
            self._restart_warn_banner,
            text="",
            height=26,
            fg_color=pal.ping_med,
            hover_color=pal.secondary_hover,
            text_color="#111827",
            font=("Segoe UI", 11, "bold"),
            command=self._on_restart_amnezia_clicked,
        )
        self._restart_warn_btn.pack(side="right", padx=12, pady=6)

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
            width=98,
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
            width=112,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.secondary,
            font=("Segoe UI", 11, "bold"),
            command=self._on_open_diagnostics,
        )
        self._home_diag_btn.pack(side="right", padx=(0, 6))

        self._home_routes_btn = ctk.CTkButton(
            status_row2,
            text="",
            height=26,
            width=88,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.accent,
            font=("Segoe UI", 11, "bold"),
            command=self._on_open_route_inspector,
        )
        self._home_routes_btn.pack(side="right", padx=(0, 6))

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
        self._scenario_delete_btn.pack(side="left", padx=(0, 6))

        self._scenario_undo_btn = ctk.CTkButton(
            sc_top,
            text="",
            height=26,
            width=82,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.secondary,
            font=("Segoe UI", 11),
            command=self._on_undo_clicked,
        )
        self._scenario_undo_btn.pack(side="left", padx=(0, 6))

        self._scenario_active_badge = ctk.CTkLabel(
            sc_top,
            text="",
            fg_color=pal.badge_primary_bg,
            text_color=pal.success,
            corner_radius=8,
            font=("Segoe UI", 10, "bold"),
            padx=8,
            pady=2,
        )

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

    def _on_open_route_inspector(self) -> None:
        if self._on_inspect_routes is None:
            return
        toggle_cb = self._on_toggle_app_route or (lambda _item: "")
        show_route_inspector_dialog(
            self.root,
            self._on_inspect_routes,
            toggle_cb,
            lang=self.lang,
            theme=self.theme_key,
        )
        self.reload_snapshot()

    def _on_undo_clicked(self) -> None:
        if self._on_undo_backup is None or self._scenario_applying:
            return
        msg = self._on_undo_backup()
        self.reload_snapshot()
        if msg:
            messagebox.showinfo(t("app_title", self.lang), msg, parent=self.root)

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
        selected_id = builtin_key or cur
        if self._active_scenario and selected_id == self._active_scenario:
            if not self._scenario_active_badge.winfo_ismapped():
                self._scenario_active_badge.pack(side="left")
        else:
            self._scenario_active_badge.pack_forget()
        self._scenario_undo_btn.configure(
            state="normal" if (self._on_undo_backup is not None and self._has_backup) else "disabled"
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
        self._scenario_undo_btn.configure(state="disabled")
        self._scenario_menu.configure(state="disabled")

        preview_cb = self._on_preview_scenario
        apply_cb = self._on_apply_scenario

        def _restore_controls() -> None:
            self._scenario_applying = False
            self._scenario_apply_btn.configure(state="normal")
            self._scenario_save_btn.configure(state="normal")
            self._scenario_menu.configure(state="normal")

        def _run_apply() -> None:
            self._scenario_desc_lbl.configure(
                text=t("scenario_applying_msg", self.lang, name=name)
            )

            def _apply_worker() -> None:
                err_msg = ""
                ok_msg = ""
                try:
                    ok_msg = apply_cb(name)
                except Exception as exc:
                    err_msg = str(exc)

                def _done() -> None:
                    if not self._alive:
                        return
                    _restore_controls()
                    self.reload_snapshot()
                    self._update_scenario_description()
                    if err_msg:
                        messagebox.showerror(t("app_title", self.lang), err_msg, parent=self.root)
                    elif ok_msg:
                        messagebox.showinfo(t("app_title", self.lang), ok_msg, parent=self.root)

                self._safe_after(_done)

            threading.Thread(target=_apply_worker, daemon=True).start()

        if preview_cb is None:
            _run_apply()
            return

        self._scenario_desc_lbl.configure(
            text=t("scenario_previewing_msg", self.lang, name=name)
        )

        def _preview_worker() -> None:
            diff_obj = None
            err_msg = ""
            try:
                diff_obj = preview_cb(name)
            except Exception as exc:
                err_msg = str(exc)

            def _on_preview_ready() -> None:
                if not self._alive:
                    return
                if err_msg:
                    _restore_controls()
                    self._update_scenario_description()
                    messagebox.showerror(t("app_title", self.lang), err_msg, parent=self.root)
                    return
                if diff_obj is not None:
                    confirmed = show_scenario_diff_dialog(
                        self.root, diff_obj, lang=self.lang, theme=self.theme_key
                    )
                    if not confirmed:
                        _restore_controls()
                        self._update_scenario_description()
                        return
                _run_apply()

            self._safe_after(_on_preview_ready)

        threading.Thread(target=_preview_worker, daemon=True).start()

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

