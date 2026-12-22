"""Современный интерфейс (3 темы) на базе customtkinter + Windows DWM."""

from __future__ import annotations

import os
import sys
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import messagebox
from typing import Any, Callable

import customtkinter as ctk

from amnezia_registry import SplitTunnelHealth
from i18n import normalize_lang, t
from ping_tester import CurrentVpnProbe, PingResult, PingServer
from themes import SUPPORTED_THEMES, THEME_DISPLAY_NAMES, get_theme
from update_security import get_ed25519_public_key_fingerprint, is_trusted_github_url
from win_utils import (
    APP_VERSION,
    BUILTIN_SCENARIOS,
    GITHUB_REPO,
    ActivityEvent,
    AmneziaStatus,
    NetworkDiagnostics,
    RunningApp,
    UpdateInfo,
    Win32DropTarget,
    extract_exe_paths_from_drop,
)
from ui_helpers import (
    _apply_windows_titlebar_theme,
    _configure_treeview_style,
    _create_pill_group,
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
    show_route_inspector_dialog,
    show_scenario_diff_dialog,
)
from ui_bypass import BypassTabMixin
from ui_home import HomeTabMixin
from ui_ping import PingTabMixin
from ui_settings import SettingsTabMixin
from ui_vpn import VpnTabMixin

__all__ = [
    "MainAppWindow",
    "ask_first_run_setup",
    "ask_user_confirmation",
    "manage_vpn_apps_dialog",
    "pick_running_app_dialog",
    "ping_tester_dialog",
    "show_activity_log_dialog",
    "show_diagnostics_dialog",
    "show_info",
    "show_noise_cleanup_dialog",
    "show_route_inspector_dialog",
    "show_scenario_diff_dialog",
]


class MainAppWindow(HomeTabMixin, BypassTabMixin, VpnTabMixin, PingTabMixin, SettingsTabMixin):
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
        on_preview_scenario: Callable[[str], Any] | None = None,
        on_undo_backup: Callable[[], str] | None = None,
        on_inspect_routes: Callable[[], list[Any]] | None = None,
        on_toggle_app_route: Callable[[Any], str] | None = None,
        on_find_noisy_bypass: Callable[[], list[tuple[str, str]]] | None = None,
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
        self._on_preview_scenario = on_preview_scenario
        self._on_undo_backup = on_undo_backup
        self._on_inspect_routes = on_inspect_routes
        self._on_toggle_app_route = on_toggle_app_route
        self._on_find_noisy_bypass = on_find_noisy_bypass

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
        self._geo_ip_var = tk.BooleanVar(value=bool(snap.get("geo_ip_enabled", True)))
        self._reactive_watch_var = tk.BooleanVar(value=bool(snap.get("reactive_watch", True)))
        self._vpn_drop_var = tk.BooleanVar(value=bool(snap.get("notify_vpn_drop", True)))
        self._hotkey_var = tk.BooleanVar(value=bool(snap.get("global_hotkey_enabled", False)))
        self._auto_streaming_var = tk.BooleanVar(value=bool(snap.get("auto_switch_streaming", False)))
        self._defer_restart_var = tk.BooleanVar(value=bool(snap.get("defer_amnezia_restart", False)))
        interval_min = max(1, round(int(snap.get("poll_interval_seconds", 3600)) / 60))
        self._interval_var = tk.StringVar(value=str(interval_min))
        self._theme_display_var = tk.StringVar(value=self.pal.name)
        self._scenario_var = tk.StringVar(value="")
        self._live_threshold_var = tk.StringVar(value="120")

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
        self._active_scenario = str(snap.get("active_scenario", "")).strip()
        self._has_backup = bool(snap.get("has_backup", False))
        self._selected_builtin_key: str | None = (
            self._active_scenario if self._active_scenario in BUILTIN_SCENARIOS else "gaming"
        )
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
            text=f"v{'.'.join(APP_VERSION.split('.')[:2])}",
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
            target_url = info.release_url or info.download_url
            if is_trusted_github_url(target_url, required_repo=GITHUB_REPO):
                webbrowser.open(target_url)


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
        self._active_scenario = str(snap.get("active_scenario", "")).strip()
        self._has_backup = bool(snap.get("has_backup", False))
        self._refresh_scenario_menu()

        self._autostart_var.set(bool(snap.get("autostart_enabled", False)))
        self._auto_remove_var.set(bool(snap.get("auto_remove_deleted", True)))
        self._restart_auto_remove_var.set(bool(snap.get("restart_on_auto_remove", False)))
        self._dnd_var.set(bool(snap.get("dnd_fullscreen", True)))
        self._check_updates_var.set(bool(snap.get("check_updates", True)))
        self._geo_ip_var.set(bool(snap.get("geo_ip_enabled", True)))
        self._reactive_watch_var.set(bool(snap.get("reactive_watch", True)))
        self._vpn_drop_var.set(bool(snap.get("notify_vpn_drop", True)))
        self._hotkey_var.set(bool(snap.get("global_hotkey_enabled", False)))
        self._auto_streaming_var.set(bool(snap.get("auto_switch_streaming", False)))
        self._defer_restart_var.set(bool(snap.get("defer_amnezia_restart", False)))
        interval_min = max(1, round(int(snap.get("poll_interval_seconds", 3600)) / 60))
        self._interval_var.set(str(interval_min))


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

        self._restart_warn_banner.configure(fg_color=pal.badge_secondary_bg, border_color=pal.ping_med)
        self._restart_warn_lbl.configure(text_color=pal.ping_med)
        self._restart_warn_btn.configure(fg_color=pal.ping_med, hover_color=pal.secondary_hover)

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
        self._home_routes_btn.configure(
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            text_color=pal.accent,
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
        self._scenario_undo_btn.configure(
            fg_color=pal.input_bg, hover_color=pal.card_hover, border_color=pal.border, text_color=pal.secondary
        )
        self._scenario_active_badge.configure(fg_color=pal.badge_primary_bg, text_color=pal.success)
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
        self._bypass_clean_noise_btn.configure(
            fg_color=pal.card_bg, hover_color=pal.card_hover, border_color=pal.border, text_color=pal.secondary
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
        for lbl in (self._ping_status_lbl, self._ping_cur_desc_lbl, self._ping_srv_desc_lbl, self._srv_hint_lbl, self._ping_live_desc_lbl, self._live_threshold_lbl):
            lbl.configure(text_color=pal.text_muted)
        self._ping_copy_btn.configure(
            fg_color=pal.card_bg, hover_color=pal.card_hover, border_color=pal.border, text_color=pal.text_primary
        )
        self._live_threshold_menu.configure(
            fg_color=pal.input_bg,
            button_color=pal.border,
            button_hover_color=pal.card_hover,
            dropdown_fg_color=pal.card_bg,
            dropdown_hover_color=pal.card_hover,
            dropdown_text_color=pal.text_primary,
            text_color=pal.text_primary,
        )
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
        self._draw_live_chart()
        self._update_live_stats()

        # Вкладка 4: Настройки
        for lbl in (
            self._settings_general_title,
            self._settings_dirs_title,
            self._settings_ignored_title,
            self._settings_tools_title,
            self._settings_about_title,
            self._settings_about_lbl,
            self._settings_interval_unit_lbl,
            self._tools_status_lbl,
        ):
            lbl.configure(text_color=pal.text_muted)
        for card in (
            self._settings_card,
            self._settings_dirs_card,
            self._settings_ignored_card,
            self._settings_tools_card,
            self._settings_about_card,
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
            self._settings_auto_streaming_sw,
            self._settings_defer_restart_sw,
            self._settings_check_updates_sw,
            self._settings_geo_ip_sw,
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
        self._btn_open_github.configure(
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            text_color=pal.secondary,
        )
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
        self._restart_warn_lbl.configure(text=t("restart_banner_text", self.lang))
        self._restart_warn_btn.configure(text=t("restart_banner_btn", self.lang))
        self._home_routes_btn.configure(text=t("btn_route_inspector", self.lang))
        self._home_diag_btn.configure(text=t("btn_diagnostics", self.lang))
        self._home_activity_btn.configure(text=t("btn_activity_log", self.lang))
        self._scenario_lbl.configure(text=t("scenario_lbl", self.lang))
        self._scenario_apply_btn.configure(text=t("scenario_btn_apply", self.lang))
        self._scenario_save_btn.configure(text=t("scenario_btn_save", self.lang))
        self._scenario_delete_btn.configure(text=t("scenario_btn_delete", self.lang))
        self._scenario_undo_btn.configure(text=t("scenario_btn_undo", self.lang))
        self._scenario_active_badge.configure(text=t("scenario_active_badge", self.lang))
        self._refresh_scenario_menu()

        # Вкладка 1: Без VPN
        self._bypass_header_lbl.configure(text=t("bypass_header", self.lang))
        self._bypass_search_entry.configure(placeholder_text=t("bypass_search_placeholder", self.lang))
        self._bypass_add_exe_btn.configure(text=t("bypass_btn_add_exe", self.lang))
        self._bypass_from_running_btn.configure(text=t("bypass_btn_from_running", self.lang))
        self._bypass_clean_dead_btn.configure(text=t("bypass_btn_clean_dead", self.lang))
        self._bypass_clean_noise_btn.configure(text=t("bypass_btn_clean_noise", self.lang))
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
        self._ping_copy_btn.configure(text=t("ping_btn_copy_report", self.lang))
        self._live_threshold_lbl.configure(text=t("ping_live_threshold_lbl", self.lang))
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
        self._settings_auto_streaming_sw.configure(text=t("settings_auto_streaming_cb", self.lang))
        self._settings_defer_restart_sw.configure(text=t("settings_defer_restart_cb", self.lang))
        self._settings_check_updates_sw.configure(text=t("settings_check_updates_cb", self.lang))
        self._settings_geo_ip_sw.configure(text=t("settings_geo_ip_cb", self.lang))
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
        self._settings_about_title.configure(text=t("settings_section_about", self.lang).upper())
        self._settings_about_lbl.configure(
            text=t(
                "settings_about_line",
                self.lang,
                version=APP_VERSION,
                fp=get_ed25519_public_key_fingerprint(),
            )
        )
        self._btn_open_github.configure(text=t("settings_btn_open_github", self.lang))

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

        if snap.get("pending_restart"):
            if not self._restart_warn_banner.winfo_ismapped():
                self._restart_warn_banner.pack(
                    fill="x", pady=(0, 8), before=self._home_status_card
                )
        else:
            self._restart_warn_banner.pack_forget()

        if "active_scenario" in snap:
            self._active_scenario = str(snap.get("active_scenario", "")).strip()
        if "has_backup" in snap:
            self._has_backup = bool(snap.get("has_backup", False))
        if not self._scenario_applying:
            self._update_scenario_description()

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
            if st.other_vpn_active:
                status_txt = t("vpn_status_running_other_vpn", self.lang, other=st.other_vpn_name)
            else:
                status_txt = t("vpn_status_running_no_tunnel", self.lang)
            btn_txt = t("btn_restart_amnezia", self.lang)
        elif st.other_vpn_active:
            dot_col = self.pal.ping_med
            status_txt = t("vpn_status_other_vpn", self.lang, other=st.other_vpn_name)
            btn_txt = t("btn_start_amnezia", self.lang)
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
