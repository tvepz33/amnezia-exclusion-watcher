"""Миксин вкладки «Настройки» (мониторинг, папки, ignored, бэкапы, профили, обновления)."""

from __future__ import annotations

import threading
import tkinter as tk
import webbrowser
from tkinter import filedialog, ttk

import customtkinter as ctk

from i18n import normalize_lang, t
from scanner import normalize_win_path
from themes import SUPPORTED_THEMES, THEME_DISPLAY_NAMES
from update_security import is_trusted_github_url
from win_utils import GITHUB_REPO
from ui_helpers import _create_pill_group


class SettingsTabMixin:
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

        self._settings_auto_streaming_sw = ctk.CTkSwitch(
            self._settings_card,
            text="",
            variable=self._auto_streaming_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._settings_auto_streaming_sw.pack(anchor="w", padx=16, pady=(0, 8))

        self._settings_defer_restart_sw = ctk.CTkSwitch(
            self._settings_card,
            text="",
            variable=self._defer_restart_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._settings_defer_restart_sw.pack(anchor="w", padx=16, pady=(0, 8))

        self._settings_check_updates_sw = ctk.CTkSwitch(
            self._settings_card,
            text="",
            variable=self._check_updates_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._settings_check_updates_sw.pack(anchor="w", padx=16, pady=(0, 8))

        self._settings_geo_ip_sw = ctk.CTkSwitch(
            self._settings_card,
            text="",
            variable=self._geo_ip_var,
            progress_color=pal.accent,
            button_color=pal.text_primary,
            text_color=pal.text_primary,
        )
        self._settings_geo_ip_sw.pack(anchor="w", padx=16, pady=(0, 10))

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

        # Секция 5: О программе и безопасность
        self._settings_about_title = ctk.CTkLabel(
            self._settings_scroll, text="", text_color=pal.text_muted, font=("Segoe UI", 11, "bold"), anchor="w"
        )
        self._settings_about_title.pack(fill="x", pady=(0, 6))

        self._settings_about_card = ctk.CTkFrame(
            self._settings_scroll, fg_color=pal.card_bg, border_color=pal.border, border_width=1, corner_radius=12
        )
        self._settings_about_card.pack(fill="x", pady=(0, 12))

        about_row = ctk.CTkFrame(self._settings_about_card, fg_color="transparent")
        about_row.pack(fill="x", padx=12, pady=10)

        self._settings_about_lbl = ctk.CTkLabel(
            about_row, text="", text_color=pal.text_muted, font=("Segoe UI", 11), anchor="w"
        )
        self._settings_about_lbl.pack(side="left", fill="x", expand=True)

        self._btn_open_github = ctk.CTkButton(
            about_row,
            text="GitHub",
            width=84,
            height=26,
            fg_color=pal.input_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.secondary,
            font=("Segoe UI", 11, "bold"),
            command=self._on_open_github_clicked,
        )
        self._btn_open_github.pack(side="right", padx=(8, 0))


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

    def _on_open_github_clicked(self) -> None:
        url = f"https://github.com/{GITHUB_REPO}"
        if is_trusted_github_url(url, required_repo=GITHUB_REPO):
            webbrowser.open(url)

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
            bool(self._auto_streaming_var.get()),
            bool(self._defer_restart_var.get()),
            bool(self._geo_ip_var.get()),
        )
        if show_feedback:
            self._settings_status_lbl.configure(text=t("settings_saved_msg", self.lang))
        self.refresh_stats()

