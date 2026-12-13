"""Миксин вкладки «Тест пинга» (Текущий VPN, Серверы/.conf и Живой монитор)."""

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


class PingTabMixin:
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

        self._ping_copy_btn = ctk.CTkButton(
            top_bar,
            text="",
            width=128,
            height=28,
            fg_color=pal.card_bg,
            hover_color=pal.card_hover,
            border_color=pal.border,
            border_width=1,
            text_color=pal.text_primary,
            font=("Segoe UI", 11),
            command=self._on_copy_ping_report,
        )
        self._ping_copy_btn.pack(side="right", padx=(8, 0))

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
        self._live_clear_btn.pack(side="left", padx=(0, 12))

        self._live_threshold_lbl = ctk.CTkLabel(
            live_bar, text="", text_color=pal.text_muted, font=("Segoe UI", 11)
        )
        self._live_threshold_lbl.pack(side="left", padx=(0, 6))

        self._live_threshold_menu = ctk.CTkOptionMenu(
            live_bar,
            variable=self._live_threshold_var,
            values=["80", "120", "150", "200", "300"],
            width=82,
            height=30,
            fg_color=pal.input_bg,
            button_color=pal.border,
            button_hover_color=pal.card_hover,
            dropdown_fg_color=pal.card_bg,
            dropdown_hover_color=pal.card_hover,
            dropdown_text_color=pal.text_primary,
            text_color=pal.text_primary,
            command=lambda _v: (self._draw_live_chart(), self._update_live_stats()),
        )
        self._live_threshold_menu.pack(side="left")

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

    def _get_live_threshold_ms(self) -> float:
        try:
            return max(20.0, float(self._live_threshold_var.get()))
        except (TypeError, ValueError, tk.TclError):
            return 120.0

    def _on_copy_ping_report(self) -> None:
        report = format_ping_report(
            self._ping_sub_mode,
            history=self._current_vpn_history,
            servers=self._ping_servers,
            results=self._ping_results,
            live_target=self._live_target_var.get().strip(),
            live_samples=self._live_samples,
            lang=self.lang,
        )
        self.root.clipboard_clear()
        self.root.clipboard_append(report)
        self.root.update_idletasks()
        self._ping_status_var.set(t("ping_report_copied_msg", self.lang))

    def _update_live_stats(self) -> None:
        if not self._live_samples:
            self._live_stats_lbl.configure(
                text=t("ping_live_waiting", self.lang),
                text_color=self.pal.text_primary,
            )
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
        txt = t(
            "ping_live_stats_fmt",
            self.lang,
            last=last_txt,
            min=mn,
            avg=av,
            max=mx,
            jitter=jt,
            loss=loss_pct,
        )
        thr_ms = self._get_live_threshold_ms()
        is_alert = (last_val is not None and last_val > thr_ms) or loss_pct > 5
        if is_alert:
            txt = f"{txt}  •  {t('ping_live_alert_tag', self.lang)}"
            self._live_stats_lbl.configure(text=txt, text_color=self.pal.ping_bad)
        else:
            self._live_stats_lbl.configure(text=txt, text_color=self.pal.text_primary)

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
        thr_ms = self._get_live_threshold_ms()
        max_ms = max(100.0, thr_ms * 1.15, max(valid) * 1.2 if valid else 120.0)
        for frac in (0.0, 0.5, 1.0):
            y = pad_t + plot_h * frac
            c.create_line(pad_l, y, w - pad_r, y, fill=pal.border, dash=(3, 3))
            lbl_ms = round(max_ms * (1.0 - frac))
            c.create_text(pad_l - 6, y, text=f"{lbl_ms}", fill=pal.text_muted, anchor="e", font=("Consolas", 9))

        thr_ratio = min(1.0, max(0.0, thr_ms / max_ms))
        thr_y = pad_t + plot_h * (1.0 - thr_ratio)
        c.create_line(pad_l, thr_y, w - pad_r, thr_y, fill=pal.ping_bad, dash=(4, 4), width=1)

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
        allow_geo = bool(self._geo_ip_var.get())

        def _worker() -> None:
            probe = probe_current_vpn(count=4, allow_geo_lookup=allow_geo)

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

