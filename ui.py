"""Диалоговые окна подтверждения для пользователя на Tkinter."""

from __future__ import annotations

import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable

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


def ask_user_confirmation(
    candidates: list[Candidate],
    lang: str = "ru",
    parent: tk.Misc | None = None,
) -> tuple[str, list[Candidate], list[Candidate], bool]:
    """Показать окно выбора кандидатов и вернуть (действие, выбранные, невыбранные, перезапуск)."""
    lang = normalize_lang(lang)
    result: dict[str, object] = {
        "action": "defer",
        "selected": [],
        "unselected": [],
        "restart": False,
    }

    owns_root = parent is None
    win: tk.Tk | tk.Toplevel = tk.Tk() if owns_root else tk.Toplevel(parent)
    win.title(t("confirm_title", lang))
    win.geometry("760x480")
    win.minsize(640, 380)
    if not owns_root and parent is not None:
        try:
            if parent.winfo_viewable():
                win.transient(parent)
        except tk.TclError:
            pass
    win.attributes("-topmost", True)

    header = ttk.Label(
        win,
        text=t("confirm_header", lang, count=len(candidates)),
        wraplength=720,
        padding=(12, 12, 12, 6),
    )
    header.pack(fill=tk.X)

    list_frame = ttk.Frame(win, padding=(12, 4, 12, 4))
    list_frame.pack(fill=tk.BOTH, expand=True)

    canvas = tk.Canvas(list_frame, highlightthickness=1, highlightbackground="#cccccc")
    scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=canvas.yview)
    inner_frame = ttk.Frame(canvas)

    inner_frame.bind(
        "<Configure>",
        lambda _e: canvas.configure(scrollregion=canvas.bbox("all")),
    )
    window_id = canvas.create_window((0, 0), window=inner_frame, anchor="nw")
    canvas.bind(
        "<Configure>",
        lambda e: canvas.itemconfigure(window_id, width=e.width),
    )
    canvas.configure(yscrollcommand=scrollbar.set)

    canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
    scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    def _on_mousewheel(event: tk.Event) -> None:
        try:
            canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
        except tk.TclError:
            pass

    canvas.bind("<MouseWheel>", _on_mousewheel)

    vars_and_candidates: list[tuple[tk.BooleanVar, Candidate]] = []
    for cand in candidates:
        var = tk.BooleanVar(value=True)
        vars_and_candidates.append((var, cand))

        tag = t("tag_updated", lang) if cand.kind == "updated" else t("tag_new", lang)
        row = ttk.Frame(inner_frame, padding=(6, 4))
        row.pack(fill=tk.X, anchor="w")

        cb = ttk.Checkbutton(row, text=f"{tag} {cand.name}", variable=var)
        cb.pack(anchor="w")

        detail_text = t("detail_path", lang, path=cand.path)
        if cand.replaces_path:
            detail_text += t("detail_replaces", lang, old_path=cand.replaces_path)
        detail = ttk.Label(row, text=detail_text, foreground="#555555")
        detail.pack(anchor="w")

    options_frame = ttk.Frame(win, padding=(12, 6, 12, 4))
    options_frame.pack(fill=tk.X)

    restart_var = tk.BooleanVar(value=True)
    restart_cb = ttk.Checkbutton(
        options_frame,
        text=t("confirm_restart_cb", lang),
        variable=restart_var,
    )
    restart_cb.pack(side=tk.LEFT)

    def _set_all(value: bool) -> None:
        for var, _ in vars_and_candidates:
            var.set(value)

    ttk.Button(options_frame, text=t("btn_deselect_all", lang), command=lambda: _set_all(False)).pack(
        side=tk.RIGHT, padx=(4, 0)
    )
    ttk.Button(options_frame, text=t("btn_select_all", lang), command=lambda: _set_all(True)).pack(
        side=tk.RIGHT
    )

    btn_frame = ttk.Frame(win, padding=(12, 8, 12, 12))
    btn_frame.pack(fill=tk.X)

    def _apply() -> None:
        selected = [c for v, c in vars_and_candidates if v.get()]
        unselected = [c for v, c in vars_and_candidates if not v.get()]
        result["action"] = "apply"
        result["selected"] = selected
        result["unselected"] = unselected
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

    ttk.Button(btn_frame, text=t("btn_add_selected", lang), command=_apply).pack(
        side=tk.LEFT, padx=(0, 6)
    )
    ttk.Button(btn_frame, text=t("btn_ignore_all", lang), command=_ignore_all).pack(
        side=tk.LEFT, padx=(0, 6)
    )
    ttk.Button(btn_frame, text=t("btn_defer", lang), command=_defer).pack(side=tk.RIGHT)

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
) -> tuple[bool, bool, bool, str]:
    """Показать приветственное окно при первом запуске и вернуть (подтверждено, автозапуск, поиск_игр, язык)."""
    start_lang = normalize_lang(initial_lang)
    result: dict[str, object] = {
        "confirmed": False,
        "autostart": autostart_default,
        "initial_scan": initial_scan_default,
        "lang": start_lang,
    }

    root = tk.Tk()
    root.geometry("580x350")
    root.resizable(False, False)
    root.attributes("-topmost", True)

    lang_var = tk.StringVar(value=start_lang)
    lang_frame = ttk.Frame(root, padding=(16, 12, 16, 0))
    lang_frame.pack(fill=tk.X)
    lang_label = ttk.Label(lang_frame, text=t("first_run_lang_label", start_lang))
    lang_label.pack(side=tk.LEFT, padx=(0, 10))

    desc = ttk.Label(
        root,
        wraplength=540,
        padding=(16, 10, 16, 10),
    )
    desc.pack(fill=tk.X)

    opts = ttk.Frame(root, padding=(16, 4, 16, 8))
    opts.pack(fill=tk.X)

    autostart_var = tk.BooleanVar(value=autostart_default)
    autostart_cb = ttk.Checkbutton(opts, variable=autostart_var)
    autostart_cb.pack(anchor="w", pady=(0, 6))

    initial_scan_var = tk.BooleanVar(value=initial_scan_default)
    initial_scan_cb = ttk.Checkbutton(opts, variable=initial_scan_var)
    initial_scan_cb.pack(anchor="w")

    btns = ttk.Frame(root, padding=(16, 12, 16, 16))
    btns.pack(fill=tk.X, side=tk.BOTTOM)

    def _apply_language() -> None:
        cur = normalize_lang(lang_var.get())
        root.title(t("first_run_title", cur))
        lang_label.configure(text=t("first_run_lang_label", cur))
        desc.configure(text=t("first_run_desc", cur))
        autostart_cb.configure(text=t("first_run_autostart", cur))
        initial_scan_cb.configure(text=t("first_run_initial_scan", cur))
        start_btn.configure(text=t("first_run_start_btn", cur))

    ttk.Radiobutton(
        lang_frame,
        text="Русский",
        value="ru",
        variable=lang_var,
        command=_apply_language,
    ).pack(side=tk.LEFT, padx=(0, 10))
    ttk.Radiobutton(
        lang_frame,
        text="English",
        value="en",
        variable=lang_var,
        command=_apply_language,
    ).pack(side=tk.LEFT)

    def _start() -> None:
        result["confirmed"] = True
        result["autostart"] = bool(autostart_var.get())
        result["initial_scan"] = bool(initial_scan_var.get())
        result["lang"] = normalize_lang(lang_var.get())
        root.destroy()

    def _cancel() -> None:
        result["confirmed"] = False
        root.destroy()

    start_btn = ttk.Button(btns, command=_start)
    start_btn.pack(side=tk.RIGHT)
    _apply_language()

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
) -> tuple[bool, list[str], list[str], bool]:
    """Окно управления приложениями, которые должны работать через VPN (как Telegram/Discord)."""
    lang = normalize_lang(lang)
    entries: list[tuple[str, str]] = []
    for exe in sorted({e.strip().lower() for e in exe_names if e.strip()}):
        entries.append(("exe", exe))
    for kw in sorted({k.strip().lower() for k in keywords if k.strip()}):
        entries.append(("keyword", kw))

    result: dict[str, object] = {
        "saved": False,
        "exes": list(exe_names),
        "keywords": list(keywords),
        "sync_amnezia": False,
    }

    root = tk.Tk()
    root.title(t("vpn_apps_title", lang))
    root.geometry("620x480")
    root.minsize(540, 400)
    root.attributes("-topmost", True)

    header = ttk.Label(
        root,
        text=t("vpn_apps_header", lang),
        wraplength=590,
        padding=(12, 12, 12, 6),
    )
    header.pack(fill=tk.X)

    input_frame = ttk.Frame(root, padding=(12, 4, 12, 2))
    input_frame.pack(fill=tk.X)

    entry_var = tk.StringVar()
    input_entry = ttk.Entry(input_frame, textvariable=entry_var)
    input_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))

    hint = ttk.Label(
        root,
        text=t("vpn_apps_hint", lang),
        foreground="#555555",
        wraplength=590,
        padding=(12, 0, 12, 6),
    )
    hint.pack(fill=tk.X)

    list_frame = ttk.Frame(root, padding=(12, 4, 12, 4))
    list_frame.pack(fill=tk.BOTH, expand=True)

    listbox = tk.Listbox(list_frame, selectmode=tk.EXTENDED, activestyle="none")
    scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=listbox.yview)
    listbox.configure(yscrollcommand=scrollbar.set)
    listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
    scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    def _refresh_listbox() -> None:
        listbox.delete(0, tk.END)
        for kind, val in entries:
            label = t("badge_exe", lang) if kind == "exe" else t("badge_keyword", lang)
            listbox.insert(tk.END, f"{val}  {label}")

    def _add_raw(raw_text: str) -> None:
        parsed = parse_protected_input(raw_text)
        if parsed is None:
            messagebox.showwarning(
                t("warn_invalid_title", lang),
                t("warn_invalid_msg", lang),
                parent=root,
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
        _refresh_listbox()
        entry_var.set("")

    def _on_add_clicked() -> None:
        _add_raw(entry_var.get())
        input_entry.focus_set()

    def _on_browse_exe() -> None:
        file_path = filedialog.askopenfilename(
            parent=root,
            title=t("browse_exe_title", lang),
            filetypes=[
                (t("browse_filter_exe", lang), "*.exe"),
                (t("browse_filter_all", lang), "*.*"),
            ],
        )
        if file_path:
            _add_raw(file_path)

    def _on_remove_selected() -> None:
        sel = list(listbox.curselection())
        if not sel:
            return
        for idx in reversed(sel):
            entries.pop(idx)
        _refresh_listbox()

    ttk.Button(input_frame, text=t("btn_add", lang), command=_on_add_clicked).pack(
        side=tk.LEFT, padx=(0, 4)
    )
    ttk.Button(input_frame, text=t("btn_browse_exe", lang), command=_on_browse_exe).pack(
        side=tk.LEFT
    )

    input_entry.bind("<Return>", lambda _e: _on_add_clicked())
    listbox.bind("<Delete>", lambda _e: _on_remove_selected())
    _refresh_listbox()

    opts_frame = ttk.Frame(root, padding=(12, 4, 12, 4))
    opts_frame.pack(fill=tk.X)

    sync_var = tk.BooleanVar(value=True)
    ttk.Checkbutton(
        opts_frame,
        text=t("vpn_apps_sync_cb", lang),
        variable=sync_var,
    ).pack(anchor="w")

    btn_frame = ttk.Frame(root, padding=(12, 8, 12, 12))
    btn_frame.pack(fill=tk.X)

    def _save() -> None:
        result["saved"] = True
        result["exes"] = [val for kind, val in entries if kind == "exe"]
        result["keywords"] = [val for kind, val in entries if kind == "keyword"]
        result["sync_amnezia"] = bool(sync_var.get())
        root.destroy()

    def _cancel() -> None:
        result["saved"] = False
        root.destroy()

    ttk.Button(btn_frame, text=t("btn_remove_selected", lang), command=_on_remove_selected).pack(
        side=tk.LEFT
    )
    ttk.Button(btn_frame, text=t("btn_cancel", lang), command=_cancel).pack(side=tk.RIGHT)
    ttk.Button(btn_frame, text=t("btn_save", lang), command=_save).pack(side=tk.RIGHT, padx=(0, 6))

    root.protocol("WM_DELETE_WINDOW", _cancel)
    root.lift()
    root.focus_force()
    input_entry.focus_set()
    root.mainloop()

    return (
        bool(result["saved"]),
        list(result["exes"]),  # type: ignore[arg-type]
        list(result["keywords"]),  # type: ignore[arg-type]
        bool(result["sync_amnezia"]),
    )


def _latency_tag(ms: float | None) -> str:
    if ms is None:
        return "ping_bad"
    if ms < 70.0:
        return "ping_good"
    if ms < 150.0:
        return "ping_medium"
    return "ping_bad"


def _fmt_ms(ms: float | None, lang: str) -> str:
    if ms is None:
        return "—"
    return f"{ms:.0f} ms"


def ping_tester_dialog(
    servers: list[PingServer],
    on_save_servers: Callable[[list[PingServer]], None],
    lang: str = "ru",
) -> None:
    """Окно тестирования пинга: проверка текущего VPN и список серверов / .conf."""
    lang = normalize_lang(lang)
    current_servers: list[PingServer] = list(servers)
    last_results: dict[tuple[str, int | None], PingResult] = {}
    current_history: list[tuple[CurrentVpnProbe, str]] = []
    alive = [True]

    root = tk.Tk()
    root.title(t("ping_title", lang))
    root.geometry("780x540")
    root.minsize(680, 460)
    root.attributes("-topmost", True)

    notebook = ttk.Notebook(root)
    notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=(10, 4))

    tab_current = ttk.Frame(notebook, padding=(10, 10))
    tab_servers = ttk.Frame(notebook, padding=(10, 10))
    notebook.add(tab_current, text=t("ping_tab_current", lang))
    notebook.add(tab_servers, text=t("ping_tab_servers", lang))

    status_var = tk.StringVar(value=t("ping_status_idle", lang))

    def _safe_after(fn: Callable[[], None]) -> None:
        if not alive[0]:
            return
        try:
            root.after(0, fn)
        except tk.TclError:
            pass

    # --- Вкладка 1: Текущий VPN ---
    ttk.Label(
        tab_current,
        text=t("ping_current_desc", lang),
        wraplength=730,
    ).pack(fill=tk.X, pady=(0, 8))

    cur_btn_bar = ttk.Frame(tab_current)
    cur_btn_bar.pack(fill=tk.X, pady=(0, 8))

    cur_cols = ("time", "location", "ip", "avg", "cf", "google", "discord", "telegram")
    cur_tree_frame = ttk.Frame(tab_current)
    cur_tree_frame.pack(fill=tk.BOTH, expand=True)

    cur_tree = ttk.Treeview(cur_tree_frame, columns=cur_cols, show="headings", selectmode="browse")
    cur_scroll = ttk.Scrollbar(cur_tree_frame, orient=tk.VERTICAL, command=cur_tree.yview)
    cur_tree.configure(yscrollcommand=cur_scroll.set)
    cur_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
    cur_scroll.pack(side=tk.RIGHT, fill=tk.Y)

    cur_tree.tag_configure("ping_good", foreground="#15803d")
    cur_tree.tag_configure("ping_medium", foreground="#b45309")
    cur_tree.tag_configure("ping_bad", foreground="#b91c1c")

    cur_headings = {
        "time": (t("ping_col_time", lang), 72),
        "location": (t("ping_col_location", lang), 155),
        "ip": (t("ping_col_ip", lang), 115),
        "avg": (t("ping_col_avg", lang), 80),
        "cf": ("Cloudflare", 80),
        "google": ("Google", 75),
        "discord": ("Discord", 75),
        "telegram": ("Telegram", 80),
    }
    for col, (title_txt, width) in cur_headings.items():
        cur_tree.heading(col, text=title_txt)
        anchor = tk.W if col in ("location", "ip") else tk.CENTER
        cur_tree.column(col, width=width, minwidth=60, anchor=anchor)

    def _render_current_history() -> None:
        cur_tree.delete(*cur_tree.get_children())
        for probe, _iid in current_history:
            avg_txt = _fmt_ms(probe.avg_ms, lang) if probe.avg_ms is not None else t("ping_unreachable", lang)
            vals = (
                probe.timestamp,
                probe.location,
                probe.ip,
                avg_txt,
                _fmt_ms(probe.targets.get("Cloudflare"), lang),
                _fmt_ms(probe.targets.get("Google"), lang),
                _fmt_ms(probe.targets.get("Discord"), lang),
                _fmt_ms(probe.targets.get("Telegram"), lang),
            )
            cur_tree.insert("", tk.END, values=vals, tags=(_latency_tag(probe.avg_ms),))

    def _sort_current_by_avg() -> None:
        current_history.sort(
            key=lambda item: (
                1 if item[0].avg_ms is None else 0,
                item[0].avg_ms if item[0].avg_ms is not None else float("inf"),
            )
        )
        _render_current_history()

    cur_tree.heading("avg", text=t("ping_col_avg", lang) + " ▼", command=_sort_current_by_avg)

    def _run_current_probe() -> None:
        test_cur_btn.configure(state=tk.DISABLED)
        status_var.set(t("ping_status_testing_current", lang))

        def _worker() -> None:
            probe = probe_current_vpn(count=3)

            def _apply() -> None:
                if not alive[0]:
                    return
                current_history.insert(0, (probe, probe.timestamp))
                _render_current_history()
                test_cur_btn.configure(state=tk.NORMAL)
                status_var.set(t("ping_status_done", lang))

            _safe_after(_apply)

        threading.Thread(target=_worker, daemon=True).start()

    def _clear_current_history() -> None:
        current_history.clear()
        _render_current_history()

    test_cur_btn = ttk.Button(
        cur_btn_bar,
        text=t("ping_btn_test_current", lang),
        command=_run_current_probe,
    )
    test_cur_btn.pack(side=tk.LEFT, padx=(0, 6))
    ttk.Button(
        cur_btn_bar,
        text=t("ping_btn_clear_history", lang),
        command=_clear_current_history,
    ).pack(side=tk.LEFT)

    # --- Вкладка 2: Мои серверы / .conf ---
    ttk.Label(
        tab_servers,
        text=t("ping_servers_desc", lang),
        wraplength=730,
    ).pack(fill=tk.X, pady=(0, 8))

    add_row = ttk.Frame(tab_servers)
    add_row.pack(fill=tk.X, pady=(0, 2))

    name_var = tk.StringVar()
    addr_var = tk.StringVar()

    ttk.Label(add_row, text=t("ping_lbl_name", lang)).pack(side=tk.LEFT, padx=(0, 4))
    name_entry = ttk.Entry(add_row, textvariable=name_var, width=18)
    name_entry.pack(side=tk.LEFT, padx=(0, 8))

    ttk.Label(add_row, text=t("ping_lbl_addr", lang)).pack(side=tk.LEFT, padx=(0, 4))
    addr_entry = ttk.Entry(add_row, textvariable=addr_var)
    addr_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))

    ttk.Label(
        tab_servers,
        text=t("ping_addr_hint", lang),
        foreground="#555555",
    ).pack(fill=tk.X, pady=(0, 6))

    srv_tools = ttk.Frame(tab_servers)
    srv_tools.pack(fill=tk.X, pady=(0, 6))

    srv_cols = ("name", "address", "ping", "min", "loss", "method")
    srv_tree_frame = ttk.Frame(tab_servers)
    srv_tree_frame.pack(fill=tk.BOTH, expand=True)

    srv_tree = ttk.Treeview(srv_tree_frame, columns=srv_cols, show="headings", selectmode="extended")
    srv_scroll = ttk.Scrollbar(srv_tree_frame, orient=tk.VERTICAL, command=srv_tree.yview)
    srv_tree.configure(yscrollcommand=srv_scroll.set)
    srv_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
    srv_scroll.pack(side=tk.RIGHT, fill=tk.Y)

    srv_tree.tag_configure("ping_good", foreground="#15803d")
    srv_tree.tag_configure("ping_medium", foreground="#b45309")
    srv_tree.tag_configure("ping_bad", foreground="#b91c1c")
    srv_tree.tag_configure("ping_idle", foreground="#334155")

    srv_headings = {
        "name": (t("ping_col_server", lang), 185, tk.W),
        "address": (t("ping_col_address", lang), 210, tk.W),
        "ping": (t("ping_col_ping", lang), 95, tk.CENTER),
        "min": (t("ping_col_min", lang), 80, tk.CENTER),
        "loss": (t("ping_col_loss", lang), 75, tk.CENTER),
        "method": (t("ping_col_method", lang), 75, tk.CENTER),
    }
    for col, (title_txt, width, anchor) in srv_headings.items():
        srv_tree.heading(col, text=title_txt)
        srv_tree.column(col, width=width, minwidth=60, anchor=anchor)

    def _srv_key(srv: PingServer) -> tuple[str, int | None]:
        return (srv.host.lower(), srv.port)

    def _render_servers() -> None:
        srv_tree.delete(*srv_tree.get_children())
        for idx, srv in enumerate(current_servers):
            res = last_results.get(_srv_key(srv))
            if res is None:
                vals = (srv.name, srv.address_label(), "—", "—", "—", "—")
                tag = "ping_idle"
            else:
                ping_txt = (
                    _fmt_ms(res.avg_ms, lang)
                    if res.avg_ms is not None
                    else t("ping_unreachable", lang)
                )
                min_txt = _fmt_ms(res.min_ms, lang)
                vals = (
                    srv.name,
                    srv.address_label(),
                    ping_txt,
                    min_txt,
                    f"{res.loss_pct}%",
                    res.method,
                )
                tag = _latency_tag(res.avg_ms)
            srv_tree.insert("", tk.END, iid=str(idx), values=vals, tags=(tag,))

    def _add_servers_unique(new_items: list[PingServer]) -> int:
        existing_keys = {_srv_key(s) for s in current_servers}
        added = 0
        for item in new_items:
            k = _srv_key(item)
            if k not in existing_keys:
                existing_keys.add(k)
                current_servers.append(item)
                added += 1
        if added > 0:
            on_save_servers(list(current_servers))
            _render_servers()
        return added

    def _on_add_server() -> None:
        parsed = parse_server_input(name_var.get(), addr_var.get())
        if parsed is None:
            messagebox.showwarning(
                t("ping_warn_bad_server_title", lang),
                t("ping_warn_bad_server_msg", lang),
                parent=root,
            )
            return
        _add_servers_unique([parsed])
        name_var.set("")
        addr_var.set("")
        addr_entry.focus_set()

    def _on_import_conf_files() -> None:
        paths = filedialog.askopenfilenames(
            parent=root,
            title=t("ping_browse_conf_title", lang),
            filetypes=[
                (t("ping_filter_conf", lang), "*.conf"),
                (t("browse_filter_all", lang), "*.*"),
            ],
        )
        if not paths:
            return
        parsed_list = [srv for p in paths if (srv := parse_conf_file(p)) is not None]
        added = _add_servers_unique(parsed_list)
        if added > 0:
            messagebox.showinfo(
                t("ping_info_imported_title", lang),
                t("ping_info_imported_msg", lang, added=added),
                parent=root,
            )
        else:
            messagebox.showinfo(
                t("ping_info_imported_title", lang),
                t("ping_info_no_conf_msg", lang),
                parent=root,
            )

    def _on_import_conf_dir() -> None:
        dir_path = filedialog.askdirectory(
            parent=root,
            title=t("ping_browse_dir_title", lang),
        )
        if not dir_path:
            return
        parsed_list = parse_conf_files_in_dir(dir_path)
        added = _add_servers_unique(parsed_list)
        if added > 0:
            messagebox.showinfo(
                t("ping_info_imported_title", lang),
                t("ping_info_imported_msg", lang, added=added),
                parent=root,
            )
        else:
            messagebox.showinfo(
                t("ping_info_imported_title", lang),
                t("ping_info_no_conf_msg", lang),
                parent=root,
            )

    def _on_remove_servers() -> None:
        sel = srv_tree.selection()
        if not sel:
            return
        indices = sorted({int(i) for i in sel}, reverse=True)
        for idx in indices:
            if 0 <= idx < len(current_servers):
                removed = current_servers.pop(idx)
                last_results.pop(_srv_key(removed), None)
        on_save_servers(list(current_servers))
        _render_servers()

    def _on_ping_all_servers() -> None:
        if not current_servers:
            messagebox.showinfo(t("app_title", lang), t("ping_no_servers_msg", lang), parent=root)
            return
        snapshot = list(current_servers)
        ping_all_btn.configure(state=tk.DISABLED)
        status_var.set(t("ping_status_testing_servers", lang, count=len(snapshot)))

        def _worker() -> None:
            results = measure_servers_parallel(snapshot, count=3)

            def _apply() -> None:
                if not alive[0]:
                    return
                for res in results:
                    last_results[_srv_key(res.server)] = res
                current_servers.sort(
                    key=lambda s: (
                        1 if (r := last_results.get(_srv_key(s))) is None or r.avg_ms is None else 0,
                        (r.avg_ms if (r := last_results.get(_srv_key(s))) and r.avg_ms is not None else float("inf")),
                        s.name.lower(),
                    )
                )
                _render_servers()
                ping_all_btn.configure(state=tk.NORMAL)
                status_var.set(t("ping_status_done", lang))

            _safe_after(_apply)

        threading.Thread(target=_worker, daemon=True).start()

    ttk.Button(add_row, text=t("ping_btn_add_server", lang), command=_on_add_server).pack(side=tk.LEFT)
    addr_entry.bind("<Return>", lambda _e: _on_add_server())
    name_entry.bind("<Return>", lambda _e: _on_add_server())
    srv_tree.bind("<Delete>", lambda _e: _on_remove_servers())

    ttk.Button(srv_tools, text=t("ping_btn_import_conf", lang), command=_on_import_conf_files).pack(
        side=tk.LEFT, padx=(0, 6)
    )
    ttk.Button(srv_tools, text=t("ping_btn_import_dir", lang), command=_on_import_conf_dir).pack(
        side=tk.LEFT, padx=(0, 6)
    )
    ttk.Button(srv_tools, text=t("ping_btn_remove_server", lang), command=_on_remove_servers).pack(
        side=tk.LEFT
    )
    ping_all_btn = ttk.Button(
        srv_tools,
        text=t("ping_btn_test_all", lang),
        command=_on_ping_all_servers,
    )
    ping_all_btn.pack(side=tk.RIGHT)

    _render_servers()

    # Нижняя панель
    bottom = ttk.Frame(root, padding=(12, 6, 12, 12))
    bottom.pack(fill=tk.X)

    ttk.Label(bottom, textvariable=status_var, foreground="#475569").pack(side=tk.LEFT)

    def _close() -> None:
        alive[0] = False
        root.destroy()

    ttk.Button(bottom, text=t("ping_btn_close", lang), command=_close).pack(side=tk.RIGHT)
    root.protocol("WM_DELETE_WINDOW", _close)
    root.lift()
    root.focus_force()
    root.mainloop()


class MainAppWindow:
    """Единое главное окно с домашней страницей и вкладками для всех инструментов."""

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
        icon_path: Path | None = None,
        initial_tab: int = 0,
        start_hidden: bool = False,
    ) -> None:
        self._get_snapshot = get_snapshot
        self._on_change_language = on_change_language
        self._on_save_vpn_apps = on_save_vpn_apps
        self._on_save_ping_servers = on_save_ping_servers
        self._on_save_settings = on_save_settings
        self._on_scan_now = on_scan_now
        self._on_scan_initial_games = on_scan_initial_games
        self._on_open_config = on_open_config
        self._on_open_folder = on_open_folder
        self._on_quit_app = on_quit_app

        self._alive = True
        snap = self._get_snapshot()
        self.lang = normalize_lang(snap.get("lang"))

        self.root = tk.Tk()
        self.root.geometry("860x600")
        self.root.minsize(760, 520)
        if icon_path is not None and icon_path.is_file():
            try:
                self.root.iconbitmap(str(icon_path))
            except tk.TclError:
                pass

        self._lang_var = tk.StringVar(value=self.lang)
        self._autostart_var = tk.BooleanVar(value=bool(snap.get("autostart_enabled", False)))
        self._auto_remove_var = tk.BooleanVar(value=bool(snap.get("auto_remove_deleted", True)))
        self._restart_auto_remove_var = tk.BooleanVar(
            value=bool(snap.get("restart_on_auto_remove", False))
        )
        interval_min = max(1, round(int(snap.get("poll_interval_seconds", 3600)) / 60))
        self._interval_var = tk.StringVar(value=str(interval_min))

        self._vpn_entries: list[tuple[str, str]] = []
        self._ping_servers: list[PingServer] = []
        self._ping_results: dict[tuple[str, int | None], PingResult] = {}
        self._current_vpn_history: list[CurrentVpnProbe] = []

        self._build_header()

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=12, pady=(4, 12))

        self._tab_home = ttk.Frame(self.notebook, padding=(14, 12))
        self._tab_vpn = ttk.Frame(self.notebook, padding=(14, 12))
        self._tab_ping = ttk.Frame(self.notebook, padding=(12, 10))
        self._tab_settings = ttk.Frame(self.notebook, padding=(16, 14))

        self.notebook.add(self._tab_home, text="")
        self.notebook.add(self._tab_vpn, text="")
        self.notebook.add(self._tab_ping, text="")
        self.notebook.add(self._tab_settings, text="")

        self._build_home_tab()
        self._build_vpn_tab()
        self._build_ping_tab()
        self._build_settings_tab()

        self.notebook.bind("<<NotebookTabChanged>>", lambda _e: self.refresh_stats())
        self.root.protocol("WM_DELETE_WINDOW", self.hide)

        self._load_snapshot_into_widgets(snap)
        self.set_language(self.lang, notify_callback=False)
        self.select_tab(initial_tab)

        if start_hidden:
            self.root.withdraw()

    def _build_header(self) -> None:
        header = ttk.Frame(self.root, padding=(14, 12, 14, 6))
        header.pack(fill=tk.X)

        left = ttk.Frame(header)
        left.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self._header_title_lbl = ttk.Label(left, font=("Segoe UI", 13, "bold"))
        self._header_title_lbl.pack(anchor="w")

        self._header_stats_lbl = ttk.Label(left, foreground="#475569")
        self._header_stats_lbl.pack(anchor="w", pady=(2, 0))

        right = ttk.Frame(header)
        right.pack(side=tk.RIGHT, anchor="ne")

        ttk.Radiobutton(
            right,
            text="Русский",
            value="ru",
            variable=self._lang_var,
            command=lambda: self.set_language("ru", notify_callback=True),
        ).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Radiobutton(
            right,
            text="English",
            value="en",
            variable=self._lang_var,
            command=lambda: self.set_language("en", notify_callback=True),
        ).pack(side=tk.LEFT)

    def _build_home_tab(self) -> None:
        self._home_welcome_lbl = ttk.Label(self._tab_home, wraplength=790)
        self._home_welcome_lbl.pack(fill=tk.X, pady=(0, 10))

        self._home_status_frame = ttk.LabelFrame(self._tab_home, padding=(12, 8))
        self._home_status_frame.pack(fill=tk.X, pady=(0, 12))

        self._home_status_lbl = ttk.Label(self._home_status_frame)
        self._home_status_lbl.pack(side=tk.LEFT)

        self._home_autostart_cb = ttk.Checkbutton(
            self._home_status_frame,
            variable=self._autostart_var,
            command=self._on_home_autostart_toggled,
        )
        self._home_autostart_cb.pack(side=tk.RIGHT)

        self._home_actions_frame = ttk.LabelFrame(self._tab_home, padding=(12, 10))
        self._home_actions_frame.pack(fill=tk.BOTH, expand=True)
        self._home_actions_frame.columnconfigure(0, weight=1, uniform="home_cards")
        self._home_actions_frame.columnconfigure(1, weight=1, uniform="home_cards")

        cards: list[tuple[str, str, Callable[[], None]]] = [
            ("home_go_vpn_apps", "home_go_vpn_apps_desc", lambda: self.select_tab(1)),
            ("home_go_ping", "home_go_ping_desc", lambda: self.select_tab(2)),
            ("home_go_settings", "home_go_settings_desc", lambda: self.select_tab(3)),
            ("home_btn_scan_now", "home_btn_scan_now_desc", self._on_scan_now),
            ("home_btn_scan_games", "home_btn_scan_games_desc", self._on_scan_initial_games),
            ("home_btn_open_folder", "home_btn_open_folder_desc", self._on_open_folder),
        ]

        self._home_card_widgets: list[tuple[str, str, ttk.Button, ttk.Label]] = []
        for idx, (btn_key, desc_key, cmd) in enumerate(cards):
            row_i, col_i = divmod(idx, 2)
            card = ttk.Frame(self._home_actions_frame, padding=(8, 8))
            card.grid(row=row_i, column=col_i, sticky="nsew", padx=6, pady=6)

            btn = ttk.Button(card, command=cmd)
            btn.pack(fill=tk.X, anchor="w")

            desc = ttk.Label(card, foreground="#475569", wraplength=340)
            desc.pack(fill=tk.X, anchor="w", pady=(4, 0))
            self._home_card_widgets.append((btn_key, desc_key, btn, desc))

        self._home_hint_lbl = ttk.Label(self._tab_home, foreground="#64748b")
        self._home_hint_lbl.pack(anchor="w", pady=(8, 0))

    def _build_vpn_tab(self) -> None:
        self._vpn_header_lbl = ttk.Label(self._tab_vpn, wraplength=790)
        self._vpn_header_lbl.pack(fill=tk.X, pady=(0, 8))

        input_row = ttk.Frame(self._tab_vpn)
        input_row.pack(fill=tk.X, pady=(0, 2))

        self._vpn_entry_var = tk.StringVar()
        self._vpn_entry = ttk.Entry(input_row, textvariable=self._vpn_entry_var)
        self._vpn_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))

        self._vpn_add_btn = ttk.Button(input_row, command=self._vpn_add_clicked)
        self._vpn_add_btn.pack(side=tk.LEFT, padx=(0, 4))

        self._vpn_browse_btn = ttk.Button(input_row, command=self._vpn_browse_clicked)
        self._vpn_browse_btn.pack(side=tk.LEFT)

        self._vpn_hint_lbl = ttk.Label(self._tab_vpn, foreground="#555555", wraplength=790)
        self._vpn_hint_lbl.pack(fill=tk.X, pady=(0, 6))

        list_frame = ttk.Frame(self._tab_vpn)
        list_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 6))

        self._vpn_listbox = tk.Listbox(list_frame, selectmode=tk.EXTENDED, activestyle="none")
        scroll = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=self._vpn_listbox.yview)
        self._vpn_listbox.configure(yscrollcommand=scroll.set)
        self._vpn_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self._vpn_entry.bind("<Return>", lambda _e: self._vpn_add_clicked())
        self._vpn_listbox.bind("<Delete>", lambda _e: self._vpn_remove_selected())

        self._vpn_sync_var = tk.BooleanVar(value=True)
        self._vpn_sync_cb = ttk.Checkbutton(self._tab_vpn, variable=self._vpn_sync_var)
        self._vpn_sync_cb.pack(anchor="w", pady=(0, 8))

        btn_row = ttk.Frame(self._tab_vpn)
        btn_row.pack(fill=tk.X)

        self._vpn_remove_btn = ttk.Button(btn_row, command=self._vpn_remove_selected)
        self._vpn_remove_btn.pack(side=tk.LEFT)

        self._vpn_status_lbl = ttk.Label(btn_row, foreground="#15803d")
        self._vpn_status_lbl.pack(side=tk.LEFT, padx=(12, 0))

        self._vpn_save_btn = ttk.Button(btn_row, command=self._vpn_save_clicked)
        self._vpn_save_btn.pack(side=tk.RIGHT)

    def _build_ping_tab(self) -> None:
        self._ping_notebook = ttk.Notebook(self._tab_ping)
        self._ping_notebook.pack(fill=tk.BOTH, expand=True)

        self._ping_tab_cur = ttk.Frame(self._ping_notebook, padding=(8, 8))
        self._ping_tab_srv = ttk.Frame(self._ping_notebook, padding=(8, 8))
        self._ping_notebook.add(self._ping_tab_cur, text="")
        self._ping_notebook.add(self._ping_tab_srv, text="")

        # Вкладка 1: Текущий VPN
        self._ping_cur_desc_lbl = ttk.Label(self._ping_tab_cur, wraplength=760)
        self._ping_cur_desc_lbl.pack(fill=tk.X, pady=(0, 8))

        cur_bar = ttk.Frame(self._ping_tab_cur)
        cur_bar.pack(fill=tk.X, pady=(0, 8))

        self._ping_cur_btn = ttk.Button(cur_bar, command=self._run_current_probe)
        self._ping_cur_btn.pack(side=tk.LEFT, padx=(0, 6))

        self._ping_cur_clear_btn = ttk.Button(cur_bar, command=self._clear_current_history)
        self._ping_cur_clear_btn.pack(side=tk.LEFT)

        self._ping_status_var = tk.StringVar(value="")
        ttk.Label(cur_bar, textvariable=self._ping_status_var, foreground="#475569").pack(
            side=tk.RIGHT
        )

        cur_cols = ("time", "location", "ip", "avg", "cf", "google", "discord", "telegram")
        cur_tree_wrap = ttk.Frame(self._ping_tab_cur)
        cur_tree_wrap.pack(fill=tk.BOTH, expand=True)

        self._cur_tree = ttk.Treeview(
            cur_tree_wrap, columns=cur_cols, show="headings", selectmode="browse"
        )
        cur_scroll = ttk.Scrollbar(cur_tree_wrap, orient=tk.VERTICAL, command=self._cur_tree.yview)
        self._cur_tree.configure(yscrollcommand=cur_scroll.set)
        self._cur_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        cur_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self._cur_tree.tag_configure("ping_good", foreground="#15803d")
        self._cur_tree.tag_configure("ping_medium", foreground="#b45309")
        self._cur_tree.tag_configure("ping_bad", foreground="#b91c1c")

        cur_widths = {
            "time": (72, tk.CENTER),
            "location": (155, tk.W),
            "ip": (115, tk.W),
            "avg": (85, tk.CENTER),
            "cf": (80, tk.CENTER),
            "google": (75, tk.CENTER),
            "discord": (75, tk.CENTER),
            "telegram": (80, tk.CENTER),
        }
        for col, (width, anchor) in cur_widths.items():
            self._cur_tree.column(col, width=width, minwidth=60, anchor=anchor)

        # Вкладка 2: Мои серверы / .conf
        self._ping_srv_desc_lbl = ttk.Label(self._ping_tab_srv, wraplength=760)
        self._ping_srv_desc_lbl.pack(fill=tk.X, pady=(0, 8))

        add_row = ttk.Frame(self._ping_tab_srv)
        add_row.pack(fill=tk.X, pady=(0, 2))

        self._srv_name_var = tk.StringVar()
        self._srv_addr_var = tk.StringVar()

        self._srv_name_lbl = ttk.Label(add_row)
        self._srv_name_lbl.pack(side=tk.LEFT, padx=(0, 4))
        self._srv_name_entry = ttk.Entry(add_row, textvariable=self._srv_name_var, width=18)
        self._srv_name_entry.pack(side=tk.LEFT, padx=(0, 8))

        self._srv_addr_lbl = ttk.Label(add_row)
        self._srv_addr_lbl.pack(side=tk.LEFT, padx=(0, 4))
        self._srv_addr_entry = ttk.Entry(add_row, textvariable=self._srv_addr_var)
        self._srv_addr_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))

        self._srv_add_btn = ttk.Button(add_row, command=self._on_add_ping_server)
        self._srv_add_btn.pack(side=tk.LEFT)

        self._srv_hint_lbl = ttk.Label(self._ping_tab_srv, foreground="#555555")
        self._srv_hint_lbl.pack(fill=tk.X, pady=(0, 6))

        srv_tools = ttk.Frame(self._ping_tab_srv)
        srv_tools.pack(fill=tk.X, pady=(0, 6))

        self._srv_import_conf_btn = ttk.Button(srv_tools, command=self._on_import_conf_files)
        self._srv_import_conf_btn.pack(side=tk.LEFT, padx=(0, 6))

        self._srv_import_dir_btn = ttk.Button(srv_tools, command=self._on_import_conf_dir)
        self._srv_import_dir_btn.pack(side=tk.LEFT, padx=(0, 6))

        self._srv_remove_btn = ttk.Button(srv_tools, command=self._on_remove_ping_servers)
        self._srv_remove_btn.pack(side=tk.LEFT)

        self._srv_ping_all_btn = ttk.Button(srv_tools, command=self._on_ping_all_servers)
        self._srv_ping_all_btn.pack(side=tk.RIGHT)

        srv_cols = ("name", "address", "ping", "min", "loss", "method")
        srv_tree_wrap = ttk.Frame(self._ping_tab_srv)
        srv_tree_wrap.pack(fill=tk.BOTH, expand=True)

        self._srv_tree = ttk.Treeview(
            srv_tree_wrap, columns=srv_cols, show="headings", selectmode="extended"
        )
        srv_scroll = ttk.Scrollbar(srv_tree_wrap, orient=tk.VERTICAL, command=self._srv_tree.yview)
        self._srv_tree.configure(yscrollcommand=srv_scroll.set)
        self._srv_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        srv_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self._srv_tree.tag_configure("ping_good", foreground="#15803d")
        self._srv_tree.tag_configure("ping_medium", foreground="#b45309")
        self._srv_tree.tag_configure("ping_bad", foreground="#b91c1c")
        self._srv_tree.tag_configure("ping_idle", foreground="#334155")

        srv_widths = {
            "name": (185, tk.W),
            "address": (210, tk.W),
            "ping": (95, tk.CENTER),
            "min": (80, tk.CENTER),
            "loss": (75, tk.CENTER),
            "method": (75, tk.CENTER),
        }
        for col, (width, anchor) in srv_widths.items():
            self._srv_tree.column(col, width=width, minwidth=60, anchor=anchor)

        self._srv_addr_entry.bind("<Return>", lambda _e: self._on_add_ping_server())
        self._srv_name_entry.bind("<Return>", lambda _e: self._on_add_ping_server())
        self._srv_tree.bind("<Delete>", lambda _e: self._on_remove_ping_servers())

    def _build_settings_tab(self) -> None:
        self._settings_header_lbl = ttk.Label(self._tab_settings, wraplength=780)
        self._settings_header_lbl.pack(fill=tk.X, pady=(0, 12))

        self._settings_autostart_cb = ttk.Checkbutton(
            self._tab_settings,
            variable=self._autostart_var,
        )
        self._settings_autostart_cb.pack(anchor="w", pady=(0, 8))

        interval_row = ttk.Frame(self._tab_settings)
        interval_row.pack(fill=tk.X, pady=(0, 8))
        self._settings_interval_lbl = ttk.Label(interval_row)
        self._settings_interval_lbl.pack(side=tk.LEFT, padx=(0, 8))
        self._settings_interval_combo = ttk.Combobox(
            interval_row,
            textvariable=self._interval_var,
            values=["15", "30", "60", "180", "360"],
            width=8,
            state="readonly",
        )
        self._settings_interval_combo.pack(side=tk.LEFT, padx=(0, 6))
        self._settings_interval_unit_lbl = ttk.Label(interval_row)
        self._settings_interval_unit_lbl.pack(side=tk.LEFT)

        self._settings_auto_remove_cb = ttk.Checkbutton(
            self._tab_settings,
            variable=self._auto_remove_var,
        )
        self._settings_auto_remove_cb.pack(anchor="w", pady=(0, 8))

        self._settings_restart_auto_remove_cb = ttk.Checkbutton(
            self._tab_settings,
            variable=self._restart_auto_remove_var,
        )
        self._settings_restart_auto_remove_cb.pack(anchor="w", pady=(0, 10))

        lang_row = ttk.Frame(self._tab_settings)
        lang_row.pack(fill=tk.X, pady=(0, 14))
        self._settings_lang_lbl = ttk.Label(lang_row)
        self._settings_lang_lbl.pack(side=tk.LEFT, padx=(0, 10))
        ttk.Radiobutton(
            lang_row,
            text="Русский",
            value="ru",
            variable=self._lang_var,
            command=lambda: self.set_language("ru", notify_callback=True),
        ).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Radiobutton(
            lang_row,
            text="English",
            value="en",
            variable=self._lang_var,
            command=lambda: self.set_language("en", notify_callback=True),
        ).pack(side=tk.LEFT)

        save_row = ttk.Frame(self._tab_settings)
        save_row.pack(fill=tk.X, pady=(0, 16))
        self._settings_save_btn = ttk.Button(save_row, command=self._on_save_settings_clicked)
        self._settings_save_btn.pack(side=tk.LEFT)
        self._settings_status_lbl = ttk.Label(save_row, foreground="#15803d")
        self._settings_status_lbl.pack(side=tk.LEFT, padx=(12, 0))

        ttk.Separator(self._tab_settings, orient=tk.HORIZONTAL).pack(fill=tk.X, pady=(0, 14))

        bottom_btns = ttk.Frame(self._tab_settings)
        bottom_btns.pack(fill=tk.X)
        self._settings_open_cfg_btn = ttk.Button(bottom_btns, command=self._on_open_config)
        self._settings_open_cfg_btn.pack(side=tk.LEFT, padx=(0, 8))
        self._settings_open_dir_btn = ttk.Button(bottom_btns, command=self._on_open_folder)
        self._settings_open_dir_btn.pack(side=tk.LEFT)
        self._settings_quit_btn = ttk.Button(bottom_btns, command=self._on_quit_app)
        self._settings_quit_btn.pack(side=tk.RIGHT)

    def _safe_after(self, fn: Callable[[], None]) -> None:
        if not self._alive:
            return
        try:
            self.root.after(0, fn)
        except tk.TclError:
            pass

    def _load_snapshot_into_widgets(self, snap: dict[str, Any]) -> None:
        exes = sorted({str(e).strip().lower() for e in snap.get("vpn_exes", []) if str(e).strip()})
        kws = sorted({str(k).strip().lower() for k in snap.get("vpn_keywords", []) if str(k).strip()})
        self._vpn_entries = [("exe", e) for e in exes] + [("keyword", k) for k in kws]
        self._vpn_entries.sort(key=lambda item: (0 if item[0] == "exe" else 1, item[1]))
        self._refresh_vpn_listbox()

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

    def _refresh_vpn_listbox(self) -> None:
        self._vpn_listbox.delete(0, tk.END)
        for kind, val in self._vpn_entries:
            badge = t("badge_exe", self.lang) if kind == "exe" else t("badge_keyword", self.lang)
            self._vpn_listbox.insert(tk.END, f"{val}  {badge}")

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
        self._refresh_vpn_listbox()
        self._vpn_entry_var.set("")
        self._vpn_status_lbl.configure(text="")

    def _vpn_add_clicked(self) -> None:
        self._vpn_add_raw(self._vpn_entry_var.get())
        self._vpn_entry.focus_set()

    def _vpn_browse_clicked(self) -> None:
        file_path = filedialog.askopenfilename(
            parent=self.root,
            title=t("browse_exe_title", self.lang),
            filetypes=[
                (t("browse_filter_exe", self.lang), "*.exe"),
                (t("browse_filter_all", self.lang), "*.*"),
            ],
        )
        if file_path:
            self._vpn_add_raw(file_path)

    def _vpn_remove_selected(self) -> None:
        sel = list(self._vpn_listbox.curselection())
        if not sel:
            return
        for idx in reversed(sel):
            self._vpn_entries.pop(idx)
        self._refresh_vpn_listbox()
        self._vpn_status_lbl.configure(text="")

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
                _fmt_ms(probe.avg_ms, self.lang)
                if probe.avg_ms is not None
                else t("ping_unreachable", self.lang)
            )
            vals = (
                probe.timestamp,
                probe.location,
                probe.ip,
                avg_txt,
                _fmt_ms(probe.targets.get("Cloudflare"), self.lang),
                _fmt_ms(probe.targets.get("Google"), self.lang),
                _fmt_ms(probe.targets.get("Discord"), self.lang),
                _fmt_ms(probe.targets.get("Telegram"), self.lang),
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
        self._ping_cur_btn.configure(state=tk.DISABLED)
        self._ping_status_var.set(t("ping_status_testing_current", self.lang))

        def _worker() -> None:
            probe = probe_current_vpn(count=3)

            def _apply() -> None:
                if not self._alive:
                    return
                self._current_vpn_history.insert(0, probe)
                self._render_current_history()
                self._ping_cur_btn.configure(state=tk.NORMAL)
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
                ping_txt = (
                    _fmt_ms(res.avg_ms, self.lang)
                    if res.avg_ms is not None
                    else t("ping_unreachable", self.lang)
                )
                vals = (
                    srv.name,
                    srv.address_label(),
                    ping_txt,
                    _fmt_ms(res.min_ms, self.lang),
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
        self._srv_ping_all_btn.configure(state=tk.DISABLED)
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
                self._srv_ping_all_btn.configure(state=tk.NORMAL)
                self._ping_status_var.set(t("ping_status_done", self.lang))

            self._safe_after(_apply)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_home_autostart_toggled(self) -> None:
        self._on_save_settings_clicked(show_feedback=False)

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

    def set_language(self, lang: str, notify_callback: bool = True) -> None:
        """Мгновенно обновить язык во всех вкладках главного окна."""
        self.lang = normalize_lang(lang)
        self._lang_var.set(self.lang)

        self.root.title(t("main_title", self.lang))
        self._header_title_lbl.configure(text=t("main_title", self.lang))

        self.notebook.tab(0, text=t("tab_home", self.lang))
        self.notebook.tab(1, text=t("tab_vpn_apps", self.lang))
        self.notebook.tab(2, text=t("tab_ping", self.lang))
        self.notebook.tab(3, text=t("tab_settings", self.lang))

        # Вкладка 0: Главная
        self._home_welcome_lbl.configure(text=t("home_welcome", self.lang))
        self._home_status_frame.configure(text=t("home_status_group", self.lang))
        self._home_actions_frame.configure(text=t("home_actions_group", self.lang))
        self._home_autostart_cb.configure(text=t("settings_autostart_cb", self.lang))
        for btn_key, desc_key, btn, desc in self._home_card_widgets:
            btn.configure(text=t(btn_key, self.lang))
            desc.configure(text=t(desc_key, self.lang))
        self._home_hint_lbl.configure(text=t("home_hide_hint", self.lang))

        # Вкладка 1: Через VPN
        self._vpn_header_lbl.configure(text=t("vpn_apps_header", self.lang))
        self._vpn_add_btn.configure(text=t("btn_add", self.lang))
        self._vpn_browse_btn.configure(text=t("btn_browse_exe", self.lang))
        self._vpn_hint_lbl.configure(text=t("vpn_apps_hint", self.lang))
        self._vpn_sync_cb.configure(text=t("vpn_apps_sync_cb", self.lang))
        self._vpn_remove_btn.configure(text=t("btn_remove_selected", self.lang))
        self._vpn_save_btn.configure(text=t("btn_save", self.lang))
        self._vpn_status_lbl.configure(text="")
        self._refresh_vpn_listbox()

        # Вкладка 2: Тест пинга
        self._ping_notebook.tab(0, text=t("ping_tab_current", self.lang))
        self._ping_notebook.tab(1, text=t("ping_tab_servers", self.lang))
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
        self._srv_name_lbl.configure(text=t("ping_lbl_name", self.lang))
        self._srv_addr_lbl.configure(text=t("ping_lbl_addr", self.lang))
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
        self._settings_autostart_cb.configure(text=t("settings_autostart_cb", self.lang))
        self._settings_interval_lbl.configure(text=t("settings_interval_lbl", self.lang))
        self._settings_interval_unit_lbl.configure(text=t("settings_interval_unit", self.lang))
        self._settings_auto_remove_cb.configure(text=t("settings_auto_remove_cb", self.lang))
        self._settings_restart_auto_remove_cb.configure(
            text=t("settings_restart_auto_remove_cb", self.lang)
        )
        self._settings_lang_lbl.configure(text=t("settings_lang_lbl", self.lang))
        self._settings_save_btn.configure(text=t("settings_btn_save", self.lang))
        self._settings_status_lbl.configure(text="")
        self._settings_open_cfg_btn.configure(text=t("settings_btn_open_config", self.lang))
        self._settings_open_dir_btn.configure(text=t("settings_btn_open_folder", self.lang))
        self._settings_quit_btn.configure(text=t("settings_btn_quit_app", self.lang))

        self.refresh_stats()
        if notify_callback:
            self._on_change_language(self.lang)

    def refresh_stats(self) -> None:
        """Обновить счётчики в шапке и строку состояния на главной вкладке."""
        if not self._alive:
            return
        snap = self._get_snapshot()
        bypass_cnt = int(snap.get("bypass_count", 0))
        vpn_cnt = len(self._vpn_entries)
        srv_cnt = len(self._ping_servers)
        self._header_stats_lbl.configure(
            text=t(
                "main_subtitle_stats",
                self.lang,
                bypass=bypass_cnt,
                vpn=vpn_cnt,
                servers=srv_cnt,
            )
        )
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
        tabs = self.notebook.tabs()
        if 0 <= index < len(tabs):
            self.notebook.select(tabs[index])

    def show(self, tab_index: int | None = None) -> None:
        if not self._alive:
            return
        self._load_snapshot_into_widgets(self._get_snapshot())
        self.refresh_stats()
        if tab_index is not None:
            self.select_tab(tab_index)
        self.root.deiconify()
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
