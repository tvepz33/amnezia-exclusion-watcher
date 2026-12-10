"""Диалоговые окна подтверждения для пользователя на Tkinter."""

from __future__ import annotations

import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Callable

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
) -> tuple[str, list[Candidate], list[Candidate], bool]:
    """Показать окно выбора кандидатов и вернуть (действие, выбранные, невыбранные, перезапуск)."""
    lang = normalize_lang(lang)
    result: dict[str, object] = {
        "action": "defer",
        "selected": [],
        "unselected": [],
        "restart": False,
    }

    root = tk.Tk()
    root.title(t("confirm_title", lang))
    root.geometry("760x480")
    root.minsize(640, 380)
    root.attributes("-topmost", True)

    header = ttk.Label(
        root,
        text=t("confirm_header", lang, count=len(candidates)),
        wraplength=720,
        padding=(12, 12, 12, 6),
    )
    header.pack(fill=tk.X)

    list_frame = ttk.Frame(root, padding=(12, 4, 12, 4))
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
        canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

    canvas.bind_all("<MouseWheel>", _on_mousewheel)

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

    options_frame = ttk.Frame(root, padding=(12, 6, 12, 4))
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

    btn_frame = ttk.Frame(root, padding=(12, 8, 12, 12))
    btn_frame.pack(fill=tk.X)

    def _apply() -> None:
        selected = [c for v, c in vars_and_candidates if v.get()]
        unselected = [c for v, c in vars_and_candidates if not v.get()]
        result["action"] = "apply"
        result["selected"] = selected
        result["unselected"] = unselected
        result["restart"] = bool(restart_var.get())
        root.destroy()

    def _ignore_all() -> None:
        result["action"] = "ignore"
        result["selected"] = []
        result["unselected"] = list(candidates)
        result["restart"] = False
        root.destroy()

    def _defer() -> None:
        result["action"] = "defer"
        result["selected"] = []
        result["unselected"] = []
        result["restart"] = False
        root.destroy()

    ttk.Button(btn_frame, text=t("btn_add_selected", lang), command=_apply).pack(
        side=tk.LEFT, padx=(0, 6)
    )
    ttk.Button(btn_frame, text=t("btn_ignore_all", lang), command=_ignore_all).pack(
        side=tk.LEFT, padx=(0, 6)
    )
    ttk.Button(btn_frame, text=t("btn_defer", lang), command=_defer).pack(side=tk.RIGHT)

    root.protocol("WM_DELETE_WINDOW", _defer)
    root.lift()
    root.focus_force()
    root.mainloop()

    return (
        str(result["action"]),
        list(result["selected"]),  # type: ignore[arg-type]
        list(result["unselected"]),  # type: ignore[arg-type]
        bool(result["restart"]),
    )


def show_info(title: str, message: str) -> None:
    """Показать простое информационное сообщение пользователю."""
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
