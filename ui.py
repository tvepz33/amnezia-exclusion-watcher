"""Диалоговые окна подтверждения для пользователя на Tkinter."""

from __future__ import annotations

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from i18n import normalize_lang, t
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
