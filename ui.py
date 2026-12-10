"""Диалоговые окна подтверждения для пользователя на Tkinter."""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from scanner import Candidate, parse_protected_input


def ask_user_confirmation(
    candidates: list[Candidate],
) -> tuple[str, list[Candidate], list[Candidate], bool]:
    """Показать окно выбора кандидатов и вернуть (действие, выбранные, невыбранные, перезапуск)."""
    result: dict[str, object] = {
        "action": "defer",
        "selected": [],
        "unselected": [],
        "restart": False,
    }

    root = tk.Tk()
    root.title("AmneziaVPN — обнаружены новые/обновлённые приложения")
    root.geometry("760x480")
    root.minsize(640, 380)
    root.attributes("-topmost", True)

    header = ttk.Label(
        root,
        text=(
            f"Найдено приложений: {len(candidates)}. "
            "Отметьте, какие из них нужно добавить в исключения AmneziaVPN (работа напрямую, без VPN):"
        ),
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

        tag = "[Обновлено]" if cand.kind == "updated" else "[Новое]"
        row = ttk.Frame(inner_frame, padding=(6, 4))
        row.pack(fill=tk.X, anchor="w")

        cb = ttk.Checkbutton(row, text=f"{tag} {cand.name}", variable=var)
        cb.pack(anchor="w")

        detail_text = f"   Путь: {cand.path}"
        if cand.replaces_path:
            detail_text += f"\n   Заменит старый путь: {cand.replaces_path}"
        detail = ttk.Label(row, text=detail_text, foreground="#555555")
        detail.pack(anchor="w")

    options_frame = ttk.Frame(root, padding=(12, 6, 12, 4))
    options_frame.pack(fill=tk.X)

    restart_var = tk.BooleanVar(value=True)
    restart_cb = ttk.Checkbutton(
        options_frame,
        text="Перезапустить AmneziaVPN для применения изменений",
        variable=restart_var,
    )
    restart_cb.pack(side=tk.LEFT)

    def _set_all(value: bool) -> None:
        for var, _ in vars_and_candidates:
            var.set(value)

    ttk.Button(options_frame, text="Снять все", command=lambda: _set_all(False)).pack(
        side=tk.RIGHT, padx=(4, 0)
    )
    ttk.Button(options_frame, text="Выбрать все", command=lambda: _set_all(True)).pack(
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

    ttk.Button(btn_frame, text="Добавить выбранные", command=_apply).pack(
        side=tk.LEFT, padx=(0, 6)
    )
    ttk.Button(btn_frame, text="Больше не спрашивать", command=_ignore_all).pack(
        side=tk.LEFT, padx=(0, 6)
    )
    ttk.Button(btn_frame, text="Отложить", command=_defer).pack(side=tk.RIGHT)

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
) -> tuple[bool, bool, bool]:
    """Показать приветственное окно при первом запуске и вернуть (подтверждено, автозапуск, поиск_игр)."""
    result: dict[str, bool] = {
        "confirmed": False,
        "autostart": autostart_default,
        "initial_scan": initial_scan_default,
    }

    root = tk.Tk()
    root.title("AmneziaVPN Exclusion Watcher — первый запуск")
    root.geometry("560x310")
    root.resizable(False, False)
    root.attributes("-topmost", True)

    desc = ttk.Label(
        root,
        text=(
            "Программа работает в системном трее (возле часов), проверяет новые и обновлённые "
            "приложения раз в час и автоматически убирает удалённые программы из исключений AmneziaVPN.\n\n"
            "Google Chrome, Telegram и Discord всегда остаются за VPN. "
            "Добавить другие приложения (по названию или .exe) можно через меню трея «Приложения через VPN...»."
        ),
        wraplength=520,
        padding=(16, 16, 16, 10),
    )
    desc.pack(fill=tk.X)

    opts = ttk.Frame(root, padding=(16, 4, 16, 8))
    opts.pack(fill=tk.X)

    autostart_var = tk.BooleanVar(value=autostart_default)
    ttk.Checkbutton(
        opts,
        text="Включить автозапуск вместе с Windows",
        variable=autostart_var,
    ).pack(anchor="w", pady=(0, 6))

    initial_scan_var = tk.BooleanVar(value=initial_scan_default)
    ttk.Checkbutton(
        opts,
        text="Найти уже установленные игры и лаунчеры и предложить добавить их сейчас",
        variable=initial_scan_var,
    ).pack(anchor="w")

    btns = ttk.Frame(root, padding=(16, 12, 16, 16))
    btns.pack(fill=tk.X, side=tk.BOTTOM)

    def _start() -> None:
        result["confirmed"] = True
        result["autostart"] = bool(autostart_var.get())
        result["initial_scan"] = bool(initial_scan_var.get())
        root.destroy()

    def _cancel() -> None:
        result["confirmed"] = False
        root.destroy()

    ttk.Button(btns, text="Начать работу", command=_start).pack(side=tk.RIGHT)
    root.protocol("WM_DELETE_WINDOW", _cancel)
    root.lift()
    root.focus_force()
    root.mainloop()

    return result["confirmed"], result["autostart"], result["initial_scan"]


def manage_vpn_apps_dialog(
    exe_names: list[str],
    keywords: list[str],
) -> tuple[bool, list[str], list[str], bool]:
    """Окно управления приложениями, которые должны работать через VPN (как Telegram/Discord)."""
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
    root.title("AmneziaVPN — приложения, работающие через VPN")
    root.geometry("620x480")
    root.minsize(540, 400)
    root.attributes("-topmost", True)

    header = ttk.Label(
        root,
        text=(
            "Эти программы всегда работают ЧЕРЕЗ VPN (как Chrome, Telegram и Discord) "
            "и никогда не добавляются в список обхода AmneziaVPN."
        ),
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
        text="Можно ввести название программы (например: spotify, firefox, opera) или файл .exe (например: firefox.exe)",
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
            label = "[файл .exe]" if kind == "exe" else "[название программы]"
            listbox.insert(tk.END, f"{val}  {label}")

    def _add_raw(raw_text: str) -> None:
        parsed = parse_protected_input(raw_text)
        if parsed is None:
            messagebox.showwarning(
                "Некорректный ввод",
                "Введите название программы (минимум 2 символа) или выберите .exe файл.",
                parent=root,
            )
            return
        if parsed in entries:
            messagebox.showinfo(
                "Уже в списке",
                f"«{parsed[1]}» уже добавлено в список приложений через VPN.",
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
            title="Выберите исполняемый файл (.exe)",
            filetypes=[("Исполняемые файлы", "*.exe"), ("Все файлы", "*.*")],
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

    ttk.Button(input_frame, text="Добавить", command=_on_add_clicked).pack(side=tk.LEFT, padx=(0, 4))
    ttk.Button(input_frame, text="Выбрать .exe...", command=_on_browse_exe).pack(side=tk.LEFT)

    input_entry.bind("<Return>", lambda _e: _on_add_clicked())
    listbox.bind("<Delete>", lambda _e: _on_remove_selected())
    _refresh_listbox()

    opts_frame = ttk.Frame(root, padding=(12, 4, 12, 4))
    opts_frame.pack(fill=tk.X)

    sync_var = tk.BooleanVar(value=True)
    ttk.Checkbutton(
        opts_frame,
        text="Убрать совпадения из списка обхода AmneziaVPN (если были добавлены ранее) и перезапустить AmneziaVPN",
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

    ttk.Button(btn_frame, text="Удалить выбранное", command=_on_remove_selected).pack(side=tk.LEFT)
    ttk.Button(btn_frame, text="Отмена", command=_cancel).pack(side=tk.RIGHT)
    ttk.Button(btn_frame, text="Сохранить", command=_save).pack(side=tk.RIGHT, padx=(0, 6))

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
