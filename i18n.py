"""Локализация интерфейса AmneziaVPN Exclusion Watcher (русский и английский)."""

from __future__ import annotations

import ctypes
import locale

SUPPORTED_LANGUAGES = ("ru", "en")


def detect_system_language() -> str:
    """Определить язык интерфейса Windows ('ru' или 'en')."""
    try:
        lang_id = ctypes.windll.kernel32.GetUserDefaultUILanguage()
        if (lang_id & 0x3FF) == 0x19:  # LANG_RUSSIAN
            return "ru"
        if lang_id:
            return "en"
    except Exception:
        pass

    try:
        loc, _ = locale.getlocale()
        if loc and (loc.lower().startswith("ru") or "russian" in loc.lower()):
            return "ru"
    except Exception:
        pass

    return "en"


def normalize_lang(lang: str | None) -> str:
    """Нормализовать код языка в 'ru' или 'en' с автоопределением по умолчанию."""
    if isinstance(lang, str):
        cleaned = lang.strip().lower()
        if cleaned in SUPPORTED_LANGUAGES:
            return cleaned
    return detect_system_language()


TRANSLATIONS: dict[str, dict[str, str]] = {
    "ru": {
        # Системный трей
        "tray_tooltip": "AmneziaVPN Exclusion Watcher",
        "tray_vpn_apps": "Приложения через VPN...",
        "tray_scan_now": "Проверить сейчас",
        "tray_scan_initial": "Найти установленные игры и лаунчеры",
        "tray_autostart": "Автозапуск с Windows",
        "tray_language": "Язык / Language",
        "tray_open_config": "Открыть настройки (config.json)",
        "tray_open_folder": "Открыть папку с логами",
        "tray_exit": "Выход",
        # Мастер первого запуска
        "first_run_title": "AmneziaVPN Exclusion Watcher — первый запуск",
        "first_run_lang_label": "Язык / Language:",
        "first_run_desc": (
            "Программа работает в системном трее (возле часов), проверяет новые и обновлённые "
            "приложения раз в час и автоматически убирает удалённые программы из исключений AmneziaVPN.\n\n"
            "Google Chrome, Telegram и Discord всегда остаются за VPN. "
            "Добавить другие приложения (по названию или .exe) можно через меню трея «Приложения через VPN...»."
        ),
        "first_run_autostart": "Включить автозапуск вместе с Windows",
        "first_run_initial_scan": "Найти уже установленные игры и лаунчеры и предложить добавить их сейчас",
        "first_run_start_btn": "Начать работу",
        # Окно подтверждения кандидатов
        "confirm_title": "AmneziaVPN — обнаружены новые/обновлённые приложения",
        "confirm_header": (
            "Найдено приложений: {count}. "
            "Отметьте, какие из них нужно добавить в исключения AmneziaVPN (работа напрямую, без VPN):"
        ),
        "tag_updated": "[Обновлено]",
        "tag_new": "[Новое]",
        "detail_path": "   Путь: {path}",
        "detail_replaces": "\n   Заменит старый путь: {old_path}",
        "confirm_restart_cb": "Перезапустить AmneziaVPN для применения изменений",
        "btn_select_all": "Выбрать все",
        "btn_deselect_all": "Снять все",
        "btn_add_selected": "Добавить выбранные",
        "btn_ignore_all": "Больше не спрашивать",
        "btn_defer": "Отложить",
        # Окно управления VPN-приложениями
        "vpn_apps_title": "AmneziaVPN — приложения, работающие через VPN",
        "vpn_apps_header": (
            "Эти программы всегда работают ЧЕРЕЗ VPN (как Chrome, Telegram и Discord) "
            "и никогда не добавляются в список обхода AmneziaVPN."
        ),
        "vpn_apps_hint": (
            "Можно ввести название программы (например: spotify, firefox, opera) "
            "или файл .exe (например: firefox.exe)"
        ),
        "btn_add": "Добавить",
        "btn_browse_exe": "Выбрать .exe...",
        "browse_exe_title": "Выберите исполняемый файл (.exe)",
        "browse_filter_exe": "Исполняемые файлы",
        "browse_filter_all": "Все файлы",
        "badge_exe": "[файл .exe]",
        "badge_keyword": "[название программы]",
        "warn_invalid_title": "Некорректный ввод",
        "warn_invalid_msg": "Введите название программы (минимум 2 символа) или выберите .exe файл.",
        "info_duplicate_title": "Уже в списке",
        "info_duplicate_msg": "«{item}» уже добавлено в список приложений через VPN.",
        "vpn_apps_sync_cb": (
            "Убрать совпадения из списка обхода AmneziaVPN (если были добавлены ранее) "
            "и перезапустить AmneziaVPN"
        ),
        "btn_remove_selected": "Удалить выбранное",
        "btn_save": "Сохранить",
        "btn_cancel": "Отмена",
        # Уведомления
        "app_title": "AmneziaVPN Watcher",
        "already_running_msg": "Программа уже запущена — значок находится в системном трее возле часов.",
        "scan_none_msg": "Новых, обновлённых или удалённых приложений не найдено.",
        "scan_cleaned_only_msg": (
            "Автоматически удалено несуществующих программ из исключений: {removed}\n"
            "Новых или обновлённых приложений не найдено."
        ),
        "applied_summary_msg": (
            "Добавлено приложений в исключения: {added}\n"
            "Удалено устаревших путей: {removed}\n"
            "Всего в списке: {total}"
        ),
        "initial_scan_empty_msg": "Все обнаруженные игры и лаунчеры уже добавлены в исключения AmneziaVPN.",
        "vpn_apps_saved_msg": "Список приложений через VPN сохранён.",
        "vpn_apps_saved_synced_msg": (
            "Список сохранён.\n"
            "Убрано из обхода AmneziaVPN: {removed} (теперь идут через VPN).\n"
            "Всего в списке обхода: {total}."
        ),
    },
    "en": {
        # System Tray
        "tray_tooltip": "AmneziaVPN Exclusion Watcher",
        "tray_vpn_apps": "Apps via VPN...",
        "tray_scan_now": "Check Now",
        "tray_scan_initial": "Find Installed Games & Launchers",
        "tray_autostart": "Start with Windows",
        "tray_language": "Язык / Language",
        "tray_open_config": "Open Settings (config.json)",
        "tray_open_folder": "Open Logs Folder",
        "tray_exit": "Exit",
        # First-run Wizard
        "first_run_title": "AmneziaVPN Exclusion Watcher — First Run",
        "first_run_lang_label": "Язык / Language:",
        "first_run_desc": (
            "This utility runs in the system tray (near the clock), checks for newly installed and updated "
            "apps once an hour, and automatically removes uninstalled programs from AmneziaVPN exclusions.\n\n"
            "Google Chrome, Telegram, and Discord always stay routed through VPN. "
            "You can add more apps (by name or .exe) anytime via «Apps via VPN...» in the tray menu."
        ),
        "first_run_autostart": "Start automatically with Windows",
        "first_run_initial_scan": "Find already installed games & launchers and offer to add them now",
        "first_run_start_btn": "Start",
        # Candidate Confirmation Dialog
        "confirm_title": "AmneziaVPN — New or Updated Apps Detected",
        "confirm_header": (
            "Found {count} app(s). "
            "Select which ones should be added to AmneziaVPN bypass exclusions (direct connection without VPN):"
        ),
        "tag_updated": "[Updated]",
        "tag_new": "[New]",
        "detail_path": "   Path: {path}",
        "detail_replaces": "\n   Replaces old path: {old_path}",
        "confirm_restart_cb": "Restart AmneziaVPN to apply changes",
        "btn_select_all": "Select All",
        "btn_deselect_all": "Deselect All",
        "btn_add_selected": "Add Selected",
        "btn_ignore_all": "Don't Ask Again",
        "btn_defer": "Later",
        # VPN Apps Manager Dialog
        "vpn_apps_title": "AmneziaVPN — Apps Routed Through VPN",
        "vpn_apps_header": (
            "These apps always route THROUGH VPN (like Chrome, Telegram, and Discord) "
            "and are never added to AmneziaVPN's direct bypass list."
        ),
        "vpn_apps_hint": (
            "Enter an app name (e.g. spotify, firefox, opera) "
            "or an .exe filename (e.g. firefox.exe)"
        ),
        "btn_add": "Add",
        "btn_browse_exe": "Browse .exe...",
        "browse_exe_title": "Select Executable File (.exe)",
        "browse_filter_exe": "Executable files",
        "browse_filter_all": "All files",
        "badge_exe": "[.exe file]",
        "badge_keyword": "[app name]",
        "warn_invalid_title": "Invalid Input",
        "warn_invalid_msg": "Enter an app name (at least 2 characters) or select an .exe file.",
        "info_duplicate_title": "Already in List",
        "info_duplicate_msg": "«{item}» is already in the VPN apps list.",
        "vpn_apps_sync_cb": (
            "Remove matches from AmneziaVPN bypass list (if previously added) "
            "and restart AmneziaVPN"
        ),
        "btn_remove_selected": "Remove Selected",
        "btn_save": "Save",
        "btn_cancel": "Cancel",
        # Notifications
        "app_title": "AmneziaVPN Watcher",
        "already_running_msg": "Already running — look for the icon in your system tray near the clock.",
        "scan_none_msg": "No new, updated, or uninstalled apps found.",
        "scan_cleaned_only_msg": (
            "Automatically removed non-existent apps from exclusions: {removed}\n"
            "No new or updated apps found."
        ),
        "applied_summary_msg": (
            "Added to exclusions: {added}\n"
            "Removed outdated paths: {removed}\n"
            "Total in list: {total}"
        ),
        "initial_scan_empty_msg": "All detected games and launchers are already in AmneziaVPN exclusions.",
        "vpn_apps_saved_msg": "VPN apps list saved.",
        "vpn_apps_saved_synced_msg": (
            "List saved.\n"
            "Removed from AmneziaVPN bypass: {removed} (now routed through VPN).\n"
            "Total in bypass list: {total}."
        ),
    },
}


def t(key: str, lang: str = "ru", **kwargs: object) -> str:
    """Получить переведённую строку с подстановкой параметров."""
    norm = normalize_lang(lang)
    template = TRANSLATIONS[norm][key]
    if kwargs:
        return template.format(**kwargs)
    return template
