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
        "tray_open_main": "Открыть главное окно",
        "tray_vpn_apps": "Приложения через VPN...",
        "tray_ping_test": "Тест пинга серверов...",
        "tray_settings": "Настройки",
        "tray_scan_now": "Проверить сейчас",
        "tray_scan_initial": "Найти установленные игры и лаунчеры",
        "tray_autostart": "Автозапуск с Windows",
        "tray_language": "Язык / Language",
        "tray_theme": "Тема оформления",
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
        # Тест пинга серверов
        "ping_title": "AmneziaVPN — тест пинга серверов",
        "ping_tab_current": "Текущий VPN",
        "ping_tab_servers": "Мои серверы / .conf",
        "ping_current_desc": (
            "Подключитесь к локации в AmneziaVPN и нажмите «Проверить текущий VPN». "
            "Переключите страну и нажмите снова — таблица сохранит результаты для сравнения пинга."
        ),
        "ping_btn_test_current": "Проверить текущий VPN",
        "ping_btn_clear_history": "Очистить историю",
        "ping_status_idle": "Готово к проверке.",
        "ping_status_testing_current": "Измеряю задержку и определяю локацию...",
        "ping_status_testing_servers": "Проверяю серверы ({count})...",
        "ping_status_done": "Проверка завершена.",
        "ping_col_time": "Время",
        "ping_col_location": "Страна / Город",
        "ping_col_ip": "IP",
        "ping_col_avg": "Средний",
        "ping_col_server": "Сервер",
        "ping_col_address": "Адрес",
        "ping_col_ping": "Пинг",
        "ping_col_min": "Мин",
        "ping_col_loss": "Потери",
        "ping_col_method": "Метод",
        "ping_unreachable": "Недоступен",
        "ping_servers_desc": (
            "Добавьте IP/домен, ссылку vless:// или импортируйте .conf файлы AmneziaWG "
            "(из раздела «Файлы конфигурации» в Amnezia Premium) для параллельного замера до серверов."
        ),
        "ping_lbl_name": "Название:",
        "ping_lbl_addr": "Адрес / vless://:",
        "ping_addr_hint": "Пример: Germany + 1.2.3.4:51820 или вставьте vless://...",
        "ping_btn_add_server": "Добавить",
        "ping_btn_import_conf": "Импорт .conf...",
        "ping_btn_import_dir": "Импорт папки...",
        "ping_btn_remove_server": "Удалить выбранное",
        "ping_btn_test_all": "Проверить все",
        "ping_browse_conf_title": "Выберите .conf файлы AmneziaWG / WireGuard",
        "ping_browse_dir_title": "Выберите папку с .conf файлами",
        "ping_filter_conf": "Файлы конфигурации",
        "ping_warn_bad_server_title": "Некорректный адрес",
        "ping_warn_bad_server_msg": "Укажите корректный IP, IP:порт, домен или ссылку vless://.",
        "ping_info_imported_title": "Импорт завершён",
        "ping_info_imported_msg": "Добавлено серверов: {added}.",
        "ping_info_no_conf_msg": "Новых .conf серверов не найдено.",
        "ping_no_servers_msg": "Сначала добавьте хотя бы один сервер или импортируйте .conf.",
        "ping_btn_close": "Закрыть",
        # Главное окно и вкладки
        "main_title": "AmneziaVPN Exclusion Watcher",
        "main_subtitle_stats": "В обходе: {bypass}  •  Через VPN: {vpn}  •  Серверов: {servers}",
        "kpi_bypass": "В обходе (без VPN)",
        "kpi_vpn": "Через VPN",
        "kpi_servers": "Серверов пинга",
        "btn_open_card": "Открыть →",
        "btn_scan_card": "Запустить",
        "tab_home": "Главная",
        "tab_vpn_apps": "Через VPN",
        "tab_ping": "Тест пинга",
        "tab_settings": "Настройки",
        # Главная страница
        "home_welcome": (
            "Помощник автоматизирует раздельное туннелирование в AmneziaVPN на Windows: "
            "новые и обновлённые игры предлагает добавить в обход без VPN, удалённые очищает сам, "
            "а выбранные программы (Chrome, Telegram, Discord и др.) всегда оставляет за VPN."
        ),
        "home_status_group": "Состояние",
        "home_actions_group": "Быстрые переходы и действия",
        "home_status_line": "Проверка: каждые {minutes} мин.  •  Автоочистка: {cleanup}",
        "state_on": "вкл",
        "state_off": "выкл",
        "home_go_vpn_apps": "Приложения через VPN",
        "home_go_vpn_apps_desc": "Добавить или убрать программы, которые всегда идут через VPN.",
        "home_go_ping": "Тест пинга серверов",
        "home_go_ping_desc": "Проверить текущий VPN или пропинговать свои серверы / .conf.",
        "home_go_settings": "Настройки",
        "home_go_settings_desc": "Интервал проверки, автоочистка, автозапуск, тема и язык.",
        "home_btn_scan_now": "Проверить новые/удалённые сейчас",
        "home_btn_scan_now_desc": "Запустить внеочередное сканирование программ и очистку.",
        "home_btn_scan_games": "Найти установленные игры",
        "home_btn_scan_games_desc": "Поиск игр и лаунчеров (Steam, Epic, EA, Ubisoft и др.).",
        "home_btn_open_folder": "Открыть папку с логами",
        "home_btn_open_folder_desc": "Показать config.json, state.json, логи и резервные копии.",
        "home_hide_hint": "При закрытии окна (✕) программа продолжает работать в трее.",
        # Вкладка настроек
        "settings_header": "Основные параметры фонового мониторинга и поведения утилиты:",
        "settings_autostart_cb": "Запускать автоматически вместе с Windows",
        "settings_interval_lbl": "Интервал фоновой проверки:",
        "settings_interval_unit": "минут",
        "settings_auto_remove_cb": "Автоматически удалять несуществующие программы из обхода AmneziaVPN",
        "settings_restart_auto_remove_cb": "Перезапускать AmneziaVPN сразу после автоматической очистки (может прервать активный VPN)",
        "settings_lang_lbl": "Язык интерфейса:",
        "settings_theme_lbl": "Тема оформления:",
        "header_theme_lbl": "Тема:",
        "settings_btn_save": "Сохранить настройки",
        "settings_saved_msg": "Настройки сохранены.",
        "settings_btn_open_config": "Открыть config.json",
        "settings_btn_open_folder": "Открыть папку с логами",
        "settings_btn_quit_app": "Выйти из программы",
    },
    "en": {
        # System Tray
        "tray_tooltip": "AmneziaVPN Exclusion Watcher",
        "tray_open_main": "Open Main Window",
        "tray_vpn_apps": "Apps via VPN...",
        "tray_ping_test": "Server Ping Test...",
        "tray_settings": "Settings",
        "tray_scan_now": "Check Now",
        "tray_scan_initial": "Find Installed Games & Launchers",
        "tray_autostart": "Start with Windows",
        "tray_language": "Язык / Language",
        "tray_theme": "Theme",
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
        # Server Ping Test
        "ping_title": "AmneziaVPN — Server Ping Test",
        "ping_tab_current": "Current VPN",
        "ping_tab_servers": "My Servers / .conf",
        "ping_current_desc": (
            "Connect to a location in AmneziaVPN and click «Test Current VPN». "
            "Switch countries and test again — the table keeps history so you can compare latency."
        ),
        "ping_btn_test_current": "Test Current VPN",
        "ping_btn_clear_history": "Clear History",
        "ping_status_idle": "Ready.",
        "ping_status_testing_current": "Measuring latency and detecting location...",
        "ping_status_testing_servers": "Pinging {count} server(s)...",
        "ping_status_done": "Completed.",
        "ping_col_time": "Time",
        "ping_col_location": "Country / City",
        "ping_col_ip": "IP",
        "ping_col_avg": "Avg",
        "ping_col_server": "Server",
        "ping_col_address": "Address",
        "ping_col_ping": "Ping",
        "ping_col_min": "Min",
        "ping_col_loss": "Loss",
        "ping_col_method": "Method",
        "ping_unreachable": "Unreachable",
        "ping_servers_desc": (
            "Add an IP/domain, vless:// link, or import AmneziaWG .conf files "
            "(from Amnezia Premium «Configuration files») to ping servers in parallel."
        ),
        "ping_lbl_name": "Name:",
        "ping_lbl_addr": "Address / vless://:",
        "ping_addr_hint": "Example: Germany + 1.2.3.4:51820 or paste vless://...",
        "ping_btn_add_server": "Add",
        "ping_btn_import_conf": "Import .conf...",
        "ping_btn_import_dir": "Import Folder...",
        "ping_btn_remove_server": "Remove Selected",
        "ping_btn_test_all": "Ping All Servers",
        "ping_browse_conf_title": "Select AmneziaWG / WireGuard .conf files",
        "ping_browse_dir_title": "Select folder with .conf files",
        "ping_filter_conf": "Configuration files",
        "ping_warn_bad_server_title": "Invalid Address",
        "ping_warn_bad_server_msg": "Enter a valid IP, IP:port, domain, or vless:// link.",
        "ping_info_imported_title": "Import Complete",
        "ping_info_imported_msg": "Imported servers: {added}.",
        "ping_info_no_conf_msg": "No new .conf servers found.",
        "ping_no_servers_msg": "Add at least one server or import .conf files first.",
        "ping_btn_close": "Close",
        # Main Window & Tabs
        "main_title": "AmneziaVPN Exclusion Watcher",
        "main_subtitle_stats": "Bypassed: {bypass}  •  Via VPN: {vpn}  •  Servers: {servers}",
        "kpi_bypass": "Bypassed (Direct)",
        "kpi_vpn": "Via VPN",
        "kpi_servers": "Ping Servers",
        "btn_open_card": "Open →",
        "btn_scan_card": "Run",
        "tab_home": "Home",
        "tab_vpn_apps": "Apps via VPN",
        "tab_ping": "Ping Test",
        "tab_settings": "Settings",
        # Home Page
        "home_welcome": (
            "Automates app split tunneling in AmneziaVPN on Windows: prompts to bypass newly installed "
            "or updated games, cleans up uninstalled apps automatically, and keeps selected apps "
            "(Chrome, Telegram, Discord, etc.) routed through VPN."
        ),
        "home_status_group": "Status",
        "home_actions_group": "Quick Navigation & Actions",
        "home_status_line": "Check interval: every {minutes} min  •  Auto-clean: {cleanup}",
        "state_on": "ON",
        "state_off": "OFF",
        "home_go_vpn_apps": "Apps via VPN",
        "home_go_vpn_apps_desc": "Add or remove apps that always stay routed through VPN.",
        "home_go_ping": "Server Ping Test",
        "home_go_ping_desc": "Test your active VPN or ping custom servers / .conf files.",
        "home_go_settings": "Settings",
        "home_go_settings_desc": "Polling interval, auto-cleanup, startup, theme, and language.",
        "home_btn_scan_now": "Check Now",
        "home_btn_scan_now_desc": "Run an immediate scan for new, updated, or deleted apps.",
        "home_btn_scan_games": "Find Installed Games",
        "home_btn_scan_games_desc": "Scan Steam, Epic, EA, Ubisoft, Battle.net, Riot, etc.",
        "home_btn_open_folder": "Open Logs Folder",
        "home_btn_open_folder_desc": "Show config.json, state.json, logs, and backups.",
        "home_hide_hint": "Closing this window (✕) keeps the watcher running in the system tray.",
        # Settings Tab
        "settings_header": "Background monitoring and application behavior settings:",
        "settings_autostart_cb": "Start automatically with Windows",
        "settings_interval_lbl": "Background check interval:",
        "settings_interval_unit": "minutes",
        "settings_auto_remove_cb": "Automatically remove deleted apps from AmneziaVPN bypass list",
        "settings_restart_auto_remove_cb": "Restart AmneziaVPN right after automatic cleanup (may interrupt active VPN)",
        "settings_lang_lbl": "Interface language:",
        "settings_theme_lbl": "Visual theme:",
        "header_theme_lbl": "Theme:",
        "settings_btn_save": "Save Settings",
        "settings_saved_msg": "Settings saved.",
        "settings_btn_open_config": "Open config.json",
        "settings_btn_open_folder": "Open Logs Folder",
        "settings_btn_quit_app": "Exit Application",
    },
}


def t(key: str, lang: str = "ru", **kwargs: object) -> str:
    """Получить переведённую строку с подстановкой параметров."""
    norm = normalize_lang(lang)
    template = TRANSLATIONS[norm][key]
    if kwargs:
        return template.format(**kwargs)
    return template
