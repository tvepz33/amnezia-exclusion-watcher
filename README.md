# AmneziaVPN Exclusion Watcher

[![Windows 10/11](https://img.shields.io/badge/Windows-10%20%2F%2011-0078D6?logo=windows&logoColor=white)](https://github.com/tvepz33/amnezia-exclusion-watcher)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Build Windows EXE](https://github.com/tvepz33/amnezia-exclusion-watcher/actions/workflows/build.yml/badge.svg)](https://github.com/tvepz33/amnezia-exclusion-watcher/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981.svg)](LICENSE)
[![Latest Release](https://img.shields.io/github/v/release/tvepz33/amnezia-exclusion-watcher?label=Release&color=2DD4BF)](https://github.com/tvepz33/amnezia-exclusion-watcher/releases/latest)

**🇷🇺 Русский** | [🇬🇧 English](README.en.md)

> Portable Windows system-tray utility that automates app split tunneling exclusions in AmneziaVPN.

Лёгкая портативная утилита для Windows в виде одного `.exe` файла, которая автоматизирует раздельное туннелирование приложений в **AmneziaVPN**.

---

## Зачем нужна эта программа

В клиенте **AmneziaVPN для Windows** раздельное туннелирование по приложениям работает только в режиме исключений (*«приложения из списка работают без VPN»*). Это значит, что если вы хотите пускать через VPN только браузер и мессенджеры (например, **Chrome, Telegram, Discord**), а все игры и остальные программы — напрямую без VPN ради низкого пинга, то каждую новую или обновлённую игру приходится добавлять в исключения вручную, а удалённые — чистить.

**AmneziaVPN Exclusion Watcher** решает эту задачу полностью автоматически:

- **Отслеживает новые и обновлённые программы/игры** (по умолчанию раз в час) и перед добавлением в список обхода AmneziaVPN всегда спрашивает ваше подтверждение.
- **Умная обработка обновлений:** распознаёт переезд программ в новые версионные папки (например, `EA Desktop`) и предлагает заменить старый путь на новый.
- **Автоматическая очистка:** удаляет из списка исключений `ExceptApps` и локального кэша программы, которые вы удалили с диска (с защитой от временно отключённых дисков).
- **Единое главное окно со вкладками:** удобная главная страница (**Главная**), откуда в один клик доступны **Через VPN**, **Тест пинга**, **Настройки** и быстрые действия (закрытие `✕` сворачивает программу в трей).
- **3 темы оформления с живым переключением** (**Amnezia Dark**, **Cyber Neon**, **Windows 11 Fluent**): современный интерфейс на `customtkinter` + Windows DWM, KPI-карточки на главной, мгновенное переключение темы в шапке окна, во вкладке «Настройки» или через трей с сохранением в `config.json`.
- **Удобная вкладка «Через VPN»:** позволяет одной строкой добавить любую программу по названию (например, `spotify`, `firefox`, `opera`) или через `.exe`, чтобы она всегда работала через VPN (как Chrome, Telegram и Discord) и не попадала в обход.
- **Тест пинга серверов (2 режима):**
  - *Текущий VPN* — определяет текущий внешний IP/страну и замеряет задержку до Cloudflare, Google, Discord и Telegram с историей для сравнения локаций Amnezia Premium;
  - *Мои серверы / `.conf`* — импорт `.conf` файлов AmneziaWG (или добавление IP/домена/`vless://`) с параллельным ICMP/TCP замером и сортировкой по скорости.
- **Полная портативность:** при первом запуске сама находит `AmneziaVPN.exe`, все библиотеки Steam (через реестр и `libraryfolders.vdf`), игры Epic Games, `Program Files`, `AppData\Local\Programs` и другие стандартные каталоги.
- **Выбор языка (Русский / English):** автоматически определяет язык системы при первом запуске; язык можно мгновенно переключить в мастере первого запуска или в меню трея (**Язык / Language**).
- **Безопасность:** перед любым изменением реестра (`HKCU\Software\AmneziaVPN.ORG\AmneziaVPN\Conf\ExceptApps`) сохраняет резервную копию в `backups\except_apps_backup.json` и отфильтровывает системный шум (`unins*`, `vcredist*`, `crash*`, `updater*` и т.п.).

---

## Быстрый старт (без установки Python)

1. Перейдите в раздел **[Releases](https://github.com/tvepz33/amnezia-exclusion-watcher/releases/latest)** и скачайте **`AmneziaExclusionWatcher.exe`**.
2. Запустите файл — появится мастер первого запуска:
   - при желании оставьте включённым **автозапуск вместе с Windows**;
   - отметьте **«Найти уже установленные игры и лаунчеры»**, чтобы сразу добавить имеющиеся игры в исключения AmneziaVPN.
3. После настройки значок программы останется в системном трее (возле часов).

---

## Управление из системного трея

| Пункт меню | Действие |
| :--- | :--- |
| **Открыть главное окно** *(двойной клик)* | Открывает единое окно приложения на странице **Главная** с карточками быстрого перехода ко всем вкладкам и действиям. |
| **Приложения через VPN...** | Открывает вкладку управления программами, которые всегда работают через VPN. |
| **Тест пинга серверов...** | Открывает вкладку проверки пинга: сравнение текущего VPN и замер своих серверов / `.conf`. |
| **Настройки** | Открывает вкладку настроек (интервал проверки, автоочистка, автозапуск, язык и тема оформления). |
| **Проверить сейчас** | Немедленно сканирует папки на новые/обновлённые и удалённые программы. |
| **Найти установленные игры и лаунчеры** | Целевой поиск уже установленных игр (Steam, Epic, EA, Ubisoft, Battle.net, Riot и др.). |
| **Автозапуск с Windows** | Включает или отключает автозапуск в `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`. |
| **Язык / Language** | Переключает язык интерфейса программы на лету (`Русский` / `English`). |
| **Тема оформления** | Переключает визуальную тему на лету (`Amnezia Dark` / `Cyber Neon` / `Windows 11 Fluent`). |
| **Выход** | Корректно завершает фоновый мониторинг. |

---

## Где хранятся данные и как настроить `config.json`

- При запуске скомпилированного **`AmneziaExclusionWatcher.exe`** все рабочие файлы (`config.json`, `state.json`, `watcher.log`, `backups\`) хранятся в **`%LOCALAPPDATA%\AmneziaExclusionWatcher`**.
- При запуске из исходников (`pythonw app_entry.py`) файлы создаются рядом со скриптом.

Основные параметры `config.json`:
- `language` — язык интерфейса (`"ru"` или `"en"`, при первом запуске определяется автоматически).
- `theme` — тема оформления (`"amnezia"`, `"cyber"` или `"fluent"`, по умолчанию `"cyber"`).
- `poll_interval_seconds` — интервал фоновой проверки в секундах (по умолчанию `3600` — раз в час).
- `auto_remove_deleted` — автоматически убирать удалённые программы из исключений AmneziaVPN (`true` / `false`).
- `restart_on_auto_remove` — перезапускать ли `AmneziaVPN.exe` сразу после фоновой очистки (по умолчанию `false`, чтобы не прерывать активный VPN без предупреждения).
- `watch_dirs` — список отслеживаемых папок (генерируется автоматически при первом запуске).
- `protected_exe_names`, `protected_keywords`, `protected_path_substrings` — программы и ключевые слова, которые всегда должны работать через VPN.
- `ping_servers` — сохранённый список серверов для окна теста пинга.
- `noise_regex` — регулярное выражение для фильтрации установщиков, краш-репортеров и перераспределяемых компонентов.

Параметры командной строки:
- `--background` — тихий запуск в системном трее без мастера первого запуска (используется при автозапуске).
- `--vpn-apps` — сразу открыть окно «Приложения через VPN...».
- `--ping` — сразу открыть окно теста пинга серверов.
- `--lang ru|en` — временно переопределить язык интерфейса.
- `--theme amnezia|cyber|fluent` — временно переопределить тему оформления.
- `--scan-now` — выполнить одну ручную проверку и выйти.
- `--init-baseline` — создать снимок текущих `.exe` без диалогов и выйти.

---

## Сборка из исходников

Требуется Windows 10/11 и Python 3.12+ (с `tkinter`).

```powershell
pip install -r requirements.txt
python -m unittest test_watcher.py -v
python make_icon.py
python -m PyInstaller --noconfirm --clean --onefile --windowed --name AmneziaExclusionWatcher --icon assets\app_icon.ico --add-data "assets\app_icon.ico;assets" --hidden-import pystray._win32 --collect-all customtkinter app_entry.py
```

Готовый файл появится по пути `dist\AmneziaExclusionWatcher.exe`. Также сборка автоматически выполняется в GitHub Actions ([build.yml](.github/workflows/build.yml)).

---

## Лицензия

Проект распространяется под лицензией [MIT](LICENSE).
