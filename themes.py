"""Определения визуальных тем для AmneziaVPN Exclusion Watcher."""

from __future__ import annotations

from dataclasses import dataclass

SUPPORTED_THEMES = ("amnezia", "cyber", "fluent")
DEFAULT_THEME = "cyber"

THEME_DISPLAY_NAMES: dict[str, str] = {
    "amnezia": "Amnezia Dark",
    "cyber": "Cyber Neon",
    "fluent": "Windows 11 Fluent",
}

DISPLAY_NAME_TO_THEME: dict[str, str] = {
    name.lower(): key for key, name in THEME_DISPLAY_NAMES.items()
}


@dataclass(frozen=True)
class ThemePalette:
    """Набор цветов и системных параметров окна для одной темы."""

    key: str
    name: str
    appearance_mode: str  # "dark" | "light"
    dwm_dark: bool
    dwm_caption_bgr: int

    # Поверхности и границы
    win_bg: str
    nav_bg: str
    card_bg: str
    card_hover: str
    input_bg: str
    row_bg: str
    row_sel: str
    border: str

    # Текст
    text_primary: str
    text_muted: str

    # Акценты и кнопки
    accent: str
    accent_hover: str
    accent_text: str
    secondary: str
    secondary_hover: str
    secondary_text: str
    success: str
    success_hover: str
    danger: str
    danger_hover: str

    # Семантические цвета и бейджи
    ping_good: str
    ping_med: str
    ping_bad: str
    badge_primary_bg: str
    badge_primary_fg: str
    badge_secondary_bg: str
    badge_secondary_fg: str

    # Полосы KPI и 3 карточки быстрого старта
    kpi_stripes: tuple[str, str, str]
    card_accents: tuple[str, str, str]


THEMES: dict[str, ThemePalette] = {
    "amnezia": ThemePalette(
        key="amnezia",
        name="Amnezia Dark",
        appearance_mode="dark",
        dwm_dark=True,
        dwm_caption_bgr=0x0018110E,  # #0E1118
        win_bg="#0E1118",
        nav_bg="#141923",
        card_bg="#181E2B",
        card_hover="#1F2738",
        input_bg="#101520",
        row_bg="#131926",
        row_sel="#24314A",
        border="#273248",
        text_primary="#F1F5F9",
        text_muted="#94A3B8",
        accent="#FBBF24",
        accent_hover="#D97706",
        accent_text="#0B0F17",
        secondary="#38BDF8",
        secondary_hover="#0284C7",
        secondary_text="#08121E",
        success="#34D399",
        success_hover="#059669",
        danger="#F87171",
        danger_hover="#DC2626",
        ping_good="#34D399",
        ping_med="#FBBF24",
        ping_bad="#F87171",
        badge_primary_bg="#2E2614",
        badge_primary_fg="#FBBF24",
        badge_secondary_bg="#132A3A",
        badge_secondary_fg="#38BDF8",
        kpi_stripes=("#FBBF24", "#38BDF8", "#34D399"),
        card_accents=("#FBBF24", "#38BDF8", "#34D399"),
    ),
    "cyber": ThemePalette(
        key="cyber",
        name="Cyber Neon",
        appearance_mode="dark",
        dwm_dark=True,
        dwm_caption_bgr=0x00140A07,  # #070A14
        win_bg="#070A14",
        nav_bg="#0C1120",
        card_bg="#11182B",
        card_hover="#18223C",
        input_bg="#090D1A",
        row_bg="#0E1426",
        row_sel="#1E2949",
        border="#243258",
        text_primary="#F3F7FF",
        text_muted="#8A99BE",
        accent="#00E5FF",
        accent_hover="#00B8D4",
        accent_text="#04101B",
        secondary="#A855F7",
        secondary_hover="#9333EA",
        secondary_text="#FFFFFF",
        success="#10B981",
        success_hover="#059669",
        danger="#EF4444",
        danger_hover="#DC2626",
        ping_good="#10B981",
        ping_med="#F59E0B",
        ping_bad="#EF4444",
        badge_primary_bg="#082E3D",
        badge_primary_fg="#00E5FF",
        badge_secondary_bg="#2A1746",
        badge_secondary_fg="#C084FC",
        kpi_stripes=("#00E5FF", "#A855F7", "#10B981"),
        card_accents=("#00E5FF", "#A855F7", "#10B981"),
    ),
    "fluent": ThemePalette(
        key="fluent",
        name="Windows 11 Fluent",
        appearance_mode="light",
        dwm_dark=False,
        dwm_caption_bgr=0x00F6EFEA,  # #EAEFF6 (BGR)
        win_bg="#EFF3F8",
        nav_bg="#E5EBF3",
        card_bg="#FFFFFF",
        card_hover="#F8FAFC",
        input_bg="#F3F6FA",
        row_bg="#F8FAFC",
        row_sel="#DCE8F8",
        border="#D0DAE6",
        text_primary="#0F172A",
        text_muted="#526075",
        accent="#0067C0",
        accent_hover="#0055A0",
        accent_text="#FFFFFF",
        secondary="#0EA5E9",
        secondary_hover="#0284C7",
        secondary_text="#FFFFFF",
        success="#107C10",
        success_hover="#0B610B",
        danger="#C42B1C",
        danger_hover="#A42316",
        ping_good="#107C10",
        ping_med="#B45309",
        ping_bad="#C42B1C",
        badge_primary_bg="#E0EEFA",
        badge_primary_fg="#0067C0",
        badge_secondary_bg="#E3F2FD",
        badge_secondary_fg="#0284C7",
        kpi_stripes=("#0067C0", "#0EA5E9", "#107C10"),
        card_accents=("#0067C0", "#0EA5E9", "#107C10"),
    ),
}


def normalize_theme(theme: str | None) -> str:
    """Нормализовать ключ или отображаемое имя темы к одному из SUPPORTED_THEMES."""
    if not isinstance(theme, str):
        return DEFAULT_THEME
    cleaned = theme.strip().lower()
    if cleaned in THEMES:
        return cleaned
    if cleaned in DISPLAY_NAME_TO_THEME:
        return DISPLAY_NAME_TO_THEME[cleaned]
    return DEFAULT_THEME


def get_theme(theme: str | None) -> ThemePalette:
    """Вернуть объект ThemePalette по ключу или имени темы."""
    return THEMES[normalize_theme(theme)]
