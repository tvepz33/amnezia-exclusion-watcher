"""Генерация многоразмерной иконки assets/app_icon.ico с помощью Pillow."""

from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw


def draw_icon_image(size: int = 256) -> Image.Image:
    """Нарисовать иконку тёмного щита с бирюзово-изумрудным акцентом."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    pad = max(1, int(size * 0.06))
    # Тёмная основа (скруглённый квадрат)
    bg_rect = [pad, pad, size - pad, size - pad]
    radius = max(3, int(size * 0.22))
    draw.rounded_rectangle(bg_rect, radius=radius, fill=(18, 24, 38, 255), outline=(45, 212, 191, 255), width=max(1, int(size * 0.045)))

    # Контур щита внутри
    cx = size / 2.0
    top = size * 0.22
    mid_y = size * 0.54
    bot = size * 0.80
    left = size * 0.27
    right = size * 0.73

    shield_pts = [
        (left, top + size * 0.05),
        (cx, top),
        (right, top + size * 0.05),
        (right, mid_y),
        (cx, bot),
        (left, mid_y),
    ]
    draw.polygon(shield_pts, fill=(16, 185, 129, 235), outline=(167, 243, 208, 255))

    # Галочка внутри щита
    stroke = max(2, int(size * 0.07))
    check_pts = [
        (size * 0.38, size * 0.50),
        (size * 0.47, size * 0.60),
        (size * 0.63, size * 0.40),
    ]
    draw.line(check_pts, fill=(15, 23, 42, 255), width=stroke, joint="curve")
    return img


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    assets_dir = base_dir / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    ico_path = assets_dir / "app_icon.ico"

    img = draw_icon_image(256)
    sizes = [(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    img.save(ico_path, format="ICO", sizes=sizes)
    print(f"Generated icon: {ico_path}")


if __name__ == "__main__":
    main()
