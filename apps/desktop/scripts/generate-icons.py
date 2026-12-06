#!/usr/bin/env python3
"""从矢量源文件生成 Tauri v2 全平台合规图标资源（PNG / ICNS / ICO）。"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw

ROOT_DIR = Path(__file__).resolve().parent.parent
ICONS_DIR = ROOT_DIR / "src-tauri" / "icons"
ICON_SVG = ICONS_DIR / "icon.svg"
TRAY_SVG = ICONS_DIR / "tray-icon.svg"


def render_svg_to_png(svg_path: Path, out_path: Path, size: int) -> None:
    rsvg = shutil.which("rsvg-convert")
    if rsvg:
        subprocess.run(
            [
                rsvg,
                "-w",
                str(size),
                "-h",
                str(size),
                str(svg_path),
                "-o",
                str(out_path),
            ],
            check=True,
        )
        # 确保是 RGBA 模式的 PNG
        with Image.open(out_path) as img:
            rgba = img.convert("RGBA")
            rgba.save(out_path, format="PNG")
        return

    # 降级方案：当系统缺少 rsvg-convert 时使用 Pillow 绘制高分辨率矢量图
    render_fallback_png(out_path, size, is_tray=(svg_path == TRAY_SVG))


def render_fallback_png(out_path: Path, size: int, is_tray: bool) -> None:
    scale = 4
    hi = size * scale
    img = Image.new("RGBA", (hi, hi), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    if is_tray:
        shield = [
            (hi * 0.50, hi * 0.11),
            (hi * 0.81, hi * 0.23),
            (hi * 0.81, hi * 0.47),
            (hi * 0.68, hi * 0.78),
            (hi * 0.50, hi * 0.89),
            (hi * 0.32, hi * 0.78),
            (hi * 0.19, hi * 0.47),
            (hi * 0.19, hi * 0.23),
        ]
        draw.polygon(shield, outline=(0, 0, 0, 255), width=max(2, int(hi * 0.085)))
        r = hi * 0.09
        cx, cy = hi * 0.50, hi * 0.42
        draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=(0, 0, 0, 255))
        draw.polygon(
            [
                (hi * 0.45, hi * 0.49),
                (hi * 0.55, hi * 0.49),
                (hi * 0.57, hi * 0.67),
                (hi * 0.43, hi * 0.67),
            ],
            fill=(0, 0, 0, 255),
        )
    else:
        radius = int(hi * 0.22)
        draw.rounded_rectangle((0, 0, hi - 1, hi - 1), radius=radius, fill=(15, 23, 42, 255))
        shield = [
            (hi * 0.50, hi * 0.16),
            (hi * 0.765, hi * 0.258),
            (hi * 0.765, hi * 0.476),
            (hi * 0.65, hi * 0.75),
            (hi * 0.50, hi * 0.85),
            (hi * 0.35, hi * 0.75),
            (hi * 0.235, hi * 0.476),
            (hi * 0.235, hi * 0.258),
        ]
        draw.polygon(
            shield,
            fill=(30, 41, 59, 255),
            outline=(59, 130, 246, 255),
            width=max(2, int(hi * 0.035)),
        )
        r = hi * 0.082
        cx, cy = hi * 0.50, hi * 0.4375
        draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=(96, 165, 250, 255))
        draw.polygon(
            [
                (hi * 0.465, hi * 0.504),
                (hi * 0.535, hi * 0.504),
                (hi * 0.555, hi * 0.656),
                (hi * 0.445, hi * 0.656),
            ],
            fill=(96, 165, 250, 255),
        )

    resized = img.resize((size, size), Image.Resampling.LANCZOS)
    resized.save(out_path, format="PNG")


def build_icns(base_1024: Path, out_icns: Path) -> None:
    iconutil = shutil.which("iconutil")
    with Image.open(base_1024) as master:
        master_rgba = master.convert("RGBA")
        if iconutil:
            with tempfile.TemporaryDirectory() as tmp:
                iconset_dir = Path(tmp) / "ZeroVault.iconset"
                iconset_dir.mkdir(parents=True, exist_ok=True)
                entries = [
                    ("icon_16x16.png", 16),
                    ("icon_16x16@2x.png", 32),
                    ("icon_32x32.png", 32),
                    ("icon_32x32@2x.png", 64),
                    ("icon_128x128.png", 128),
                    ("icon_128x128@2x.png", 256),
                    ("icon_256x256.png", 256),
                    ("icon_256x256@2x.png", 512),
                    ("icon_512x512.png", 512),
                    ("icon_512x512@2x.png", 1024),
                ]
                for filename, dim in entries:
                    resized = master_rgba.resize((dim, dim), Image.Resampling.LANCZOS)
                    resized.save(iconset_dir / filename, format="PNG")
                subprocess.run(
                    [iconutil, "-c", "icns", str(iconset_dir), "-o", str(out_icns)],
                    check=True,
                )
        else:
            master_rgba.save(out_icns, format="ICNS")


def build_ico(base_1024: Path, out_ico: Path) -> None:
    with Image.open(base_1024) as master:
        master_rgba = master.convert("RGBA")
        sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
        master_rgba.save(out_ico, format="ICO", sizes=sizes)


def main() -> None:
    ICONS_DIR.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        master_1024 = Path(tmp) / "master_1024.png"
        render_svg_to_png(ICON_SVG, master_1024, 1024)

        png_targets = {
            "32x32.png": 32,
            "128x128.png": 128,
            "128x128@2x.png": 256,
            "icon.png": 512,
        }
        with Image.open(master_1024) as master:
            master_rgba = master.convert("RGBA")
            for filename, dim in png_targets.items():
                resized = master_rgba.resize((dim, dim), Image.Resampling.LANCZOS)
                resized.save(ICONS_DIR / filename, format="PNG")

        build_icns(master_1024, ICONS_DIR / "icon.icns")
        build_ico(master_1024, ICONS_DIR / "icon.ico")

    render_svg_to_png(TRAY_SVG, ICONS_DIR / "tray-icon.png", 44)
    print("Generated icons in:", ICONS_DIR)


if __name__ == "__main__":
    main()
