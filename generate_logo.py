#!/usr/bin/env python3
"""Create the 256x256 Backup File Finder repository logo with Pillow."""

from pathlib import Path

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError:  # Keep the error message friendly on a fresh Kali install.
    Image = None  # type: ignore[assignment]
    ImageDraw = None  # type: ignore[assignment]
    ImageFont = None  # type: ignore[assignment]


SIZE: int = 256
BACKGROUND: str = "#1a1a2e"
CYAN: str = "#00d4ff"
RED: str = "#ff4444"
GREEN: str = "#00ff88"
WHITE: str = "#ffffff"


def load_font(size: int, bold: bool = False) -> object:
    """Load a common Linux font, falling back to Pillow's bitmap font."""
    if ImageFont is None:
        raise RuntimeError("Pillow is not installed")
    candidates = (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf",
    ) if bold else (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
    )
    for candidate in candidates:
        path = Path(candidate)
        if path.exists():
            return ImageFont.truetype(str(path), size)
    return ImageFont.load_default()


def centered_text(draw: object, text: str, y: int, font: object, fill: str) -> None:
    """Draw text centered on the 256px canvas."""
    # ImageDraw.Draw.textbbox exists in all Pillow versions supported by Kali.
    left, top, right, bottom = draw.textbbox((0, 0), text, font=font)  # type: ignore[attr-defined]
    x: int = (SIZE - (right - left)) // 2
    draw.text((x, y - top), text, font=font, fill=fill)  # type: ignore[attr-defined]


def draw_logo(output: Path) -> None:
    """Draw and save the logo artwork."""
    if Image is None or ImageDraw is None:
        raise RuntimeError("Pillow is required; install it with: python3 -m pip install Pillow")

    image = Image.new("RGBA", (SIZE, SIZE), BACKGROUND)
    draw = ImageDraw.Draw(image)

    # A deliberately subtle, abstract dragon silhouette provides the Kali
    # reference without competing with the foreground security symbols.
    dragon = "#242443"
    draw.polygon(
        [(8, 169), (27, 153), (45, 151), (57, 132), (76, 141), (92, 129),
         (111, 139), (130, 129), (148, 141), (171, 132), (188, 145),
         (213, 139), (244, 157), (224, 163), (244, 177), (205, 175),
         (185, 188), (155, 176), (132, 188), (104, 176), (77, 188),
         (51, 175), (20, 184)], fill=dragon)
    draw.ellipse((173, 139, 181, 147), fill=BACKGROUND)
    draw.line((25, 160, 8, 143), fill=dragon, width=7)
    draw.line((217, 153, 248, 137), fill=dragon, width=6)

    # Red file with a folded corner and the requested .bak label.
    file_box = (63, 44, 181, 178)
    draw.rounded_rectangle(file_box, radius=10, fill=RED)
    draw.polygon([(145, 44), (181, 80), (145, 80)], fill="#b9283a")
    draw.line((145, 44, 145, 80, 181, 80), fill="#ff8a8a", width=2)
    bak_font = load_font(22, bold=True)
    centered_text(draw, ".bak", 111, bak_font, BACKGROUND)

    # Green shield outline, layered above the file to communicate protection.
    shield = [(178, 66), (218, 81), (218, 125), (203, 157),
              (178, 181), (153, 157), (138, 125), (138, 81)]
    draw.line(shield + [shield[0]], fill=GREEN, width=5, joint="curve")
    draw.line((164, 123, 175, 135, 196, 105), fill=GREEN, width=5, joint="curve")

    # Cyan magnifying glass in front of the file.
    draw.ellipse((28, 63, 98, 133), outline=CYAN, width=8)
    draw.line((83, 118, 120, 161), fill=CYAN, width=10)
    draw.ellipse((51, 86, 75, 110), fill="#1d3150")

    # Bold white monogram at the base.
    bff_font = load_font(34, bold=True)
    centered_text(draw, "BFF", 201, bff_font, WHITE)
    draw.line((63, 235, 193, 235), fill=CYAN, width=2)

    image.convert("RGB").save(output, "PNG", optimize=True)


def main() -> int:
    """Generate logo.png beside this script."""
    output: Path = Path(__file__).resolve().with_name("logo.png")
    try:
        draw_logo(output)
    except RuntimeError as exc:
        print(f"Error: {exc}")
        return 1
    print(f"Saved {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
