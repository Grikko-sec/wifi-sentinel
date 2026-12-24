"""앱 아이콘 생성. assets/icon_source.png 가 있으면 그 이미지를 macOS 스타일 둥근 타일로 만들고,
없으면 기본(방패+Wi-Fi) 디자인을 그린다.  사용: python assets/make_icon.py -> assets/icon.png, assets/icon.icns"""
import shutil
import subprocess
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

S = 1024
out = Path(__file__).parent
src = out / "icon_source.png"


def from_source() -> Image.Image:
    im = Image.open(src).convert("RGB")
    w, h = im.size
    side = min(w, h)
    im = im.crop(((w - side) // 2, (h - side) // 2, (w - side) // 2 + side, (h - side) // 2 + side))
    tile = 780                                            # Apple 아이콘 템플릿: 1024 캔버스 안 824 타일
    im = im.resize((tile, tile), Image.LANCZOS)
    mask = Image.new("L", (tile, tile), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, tile - 1, tile - 1), radius=175, fill=255)
    canvas = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    shadow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    off = (S - tile) // 2
    ImageDraw.Draw(shadow).rounded_rectangle((off, off + 12, off + tile, off + tile + 12), radius=175, fill=(0, 0, 0, 90))
    canvas.alpha_composite(shadow.filter(ImageFilter.GaussianBlur(14)))
    canvas.paste(im, (off, off), mask)
    return canvas


def default_design() -> Image.Image:
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle((60, 60, S - 60, S - 60), radius=210, fill=255)
    img.paste(Image.new("RGBA", (S, S), (13, 40, 62, 255)), (0, 0), mask)
    d = ImageDraw.Draw(img)
    for r in (330, 235, 140):
        d.arc((S // 2 - r, 650 - r, S // 2 + r, 650 + r), 225, 315, fill=(46, 230, 195, 255), width=38)
    d.ellipse((S // 2 - 36, 614, S // 2 + 36, 686), fill=(46, 230, 195, 255))
    return img


img = from_source() if src.exists() else default_design()
img.save(out / "icon.png")
iconset = out / "icon.iconset"
iconset.mkdir(exist_ok=True)
for sz in (16, 32, 128, 256, 512):
    img.resize((sz, sz), Image.LANCZOS).save(iconset / f"icon_{sz}x{sz}.png")
    img.resize((sz * 2, sz * 2), Image.LANCZOS).save(iconset / f"icon_{sz}x{sz}@2x.png")
subprocess.run(["iconutil", "-c", "icns", str(iconset), "-o", str(out / "icon.icns")], check=True)
shutil.rmtree(iconset)
