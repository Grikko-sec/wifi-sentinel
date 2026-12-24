"""메뉴바 템플릿 아이콘(방패 + Wi-Fi 신호). 알파 채널만 사용하므로 라이트/다크 메뉴바에 자동으로 맞는다."""
from pathlib import Path

from PIL import Image, ImageDraw

S = 4  # 4x 슈퍼샘플링
W = 44 * S
im = Image.new("RGBA", (W, W), (0, 0, 0, 0))
d = ImageDraw.Draw(im)
cx = W // 2
shield = [(cx, 3 * S), (cx + 17 * S, 9 * S), (cx + 17 * S, 24 * S), (cx + 13 * S, 32 * S), (cx, 41 * S), (cx - 13 * S, 32 * S), (cx - 17 * S, 24 * S), (cx - 17 * S, 9 * S)]
d.polygon(shield, fill=(0, 0, 0, 255))
hole = (0, 0, 0, 0)                                    # 방패 안쪽을 투명하게 파서 Wi-Fi 모양을 만든다
oy = 29 * S
for r in (17 * S, 11 * S, 5 * S):
    d.arc((cx - r, oy - r, cx + r, oy + r), 225, 315, fill=hole, width=3 * S)
d.ellipse((cx - 2 * S, oy - 2 * S, cx + 2 * S, oy + 2 * S), fill=hole)
im.resize((44, 44), Image.LANCZOS).save(Path(__file__).parent / "menubar.png")
