"""로그 파일 로테이션 (2MB x 5개). 콘솔 출력이 없는 .app 실행에서도 문제를 추적할 수 있게 한다."""
from __future__ import annotations

import logging
import logging.handlers
from pathlib import Path


def setup(log_dir: Path, console: bool = True) -> Path:
    log_dir.mkdir(parents=True, exist_ok=True)
    path = log_dir / "sentinel.log"
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    for h in list(root.handlers):               # 중복 설정 방지
        if getattr(h, "_sentinel", False):
            root.removeHandler(h)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    fh = logging.handlers.RotatingFileHandler(path, maxBytes=2 * 1024 * 1024, backupCount=5, encoding="utf-8")
    fh.setFormatter(fmt); fh._sentinel = True   # type: ignore[attr-defined]
    root.addHandler(fh)
    if console:
        ch = logging.StreamHandler()
        ch.setFormatter(fmt); ch._sentinel = True  # type: ignore[attr-defined]
        root.addHandler(ch)
    return path
