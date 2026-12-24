"""데스크톱 앱 진입점: 내장 서버(127.0.0.1) + 네이티브 창(WKWebView). 브라우저 없이 실행."""
from __future__ import annotations

import atexit
import logging
import os
import signal
import socket
import ssl
import sys
import threading
import time
from pathlib import Path

import certifi
import uvicorn
import webview

from . import logging_setup
from .api.routes import create_app
from .background import Background
from .capture import corewlan
from .config import load_config
from .main import Engine

# 빌드한 맥의 Homebrew 인증서 경로가 없는 맥에서도 https(IP 조회·평판·Telegram)가 되도록 앱에 포함된 인증서를 쓴다
if ssl.get_default_verify_paths().cafile is None:
    os.environ["SSL_CERT_FILE"] = certifi.where()


def _free_port(preferred: int) -> int:
    for port in (preferred, 0):
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)    # 직전 종료의 TIME_WAIT 때문에 포트가 바뀌지 않게
            try:
                s.bind(("127.0.0.1", port))
                return s.getsockname()[1]
            except OSError:
                continue
    raise RuntimeError("사용 가능한 포트가 없습니다")


def _window_size() -> tuple[int, int]:
    """기본 1760x1000, 모니터가 작으면 화면의 95% 안으로 줄인다 (표/상세 패널이 잘리지 않도록 넓게)."""
    w, h = 1760, 1000
    try:
        scr = webview.screens[0]
        w, h = min(w, int(scr.width * 0.95)), min(h, int(scr.height * 0.92))
    except Exception:  # noqa: BLE001
        pass
    return max(w, 1280), max(h, 720)


def main() -> None:
    cfg = load_config()
    logging_setup.setup(Path(cfg["data_dir"]).parent / "logs", console=False)   # .app 은 콘솔이 없으므로 파일로 기록
    port = _free_port(cfg["bind_port"])
    engine = Engine(cfg)
    app = create_app(engine, lambda: engine.start())
    atexit.register(engine.stop)              # 어떤 경로로 종료돼도 tcpdump 자식 프로세스 정리
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda *_: (engine.stop(), __import__("os")._exit(0)))
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", log_config=None))
    def serve():
        try:
            server.run()
        except BaseException:  # noqa: BLE001  (조용히 죽으면 원인을 알 수 없다)
            logging.getLogger("sentinel").exception("웹 서버 시작 실패")
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    for _ in range(100):                      # 서버 기동 대기
        if server.started:
            break
        time.sleep(0.1)
    w, h = _window_size()
    hidden = "--background" in sys.argv       # 로그인 시 자동 시작: 창 없이 메뉴바에서만 동작
    window = webview.create_window("WiFi Sentinel", f"http://127.0.0.1:{port}/", width=w, height=h, min_size=(1280, 720), hidden=hidden)
    bg = Background(engine, window)
    window.events.closing += bg.on_closing    # 닫기 버튼 = 숨기기(백그라운드 유지), 종료는 메뉴바/종료 버튼/Cmd-Q
    corewlan.request_location_permission()    # SSID 표시용 위치 권한 (처음 한 번 macOS 창이 뜸). 메인 스레드에서 호출
    webview.start(bg.setup)                   # GUI 루프 시작 후 메뉴바 아이콘/알림 준비. 앱이 종료되면 반환
    bg.shutdown()
    engine.stop()
    server.should_exit = True                 # lifespan 종료 -> engine.stop() (캡처/ PCAP 프로세스 정리)
    t.join(timeout=8)


if __name__ == "__main__":
    main()
