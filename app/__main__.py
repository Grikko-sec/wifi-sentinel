"""실행: python -m app [--demo] [--replay FILE.pcap] [--no-capture] [--config PATH]"""
from __future__ import annotations

import argparse
import threading
import time
from pathlib import Path

import uvicorn

from . import logging_setup, sample
from .api.routes import create_app
from .capture import interfaces
from .config import load_config
from .main import Engine


def _demo_feeder(engine: Engine) -> None:
    """합성 샘플을 1배속에 가깝게 주입 (실제 캡처 없이 UI/탐지 확인)."""
    engine.local_ips = {sample.LOCAL}
    t0 = time.time() - 600
    for p in sample.normal_traffic(t0, 300) + sample.full_demo(t0 + 300):
        p.ts += 0
        engine.handle_packet(p)
    engine.tick(t0 + 5000)
    engine.flush(t0 + 5000)
    # 이후에도 가벼운 정상 트래픽을 계속 흘려 그래프가 움직이게 함
    while True:
        for p in sample.normal_traffic(time.time(), 5):
            engine.handle_packet(p)
        time.sleep(5)


def main() -> None:
    ap = argparse.ArgumentParser(prog="wifi-sentinel")
    ap.add_argument("--config")
    ap.add_argument("--demo", action="store_true", help="합성 샘플 트래픽으로 UI/탐지 시연 (별도 DB 사용)")
    ap.add_argument("--replay", metavar="PCAP", help="PCAP 파일을 재생하여 분석")
    ap.add_argument("--no-capture", action="store_true")
    ap.add_argument("--preflight", action="store_true", help="캡처 가능 여부만 점검하고 종료")
    a = ap.parse_args()
    cfg = load_config(a.config)
    logging_setup.setup(Path(cfg["data_dir"]).parent / "logs")
    if a.preflight:
        for c in interfaces.preflight(cfg):
            print(("OK  " if c["ok"] else "FAIL"), c["name"], "-", c["detail"])
        return
    if a.demo:
        cfg["data_dir"] = cfg["data_dir"] + "/demo"
    engine = Engine(cfg, replay=bool(a.replay or a.demo), learning_hours=0 if (a.demo or a.replay) else None)

    def start():
        if a.demo:
            engine.start(with_capture=False)
            threading.Thread(target=_demo_feeder, args=(engine,), daemon=True).start()
        else:
            engine.start(with_capture=not a.no_capture, pcap_file=a.replay)

    app = create_app(engine, start)
    print(f"대시보드: http://{cfg['bind_host']}:{cfg['bind_port']}")
    uvicorn.run(app, host=cfg["bind_host"], port=cfg["bind_port"], log_level="warning", log_config=None)


if __name__ == "__main__":
    main()
