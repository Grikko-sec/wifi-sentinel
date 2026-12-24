"""인터넷 속도 측정: macOS 내장 networkQuality(애플 서버 사용). 다운로드/업로드를 차례로 측정한다."""
from __future__ import annotations

import json
import subprocess
import threading
import time

BIN = "/usr/bin/networkQuality"
_lock = threading.Lock()


def parse(out: str) -> dict:
    d = json.loads(out)
    if "dl_throughput" not in d or "ul_throughput" not in d:
        raise ValueError(d.get("error_domain") or "측정 결과가 없습니다")
    return {"down_mbps": round(d["dl_throughput"] / 1e6, 1), "up_mbps": round(d["ul_throughput"] / 1e6, 1),
            "latency_ms": round(d.get("base_rtt") or 0, 1),
            "down_rpm": round(d.get("dl_responsiveness") or 0), "up_rpm": round(d.get("ul_responsiveness") or 0),
            "used_bytes": (d.get("dl_bytes_transferred") or 0) + (d.get("ul_bytes_transferred") or 0)}


def run(iface: str) -> dict:
    """{ok, ...결과} 또는 {ok: False, error}. 동시에 한 번만 실행."""
    if not _lock.acquire(blocking=False):
        return {"ok": False, "error": "이미 측정 중입니다."}
    try:
        r = subprocess.run([BIN, "-c", "-s", "-I", iface], capture_output=True, text=True, timeout=120)
        return {"ok": True, "ts": time.time(), **parse(r.stdout)}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "시간이 초과되었습니다."}
    except (OSError, ValueError) as e:
        return {"ok": False, "error": f"측정 실패: 인터넷 연결을 확인하세요. ({str(e)[:100]})"}
    finally:
        _lock.release()
