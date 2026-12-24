"""Telegram 알림: 최소 등급, 조용한 시간, 중복 억제, 재시도. 토큰은 환경변수에서만 읽고 로그/DB에 남기지 않는다."""
from __future__ import annotations

import json
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime
from typing import Callable

from ..detector.scoring import level_index


def default_sender(token: str, chat_id: str, text: str) -> tuple[bool, str]:
    data = urllib.parse.urlencode({"chat_id": chat_id, "text": text, "disable_web_page_preview": "true"}).encode()
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=data)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            body = json.loads(r.read().decode())
            return bool(body.get("ok")), "ok" if body.get("ok") else str(body.get("description", "error"))
    except Exception as e:  # noqa: BLE001
        return False, type(e).__name__  # 예외 메시지에 URL(토큰)이 포함될 수 있어 타입만 기록


def in_quiet_hours(spec: str, now: datetime | None = None) -> bool:
    """'23:00-07:00' 형식. 비어 있으면 False."""
    if not spec or "-" not in spec:
        return False
    try:
        a, b = spec.split("-")
        t = (now or datetime.now()).strftime("%H:%M")
        a, b = a.strip(), b.strip()
        return (a <= t < b) if a <= b else (t >= a or t < b)
    except ValueError:
        return False


def format_message(ev: dict, dashboard_url: str) -> str:
    e = ev["evidence"]
    ts = datetime.fromtimestamp(ev["first_seen"]).strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        f"[WiFi Sentinel] {ev['severity']} · {ev['rule_id']} {ev.get('title', '')}",
        f"감지 시각: {ts}",
        f"요약: {ev['summary']}",
        f"로컬/외부: {ev.get('local_ip') or '-'} ↔ {ev.get('remote_ip') or '-'}"
        + (f":{ev['remote_port']}" if ev.get("remote_port") else ""),
        f"연관 프로세스: {ev.get('process') or '미확인'}",
        *[f"  └ {pi['name']}: {pi['path'] or '경로 미확인'} ({pi['label']})" for pi in e.get("process_info", [])[:2]],
        *([f"IP 평판: AbuseIPDB {e['reputation']['score']}% (신고 {e['reputation']['reports']}건)"] if e.get("reputation", {}).get("status") == "ok" else []),
        f"점수: {ev['score']}/100 (관측 근거: " + ", ".join(f"{s['signal']}({s['weight']:+d})" for s in e.get("scoring", [])[:4]) + ")",
        f"오탐 가능성: {e.get('false_positive_note', '-')}",
        f"권장 확인: {e.get('advice', '-')}",
        f"이벤트 ID: #{ev['id']} · {dashboard_url}/#events",
    ]
    return "\n".join(lines)


class TelegramNotifier:
    def __init__(self, storage, cfg: dict, token: str, chat_id: str,
                 sender: Callable[[str, str, str], tuple[bool, str]] = default_sender, retry_delay: float = 5.0):
        self.s, self.cfg, self.token, self.chat_id, self.sender = storage, cfg, token, chat_id, sender
        self.retry_delay = retry_delay
        self.last_sent: dict[tuple, float] = {}
        self.threads: list[threading.Thread] = []

    @property
    def enabled(self) -> bool:
        return bool(self.cfg["enabled"] and self.token and self.chat_id)

    def should_send(self, ev: dict, now: float | None = None, dt: datetime | None = None) -> tuple[bool, str]:
        if not self.enabled:
            return False, "disabled"
        if level_index(ev["severity"]) < level_index(self.cfg["min_severity"]):
            return False, "below_min_severity"
        if ev["severity"] != "긴급" and in_quiet_hours(self.cfg.get("quiet_hours", ""), dt):
            return False, "quiet_hours"
        key = (ev["rule_id"], ev.get("dedupe_key"))
        now = now if now is not None else time.time()
        if now - self.last_sent.get(key, 0) < self.cfg["dedupe_seconds"]:
            return False, "deduped"
        return True, "ok"

    def notify(self, ev: dict, dashboard_url: str = "", sync: bool = False) -> str:
        ok, why = self.should_send(ev)
        if not ok:
            return why
        self.last_sent[(ev["rule_id"], ev.get("dedupe_key"))] = time.time()
        text = format_message(ev, dashboard_url)
        if sync:
            self._send_with_retry(ev["id"], text)
        else:
            t = threading.Thread(target=self._send_with_retry, args=(ev["id"], text), daemon=True, name="telegram")
            t.start(); self.threads.append(t)
        return "queued"

    def send_text(self, text: str) -> bool:
        if not self.enabled:
            return False
        return self.sender(self.token, self.chat_id, text)[0]

    def _send_with_retry(self, event_id: int, text: str) -> None:
        retries = 0
        result = ""
        for attempt in range(self.cfg["max_retries"] + 1):
            ok, result = self.sender(self.token, self.chat_id, text)
            retries = attempt
            if ok:
                break
            time.sleep(self.retry_delay * (2 ** attempt))
        result = result.replace(self.token, "***")
        self.s.execute("INSERT INTO event_notifications(event_id,channel,sent_at,result,retry_count) VALUES(?,?,?,?,?)",
                       (event_id, "telegram", time.time(), "sent" if result == "ok" else f"failed:{result}", retries))
