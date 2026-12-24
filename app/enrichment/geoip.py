"""IP 위치/ASN 조회 (ipwho.is, HTTPS·키 불필요). 캐시 + 호출 제한 + 실패 시 '조회 불가'.
주의: 국가는 대략적 추정이며 위험 판단 근거가 아니다. 조회하면 해당 IP 가 외부 서비스에 전송된다."""
from __future__ import annotations

import json
import socket
import threading
import time
import urllib.request
from typing import Callable

from ..analyzer.protocol import is_private

TTL_OK = 7 * 86400
TTL_FAIL = 300
FIELDS = "success,ip,type,country,country_code,region,city,flag.emoji,connection.asn,connection.org,connection.isp,message"


def http_fetch(ip: str) -> dict:
    req = urllib.request.Request(f"https://ipwho.is/{ip}?fields={FIELDS}", headers={"User-Agent": "wifi-sentinel"})
    with urllib.request.urlopen(req, timeout=8) as r:
        return json.loads(r.read().decode())


def reverse_dns(ip: str) -> str:
    try:
        socket.setdefaulttimeout(2)
        return socket.gethostbyaddr(ip)[0]
    except (OSError, socket.herror):
        return ""


class GeoIP:
    def __init__(self, storage, fetch: Callable[[str], dict] = http_fetch, per_minute: int = 30, enabled: bool = True):
        self.s, self.fetch, self.per_minute, self.enabled = storage, fetch, per_minute, enabled
        self.stamps: list[float] = []
        self.lock = threading.Lock()
        storage.execute("CREATE TABLE IF NOT EXISTS ip_info(ip TEXT PRIMARY KEY, data TEXT, ok INTEGER, fetched_at REAL)")

    def cached(self, ip: str) -> dict | None:
        r = self.s.one("SELECT data, ok, fetched_at FROM ip_info WHERE ip=?", (ip,))
        if r and time.time() - r["fetched_at"] < (TTL_OK if r["ok"] else TTL_FAIL):
            return json.loads(r["data"])
        return None

    def _allow(self) -> bool:
        with self.lock:
            now = time.time()
            self.stamps = [t for t in self.stamps if now - t < 60]
            if len(self.stamps) >= self.per_minute:
                return False
            self.stamps.append(now)
            return True

    def lookup(self, ip: str, cache_only: bool = False, rdns: bool = False) -> dict:
        base = {"ip": ip, "status": "unavailable", "note": ""}
        if is_private(ip):
            return {**base, "status": "private", "note": "사설/로컬/예약 주소라 위치 정보가 없습니다."}
        hit = self.cached(ip)
        if hit is None:
            if cache_only:
                return {**base, "status": "not_cached"}
            if not self.enabled:
                return {**base, "note": "IP 조회가 비활성화되어 있습니다."}
            if not self._allow():
                return {**base, "note": "조회 한도(분당 %d회)를 초과했습니다. 잠시 후 다시 시도하세요." % self.per_minute}
            try:
                raw = self.fetch(ip)
                ok = bool(raw.get("success"))
                hit = ({"ip": ip, "status": "ok", "country": raw.get("country", ""), "country_code": raw.get("country_code", ""),
                        "flag": (raw.get("flag") or {}).get("emoji", ""), "region": raw.get("region", ""), "city": raw.get("city", ""),
                        "asn": (raw.get("connection") or {}).get("asn"), "org": (raw.get("connection") or {}).get("org", ""),
                        "isp": (raw.get("connection") or {}).get("isp", ""), "type": raw.get("type", "")} if ok
                       else {**base, "note": f"조회 실패: {raw.get('message', '알 수 없음')}"})
            except Exception as e:  # noqa: BLE001
                ok, hit = False, {**base, "note": f"조회 불가({type(e).__name__}) — 네트워크/서비스 상태 확인"}
            self.s.execute("INSERT OR REPLACE INTO ip_info(ip,data,ok,fetched_at) VALUES(?,?,?,?)",
                           (ip, json.dumps(hit, ensure_ascii=False), int(ok), time.time()))
        if hit["status"] == "ok":
            hit = {**hit, "note": "국가/위치는 IP 기반의 대략적 추정이며, 그 자체로 위험 여부를 뜻하지 않습니다. "
                                  "평판 정보가 없다는 것이 '안전'을 의미하지도 않습니다."}
        if rdns and hit["status"] == "ok":
            hit = {**hit, "rdns": reverse_dns(ip)}
        return hit
