"""IP 평판 조회 (AbuseIPDB). API 키는 환경변수 ABUSEIPDB_API_KEY 에서만 읽는다.
캐시 + 일일 호출 한도 + 실패 시 '조회 불가'. 평판 결과가 없거나 0점이어도 '안전'으로 표기하지 않는다."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

from ..analyzer.protocol import is_private

TTL_OK = 86400
TTL_FAIL = 300
NOTE = "AbuseIPDB 신고 기반의 참고 정보입니다. 신고 이력이 없다고 '안전'한 것은 아니며, 점수가 높아도 악성이 확정되는 것은 아닙니다."


class AuthError(Exception):
    pass


class RateLimited(Exception):
    pass


def http_fetch(ip: str, key: str) -> dict:
    q = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    req = urllib.request.Request(f"https://api.abuseipdb.com/api/v2/check?{q}", headers={"Key": key, "Accept": "application/json", "User-Agent": "wifi-sentinel"})
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise AuthError() from None
        if e.code == 429:
            raise RateLimited() from None
        raise


def level_of(score: int) -> str:
    return "high" if score >= 75 else "medium" if score >= 25 else "low"


class IPReputation:
    def __init__(self, storage, fetch: Callable[[str, str], dict] = http_fetch, daily_limit: int = 900, enabled: bool = True):
        self.s, self.fetch, self.daily_limit, self.enabled = storage, fetch, daily_limit, enabled
        storage.execute("CREATE TABLE IF NOT EXISTS ip_reputation(ip TEXT PRIMARY KEY, data TEXT, ok INTEGER, fetched_at REAL)")

    @staticmethod
    def key() -> str:
        return os.environ.get("ABUSEIPDB_API_KEY", "").strip()

    def can_lookup(self) -> bool:
        return self.enabled and bool(self.key())

    def _today_key(self) -> str:
        return "abuse_calls_" + time.strftime("%Y%m%d")

    def calls_today(self) -> int:
        return int(self.s.get_setting(self._today_key(), 0))

    def lookup(self, ip: str, cache_only: bool = False) -> dict:
        base = {"ip": ip, "status": "unavailable", "note": ""}
        if is_private(ip):
            return {**base, "status": "private", "note": "사설/로컬/예약 주소는 평판 조회 대상이 아닙니다."}
        row = self.s.one("SELECT data, ok, fetched_at FROM ip_reputation WHERE ip=?", (ip,))
        if row and time.time() - row["fetched_at"] < (TTL_OK if row["ok"] else TTL_FAIL):
            return json.loads(row["data"])
        if cache_only:
            return {**base, "status": "not_cached"}
        if not self.enabled:
            return {**base, "status": "disabled", "note": "IP 평판 조회가 비활성화되어 있습니다 (enrichment.reputation)."}
        if not self.key():
            return {**base, "status": "no_key", "note": "AbuseIPDB API 키가 없습니다. 설정 화면에서 키를 입력하세요(무료 키: abuseipdb.com)."}
        if self.calls_today() >= self.daily_limit:
            return {**base, "note": f"오늘 조회 한도({self.daily_limit}회)에 도달했습니다. 내일 다시 시도하세요."}
        self.s.set_setting(self._today_key(), self.calls_today() + 1)
        ok = False
        try:
            d = self.fetch(ip, self.key()).get("data", {})
            score = int(d.get("abuseConfidenceScore", 0))
            res = {"ip": ip, "status": "ok", "score": score, "level": level_of(score), "reports": int(d.get("totalReports", 0)),
                   "last_reported": d.get("lastReportedAt") or "", "usage_type": d.get("usageType") or "", "isp": d.get("isp") or "",
                   "domain": d.get("domain") or "", "is_tor": bool(d.get("isTor")), "whitelisted": bool(d.get("isWhitelisted")),
                   "country_code": d.get("countryCode") or "", "note": NOTE}
            ok = True
        except AuthError:
            res = {**base, "status": "bad_key", "note": "API 키가 올바르지 않습니다. 설정 화면에서 다시 입력하세요."}
        except RateLimited:
            res = {**base, "note": "AbuseIPDB 호출 한도를 초과했습니다. 잠시 후 다시 시도하세요."}
        except Exception as e:  # noqa: BLE001
            res = {**base, "note": f"조회 불가({type(e).__name__}) — 네트워크/서비스 상태 확인"}
        self.s.execute("INSERT OR REPLACE INTO ip_reputation(ip,data,ok,fetched_at) VALUES(?,?,?,?)",
                       (ip, json.dumps(res, ensure_ascii=False), int(ok), time.time()))
        return res
