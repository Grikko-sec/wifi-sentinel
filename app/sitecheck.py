"""사이트 전송 보안 점검: 인증서, TLS 버전, http 접속 시 https 로 넘기는지. 사용자가 누를 때만 그 사이트에 직접 접속한다."""
from __future__ import annotations

import http.client
import socket
import ssl
import time

import certifi

TIMEOUT = 6


def check(host: str) -> dict:
    """{host, grade: 양호|주의|위험|확인 불가, items: [[항목, 결과, ok|warn|bad|info]]}"""
    items: list[list[str]] = []
    https = _https(host, items)
    http_ok = _http(host, items)
    if https is None and http_ok is None:
        return {"host": host, "grade": "확인 불가", "items": items}
    marks = {x[2] for x in items}
    return {"host": host, "grade": "위험" if "bad" in marks else "주의" if "warn" in marks else "양호", "items": items}


def _https(host: str, items: list) -> bool | None:
    ctx = ssl.create_default_context(cafile=certifi.where())
    conn = http.client.HTTPSConnection(host, 443, timeout=TIMEOUT, context=ctx)
    try:
        conn.connect()
        cert, ver, cipher = conn.sock.getpeercert(), conn.sock.version(), conn.sock.cipher()[0]
    except ssl.SSLCertVerificationError as e:
        items.append(["인증서", f"신뢰할 수 없음: {e.verify_message}", "bad"])
        return False
    except ssl.SSLError as e:
        items.append(["https", f"안전한 연결 실패: {e.reason or e}", "bad"])
        return False
    except OSError as e:
        items.append(["https", f"접속 안 됨 ({type(e).__name__})", "bad"])
        return None
    items.append(["https", "지원함", "ok"])
    items.append(["TLS 버전", f"{ver} · {cipher}", "ok" if ver in ("TLSv1.2", "TLSv1.3") else "bad"])
    days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
    issuer = {k: v for rdn in cert["issuer"] for k, v in rdn}
    items.append(["인증서", f"유효함 · 발급: {issuer.get('organizationName', '-')} · {days}일 남음", "warn" if days < 14 else "ok"])
    try:
        conn.request("HEAD", "/", headers={"User-Agent": "Mozilla/5.0"})
        hsts = conn.getresponse().getheader("Strict-Transport-Security")
        items.append(["https 강제(HSTS)", "설정됨" if hsts else "없음 (첫 접속이 http 로 될 수 있음)", "ok" if hsts else "info"])
    except (OSError, http.client.HTTPException):
        pass
    finally:
        conn.close()
    return True


def _http(host: str, items: list) -> bool | None:
    conn = http.client.HTTPConnection(host, 80, timeout=TIMEOUT)
    try:
        conn.request("HEAD", "/", headers={"User-Agent": "Mozilla/5.0"})
        r = conn.getresponse()
        to = r.getheader("Location") or ""
    except (OSError, socket.timeout, http.client.HTTPException):
        items.append(["http 로 접속하면", "열려 있지 않음 (평문 접속 불가)", "ok"])
        return None
    finally:
        conn.close()
    if 300 <= r.status < 400 and to.startswith("https://"):
        items.append(["http 로 접속하면", "https 로 자동 전환됨", "ok"])
        return True
    items.append(["http 로 접속하면", f"https 로 넘기지 않음 (응답 {r.status}) — 평문으로 접속될 수 있음", "warn"])
    return False
