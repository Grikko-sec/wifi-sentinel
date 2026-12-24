"""FastAPI 앱: 조회/설정/관리 API + 정적 대시보드."""
from __future__ import annotations

import asyncio
import csv
import io
import os
import threading
import json
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Body, FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .. import sitecheck, speedtest
from ..capture import corewlan, interfaces, permission
from ..config import SECRET_NAMES, save_secret, secret_status
from ..detector.scoring import TITLES
from ..main import STATUSES, Engine
from .websocket import Broadcaster

from ..config import RESOURCE

WEB = RESOURCE / "web"


def create_app(engine: Engine, start_engine=None) -> FastAPI:
    bc = Broadcaster(engine)

    @asynccontextmanager
    async def lifespan(app):
        bc.loop = asyncio.get_running_loop()
        task = asyncio.create_task(bc.stats_loop())
        if start_engine:
            start_engine()
        yield
        task.cancel()
        engine.stop()

    app = FastAPI(title="WiFi Sentinel", lifespan=lifespan)
    # DNS 리바인딩 방어: 로컬 호스트명으로 들어온 요청만 허용 (HTTP/WebSocket 모두)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "[::1]", "testserver"])
    s = engine.s

    @app.get("/api/stats")
    def stats():
        return engine.stats()

    @app.get("/api/health")
    def health():
        return {"preflight": interfaces.preflight(engine.cfg), "capture": engine.capture_status(),
                "db_bytes": Path(s.path).stat().st_size if s.path != ":memory:" else 0}

    @app.post("/api/capture/grant-permission")
    def grant_permission():
        """관리자 암호 창을 띄워 패킷 캡처 권한(/dev/bpf*)을 한 번만 설정한다."""
        ok, msg = permission.grant()
        s.audit("capture_permission", "system", "bpf", {"ok": ok})
        return {"ok": ok, "message": msg}

    # --- 패킷 ---
    @app.get("/api/packets")
    def packets(limit: int = 200, proto: str = "", ip: str = "", port: int = 0, direction: str = "", q: str = ""):
        return engine.packets(min(limit, 1000), proto=proto, ip=ip, port=port or None, direction=direction, q=q)

    @app.get("/api/packets/{pid}")
    def packet(pid: int):
        d = engine.packet_detail(pid)
        if not d:
            raise HTTPException(404, "패킷이 버퍼에서 제거되었습니다")
        return d

    # --- 플로우 / 프로세스 ---
    @app.get("/api/flows")
    def flows(limit: int = 200, process: str = "", proto: str = "", q: str = ""):
        with engine.lock:
            items = [f.to_dict() for f in engine.flows.flows.values()]
        items = [f for f in items if (not process or f["process_name"] == process) and (not proto or f["protocol"] == proto)
                 and (not q or q in f["remote_ip"] or q.lower() in (f["remote_name"] or "").lower())]
        items.sort(key=lambda f: -f["last_seen"])
        return items[:limit]

    @app.get("/api/flows/history")
    def flow_history(limit: int = 200, hours: float = 24, proto: str = "", q: str = ""):
        rows = s.query("SELECT f.*, COALESCE(p.name,'미확인') AS process_name FROM flows f LEFT JOIN processes p ON p.id=f.process_id"
                       " WHERE f.last_seen>? AND (?='' OR f.protocol=?) AND (?='' OR f.remote_ip LIKE ? OR f.remote_name LIKE ?)"
                       " ORDER BY f.last_seen DESC LIMIT ?",
                       (time.time() - hours * 3600, proto, proto, q, f"%{q}%", f"%{q}%", limit))
        for r in rows:  # 화면(flowTable)이 쓰는 로컬/원격 형태로 변환
            out = r["dst_ip"] == r["remote_ip"]
            r["local_ip"], r["local_port"] = (r["src_ip"], r["src_port"]) if out else (r["dst_ip"], r["dst_port"])
            r["remote_port"] = r["dst_port"] if out else r["src_port"]
        return rows

    @app.get("/api/processes")
    def processes():
        agg: dict = {}
        with engine.lock:
            for f in engine.flows.flows.values():
                a = agg.setdefault(f.process_name or "미확인", {"name": f.process_name or "미확인", "flows": 0, "bytes_in": 0,
                                                               "bytes_out": 0, "first_seen": f.first_seen, "last_seen": f.last_seen,
                                                               "destinations": set(), "confidence": f.process_confidence})
                a["flows"] += 1; a["bytes_in"] += f.bytes_in; a["bytes_out"] += f.bytes_out
                a["first_seen"] = min(a["first_seen"], f.first_seen); a["last_seen"] = max(a["last_seen"], f.last_seen)
                a["destinations"].add(f"{f.remote_name or f.remote_ip}:{f.remote_port}")
        out = []
        for a in agg.values():
            row = s.one("SELECT executable_path FROM processes WHERE name=? AND executable_path<>'' ORDER BY last_seen DESC LIMIT 1", (a["name"],))
            path = row["executable_path"] if row else ""
            sig = engine.sigs.get(path) if path else {"status": "unknown", "label": "확인 불가", "signer": ""}
            out.append({**a, "destinations": sorted(a["destinations"])[:10], "dest_count": len(a["destinations"]), "path": path,
                        "sign_status": sig["status"], "sign_label": sig["label"], "signer": sig.get("signer", ""),
                        "suspicious_path": bool(sig.get("suspicious_path"))})
        return sorted(out, key=lambda a: -(a["bytes_in"] + a["bytes_out"]))

    # --- 이벤트 ---
    @app.get("/api/events")
    def events(limit: int = 200, severity: str = "", rule: str = "", status: str = "", q: str = "", hours: float = 0, hide_info: int = 0):
        sql, par = "SELECT * FROM security_events WHERE 1=1", []
        if hide_info:
            sql += " AND severity!='정보'"
        for col, v in (("severity", severity), ("rule_id", rule), ("status", status)):
            if v:
                sql += f" AND {col}=?"; par.append(v)
        if q:
            sql += " AND summary LIKE ?"; par.append(f"%{q}%")
        if hours:
            sql += " AND last_seen>?"; par.append(time.time() - hours * 3600)
        rows = s.query(sql + " ORDER BY last_seen DESC LIMIT ?", par + [limit])
        return [engine._event_row(r) for r in rows]  # noqa: SLF001

    @app.get("/api/events/{eid}")
    def event(eid: int):
        e = engine.get_event(eid)
        if not e:
            raise HTTPException(404)
        e["notifications"] = s.query("SELECT * FROM event_notifications WHERE event_id=?", (eid,))
        return e

    @app.post("/api/events/ack-all")
    def ack_all():
        """미확인 이벤트를 모두 '확인 중' 으로 (알림 뱃지 정리)."""
        return {"updated": engine.ack_all()}

    @app.patch("/api/events/{eid}")
    def set_status(eid: int, body: dict = Body(...)):
        if body.get("status") not in STATUSES:
            raise HTTPException(400, f"status 는 {STATUSES} 중 하나")
        engine.set_status(eid, body["status"], source=str(body.get("source", "ui"))[:20])
        return engine.get_event(eid)

    @app.get("/api/events/{eid}/history")
    def event_history(eid: int):
        return engine.history(eid)

    @app.get("/api/events/{eid}/pcap")
    def pcap(eid: int):
        e = engine.get_event(eid)
        if not e or not e.get("pcap_path") or not Path(e["pcap_path"]).exists():
            raise HTTPException(404, "연결된 PCAP 이 없습니다 (캡처 중이 아니거나 아직 추출 전)")
        return FileResponse(e["pcap_path"], filename=Path(e["pcap_path"]).name)

    # --- 허용 목록(예외) ---
    @app.get("/api/allowlist")
    def allow_list():
        return s.query("SELECT * FROM allowlist_rules ORDER BY id DESC")

    @app.get("/api/allowlist/suggestions")
    def allow_suggestions():
        return engine.suggestions()

    @app.post("/api/allowlist")
    def allow_add(body: dict = Body(...)):
        try:
            rid = engine.add_allow(body.get("match_type", ""), str(body.get("match_value", "")), body.get("reason", ""),
                                   float(body["days"]) if body.get("days") else None)
        except ValueError:
            raise HTTPException(400, "match_type(ip|domain|rule|process|rule_ip|rule_process) 와 match_value 필요")
        return {"id": rid}

    @app.delete("/api/allowlist/{rid}")
    def allow_del(rid: int):
        engine.del_allow(rid)
        return {"ok": True}

    # --- 처리 이력(감사 로그) ---
    @app.get("/api/audit")
    def audit(limit: int = 100, action: str = ""):
        return engine.audit_list(min(limit, 500), action)

    # --- 네트워크 ---
    @app.get("/api/network")
    def network():
        return {"current": engine.net, "sessions": s.query("SELECT * FROM network_sessions ORDER BY id DESC LIMIT 50"),
                "changes": s.query("SELECT * FROM network_changes ORDER BY id DESC LIMIT 100")}

    @app.post("/api/speedtest")
    def speed_test():
        """인터넷 속도 측정(약 30초, 빠른 회선에서는 데이터 1GB 이상)."""
        engine.quiet_traffic_until = time.time() + 300
        try:
            return speedtest.run(engine.iface)
        finally:
            engine.quiet_traffic_until = time.time() + 120

    @app.get("/api/encryption")
    def encryption(hours: float = 24):
        """최근 통신이 암호화(TLS/QUIC 등)인지 평문(HTTP/FTP/Telnet 등)인지 집계. 실제로 오간 데이터의 형식으로 판단하고, 데이터 없이 끝난 연결은 세지 않는다."""
        since = time.time() - hours * 3600
        plain_ports = {21: "FTP", 23: "Telnet", 110: "POP3", 143: "IMAP"}
        sites: dict[str, dict] = {}
        for r in s.query("SELECT src_ip, remote_ip, remote_name, dst_port, src_port, l7, last_seen FROM flows WHERE last_seen>? AND remote_ip<>''", (since,)):
            port = r["src_port"] if r["src_ip"] == r["remote_ip"] else r["dst_port"]
            enc = r["l7"] in ("TLS", "QUIC", "SSH")
            proto = r["l7"] if r["l7"] in ("TLS", "QUIC", "SSH", "HTTP", "HTTP→HTTPS") else plain_ports.get(port) or {"TEXT": "읽히는 텍스트", "BIN": "알 수 없는 형식"}.get(r["l7"])
            if not proto:
                continue
            name = (r["remote_name"] or r["remote_ip"]).split(":")[0] if r["remote_name"] else r["remote_ip"]
            x = sites.setdefault(name, {"host": name, "ip": r["remote_ip"], "named": bool(r["remote_name"]), "encrypted": 0, "plain": 0, "unknown": 0, "enc_ports": set(), "odd_ports": set(), "protos": {}, "last_seen": 0, "login": False})
            x["protos"][proto] = x["protos"].get(proto, 0) + 1
            x["last_seen"] = max(x["last_seen"], r["last_seen"])
            if proto == "HTTP→HTTPS":
                continue
            if enc or proto == "알 수 없는 형식":
                x["enc_ports" if enc else "odd_ports"].add(port)
            x["encrypted" if enc else "unknown" if proto == "알 수 없는 형식" else "plain"] += 1
        logins = []
        for r in s.query("SELECT id, last_seen, summary, evidence_json, count FROM security_events WHERE rule_id='CRED-001' AND last_seen>? ORDER BY last_seen DESC LIMIT 50", (since,)):
            ob = (json.loads(r["evidence_json"] or "{}").get("observed") or {})
            logins.append({"id": r["id"], "ts": r["last_seen"], "where": ob.get("where", ""), "kind": ob.get("kind", ""), "fields": ob.get("fields", []), "count": r["count"]})
        leaked = {l["where"].split("/")[0].split(":")[0] for l in logins}
        sites = {k: x for k, x in sites.items() if x["encrypted"] or x["plain"] or x["unknown"]}
        for x in sites.values():
            x["login"] = x["host"] in leaked or x["ip"] in leaked
            odd = x.pop("odd_ports") - x.pop("enc_ports")      # 같은 포트에서 TLS 가 확인됐으면, 연결 중간부터 본 조각으로 본다
            x["verdict"] = "평문 로그인" if x["login"] else ("일부 평문" if x["encrypted"] else "평문") if x["plain"] else "판별 불가" if odd else "암호화 확인"
        rank = {"평문 로그인": 0, "평문": 1, "일부 평문": 2, "판별 불가": 3, "암호화 확인": 4}
        return {"hours": hours, "encrypted": sum(x["encrypted"] for x in sites.values()), "plain": sum(x["plain"] for x in sites.values()), "logins": logins,
                "sites": sorted(sites.values(), key=lambda x: (rank[x["verdict"]], -x["last_seen"]))}

    @app.post("/api/sitecheck")
    def site_check(body: dict = Body(...)):
        """관측된 사이트 하나의 인증서/TLS/https 전환 점검. 접속 기록에 있는 도메인만 허용한다."""
        host = str(body.get("host", ""))
        if not s.one("SELECT 1 AS x FROM flows WHERE remote_name=? OR remote_name LIKE ? LIMIT 1", (host, host.replace("%", "").replace("_", "") + ":%")):
            raise HTTPException(404, "접속 기록에 없는 도메인입니다")
        return sitecheck.check(host)

    @app.get("/api/wifi/scan")
    def wifi_scan():
        """주변 Wi-Fi 스캔(수 초 소요). 결과는 저장하지 않는다."""
        return corewlan.scan(engine.iface)

    @app.post("/api/wifi/request-location")
    def request_location():
        """SSID 확인용 위치 권한 요청(메인 스레드에서 실행). 이미 거부된 경우 시스템 설정을 연다."""
        status = corewlan.location_status()
        if status == "not_determined":
            try:
                from PyObjCTools import AppHelper
                AppHelper.callAfter(corewlan.request_location_permission)
            except Exception:  # noqa: BLE001
                corewlan.request_location_permission()
            return {"status": status, "detail": "macOS 권한 창이 표시됩니다. '허용'을 눌러 주세요."}
        if status != "authorized":
            import subprocess
            subprocess.Popen(["open", "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices"])
            return {"status": status, "detail": "시스템 설정 > 개인정보 보호 및 보안 > 위치 서비스에서 WiFi Sentinel 을 허용해 주세요."}
        return {"status": status, "detail": "이미 허용되어 있습니다."}

    # --- 백그라운드 / 종료 (데스크톱 앱에서만) ---
    @app.get("/api/background")
    def background_get():
        bg = engine.background
        return {"supported": bg is not None, **(bg.settings() if bg else {})}

    @app.put("/api/background")
    def background_put(body: dict = Body(...)):
        bg = engine.background
        if bg is None:
            raise HTTPException(400, "앱(.app)으로 실행할 때만 사용할 수 있습니다")
        try:
            return {"supported": True, **bg.update(body)}
        except RuntimeError as e:
            raise HTTPException(400, str(e))

    @app.post("/api/app/quit")
    def app_quit():
        bg = engine.background
        if bg is None:
            raise HTTPException(400, "앱(.app)으로 실행할 때만 사용할 수 있습니다")
        threading.Timer(0.4, bg.quit).start()           # 응답을 먼저 돌려준 뒤 종료
        return {"ok": True}

    @app.post("/api/app/test-notification")
    def app_test_notification():
        bg = engine.background
        if bg is None or not bg.gui:
            raise HTTPException(400, "메뉴바/알림은 앱(.app)에서만 사용할 수 있습니다")
        bg._last_notify = 0
        bg.notify("WiFi Sentinel", "테스트 알림입니다. 이 알림이 보이면 설정이 정상입니다.")
        return {"ok": True}

    @app.get("/api/dns")
    def dns(hours: float = 1):
        since = time.time() - hours * 3600
        top = s.query("SELECT query_name, COUNT(*) n, SUM(response_code='NXDOMAIN') nx FROM dns_queries WHERE observed_at>? AND response_code=''"
                      " GROUP BY query_name ORDER BY n DESC LIMIT 50", (since,))
        recent = s.query("SELECT observed_at, query_name, query_type, response_code, answer_json FROM dns_queries ORDER BY id DESC LIMIT 100")
        return {"top": top, "recent": recent}

    # --- IP 정보 ---
    @app.get("/api/ipinfo/{ip}")
    def ipinfo(ip: str, cache_only: bool = False, rdns: bool = False):
        import ipaddress
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise HTTPException(400, "올바른 IP 주소가 아닙니다")
        return engine.geoip.lookup(ip, cache_only=cache_only, rdns=rdns)

    @app.get("/api/ipreputation/{ip}")
    def ipreputation(ip: str, cache_only: bool = False):
        import ipaddress
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise HTTPException(400, "올바른 IP 주소가 아닙니다")
        return engine.rep.lookup(ip, cache_only=cache_only)

    @app.get("/api/remote-ips")
    def remote_ips(limit: int = 50):
        """현재 통신 중인 외부 IP 목록(+캐시된 국가 정보). 조회 호출 없이 캐시만 사용."""
        from ..analyzer.protocol import is_public
        agg: dict = {}
        with engine.lock:
            for f in engine.flows.flows.values():
                if not is_public(f.remote_ip):
                    continue
                a = agg.setdefault(f.remote_ip, {"ip": f.remote_ip, "name": "", "bytes": 0, "flows": 0, "processes": set()})
                a["bytes"] += f.bytes_in + f.bytes_out; a["flows"] += 1; a["name"] = a["name"] or f.remote_name
                if f.process_name:
                    a["processes"].add(f.process_name)
        rows = sorted(agg.values(), key=lambda a: -a["bytes"])[:limit]
        return [{**r, "processes": sorted(r["processes"]), "geo": engine.geoip.lookup(r["ip"], cache_only=True), "rep": engine.rep.lookup(r["ip"], cache_only=True)} for r in rows]

    # --- 리포트 ---
    @app.get("/api/reports/summary")
    def report(hours: float = 24):
        since = time.time() - hours * 3600
        hourly = s.query("SELECT (bucket/3600)*3600 h, SUM(packets) packets, SUM(bytes_in) bytes_in, SUM(bytes_out) bytes_out, SUM(dns) dns"
                         " FROM traffic_stats WHERE bucket>? GROUP BY h ORDER BY h", (since,))
        return {
            "hourly": hourly,
            "top_destinations": s.query("SELECT remote_ip, MAX(remote_name) name, SUM(bytes_in+bytes_out) bytes, COUNT(*) flows FROM flows"
                                        " WHERE last_seen>? GROUP BY remote_ip ORDER BY bytes DESC LIMIT 10", (since,)),
            "top_processes": s.query("SELECT p.name, SUM(f.bytes_in+f.bytes_out) bytes, COUNT(*) flows FROM flows f JOIN processes p ON p.id=f.process_id"
                                     " WHERE f.last_seen>? GROUP BY p.name ORDER BY bytes DESC LIMIT 10", (since,)),
            "events_by_severity": s.query("SELECT severity, COUNT(*) n FROM security_events WHERE last_seen>? GROUP BY severity", (since,)),
            "events_by_rule": s.query("SELECT rule_id, COUNT(*) n FROM security_events WHERE last_seen>? GROUP BY rule_id", (since,)),
            "network_changes": s.query("SELECT * FROM network_changes WHERE observed_at>? ORDER BY id DESC", (since,)),
            "capture_issues": s.query("SELECT * FROM capture_health WHERE observed_at>? AND status NOT IN ('running','replay') ORDER BY id DESC LIMIT 50", (since,)),
        }

    def _csv(rows: list[dict], name: str):
        buf = io.StringIO()
        if rows:
            w = csv.DictWriter(buf, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
        return StreamingResponse(iter(["﻿" + buf.getvalue()]), media_type="text/csv",
                                 headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.get("/api/reports/events.csv")
    def events_csv(hours: float = 24):
        rows = s.query("SELECT id,rule_id,severity,score,status,first_seen,last_seen,count,summary,pcap_path FROM security_events"
                       " WHERE last_seen>? ORDER BY last_seen DESC", (time.time() - hours * 3600,))
        return _csv(rows, "events.csv")

    @app.get("/api/reports/flows.csv")
    def flows_csv(hours: float = 24):
        return _csv(s.query("SELECT * FROM flows WHERE last_seen>? ORDER BY last_seen DESC", (time.time() - hours * 3600,)), "flows.csv")

    # --- 설정 ---
    @app.get("/api/settings")
    def get_settings():
        t = engine.cfg["alerts"]["telegram"]
        return {"detectors": engine.cfg["detectors"], "titles": TITLES, "interface": engine.iface, "bind": f"{engine.cfg['bind_host']}:{engine.cfg['bind_port']}",
                "pcap": engine.cfg["pcap"], "retention": engine.cfg["retention"], "baseline": engine.cfg["baseline"],
                "telegram": {**t, "token_set": bool(engine.notifier.token), "chat_id_set": bool(engine.notifier.chat_id)},
                "secrets": secret_status(), "enrichment": engine.cfg["enrichment"], "reputation_calls_today": engine.rep.calls_today(),
                "location_status": corewlan.location_status(), "log_dir": str(Path(engine.cfg["data_dir"]).parent / "logs")}

    @app.put("/api/settings/secret")
    def put_secret(body: dict = Body(...)):
        """시크릿(.env, 권한 600)에 저장. 값은 저장만 하고 어디에도 반환/로그하지 않는다."""
        name = body.get("name", "")
        if name not in SECRET_NAMES:
            raise HTTPException(400, "허용되지 않은 항목")
        try:
            save_secret(name, str(body.get("value", "")))
        except ValueError as e:
            raise HTTPException(400, str(e))
        engine.notifier.token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
        engine.notifier.chat_id = os.environ.get("TELEGRAM_CHAT_ID", "")
        engine.s.audit("setting_change", "secret", name, {"set": bool(body.get("value", "").strip())})   # 값은 기록하지 않음
        return secret_status()

    @app.put("/api/settings/detectors/{rid}")
    def put_detector(rid: str, body: dict = Body(...)):
        try:
            return engine.update_detector(rid, body)
        except KeyError:
            raise HTTPException(404, "알 수 없는 규칙")

    @app.put("/api/settings/telegram")
    def put_telegram(body: dict = Body(...)):
        t = engine.cfg["alerts"]["telegram"]
        before = dict(t)
        for k in ("enabled", "min_severity", "quiet_hours", "dedupe_seconds"):
            if k in body:
                t[k] = body[k]
        changed = {k: [before[k], t[k]] for k in t if before.get(k) != t[k]}
        if changed:
            engine.s.audit("setting_change", "telegram", "alerts", changed)
        return get_settings()["telegram"]

    @app.post("/api/settings/telegram/test")
    def test_telegram():
        ok = engine.notifier.send_text("[WiFi Sentinel] 테스트 메시지입니다.")
        return {"ok": ok, "detail": "전송됨" if ok else "비활성 또는 전송 실패 (토큰/Chat ID/enabled 확인)"}

    @app.websocket("/ws")
    async def ws(sock: WebSocket):
        await sock.accept()
        bc.clients.add(sock)
        try:
            while True:
                await sock.receive_text()
        except WebSocketDisconnect:
            bc.clients.discard(sock)

    @app.middleware("http")
    async def no_cache(request, call_next):
        resp = await call_next(request)
        if not request.url.path.startswith("/api"):
            resp.headers["Cache-Control"] = "no-store"   # 업데이트 후 구버전 UI 가 남지 않게
        return resp

    @app.get("/")
    def index():
        return FileResponse(WEB / "index.html")

    app.mount("/", StaticFiles(directory=WEB), name="web")
    return app
