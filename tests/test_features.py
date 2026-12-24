import json
import os
import time

import pytest
from fastapi.testclient import TestClient

from app import sample
from app.analyzer.protocol import Packet, SYN
from app.analyzer.signature import classify, suspicious_path
from app.api.routes import create_app
from app.capture.corewlan import signal_label
from app.config import DEFAULTS
from app.database.storage import Storage
from app.enrichment.ip_reputation import AuthError, IPReputation

T0 = 1_700_000_000.0


def beacon_to(ip, t0, port=8443, n=12, interval=30.0):
    return [Packet(t0 + i * interval, 74, sample.LOCAL, ip, 52000 + i, port, "TCP", "", SYN, "out") for i in range(n)]


def rules(e):
    return [r["rule_id"] for r in e.s.query("SELECT rule_id FROM security_events")]


# ---------------- 오탐 줄이기: 범위 지정 예외
def test_rule_ip_exception_is_narrow(engine):
    engine.add_allow("rule_ip", "BEACON-001|45.33.32.156", "정상 앱")
    for p in beacon_to("45.33.32.156", T0): engine.handle_packet(p)
    assert "BEACON-001" not in rules(engine)                            # 해당 IP 의 비콘만 억제
    for p in beacon_to("93.184.216.34", T0 + 1000): engine.handle_packet(p)
    assert "BEACON-001" in rules(engine)                                # 다른 IP 는 여전히 탐지
    row = engine.s.one("SELECT hit_count, last_hit FROM allowlist_rules")
    assert row["hit_count"] >= 1 and row["last_hit"]                    # 걸러낸 횟수 집계


def test_rule_process_exception(engine):
    engine.mapper.lookup = lambda *a: (1, "Backup", "높음")                       # 모든 플로우를 Backup 프로세스로 매핑
    engine.mapper.exe_path = lambda pid: "/Applications/Backup.app/Contents/MacOS/Backup"
    for p in beacon_to("45.33.32.156", T0): engine.handle_packet(p)
    ev = engine.get_event(engine.s.one("SELECT id FROM security_events WHERE rule_id='BEACON-001'")["id"])
    assert ev["process"] == "Backup" and ev["evidence"]["process_info"][0]["path"].endswith("/Backup")
    engine.add_allow("rule_process", "BEACON-001|Backup")
    for p in beacon_to("93.184.216.34", T0 + 5000): engine.handle_packet(p)
    assert len([r for r in rules(engine) if r == "BEACON-001"]) == 1                # 같은 프로세스의 새 비콘은 억제
    engine.mapper.lookup = lambda *a: (2, "Other", "높음")
    for p in beacon_to("8.8.4.4", T0 + 9000): engine.handle_packet(p)
    assert len([r for r in rules(engine) if r == "BEACON-001"]) == 2                # 다른 프로세스는 여전히 탐지


def test_expiring_allowlist_is_inactive(engine):
    rid = engine.add_allow("rule", "PORTSCAN-001", days=1)
    engine.s.execute("UPDATE allowlist_rules SET expires_at=? WHERE id=?", (time.time() - 5, rid))
    for p in sample.portscan(T0): engine.handle_packet(p)
    assert "PORTSCAN-001" in rules(engine)


def test_invalid_allow_type_rejected(engine):
    with pytest.raises(ValueError):
        engine.add_allow("everything", "x")


# ---------------- 예외 추천
def test_suggestion_after_recurrence_and_never_for_critical(engine):
    T0 = time.time() - 6 * 3600                      # 추천은 최근 30일 이력 기준
    for p in beacon_to("45.33.32.156", T0, n=130, interval=30): engine.handle_packet(p)   # 65분간 지속 -> 반복 패턴
    for p in sample.portscan(T0): engine.handle_packet(p)
    for p in sample.portscan(T0 + 7200): engine.handle_packet(p)
    sug = engine.suggestions()
    assert any(x["rule_id"] == "BEACON-001" and x["match_type"] == "rule_ip" and x["match_value"] == "BEACON-001|45.33.32.156" for x in sug)
    assert not any(x["rule_id"] in ("PORTSCAN-001", "ARP-001") for x in sug)    # 보안상 중요한 규칙은 추천하지 않음


def test_suggestion_disappears_once_allowed(engine):
    T0 = time.time() - 6 * 3600                      # 추천은 최근 30일 이력 기준
    for p in beacon_to("45.33.32.156", T0, n=130, interval=30): engine.handle_packet(p)
    s = [x for x in engine.suggestions() if x["rule_id"] == "BEACON-001"][0]
    engine.add_allow(s["match_type"], s["match_value"])
    assert not [x for x in engine.suggestions() if x["rule_id"] == "BEACON-001"]


def test_marked_normal_is_suggested(engine):
    T0 = time.time() - 6 * 3600                      # 추천은 최근 30일 이력 기준
    for p in beacon_to("45.33.32.156", T0): engine.handle_packet(p)
    eid = engine.s.one("SELECT id FROM security_events")["id"]
    engine.set_status(eid, "정상")
    assert any(x["normal_marked"] for x in engine.suggestions())


# ---------------- 처리 이력(감사 로그)
def test_audit_trail(engine):
    for p in sample.portscan(T0): engine.handle_packet(p)
    eid = engine.s.one("SELECT id FROM security_events")["id"]
    engine.set_status(eid, "확인 중", source="auto-open")
    engine.set_status(eid, "확인 중")                                     # 변화 없음 -> 기록 없음
    engine.set_status(eid, "조치 완료")
    h = engine.history(eid)
    assert [(x["detail"]["from"], x["detail"]["to"]) for x in h] == [("미확인", "확인 중"), ("확인 중", "조치 완료")]
    assert h[0]["detail"]["source"] == "auto-open"
    rid = engine.add_allow("ip", "1.2.3.4", "테스트")
    engine.del_allow(rid)
    acts = [a["action"] for a in engine.audit_list()]
    assert "allowlist_add" in acts and "allowlist_delete" in acts
    engine.update_detector("PORTSCAN-001", {"ports": 50})
    assert engine.audit_list(action="setting_change")[0]["detail"]["ports"] == [20, 50]


def test_ack_all_writes_one_audit_row_per_event(engine):
    for p in sample.portscan(T0) + sample.cleartext(T0 + 5): engine.handle_packet(p)
    n = engine.ack_all()
    assert n >= 2 and len([a for a in engine.audit_list() if a["detail"].get("source") == "ack_all"]) == n


# ---------------- 로테이션 보완
def test_cleanup_covers_all_tables_and_compact(tmp_path):
    s = Storage(tmp_path / "t.db"); now = time.time(); d = 86400
    s.execute("INSERT INTO network_changes(event_type,observed_at) VALUES('X',?)", (now - 100 * d,))
    s.execute("INSERT INTO network_changes(event_type,observed_at) VALUES('X',?)", (now,))
    s.execute("INSERT INTO network_sessions(started_at,ended_at) VALUES(?,?)", (now - 200 * d, now - 150 * d))
    s.execute("INSERT INTO network_sessions(started_at) VALUES(?)", (now - 200 * d,))          # 진행 중 세션은 보존
    s.execute("INSERT INTO audit_log(ts,action) VALUES(?, 'old')", (now - 400 * d,)); s.audit("new")
    s.execute("INSERT INTO ip_info(ip,data,ok,fetched_at) VALUES('1.1.1.1','{}',1,?)", (now - 10 * d,))
    s.execute("INSERT INTO allowlist_rules(match_type,match_value,created_at,expires_at) VALUES('ip','x',?,?)", (now - 60 * d, now - 40 * d))
    s.execute("INSERT INTO security_events(rule_id,severity,score,first_seen,last_seen) VALUES('X','정보',1,?,?)", (now - 100 * d, now - 100 * d))
    s.execute("INSERT INTO event_notifications(event_id,channel,sent_at,result) VALUES(999,'telegram',?, 'sent')", (now,))     # 고아
    r = s.cleanup(DEFAULTS["retention"])
    assert r["network_changes"] == 1 and r["sessions"] == 1 and r["audit"] == 1 and r["ip_cache"] == 1
    assert r["allowlist_expired"] == 1 and r["events"] == 1 and r["notifications"] == 1
    assert len(s.query("SELECT 1 FROM network_sessions")) == 1
    assert s.compact(deleted=sum(r.values())) is True            # VACUUM 실행
    assert s.compact(deleted=5) is False                          # 하루 이내 재실행 안 함


def test_old_db_gets_allowlist_columns(tmp_path):
    import sqlite3
    p = tmp_path / "old.db"
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE allowlist_rules(id INTEGER PRIMARY KEY, match_type TEXT, match_value TEXT, reason TEXT, created_at REAL, expires_at REAL)")
    c.commit(); c.close()
    s = Storage(p)
    assert {"hit_count", "last_hit"} <= {r["name"] for r in s.query("PRAGMA table_info(allowlist_rules)")}


def test_log_rotation(tmp_path):
    import logging
    from app.logging_setup import setup
    path = setup(tmp_path / "logs", console=False)
    logging.getLogger("sentinel").info("hello")
    for h in logging.getLogger().handlers: h.flush()
    assert "hello" in path.read_text()


def test_evidence_deletion_clears_pcap_path(engine, tmp_path):
    from app.capture.pcap_rotation import PcapRing
    ev = tmp_path / "ev"; ev.mkdir()
    f = ev / "event_1.pcapng"; f.write_bytes(b"x" * 10); os.utime(f, (time.time() - 40 * 86400,) * 2)
    r = PcapRing(None, "en0", "", tmp_path / "ring", ev, {**DEFAULTS["pcap"]})
    assert r.enforce_limits() == [str(f)] and not f.exists()


# ---------------- 프로세스 서명 / 경로
def test_signature_classification():
    apple = "Identifier=com.apple.ls\nAuthority=Software Signing\nAuthority=Apple Code Signing Certification Authority\nAuthority=Apple Root CA\n"
    dev = "Identifier=org.x.y\nAuthority=Developer ID Application: Acme Corp (ABCDE12345)\nAuthority=Developer ID Certification Authority\n"
    assert classify(apple, True)["status"] == "apple"
    d = classify(dev, True); assert d["status"] == "developer_id" and d["signer"] == "Acme Corp (ABCDE12345)"
    assert classify("Identifier=a\nSignature=adhoc\n", True)["status"] == "adhoc"
    assert classify("x: code object is not signed at all", False)["status"] == "unsigned"
    assert classify(dev, False)["status"] == "invalid"                   # 서명은 있으나 검증 실패 = 변조 가능
    assert suspicious_path("/private/tmp/a.out") and suspicious_path(os.path.expanduser("~/Downloads/x")) and not suspicious_path("/usr/bin/curl")


def test_unsigned_temp_process_raises_score(engine):
    engine.s.execute("INSERT INTO processes(pid,name,executable_path,first_seen,last_seen) VALUES(1,'evil','/private/tmp/evil',0,?)", (time.time(),))
    engine.sigs.check = lambda path: {"status": "unsigned", "label": "서명 없음", "signer": ""}
    pi = engine.process_info("evil")
    assert pi["status"] == "unsigned" and pi["suspicious_path"] and pi["path"] == "/private/tmp/evil"


# ---------------- Wi-Fi
def test_signal_label():
    assert [signal_label(x) for x in (-45, -55, -65, -80, None)] == ["우수", "양호", "보통", "약함", "-"]


# ---------------- IP 평판
class Fake:
    def __init__(self, score=0, exc=None): self.calls, self.score, self.exc = 0, score, exc
    def __call__(self, ip, key):
        self.calls += 1
        if self.exc: raise self.exc
        return {"data": {"abuseConfidenceScore": self.score, "totalReports": 7, "countryCode": "CN", "isp": "X", "usageType": "Data Center"}}


def test_reputation_cache_limit_and_no_key(monkeypatch):
    s = Storage(":memory:")
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    f = Fake(90); r = IPReputation(s, fetch=f, daily_limit=2)
    assert r.lookup("8.8.8.8")["status"] == "no_key" and f.calls == 0
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "k")
    a = r.lookup("8.8.8.8"); assert a["status"] == "ok" and a["level"] == "high" and "안전" in a["note"]
    r.lookup("8.8.8.8"); assert f.calls == 1                              # 캐시
    r.lookup("1.1.1.1"); assert "한도" in r.lookup("9.9.9.9")["note"]     # 일일 한도
    assert r.lookup("10.0.0.1")["status"] == "private" and r.lookup("4.4.4.4", cache_only=True)["status"] == "not_cached"


def test_reputation_failure_is_not_safe(monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "k")
    r = IPReputation(Storage(":memory:"), fetch=Fake(exc=AuthError()))
    assert r.lookup("8.8.8.8")["status"] == "bad_key"
    r2 = IPReputation(Storage(":memory:"), fetch=Fake(exc=TimeoutError()))
    x = r2.lookup("8.8.4.4"); assert x["status"] == "unavailable" and "조회 불가" in x["note"] and "score" not in x


def test_reputation_raises_event_score_and_notifies(engine, monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "k")
    engine.rep.fetch = Fake(90)
    engine.cfg["alerts"]["telegram"]["min_severity"] = "정보"
    for p in sample.cleartext(T0, dst="45.33.32.156"): engine.handle_packet(p)
    for t in list(__import__("threading").enumerate()):
        if t.name == "reputation": t.join(5)
    ev = engine.get_event(engine.s.one("SELECT id FROM security_events WHERE rule_id='CLEARTEXT-001'")["id"])
    assert ev["evidence"]["reputation"]["score"] == 90 and any("AbuseIPDB" in x["signal"] for x in ev["evidence"]["scoring"])
    assert ev["score"] > 25
    for t in engine.notifier.threads: t.join(2)
    assert engine.notifier.sender.calls and "AbuseIPDB 90%" in engine.notifier.sender.calls[-1]


# ---------------- 시크릿 / API
def test_secret_saved_with_600_and_never_returned(engine, tmp_path, monkeypatch):
    import app.config as cfg
    monkeypatch.setattr(cfg, "HOME", tmp_path)
    c = TestClient(create_app(engine))
    r = c.put("/api/settings/secret", json={"name": "ABUSEIPDB_API_KEY", "value": "SECRETVALUE123"})
    assert r.status_code == 200 and r.json()["ABUSEIPDB_API_KEY"] is True and "SECRETVALUE123" not in r.text
    assert oct((tmp_path / ".env").stat().st_mode)[-3:] == "600" and "SECRETVALUE123" in (tmp_path / ".env").read_text()
    assert "SECRETVALUE123" not in c.get("/api/settings").text
    assert "SECRETVALUE123" not in json.dumps(engine.audit_list())      # 감사 로그에도 값이 없음
    assert c.put("/api/settings/secret", json={"name": "PATH", "value": "x"}).status_code == 400
    assert c.put("/api/settings/secret", json={"name": "TELEGRAM_CHAT_ID", "value": "a\nb"}).status_code == 400
    c.put("/api/settings/secret", json={"name": "ABUSEIPDB_API_KEY", "value": ""})
    assert "ABUSEIPDB_API_KEY" not in os.environ


def test_new_endpoints(engine):
    for p in beacon_to("45.33.32.156", T0): engine.handle_packet(p)
    engine.s.execute("UPDATE security_events SET last_seen=?", (time.time(),))
    c = TestClient(create_app(engine))
    eid = c.get("/api/events").json()[0]["id"]
    assert c.patch(f"/api/events/{eid}", json={"status": "정상", "source": "ui"}).status_code == 200
    h = c.get(f"/api/events/{eid}/history").json(); assert h[0]["detail"]["to"] == "정상"
    assert c.post("/api/allowlist", json={"match_type": "rule_ip", "match_value": "BEACON-001|45.33.32.156", "days": 30}).status_code == 200
    assert c.post("/api/allowlist", json={"match_type": "nope", "match_value": "x"}).status_code == 400
    assert c.get("/api/allowlist").json()[0]["hit_count"] == 0
    assert c.get("/api/allowlist/suggestions").status_code == 200 and c.get("/api/audit").json()
    assert c.get("/api/ipreputation/8.8.8.8?cache_only=true").json()["status"] == "not_cached"
    assert c.get("/api/ipreputation/xyz").status_code == 400 and c.get("/api/processes").status_code == 200
    st = c.get("/api/settings").json(); assert "secrets" in st and "location_status" in st and st["log_dir"].endswith("logs")


def test_bpf_grant_script():
    from app.capture import permission
    sc = permission.grant_script("alice")
    assert permission.LABEL in sc and "chown alice /dev/bpf*" in sc and "launchctl bootstrap system" in sc
    for bad in ("a b", "x;rm -rf /", "", "a'b"):
        with pytest.raises(ValueError):
            permission.grant_script(bad)


def test_noise_not_stored_and_info_events_hidden(engine):
    from app.analyzer.protocol import Packet, is_noise_ip
    assert is_noise_ip("224.0.0.251") and is_noise_ip("ff02::fb") and is_noise_ip("169.254.1.1") and is_noise_ip("192.168.10.255")
    assert not is_noise_ip("192.168.10.1") and not is_noise_ip("8.8.8.8")
    t = time.time()
    mk = lambda dst, q, dport: Packet(ts=t, length=80, src="192.168.10.180", dst=dst, sport=5353, dport=dport, proto="UDP", l7="DNS",
                                       dns_query=q, dns_qtype="PTR", direction="out")
    engine.handle_packet(mk("224.0.0.251", "_companion-link._tcp.local", 5353))
    engine.handle_packet(mk("8.8.8.8", "", 53))
    engine.handle_packet(mk("8.8.8.8", "example.com", 53))
    engine.flush(t + 1000)
    assert [r["query_name"] for r in engine.s.query("SELECT query_name FROM dns_queries")] == ["example.com"]
    assert engine.s.query("SELECT 1 FROM flows WHERE remote_ip='224.0.0.251'") == []
    assert engine.s.query("SELECT 1 FROM flows WHERE remote_ip='8.8.8.8'")


def test_events_api_hides_info_by_default_flag(engine):
    from fastapi.testclient import TestClient
    from app.api.routes import create_app
    engine.s.execute("INSERT INTO security_events(rule_id,severity,score,first_seen,last_seen,summary,evidence_json) VALUES('FLOW-001','정보',15,1,1,'a','{}')")
    engine.s.execute("INSERT INTO security_events(rule_id,severity,score,first_seen,last_seen,summary,evidence_json) VALUES('PORTSCAN-001','높음',70,2,2,'b','{}')")
    c = TestClient(create_app(engine, lambda: None))
    assert len(c.get("/api/events").json()) == 2
    assert [e["rule_id"] for e in c.get("/api/events?hide_info=1").json()] == ["PORTSCAN-001"]


def test_wifi_security_label():
    from app.capture.corewlan import security_label
    assert security_label({0}) == ("개방 (암호 없음)", "취약")
    assert security_label({1})[1] == "취약"
    assert security_label({3, 4, 5, 13}) == ("WPA2 개인", "안전")      # 실제 WPA2 AP 가 보고하는 값
    assert security_label({2, 3, 4, 5, 13})[1] == "주의"
    assert security_label({5, 11, 13}) == ("WPA3 개인", "안전")
    assert security_label({4, 5, 11, 13}) == ("WPA2/WPA3 개인", "안전")
    assert security_label({2})[1] == "주의" and security_label(set())[1] == "주의"


def test_wifi_access_type():
    from app.capture.corewlan import access_type, security_label
    t = lambda codes: access_type(security_label(codes)[0])
    assert t({0}) == "공개" and t({14}) == "공개"
    assert t({3, 4, 5, 13}) == "비밀번호" and t({1}) == "비밀번호" and t({5, 11, 13}) == "비밀번호"
    assert t({9, 10}) == "계정 로그인" and t({12}) == "계정 로그인"
    assert t(set()) == "확인 불가"


def test_speedtest_parse():
    from app import speedtest
    r = speedtest.parse(json.dumps({"dl_throughput": 458815584, "ul_throughput": 90000000, "base_rtt": 9.61,
                                    "dl_bytes_transferred": 100, "ul_bytes_transferred": 50}))
    assert r["down_mbps"] == 458.8 and r["up_mbps"] == 90.0 and r["latency_ms"] == 9.6 and r["used_bytes"] == 150
    with pytest.raises(ValueError):
        speedtest.parse('{"error_domain": "NSURLErrorDomain"}')


SECRET = "Zx9-not-a-real-pw"


def test_cleartext_inspect_finds_login_without_returning_values():
    from app.capture.cleartext import inspect
    post = (f"POST /login?next=/home HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"
            f"user=kim&password={SECRET}&remember=1").encode()
    kind, where, fields = inspect(post, 80)
    assert "로그인" in kind and where == "example.test/login" and fields == ["password"]
    assert SECRET not in f"{kind}{where}{fields}"
    js = f'POST /api HTTP/1.1\r\nHost: a.test\r\n\r\n{{"user":"k","passwd":"{SECRET}"}}'.encode()
    assert inspect(js, 8080)[2] == ["passwd"]
    basic = b"GET /admin HTTP/1.1\r\nHost: 192.168.0.1\r\nAuthorization: Basic dXNlcjpwdw==\r\n\r\n"
    assert "Basic" in inspect(basic, 80)[0]
    assert inspect(f"PASS {SECRET}\r\n".encode(), 21)[0] == "FTP 비밀번호"
    assert inspect(b"a1 LOGIN kim secret\r\n", 143)[0] == "IMAP 로그인"
    # 오탐 방지: 비밀번호 입력란이 없는 요청, 비슷한 이름, 값이 빈 입력란
    assert inspect(b"GET /index.html?page=2 HTTP/1.1\r\nHost: a.test\r\n\r\n", 80) is None
    assert inspect(b"POST /x HTTP/1.1\r\nHost: a\r\n\r\npassword_reset=1&passport=2", 80) is None
    assert inspect(b"POST /x HTTP/1.1\r\nHost: a\r\n\r\npassword=&user=a", 80) is None
    assert inspect(b"PASS " + SECRET.encode(), 8080) is None          # 포트가 다르면 FTP 로 보지 않음


def test_decoder_marks_plaintext_login_but_not_https():
    from scapy.all import Ether, IP, TCP, Raw
    from app.capture.decoder import Decoder
    d = Decoder(lambda: {"192.168.0.5"})
    body = f"POST /login HTTP/1.1\r\nHost: example.test\r\n\r\nid=a&pw={SECRET}".encode()
    frame = bytes(Ether() / IP(src="192.168.0.5", dst="203.0.113.9") / TCP(sport=50000, dport=80, flags="PA") / Raw(body))
    p = d.decode(1.0, len(frame), frame)
    assert p.cred_kind and p.cred_fields == "pw" and p.direction == "out" and SECRET not in repr(p)
    tls = bytes(Ether() / IP(src="192.168.0.5", dst="203.0.113.9") / TCP(sport=50001, dport=443, flags="PA") / Raw(b"\x17\x03\x03\x00\x20" + b"\x8f" * 32))
    assert not d.decode(2.0, len(tls), tls).cred_kind


def test_credential_event_is_high_and_stores_no_secret(engine):
    for p in sample.plaintext_login(T0): engine.handle_packet(p)
    row = engine.s.one("SELECT * FROM security_events WHERE rule_id='CRED-001'")
    ev = engine.get_event(row["id"])
    assert ev["severity"] == "높음" and ev["evidence"]["observed"]["fields"] == ["password"]
    assert "example.test/login" in ev["summary"] and ev["evidence"]["attack"]["id"] == "T1040"
    assert SECRET not in json.dumps(ev, ensure_ascii=False)
    assert "CRED-001" not in [s["rule_id"] for s in engine.suggestions()]   # 반복돼도 예외를 추천하지 않음


def test_encryption_summary_counts_plain_and_logins(engine):
    for p in sample.plaintext_login(T0): engine.handle_packet(p)
    engine.flush(T0 + 5)
    now = time.time()
    engine.s.execute("UPDATE flows SET last_seen=?", (now,)); engine.s.execute("UPDATE security_events SET last_seen=?", (now,))
    engine.s.execute("INSERT INTO flows(first_seen,last_seen,src_ip,src_port,dst_ip,dst_port,protocol,l7,remote_ip,remote_name,bytes_out)"
                  " VALUES(?,?,?,?,?,?,?,?,?,?,?)", (now, now, "192.168.0.5", 50000, "203.0.113.9", 443, "TCP", "TLS", "203.0.113.9", "secure.test", 10))
    d = TestClient(create_app(engine, lambda: None)).get("/api/encryption").json()
    assert d["encrypted"] >= 1 and d["plain"] >= 1
    assert d["logins"] and d["logins"][0]["fields"] == ["password"] and d["logins"][0]["where"] == "example.test/login"
    v = {x["host"]: x["verdict"] for x in d["sites"]}
    assert v["secure.test"] == "암호화 확인" and "평문" in v["45.33.32.156"]


def test_preview_masks_secrets_but_keeps_text():
    from app.capture.cleartext import preview
    post = f"POST /login HTTP/1.1\r\nHost: a.test\r\n\r\nuser=kim&password={SECRET}".encode()
    out = preview(post)
    assert SECRET.encode() not in out and b"user=***" in out and b"password=" + b"*" * len(SECRET) in out
    assert SECRET.encode() not in preview(f"PASS {SECRET}\r\n".encode(), 21)
    assert SECRET.encode() not in preview(f"a1 LOGIN kim {SECRET}\r\n".encode(), 143)
    assert b"dXNlcjpwdw==" not in preview(b"GET / HTTP/1.1\r\nAuthorization: Basic dXNlcjpwdw==\r\n\r\n")


def test_encryption_lists_encrypted_hosts(engine):
    now = time.time()
    engine.s.execute("INSERT INTO flows(first_seen,last_seen,src_ip,src_port,dst_ip,dst_port,protocol,l7,remote_ip,remote_name,bytes_out)"
                     " VALUES(?,?,?,?,?,?,?,?,?,?,?)", (now, now, "192.168.0.5", 50000, "203.0.113.9", 443, "TCP", "TLS", "203.0.113.9", "secure.test", 10))
    d = TestClient(create_app(engine, lambda: None)).get("/api/encryption").json()
    assert [(h["host"], h["protos"]) for h in d["sites"]] == [("secure.test", {"TLS": 1})]


def test_packet_search_matches_domain_of_whole_connection(engine):
    from app.analyzer.protocol import Packet
    SYN_, ACK_ = 0x02, 0x10
    pk = [Packet(T0, 74, "192.168.0.5", "203.0.113.9", 50000, 443, "TCP", "", SYN_, "out"),
          Packet(T0 + 0.1, 300, "192.168.0.5", "203.0.113.9", 50000, 443, "TCP", "TLS", 0x18, "out", sni="secure.test"),
          Packet(T0 + 0.2, 900, "203.0.113.9", "192.168.0.5", 443, 50000, "TCP", "TLS", ACK_, "in")]
    for p in pk: engine.handle_packet(p)
    got = engine.packets(100, q="secure.test")
    assert len(got) == 3 and all(g["remote_name"] == "secure.test" for g in got)


def test_packet_domain_known_from_db_after_restart(engine, cfg):
    from app.analyzer.protocol import Packet
    from app.main import Engine
    now = time.time()
    engine.s.execute("INSERT INTO flows(first_seen,last_seen,src_ip,src_port,dst_ip,dst_port,protocol,l7,remote_ip,remote_name,bytes_out)"
                     " VALUES(?,?,?,?,?,?,?,?,?,?,?)", (now, now, "192.168.0.5", 50000, "203.0.113.9", 443, "TCP", "TLS", "203.0.113.9", "old.test", 10))
    e2 = Engine(cfg, engine.s, replay=True, learning_hours=0)       # 재시작 흉내: 같은 DB, 새 엔진
    e2.local_ips = {sample.LOCAL}
    e2.handle_packet(Packet(T0, 900, "203.0.113.9", sample.LOCAL, 443, 50000, "TCP", "", 0x10, "in"))   # 핸드셰이크 없이 이어지는 패킷
    got = e2.packets(10, q="old.test")
    assert len(got) == 1 and got[0]["remote_guess"] == "old.test" and got[0]["remote_name"] == ""


def _tcp_frames(*segments, dport=80):
    from scapy.all import Ether, IP, TCP, Raw
    seq = 1000
    for i, b in enumerate(segments):
        yield 1.0 + i, bytes(Ether() / IP(src="192.168.0.5", dst="203.0.113.9") / TCP(sport=50000, dport=dport, seq=seq, flags="PA") / Raw(b))
        seq += len(b)


def test_login_detected_when_browser_splits_header_and_body():
    from app.capture.decoder import Decoder
    d = Decoder(lambda: {"192.168.0.5"})
    head = b"POST /login HTTP/1.1\r\nHost: a.test\r\nContent-Length: 40\r\n\r\n"
    a, b = [d.decode(ts, len(f), f) for ts, f in _tcp_frames(head, f"user=kim&password={SECRET}".encode())]
    assert not a.cred_kind and b.cred_where == "a.test/login" and b.cred_fields == "password" and b.l7 == "HTTP"
    assert SECRET not in repr(b)
    # 비밀번호 값이 다음 패킷까지 걸쳐도 뒷부분이 미리보기에 남지 않는다
    *_, tail = [d.decode(ts, len(f), f) for ts, f in _tcp_frames(head, b"user=kim&password=abc", SECRET.encode())]
    assert SECRET not in repr(tail)


def test_http_on_443_is_not_called_encrypted():
    from app.capture.decoder import Decoder
    ts, f = next(_tcp_frames(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n", dport=443))
    assert Decoder(lambda: {"192.168.0.5"}).decode(ts, len(f), f).l7 == "HTTP"


def test_password_field_names_and_masking():
    from app.capture.cleartext import password_fields, preview
    for n in ("password", "userPassword", "user_pw", "userPw", "passwd1", "loginPwd", "mb_password", "user[password]", "user%5Bpassword%5D", "password_confirm", "pass"):
        assert password_fields(f"id=a&{n}=x1".encode()), n
    for n in ("password_reset", "passport", "bypass", "page", "compass"):
        assert not password_fields(f"id=a&{n}=x1".encode()), n
    assert password_fields(b'--x\r\nContent-Disposition: form-data; name="password"\r\n\r\nabc\r\n--x') == ["password"]
    for raw, port in ((f"id=a&unknown={SECRET}", 0), (f"GET / HTTP/1.1\r\nCookie: sid={SECRET}\r\n\r\n", 0), (f'{{"pin":"{SECRET}"}}', 0),
                      (f"AUTH PLAIN {SECRET}\r\n", 25), (f"{SECRET}\r\n", 587), (SECRET, 23), (f"PASS {SECRET}\r\n", 21),
                      (f'name="password"\r\n\r\n{SECRET}\r\n', 0), (f"Authorization: Bearer {SECRET}\r\n", 0)):
        assert SECRET not in preview(raw.encode(), port).decode(), raw


def test_shared_ip_keeps_each_connections_own_domain(engine):
    from app.analyzer.protocol import Packet
    for i, host in enumerate(("one.test", "two.test")):
        engine.handle_packet(Packet(T0 + i, 300, sample.LOCAL, "203.0.113.9", 50000 + i, 443, "TCP", "TLS", 0x18, "out", sni=host))
    assert [p["sport"] for p in engine.packets(10, q="one.test")] == [50000]


def test_encryption_ignores_connections_without_data(engine):
    now = time.time()
    engine.s.execute("INSERT INTO flows(first_seen,last_seen,src_ip,src_port,dst_ip,dst_port,protocol,l7,remote_ip,remote_name,bytes_out)"
                     " VALUES(?,?,?,?,?,?,?,?,?,?,?)", (now, now, "192.168.0.5", 50000, "203.0.113.9", 443, "TCP", "", "203.0.113.9", "", 74))
    d = TestClient(create_app(engine, lambda: None)).get("/api/encryption").json()
    assert d["encrypted"] == 0 and d["sites"] == []


def test_different_login_pages_on_same_server_are_separate_events(engine):
    for i, (where, field) in enumerate((("a.test/login", "password"), ("b.test/login", "password"), ("a.test/login", "loginpwd"), ("a.test/login", "password"))):
        p, = sample.plaintext_login(T0 + i); p.cred_where, p.cred_fields = where, field; engine.handle_packet(p)
    assert engine.s.one("SELECT COUNT(*) n FROM security_events WHERE rule_id='CRED-001'")["n"] == 3


def test_site_verdicts(engine):
    now = time.time()
    def flow(host, l7, port):
        engine.s.execute("INSERT INTO flows(first_seen,last_seen,src_ip,src_port,dst_ip,dst_port,protocol,l7,remote_ip,remote_name,bytes_out)"
                         " VALUES(?,?,?,?,?,?,?,?,?,?,?)", (now, now, "192.168.0.5", 50000, "203.0.113.9", port, "TCP", l7, "203.0.113.9", host, 10))
    flow("enc.test", "TLS", 443); flow("mix.test", "TLS", 443); flow("mix.test", "HTTP", 80); flow("plain.test:8000", "HTTP", 8000); flow("example.test", "HTTP", 80)
    p, = sample.plaintext_login(now); engine.handle_packet(p)
    c = TestClient(create_app(engine, lambda: None))
    v = {x["host"]: x["verdict"] for x in c.get("/api/encryption").json()["sites"]}
    assert (v["enc.test"], v["mix.test"], v["plain.test"], v["example.test"]) == ("암호화 확인", "일부 평문", "평문", "평문 로그인")
    assert c.post("/api/sitecheck", json={"host": "never-visited.test"}).status_code == 404


def test_login_path_detected_even_with_unknown_or_encrypted_fields():
    from app.capture.cleartext import inspect
    from app.capture.decoder import Decoder
    assert "로그인 주소" in inspect(b"POST /member/login.do HTTP/1.1\r\nHost: a.test\r\n\r\nencData=9f8a7b", 80)[0]
    for path in (b"/blog/post", b"/catalog/insert", b"/longing", b"/ocsp", b"/signing"):
        assert inspect(b"POST " + path + b" HTTP/1.1\r\nHost: login.test\r\n\r\nx=1", 80) is None, path
    d = Decoder(lambda: {"192.168.0.5"})
    a, b = [d.decode(ts, len(f), f) for ts, f in _tcp_frames(b"POST /login HTTP/1.1\r\nHost: a.test\r\n\r\n", b"encData=9f8a7b")]
    assert not a.cred_kind and "로그인 주소" in b.cred_kind


def test_packet_headers_are_shown_with_secrets_masked():
    from app.capture.headers import layers
    req = f"GET /a?token={SECRET} HTTP/1.1\r\nHost: a.test\r\nCookie: sid={SECRET}\r\nAuthorization: Bearer {SECRET}\r\nX-Api-Key: {SECRET}\r\nReferer: http://a.test/?k={SECRET}\r\nAccept: */*\r\n\r\n"
    _, f = next(_tcp_frames(req.encode()))
    ls = {x["name"]: dict(x["fields"]) for x in layers(f)}
    assert list(ls) == ["이더넷", "IPv4", "TCP", "HTTP"] and ls["IPv4"]["TTL"] == "64" and ls["TCP"]["플래그"] == "ACK PSH"
    assert ls["HTTP"]["Host"] == "a.test" and ls["HTTP"]["Accept"] == "*/*" and SECRET not in json.dumps(ls)
    assert layers(f[:40]) is not None and layers(b"") == []


def test_tls_hello_headers():
    import ssl
    from app.capture.headers import layers
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    ctx = ssl.create_default_context(); ctx.set_alpn_protocols(["h2"])
    o = ctx.wrap_bio(inc, out, server_hostname="secure.test")
    try: o.do_handshake()
    except ssl.SSLWantReadError: pass
    _, f = next(_tcp_frames(out.read(), dport=443))
    t = {x["name"]: dict(x["fields"]) for x in layers(f)}["TLS"]
    assert t["핸드셰이크"] == "ClientHello" and t["서버 이름(SNI)"] == "secure.test" and t["응용 프로토콜(ALPN)"] == "h2" and "TLS 1.3" in t["지원 버전"]


def test_encryption_algorithm_judges_content_not_port():
    import os
    from app.capture.decoder import Decoder, is_text
    def l7(body, port):
        ts, f = next(_tcp_frames(body, dport=port)); return Decoder(lambda: {"192.168.0.5"}).decode(ts, len(f), f).l7
    tls = b"\x17\x03\x03\x04\x00" + os.urandom(1024)
    assert l7(tls, 9999) == l7(tls, 443) == l7(os.urandom(1024), 443) == "TLS"       # 443 은 레코드 중간부터 봐도 TLS
    assert l7(b"user kim logged in from office", 443) == l7(b"user kim logged in from office", 9999) == "TEXT"
    assert l7(os.urandom(1024), 9999) == "BIN" and l7(b"SSH-2.0-OpenSSH_9.9\r\n", 2222) == "SSH"
    assert is_text("안녕하세요 로그인 정보입니다".encode())
    assert not any(is_text(os.urandom(64)) for _ in range(20000))                    # 암호문을 평문으로 오판하지 않음


def test_starttls_flow_becomes_encrypted_and_unknown_is_not_called_safe(engine):
    from app.analyzer.protocol import Packet
    now = time.time()
    for i, (port, l7) in enumerate(((587, "TEXT"), (587, "TLS"), (9999, "BIN"))):
        engine.handle_packet(Packet(now + i, 300, sample.LOCAL, "203.0.113.9" if port == 587 else "203.0.113.10", 50000, port, "TCP", l7, 0x18, "out"))
    engine.flush(now + 5)
    v = {x["host"]: x["verdict"] for x in TestClient(create_app(engine, lambda: None)).get("/api/encryption").json()["sites"]}
    assert v == {"203.0.113.9": "암호화 확인", "203.0.113.10": "판별 불가"}


def test_redirect_to_https_is_not_plaintext_but_real_http_content_is():
    from app.analyzer.flow import FlowTable
    from app.capture.decoder import Decoder
    from scapy.all import Ether, IP, TCP, Raw
    def run(*responses):
        d, t = Decoder(lambda: {"192.168.0.5"}), FlowTable()
        _, f = next(_tcp_frames(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")); t.update(d.decode(1.0, len(f), f))
        for i, r in enumerate(responses):
            f = bytes(Ether() / IP(src="203.0.113.9", dst="192.168.0.5") / TCP(sport=80, dport=50000, seq=1 + i * 1000, flags="PA") / Raw(r))
            t.update(d.decode(2.0 + i, len(f), f))
        return next(iter(t.flows.values())).l7
    to, ok = b"HTTP/1.1 301 Moved\r\nServer: x\r\nLocation: https://a.test/\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\nhello"
    assert run(to) == "HTTP→HTTPS" and run(ok) == run(to, ok) == run(ok, to) == "HTTP"
    assert run(b"HTTP/1.1 302 Found\r\nLocation: http://a.test/b\r\n\r\n") == "HTTP"


def test_mid_stream_fragment_on_known_tls_port_does_not_change_verdict(engine):
    from app.analyzer.protocol import Packet
    now = time.time()
    for i, (ip, port, l7) in enumerate((("203.0.113.9", 5000, "TLS"), ("203.0.113.9", 5000, "BIN"), ("203.0.113.8", 5000, "TLS"), ("203.0.113.8", 6000, "BIN"))):
        engine.handle_packet(Packet(now + i, 300, sample.LOCAL, ip, 50000 + i, port, "TCP", l7, 0x18, "out"))
    engine.flush(now + 5)
    v = {x["host"]: x["verdict"] for x in TestClient(create_app(engine, lambda: None)).get("/api/encryption").json()["sites"]}
    assert v == {"203.0.113.9": "암호화 확인", "203.0.113.8": "판별 불가"}
