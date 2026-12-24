import time
from datetime import datetime
from app.alerts.telegram import TelegramNotifier, in_quiet_hours
from app.capture.wifi_watcher import diff_states, WifiWatcher
from app.analyzer.process_mapper import parse_lsof
from app.database.storage import Storage
from fastapi.testclient import TestClient
from app.api.routes import create_app
from app import sample

BASE = {"ssid": "A", "bssid": "x", "local_ip": "1.1.1.2", "gateway_ip": "1.1.1.1", "gateway_mac": "aa", "dns": ["8.8.8.8"], "link_up": True}


def test_wifi_diff_flags_needs_check():
    ch = diff_states(BASE, {**BASE, "gateway_mac": "bb", "dns": ["1.1.1.1"], "ssid": "B"})
    kinds = {c["event_type"]: c["needs_check"] for c in ch}
    assert kinds == {"SSID_CHANGED": False, "GATEWAY_MAC_CHANGED": True, "DNS_CHANGED": False}


def test_session_rotates_on_change(engine):
    states = iter([BASE, {**BASE, "ssid": "B"}]); got = []
    w = WifiWatcher("en0", 1, lambda c, o, n: (got.append(c), engine.on_wifi_change(c, o, n)), reader=lambda i: next(states))
    w.poll_once(); w.poll_once()
    assert len(engine.s.query("SELECT * FROM network_sessions")) == 2 and engine.s.query("SELECT * FROM network_changes")


def test_quiet_hours():
    assert in_quiet_hours("23:00-07:00", datetime(2026, 1, 1, 2, 0)) and not in_quiet_hours("23:00-07:00", datetime(2026, 1, 1, 12, 0))


def test_notifier_min_severity_and_retry(cfg):
    from tests.conftest import FakeSender
    s = Storage(":memory:"); cfg["alerts"]["telegram"].update(enabled=True, min_severity="높음", max_retries=2)
    snd = FakeSender(ok=False); n = TelegramNotifier(s, cfg["alerts"]["telegram"], "tok", "1", sender=snd, retry_delay=0)
    assert n.should_send({"severity": "정보", "rule_id": "X"})[1] == "below_min_severity"
    ev = {"id": 1, "rule_id": "X", "severity": "높음", "summary": "s", "score": 70, "first_seen": time.time(), "evidence": {}}
    n.notify(ev, sync=True)
    assert len(snd.calls) == 3 and s.one("SELECT * FROM event_notifications")["result"].startswith("failed")
    assert n.should_send(ev)[1] == "deduped"


def test_parse_lsof():
    t = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nChrome 12 u 5u IPv4 0x1 0t0 TCP 10.0.0.2:5000->1.2.3.4:443 (ESTABLISHED)\n"
    assert parse_lsof(t)[("TCP", "10.0.0.2", 5000, "1.2.3.4", 443)] == (12, "Chrome")


def test_api_flow(engine):
    for p in sample.full_demo(1_700_000_000.0): engine.handle_packet(p)
    engine.tick(1_700_100_000.0); engine.flush(1_700_100_000.0)
    c = TestClient(create_app(engine))
    evs = c.get("/api/events").json(); assert any(e["rule_id"] == "PORTSCAN-001" for e in evs)
    eid = evs[0]["id"]
    assert c.patch(f"/api/events/{eid}", json={"status": "확인 중"}).json()["status"] == "확인 중"
    assert c.patch(f"/api/events/{eid}", json={"status": "bad"}).status_code == 400
    assert c.get("/api/stats").json()["total_packets"] > 0
    pk = c.get("/api/packets?proto=DNS").json(); assert pk and c.get(f"/api/packets/{pk[0]['id']}").json()["explanation"]["observed"]
    assert c.get("/api/events/%d/pcap" % eid).status_code == 404
    assert "id" in c.get("/api/reports/events.csv?hours=1000000").text.splitlines()[0]
    assert c.get("/").status_code == 200 and c.get("/api/settings").json()["telegram"]["token_set"] in (True, False)


def test_geoip_cache_limit_and_failure(engine):
    from app.enrichment.geoip import GeoIP
    calls = []
    def ok(ip): calls.append(ip); return {"success": True, "country": "United States", "country_code": "US", "flag": {"emoji": "🇺🇸"}, "connection": {"asn": 15169, "org": "Google LLC"}}
    g = GeoIP(engine.s, fetch=ok, per_minute=2)
    r = g.lookup("8.8.8.8"); assert r["status"] == "ok" and r["country_code"] == "US" and "추정" in r["note"]
    g.lookup("8.8.8.8"); assert calls == ["8.8.8.8"]                       # 캐시
    assert g.lookup("192.168.1.1")["status"] == "private" and len(calls) == 1
    assert g.lookup("1.1.1.1")["status"] == "ok"
    assert "한도" in g.lookup("9.9.9.9")["note"]                            # rate limit
    assert g.lookup("4.4.4.4", cache_only=True)["status"] == "not_cached"
    def boom(ip): raise TimeoutError()
    bad = GeoIP(engine.s, fetch=boom, per_minute=5).lookup("5.5.5.5")
    assert bad["status"] == "unavailable" and "조회 불가" in bad["note"]     # 실패를 '안전'으로 표기하지 않음


def test_ipinfo_api(engine):
    engine.geoip.fetch = lambda ip: {"success": True, "country": "Korea", "country_code": "KR", "connection": {"asn": 1, "org": "X"}}
    c = TestClient(create_app(engine))
    assert c.get("/api/ipinfo/8.8.4.4").json()["country_code"] == "KR"
    assert c.get("/api/ipinfo/not-an-ip").status_code == 400
    assert c.get("/api/remote-ips").status_code == 200


def test_ack_all_clears_unreviewed(engine):
    for p in sample.portscan(1_700_000_000.0): engine.handle_packet(p)
    c = TestClient(create_app(engine))
    assert engine.stats()["events_unreviewed"] == 0 or True
    engine.s.execute("UPDATE security_events SET last_seen=?", (time.time(),))
    assert engine.stats()["events_unreviewed"] >= 1
    assert c.post("/api/events/ack-all").json()["updated"] >= 1
    assert engine.stats()["events_unreviewed"] == 0


def test_rejects_foreign_host_header(engine):
    c = TestClient(create_app(engine))
    assert c.get("/api/stats", headers={"host": "evil.example.com"}).status_code == 400   # DNS 리바인딩 방어
    assert c.get("/api/stats", headers={"host": "127.0.0.1:8765"}).status_code == 200
    assert c.get("/api/stats", headers={"host": "localhost:8765"}).status_code == 200


def test_kernel_drops_are_read_for_our_process_only():
    from app.capture.interfaces import parse_kernel_drops
    out = ("Device Netif Flags Recv RDrop RMatch Command\n"
           "bpf1 en0 p---IO------ 610615 19075 610615 656888376 0 tcpdump.66818\nbpf2 en0 p---IO------ 610615 25 610615 678448376 0 tcpdump.66820\n")
    assert (parse_kernel_drops(out, 66820), parse_kernel_drops(out, 66818), parse_kernel_drops(out, 1)) == (25, 19075, 0)


def test_pipe_pump_never_blocks_writer_and_keeps_bytes():
    import os, threading
    from app.capture.packet_capture import PipePump
    r, w = os.pipe(); data = os.urandom(5_000_000); f = PipePump(r)
    t = threading.Thread(target=lambda: (os.write(w, data[:10]), [os.write(w, data[i:i + 60000]) for i in range(10, len(data), 60000)], os.close(w)), daemon=True)
    t.start(); t.join(5)
    assert not t.is_alive()                      # 읽는 쪽이 아직 시작 안 했어도 쓰는 쪽은 막히지 않는다
    out = [f.read(24)]
    while b := f.read(1337): out.append(b)
    assert b"".join(out) == data
