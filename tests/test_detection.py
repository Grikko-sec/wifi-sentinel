from app import sample
from app.analyzer.explanation import explain_packet
from app.analyzer.protocol import Packet, parse_tshark_line, TSHARK_FIELDS
T0 = 1_700_000_000.0


def rules(e):
    return {r["rule_id"] for r in e.s.query("SELECT rule_id FROM security_events")}


def feed(e, pk):
    for p in pk: e.handle_packet(p)


def test_normal_traffic_only_info_events(engine):
    feed(engine, sample.normal_traffic(T0, 120)); engine.tick(T0 + 9999)
    assert rules(engine) <= {"FLOW-001"}


def test_portscan(engine):
    feed(engine, sample.portscan(T0)); assert "PORTSCAN-001" in rules(engine)


def test_portscan_below_threshold_not_flagged(engine):
    feed(engine, sample.portscan(T0, ports=5)); assert "PORTSCAN-001" not in rules(engine)


def test_arp_gateway_change(engine):
    feed(engine, sample.normal_traffic(T0, 3) + sample.arp_spoof(T0 + 10))
    ev = engine.s.one("SELECT * FROM security_events WHERE rule_id='ARP-001'")
    assert ev and ev["severity"] in ("주의", "높음", "긴급")


def test_dns_burst_and_tunnel(engine):
    feed(engine, sample.normal_traffic(T0, 300))
    feed(engine, sample.dns_burst(T0 + 400, 260) + sample.dns_tunnel(T0 + 500)); engine.tick(T0 + 9999)
    assert {"DNS-001", "DNS-002"} <= rules(engine)


def test_beacon(engine):
    feed(engine, sample.beacon(T0)); assert "BEACON-001" in rules(engine)


def test_tcp_failures(engine):
    feed(engine, sample.tcp_failures(T0)); engine.tick(T0 + 9999); assert "TCP-001" in rules(engine)


def test_flow001_suppressed_during_learning(engine):
    engine.detectors.learning_until = T0 + 10 ** 6
    feed(engine, sample.normal_traffic(T0, 10)); assert "FLOW-001" not in rules(engine)
    assert "142.250.76.110" in engine.baseline.known_dests or engine.baseline.known_dests


def test_dedupe_merges_repeats(engine):
    feed(engine, sample.portscan(T0) + sample.portscan(T0 + 100))
    rows = engine.s.query("SELECT count FROM security_events WHERE rule_id='PORTSCAN-001'")
    assert len(rows) == 1 and rows[0]["count"] >= 2


def test_allowlist_suppresses(engine):
    engine.s.execute("INSERT INTO allowlist_rules(match_type,match_value,created_at) VALUES('rule','PORTSCAN-001',0)")
    feed(engine, sample.portscan(T0)); assert "PORTSCAN-001" not in rules(engine)


def test_disable_rule(engine):
    engine.update_detector("PORTSCAN-001", {"enabled": False})
    feed(engine, sample.portscan(T0)); assert "PORTSCAN-001" not in rules(engine)


def test_event_has_evidence_and_status(engine):
    feed(engine, sample.portscan(T0)); ev = engine.get_event(engine.s.one("SELECT id FROM security_events")["id"])
    assert ev["evidence"]["scoring"] and ev["evidence"]["false_positive_note"] and ev["status"] == "미확인"
    engine.set_status(ev["id"], "정상"); assert engine.get_event(ev["id"])["status"] == "정상"


def test_telegram_sent_and_token_not_stored(engine):
    feed(engine, sample.portscan(T0))
    for t in engine.notifier.threads: t.join(2)
    assert engine.notifier.sender.calls and "PORTSCAN-001" in engine.notifier.sender.calls[0]
    dump = str(engine.s.query("SELECT * FROM event_notifications")) + str(engine.s.query("SELECT * FROM security_events"))
    assert "SECRET-TOKEN" not in dump


def test_flow_aggregation_and_flush(engine):
    feed(engine, sample.normal_traffic(T0, 5)); engine.flush(T0 + 1000)
    f = engine.s.query("SELECT * FROM flows WHERE protocol='TCP'")[0]
    assert f["packets_in"] > 0 and f["packets_out"] > 0 and f["bytes_out"] > 0
    assert engine.s.query("SELECT 1 FROM dns_queries")


def test_parse_tshark_line_tcp_syn():
    f = [""] * len(TSHARK_FIELDS)
    f[0], f[1], f[2], f[3], f[6], f[7], f[10], f[11] = "1700000000.5", "74", "10.0.0.2", "1.2.3.4", "5000", "443", "0x0002", "TCP"
    p = parse_tshark_line("\t".join(f), {"10.0.0.2"})
    assert p.proto == "TCP" and p.direction == "out" and p.is_syn_only and p.dport == 443


def test_explanation_distinguishes_observed_and_uncertain():
    p = Packet(T0, 100, "192.168.10.180", "93.184.216.34", 5000, 443, "TCP", "TLS", 0x10, "out", sni="example.com")
    e = explain_packet(p)
    assert "암호화" in e["meaning"] and "추정" in e["uncertainty"] and "example.com" in e["meaning"]


def test_hacking_indicators(engine):
    feed(engine, sample.brute_force(T0) + sample.host_sweep(T0 + 100) + sample.suspicious_port(T0 + 200) + sample.cleartext(T0 + 210))
    assert {"BRUTE-001", "HOSTSWEEP-001", "SUSPORT-001", "CLEARTEXT-001"} <= rules(engine)
    ev = engine.get_event(engine.s.one("SELECT id FROM security_events WHERE rule_id='BRUTE-001'")["id"])
    assert ev["evidence"]["attack"]["id"] == "T1110" and ev["remote_ip"] == "45.33.32.156" and ev["severity"] in ("높음", "주의")


def test_few_ssh_attempts_not_flagged(engine):
    feed(engine, sample.brute_force(T0, n=3)); assert "BRUTE-001" not in rules(engine)


def test_normal_https_not_suspicious(engine):
    feed(engine, sample.normal_traffic(T0, 60)); assert not rules(engine) & {"BRUTE-001", "HOSTSWEEP-001", "SUSPORT-001", "CLEARTEXT-001"}
