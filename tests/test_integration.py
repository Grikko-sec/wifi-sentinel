import os, queue, subprocess, sys, time
import pytest
from app.capture import interfaces
from app.capture.packet_capture import CaptureWorker
from app.capture.pcap_rotation import PcapRing
from app.config import DEFAULTS

BINS = interfaces.binaries(DEFAULTS["wireshark_dir"])
needs_tshark = pytest.mark.skipif(not BINS["tshark"], reason="TShark 없음(선택 기능)")


@pytest.fixture
def pcap(tmp_path):
    out = tmp_path / "sample.pcap"
    subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(__file__), "make_sample_pcap.py"), str(out)], check=True, cwd=os.path.dirname(os.path.dirname(__file__)),
                   env={**os.environ, "PYTHONPATH": os.path.dirname(os.path.dirname(__file__))})
    return str(out)


def replay(engine, pcap, **kw):
    q = queue.Queue(); w = CaptureWorker(kw.get("tshark"), "en0", "", q, lambda: {"192.168.10.180"}, read_file=pcap)
    w.run()  # 동기 실행: 파일 재생
    assert w.status == "finished" and w.packets_seen >= 35 and w.parse_errors == 0
    pk = []
    while not q.empty():
        pk.append(q.get()); engine.handle_packet(pk[-1])
    return pk


def check_detected(engine):
    rules = {r["rule_id"] for r in engine.s.query("SELECT rule_id FROM security_events")}
    assert {"PORTSCAN-001", "ARP-001"} <= rules
    assert engine.proto["TCP"] == 30 and engine.l7["DNS"] == 3


def test_native_replay_detects_portscan_and_arp(engine, pcap):
    """Wireshark 없이(내장 디코더) 샘플 PCAP 에서 포트스캔/ARP 스푸핑을 탐지."""
    replay(engine, pcap)
    check_detected(engine)


@needs_tshark
def test_tshark_replay_detects_portscan_and_arp(engine, pcap):
    replay(engine, pcap, tshark=BINS["tshark"])
    check_detected(engine)


@needs_tshark
def test_native_decoder_matches_tshark(engine, pcap):
    a = replay(engine, pcap); b = replay(engine, pcap, tshark=BINS["tshark"])
    assert len(a) == len(b)
    for x, y in zip(a, b):
        for f in ("src", "dst", "sport", "dport", "proto", "tcp_flags", "length", "dns_query", "dns_qtype", "arp_op", "arp_sender_mac", "direction"):
            assert getattr(x, f) == getattr(y, f), (f, x, y)


def test_evidence_extract_from_ring(tmp_path, pcap):
    ring_dir = tmp_path / "ring"; ring_dir.mkdir()
    import shutil; shutil.copy(pcap, ring_dir / "ring.pcap0")
    cfg = {**DEFAULTS["pcap"], "pre_seconds": 10 ** 9, "post_seconds": 10 ** 9}  # 샘플 시각(2023)을 포함하도록 넓은 구간
    r = PcapRing(BINS["tcpdump"], "en0", "", ring_dir, tmp_path / "ev", cfg)
    out = r.extract(1, time.time())
    assert out and out.endswith("event_1.pcap")
    from app.capture.pcapfile import PcapReader
    with open(out, "rb") as f:
        assert len(list(PcapReader(f))) == 35
    cfg["pre_seconds"] = 5; cfg["post_seconds"] = 5          # 구간을 좁히면 해당 구간의 패킷만 남는다
    n = len(list(PcapReader(open(PcapRing(None, "en0", "", ring_dir, tmp_path / "ev2", cfg).extract(2, 1_700_000_000.0 + 1.0), "rb"))))
    assert 0 < n < 35


def test_live_capture_smoke(engine):
    """실제 en0 캡처 5초 스모크 — BPF 권한이 없으면 오류 상태가 '표시'되는지 확인."""
    q = queue.Queue(); w = CaptureWorker(None, "en0", "", q, lambda: set(), tcpdump=BINS["tcpdump"])
    w.start(); time.sleep(5); status, err, seen = w.status, w.error, w.packets_seen; w.stop(); w.join(5)
    assert status in ("running", "error")
    print("live:", status, seen, err)
    if status == "running":
        assert seen > 0
