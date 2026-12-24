"""WiFi Sentinel 엔진: 수집 -> 정규화 -> 플로우 -> 탐지 -> 저장 -> 알림/API.
핵심 로직(handle_packet/tick)은 스레드·캡처 프로세스 없이도 동작하므로 샘플 데이터로 검증할 수 있다."""
from __future__ import annotations

import json
import logging
import os
import queue
import threading
import time
from collections import Counter, deque
from pathlib import Path

from .alerts.telegram import TelegramNotifier
from .analyzer.explanation import explain_packet
from .analyzer.flow import Flow, FlowTable
from .analyzer.process_mapper import ProcessMapper
from .analyzer.protocol import Packet, is_noise_ip, is_public
from .analyzer.signature import SignatureChecker, suspicious_path
from .capture.headers import layers
from .capture import interfaces
from .capture.packet_capture import CaptureWorker
from .capture.pcap_rotation import PcapRing
from .capture.wifi_watcher import WifiWatcher
from .config import load_config, telegram_secrets
from .database.storage import Storage
from .detector.baseline import Baseline
from .enrichment.geoip import GeoIP
from .enrichment.ip_reputation import IPReputation
from .detector.rules import DetectorEngine, Finding
from .detector.scoring import ATTACK, FALSE_POSITIVE_NOTES, TITLES, score_event, severity_of

log = logging.getLogger("sentinel")

ADVICE = {
    "PORTSCAN-001": "해당 IP 가 본인 장비/진단 도구인지 확인하세요. 외부 IP 라면 공유기 로그와 노출 포트를 점검하세요.",
    "ARP-001": "공유기 교체/AP 로밍 여부를 확인하세요. 해당 없다면 공유기 MAC 과 ARP 테이블을 대조하세요.",
    "DNS-001": "해당 시간대에 실행된 앱(업데이트 등)을 확인하세요.",
    "DNS-002": "해당 도메인을 사용하는 프로세스를 확인하세요. 보안 소프트웨어/CDN 이면 예외 등록하세요.",
    "FLOW-001": "목적지 도메인/소유자를 확인하고 업무상 예상된 통신이면 예외 등록하세요.",
    "TRAFFIC-001": "백업/동기화/다운로드 등 예상된 대용량 작업인지 확인하세요.",
    "BEACON-001": "연관 프로세스와 목적지를 확인하세요. 헬스체크/동기화 앱이면 예외 등록하세요.",
    "TCP-001": "공유기/회선 상태와 Wi-Fi 신호를 확인하세요.",
    "BRUTE-001": "해당 서비스(SSH/RDP 등)가 꼭 필요한지 확인하고, 불필요하면 끄세요. 필요하면 방화벽에서 접근 IP 를 제한하고 강한 비밀번호/키 인증을 쓰세요.",
    "HOSTSWEEP-001": "스캔을 수행한 기기/앱이 본인 것인지 확인하세요. 모르는 기기라면 공유기에서 연결 기기 목록을 점검하세요.",
    "SUSPORT-001": "연결을 만든 프로세스와 목적지를 확인하세요. 모르는 프로세스라면 실행 경로·서명을 점검하고 보안 검사를 하세요.",
    "CLEARTEXT-001": "가능하면 SFTP/SSH/IMAPS 등 암호화 프로토콜로 바꾸세요.",
    "CRED-001": "https(자물쇠) 주소로 접속하세요. 이미 이 계정을 썼다면 비밀번호를 바꾸고, 같은 비밀번호를 쓰는 다른 사이트도 변경하세요. 사이트가 https 를 지원하지 않으면 로그인하지 마세요.",
}
STATUSES = ["미확인", "확인 중", "정상", "조치 완료"]
ALLOW_TYPES = {"ip", "domain", "rule", "process", "rule_ip", "rule_process"}
# 보안상 중요한 규칙은 '자주 반복된다'는 이유만으로 예외를 추천하지 않는다 (수동 등록은 가능)
NEVER_SUGGEST = {"ARP-001", "BRUTE-001", "PORTSCAN-001", "SUSPORT-001", "CRED-001"}


class Engine:
    def __init__(self, cfg: dict | None = None, storage: Storage | None = None, notifier: TelegramNotifier | None = None,
                 replay: bool = False, learning_hours: float | None = None):
        self.cfg = cfg or load_config()
        self.replay = replay
        self.data_dir = Path(self.cfg["data_dir"])
        self.s = storage or Storage(self.data_dir / "sentinel.db")
        self.lock = threading.RLock()
        self.q: "queue.Queue[Packet]" = queue.Queue(self.cfg["queue_size"])
        self.flows = FlowTable()
        self.mapper = ProcessMapper(self.cfg["process_map_seconds"])
        en = self.cfg.get("enrichment", {})
        self.geoip = GeoIP(self.s, enabled=en.get("geoip", True))
        self.rep = IPReputation(self.s, daily_limit=en.get("abuseipdb_daily_limit", 900), enabled=en.get("reputation", True))
        self.sigs = SignatureChecker()
        self.baseline = Baseline()
        self.baseline.load(self.s)
        self.overrides()
        hours = self.cfg["baseline"]["learning_hours"] if learning_hours is None else learning_hours
        started = self.s.get_setting("baseline_started")
        if started is None:
            started = time.time()
            self.s.set_setting("baseline_started", started)
        learning_until = 0.0 if replay or hours == 0 else started + hours * 3600
        self.detectors = DetectorEngine(self.cfg["detectors"], self.baseline, learning_until, self._gateway)
        tok, chat = telegram_secrets()
        self.notifier = notifier or TelegramNotifier(self.s, self.cfg["alerts"]["telegram"], tok, chat)
        self.iface = self.cfg["interface"] if self.cfg["interface"] != "auto" else interfaces.wifi_interface()
        self.bins = interfaces.binaries(self.cfg["wireshark_dir"])
        self.ring: PcapRing | None = None
        self.capture: CaptureWorker | None = None
        self.watcher: WifiWatcher | None = None
        self.net: dict = {}
        self.session_id: int | None = None
        self.local_ips: set[str] = set()
        # 통계
        self.kernel_drops = 0
        self.recent: deque = deque(maxlen=20000)
        # 외부 IP -> 관측된 도메인(패킷 목록 검색/표시용). 재시작 전에 맺어진 연결은 핸드셰이크를 못 보므로 DB 의 기록으로 채운다.
        self.ip_names: dict[str, str] = {r["remote_ip"]: r["remote_name"] for r in self.s.query(
            "SELECT remote_ip, remote_name FROM flows WHERE remote_name<>'' AND remote_ip<>'' AND last_seen>? ORDER BY last_seen ASC",
            (time.time() - 7 * 86400,))}
        self.pkt_id = 0
        self.proto = Counter()
        self.l7 = Counter()
        self.series: deque = deque(maxlen=600)       # (sec, pkts, bytes_in, bytes_out)
        self.minute_stats: dict[int, list[int]] = {}  # minute -> [pkts, in, out, dns]
        self.total_packets = 0
        self.last_ts = 0.0
        self.subscribers: list = []
        self.background = None                       # 데스크톱 앱에서만 설정됨 (app/background.py)
        self.event_index: dict[tuple, int] = {}
        self.quiet_traffic_until = 0.0               # 속도 측정 중/직후에는 '통신량 급증'을 이벤트로 만들지 않는다
        self.dns_buf: list = []
        self.health_note = ""
        self._last_flush = self._last_health = self._last_cleanup = self._last_tick = 0.0
        self._last_capture_alert = 0.0
        self.threads: list[threading.Thread] = []
        self._halt = threading.Event()

    # ------------------------------------------------------------------ 설정
    def overrides(self) -> None:
        """UI 에서 저장한 탐지 규칙 설정(DB)을 YAML 위에 덮어쓴다."""
        saved = self.s.get_setting("detectors", {})
        for rid, vals in saved.items():
            if rid in self.cfg["detectors"]:
                self.cfg["detectors"][rid].update(vals)

    def update_detector(self, rid: str, vals: dict) -> dict:
        if rid not in self.cfg["detectors"]:
            raise KeyError(rid)
        cur = self.cfg["detectors"][rid]
        before = dict(cur)
        for k, v in vals.items():
            if k not in cur:
                continue
            if isinstance(cur[k], bool) == isinstance(v, bool) and isinstance(v, (bool, int, float)):
                cur[k] = v
        saved = self.s.get_setting("detectors", {})
        saved[rid] = cur
        self.s.set_setting("detectors", saved)
        changed = {k: [before[k], cur[k]] for k in cur if before.get(k) != cur[k]}
        if changed:
            self.s.audit("setting_change", "detector", rid, changed)
        return cur

    def _gateway(self):
        return self.net.get("gateway_ip"), self.net.get("gateway_mac")

    # ------------------------------------------------------------------ 핵심 처리
    def handle_packet(self, p: Packet) -> list[int]:
        """패킷 1건 처리. 생성/갱신된 이벤트 id 목록 반환."""
        with self.lock:
            if not p.direction:
                p.direction = "out" if p.src in self.local_ips else "in" if p.dst in self.local_ips else "other"
            self.total_packets += 1
            self.last_ts = max(self.last_ts, p.ts)
            self.proto[p.proto] += 1
            if p.l7:
                self.l7[p.l7] += 1
            sec = int(p.ts)
            if not self.series or self.series[-1][0] != sec:
                self.series.append([sec, 0, 0, 0])
            row = self.series[-1]
            row[1] += 1
            if p.direction == "in":
                row[2] += p.length
            else:
                row[3] += p.length
            m = self.minute_stats.setdefault(int(p.ts // 60) * 60, [0, 0, 0, 0])
            m[0] += 1
            m[1 if p.direction == "in" else 2] += p.length
            if p.l7 == "DNS" and not p.dns_response:
                m[3] += 1
            flow, new = (self.flows.update(p) if p.proto in ("TCP", "UDP", "ICMP") else (None, False))
            if flow is not None:
                if flow.process_confidence == "미확인" and (new or p.is_syn_only):
                    self._map_process(flow)
                if flow.process_name:
                    p.process = flow.process_name
                if flow.remote_name and flow.remote_ip:
                    if len(self.ip_names) > 20000:
                        self.ip_names.clear()
                    self.ip_names[flow.remote_ip] = flow.remote_name
                if p.l7 == "DNS":
                    self.dns_buf.append((flow, p))
            self.pkt_id += 1
            self.recent.append((self.pkt_id, p, flow))
            ids = []
            for f in self.detectors.on_packet(p, flow, new):
                ids.append(self._emit(f))
            return [i for i in ids if i]

    def tick(self, now: float | None = None) -> list[int]:
        with self.lock:
            now = now if now is not None else time.time()
            ids = [self._emit(f) for f in self.detectors.tick(now)]
            self._last_tick = now
            return [i for i in ids if i]

    def _map_process(self, flow: Flow) -> None:
        if flow.protocol not in ("TCP", "UDP"):
            return
        hit = self.mapper.lookup(flow.protocol, flow.local_ip, flow.local_port, flow.remote_ip, flow.remote_port)
        if not hit:
            return
        pid, name, conf = hit
        path = self.mapper.exe_path(pid)
        base = os.path.basename(path)
        if base and len(base) > len(name) and base.lower().startswith(name.lower()):
            name = base
        flow.process_id, flow.process_name, flow.process_confidence = pid, name, conf
        self.s.execute(
            "INSERT INTO processes(pid,name,executable_path,first_seen,last_seen) VALUES(?,?,?,?,?)"
            " ON CONFLICT(pid,name) DO UPDATE SET last_seen=excluded.last_seen",
            (pid, name, path, time.time(), time.time()))

    # ------------------------------------------------------------------ 이벤트
    def _find_allow(self, rule_id: str, ips: set, domains: set, procs: set, hit: bool = False) -> dict | None:
        """활성 예외 규칙 중 일치하는 것을 반환. hit=True 면 걸러낸 횟수를 집계."""
        ips = {i for i in ips if i}
        for r in self.s.active_allowlist():
            t, v = r["match_type"], r["match_value"]
            if t == "rule":
                ok = v == rule_id
            elif t == "ip":
                ok = v in ips
            elif t == "domain":
                ok = any(d == v or d.endswith("." + v) for d in domains)
            elif t == "process":
                ok = v in procs
            elif t in ("rule_ip", "rule_process"):
                rid, _, val = v.partition("|")
                ok = rid == rule_id and (val in ips if t == "rule_ip" else val in procs)
            else:
                ok = False
            if ok:
                if hit:
                    self.s.execute("UPDATE allowlist_rules SET hit_count=COALESCE(hit_count,0)+1, last_hit=? WHERE id=?", (time.time(), r["id"]))
                return r
        return None

    def _allowlisted(self, f: Finding) -> bool:
        return self._find_allow(f.rule_id, f.ips | {f.remote_ip}, f.domains, f.processes, hit=True) is not None

    def add_allow(self, match_type: str, value: str, reason: str = "", days: float | None = None) -> int:
        if match_type not in ALLOW_TYPES or not value:
            raise ValueError("match_type/match_value 오류")
        exp = time.time() + float(days) * 86400 if days else None
        rid = self.s.execute("INSERT INTO allowlist_rules(match_type,match_value,reason,created_at,expires_at,hit_count) VALUES(?,?,?,?,?,0)",
                             (match_type, value, reason, time.time(), exp))
        self.s.audit("allowlist_add", "allowlist", rid, {"type": match_type, "value": value, "reason": reason, "days": days})
        return rid

    def del_allow(self, rid: int) -> None:
        row = self.s.one("SELECT * FROM allowlist_rules WHERE id=?", (rid,))
        if row:
            self.s.execute("DELETE FROM allowlist_rules WHERE id=?", (rid,))
            self.s.audit("allowlist_delete", "allowlist", rid, {"type": row["match_type"], "value": row["match_value"], "hits": row.get("hit_count", 0)})

    def suggestions(self, limit: int = 20) -> list[dict]:
        """반복되거나 '정상'으로 표시된 이벤트를 예외 후보로 추천 (보안상 중요한 규칙 제외, 이미 등록된 것 제외)."""
        rows = self.s.query(
            "SELECT rule_id, dedupe_key, SUM(count) occ, COUNT(*) n, SUM(status='정상') normal, MIN(first_seen) first, MAX(last_seen) last,"
            " MAX(id) latest FROM security_events WHERE last_seen>? GROUP BY rule_id, dedupe_key", (time.time() - 30 * 86400,))
        out = []
        for r in rows:
            if r["rule_id"] in NEVER_SUGGEST:
                continue
            if not (r["n"] >= 2 or r["last"] - r["first"] >= 3600 or r["normal"]):
                continue
            ev = self.get_event(r["latest"])
            if not ev:
                continue
            ob = ev["evidence"]
            ips, procs, doms = {ev["remote_ip"]} - {""}, set(ob.get("process", [])), set(ob.get("domains", []))
            if self._find_allow(r["rule_id"], ips, doms, procs):
                continue
            if ev["remote_ip"]:
                mt, mv, label = "rule_ip", f"{r['rule_id']}|{ev['remote_ip']}", f"{TITLES.get(r['rule_id'], r['rule_id'])} · {ev['remote_ip']}"
            elif procs:
                p0 = sorted(procs)[0]
                mt, mv, label = "rule_process", f"{r['rule_id']}|{p0}", f"{TITLES.get(r['rule_id'], r['rule_id'])} · {p0}"
            else:
                continue
            why = ("사용자가 '정상'으로 표시한 이벤트입니다" if r["normal"] else
                   f"같은 패턴이 {r['n']}번 별도로 발생했고 총 {r['occ']}회 관측되었습니다")
            out.append({"rule_id": r["rule_id"], "title": TITLES.get(r["rule_id"], ""), "label": label, "match_type": mt, "match_value": mv,
                        "occurrences": r["occ"], "events": r["n"], "normal_marked": r["normal"], "first_seen": r["first"],
                        "last_seen": r["last"], "latest_event_id": r["latest"], "reason": why, "sample": ev["summary"],
                        "process": ev["process"]})
        out.sort(key=lambda x: (-x["normal_marked"], -x["occurrences"]))
        return out[:limit]

    def process_info(self, name: str) -> dict:
        """프로세스 이름 -> 실행 경로 + 코드 서명 요약."""
        row = self.s.one("SELECT executable_path FROM processes WHERE name=? AND executable_path<>'' ORDER BY last_seen DESC LIMIT 1", (name,))
        path = row["executable_path"] if row else ""
        sig = self.sigs.check(path) if path else {"status": "unknown", "label": "확인 불가", "signer": ""}
        return {"name": name, "path": path, "status": sig["status"], "label": sig["label"], "signer": sig.get("signer", ""),
                "suspicious_path": suspicious_path(path)}

    def _emit(self, f: Finding) -> int | None:
        if f.rule_id == "TRAFFIC-001" and time.time() < self.quiet_traffic_until:
            return None
        if f.flow is not None and f.flow.process_name:
            f.processes.add(f.flow.process_name)
        if self._allowlisted(f):
            return None
        key = (f.rule_id, f.dedupe_key)
        cooldown = self.cfg["alerts"]["telegram"]["dedupe_seconds"]
        prev = self.event_index.get(key)
        if prev is None:
            row = self.s.one("SELECT id, last_seen FROM security_events WHERE rule_id=? AND dedupe_key=? ORDER BY id DESC LIMIT 1",
                             (f.rule_id, f.dedupe_key))
            prev = row["id"] if row and f.ts - row["last_seen"] < cooldown else None
        if prev is not None:
            ev = self.s.one("SELECT * FROM security_events WHERE id=?", (prev,))
            if ev and f.ts - ev["last_seen"] < cooldown:
                self.s.execute("UPDATE security_events SET last_seen=?, count=count+1, summary=? WHERE id=?",
                               (max(f.ts, ev["last_seen"]), f.summary, prev))
                self._publish({"type": "event_update", "id": prev})
                return prev
        pinfo = [self.process_info(n) for n in sorted(f.processes)[:3]]
        extra = [(f"{pi['name']}: {pi['label']}", 10) for pi in pinfo if pi["status"] in ("unsigned", "invalid")]
        extra += [(f"{pi['name']}: 임시/다운로드 경로에서 실행", 5) for pi in pinfo if pi["suspicious_path"]]
        score, parts = score_event(f.rule_id, f.signals + extra + ([("프로세스 미확인", 5)] if f.flow is not None and not f.flow.process_name else []))
        sev = severity_of(score)
        evidence = {"observed": f.evidence, "scoring": parts, "false_positive_note": FALSE_POSITIVE_NOTES.get(f.rule_id, ""),
                    "advice": ADVICE.get(f.rule_id, ""), "process": sorted(f.processes), "process_info": pinfo, "domains": sorted(f.domains)[:5], "local_ip": f.local_ip,
                    "remote_ip": f.remote_ip, "remote_port": f.remote_port,
                    "attack": dict(zip(("id", "name", "tactic", "explain"), ATTACK[f.rule_id])) if f.rule_id in ATTACK else None,
                    "note": "아래 내용은 탐지 규칙이 관측한 사실이며, 악성 여부를 확정하지 않습니다."}
        flow_id = f.flow.db_id if f.flow is not None else None
        eid = self.s.execute(
            "INSERT INTO security_events(rule_id,severity,score,first_seen,last_seen,flow_id,summary,evidence_json,status,dedupe_key)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (f.rule_id, sev, score, f.ts, f.ts, flow_id, f.summary, json.dumps(evidence, ensure_ascii=False), "미확인", f.dedupe_key))
        self.event_index[key] = eid
        ev = self.get_event(eid)
        self._publish({"type": "event", "event": ev})
        if self.ring and self.ring.status == "running" and sev != "정보" and f.rule_id != "CRED-001":   # 참고용(정보)과, 비밀번호 원본이 담길 평문 로그인은 증거 PCAP 을 만들지 않는다
            self.ring.schedule_extract(eid, f.ts, self._set_pcap)
        if self.rep.can_lookup() and self.cfg["enrichment"].get("reputation_auto", True) and f.remote_ip and is_public(f.remote_ip):
            # 평판 조회는 네트워크 호출이라 별도 스레드에서 수행한 뒤 점수에 반영하고 알림을 보낸다
            threading.Thread(target=self._reputation_then_notify, args=(eid, f.remote_ip), daemon=True, name="reputation").start()
        else:
            self.notifier.notify(ev, self.cfg["alerts"]["dashboard_url"])
        return eid

    def _reputation_then_notify(self, eid: int, ip: str) -> None:
        try:
            r = self.rep.lookup(ip)
            row = self.s.one("SELECT score, evidence_json FROM security_events WHERE id=?", (eid,))
            if row and r.get("status") == "ok":
                ev_json = json.loads(row["evidence_json"])
                ev_json["reputation"] = r
                w = 25 if r["score"] >= 75 else 10 if r["score"] >= 25 else 0
                score = row["score"]
                if w:
                    ev_json["scoring"].append({"signal": f"AbuseIPDB 신뢰도 점수 {r['score']}% (신고 {r['reports']}건)", "weight": w})
                    score = min(100, score + w)
                self.s.execute("UPDATE security_events SET score=?, severity=?, evidence_json=? WHERE id=?",
                               (score, severity_of(score), json.dumps(ev_json, ensure_ascii=False), eid))
                self._publish({"type": "event_update", "id": eid})
        except Exception:  # noqa: BLE001
            log.exception("평판 조회 실패 (알림은 계속 진행)")
        finally:
            ev = self.get_event(eid)
            if ev:
                self.notifier.notify(ev, self.cfg["alerts"]["dashboard_url"])

    def _set_pcap(self, event_id: int, path: str | None) -> None:
        if path:
            self.s.execute("UPDATE security_events SET pcap_path=? WHERE id=?", (path, event_id))
            self._publish({"type": "event_update", "id": event_id})

    def get_event(self, eid: int) -> dict | None:
        r = self.s.one("SELECT * FROM security_events WHERE id=?", (eid,))
        return self._event_row(r) if r else None

    @staticmethod
    def _event_row(r: dict) -> dict:
        ev = dict(r)
        ev["evidence"] = json.loads(ev.pop("evidence_json") or "{}")
        ev["title"] = TITLES.get(ev["rule_id"], "")
        ev["local_ip"] = ev["evidence"].get("local_ip", "")
        ev["remote_ip"] = ev["evidence"].get("remote_ip", "")
        ev["remote_port"] = ev["evidence"].get("remote_port", 0)
        ev["process"] = ", ".join(ev["evidence"].get("process", [])) or ""
        return ev

    def set_status(self, eid: int, status: str, source: str = "ui") -> None:
        if status not in STATUSES:
            raise ValueError(status)
        row = self.s.one("SELECT status FROM security_events WHERE id=?", (eid,))
        if not row or row["status"] == status:
            return
        self.s.execute("UPDATE security_events SET status=? WHERE id=?", (status, eid))
        self.s.audit("status_change", "event", eid, {"from": row["status"], "to": status, "source": source})

    def ack_all(self) -> int:
        ids = [r["id"] for r in self.s.query("SELECT id FROM security_events WHERE status='미확인'")]
        for i in ids:
            self.set_status(i, "확인 중", source="ack_all")
        return len(ids)

    def history(self, eid: int) -> list[dict]:
        rows = self.s.query("SELECT ts, actor, action, detail FROM audit_log WHERE target_type='event' AND target_id=? ORDER BY ts, id", (str(eid),))
        return [{**r, "detail": json.loads(r["detail"] or "{}")} for r in rows]

    def audit_list(self, limit: int = 100, action: str = "") -> list[dict]:
        sql, par = "SELECT id, ts, actor, action, target_type, target_id, detail FROM audit_log", []
        if action:
            sql += " WHERE action=?"; par.append(action)
        rows = self.s.query(sql + " ORDER BY id DESC LIMIT ?", par + [limit])
        return [{**r, "detail": json.loads(r["detail"] or "{}")} for r in rows]

    # ------------------------------------------------------------------ Wi-Fi 변경
    def on_wifi_change(self, changes: list[dict], old: dict, new: dict) -> None:
        with self.lock:
            self.net = new
            if new.get("interface"):
                self.local_ips = interfaces.local_addresses(new["interface"]) | ({new["local_ip"]} if new.get("local_ip") else set())
            if changes or self.session_id is None:
                if self.session_id:
                    self.s.end_session(self.session_id)
                self.session_id = self.s.start_session(new)
                for c in changes:
                    self.s.add_change(self.session_id, c["event_type"] + (" (확인 필요)" if c["needs_check"] else ""), c["old"], c["new"])
                    self._publish({"type": "network_change", "change": c})
                    if c["event_type"] == "GATEWAY_MAC_CHANGED" and c["old"] and c["new"]:
                        self._emit(Finding("ARP-001", c["new"] and new.get("gateway_ip", "gw"),
                                           f"게이트웨이 MAC 이 {c['old']} → {c['new']} 로 변경되었습니다.", time.time(),
                                           {"ip": new.get("gateway_ip"), "old_mac": c["old"], "new_mac": c["new"], "is_gateway": True},
                                           [("게이트웨이 IP 의 MAC 변경", 15)], {new.get("gateway_ip", "")},
                                           remote_ip=new.get("gateway_ip", "")))

    # ------------------------------------------------------------------ 저장 (플로우/DNS/집계)
    def flush(self, now: float | None = None) -> None:
        with self.lock:
            now = now if now is not None else time.time()
            for f in self.flows.evict(now):
                f.dirty = True
                self._save_flow(f)
            for f in self.flows.flows.values():
                if f.dirty:
                    self._save_flow(f)
            rows = []
            for flow, p in self.dns_buf:
                if not p.dns_query or p.dns_query.endswith(".local"):      # 이름 없는 응답, mDNS(기기 탐색)는 저장하지 않는다
                    continue
                rows.append((flow.db_id, p.ts, p.dns_query, p.dns_qtype, p.dns_rcode if p.dns_response else "",
                             json.dumps(p.dns_answers.split(",") if p.dns_answers else [])))
            self.dns_buf.clear()
            cutoff = int(now // 60) * 60 - 120
            done = [m for m in self.minute_stats if m < cutoff]
            with self.s._lock:  # noqa: SLF001
                self.s.conn.executemany("INSERT INTO dns_queries(flow_id,observed_at,query_name,query_type,response_code,answer_json)"
                                        " VALUES(?,?,?,?,?,?)", rows)
                for m in done:
                    v = self.minute_stats.pop(m)
                    self.s.conn.execute(
                        "INSERT INTO traffic_stats(bucket,packets,bytes_in,bytes_out,dns) VALUES(?,?,?,?,?) ON CONFLICT(bucket) DO UPDATE SET"
                        " packets=packets+excluded.packets, bytes_in=bytes_in+excluded.bytes_in, bytes_out=bytes_out+excluded.bytes_out, dns=dns+excluded.dns",
                        (m, *v))
                self.s.conn.commit()
            self.baseline.save(self.s)

    def _save_flow(self, f: Flow) -> None:
        if is_noise_ip(f.remote_ip):          # 기기 탐색용 멀티캐스트 등은 저장하지 않는다 (메모리 탐지에는 그대로 사용)
            f.dirty = False
            return
        pid = None
        if f.process_id:
            row = self.s.one("SELECT id FROM processes WHERE pid=? AND name=?", (f.process_id, f.process_name))
            pid = row["id"] if row else None
        if f.db_id is None:
            f.db_id = self.s.execute(
                "INSERT INTO flows(session_id,first_seen,last_seen,src_ip,src_port,dst_ip,dst_port,protocol,l7,packets_in,packets_out,"
                "bytes_in,bytes_out,process_id,process_confidence,remote_ip,remote_name) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (self.session_id, f.first_seen, f.last_seen, f.src_ip, f.src_port, f.dst_ip, f.dst_port, f.protocol, f.l7,
                 f.packets_in, f.packets_out, f.bytes_in, f.bytes_out, pid, f.process_confidence, f.remote_ip, f.remote_name))
        else:
            self.s.execute("UPDATE flows SET last_seen=?, l7=?, packets_in=?, packets_out=?, bytes_in=?, bytes_out=?, process_id=?,"
                           " process_confidence=?, remote_name=? WHERE id=?",
                           (f.last_seen, f.l7, f.packets_in, f.packets_out, f.bytes_in, f.bytes_out, pid, f.process_confidence,
                            f.remote_name, f.db_id))
        f.dirty = False

    # ------------------------------------------------------------------ 상태
    def capture_status(self) -> dict:
        c = self.capture
        if c is None:
            return {"status": "replay" if self.replay else "stopped", "error": "", "packets_seen": self.total_packets,
                    "packets_dropped": 0, "queue_depth": self.q.qsize()}
        err = c.error
        perm = c.status == "error" and ("permission" in err.lower() or "denied" in err.lower())
        if perm:
            err += " — '캡처 권한 설정' 버튼으로 한 번만 허용하세요."
        return {"status": c.status, "error": err, "needs_permission": perm, "packets_seen": c.packets_seen, "packets_dropped": c.packets_dropped + self.kernel_drops,
                "queue_depth": self.q.qsize(), "restarts": c.restarts, "parse_errors": c.parse_errors,
                "ring": self.ring.status if self.ring else "off", "ring_error": self.ring.error if self.ring else ""}

    def stats(self) -> dict:
        with self.lock:
            now = int(self.last_ts or time.time())
            recent = [r for r in self.series if r[0] >= now - 5]
            span = max(1, min(5, len(recent)))
            pps = sum(r[1] for r in recent) / span
            events = self.s.one("SELECT COUNT(*) n, SUM(status='미확인') u FROM security_events WHERE last_seen>?", (time.time() - 86400,)) or {}
            return {"ts": time.time(), "network": self.net, "capture": self.capture_status(), "pps": round(pps, 1),
                    "bps_in": sum(r[2] for r in recent) / span, "bps_out": sum(r[3] for r in recent) / span,
                    "active_flows": len(self.flows.flows), "total_packets": self.total_packets,
                    "proto": dict(self.proto), "l7": dict(self.l7), "events_24h": events.get("n") or 0,
                    "events_unreviewed": events.get("u") or 0, "learning": self.detectors.learning if not self.replay else False,
                    "series": [list(r) for r in list(self.series)[-120:]]}

    def packets(self, limit: int = 200, **flt) -> list[dict]:
        out = []
        q = (flt.get("q") or "").strip().lower()
        with self.lock:
            for pid, p, flow in reversed(self.recent):
                if flt.get("proto") and p.proto != flt["proto"] and p.l7 != flt["proto"]:
                    continue
                if flt.get("ip") and flt["ip"] not in (p.src, p.dst):
                    continue
                if flt.get("port") and int(flt["port"]) not in (p.sport, p.dport):
                    continue
                if flt.get("direction") and p.direction != flt["direction"]:
                    continue
                name = flow.remote_name if flow else ""
                guess = "" if name or not flow else self.ip_names.get(flow.remote_ip, "")   # 같은 IP 의 과거 기록(여러 사이트가 IP 를 같이 쓸 수 있어 추정)
                if q and not any(q in x.lower() for x in (name, guess, p.src, p.dst, p.dns_query, p.info, p.process, p.l7 or p.proto, p.cred_where)):
                    continue
                d = p.to_dict(); d["id"] = pid; d["remote_name"] = name; d["remote_guess"] = guess; d.pop("preview", None)
                out.append(d)
                if len(out) >= limit:
                    break
        return out

    def packet_detail(self, pid: int) -> dict | None:
        with self.lock:
            for i, p, _ in self.recent:
                if i == pid:
                    d = p.to_dict(); d["id"] = i
                    d["explanation"] = explain_packet(p)
                    d["layers"] = layers(*p.raw) if hasattr(p, "raw") else []
                    return d
        return None

    def _publish(self, msg: dict) -> None:
        for sub in list(self.subscribers):
            try:
                sub(msg)
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------------ 실행/종료
    def _analysis_loop(self) -> None:
        while not self._halt.is_set():
            try:
                p = self.q.get(timeout=0.5)
                self.handle_packet(p)
                for _ in range(500):  # 배치 처리
                    self.handle_packet(self.q.get_nowait())
            except queue.Empty:
                pass
            except Exception:  # noqa: BLE001
                log.exception("analysis error")
            self._maintain()

    def _maintain(self) -> None:
        now = time.time()
        if now - self._last_tick >= 1 and not self.replay:
            self.tick(now)
        if now - self._last_flush >= 5:
            self._last_flush = now
            self.flush(self.last_ts if self.replay else now)
        if now - self._last_health >= 30:
            self._last_health = now
            proc = getattr(self.capture, "proc", None)
            self.kernel_drops = interfaces.kernel_drops(proc.pid) if proc else 0
            cs = self.capture_status()
            self.s.execute("INSERT INTO capture_health(observed_at,packets_seen,packets_dropped,queue_depth,status,error_message) VALUES(?,?,?,?,?,?)",
                           (now, cs["packets_seen"], cs["packets_dropped"], cs["queue_depth"], cs["status"], cs["error"]))
            if self.ring:
                self.ring.check()
                for path in self.ring.enforce_limits():       # 지워진 증거 파일은 이벤트의 PCAP 경로도 비운다
                    self.s.execute("UPDATE security_events SET pcap_path=NULL WHERE pcap_path=?", (path,))
                    log.info("증거 PCAP 삭제(보존 정책): %s", Path(path).name)
            if cs["status"] == "error" and now - self._last_capture_alert > 1800:
                self._last_capture_alert = now
                self.notifier.send_text(f"[WiFi Sentinel] 캡처 장애: {cs['error'] or '알 수 없음'}")
        if now - self._last_cleanup >= 3600:
            self._last_cleanup = now
            try:
                res = self.s.cleanup(self.cfg["retention"])
                vac = self.s.compact(sum(res.values()))
                log.info("보존 정책 정리: %s%s", {k: v for k, v in res.items() if v} or "삭제 없음", " + VACUUM" if vac else "")
            except Exception:  # noqa: BLE001
                log.exception("보존 정책 정리 실패")

    def start(self, with_capture: bool = True, pcap_file: str | None = None) -> None:
        log.info("엔진 시작: interface=%s data=%s", self.iface, self.data_dir)
        self.mapper.refresh()
        self.mapper.start()
        self.watcher = WifiWatcher(self.iface, self.cfg["wifi_poll_seconds"], self.on_wifi_change)
        self.watcher.poll_once()
        self.watcher.start()
        if with_capture:
            tshark = self.bins.get("tshark") if self.cfg.get("capture_backend") == "tshark" else None
            self.capture = CaptureWorker(tshark, self.iface, self.cfg["capture_filter"], self.q, lambda: self.local_ips,
                                         read_file=pcap_file, tcpdump=self.bins.get("tcpdump"))
            if not pcap_file:
                self.ring = PcapRing(self.bins.get("tcpdump"), self.iface, self.cfg["capture_filter"],
                                     self.data_dir / "pcap", self.data_dir / "evidence", self.cfg["pcap"])
                try:
                    self.ring.start()
                except OSError as e:
                    self.ring.status, self.ring.error = "error", str(e)
            self.capture.start()
        t = threading.Thread(target=self._analysis_loop, daemon=True, name="analysis")
        t.start(); self.threads.append(t)

    def stop(self) -> None:
        log.info("엔진 종료")
        self._halt.set()
        for c in (self.capture, self.watcher):
            if c:
                c.stop()
        if self.ring:
            self.ring.stop()
        self.mapper.stop()
        for t in self.threads:
            t.join(timeout=3)
        try:
            self.flush(self.last_ts if self.replay else None)
            if self.session_id:
                self.s.end_session(self.session_id)
        except Exception:  # noqa: BLE001
            pass
