"""SQLite(WAL) 저장소. 패킷 단위가 아닌 세션/플로우/이벤트/집계 위주로 저장."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS network_sessions(
  id INTEGER PRIMARY KEY, started_at REAL, ended_at REAL, interface TEXT, ssid TEXT,
  bssid TEXT, local_ip TEXT, gateway_ip TEXT, gateway_mac TEXT, dns_json TEXT);
CREATE TABLE IF NOT EXISTS network_changes(
  id INTEGER PRIMARY KEY, session_id INTEGER, event_type TEXT, old_value TEXT,
  new_value TEXT, observed_at REAL);
CREATE TABLE IF NOT EXISTS processes(
  id INTEGER PRIMARY KEY, pid INTEGER, name TEXT, executable_path TEXT,
  first_seen REAL, last_seen REAL, UNIQUE(pid, name));
CREATE TABLE IF NOT EXISTS flows(
  id INTEGER PRIMARY KEY, session_id INTEGER, first_seen REAL, last_seen REAL,
  src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER, protocol TEXT, l7 TEXT,
  packets_in INTEGER DEFAULT 0, packets_out INTEGER DEFAULT 0,
  bytes_in INTEGER DEFAULT 0, bytes_out INTEGER DEFAULT 0,
  process_id INTEGER, process_confidence TEXT DEFAULT '미확인', remote_ip TEXT, remote_name TEXT);
CREATE TABLE IF NOT EXISTS dns_queries(
  id INTEGER PRIMARY KEY, flow_id INTEGER, observed_at REAL, query_name TEXT,
  query_type TEXT, response_code TEXT, answer_json TEXT);
CREATE TABLE IF NOT EXISTS security_events(
  id INTEGER PRIMARY KEY, rule_id TEXT, severity TEXT, score INTEGER, first_seen REAL,
  last_seen REAL, flow_id INTEGER, summary TEXT, evidence_json TEXT,
  status TEXT DEFAULT '미확인', pcap_path TEXT, dedupe_key TEXT, count INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS event_notifications(
  id INTEGER PRIMARY KEY, event_id INTEGER, channel TEXT, sent_at REAL, result TEXT,
  retry_count INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS baselines(
  id INTEGER PRIMARY KEY, scope TEXT, metric TEXT, time_bucket TEXT, mean_value REAL,
  variance REAL, sample_count INTEGER, updated_at REAL, UNIQUE(scope, metric, time_bucket));
CREATE TABLE IF NOT EXISTS allowlist_rules(
  id INTEGER PRIMARY KEY, match_type TEXT, match_value TEXT, reason TEXT,
  created_at REAL, expires_at REAL, hit_count INTEGER DEFAULT 0, last_hit REAL);
CREATE TABLE IF NOT EXISTS capture_health(
  id INTEGER PRIMARY KEY, observed_at REAL, packets_seen INTEGER, packets_dropped INTEGER,
  queue_depth INTEGER, status TEXT, error_message TEXT);
CREATE TABLE IF NOT EXISTS traffic_stats(
  bucket INTEGER PRIMARY KEY, packets INTEGER DEFAULT 0, bytes_in INTEGER DEFAULT 0,
  bytes_out INTEGER DEFAULT 0, dns INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS ip_info(ip TEXT PRIMARY KEY, data TEXT, ok INTEGER, fetched_at REAL);
CREATE TABLE IF NOT EXISTS ip_reputation(ip TEXT PRIMARY KEY, data TEXT, ok INTEGER, fetched_at REAL);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY, ts REAL, actor TEXT, action TEXT, target_type TEXT, target_id TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS ix_audit_time ON audit_log(ts);
CREATE INDEX IF NOT EXISTS ix_audit_target ON audit_log(target_type, target_id);
CREATE INDEX IF NOT EXISTS ix_flows_time ON flows(last_seen);
CREATE INDEX IF NOT EXISTS ix_flows_remote ON flows(remote_ip);
CREATE INDEX IF NOT EXISTS ix_flows_proto ON flows(protocol);
CREATE INDEX IF NOT EXISTS ix_flows_session ON flows(session_id);
CREATE INDEX IF NOT EXISTS ix_events_time ON security_events(last_seen);
CREATE INDEX IF NOT EXISTS ix_events_rule ON security_events(rule_id);
CREATE INDEX IF NOT EXISTS ix_events_sev ON security_events(severity, status);
CREATE INDEX IF NOT EXISTS ix_events_flow ON security_events(flow_id);
CREATE INDEX IF NOT EXISTS ix_events_dedupe ON security_events(dedupe_key);
CREATE INDEX IF NOT EXISTS ix_dns_time ON dns_queries(observed_at);
CREATE INDEX IF NOT EXISTS ix_health_time ON capture_health(observed_at);
"""


class Storage:
    def __init__(self, path: str | Path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        if self.path != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        with self._lock:
            self.conn.executescript(SCHEMA)
            cols = {r[1] for r in self.conn.execute("PRAGMA table_info(allowlist_rules)")}
            for col, ddl in (("hit_count", "INTEGER DEFAULT 0"), ("last_hit", "REAL")):   # 구버전 DB 마이그레이션
                if col not in cols:
                    self.conn.execute(f"ALTER TABLE allowlist_rules ADD COLUMN {col} {ddl}")
            self.conn.commit()

    def execute(self, sql: str, params: tuple | list = ()) -> int:
        with self._lock:
            cur = self.conn.execute(sql, params)
            self.conn.commit()
            return cur.lastrowid

    def query(self, sql: str, params: tuple | list = ()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def one(self, sql: str, params: tuple | list = ()) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    # --- 세션 / 네트워크 변경 ---
    def start_session(self, info: dict) -> int:
        return self.execute(
            "INSERT INTO network_sessions(started_at,interface,ssid,bssid,local_ip,gateway_ip,gateway_mac,dns_json)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (time.time(), info.get("interface"), info.get("ssid"), info.get("bssid"), info.get("local_ip"),
             info.get("gateway_ip"), info.get("gateway_mac"), json.dumps(info.get("dns", []))))

    def end_session(self, session_id: int) -> None:
        self.execute("UPDATE network_sessions SET ended_at=? WHERE id=? AND ended_at IS NULL",
                     (time.time(), session_id))

    def add_change(self, session_id: int | None, event_type: str, old, new, ts: float | None = None) -> int:
        return self.execute(
            "INSERT INTO network_changes(session_id,event_type,old_value,new_value,observed_at) VALUES(?,?,?,?,?)",
            (session_id, event_type, json.dumps(old, ensure_ascii=False), json.dumps(new, ensure_ascii=False),
             ts or time.time()))

    # --- 설정 / 허용 목록 ---
    def get_setting(self, key: str, default=None):
        row = self.one("SELECT value FROM settings WHERE key=?", (key,))
        return json.loads(row["value"]) if row else default

    def set_setting(self, key: str, value) -> None:
        self.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                     (key, json.dumps(value, ensure_ascii=False)))

    def active_allowlist(self) -> list[dict]:
        return self.query("SELECT * FROM allowlist_rules WHERE expires_at IS NULL OR expires_at>?", (time.time(),))

    # --- 처리 이력(감사 로그) ---
    def audit(self, action: str, target_type: str = "", target_id="", detail: dict | None = None, actor: str = "user") -> int:
        return self.execute("INSERT INTO audit_log(ts,actor,action,target_type,target_id,detail) VALUES(?,?,?,?,?,?)",
                            (time.time(), actor, action, target_type, str(target_id), json.dumps(detail or {}, ensure_ascii=False)))

    # --- 보존 정책 ---
    def cleanup(self, retention: dict) -> dict:
        """보존 기간이 지난 행 삭제. 항목별 삭제 건수 반환."""
        now = time.time()
        d = 86400
        g = lambda k, default: retention.get(k, default)  # noqa: E731
        out = {}
        for name, sql, cutoff in (
            ("flows", "DELETE FROM flows WHERE last_seen<?", now - g("flows_days", 14) * d),
            ("dns", "DELETE FROM dns_queries WHERE observed_at<?", now - g("flows_days", 14) * d),
            ("events", "DELETE FROM security_events WHERE last_seen<?", now - g("events_days", 90) * d),
            ("stats", "DELETE FROM traffic_stats WHERE bucket<?", now - g("stats_days", 30) * d),
            ("health", "DELETE FROM capture_health WHERE observed_at<?", now - g("stats_days", 30) * d),
            ("network_changes", "DELETE FROM network_changes WHERE observed_at<?", now - g("network_days", 90) * d),
            ("sessions", "DELETE FROM network_sessions WHERE ended_at IS NOT NULL AND ended_at<?", now - g("network_days", 90) * d),
            ("audit", "DELETE FROM audit_log WHERE ts<?", now - g("audit_days", 365) * d),
            ("ip_cache", "DELETE FROM ip_info WHERE fetched_at<?", now - 7 * d),
            ("rep_cache", "DELETE FROM ip_reputation WHERE fetched_at<?", now - 7 * d),
            ("allowlist_expired", "DELETE FROM allowlist_rules WHERE expires_at IS NOT NULL AND expires_at<?", now - 30 * d),
            ("processes", "DELETE FROM processes WHERE last_seen<? AND id NOT IN (SELECT process_id FROM flows WHERE process_id IS NOT NULL)",
             now - g("flows_days", 14) * d),
        ):
            out[name] = self.execute_count(sql, (cutoff,))
        # 이벤트가 삭제되어 고아가 된 발송 기록
        out["notifications"] = self.execute_count(
            "DELETE FROM event_notifications WHERE event_id NOT IN (SELECT id FROM security_events)", ())
        return out

    def compact(self, deleted: int, min_interval: float = 86400) -> bool:
        """WAL 체크포인트 + (삭제가 있었고 하루 이상 지났으면) VACUUM 으로 DB 파일 크기 회수."""
        if self.path == ":memory:":
            return False
        with self._lock:
            self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        last = self.get_setting("last_vacuum", 0)
        if deleted > 0 and time.time() - last >= min_interval:
            with self._lock:
                self.conn.commit()
                self.conn.execute("VACUUM")
            self.set_setting("last_vacuum", time.time())
            return True
        return False

    def execute_count(self, sql, params) -> int:
        with self._lock:
            cur = self.conn.execute(sql, params)
            self.conn.commit()
            return cur.rowcount

    def close(self) -> None:
        with self._lock:
            self.conn.close()
