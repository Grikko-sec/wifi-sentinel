"""탐지 규칙. 모든 시간은 패킷 타임스탬프 기준(재생/테스트 재현 가능)."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field

from ..analyzer.flow import Flow
from ..analyzer.protocol import ACK, RST, SYN, Packet, is_public
from .anomaly import interval_stats, shannon_entropy
from .baseline import Baseline

NOISY_PORTS = {53, 123, 5353, 67, 68, 1900}
AUTH_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 3389: "RDP", 5900: "VNC", 5985: "WinRM", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis"}
SUSPICIOUS_PORTS = {4444: "Metasploit 기본 리스너", 31337: "Back Orifice 계열 백도어", 1337: "해킹 도구 관용 포트", 6667: "IRC(봇넷 C2 에 자주 사용)",
                    9001: "Tor 릴레이 기본", 9030: "Tor 디렉터리 기본", 9050: "Tor SOCKS", 5555: "ADB/백도어 관용", 12345: "NetBus 계열 백도어", 2222: "비표준 SSH"}
CLEARTEXT_PORTS = {21: "FTP", 23: "Telnet", 110: "POP3", 143: "IMAP"}


@dataclass
class Finding:
    rule_id: str
    dedupe_key: str
    summary: str
    ts: float
    evidence: dict = field(default_factory=dict)
    signals: list[tuple[str, int]] = field(default_factory=list)
    ips: set[str] = field(default_factory=set)
    domains: set[str] = field(default_factory=set)
    processes: set[str] = field(default_factory=set)
    flow: Flow | None = None
    local_ip: str = ""
    remote_ip: str = ""
    remote_port: int = 0


class DetectorEngine:
    def __init__(self, cfg: dict, baseline: Baseline, learning_until: float, gateway=lambda: (None, None)):
        self.cfg, self.base, self.learning_until, self.gateway = cfg, baseline, learning_until, gateway
        self.scan: dict[tuple, deque] = defaultdict(deque)
        self.dns_odd: dict[str, deque] = defaultdict(deque)
        self.arp_map: dict[str, str] = {}
        self.beacon: dict[tuple, deque] = defaultdict(lambda: deque(maxlen=40))
        self.brute: dict[tuple, deque] = defaultdict(deque)
        self.sweep: dict[tuple, deque] = defaultdict(deque)
        self.minute = None
        self.m_dns = 0
        self.m_tcp = self.m_bad = self.m_syn = self.m_synack = 0
        self.m_bytes: dict[str, int] = defaultdict(int)
        self.m_proc: dict[str, int] = defaultdict(int)

    def enabled(self, rid: str) -> bool:
        return bool(self.cfg.get(rid, {}).get("enabled", False))

    @property
    def learning(self) -> bool:  # 학습 기간 중에는 FLOW-001 경보 억제
        return self._now < self.learning_until

    _now = 0.0

    # ------------------------------------------------------------------ packets
    def on_packet(self, p: Packet, flow: Flow | None, is_new: bool) -> list[Finding]:
        self._now = p.ts
        out: list[Finding] = self.roll(p.ts)
        if p.l7 == "DNS" and not p.dns_response:
            self.m_dns += 1
        if p.proto == "TCP":
            self.m_tcp += 1
            if p.tcp_flags & RST or p.retrans:
                self.m_bad += 1
            if p.is_syn_only:
                self.m_syn += 1
            elif p.tcp_flags & SYN and p.tcp_flags & ACK:
                self.m_synack += 1
        ext = p.dst if p.direction == "out" else p.src
        if is_public(ext):
            self.m_bytes[ext] += p.length
            if p.process:
                self.m_proc[p.process] += p.length
        if self.enabled("PORTSCAN-001") and p.is_syn_only:
            out += self._portscan(p)
        if self.enabled("DNS-002") and p.l7 == "DNS" and not p.dns_response and p.dns_query:
            out += self._dns_odd(p)
        if p.is_syn_only and p.direction == "in" and self.enabled("BRUTE-001") and p.dport in AUTH_PORTS:
            out += self._brute(p)
        if p.is_syn_only and self.enabled("HOSTSWEEP-001"):
            out += self._sweep(p)
        if self.enabled("ARP-001") and p.proto == "ARP":
            out += self._arp(p)
        if p.cred_kind and p.direction == "out" and flow is not None and self.enabled("CRED-001"):
            out += self._credential(p, flow)
        if is_new and flow is not None and p.direction == "out":
            if self.enabled("SUSPORT-001") and flow.remote_port in SUSPICIOUS_PORTS and p.proto in ("TCP", "UDP"):
                out += self._susport(p, flow)
            if self.enabled("CLEARTEXT-001") and flow.remote_port in CLEARTEXT_PORTS and p.proto == "TCP":
                out += self._cleartext(p, flow)
            if self.enabled("FLOW-001"):
                out += self._new_dest(p, flow)
            if self.enabled("BEACON-001"):
                out += self._beacon(p, flow)
        return out

    def _portscan(self, p: Packet) -> list[Finding]:
        c = self.cfg["PORTSCAN-001"]
        dq = self.scan[(p.src, p.dst)]
        dq.append((p.ts, p.dport))
        while dq and p.ts - dq[0][0] > c["window_s"]:
            dq.popleft()
        ports = {d for _, d in dq}
        if len(ports) < c["ports"]:
            return []
        direction = "내부→외부" if p.direction == "out" else "외부→내부"
        remote = p.dst if p.direction == "out" else p.src
        sig = [(f"{c['window_s']}초 내 {len(ports)}개 포트 SYN 시도", 10 if len(ports) < 100 else 20)]
        if p.direction == "in":
            sig.append(("외부에서 내 장비로 향함", 5))
        return [Finding("PORTSCAN-001", f"{p.src}>{p.dst}",
                        f"{p.src} 가 {p.dst} 의 {len(ports)}개 포트에 {c['window_s']}초 내 접속을 시도했습니다 ({direction}).",
                        p.ts, {"src": p.src, "dst": p.dst, "distinct_ports": len(ports),
                               "sample_ports": sorted(ports)[:20], "window_s": c["window_s"]},
                        sig, {remote}, local_ip=p.src if p.direction == "out" else p.dst, remote_ip=remote)]

    def _brute(self, p: Packet) -> list[Finding]:
        c = self.cfg["BRUTE-001"]
        dq = self.brute[(p.src, p.dport)]
        dq.append(p.ts)
        while dq and p.ts - dq[0] > c["window_s"]:
            dq.popleft()
        if len(dq) < c["attempts"]:
            return []
        svc = AUTH_PORTS[p.dport]
        sig = [(f"{c['window_s']}초 내 {len(dq)}회 {svc} 접속 시도", 10 if len(dq) < 30 else 20)]
        if is_public(p.src):
            sig.append(("외부 공인 IP 에서 시도", 10))
        return [Finding("BRUTE-001", f"{p.src}>{p.dport}",
                        f"{p.src} 가 이 Mac 의 {svc}({p.dport}) 에 {c['window_s']}초 내 {len(dq)}회 접속을 시도했습니다 (무차별 대입 징후).",
                        p.ts, {"attacker_ip": p.src, "service": svc, "port": p.dport, "attempts": len(dq), "window_s": c["window_s"],
                               "note": "접속 '시도' 횟수만 관측하며 로그인 성공 여부는 알 수 없습니다."},
                        sig, {p.src}, local_ip=p.dst, remote_ip=p.src, remote_port=p.dport)]

    def _sweep(self, p: Packet) -> list[Finding]:
        c = self.cfg["HOSTSWEEP-001"]
        dq = self.sweep[(p.src, p.dport)]
        dq.append((p.ts, p.dst))
        while dq and p.ts - dq[0][0] > c["window_s"]:
            dq.popleft()
        hosts = {h for _, h in dq}
        if len(hosts) < c["hosts"]:
            return []
        who = "이 Mac" if p.direction == "out" else p.src
        return [Finding("HOSTSWEEP-001", f"{p.src}:{p.dport}",
                        f"{who} 가 {c['window_s']}초 내 {len(hosts)}개 호스트의 {p.dport}번 포트에 접속을 시도했습니다(호스트 스캔).",
                        p.ts, {"src": p.src, "port": p.dport, "distinct_hosts": len(hosts), "sample_hosts": sorted(hosts)[:10]},
                        [(f"{len(hosts)}개 호스트 탐색", 10 if len(hosts) < 50 else 20)], {p.src} | set(sorted(hosts)[:5]),
                        local_ip=p.src if p.direction == "out" else p.dst, remote_ip=p.src if p.direction == "in" else "",
                        remote_port=p.dport)]

    def _susport(self, p: Packet, flow: Flow) -> list[Finding]:
        why = SUSPICIOUS_PORTS[flow.remote_port]
        sig = [(f"{flow.remote_port}번 포트: {why}", 5)]
        if is_public(flow.remote_ip):
            sig.append(("외부 공인 IP 대상", 5))
        return [Finding("SUSPORT-001", f"{flow.remote_ip}:{flow.remote_port}",
                        f"{flow.remote_ip}:{flow.remote_port} 로 연결했습니다 ({why} 포트).", p.ts,
                        {"remote_ip": flow.remote_ip, "port": flow.remote_port, "meaning": why}, sig, {flow.remote_ip},
                        flow=flow, local_ip=flow.local_ip, remote_ip=flow.remote_ip, remote_port=flow.remote_port)]

    def _cleartext(self, p: Packet, flow: Flow) -> list[Finding]:
        svc = CLEARTEXT_PORTS[flow.remote_port]
        return [Finding("CLEARTEXT-001", f"{flow.remote_ip}:{flow.remote_port}",
                        f"암호화되지 않은 {svc} 로 {flow.remote_ip} 에 연결했습니다 (계정 정보가 노출될 수 있음).", p.ts,
                        {"remote_ip": flow.remote_ip, "port": flow.remote_port, "service": svc},
                        [("공인 IP 로 평문 전송", 15)] if is_public(flow.remote_ip) else [], {flow.remote_ip},
                        flow=flow, local_ip=flow.local_ip, remote_ip=flow.remote_ip, remote_port=flow.remote_port)]

    def _credential(self, p: Packet, flow: Flow) -> list[Finding]:
        """암호화 없이 전송된 로그인 정보(비밀번호 입력란, Basic 인증, FTP/POP3/IMAP/SMTP 로그인). 값은 저장하지 않는다."""
        fields = [f for f in p.cred_fields.split(",") if f]
        where = p.cred_where or f"{flow.remote_ip}:{flow.remote_port}"
        return [Finding("CRED-001", f"{where}:{p.cred_kind}:{p.cred_fields}",
                        f"{where} 로 로그인 정보를 암호화 없이 보냈습니다 ({p.cred_kind}).", p.ts,
                        {"remote_ip": flow.remote_ip, "port": flow.remote_port, "kind": p.cred_kind, "where": where,
                         "fields": fields, "note": "비밀번호/아이디 값은 저장하지 않고, 평문으로 나갔다는 사실만 기록합니다."},
                        [("공인 IP 로 평문 전송", 10)] if is_public(flow.remote_ip) else [], {flow.remote_ip},
                        {flow.remote_name} - {""}, flow=flow, local_ip=flow.local_ip, remote_ip=flow.remote_ip,
                        remote_port=flow.remote_port)]

    def _dns_odd(self, p: Packet) -> list[Finding]:
        c = self.cfg["DNS-002"]
        name = p.dns_query
        if name.endswith((".arpa", ".local")):
            return []
        labels = name.split(".")
        first = max(labels, key=len)
        ent = shannon_entropy(first)
        odd = len(name) >= c["min_len"] or (len(first) >= 16 and ent >= c["min_entropy"])
        if not odd:
            return []
        parent = ".".join(labels[-2:])
        dq = self.dns_odd[parent]
        dq.append((p.ts, name, round(ent, 2)))
        while dq and p.ts - dq[0][0] > c["window_s"]:
            dq.popleft()
        if len(dq) < c["count"]:
            return []
        return [Finding("DNS-002", parent,
                        f"'{parent}' 하위에서 길거나 무작위처럼 보이는 DNS 질의가 {c['window_s']}초 내 {len(dq)}회 관측되었습니다.",
                        p.ts, {"parent_domain": parent, "samples": [n for _, n, _ in list(dq)[-5:]],
                               "max_entropy": max(e for _, _, e in dq), "count": len(dq)},
                        [(f"고엔트로피/긴 이름 {len(dq)}회", 10)], domains={name, parent})]

    def _arp(self, p: Packet) -> list[Finding]:
        ip, mac = p.arp_sender_ip, p.arp_sender_mac
        if not ip or ip == "0.0.0.0" or not mac or mac == "00:00:00:00:00:00":
            return []
        gw_ip, gw_mac = self.gateway()
        if gw_ip and gw_mac and gw_ip not in self.arp_map:
            self.arp_map[gw_ip] = gw_mac.lower()
        old = self.arp_map.get(ip)
        self.arp_map[ip] = mac
        if old is None or old == mac:
            return []
        is_gw = ip == gw_ip
        sig = [("게이트웨이 IP 의 MAC 변경", 15)] if is_gw else [("일반 호스트 IP 의 MAC 변경", -15)]
        return [Finding("ARP-001", ip,
                        f"{ip} 의 MAC 주소가 {old} → {mac} 로 바뀌었습니다" + (" (게이트웨이)." if is_gw else "."),
                        p.ts, {"ip": ip, "old_mac": old, "new_mac": mac, "is_gateway": is_gw},
                        sig, {ip}, local_ip="", remote_ip=ip)]

    def _new_dest(self, p: Packet, flow: Flow) -> list[Finding]:
        ip = flow.remote_ip
        if not is_public(ip) or ip in self.base.known_dests:
            return []
        self.base.known_dests.add(ip)
        if self.learning or p.proto not in ("TCP", "UDP"):
            return []
        return [Finding("FLOW-001", ip, f"처음 접속한 외부 주소 {ip}:{flow.remote_port}/{flow.protocol} (이 앱이 지금까지 본 적 없는 서버)",
                        p.ts, {"remote_ip": ip, "port": flow.remote_port, "protocol": flow.protocol,
                               "name": flow.remote_name}, [], {ip}, {flow.remote_name} - {""},
                        flow=flow, local_ip=flow.local_ip, remote_ip=ip, remote_port=flow.remote_port)]

    def _beacon(self, p: Packet, flow: Flow) -> list[Finding]:
        c = self.cfg["BEACON-001"]
        if not is_public(flow.remote_ip) or flow.remote_port in NOISY_PORTS or p.proto not in ("TCP", "UDP"):
            return []
        key = (flow.remote_ip, flow.remote_port, p.proto)
        dq = self.beacon[key]
        dq.append(p.ts)
        if len(dq) < c["min_samples"]:
            return []
        mean, cv = interval_stats(list(dq))
        if mean < c["min_interval_s"] or cv > c["max_cv"]:
            return []
        return [Finding("BEACON-001", f"{key[0]}:{key[1]}",
                        f"{key[0]}:{key[1]} 로 약 {mean:.1f}초 간격(변동계수 {cv:.2f})으로 {len(dq)}회 반복 연결했습니다.",
                        p.ts, {"remote_ip": key[0], "port": key[1], "mean_interval_s": round(mean, 2),
                               "cv": round(cv, 3), "samples": len(dq)},
                        [(f"간격 일정(CV {cv:.2f})", 10 if cv < 0.05 else 0)], {key[0]},
                        flow=flow, local_ip=flow.local_ip, remote_ip=key[0], remote_port=key[1])]

    # ------------------------------------------------------------------ 분 단위 창
    def roll(self, now: float) -> list[Finding]:
        minute = int(now // 60)
        if self.minute is None:
            self.minute = minute
            return []
        if minute <= self.minute:
            return []
        out = self._close_minute(self.minute * 60 + 59)
        self.minute = minute
        return out

    def tick(self, now: float) -> list[Finding]:
        self._now = now
        return self.roll(now)

    def _close_minute(self, ts: float) -> list[Finding]:
        out: list[Finding] = []
        # DNS-001
        c = self.cfg["DNS-001"]
        mean, _, n = self.base.get("dns", "per_min")
        if self.enabled("DNS-001") and self.m_dns >= c["min_per_min"] and (n < 5 or self.m_dns > c["factor"] * mean):
            out.append(Finding("DNS-001", "dns", f"1분간 DNS 질의 {self.m_dns}건 (평소 평균 {mean:.0f}건).", ts,
                               {"queries_per_min": self.m_dns, "baseline_mean": round(mean, 1), "samples": n},
                               [(f"평소 대비 {self.m_dns / mean:.1f}배" if mean else "기준선 부족", 10 if mean else 0)]))
        if self.m_dns:
            self.base.update("dns", "per_min", self.m_dns)
        # TCP-001
        c = self.cfg["TCP-001"]
        unanswered = max(0, self.m_syn - self.m_synack)
        bad = self.m_bad + unanswered
        if (self.enabled("TCP-001") and self.m_tcp >= c["min_packets"] and bad / self.m_tcp >= c["bad_ratio"]):
            out.append(Finding("TCP-001", "tcp", f"1분간 TCP {self.m_tcp}패킷 중 {bad}건({bad / self.m_tcp:.0%})이 RST/재전송/응답없는 SYN 입니다.",
                               ts, {"tcp_packets": self.m_tcp, "rst_or_retrans": self.m_bad,
                                    "unanswered_syn": unanswered, "ratio": round(bad / self.m_tcp, 3)},
                               [(f"실패 비율 {bad / self.m_tcp:.0%}", 10 if bad / self.m_tcp > 0.5 else 0)]))
        # TRAFFIC-001
        c = self.cfg["TRAFFIC-001"]
        limit = c["min_mb_per_min"] * 1024 * 1024
        for ip, b in sorted(self.m_bytes.items(), key=lambda kv: -kv[1])[:20]:
            mean, _, n = self.base.get("traffic", ip)
            if self.enabled("TRAFFIC-001") and b >= limit and (n < 3 or b > c["factor"] * mean):
                out.append(Finding("TRAFFIC-001", ip, f"{ip} 와 1분간 {b / 1048576:.0f}MB 를 주고받았습니다 (평소 평균 {mean / 1048576:.1f}MB).",
                                   ts, {"remote_ip": ip, "bytes_per_min": b, "baseline_mean": round(mean)},
                                   [(f"평소 대비 {b / mean:.1f}배" if mean else "기준선 부족", 10 if mean else 0)], {ip},
                                   remote_ip=ip))
            if b >= 100_000:
                self.base.update("traffic", ip, b)
        self.m_dns = self.m_tcp = self.m_bad = self.m_syn = self.m_synack = 0
        self.m_bytes.clear(); self.m_proc.clear()
        for k in [k for k, d in self.scan.items() if not d]:
            del self.scan[k]
        return out
