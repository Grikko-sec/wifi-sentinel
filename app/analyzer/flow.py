"""5-tuple 플로우 집계. 메모리에서 집계하고 유휴/주기적으로 SQLite 에 반영한다."""
from __future__ import annotations

from dataclasses import dataclass

from .protocol import Packet


@dataclass
class Flow:
    key: tuple
    first_seen: float
    last_seen: float
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    local_ip: str = ""
    remote_ip: str = ""
    remote_port: int = 0
    local_port: int = 0
    l7: str = ""
    remote_name: str = ""         # 관측된 SNI/DNS/Host (추정 아님: 관측 시에만)
    packets_in: int = 0
    packets_out: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    process_id: int | None = None
    process_name: str = ""
    process_confidence: str = "미확인"
    db_id: int | None = None
    dirty: bool = True
    http_content: bool = False   # https 전환이 아닌 실제 내용을 http 로 받은 적 있음
    syn_count: int = 0
    rst_count: int = 0
    retrans: int = 0

    def to_dict(self) -> dict:
        return {
            "id": self.db_id, "first_seen": self.first_seen, "last_seen": self.last_seen,
            "src_ip": self.src_ip, "src_port": self.src_port, "dst_ip": self.dst_ip, "dst_port": self.dst_port,
            "protocol": self.protocol, "l7": self.l7, "local_ip": self.local_ip, "local_port": self.local_port,
            "remote_ip": self.remote_ip, "remote_port": self.remote_port, "remote_name": self.remote_name,
            "packets_in": self.packets_in, "packets_out": self.packets_out,
            "bytes_in": self.bytes_in, "bytes_out": self.bytes_out,
            "process_name": self.process_name or "미확인", "process_confidence": self.process_confidence,
        }


def flow_key(p: Packet) -> tuple:
    a, b = (p.src, p.sport), (p.dst, p.dport)
    return (p.proto,) + (a + b if a <= b else b + a)


class FlowTable:
    def __init__(self, idle_timeout: float = 120.0, max_flows: int = 50000):
        self.flows: dict[tuple, Flow] = {}
        self.idle_timeout, self.max_flows = idle_timeout, max_flows

    def update(self, p: Packet) -> tuple[Flow, bool]:
        """패킷을 플로우에 반영. (flow, is_new) 반환."""
        k = flow_key(p)
        f = self.flows.get(k)
        new = f is None
        if new:
            if len(self.flows) >= self.max_flows:
                self.evict(p.ts, force=True)
            outbound = p.direction != "in"
            local_ip, lport, rip, rport = (p.src, p.sport, p.dst, p.dport) if outbound else (p.dst, p.dport, p.src, p.sport)
            f = Flow(key=k, first_seen=p.ts, last_seen=p.ts, src_ip=p.src, src_port=p.sport, dst_ip=p.dst,
                     dst_port=p.dport, protocol=p.proto, local_ip=local_ip, local_port=lport,
                     remote_ip=rip, remote_port=rport)
            self.flows[k] = f
        f.last_seen = max(f.last_seen, p.ts)
        f.dirty = True
        if p.direction == "in":
            f.packets_in += 1; f.bytes_in += p.length
        else:
            f.packets_out += 1; f.bytes_out += p.length
        if p.l7 and (not f.l7 or f.l7 in ("TEXT", "BIN") and p.l7 not in ("TEXT", "BIN")):   # 확실한 프로토콜이 내용 추정보다 우선
            f.l7 = p.l7
        if p.info == "HTTP 응답":
            f.http_content, f.l7 = True, "HTTP"
        elif p.info == "HTTP→HTTPS" and not f.http_content:      # https 로 넘기기만 한 연결은 평문 통신으로 보지 않는다
            f.l7 = "HTTP→HTTPS"
        name = p.sni or p.http_host or (p.dns_query if p.l7 == "DNS" and not p.dns_response else "")
        if name and p.l7 != "DNS":
            f.remote_name = name
        if p.proto == "TCP":
            if p.is_syn_only:
                f.syn_count += 1
            if p.tcp_flags & 0x04:
                f.rst_count += 1
            if p.retrans:
                f.retrans += 1
        return f, new

    def evict(self, now: float, force: bool = False) -> list[Flow]:
        """유휴 플로우 제거(저장 대상으로 반환)."""
        out = []
        for k, f in list(self.flows.items()):
            if now - f.last_seen > self.idle_timeout:
                out.append(f); del self.flows[k]
        if force and len(self.flows) >= self.max_flows:
            for k, f in sorted(self.flows.items(), key=lambda kv: kv[1].last_seen)[: self.max_flows // 10]:
                out.append(f); del self.flows[k]
        return out
