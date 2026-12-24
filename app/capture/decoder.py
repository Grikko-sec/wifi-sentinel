"""원시 프레임 -> Packet. Wireshark(tshark) 없이 tcpdump/PCAP 바이트를 직접 해석한다 (dpkt 사용)."""
from __future__ import annotations

import re
import socket

import dpkt

from . import cleartext
from ..analyzer.protocol import QTYPES, RCODES, Packet, direction_of

DLT_NULL, DLT_EN10MB = 0, 1
_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")
_ICMP = {0: "Echo (ping) reply", 3: "Destination unreachable", 8: "Echo (ping) request", 11: "Time-to-live exceeded"}
_ICMP6 = {1: "Destination unreachable", 128: "Echo (ping) request", 129: "Echo (ping) reply",
          133: "Router solicitation", 134: "Router advertisement", 135: "Neighbor solicitation", 136: "Neighbor advertisement"}


def tls_sni(b: bytes) -> str:
    """TLS ClientHello 의 server_name. 해당 없거나 잘렸으면 빈 문자열."""
    try:
        if len(b) < 44 or b[0] != 0x16 or b[1] != 3 or b[5] != 1:
            return ""
        pos = 43                                        # 레코드 5 + 핸드셰이크 4 + 버전 2 + 랜덤 32
        pos += 1 + b[pos]                               # session id
        pos += 2 + int.from_bytes(b[pos:pos + 2], "big")  # cipher suites
        pos += 1 + b[pos]                               # compression
        end = min(len(b), pos + 2 + int.from_bytes(b[pos:pos + 2], "big"))
        pos += 2
        while pos + 4 <= end:
            etype, elen = int.from_bytes(b[pos:pos + 2], "big"), int.from_bytes(b[pos + 2:pos + 4], "big")
            pos += 4
            if etype == 0:                              # server_name: 목록길이 2, 타입 1, 이름길이 2
                n = int.from_bytes(b[pos + 3:pos + 5], "big")
                return b[pos + 5:pos + 5 + n].decode("ascii", "ignore").lower()
            pos += elen
    except IndexError:
        pass
    return ""


def _is_tls_record(b: bytes) -> bool:
    return len(b) >= 5 and 20 <= b[0] <= 24 and b[1] == 3 and 1 <= b[2] <= 4


_TO_HTTPS = re.compile(rb"HTTP/1\.[01] 30[1278] .*?\r\nlocation:[ \t]*https://", re.I | re.S)
_PRINTABLE = bytes(range(32, 127)) + b"\t\r\n"


def is_text(b: bytes) -> bool:
    """사람이 읽을 수 있는 본문인지: 16바이트 이상이고 95% 이상이 글자(UTF-8 한글 등 포함). 암호화된 값은 약 38% 만 글자 범위에 든다."""
    if len(b) < 16:
        return False
    if len(b.translate(None, _PRINTABLE)) <= len(b) * 0.05:
        return True
    try:
        return len(b[:-3].decode("utf-8").encode("ascii", "ignore").translate(None, _PRINTABLE)) == 0
    except UnicodeDecodeError:
        return False


def _http_host(b: bytes) -> str:
    for line in b.split(b"\r\n")[1:40]:
        if line[:5].lower() == b"host:":
            return line[5:].strip().decode("ascii", "ignore")
    return ""


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


class Decoder:
    """프레임 하나를 Packet 으로. TCP 재전송 판별을 위해 흐름별 다음 시퀀스를 기억한다."""

    def __init__(self, local_ips=lambda: set()):
        self.local_ips = local_ips
        self._next_seq: dict[tuple, int] = {}
        self._http_body: dict[tuple, list] = {}      # 본문이 이어질 HTTP 요청: [접속 위치, 남은 검사 횟수, 본문 시작 전인지, POST 인지]

    def decode(self, ts: float, wirelen: int, data: bytes, linktype: int = DLT_EN10MB) -> Packet | None:
        try:
            if linktype == DLT_EN10MB:
                l3 = dpkt.ethernet.Ethernet(data).data
            elif linktype == DLT_NULL:
                l3 = dpkt.loopback.Loopback(data).data
            else:
                return None
            p = Packet(ts=ts, length=wirelen)
            if isinstance(l3, dpkt.arp.ARP):
                self._arp(p, l3)
            elif isinstance(l3, (dpkt.ip.IP, dpkt.ip6.IP6)):
                self._ip(p, l3)
            else:
                p.info = "기타"
            p.direction = direction_of(p, self.local_ips())
            p.raw = (data, linktype)        # 상세 화면에서 헤더를 풀어 보기 위한 원본(메모리에만, 목록·DB 에는 나가지 않음)
            return p
        except Exception:  # noqa: BLE001  (깨진/잘린 프레임)
            return None

    def _arp(self, p: Packet, a: "dpkt.arp.ARP") -> None:
        p.proto, p.arp_op = "ARP", a.op
        p.arp_sender_mac = _mac(a.sha)
        if len(a.spa) == 4:
            p.arp_sender_ip, p.arp_target_ip = socket.inet_ntoa(a.spa), socket.inet_ntoa(a.tpa)
        p.src, p.dst = p.arp_sender_ip, p.arp_target_ip
        p.info = "ARP"

    def _ip(self, p: Packet, ip) -> None:
        v4 = isinstance(ip, dpkt.ip.IP)
        fam = socket.AF_INET if v4 else socket.AF_INET6
        p.src, p.dst = socket.inet_ntop(fam, ip.src), socket.inet_ntop(fam, ip.dst)
        proto, l4 = (ip.p, ip.data) if v4 else (ip.nxt, ip.data)
        if v4 and ip.offset:           # 조각난 패킷의 뒷부분엔 L4 헤더가 없다
            p.info = "IPv4 fragment"
            return
        if isinstance(l4, dpkt.tcp.TCP):
            p.proto, p.sport, p.dport, p.tcp_flags = "TCP", l4.sport, l4.dport, l4.flags & 0xFF
            p.info = "TCP"
            self._tcp(p, l4)
        elif isinstance(l4, dpkt.udp.UDP):
            p.proto, p.sport, p.dport = "UDP", l4.sport, l4.dport
            p.info = "UDP"
            self._udp(p, l4)
        elif proto in (1, 58) and isinstance(l4, (dpkt.icmp.ICMP, dpkt.icmp6.ICMP6)):
            p.proto = "ICMP"
            p.info = (_ICMP if proto == 1 else _ICMP6).get(l4.type, f"type {l4.type}")

    def _tcp(self, p: Packet, t: "dpkt.tcp.TCP") -> None:
        payload = bytes(t.data)
        key = (p.src, t.sport, p.dst, t.dport)
        end = t.seq + len(payload) + (1 if t.flags & 0x03 else 0)
        nxt = self._next_seq.get(key)
        if payload and nxt is not None and t.seq < nxt and nxt - t.seq < 1 << 31:
            p.retrans = True
        if nxt is None or end > nxt or nxt - end > 1 << 31:   # 앞으로 진행했거나 시퀀스가 한 바퀴 돈 경우
            if len(self._next_seq) > 50000:
                self._next_seq.clear()
            self._next_seq[key] = end
        if not payload:
            return
        is_http = payload.startswith(_HTTP_METHODS) or payload.startswith(b"HTTP/1.")    # 443 이라도 내용이 HTTP 면 평문이다
        if not is_http and (_is_tls_record(payload) or 443 in (t.sport, t.dport) and not is_text(payload)):
            p.l7, p.info = "TLS", "TLS"
            p.sni = tls_sni(payload)
            p.preview = payload[:160].decode("latin-1")
            return
        hit = None
        if is_http:
            p.l7, p.info, p.http_host = "HTTP", "HTTP", _http_host(payload)
            if payload.startswith(b"HTTP/1."):
                p.info = "HTTP→HTTPS" if _TO_HTTPS.match(payload) else "HTTP 응답"
            hit = cleartext.inspect(payload, t.dport)
            self._http_body.pop(key, None)
            if payload.startswith((b"POST ", b"PUT ", b"PATCH ")):      # 브라우저는 헤더와 본문을 다른 패킷으로 보내기도 한다
                if len(self._http_body) > 5000:
                    self._http_body.clear()
                self._http_body[key] = [cleartext.request_where(payload), 4, not payload.partition(b"\r\n\r\n")[2], payload.startswith(b"POST ")]
        elif key in self._http_body:
            req = self._http_body[key]
            p.l7, p.info = "HTTP", "HTTP"
            fields = cleartext.password_fields(payload)
            if fields:
                hit = (cleartext.KIND_FORM, req[0], fields)
            elif req[2] and req[3] and cleartext.is_login_path(req[0]):
                hit = (cleartext.KIND_PATH, req[0], [])
            fresh, req[2] = req[2], False
            req[1] -= 1
            if req[1] <= 0:
                del self._http_body[key]
            if not fresh:                      # 본문 중간부터 시작하면 값의 뒷부분일 수 있어 미리보기를 남기지 않는다
                payload = b""
        else:
            hit = cleartext.inspect(payload, t.dport)
            p.l7 = "SSH" if payload.startswith(b"SSH-") or 22 in (t.sport, t.dport) else "TEXT" if is_text(payload) else "BIN"
        port = next((x for x in (t.dport, t.sport) if x in cleartext.LINE_PORTS), 0)
        p.preview = cleartext.preview(payload, port).decode("latin-1")
        if hit:
            p.cred_kind, p.cred_where, p.cred_fields = hit[0], hit[1], ",".join(hit[2])

    def _udp(self, p: Packet, u: "dpkt.udp.UDP") -> None:
        ports = {u.sport, u.dport}
        if ports & {53, 5353}:
            p.l7, p.info = "DNS", "DNS"
            self._dns(p, bytes(u.data))
        elif ports & {67, 68}:
            p.l7, p.info = "DHCP", "DHCP"
        elif 443 in ports:
            p.l7, p.info = "QUIC", "QUIC"

    @staticmethod
    def _dns(p: Packet, b: bytes) -> None:
        try:
            d = dpkt.dns.DNS(b)
        except Exception:  # noqa: BLE001
            return
        if d.qd:
            p.dns_query = d.qd[0].name.lower().rstrip(".")
            p.dns_qtype = QTYPES.get(str(d.qd[0].type), str(d.qd[0].type))
        p.dns_response = bool(d.qr)
        p.dns_rcode = RCODES.get(str(d.rcode), str(d.rcode))
        ans = []
        for rr in d.an:
            if getattr(rr, "ip", None):
                ans.append(socket.inet_ntoa(rr.ip))
            elif getattr(rr, "ip6", None):
                ans.append(socket.inet_ntop(socket.AF_INET6, rr.ip6))
        p.dns_answers = ",".join(ans)
