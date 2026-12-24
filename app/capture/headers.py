"""패킷 한 개의 계층별 헤더 값을 화면용으로 풀어낸다(패킷을 눌렀을 때만 계산). 쿠키·인증 등 민감한 값은 가린다."""
from __future__ import annotations

import re
import socket

import dpkt

from . import cleartext

_TLS_VER = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
_TLS_REC = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "Application Data (암호화된 본문)", 24: "Heartbeat"}
_TLS_HS = {1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket", 11: "Certificate", 12: "ServerKeyExchange", 14: "ServerHelloDone", 16: "ClientKeyExchange"}
_CIPHER = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
           0xC02B: "ECDHE_ECDSA_AES_128_GCM_SHA256", 0xC02C: "ECDHE_ECDSA_AES_256_GCM_SHA384", 0xC02F: "ECDHE_RSA_AES_128_GCM_SHA256",
           0xC030: "ECDHE_RSA_AES_256_GCM_SHA384", 0xCCA8: "ECDHE_RSA_CHACHA20_POLY1305", 0xCCA9: "ECDHE_ECDSA_CHACHA20_POLY1305"}
_FLAGS = [(2, "SYN"), (16, "ACK"), (8, "PSH"), (1, "FIN"), (4, "RST"), (32, "URG"), (64, "ECE"), (128, "CWR")]
_SECRET_HDR = re.compile(r"auth|cookie|token|key|secret|session|csrf|xsrf|passw", re.I)


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def layers(data: bytes, linktype: int = 1) -> list[dict]:
    """[{name, fields: [[이름, 값], ...]}, ...] 바깥 계층부터."""
    out: list[dict] = []

    def add(name: str, *fields) -> None:
        out.append({"name": name, "fields": [[k, str(v)] for k, v in fields]})

    try:
        if linktype == 1:
            eth = dpkt.ethernet.Ethernet(data)
            add("이더넷", ("출발지 MAC", _mac(eth.src)), ("목적지 MAC", _mac(eth.dst)), ("종류", f"0x{eth.type:04x}"))
            ip = eth.data
        else:
            ip = dpkt.loopback.Loopback(data).data
        if isinstance(ip, dpkt.arp.ARP):
            add("ARP", ("동작", {1: "요청", 2: "응답"}.get(ip.op, ip.op)), ("보낸 MAC", _mac(ip.sha)), ("보낸 IP", socket.inet_ntoa(ip.spa)),
                ("대상 MAC", _mac(ip.tha)), ("대상 IP", socket.inet_ntoa(ip.tpa)))
            return out
        if isinstance(ip, dpkt.ip.IP):
            add("IPv4", ("출발지", socket.inet_ntoa(ip.src)), ("목적지", socket.inet_ntoa(ip.dst)), ("TTL", ip.ttl), ("ID", f"0x{ip.id:04x}"),
                ("전체 길이", ip.len), ("헤더 길이", ip.hl * 4), ("DSCP/ECN", f"0x{ip.tos:02x}"), ("조각화 금지(DF)", "예" if ip.df else "아니오"),
                ("조각 위치", ip.offset), ("상위 프로토콜", ip.p), ("체크섬", f"0x{ip.sum:04x}"))
            if ip.offset:
                return out
        elif isinstance(ip, dpkt.ip6.IP6):
            add("IPv6", ("출발지", socket.inet_ntop(socket.AF_INET6, ip.src)), ("목적지", socket.inet_ntop(socket.AF_INET6, ip.dst)),
                ("Hop Limit", ip.hlim), ("본문 길이", ip.plen), ("트래픽 클래스", ip.fc), ("흐름 라벨", f"0x{ip.flow:05x}"), ("다음 헤더", ip.nxt))
        else:
            return out
        t = ip.data
        if isinstance(t, dpkt.tcp.TCP):
            add("TCP", ("출발지 포트", t.sport), ("목적지 포트", t.dport), ("순서 번호(Seq)", t.seq), ("확인 번호(Ack)", t.ack),
                ("플래그", " ".join(n for bit, n in _FLAGS if t.flags & bit) or "-"), ("윈도우", t.win), ("헤더 길이", t.off * 4),
                ("체크섬", f"0x{t.sum:04x}"), ("옵션", _tcp_opts(t.opts)), ("본문 길이", len(t.data)))
            body = bytes(t.data)
            if body.startswith(b"HTTP/1.") or re.match(rb"[A-Z]{3,7} \S+ HTTP/1\.", body):
                out.append({"name": "HTTP", "fields": _http(body)})
            elif len(body) >= 5 and 20 <= body[0] <= 24 and body[1] == 3:
                out.append({"name": "TLS", "fields": _tls(body)})
        elif isinstance(t, dpkt.udp.UDP):
            add("UDP", ("출발지 포트", t.sport), ("목적지 포트", t.dport), ("길이", t.ulen), ("체크섬", f"0x{t.sum:04x}"))
            if {t.sport, t.dport} & {53, 5353}:
                d = dpkt.dns.DNS(bytes(t.data))
                add("DNS", ("ID", f"0x{d.id:04x}"), ("종류", "응답" if d.qr else "질의"), ("질의 이름", ", ".join(q.name for q in d.qd) or "-"),
                    ("질의/응답/권한/추가 수", f"{len(d.qd)}/{len(d.an)}/{len(d.ns)}/{len(d.ar)}"), ("응답 코드", d.rcode))
        elif isinstance(t, (dpkt.icmp.ICMP, dpkt.icmp6.ICMP6)):
            add("ICMP", ("종류", t.type), ("코드", t.code), ("체크섬", f"0x{t.sum:04x}"))
    except Exception:  # noqa: BLE001  (잘린 패킷: 읽은 계층까지만 보여준다)
        pass
    return out


def _tcp_opts(raw: bytes) -> str:
    names = []
    for kind, val in dpkt.tcp.parse_opts(raw):
        if kind == 2:
            names.append(f"MSS={int.from_bytes(val, 'big')}")
        elif kind == 3:
            names.append(f"윈도우 배율={1 << int.from_bytes(val, 'big')}")
        elif kind == 8:
            names.append(f"타임스탬프={int.from_bytes(val[:4], 'big')}")
        elif kind in (4, 5):
            names.append("SACK 허용" if kind == 4 else "SACK")
    return ", ".join(names) or "-"


def _http(body: bytes) -> list[list[str]]:
    first, *lines = body.partition(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
    rows = [["요청/응답 줄", cleartext.mask_values(first)[:300]]]
    for ln in lines[:40]:
        k, sep, v = ln.partition(":")
        if sep:
            v = v.strip()
            rows.append([k, "*" * min(len(v), 24) if _SECRET_HDR.search(k) else cleartext.mask_values(v)[:300] if "?" in v else v[:300]])
    return rows


def _tls(b: bytes) -> list[list[str]]:
    rows = [["레코드 종류", _TLS_REC.get(b[0], b[0])], ["레코드 버전", _TLS_VER.get(int.from_bytes(b[1:3], "big"), b[1:3].hex())],
            ["레코드 길이", int.from_bytes(b[3:5], "big")]]
    if b[0] == 22 and len(b) > 43 and b[5] in (1, 2):
        rows.append(["핸드셰이크", _TLS_HS[b[5]]])
        try:
            rows += _hello(b)
        except IndexError:
            rows.append(["참고", "여러 패킷으로 나뉘어 일부만 표시"])
    elif b[0] == 22 and len(b) > 5:
        rows.append(["핸드셰이크", _TLS_HS.get(b[5], "암호화됨")])
    return [[k, str(v)] for k, v in rows]


def _hello(b: bytes) -> list[list]:
    client, rows, u16 = b[5] == 1, [], lambda i: int.from_bytes(b[i:i + 2], "big")
    version, pos = u16(9), 43
    pos += 1 + b[pos]
    if client:
        n = u16(pos)
        ciphers = [u16(i) for i in range(pos + 2, min(pos + 2 + n, len(b) - 1), 2)]
        rows.append([f"제안한 암호 방식 ({n // 2}개)", ", ".join(_CIPHER.get(c, f"0x{c:04x}") for c in ciphers[:8]) + (" …" if n > 16 else "")])
        pos += 2 + n
        pos += 1 + b[pos]
    else:
        rows.append(["선택된 암호 방식", _CIPHER.get(u16(pos), f"0x{u16(pos):04x}")])
        pos += 3
    end, versions = min(len(b), pos + 2 + u16(pos)), [version]
    pos += 2
    while pos + 4 <= end:
        kind, n = u16(pos), u16(pos + 2)
        v = b[pos + 4:pos + 4 + n]
        if kind == 0 and client:
            rows.append(["서버 이름(SNI)", v[5:].decode("ascii", "ignore")])
        elif kind == 16:
            names, i = [], 2
            while i < len(v):
                names.append(v[i + 1:i + 1 + v[i]].decode("ascii", "ignore")); i += 1 + v[i]
            rows.append(["응용 프로토콜(ALPN)", ", ".join(names)])
        elif kind == 43:
            raw = v[1:] if client else v
            versions = [int.from_bytes(raw[i:i + 2], "big") for i in range(0, len(raw) - 1, 2)]
        pos += 4 + n
    return [["지원 버전" if client else "사용할 TLS 버전", ", ".join(_TLS_VER[x] for x in versions if x in _TLS_VER) or f"0x{version:04x}"]] + rows
