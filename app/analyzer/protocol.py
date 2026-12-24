"""패킷 정규화: tshark 필드 출력 한 줄 -> Packet."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, asdict

# tshark -T fields 로 추출하는 필드 (순서 = 파싱 인덱스)
TSHARK_FIELDS = [
    "frame.time_epoch", "frame.len", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "tcp.flags",
    "_ws.col.protocol", "dns.qry.name", "dns.qry.type", "dns.flags.rcode",
    "dns.flags.response", "dns.a", "dns.aaaa", "tls.handshake.extensions_server_name",
    "arp.opcode", "arp.src.proto_ipv4", "arp.src.hw_mac", "arp.dst.proto_ipv4",
    "tcp.analysis.retransmission", "http.host", "icmp.type", "icmpv6.type", "dhcp.option.dhcp",
]

SYN, FIN, RST, ACK = 0x02, 0x01, 0x04, 0x10


@dataclass
class Packet:
    ts: float
    length: int
    src: str = ""
    dst: str = ""
    sport: int = 0
    dport: int = 0
    proto: str = "OTHER"          # TCP / UDP / ICMP / ARP / OTHER
    l7: str = ""                  # DNS / TLS / HTTP / DHCP / QUIC / ...
    tcp_flags: int = 0
    direction: str = ""           # out / in / local (인터페이스 기준)
    dns_query: str = ""
    dns_qtype: str = ""
    dns_rcode: str = ""
    dns_response: bool = False
    dns_answers: str = ""
    sni: str = ""
    http_host: str = ""
    arp_op: int = 0
    arp_sender_ip: str = ""
    arp_sender_mac: str = ""
    arp_target_ip: str = ""
    retrans: bool = False
    info: str = ""                # tshark Protocol 컬럼 (원본 표시용)
    process: str = ""             # 매핑된 프로세스 (best effort)
    preview: str = ""             # 본문 앞부분(비밀번호 값은 * 로 가림), 화면 표시용
    cred_kind: str = ""           # 평문 로그인 정보가 실린 패킷이면 종류 (값은 저장하지 않는다)
    cred_where: str = ""
    cred_fields: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def is_syn_only(self) -> bool:
        return self.proto == "TCP" and bool(self.tcp_flags & SYN) and not (self.tcp_flags & ACK)


def _int(s: str, base: int = 10) -> int:
    try:
        return int(s, base) if s else 0
    except ValueError:
        return 0


QTYPES = {"1": "A", "2": "NS", "5": "CNAME", "12": "PTR", "15": "MX", "16": "TXT", "28": "AAAA",
          "33": "SRV", "65": "HTTPS", "255": "ANY"}
RCODES = {"0": "NOERROR", "1": "FORMERR", "2": "SERVFAIL", "3": "NXDOMAIN", "4": "NOTIMP", "5": "REFUSED"}


def parse_tshark_line(line: str, local_ips: set[str] | None = None) -> Packet | None:
    f = line.rstrip("\n").split("\t")
    f += [""] * (len(TSHARK_FIELDS) - len(f))
    try:
        ts = float(f[0])
    except ValueError:
        return None
    p = Packet(ts=ts, length=_int(f[1]))
    p.src, p.dst = f[2] or f[4], f[3] or f[5]
    proto_col = f[11]
    p.info = proto_col
    if f[6] or f[7]:
        p.proto, p.sport, p.dport = "TCP", _int(f[6]), _int(f[7])
        p.tcp_flags = _int(f[10], 16)
    elif f[8] or f[9]:
        p.proto, p.sport, p.dport = "UDP", _int(f[8]), _int(f[9])
    elif f[19]:
        p.proto = "ARP"
    elif f[25] or f[26] or "ICMP" in proto_col.upper():
        p.proto = "ICMP"
    if p.proto == "ARP":
        p.arp_op = _int(f[19])
        p.arp_sender_ip, p.arp_sender_mac, p.arp_target_ip = f[20], f[21].lower(), f[22]
        p.src, p.dst = p.arp_sender_ip, p.arp_target_ip
    # L7
    up = proto_col.upper()
    if f[12] or "DNS" in up:
        p.l7 = "DNS"
        p.dns_query = f[12].lower().rstrip(".")
        p.dns_qtype = QTYPES.get(f[13].split(",")[0], f[13].split(",")[0])
        p.dns_rcode = RCODES.get(f[14], f[14])
        p.dns_response = f[15] == "1" or f[15].lower() == "true"
        p.dns_answers = ",".join(x for x in (f[16], f[17]) if x)
    elif f[18] or up.startswith("TLS") or "SSL" in up:
        p.l7, p.sni = "TLS", f[18].lower()
    elif f[24] or up.startswith("HTTP"):
        p.l7, p.http_host = "HTTP", f[24]
    elif f[27] or "DHCP" in up or "BOOTP" in up:
        p.l7 = "DHCP"
    elif "QUIC" in up:
        p.l7 = "QUIC"
    p.retrans = bool(f[23])
    p.direction = direction_of(p, local_ips or set())
    return p


def direction_of(p: Packet, local_ips: set[str]) -> str:
    if p.src in local_ips:
        return "out"
    if p.dst in local_ips:
        return "in"
    return "local" if p.proto == "ARP" else "other"


def is_private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified


def is_noise_ip(ip: str) -> bool:
    """저장할 가치가 없는 주소: 멀티캐스트/브로드캐스트/링크로컬/미지정 (mDNS, SSDP 같은 기기 탐색 트래픽)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_multicast or a.is_link_local or a.is_unspecified or ip == "255.255.255.255" or (a.version == 4 and ip.endswith(".255"))


def is_public(ip: str) -> bool:
    return bool(ip) and not is_private(ip)


def tcp_flags_str(flags: int) -> str:
    names = [("S", SYN), ("A", ACK), ("F", FIN), ("R", RST), ("P", 0x08), ("U", 0x20)]
    return "".join(n for n, bit in names if flags & bit) or "-"
