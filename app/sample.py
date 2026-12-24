"""합성 샘플 트래픽: 실제 캡처 없이 UI/탐지/경보를 재현·검증한다 (자체 장비 내부에서만 생성)."""
from __future__ import annotations

import random

from .analyzer.protocol import ACK, SYN, Packet

LOCAL = "192.168.10.180"
GW = "192.168.10.1"


def normal_traffic(t0: float, seconds: int = 60, rnd: random.Random | None = None) -> list[Packet]:
    r = rnd or random.Random(1)
    out: list[Packet] = []
    for i in range(seconds):
        t = t0 + i
        dst = r.choice(["142.250.76.110", "17.253.144.10", "104.18.32.7"])
        sp = 50000 + r.randint(0, 999)
        out.append(Packet(t, 74, LOCAL, dst, sp, 443, "TCP", "", SYN, "out"))
        out.append(Packet(t + .02, 74, dst, LOCAL, 443, sp, "TCP", "", SYN | ACK, "in"))
        out.append(Packet(t + .03, 517, LOCAL, dst, sp, 443, "TCP", "TLS", ACK, "out", sni="www.example.com"))
        out.append(Packet(t + .05, 1400, dst, LOCAL, 443, sp, "TCP", "TLS", ACK, "in"))
        if i % 5 == 0:
            out.append(Packet(t, 80, LOCAL, "168.126.63.1", 53000 + i, 53, "UDP", "DNS", 0, "out", dns_query="www.example.com", dns_qtype="A"))
            out.append(Packet(t + .01, 120, "168.126.63.1", LOCAL, 53, 53000 + i, "UDP", "DNS", 0, "in", dns_query="www.example.com",
                              dns_qtype="A", dns_rcode="NOERROR", dns_response=True, dns_answers="93.184.216.34"))
    out.append(Packet(t0, 60, GW, LOCAL, 0, 0, "ARP", "", 0, "local", arp_op=2, arp_sender_ip=GW,
                      arp_sender_mac="00:00:5e:00:53:01", arp_target_ip=LOCAL))
    return out


def portscan(t0: float, target: str = "203.0.113.50", ports: int = 40) -> list[Packet]:
    return [Packet(t0 + i * 0.05, 60, LOCAL, target, 41000 + i, 1000 + i, "TCP", "", SYN, "out") for i in range(ports)]


def dns_burst(t0: float, n: int = 300) -> list[Packet]:
    return [Packet(t0 + i * 0.1, 80, LOCAL, "168.126.63.1", 40000 + i, 53, "UDP", "DNS", 0, "out",
                   dns_query=f"host{i}.cdn.example.net", dns_qtype="A") for i in range(n)]


def dns_tunnel(t0: float, n: int = 8) -> list[Packet]:
    names = ["a9f3k2lq8xz0vb7n4m1c5r6t3y2uie8o.t.evil-example.com", "q1w2e3r4t5y6u7i8o9p0asdfghjklzxc.t.evil-example.com"]
    return [Packet(t0 + i, 120, LOCAL, "168.126.63.1", 45000 + i, 53, "UDP", "DNS", 0, "out",
                   dns_query=names[i % 2][:-len("t.evil-example.com")] + f"{i:02d}x.t.evil-example.com", dns_qtype="TXT") for i in range(n)]


def arp_spoof(t0: float, fake_mac: str = "de:ad:be:ef:00:01") -> list[Packet]:
    return [Packet(t0, 60, GW, LOCAL, 0, 0, "ARP", "", 0, "local", arp_op=2, arp_sender_ip=GW,
                   arp_sender_mac=fake_mac, arp_target_ip=LOCAL)]


def beacon(t0: float, dst: str = "45.33.32.156", count: int = 12, interval: float = 30.0) -> list[Packet]:
    return [Packet(t0 + i * interval, 74, LOCAL, dst, 52000 + i, 8443, "TCP", "", SYN, "out") for i in range(count)]


def tcp_failures(t0: float, n: int = 150) -> list[Packet]:
    out = []
    for i in range(n):
        out.append(Packet(t0 + i * 0.1, 54, "198.51.100.9", LOCAL, 443, 52100 + (i % 20), "TCP", "", 0x04 | ACK, "in"))
    return out


def full_demo(t0: float) -> list[Packet]:
    pk = normal_traffic(t0, 120)
    pk += portscan(t0 + 130) + dns_tunnel(t0 + 140) + arp_spoof(t0 + 150) + beacon(t0 + 160, count=10, interval=10) + tcp_failures(t0 + 330)
    pk += dns_burst(t0 + 400, 260) + brute_force(t0 + 450) + host_sweep(t0 + 500) + suspicious_port(t0 + 520) + cleartext(t0 + 530)
    return sorted(pk, key=lambda p: p.ts)


def brute_force(t0: float, attacker: str = "45.33.32.156", port: int = 22, n: int = 25) -> list[Packet]:
    """외부에서 이 Mac 의 SSH 로 반복 접속 시도 (합성)."""
    return [Packet(t0 + i * 1.5, 60, attacker, LOCAL, 50000 + i, port, "TCP", "", SYN, "in") for i in range(n)]


def host_sweep(t0: float, port: int = 445, hosts: int = 30) -> list[Packet]:
    return [Packet(t0 + i * 0.2, 60, LOCAL, f"192.168.10.{i + 2}", 42000 + i, port, "TCP", "", SYN, "out") for i in range(hosts)]


def suspicious_port(t0: float, dst: str = "45.33.32.156", port: int = 4444) -> list[Packet]:
    return [Packet(t0, 74, LOCAL, dst, 53000, port, "TCP", "", SYN, "out")]


def cleartext(t0: float, dst: str = "45.33.32.156", port: int = 23) -> list[Packet]:
    return [Packet(t0, 74, LOCAL, dst, 53100, port, "TCP", "", SYN, "out")]


def plaintext_login(t0: float, dst: str = "45.33.32.156", kind: str = "http") -> list[Packet]:
    """평문 로그인 패킷(값은 가짜). 디코더가 채우는 필드를 직접 지정한다."""
    p = Packet(t0, 420, LOCAL, dst, 53200, 80 if kind == "http" else 21, "TCP", "HTTP" if kind == "http" else "", 0x18, "out")
    if kind == "http":
        p.cred_kind, p.cred_where, p.cred_fields = "HTTP 로그인 (비밀번호 입력란)", "example.test/login", "password"
    else:
        p.cred_kind = "FTP 비밀번호"
    return [p]
