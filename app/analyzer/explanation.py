"""규칙 기반 한국어 설명 엔진.
순서: 관측 사실 -> 의미 -> 이상 여부 -> 근거/불확실성 -> 확인 권장 사항. 관측/추정을 구분한다."""
from __future__ import annotations

from .protocol import ACK, FIN, RST, SYN, Packet, is_public, tcp_flags_str

WELL_KNOWN = {53: "DNS", 80: "HTTP", 443: "HTTPS/TLS", 22: "SSH", 123: "NTP", 67: "DHCP", 68: "DHCP",
              5353: "mDNS", 1900: "SSDP", 3389: "RDP", 445: "SMB", 25: "SMTP", 993: "IMAPS"}


def explain_packet(p: Packet) -> dict:
    """패킷 하나에 대한 설명 dict: observed / meaning / anomaly / uncertainty / advice."""
    observed, meaning, unc = "", "", ""
    adv = "특별한 조치가 필요하지 않습니다."
    if p.proto == "ARP":
        if p.arp_op == 1:
            observed = f"{p.arp_sender_ip or '?'} 가 {p.arp_target_ip} 의 MAC 주소를 물었습니다(ARP 요청)."
            meaning = "같은 네트워크에서 상대 장치의 하드웨어 주소를 찾는 정상적인 절차입니다."
        else:
            observed = f"{p.arp_sender_ip} 의 MAC 주소는 {p.arp_sender_mac} 라고 알렸습니다(ARP 응답)."
            meaning = "IP-MAC 매핑 정보입니다. 게이트웨이의 MAC 이 갑자기 바뀌면 확인이 필요합니다."
    elif p.l7 == "DNS":
        if p.dns_response:
            observed = f"DNS 서버가 '{p.dns_query}' 에 대해 {p.dns_rcode or '응답'} 으로 답했습니다" + (
                f" (답: {p.dns_answers})." if p.dns_answers else ".")
            meaning = "도메인 이름을 IP 주소로 바꾸는 과정의 응답입니다."
        else:
            observed = f"DNS 서버에 '{p.dns_query}' 의 {p.dns_qtype or ''} 주소를 조회했습니다."
            meaning = "앱이 접속하려는 도메인의 IP 를 찾는 정상적인 절차입니다."
        unc = "암호화 DNS(DoH/DoT)를 쓰면 이 조회는 보이지 않습니다."
    elif p.proto == "TCP":
        fl = tcp_flags_str(p.tcp_flags)
        if p.tcp_flags & SYN and not p.tcp_flags & ACK:
            observed = f"{p.src}:{p.sport} 가 {p.dst}:{p.dport} 로 TCP 연결을 시작했습니다(SYN)."
            meaning = "TCP 3-way handshake 의 첫 단계입니다."
        elif p.tcp_flags & SYN and p.tcp_flags & ACK:
            observed = f"{p.src}:{p.sport} 가 연결 요청을 수락했습니다(SYN-ACK)."
            meaning = "TCP 3-way handshake 의 두 번째 단계입니다."
        elif p.tcp_flags & RST:
            observed = f"{p.src}:{p.sport} 가 연결을 강제로 끊었습니다(RST)."
            meaning = "닫힌 포트 접근이거나 비정상 종료입니다. 소수라면 흔한 현상입니다."
        elif p.tcp_flags & FIN:
            observed = f"{p.src}:{p.sport} 가 연결 종료를 시작했습니다(FIN)."
            meaning = "정상적인 연결 종료 절차입니다."
        else:
            observed = f"{p.src}:{p.sport} → {p.dst}:{p.dport} TCP 데이터/확인 패킷 ({p.length}바이트, 플래그 {fl})."
            meaning = "연결 상태에서 오가는 일반 패킷입니다."
        if p.l7 == "TLS":
            meaning = "TLS 암호화 연결로 보이며 내용은 확인할 수 없습니다." + (
                f" 관측된 서버 이름(SNI): {p.sni}." if p.sni else "")
            unc = "ECH 등으로 서버 이름이 가려질 수 있습니다."
        elif p.l7 == "HTTP":
            observed += f" (평문 HTTP{', Host: ' + p.http_host if p.http_host else ''})"
            meaning = "암호화되지 않은 HTTP 통신입니다. 내용이 네트워크에서 노출될 수 있습니다."
            adv = "민감한 정보가 평문으로 오가는지 확인하세요."
        if p.retrans:
            meaning += " 재전송된 패킷입니다(네트워크 손실/지연 가능)."
    elif p.proto == "UDP":
        svc = WELL_KNOWN.get(p.dport) or WELL_KNOWN.get(p.sport) or ""
        observed = f"{p.src}:{p.sport} → {p.dst}:{p.dport} UDP 패킷 ({p.length}바이트){' · ' + svc if svc else ''}."
        meaning = {"QUIC": "QUIC(HTTP/3) 암호화 통신으로 보이며 내용은 확인할 수 없습니다.",
                   "DHCP": "IP 주소 할당 절차(DHCP)입니다."}.get(p.l7, "연결 없이 주고받는 UDP 통신입니다.")
    elif p.proto == "ICMP":
        observed = f"{p.src} → {p.dst} ICMP 패킷 ({p.info})."
        meaning = "연결 확인(ping) 또는 오류 통지에 쓰입니다."
    else:
        observed = f"{p.src or '?'} → {p.dst or '?'} {p.info or '기타'} 패킷 ({p.length}바이트)."
        meaning = "분류되지 않은 프로토콜입니다."
    ext = p.dst if p.direction == "out" else p.src
    if p.direction in ("in", "out") and is_public(ext) and p.proto in ("TCP", "UDP"):
        unc = (unc + " " if unc else "") + "상대 IP 만으로는 실제 서비스/사용자를 확정할 수 없습니다(추정)."
    if p.process:
        observed += f" [프로세스: {p.process} — 추정(best effort)]"
    return {"observed": observed, "meaning": meaning, "anomaly": "단일 패킷만으로 이상 여부를 판단하지 않습니다.",
            "uncertainty": unc or "-", "advice": adv}


def format_explanation(e: dict) -> str:
    return (f"관측: {e['observed']}\n의미: {e['meaning']}\n이상 여부: {e['anomaly']}\n"
            f"불확실성: {e['uncertainty']}\n권장: {e['advice']}")
