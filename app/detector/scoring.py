"""위험 점수(0~100). 기본 점수 + 근거별 가중치(표시용)로 구성한다."""
from __future__ import annotations

BASE = {"PORTSCAN-001": 70, "ARP-001": 75, "DNS-001": 45, "DNS-002": 45, "FLOW-001": 15,
        "TRAFFIC-001": 45, "BEACON-001": 45, "TCP-001": 40,
        "BRUTE-001": 60, "HOSTSWEEP-001": 55, "SUSPORT-001": 45, "CLEARTEXT-001": 25, "CRED-001": 65}
TITLES = {"PORTSCAN-001": "다수 포트 접근", "ARP-001": "ARP 매핑 변동", "DNS-001": "DNS 요청 급증",
          "DNS-002": "이상 DNS 질의", "FLOW-001": "신규 외부 목적지", "TRAFFIC-001": "통신량 급증",
          "BEACON-001": "주기적 반복 연결", "TCP-001": "TCP 실패·재전송 급증",
          "BRUTE-001": "무차별 대입(로그인 시도) 징후", "HOSTSWEEP-001": "다수 호스트 스캔(내부망 탐색)",
          "SUSPORT-001": "백도어/Tor 등 의심 포트 통신", "CLEARTEXT-001": "평문 프로토콜 사용", "CRED-001": "평문 로그인 정보 전송"}
FALSE_POSITIVE_NOTES = {
    "PORTSCAN-001": "정상 진단 도구(포트 점검, 네트워크 스캐너)일 수 있습니다.",
    "ARP-001": "AP 로밍·공유기 교체·이중화 장비일 수 있습니다.",
    "DNS-001": "앱 업데이트나 브라우저 프리패치로 정상적으로 급증할 수 있습니다.",
    "DNS-002": "CDN·보안 소프트웨어가 긴 이름을 쓰기도 합니다.",
    "FLOW-001": "신규 목적지라는 사실만으로 악성이 아닙니다.",
    "TRAFFIC-001": "대용량 백업·다운로드일 수 있습니다.",
    "BEACON-001": "헬스체크·동기화 앱도 주기적으로 연결합니다.",
    "TCP-001": "네트워크 장애나 패킷 손실로도 발생합니다.",
    "BRUTE-001": "본인이 다른 기기에서 SSH/원격 데스크톱에 반복 접속(재시도)한 경우일 수 있습니다.",
    "HOSTSWEEP-001": "네트워크 스캐너·기기 검색 앱(AirPlay/프린터 탐색 등)도 비슷하게 보입니다.",
    "SUSPORT-001": "해당 포트를 쓰는 정상 서비스(게임, 개발 도구, IRC)일 수 있습니다.",
    "CLEARTEXT-001": "오래된 장비·사내 시스템이 평문 프로토콜을 쓰기도 합니다.",
    "CRED-001": "공유기 관리 화면이나 테스트 서버처럼 내부 장비의 http 로그인일 수 있습니다. 그래도 같은 Wi-Fi 에서는 엿볼 수 있습니다.",
}
# MITRE ATT&CK 매핑: 해킹 기법 분류 + 쉬운 설명 (참고용 분류이며 공격 확정이 아님)
ATTACK = {
    "PORTSCAN-001": ("T1046", "Network Service Discovery", "정찰", "열려 있는 서비스(포트)를 찾아 공격 대상을 고르는 단계입니다."),
    "HOSTSWEEP-001": ("T1018", "Remote System Discovery", "정찰/내부 이동", "같은 네트워크의 다른 기기를 찾아내는 단계입니다."),
    "BRUTE-001": ("T1110", "Brute Force", "초기 침투", "비밀번호를 반복 시도해 로그인하려는 방식입니다."),
    "ARP-001": ("T1557.002", "ARP Cache Poisoning", "자격증명 접근/가로채기", "공유기인 척 MAC 을 속여 통신을 가로채는 중간자(MITM) 공격 기법입니다."),
    "DNS-002": ("T1071.004", "DNS 터널링(Application Layer Protocol: DNS)", "명령·제어/유출", "DNS 질의에 데이터를 숨겨 외부와 몰래 통신하는 방식입니다."),
    "BEACON-001": ("T1071", "Application Layer Protocol (C2 Beaconing)", "명령·제어(C2)", "감염된 기기가 공격자 서버에 일정 주기로 접속해 지시를 기다리는 방식입니다."),
    "SUSPORT-001": ("T1571", "Non-Standard Port", "명령·제어(C2)", "백도어/원격 제어 도구가 흔히 쓰는 포트로의 통신입니다."),
    "TRAFFIC-001": ("T1041", "Exfiltration Over C2 Channel", "데이터 유출", "대량의 데이터를 외부로 내보내는 행위와 유사한 패턴입니다."),
    "CLEARTEXT-001": ("T1040", "Network Sniffing (노출 위험)", "자격증명 접근", "암호화되지 않아 같은 네트워크에서 계정 정보가 엿보일 수 있습니다."),
    "CRED-001": ("T1040", "Network Sniffing (노출 위험)", "자격증명 접근", "암호화되지 않은 로그인 정보는 같은 네트워크의 누구나 엿볼 수 있습니다."),
    "DNS-001": ("T1071.004", "Application Layer Protocol: DNS", "명령·제어", "DNS 를 이용한 비정상 통신의 징후일 수 있습니다(대부분 정상 앱 동작)."),
    "FLOW-001": ("-", "신규 목적지(참고)", "-", "새 목적지 자체는 위협이 아닙니다. 다른 징후와 함께 볼 때만 의미가 있습니다."),
    "TCP-001": ("-", "연결 실패 급증(참고)", "-", "스캔 응답이거나 단순 네트워크 장애일 수 있습니다."),
}
LEVELS = ["정보", "주의", "높음", "긴급"]


def severity_of(score: int) -> str:
    return "긴급" if score >= 90 else "높음" if score >= 65 else "주의" if score >= 30 else "정보"


def level_index(sev: str) -> int:
    return LEVELS.index(sev) if sev in LEVELS else 0


def score_event(rule_id: str, signals: list[tuple[str, int]]) -> tuple[int, list[dict]]:
    """signals = [(근거 설명, 가중치)] -> (점수, 근거별 가중치 목록)."""
    base = BASE.get(rule_id, 30)
    parts = [{"signal": "규칙 기본 점수", "weight": base}] + [{"signal": s, "weight": w} for s, w in signals]
    return max(0, min(100, sum(x["weight"] for x in parts))), parts
