# WiFi Sentinel (1차 MVP)

Mac mini 자신의 Wi-Fi 트래픽을 감시해 **어떤 프로세스가, 어디로, 어떤 프로토콜/패턴으로** 통신했는지 기록하고,
이상 통신을 탐지하면 대시보드와 Telegram 으로 알리는 수동(경고 전용) 감시 앱입니다. 자동 차단 기능은 없습니다.

## 할 수 있는 것 / 없는 것
- 가능: 프로세스·목적지 IP/도메인(SNI/DNS 관측 시)·포트·프로토콜·용량·주기, 이상 패턴 탐지, 증거 PCAP.
- 불가: HTTPS/TLS **본문 내용**, 암호화 DNS(DoH/DoT)·ECH 로 가려진 도메인, 같은 공유기 다른 기기의 트래픽(미러링 센서 필요).
- 프로세스 매핑은 best effort 입니다(짧은 연결은 '미확인'). SSID 는 macOS 가 위치 권한 없이는 숨겨 '미확인'일 수 있습니다.
- 본인 소유/허가된 네트워크에서만 사용하세요. 패킷 원본에는 사생활 정보가 있을 수 있습니다.

## 설치
```bash
cd wifi-sentinel
/opt/homebrew/bin/python3.13 -m venv .venv      # Python 3.13 사용 (3.15 는 호환성 미검증)
.venv/bin/pip install -r requirements.txt
cp .env.example .env                                   # Telegram 값 입력 (선택)
cp config/settings.example.yaml config/settings.yaml   # 선택
```
캡처는 macOS 에 내장된 `/usr/sbin/tcpdump` 와 자체 디코더(dpkt)로 동작하므로 **Wireshark 가 필요 없습니다**.
Wireshark 가 설치돼 있다면 `capture_backend: tshark` 로 TShark 를 대신 쓸 수 있습니다(선택).

## 권한 설정 (root 로 실행하지 않습니다)
패킷 캡처에는 `/dev/bpf*` 접근 권한이 필요합니다. 권한이 없으면 대시보드 상단 배너의 **'캡처 권한 설정'** 버튼을 누르고
관리자 암호를 한 번 입력하세요. 부팅 때마다 `/dev/bpf*` 소유자를 현재 사용자로 바꾸는 LaunchDaemon
(`/Library/LaunchDaemons/com.wifisentinel.bpf.plist`)이 설치되며, 로그아웃/재부팅 없이 바로 적용됩니다.
(Wireshark 의 ChmodBPF 가 이미 설치돼 있으면 이 단계는 필요 없습니다.)
```bash
.venv/bin/python -m app --preflight     # 모든 항목 OK 여야 함
# 권한 제거: sudo launchctl bootout system /Library/LaunchDaemons/com.wifisentinel.bpf.plist && sudo rm /Library/LaunchDaemons/com.wifisentinel.bpf.plist
```
권한이 없으면 대시보드 상단에 **'패킷 캡처 실패'** 배너가 표시됩니다.

## 실행 / 종료
```bash
.venv/bin/python -m app                  # http://127.0.0.1:8765  (Ctrl+C 로 종료)
.venv/bin/python -m app --demo           # 합성 샘플로 UI/탐지/경보 시연 (별도 DB: data/demo)
.venv/bin/python -m app --replay x.pcap  # PCAP 재생 분석
.venv/bin/python -m app --no-capture     # UI/DB 만 실행
```
API 는 기본 `127.0.0.1` 에만 바인딩됩니다(외부 노출 시 인증/TLS 별도 설계 필요).
`launchd` 자동 시작은 사용자 LaunchAgent 로 `python -m app` 을 등록하세요(BPF 그룹 권한만 필요, root 불필요).

## Telegram 연결
1. @BotFather 로 봇 생성 → 토큰 확보, 봇과 대화 시작 후 chat id 확인.
2. `.env` 에 `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` 입력 (코드/DB/로그에 저장되지 않음).
3. `config/settings.yaml` 의 `alerts.telegram.enabled: true` → 설정 화면에서 **테스트 전송**.

## 탐지 규칙
PORTSCAN-001 · DNS-001 · DNS-002 · ARP-001 · FLOW-001 · TRAFFIC-001 · BEACON-001 · TCP-001.
임계값/사용 여부는 설정 화면에서 변경(저장됨). 기준선 학습 기본 24시간 동안 FLOW-001 은 학습만 합니다.
이벤트에는 관측 근거, 점수 가중치, 오탐 가능성, 권장 확인 사항이 기록됩니다.
증거 PCAP: 순환 버퍼(20MB×10)에서 이벤트 전 30초/후 15초를 `data/evidence/event_<id>.pcap` 로 보존(500MB·14일 상한).

## macOS 앱(.app)으로 사용
브라우저 없이 네이티브 창으로 실행되는 앱입니다 (내장 서버 + WKWebView).
```bash
./build_app.sh                       # -> dist/WiFi Sentinel.app (약 37MB)
open "dist/WiFi Sentinel.app"        # 또는 /Applications 로 복사
.venv/bin/python assets/make_icon.py # 아이콘 재생성(선택)
```
- 설정/DB/PCAP/`.env` 는 `~/Library/Application Support/WiFi Sentinel/` 에 저장됩니다
  (Telegram 값은 이 폴더의 `.env`, 설정 변경은 `config/settings.yaml`).
- 다른 맥북에 넣을 때: `.app` 복사 + 처음 실행 시 **'캡처 권한 설정'**(관리자 암호 1회)이 필요합니다. Wireshark 는 필요 없습니다.
  서명되지 않은 앱이므로 처음 한 번 우클릭 > 열기(또는 `xattr -dr com.apple.quarantine`)가 필요할 수 있습니다.
- 창을 닫거나 종료하면 캡처(tcpdump)도 함께 종료됩니다. 개발 중에는 `.venv/bin/python run_desktop.py` 로 창 모드 실행.

## IP 조회 / 해킹 징후
- **IP 조회** 화면: IP 를 입력하면 국가·지역·ASN·사업자·역방향 DNS 를 보여주고, 현재 통신 중인 외부 IP 의 국가를 한 번에 조회합니다.
  조회한 IP 는 외부 서비스(ipwho.is)로 전송되며(7일 캐시, 분당 30회), `enrichment.geoip: false` 로 끌 수 있습니다. 국가는 위험 판단 근거가 아닙니다.
- **암호화 현황**: 접속한 사이트를 실제 데이터 형식으로 판정합니다(암호화 확인 / 일부 평문 / 평문 / 평문 로그인 / 판별 불가). "점검"을 누르면 그 사이트에 직접 접속해 인증서, TLS 버전, https 자동 전환을 확인합니다. 판정은 전송 구간에 대한 것이며 서버 자체의 취약점은 알 수 없습니다.
- **평문 로그인 탐지(CRED-001)**: 암호화 없이 전송된 비밀번호 입력란, Basic 인증, FTP/POP3/IMAP/SMTP 로그인을 찾습니다. 화면과 DB 에는 값을 남기지 않지만, 임시 PCAP 링(최대 약 200MB)에는 덮어쓰기 전까지 원본 패킷이 남습니다.
- **패킷 상세**: 패킷을 누르면 이더넷/IP/TCP/UDP/TLS/HTTP/DNS 헤더 값과 본문 앞부분이 나옵니다. HTTP 와 메일/FTP/Telnet 의 입력값, 쿠키, 인증 정보는 가려서 표시합니다.
- **해킹 징후 탐지**: BRUTE-001(무차별 대입), HOSTSWEEP-001(호스트 스캔), SUSPORT-001(백도어/Tor 포트), CLEARTEXT-001(평문 프로토콜)을 추가했고,
  모든 이벤트에 MITRE ATT&CK 기법 분류와 쉬운 설명을 붙였습니다(참고용 분류이며 공격을 확정하지 않음). 탐지·설명만 하고 차단은 하지 않습니다.

## 백그라운드 · 종료 (앱)
- **창 닫기(●)는 숨기기**입니다. 감시는 계속되고 **메뉴바 아이콘**(방패+Wi-Fi)에서 상태·미확인 개수·최근 이벤트를 보며, Dock 아이콘을 누르거나 메뉴의 "WiFi Sentinel 열기"로 창을 다시 엽니다.
- **완전 종료**: 메뉴바의 **종료**, 사이드바/설정의 **⏻ 앱 종료**(두 번 눌러야 동작), 또는 **⌘Q**. 종료하면 tcpdump 도 함께 종료됩니다.
- **macOS 알림**: 설정한 등급 이상(기본 '높음') 이벤트가 생기면 알림센터로 알립니다(처음 한 번 알림 권한 허용). 설정 화면에서 테스트 알림 가능.
- **로그인 시 자동 시작**: 설정 화면에서 켜면 LaunchAgent(`~/Library/LaunchAgents/com.wifisentinel.app.login.plist`)가 등록되어 로그인 시 **창 없이** 메뉴바에서 시작합니다. 끄면 제거됩니다.
- "창을 닫아도 백그라운드 유지"를 끄면 창을 닫을 때 앱이 종료됩니다. 터미널(`python -m app`)·개발 모드에서는 이 기능이 비활성입니다.

## 오탐 줄이기 / 처리 이력
- 이벤트 상세의 **예외 등록**에서 범위를 고릅니다(좁을수록 안전): 규칙+IP · 규칙+프로세스 · IP · 도메인 · 프로세스 · 규칙 전체, 기간은 7/30/90일/영구.
  예외 목록에는 **걸러낸 건수와 마지막 적용 시각**이 표시되어 쓰이지 않는 예외를 정리할 수 있습니다.
- **예외 추천**: 같은 패턴이 반복되거나(별도 발생 2회 이상 / 1시간 이상 지속) '정상'으로 표시한 이벤트를 후보로 보여줍니다.
  ARP 변조·포트스캔·무차별 대입·의심 포트는 보안상 중요해 **추천하지 않습니다**(수동 등록은 가능).
- **처리 이력**: 상태 변경(수동/열람 시 자동/모두 확인), 예외 등록·삭제, 설정 변경이 기록되고 이벤트 상세에 타임라인으로 보입니다(비밀값은 기록하지 않음).

## Wi-Fi 신호 · 프로세스 서명 · IP 평판
- **SSID/신호/채널**: CoreWLAN 으로 읽습니다. SSID 는 macOS **위치 권한**이 필요합니다(처음 실행 시 요청, 네트워크 화면의 '위치 권한 요청' 버튼으로 재요청).
  신호 세기(dBm)·노이즈·채널·대역·전송 속도는 권한 없이 표시됩니다. 앱을 다시 빌드하면 임시 서명이 바뀌어 권한을 다시 묻을 수 있습니다.
- **프로세스 경로/코드 서명**: `codesign` 으로 Apple/개발자(Developer ID)/임시(ad-hoc)/서명 없음/손상을 표시합니다.
  서명 없음·손상, 임시·다운로드 폴더 실행은 이벤트 점수에 가산됩니다(참고 정보이며 악성을 확정하지 않음).
- **IP 평판(AbuseIPDB)**: 설정 화면에서 API 키를 저장하면(앱의 `.env`, 권한 600) 이벤트의 외부 IP 를 자동 조회해 점수에 반영하고 Telegram 에 함께 보냅니다.
  결과 캐시, 일일 한도(기본 900회), 조회 실패 시 '조회 불가' 표시 — 신고가 없다고 '안전'으로 표기하지 않습니다.

## 보존 · 로테이션
| 대상 | 시점 | 기준 |
|---|---|---|
| 순환 PCAP | 파일 20MB/60초마다 | 10개 초과 시 오래된 것부터(약 10분 분량) |
| 증거 PCAP | 30초마다 점검 | 14일 경과 또는 500MB 초과 → 삭제, 이벤트의 PCAP 경로도 비움 |
| DB (1시간마다, 시작 직후 1회) | 플로우/DNS 14일 · 이벤트 90일 · 통계/캡처 상태 30일 · 네트워크 변경/세션 90일 · 처리 이력 365일 | 만료 IP 캐시, 만료 예외(30일 후), 고아 발송 기록·프로세스도 정리 |
| DB 공간 회수 | 하루 1회(삭제가 있었을 때) | WAL 체크포인트 + VACUUM |
| 로그 파일 | 2MB × 5개 순환 | `~/Library/Application Support/WiFi Sentinel/logs/sentinel.log` (CLI 는 `logs/`) |
앱이 꺼져 있는 동안에는 정리가 멈추며, 켜면 바로 실행됩니다. 이벤트 보존은 '마지막 발생' 기준입니다.

## 테스트
```bash
.venv/bin/python -m pytest -q     # 단위 + 샘플 PCAP 통합(내장 디코더, tshark 가 있으면 결과 비교) + 라이브 캡처 스모크
```

## 장애 확인
| 증상 | 확인 |
|---|---|
| '패킷 캡처 실패' | `--preflight`, '캡처 권한 설정' 버튼, `interface:` 값 |
| 패킷 드롭 경고 | `queue_size` 증가, `capture_filter`(BPF)로 범위 축소 |
| 프로세스 '미확인' 다수 | 정상(짧은 연결/타 사용자 프로세스). `process_map_seconds` 단축 |
| PCAP 없음 | 이벤트 후 약 17초 뒤 생성. 좌측 '엔진' 패널의 PCAP 링 상태 확인 |

데이터: `data/sentinel.db`(SQLite WAL). 보존기간은 `retention:` 설정.

## 알려진 제약
- 3차(AI 요약, 다중 센서)는 미구현. 보고서는 화면+CSV(HTML/PDF 제외). 
- 게이트웨이 MAC 은 ARP 캐시에 있을 때만 확인. 앱은 임시(ad-hoc) 서명이라 다른 맥에서는 첫 실행 때 허용이 필요할 수 있음.
- 프로세스 매핑은 lsof 스냅샷(5초 주기) 기반.

## 주변 Wi-Fi
사이드 메뉴 **주변 Wi-Fi** 에서 근처 AP 의 이름/BSSID/신호/대역/채널/폭/보안 방식을 봅니다(CoreWLAN 스캔, 결과는 저장하지 않음). 이름(SSID)·BSSID 는 위치 권한이 있어야 표시됩니다.

## 속도 측정
사이드 메뉴 **속도 측정** 에서 다운로드/업로드/지연 시간을 잽니다(macOS `networkQuality`, 애플 서버). 약 30초, 빠른 회선에서는 데이터 1GB 이상 사용. 측정 중·직후 2분은 '통신량 급증' 이벤트를 만들지 않습니다.
