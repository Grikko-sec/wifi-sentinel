"""CoreWLAN(Wi-Fi 신호/채널) + CoreLocation(SSID 확인용 위치 권한). pyobjc 가 없거나 권한이 없으면 가능한 항목만 반환한다.
macOS 14+ 는 위치 권한이 없으면 SSID/BSSID 를 숨기지만 RSSI/채널/전송속도는 권한 없이 읽힌다."""
from __future__ import annotations

import time

try:
    import CoreLocation
    import CoreWLAN
    AVAILABLE = True
except Exception:  # noqa: BLE001 - pyobjc 미설치/비 macOS
    AVAILABLE = False

LOCATION = {0: "not_determined", 1: "restricted", 2: "denied", 3: "authorized", 4: "authorized"}
BANDS = {1: "2.4GHz", 2: "5GHz", 3: "6GHz"}
WIDTHS = {1: 20, 2: 40, 3: 80, 4: 160}      # MHz
_manager = None  # CLLocationManager 는 참조를 유지해야 권한 창이 뜬다


def location_status() -> str:
    if not AVAILABLE:
        return "unavailable"
    try:
        if not CoreLocation.CLLocationManager.locationServicesEnabled():
            return "services_off"
        return LOCATION.get(int(CoreLocation.CLLocationManager.authorizationStatus()), "unknown")
    except Exception:  # noqa: BLE001
        return "unavailable"


def request_location_permission() -> str:
    """메인 스레드(앱 시작 시)에서 호출. 아직 결정되지 않았으면 macOS 권한 창을 띄운다."""
    global _manager
    if not AVAILABLE:
        return "unavailable"
    try:
        _manager = CoreLocation.CLLocationManager.alloc().init()
        if location_status() == "not_determined":
            _manager.requestWhenInUseAuthorization()
    except Exception:  # noqa: BLE001
        pass
    return location_status()


def signal_label(rssi: int | None) -> str:
    if rssi is None:
        return "-"
    return "우수" if rssi >= -50 else "양호" if rssi >= -60 else "보통" if rssi >= -70 else "약함"


def read(iface: str) -> dict:
    """{ssid,bssid,rssi,noise,tx_rate,channel,band,location_status} — 읽지 못한 값은 None."""
    out = {"ssid": None, "bssid": None, "rssi": None, "noise": None, "tx_rate": None, "channel": None, "band": None,
           "location_status": location_status()}
    if not AVAILABLE:
        return out
    try:
        c = CoreWLAN.CWWiFiClient.sharedWiFiClient().interfaceWithName_(iface)
        if c is None:
            return out
        out["ssid"], out["bssid"] = c.ssid(), c.bssid()
        rssi = int(c.rssiValue())
        out["rssi"] = rssi if rssi != 0 else None          # 0 = 미연결/미측정
        out["noise"] = int(c.noiseMeasurement()) or None
        out["tx_rate"] = float(c.transmitRate()) or None
        ch = c.wlanChannel()
        if ch is not None:
            out["channel"], out["band"] = int(ch.channelNumber()), BANDS.get(int(ch.channelBand()))
    except Exception:  # noqa: BLE001
        pass
    return out


def security_label(codes: set[int]) -> tuple[str, str]:
    """CWSecurity 코드 집합 -> (표시 이름, 등급: 안전/주의/취약)."""
    if 0 in codes:
        return "개방 (암호 없음)", "취약"
    if codes & {1, 6}:
        return "WEP", "취약"
    # 13(WPA3Transition)은 일반 WPA2 AP 에도 참으로 보고되므로 판정에 쓰지 않는다
    if 11 in codes:
        return ("WPA2/WPA3 개인" if 4 in codes else "WPA3 개인"), "안전"
    if 12 in codes:
        return "WPA3 기업", "안전"
    if codes & {8, 9}:
        return "WPA2 기업", "안전"
    if 4 in codes:
        return ("WPA/WPA2 개인 (구형 허용)", "주의") if 2 in codes else ("WPA2 개인", "안전")
    if codes & {14, 15}:
        return "OWE (암호 없이 암호화)", "주의"
    if codes & {2, 3, 7}:
        return "WPA (구형)", "주의"
    return "알 수 없음", "주의"


def access_type(security: str) -> str:
    """접속할 때 필요한 것: 공개 / 비밀번호 / 계정 로그인."""
    if security.startswith(("개방", "OWE")):
        return "공개"
    if "기업" in security:
        return "계정 로그인"
    return "확인 불가" if security == "알 수 없음" else "비밀번호"


def scan(iface: str) -> dict:
    """주변 AP 목록(신호 센 순). SSID/BSSID 는 위치 권한이 있어야 읽힌다."""
    out = {"networks": [], "error": "", "location_status": location_status()}
    if not AVAILABLE:
        out["error"] = "CoreWLAN 을 사용할 수 없습니다."
        return out
    try:
        c = CoreWLAN.CWWiFiClient.sharedWiFiClient().interfaceWithName_(iface)
        if c is None:
            out["error"] = f"Wi-Fi 인터페이스({iface})를 찾을 수 없습니다."
            return out
        for attempt in range(3):                      # 시스템이 스캔 중이면 'Resource busy' → 잠깐 뒤 재시도
            found, err = c.scanForNetworksWithName_error_(None, None)
            if err is None:
                break
            if attempt < 2:
                time.sleep(2)
        if err is not None:
            out["error"] = f"스캔 실패: {err.localizedDescription()} (잠시 후 다시 시도하세요)"
        current, channel = c.bssid(), c.wlanChannel()
        for n in found or []:
            ch = n.wlanChannel()
            label, level = security_label({i for i in range(16) if n.supportsSecurity_(i)})
            out["networks"].append({
                "ssid": n.ssid(), "bssid": n.bssid(), "rssi": int(n.rssiValue()),
                "channel": int(ch.channelNumber()) if ch else None, "band": BANDS.get(int(ch.channelBand())) if ch else None,
                "width": WIDTHS.get(int(ch.channelWidth())) if ch else None, "security": label, "access": access_type(label), "level": level,
                "connected": bool(current) and n.bssid() == current,
                "same_channel": bool(ch and channel) and int(ch.channelNumber()) == int(channel.channelNumber())
                and int(ch.channelBand()) == int(channel.channelBand())})
        out["networks"].sort(key=lambda x: -x["rssi"])
    except Exception as e:  # noqa: BLE001
        out["error"] = f"스캔 실패: {type(e).__name__}: {e}"
    return out
