"""Wi-Fi/네트워크 상태 감시: SSID, 인터페이스, IP, 게이트웨이, DNS 변경 감지."""
from __future__ import annotations

import re
import threading
from typing import Callable

from . import corewlan
from .interfaces import run

REDACTED = {"", "<redacted>", "redacted"}


def _clean(v: str | None) -> str | None:
    v = (v or "").strip()
    return None if v.lower() in REDACTED else v


def read_state(iface: str) -> dict:
    ifc = run(["ifconfig", iface])
    summary = run(["ipconfig", "getsummary", iface])
    state: dict = {"interface": iface, "ssid": None, "bssid": None, "rssi": None, "channel": None}
    state["link_up"] = "status: active" in ifc
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-f]+)", ifc)
    state["local_ip"] = m.group(1) if m else None
    if m:
        mask = int(m.group(2), 16)
        state["subnet"] = f"{bin(mask).count('1')}"
    # SSID: 최신 macOS는 위치 권한 없이는 <redacted> 로 숨김 -> 미확인 처리
    ssid = None
    m = re.search(r"Current Wi-Fi Network: (.+)", run(["networksetup", "-getairportnetwork", iface]))
    if m:
        ssid = _clean(m.group(1))
    if not ssid:
        m = re.search(r"^\s*SSID\s*:\s*(.+)$", summary, re.M)
        ssid = _clean(m.group(1)) if m else None
    state["ssid"] = ssid
    cw = corewlan.read(iface)                          # CoreWLAN: 위치 권한이 있으면 SSID/BSSID, 없어도 RSSI/채널
    for k in ("rssi", "noise", "tx_rate", "channel", "band", "location_status"):
        state[k] = cw[k]
    state["ssid"] = ssid or cw["ssid"]
    m = re.search(r"^\s*BSSID\s*:\s*(.+)$", summary, re.M)
    state["bssid"] = _clean(m.group(1)) if m else None
    state["bssid"] = state["bssid"] or _clean(cw["bssid"])
    m = re.search(r"gateway: (\S+)", run(["route", "-n", "get", "default"]))
    gw = m.group(1) if m else None
    if not gw:
        m = re.search(r"^\s*Router\s*:\s*(\S+)", summary, re.M)
        gw = m.group(1) if m else None
    state["gateway_ip"] = gw
    state["gateway_mac"] = None
    if gw:
        m = re.search(rf"\({re.escape(gw)}\) at ([0-9a-f]{{1,2}}(?::[0-9a-f]{{1,2}}){{5}}) on", run(["arp", "-an"]))
        if m:
            state["gateway_mac"] = ":".join(x.zfill(2) for x in m.group(1).split(":"))
    dns = []
    for ns in re.findall(r"nameserver\[\d+\] : (\S+)", run(["scutil", "--dns"])):
        if ns not in dns:
            dns.append(ns)
    state["dns"] = dns
    return state


# 변경 감지 대상 키 -> 이벤트 종류
WATCHED = {
    "ssid": "SSID_CHANGED", "bssid": "BSSID_CHANGED", "local_ip": "IP_CHANGED",
    "gateway_ip": "GATEWAY_CHANGED", "gateway_mac": "GATEWAY_MAC_CHANGED", "dns": "DNS_CHANGED",
    "link_up": "LINK_CHANGED",
}
# 정상 로밍·장비 교체 가능성이 있어 '확인 필요'로 표시할 항목
NEEDS_CHECK = {"BSSID_CHANGED", "GATEWAY_MAC_CHANGED"}


def diff_states(old: dict, new: dict) -> list[dict]:
    changes = []
    for key, etype in WATCHED.items():
        if old.get(key) != new.get(key):
            changes.append({"event_type": etype, "old": old.get(key), "new": new.get(key),
                            "needs_check": etype in NEEDS_CHECK})
    return changes


class WifiWatcher(threading.Thread):
    """주기적으로 상태를 읽어 변경 시 on_change(changes, old, new) 콜백."""

    def __init__(self, iface: str, interval: float, on_change: Callable[[list, dict, dict], None],
                 reader: Callable[[str], dict] = read_state):
        super().__init__(daemon=True, name="wifi-watcher")
        self.iface, self.interval, self.on_change, self.reader = iface, interval, on_change, reader
        self.state: dict = {}
        self._halt = threading.Event()

    def poll_once(self) -> None:
        new = self.reader(self.iface)
        if self.state:
            changes = diff_states(self.state, new)
            if changes:
                self.on_change(changes, self.state, new)
        else:
            self.on_change([], {}, new)
        self.state = new

    def run(self) -> None:
        while not self._halt.is_set():
            try:
                self.poll_once()
            except Exception:  # noqa: BLE001 - 감시 스레드는 죽지 않는다
                pass
            self._halt.wait(self.interval)

    def stop(self) -> None:
        self._halt.set()
