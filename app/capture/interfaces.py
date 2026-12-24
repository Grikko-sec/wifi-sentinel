"""인터페이스/바이너리/권한 점검."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path


def run(cmd: list[str], timeout: float = 5) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def wifi_interface() -> str:
    out = run(["networksetup", "-listallhardwareports"])
    m = re.search(r"Hardware Port: (?:Wi-Fi|AirPort)\s*\nDevice: (\w+)", out)
    return m.group(1) if m else "en0"


def local_addresses(iface: str) -> set[str]:
    out = run(["ifconfig", iface])
    ips = set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", out))
    ips |= {a.split("%")[0] for a in re.findall(r"inet6 ([0-9a-f:]+)", out)}
    return ips


TCPDUMP = "/usr/sbin/tcpdump"   # macOS 기본 탑재


def binaries(wireshark_dir: str) -> dict[str, str | None]:
    """tcpdump(필수, macOS 내장) 와 tshark(선택, Wireshark 설치 시)."""
    ts = Path(wireshark_dir) / "tshark"
    return {"tcpdump": TCPDUMP if Path(TCPDUMP).exists() else None, "tshark": str(ts) if ts.exists() else None}


def preflight(cfg: dict) -> list[dict]:
    """캡처 가능 여부 점검 결과 목록 [{name, ok, detail}]."""
    from .permission import bpf_ok
    bins = binaries(cfg["wireshark_dir"])
    checks = [{"name": "tcpdump", "ok": bool(bins["tcpdump"]), "detail": bins["tcpdump"] or f"{TCPDUMP} 없음"},
              {"name": "BPF 권한", "ok": bpf_ok(),
               "detail": "읽기/쓰기 가능" if bpf_ok() else "/dev/bpf* 접근 불가: 앱의 '캡처 권한 설정' 버튼으로 한 번만 허용하세요"}]
    if cfg.get("capture_backend") == "tshark":
        checks.append({"name": "tshark", "ok": bool(bins["tshark"]), "detail": bins["tshark"] or "Wireshark 미설치 → tcpdump 로 대체됨"})
    return checks


def guard_child(proc: "subprocess.Popen") -> None:
    """부모(이 앱)가 어떤 방식으로 종료돼도 자식(tshark/dumpcap)이 남지 않게 감시 셸을 붙인다.
    macOS 에는 PR_SET_PDEATHSIG 가 없어 별도 watcher 로 대체."""
    cmd = f'while kill -0 {os.getpid()} 2>/dev/null; do sleep 1; done; kill {proc.pid} 2>/dev/null'
    try:
        subprocess.Popen(["/bin/sh", "-c", cmd], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError:
        pass


def kernel_drops(pid: int) -> int:
    """macOS 커널이 이 캡처 프로세스에 전달하지 못하고 버린 패킷 수 (netstat -B 의 RDrop)."""
    try:
        out = subprocess.run(["/usr/sbin/netstat", "-B"], capture_output=True, text=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return 0
    return parse_kernel_drops(out, pid)


def parse_kernel_drops(out: str, pid: int) -> int:
    for ln in out.splitlines():
        c = ln.split()
        if len(c) > 5 and c[-1] == f"tcpdump.{pid}" and c[4].isdigit():
            return int(c[4])
    return 0
