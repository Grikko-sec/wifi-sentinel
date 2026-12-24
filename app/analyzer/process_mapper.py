"""플로우 <-> 프로세스 매핑 (best effort). lsof 로 사용자 소유 소켓을 주기적으로 스냅샷한다.
짧은 연결/타 사용자 프로세스는 놓칠 수 있으므로 매핑 신뢰도를 함께 기록한다."""
from __future__ import annotations

import re
import subprocess
import threading
import time

LINE = re.compile(r"^(\S+)\s+(\d+)\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(TCP|UDP)\s+(\S+)")


def parse_lsof(text: str) -> dict[tuple, tuple[int, str]]:
    """{(proto, local_ip, local_port, remote_ip, remote_port): (pid, name)}; remote 없으면 ('', 0)."""
    out: dict[tuple, tuple[int, str]] = {}
    for line in text.splitlines():
        m = LINE.match(line)
        if not m:
            continue
        name, pid, proto, addr = m.group(1), int(m.group(2)), m.group(3), m.group(4)
        name = name.replace("\\x20", " ")
        loc, _, rem = addr.partition("->")
        lip, lport = _split(loc)
        rip, rport = _split(rem) if rem else ("", 0)
        out[(proto, lip, lport, rip, rport)] = (pid, name)
    return out


def _split(s: str) -> tuple[str, int]:
    s = s.split(" ")[0]
    ip, _, port = s.rpartition(":")
    ip = ip.strip("[]")
    return ip, int(port) if port.isdigit() else 0


class ProcessMapper:
    def __init__(self, interval: float = 5.0):
        self.interval = interval
        self.table: dict[tuple, tuple[int, str]] = {}
        self.listeners: dict[tuple, tuple[int, str]] = {}
        self.updated = 0.0
        self.error = ""
        self._halt = threading.Event()
        self._exe_cache: dict[int, str] = {}

    def refresh(self, text: str | None = None) -> None:
        if text is None:
            try:
                text = subprocess.run(["lsof", "-nP", "-i"],
                                      capture_output=True, text=True, timeout=10).stdout
            except (OSError, subprocess.SubprocessError) as e:
                self.error = str(e)
                return
        tbl = parse_lsof(text)
        self.table = {k: v for k, v in tbl.items() if k[3]}
        self.listeners = {(k[0], k[2]): v for k, v in tbl.items() if not k[3]}
        self.updated = time.time()

    def lookup(self, proto: str, lip: str, lport: int, rip: str, rport: int) -> tuple[int, str, str] | None:
        """(pid, name, confidence) — 정확히 일치하면 '높음', 로컬 포트만 일치하면 '낮음'."""
        hit = self.table.get((proto, lip, lport, rip, rport))
        if hit:
            return hit[0], hit[1], "높음"
        hit = self.listeners.get((proto, lport))
        if hit:
            return hit[0], hit[1], "낮음"
        for (p, li, lp, _ri, _rp), v in self.table.items():
            if p == proto and lp == lport:
                return v[0], v[1], "낮음"
        return None

    def exe_path(self, pid: int) -> str:
        if pid not in self._exe_cache:
            try:
                import psutil
                self._exe_cache[pid] = psutil.Process(pid).exe()
            except Exception:  # noqa: BLE001
                self._exe_cache[pid] = ""
        return self._exe_cache[pid]

    def run_loop(self) -> None:
        while not self._halt.is_set():
            self.refresh()
            self._halt.wait(self.interval)

    def start(self) -> None:
        threading.Thread(target=self.run_loop, daemon=True, name="process-mapper").start()

    def stop(self) -> None:
        self._halt.set()
