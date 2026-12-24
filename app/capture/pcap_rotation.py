"""순환 PCAP 버퍼(tcpdump ring) + 이벤트 전후 증거 추출."""
from __future__ import annotations

import signal
import subprocess
import threading
import time
from pathlib import Path

from . import interfaces
from .pcapfile import PcapReader, PcapWriter


class PcapRing:
    """tcpdump 순환 기록(-C/-W) + 이벤트 전후 구간을 증거 PCAP 로 잘라 보존. Wireshark 도구가 필요 없다."""

    def __init__(self, tcpdump: str | None, iface: str, bpf: str, ring_dir: Path, evidence_dir: Path, cfg: dict):
        self.tcpdump = tcpdump
        self.iface, self.bpf, self.cfg = iface, bpf, cfg
        self.ring_dir, self.evidence_dir = Path(ring_dir), Path(evidence_dir)
        self.ring_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.proc: subprocess.Popen | None = None
        self.status, self.error = "stopped", ""
        self._started = 0.0

    def kill_stale(self) -> None:
        """이전 실행이 비정상 종료되며 남긴 우리 tcpdump(같은 링 경로)을 정리."""
        try:
            import psutil
            for p in psutil.process_iter(["cmdline"]):
                cl = p.info["cmdline"] or []
                if cl and cl[0].endswith("tcpdump") and str(self.ring_dir) in " ".join(cl):
                    p.terminate()
        except Exception:  # noqa: BLE001
            pass

    def start(self) -> None:
        self.kill_stale()
        if not self.tcpdump:
            self.status, self.error = "error", "tcpdump 없음"
            return
        for old in self.ring_dir.glob("ring*.pcapng"):      # 이전 버전(dumpcap)이 남긴 파일
            old.unlink(missing_ok=True)
        # -U(패킷마다 디스크 기록)를 쓰면 트래픽이 많을 때 커널에서 패킷이 버려진다. 대신 추출 직전에 SIGUSR2 로 버퍼를 비운다.
        cmd = [self.tcpdump, "-i", self.iface, "-n", "-s", "0", "-w", str(self.ring_dir / "ring.pcap"),
               "-C", str(max(1, self.cfg["ring_file_size_kb"] // 1000)), "-W", str(self.cfg["ring_files"])]
        if self.bpf:
            cmd.append(self.bpf)
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        interfaces.guard_child(self.proc)
        self._started = time.time()
        self.status, self.error = "running", ""

    def check(self) -> None:
        """종료돼 있으면 오류로 표시하고, 30초 이상 지났으면 다시 시작(권한을 방금 허용한 경우 등)."""
        if self.proc and self.proc.poll() is not None:
            err = (self.proc.stderr.read() if self.proc.stderr else "")
            err = next((ln for ln in err.splitlines() if "denied" in ln.lower() or "error" in ln.lower() or "cannot" in ln.lower()), err[:300])
            self.status, self.error = "error", err[:300] or "tcpdump 종료됨"
            if time.time() - self._started > 30:
                self.start()

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
        self.status = "stopped"

    def ring_files(self) -> list[Path]:
        return sorted(self.ring_dir.glob("ring.pcap*"), key=lambda p: p.stat().st_mtime)

    def extract(self, event_id: int, t_event: float) -> str | None:
        """이벤트 시각 전후 구간을 증거 PCAP 로 보존. 성공 시 경로 반환."""
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGUSR2)
            time.sleep(0.3)
        lo, hi = t_event - self.cfg["pre_seconds"], t_event + self.cfg["post_seconds"]
        # 파일 mtime(마지막 기록)이 구간 시작 이후인 파일들이 후보
        files = [p for p in self.ring_files() if p.stat().st_mtime >= lo]
        rows, linktype = [], 1
        for path in files:
            try:
                with open(path, "rb") as f:
                    r = PcapReader(f)
                    linktype = r.linktype
                    rows += [x for x in r if lo <= x[0] <= hi]
            except (OSError, ValueError):
                continue
        if not rows:
            return None
        rows.sort(key=lambda x: x[0])
        out = self.evidence_dir / f"event_{event_id}.pcap"
        with open(out, "wb") as f:
            w = PcapWriter(f, linktype)
            for ts, wirelen, data in rows:
                w.write(ts, wirelen, data)
        return str(out)

    def schedule_extract(self, event_id: int, t_event: float, on_done) -> None:
        """post_seconds 만큼 기다렸다가 추출 (이벤트 이후 패킷 포함)."""
        def job():
            time.sleep(self.cfg["post_seconds"] + 2)
            try:
                on_done(event_id, self.extract(event_id, t_event))
            except Exception:  # noqa: BLE001
                on_done(event_id, None)
        threading.Thread(target=job, daemon=True, name=f"evidence-{event_id}").start()

    def enforce_limits(self) -> list[str]:
        """증거 폴더 보존기간/용량 상한 적용. 삭제한 파일 경로 목록 반환."""
        removed: list[str] = []
        files = sorted(self.evidence_dir.glob("event_*.pcap*"), key=lambda p: p.stat().st_mtime)
        cutoff = time.time() - self.cfg["evidence_retention_days"] * 86400
        for p in list(files):
            if p.stat().st_mtime < cutoff:
                p.unlink(missing_ok=True); files.remove(p); removed.append(str(p))
        limit = self.cfg["evidence_max_mb"] * 1024 * 1024
        while files and sum(p.stat().st_size for p in files) > limit:
            old = files.pop(0); old.unlink(missing_ok=True); removed.append(str(old))
        return removed
