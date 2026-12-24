"""실시간 캡처 워커. 기본은 macOS 내장 tcpdump + 자체 디코더(Wireshark 불필요), tshark 가 지정되면 tshark 를 사용한다.
캡처는 별도 프로세스로 분리하고, 큐는 상한과 드롭 카운터를 가진다."""
from __future__ import annotations

import os
import queue
import subprocess
import threading
import time
from collections import deque
from typing import Callable

from .decoder import Decoder
from .interfaces import guard_child
from .pcapfile import PcapReader
from ..analyzer.protocol import TSHARK_FIELDS, Packet, parse_tshark_line


class PipePump:
    """파이프를 전용 스레드가 계속 비워 메모리에 쌓아 둔다. 해석이 잠시 밀려도 tcpdump 가 멈춰 패킷을 버리지 않게 하기 위함."""

    def __init__(self, fd: int, limit: int = 128 * 1024 * 1024):
        self.fd, self.limit = fd, limit
        self._chunks: deque[bytes] = deque()
        self._size, self._eof = 0, False
        self._buf, self._pos = b"", 0
        self._cv = threading.Condition()
        threading.Thread(target=self._pump, daemon=True, name="pcap-pump").start()

    def _pump(self) -> None:
        while True:
            try:
                b = os.read(self.fd, 1 << 20)
            except OSError:
                b = b""
            with self._cv:
                if b:
                    self._chunks.append(b)
                    self._size += len(b)
                self._eof = not b
                self._cv.notify_all()
                while self._size > self.limit:          # 메모리 상한: 여기서 막히면 커널이 버리고, 그 수는 누락으로 표시된다
                    self._cv.wait()
            if not b:
                return

    def read(self, n: int) -> bytes:
        """n 바이트가 모일 때까지 기다린다. 끝나면 남은 만큼만 돌려준다."""
        while len(self._buf) - self._pos < n:
            with self._cv:
                while not self._chunks and not self._eof:
                    self._cv.wait()
                if not self._chunks:
                    break
                more = b"".join(self._chunks)
                self._chunks.clear()
                self._size = 0
                self._cv.notify_all()
            self._buf, self._pos = self._buf[self._pos:] + more, 0
        out = self._buf[self._pos:self._pos + n]
        self._pos += len(out)
        return out


class CaptureWorker(threading.Thread):
    """캡처 프로세스를 실행해 Packet 을 큐에 넣는다. 비정상 종료 시 지수 백오프로 재시작.
    tshark 가 주어지면 tshark, 아니면 tcpdump(없으면 read_file 재생만 가능)."""

    def __init__(self, tshark: str | None, iface: str, bpf: str, out_q: "queue.Queue[Packet]",
                 local_ips: Callable[[], set[str]], read_file: str | None = None, tcpdump: str | None = None):
        super().__init__(daemon=True, name="capture")
        self.tshark, self.tcpdump, self.iface, self.bpf, self.q = tshark, tcpdump, iface, bpf, out_q
        self.local_ips = local_ips
        self.decoder = Decoder(local_ips)
        self.read_file = read_file  # 지정 시 PCAP 파일을 읽어 재생 (샘플 검증용)
        self.packets_seen = 0
        self.packets_dropped = 0
        self.parse_errors = 0
        self.status = "stopped"
        self.error = ""
        self.restarts = 0
        self.proc: subprocess.Popen | None = None
        self._err_thread: threading.Thread | None = None
        self._halt = threading.Event()

    def _cmd(self) -> list[str]:
        cmd = [self.tshark, "-l", "-n", "-T", "fields", "-E", "separator=/t", "-E", "aggregator=,"]
        for f in TSHARK_FIELDS:
            cmd += ["-e", f]
        if self.read_file:
            return cmd + ["-r", self.read_file]
        cmd += ["-i", self.iface]
        if self.bpf:
            cmd += ["-f", self.bpf]
        return cmd

    def _tcpdump_cmd(self) -> list[str]:
        cmd = [self.tcpdump, "-i", self.iface, "-n", "-s", "2048", "-U", "-w", "-"]
        return cmd + [self.bpf] if self.bpf else cmd

    def run(self) -> None:
        if not self.tshark and not self.tcpdump and not self.read_file:
            self.status, self.error = "error", "tcpdump 를 찾을 수 없습니다 (/usr/sbin/tcpdump)"
            return
        backoff = 1.0
        while not self._halt.is_set():
            started = time.time()
            self.status, self.error = "running", ""
            try:
                if self.tshark:
                    self._run_tshark()
                elif self.read_file:
                    self._run_file()
                else:
                    self._run_tcpdump()
                if self._err_thread:
                    self._err_thread.join(1)      # 종료 직전의 오류 메시지(권한 등)를 확실히 받는다
            except Exception as e:  # noqa: BLE001
                self.error = f"{type(e).__name__}: {e}"
            if self._halt.is_set():
                break
            if self.read_file:
                self.status = "finished"
                return
            self.status = "error"
            self.error = self.error or "캡처 프로세스가 종료되었습니다 (권한/인터페이스 확인)"
            self.restarts += 1
            if time.time() - started > 60:
                backoff = 1.0
            self._halt.wait(backoff)
            backoff = min(backoff * 2, 60)
        self.status = "stopped"

    def _spawn(self, cmd: list[str], text: bool) -> subprocess.Popen:
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=text, **({"bufsize": 1} if text else {}))
        guard_child(self.proc)
        self._err_thread = threading.Thread(target=self._drain_stderr, args=(self.proc,), daemon=True)
        self._err_thread.start()
        return self.proc

    def _run_tshark(self) -> None:
        proc = self._spawn(self._cmd(), text=True)
        assert proc.stdout
        for line in proc.stdout:
            self._ingest(line)
            if self._halt.is_set():
                break
        proc.wait(timeout=5)

    def _run_tcpdump(self) -> None:
        proc = self._spawn(self._tcpdump_cmd(), text=False)
        assert proc.stdout
        self._read_pcap(PipePump(proc.stdout.fileno()))
        proc.wait(timeout=5)

    def _run_file(self) -> None:
        with open(self.read_file, "rb") as f:
            self._read_pcap(f)

    def _read_pcap(self, f) -> None:
        try:
            reader = PcapReader(f)
        except ValueError:          # 헤더를 못 읽음: 프로세스가 곧바로 종료된 경우 (권한 오류 등, stderr 로 표시됨)
            return
        for ts, wirelen, data in reader:
            p = self.decoder.decode(ts, wirelen, data, reader.linktype)
            self._push(p)
            if self._halt.is_set():
                break

    def _ingest(self, line: str) -> None:
        try:
            p = parse_tshark_line(line, self.local_ips())
        except Exception:  # noqa: BLE001
            p = None
        self._push(p)

    def _push(self, p: Packet | None) -> None:
        if p is None:
            self.parse_errors += 1
            return
        self.packets_seen += 1
        try:
            self.q.put_nowait(p)
        except queue.Full:
            self.packets_dropped += 1  # 배압: 분석이 느리면 드롭하고 카운트

    def _drain_stderr(self, proc: subprocess.Popen) -> None:
        assert proc.stderr
        for line in proc.stderr:
            s = (line.decode("utf-8", "replace") if isinstance(line, bytes) else line).strip()
            if not s or s.startswith("Capturing on") or "packets captured" in s:
                continue
            if "permission" in s.lower() or "denied" in s.lower() or "no such device" in s.lower() or "error" in s.lower():
                self.error = s[:300]

    def stop(self) -> None:
        self._halt.set()
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
