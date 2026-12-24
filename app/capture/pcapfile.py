"""classic pcap 읽기/쓰기. tcpdump -w - 스트림과 PCAP 파일을 같은 코드로 읽고, 증거 PCAP 을 병합/절단해 쓴다."""
from __future__ import annotations

import struct
from typing import BinaryIO, Iterator

# magic -> (바이트순서, 시간 소수부 단위)
_MAGIC = {0xA1B2C3D4: ("<", 1e-6), 0xD4C3B2A1: (">", 1e-6), 0xA1B23C4D: ("<", 1e-9), 0x4D3CB2A1: (">", 1e-9)}


class PcapReader:
    """f 는 파일 또는 파이프. 쓰는 도중인 파일의 잘린 마지막 레코드는 조용히 무시한다."""

    def __init__(self, f: BinaryIO):
        self.f = f
        head = f.read(24)
        if len(head) < 24:
            raise ValueError("PCAP 헤더 없음")
        magic = struct.unpack("<I", head[:4])[0]
        if magic not in _MAGIC:
            raise ValueError("classic PCAP 형식이 아님")
        self.endian, self.unit = _MAGIC[magic]
        self.snaplen, self.linktype = struct.unpack(self.endian + "II", head[16:24])
        self._rec = struct.Struct(self.endian + "IIII")

    def __iter__(self) -> Iterator[tuple[float, int, bytes]]:
        """(timestamp, 원래 길이, 캡처된 바이트)"""
        read = self.f.read
        while True:
            h = read(16)
            if len(h) < 16:
                return
            sec, frac, caplen, wirelen = self._rec.unpack(h)
            if caplen > 1 << 24:       # 손상된 레코드
                return
            data = read(caplen)
            if len(data) < caplen:
                return
            yield sec + frac * self.unit, wirelen, data


class PcapWriter:
    def __init__(self, f: BinaryIO, linktype: int = 1, snaplen: int = 262144):
        self.f = f
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype))

    def write(self, ts: float, wirelen: int, data: bytes) -> None:
        sec = int(ts)
        self.f.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(data), wirelen))
        self.f.write(data)
