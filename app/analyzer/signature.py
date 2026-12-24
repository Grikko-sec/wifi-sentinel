"""실행 파일 코드 서명 확인 (codesign). 서명 없음/손상/임시 서명, 의심 경로(임시·다운로드 폴더)를 표시한다.
서명이 없다고 악성은 아니며, Apple/개발자 서명이 있다고 안전을 보장하지도 않는다(참고 정보)."""
from __future__ import annotations

import os
import re
import subprocess
import threading

LABELS = {"apple": "Apple 서명", "app_store": "App Store", "developer_id": "개발자 서명(Developer ID)", "development": "개발용 서명",
          "adhoc": "임시 서명(ad-hoc)", "unsigned": "서명 없음", "invalid": "서명 손상/변조 가능", "unknown": "확인 불가", "pending": "확인 중"}
SUSPICIOUS_PREFIXES = ("/tmp/", "/private/tmp/", "/var/folders/", "/private/var/folders/", "/Users/Shared/")


def suspicious_path(path: str) -> bool:
    home = os.path.expanduser("~")
    return bool(path) and (path.startswith(SUSPICIOUS_PREFIXES) or path.startswith(os.path.join(home, "Downloads") + "/"))


def classify(info_text: str, verify_ok: bool) -> dict:
    """codesign -dvv 출력(stderr)을 해석."""
    t = info_text
    if "not signed at all" in t:
        status = "unsigned"
    elif not verify_ok:
        status = "invalid"
    elif re.search(r"Signature=adhoc", t):
        status = "adhoc"
    else:
        auth = re.findall(r"^Authority=(.+)$", t, re.M)
        first = auth[0] if auth else ""
        ident = (re.search(r"^Identifier=(.+)$", t, re.M) or [None, ""])[1]
        if first.startswith("Developer ID Application:"):
            status = "developer_id"
        elif first.startswith(("Apple Development:", "Mac Developer:", "Apple Distribution:")):
            status = "development"
        elif first.startswith("3rd Party Mac Developer Application:") or first == "Apple Mac OS Application Signing":
            status = "app_store"
        elif "Apple Code Signing Certification Authority" in auth or first.endswith("Software Signing") or ident.startswith("com.apple."):
            status = "apple"
        else:
            status = "unknown"
    signer = ""
    m = re.search(r"^Authority=Developer ID Application: (.+?) \(([A-Z0-9]{10})\)$", t, re.M)
    if m:
        signer = f"{m.group(1)} ({m.group(2)})"
    elif status == "apple":
        signer = "Apple"
    return {"status": status, "label": LABELS[status], "signer": signer,
            "identifier": (re.search(r"^Identifier=(.+)$", t, re.M) or [None, ""])[1]}


class SignatureChecker:
    def __init__(self):
        self.cache: dict[tuple, dict] = {}
        self.pending: set[str] = set()
        self.lock = threading.Lock()

    def check(self, path: str) -> dict:
        """동기 확인(결과 캐시, 파일 수정시각이 바뀌면 재확인)."""
        if not path or not os.path.exists(path):
            return {"status": "unknown", "label": LABELS["unknown"], "signer": "", "identifier": "", "path": path or ""}
        key = (path, int(os.path.getmtime(path)))
        with self.lock:
            if key in self.cache:
                return self.cache[key]
        try:
            d = subprocess.run(["codesign", "-dvv", path], capture_output=True, text=True, timeout=8)
            v = subprocess.run(["codesign", "--verify", "--strict", path], capture_output=True, text=True, timeout=8)
            res = classify(d.stderr + d.stdout, v.returncode == 0)
        except (OSError, subprocess.SubprocessError):
            res = {"status": "unknown", "label": LABELS["unknown"], "signer": "", "identifier": ""}
        res["path"] = path
        res["suspicious_path"] = suspicious_path(path)
        with self.lock:
            self.cache[key] = res
        return res

    def get(self, path: str) -> dict:
        """캐시가 있으면 즉시 반환, 없으면 백그라운드 확인을 시작하고 '확인 중' 반환 (API 응답 지연 방지)."""
        if not path:
            return {"status": "unknown", "label": LABELS["unknown"], "signer": "", "identifier": "", "path": ""}
        if os.path.exists(path):
            key = (path, int(os.path.getmtime(path)))
            with self.lock:
                if key in self.cache:
                    return self.cache[key]
                if path in self.pending:
                    return {"status": "pending", "label": LABELS["pending"], "signer": "", "identifier": "", "path": path}
                self.pending.add(path)
            threading.Thread(target=self._bg, args=(path,), daemon=True, name="codesign").start()
        return {"status": "pending", "label": LABELS["pending"], "signer": "", "identifier": "", "path": path}

    def _bg(self, path: str) -> None:
        try:
            self.check(path)
        finally:
            with self.lock:
                self.pending.discard(path)
