"""패킷 캡처 권한(/dev/bpf*) 확인과 1회 설정. Wireshark 의 ChmodBPF 와 같은 방식이지만 그룹 대신 현재 사용자를
소유자로 지정해 로그아웃 없이 바로 적용된다."""
from __future__ import annotations

import getpass
import os
import re
import subprocess
from pathlib import Path

LABEL = "com.wifisentinel.bpf"
PLIST = f"/Library/LaunchDaemons/{LABEL}.plist"


def bpf_ok() -> bool:
    return any(os.access(p, os.R_OK | os.W_OK) for p in Path("/dev").glob("bpf*"))


def grant_script(user: str) -> str:
    """관리자 권한으로 실행할 셸 스크립트. 부팅마다 /dev/bpf* 소유자를 user 로 바꾸는 LaunchDaemon 설치."""
    if not re.fullmatch(r"[A-Za-z0-9._-]+", user):
        raise ValueError("올바르지 않은 사용자 이름")
    fix = f"/usr/sbin/chown {user} /dev/bpf*; /bin/chmod u+rw /dev/bpf*"
    plist = ('<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
             '"http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>'
             f"<key>Label</key><string>{LABEL}</string>"
             f"<key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string><string>{fix}</string></array>"
             "<key>RunAtLoad</key><true/></dict></plist>")
    return (f"printf '%s' '{plist}' > {PLIST} && /usr/sbin/chown root:wheel {PLIST} && /bin/chmod 644 {PLIST}; "
            f"/bin/launchctl bootout system {PLIST} 2>/dev/null; /bin/launchctl bootstrap system {PLIST}; {fix}")


def grant() -> tuple[bool, str]:
    """관리자 암호 창을 띄워 권한을 설정한다. (성공 여부, 메시지)"""
    script = grant_script(getpass.getuser()).replace("\\", "\\\\").replace('"', '\\"')
    prompt = "WiFi Sentinel 이 네트워크 패킷을 볼 수 있도록 한 번만 허용합니다."
    try:
        r = subprocess.run(["osascript", "-e", f'do shell script "{script}" with administrator privileges with prompt "{prompt}"'],
                           capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.SubprocessError) as e:
        return False, f"실행하지 못했습니다: {e}"
    if r.returncode != 0:
        msg = r.stderr.strip()
        return False, "취소되었습니다." if "-128" in msg else (msg[:200] or "권한 설정에 실패했습니다.")
    return bpf_ok(), "허용되었습니다. 잠시 후 캡처가 시작됩니다." if bpf_ok() else "설정했지만 아직 접근할 수 없습니다. 앱을 다시 시작해 보세요."
