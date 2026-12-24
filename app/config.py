"""설정 로딩: YAML(일반 설정) + 환경변수/.env(시크릿)."""
from __future__ import annotations

import copy
import os
import sys
from pathlib import Path

import yaml

FROZEN = getattr(sys, "frozen", False)           # PyInstaller(.app) 로 실행 중인지
ROOT = Path(__file__).resolve().parent.parent
RESOURCE = Path(getattr(sys, "_MEIPASS", ROOT))   # 번들된 web/ 등 읽기 전용 리소스 위치
# .app 은 쓰기 불가 위치이므로 설정/DB/PCAP 은 사용자 Application Support 에 둔다
HOME = Path.home() / "Library" / "Application Support" / "WiFi Sentinel" if FROZEN else ROOT

DEFAULTS: dict = {
    "interface": "auto",
    "bind_host": "127.0.0.1",
    "bind_port": 8765,
    "capture_backend": "tcpdump",   # tcpdump(기본, macOS 내장) | tshark(Wireshark 설치 시 선택)
    "wireshark_dir": "/Applications/Wireshark.app/Contents/MacOS",
    "data_dir": "data",
    "capture_filter": "",
    "queue_size": 20000,
    "wifi_poll_seconds": 5,
    "process_map_seconds": 5,
    "pcap": {
        "ring_file_size_kb": 20000,
        "ring_files": 10,
        "pre_seconds": 30,
        "post_seconds": 15,
        "evidence_max_mb": 500,
        "evidence_retention_days": 14,
    },
    "retention": {"flows_days": 14, "events_days": 90, "stats_days": 30, "audit_days": 365, "network_days": 90},
    "baseline": {"learning_hours": 24},
    "enrichment": {"geoip": True, "reputation": True, "reputation_auto": True, "abuseipdb_daily_limit": 900},   # False 면 IP 를 외부 서비스로 보내지 않음
    "detectors": {
        "PORTSCAN-001": {"enabled": True, "ports": 20, "window_s": 10},
        "DNS-001": {"enabled": True, "min_per_min": 200, "factor": 3.0},
        "DNS-002": {"enabled": True, "min_entropy": 3.6, "min_len": 40, "count": 5, "window_s": 300},
        "ARP-001": {"enabled": True},
        "FLOW-001": {"enabled": True},
        "TRAFFIC-001": {"enabled": True, "min_mb_per_min": 100, "factor": 5.0},
        "BEACON-001": {"enabled": True, "min_samples": 8, "max_cv": 0.1, "min_interval_s": 5},
        "TCP-001": {"enabled": True, "min_packets": 100, "bad_ratio": 0.25},
        "BRUTE-001": {"enabled": True, "attempts": 10, "window_s": 60},
        "HOSTSWEEP-001": {"enabled": True, "hosts": 15, "window_s": 30},
        "SUSPORT-001": {"enabled": True},
        "CLEARTEXT-001": {"enabled": True},
        "CRED-001": {"enabled": True},
    },
    "alerts": {
        "telegram": {
            "enabled": False,
            "min_severity": "높음",
            "quiet_hours": "",
            "dedupe_seconds": 1800,
            "max_retries": 3,
        },
        "dashboard_url": "http://127.0.0.1:8765",
    },
}


def _merge(base: dict, over: dict) -> dict:
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v
    return base


def load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def load_config(path: str | Path | None = None) -> dict:
    HOME.mkdir(parents=True, exist_ok=True)
    load_dotenv(HOME / ".env")
    cfg = copy.deepcopy(DEFAULTS)
    p = Path(path) if path else HOME / "config" / "settings.yaml"
    if p.exists():
        _merge(cfg, yaml.safe_load(p.read_text()) or {})
    data_dir = Path(cfg["data_dir"])
    if not data_dir.is_absolute():
        data_dir = HOME / data_dir
    cfg["data_dir"] = str(data_dir)
    return cfg


def telegram_secrets() -> tuple[str, str]:
    """시크릿은 환경변수에서만 읽는다."""
    return os.environ.get("TELEGRAM_BOT_TOKEN", ""), os.environ.get("TELEGRAM_CHAT_ID", "")


SECRET_NAMES = ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID", "ABUSEIPDB_API_KEY")


def secret_status() -> dict:
    """시크릿 설정 여부만 반환(값은 절대 반환하지 않음)."""
    return {n: bool(os.environ.get(n)) for n in SECRET_NAMES}


def save_secret(name: str, value: str) -> None:
    """HOME/.env 에 시크릿 저장(권한 600) + 현재 프로세스 환경 반영. 빈 값이면 삭제."""
    if name not in SECRET_NAMES:
        raise ValueError("허용되지 않은 항목")
    value = value.strip()
    if "\n" in value or "\r" in value or len(value) > 300:
        raise ValueError("올바르지 않은 값")
    path = HOME / ".env"
    lines = [ln for ln in (path.read_text().splitlines() if path.exists() else []) if not ln.startswith(name + "=")]
    if value:
        lines.append(f"{name}={value}")
        os.environ[name] = value
    else:
        os.environ.pop(name, None)
    path.write_text("\n".join(lines) + "\n")
    path.chmod(0o600)
