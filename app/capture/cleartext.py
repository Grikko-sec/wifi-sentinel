"""평문(암호화되지 않은) 로그인 정보 검사. 패킷 본문에서 '로그인 정보가 들어 있다는 사실'만 찾는다.
값은 반환하지 않고, 어떤 입력란(이름)이 평문으로 나갔는지와 접속 위치만 반환한다."""
from __future__ import annotations

import re
from urllib.parse import unquote_to_bytes

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"PATCH ", b"DELETE ")
_PAIR = re.compile(rb"([\w.\-\[\]%]{1,80})=([^&\s;]+)")                                    # 폼/쿼리스트링
_JSON = re.compile(rb'"([\w.\-]{1,80})"\s*:\s*("(?:[^"\\]|\\.)+|[^\s",}\[{]+)')             # JSON
_MULTI = re.compile(rb'name="([^"\r\n]{1,80})"\r\n\r\n([^\r\n]+)')                          # multipart/form-data
_PW_END = re.compile(r"(password|passwd|passwort|passcode|pwd|pw)$")
_PW_TAIL = re.compile(r"[^a-z]*(confirm|confirmation|check|again)?[^a-z]*$")
_LINE = {
    21: [(re.compile(rb"PASS\s+\S+", re.I), "FTP 비밀번호")],
    110: [(re.compile(rb"PASS\s+\S+", re.I), "POP3 비밀번호")],
    143: [(re.compile(rb"\S+\s+LOGIN\s+\S+\s+\S+", re.I), "IMAP 로그인"), (re.compile(rb"\S+\s+AUTHENTICATE\s+PLAIN", re.I), "IMAP 로그인")],
    25: [(re.compile(rb"AUTH\s+(PLAIN|LOGIN)", re.I), "SMTP 로그인")],
    587: [(re.compile(rb"AUTH\s+(PLAIN|LOGIN)", re.I), "SMTP 로그인")],
}
LINE_PORTS = {*_LINE, 23}                # 한 줄씩 명령을 주고받는 평문 프로토콜
KIND_FORM = "HTTP 로그인 (비밀번호 입력란)"
KIND_PATH = "HTTP 로그인 주소로 데이터 전송 (입력란 이름은 확인 불가)"
_LOGIN_PATH = re.compile(r"log[-_]?[io]n(?!g)|sign[-_]?in(?![a-z])|authenticate", re.I)


def _is_password(name: bytes) -> bool:
    n = _PW_TAIL.sub("", unquote_to_bytes(name).decode("latin-1").lower(), count=1)
    return bool(_PW_END.search(n)) or re.split(r"[^a-z]+", n)[-1] in ("pass", "userpass", "loginpass", "secret")


def password_fields(b: bytes) -> list[str]:
    """값이 채워진 비밀번호 입력란의 이름 목록."""
    names = [m.group(1) for rx in (_PAIR, _JSON, _MULTI) for m in rx.finditer(b)]
    return sorted({unquote_to_bytes(n).decode("latin-1").lower() for n in names if _is_password(n)})


def _stars(m: re.Match) -> bytes:
    return m.group(0)[:m.start(2) - m.start(0)] + b"*" * len(m.group(2))


_HEADER = re.compile(rb"(?im)^((?:proxy-)?authorization|cookie|set-cookie):[ \t]*([^\r\n]+)")
_LINE_ARG = re.compile(rb"(?m)^(\S+[ \t]+)([^\r\n]+)")


def preview(payload: bytes, port: int = 0, limit: int = 160) -> bytes:
    """화면 표시용 본문 앞부분. 입력란 이름은 보이고 값은 모두 * 로 가린다(이름을 모르는 비밀번호도 새지 않게)."""
    b = payload[:limit]
    if port == 23 or (port in LINE_PORTS and b" " not in b.strip()):      # Telnet 키 입력, AUTH LOGIN 다음 줄의 Base64 값
        return re.sub(rb"[^\r\n]", b"*", b)
    if port in LINE_PORTS:
        return _LINE_ARG.sub(_stars, b)
    for rx in (_HEADER, _MULTI, _JSON, _PAIR):
        b = rx.sub(_stars, b)
    return b


def inspect(payload: bytes, port: int) -> tuple[str, str, list[str]] | None:
    """(종류, 접속 위치, 입력란 이름 목록) 또는 None. 값은 반환하지 않는다."""
    if payload.startswith(HTTP_METHODS):
        head, _, body = payload.partition(b"\r\n\r\n")
        query = head.split(b"\r\n", 1)[0].partition(b"?")[2].split(b" ")[0]
        fields = password_fields(query) + password_fields(body)
        if fields:
            return KIND_FORM, request_where(payload), sorted(set(fields))
        if body and payload.startswith(b"POST ") and is_login_path(request_where(payload)):
            return KIND_PATH, request_where(payload), []
        if re.search(rb"(?im)^authorization:\s*basic\s+\S", head):
            return "HTTP Basic 인증 (Base64 는 암호화가 아님)", request_where(payload), []
        return None
    for rx, kind in _LINE.get(port, ()):
        if rx.match(payload):
            return kind, "", []
    return None


def is_login_path(where: str) -> bool:
    """로그인 처리 주소로 보이는지. 입력란 이름이 특이하거나 값이 스크립트로 암호화된 로그인도 찾기 위함."""
    return bool(_LOGIN_PATH.search(where.partition("/")[2]))


def mask_values(s: str) -> str:
    """이름=값 형태에서 값만 가린다."""
    return _PAIR.sub(_stars, s.encode("latin-1", "replace")).decode("latin-1")


def request_where(payload: bytes) -> str:
    """HTTP 요청의 호스트 + 경로(쿼리 제외)."""
    head = payload.partition(b"\r\n\r\n")[0]
    parts = head.split(b"\r\n", 1)[0].split(b" ")
    path = parts[1].partition(b"?")[0] if len(parts) > 1 else b""
    host = re.search(rb"(?im)^host:\s*(\S+)", head)
    return (host.group(1) if host else b"").decode("ascii", "ignore") + path.decode("ascii", "ignore")[:80]
