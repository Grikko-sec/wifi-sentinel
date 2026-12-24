import plistlib
import threading

import pytest
from fastapi.testclient import TestClient

from app import sample
from app.api.routes import create_app
from app.background import LABEL, Background, LoginItem, agent_plist, should_notify


class FakeWindow:
    def __init__(self): self.calls = []
    def hide(self): self.calls.append("hide")
    def show(self): self.calls.append("show")


class FakeRunner:
    def __init__(self): self.calls = []
    def __call__(self, cmd, **kw): self.calls.append(cmd)


@pytest.fixture
def bg(engine, tmp_path):
    r = FakeRunner()
    b = Background(engine, FakeWindow(), LoginItem("/Applications/WiFi Sentinel.app", tmp_path / "agents", runner=r))
    b.runner = r
    return b


def test_should_notify_respects_level_and_switch():
    on = {"notify": True, "notify_min": "높음"}
    assert should_notify("긴급", on) and should_notify("높음", on) and not should_notify("주의", on) and not should_notify("정보", on)
    assert not should_notify("긴급", {**on, "notify": False})
    assert should_notify("정보", {"notify": True, "notify_min": "정보"})


def test_close_button_hides_when_keep_running(bg):
    assert bg.on_closing() is False and bg.window.calls == ["hide"]              # 닫기 취소 + 숨김 = 백그라운드 유지
    bg.update({"keep_running": False})
    assert bg.on_closing() is True                                              # 설정을 끄면 정상 종료
    bg.update({"keep_running": True}); bg.quitting = True
    assert bg.on_closing() is True                                              # 종료 요청 중이면 절대 막지 않음


def test_quit_is_never_blocked_and_shutdown_stops_engine(bg, monkeypatch):
    stopped = []
    monkeypatch.setattr(bg.engine, "stop", lambda: stopped.append(1))
    bg.shutdown()
    assert bg.quitting and stopped == [1] and bg.on_closing() is True


def test_dock_click_shows_window(bg):
    bg.show(); assert bg.window.calls == ["show"]


def test_login_item_writes_launchagent_and_registers(bg):
    li = bg.login
    assert not li.enabled()
    bg.update({"login_item": True})
    pl = plistlib.loads(li.plist.read_bytes())
    assert pl["Label"] == LABEL and pl["RunAtLoad"] is True
    assert pl["ProgramArguments"] == ["/usr/bin/open", "-a", "/Applications/WiFi Sentinel.app", "--args", "--background"]
    assert any(c[:2] == ["launchctl", "bootstrap"] for c in bg.runner.calls) and li.enabled()
    bg.update({"login_item": False})
    assert not li.enabled() and any(c[:2] == ["launchctl", "bootout"] for c in bg.runner.calls)


def test_login_item_unsupported_in_dev_mode(engine, tmp_path):
    b = Background(engine, None, LoginItem("", tmp_path))
    assert not b.login.supported and b.settings()["login_supported"] is False
    with pytest.raises(RuntimeError):
        b.update({"login_item": True})


def test_settings_persist_validate_and_audit(engine, bg, tmp_path):
    bg.update({"notify": False, "notify_min": "긴급", "keep_running": "yes", "notify_min_x": 1})       # 잘못된 값은 무시
    assert bg.cfg == {"keep_running": True, "notify": False, "notify_min": "긴급"}
    bg.update({"notify_min": "아무거나"}); assert bg.cfg["notify_min"] == "긴급"
    again = Background(engine, None, LoginItem("", tmp_path))                                         # 재시작 후에도 유지
    assert again.cfg["notify"] is False and again.cfg["notify_min"] == "긴급"
    acts = engine.audit_list(action="setting_change")
    assert any(a["target_type"] == "background" for a in acts)


def test_event_triggers_notification_only_when_enabled(engine, bg, monkeypatch):
    sent = []
    monkeypatch.setattr(bg, "notify", lambda t, b: sent.append((t, b)))
    bg.gui = False
    for p in sample.portscan(1_700_000_000.0): engine.handle_packet(p)          # 높음 이벤트
    assert sent == []                                                          # GUI 가 없으면(개발 모드) 보내지 않음
    bg.gui = True; bg.update({"notify": True})
    engine.s.execute("DELETE FROM security_events"); engine.event_index.clear()
    for p in sample.portscan(1_700_000_000.0): engine.handle_packet(p)
    assert len(sent) == 1 and "다수 포트 접근" in sent[0][0] and "포트" in sent[0][1]
    sent.clear(); bg.update({"notify": False})
    for p in sample.cleartext(1_700_000_100.0): engine.handle_packet(p)
    assert sent == []


def test_notify_is_rate_limited(bg, monkeypatch):
    calls = []
    monkeypatch.setattr(bg, "_notify_main", lambda t, b: calls.append(t))
    import app.background as m
    monkeypatch.setitem(__import__("sys").modules, "PyObjCTools", type("M", (), {})())      # AppHelper 없음 -> 폴백 경로
    monkeypatch.setattr(m.Background, "_notify_fallback", staticmethod(lambda t, b: calls.append(t)))
    bg.notify("a", "x"); bg.notify("b", "y")
    assert calls == ["a"]                                                      # 3초 안의 연속 알림은 합치지 않고 생략


def test_api_background_and_quit(engine, bg):
    c = TestClient(create_app(engine))
    r = c.get("/api/background").json(); assert r["supported"] and r["keep_running"] and r["login_supported"]
    assert c.put("/api/background", json={"notify_min": "주의", "login_item": True}).json()["notify_min"] == "주의"
    assert c.get("/api/background").json()["login_item"] is True
    done = threading.Event(); bg.quit = done.set                                # 실제 종료 대신 호출 여부만 확인
    assert c.post("/api/app/quit").json() == {"ok": True}
    assert done.wait(2), "응답 후 종료가 호출되어야 함"
    assert c.post("/api/app/test-notification").status_code == 400              # GUI 없음


def test_api_without_background_is_unsupported(engine):
    c = TestClient(create_app(engine))
    assert c.get("/api/background").json() == {"supported": False}
    assert c.post("/api/app/quit").status_code == 400 and c.put("/api/background", json={"notify": False}).status_code == 400


def test_agent_plist_shape():
    assert agent_plist("/A.app")["ProgramArguments"][-1] == "--background"
