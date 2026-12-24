"""백그라운드 모드: 창을 닫아도 감시 유지 · 메뉴바 아이콘 · macOS 알림 · 로그인 시 자동 시작 · 종료.
GUI(AppKit/UserNotifications)는 macOS 앱에서만 사용하며, 설정/판단 로직은 순수 Python 이라 단독 테스트할 수 있다."""
from __future__ import annotations

import logging
import os
import plistlib
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

from .config import FROZEN, RESOURCE
from .detector.scoring import level_index

log = logging.getLogger("sentinel.background")
LABEL = "com.wifisentinel.app.login"
DEFAULTS = {"keep_running": True, "notify": False, "notify_min": "높음"}


def app_path() -> str:
    """실행 중인 .app 번들 경로 (개발 모드면 빈 문자열)."""
    if not FROZEN:
        return ""
    p = Path(sys.executable).resolve()
    return str(p.parents[2]) if p.parent.name == "MacOS" else ""


def agent_plist(path: str) -> dict:
    # 로그인 시 창 없이(--background) 시작
    return {"Label": LABEL, "ProgramArguments": ["/usr/bin/open", "-a", path, "--args", "--background"], "RunAtLoad": True,
            "ProcessType": "Interactive"}


def should_notify(severity: str, cfg: dict) -> bool:
    return bool(cfg.get("notify")) and level_index(severity) >= level_index(cfg.get("notify_min", "높음"))


class LoginItem:
    """LaunchAgent 로 로그인 시 자동 시작."""

    def __init__(self, path: str | None = None, agents_dir: Path | None = None, runner=subprocess.run):
        self.app = app_path() if path is None else path
        self.dir = agents_dir or Path.home() / "Library" / "LaunchAgents"
        self.runner = runner

    @property
    def plist(self) -> Path:
        return self.dir / f"{LABEL}.plist"

    @property
    def supported(self) -> bool:
        return bool(self.app)

    def enabled(self) -> bool:
        return self.plist.exists()

    def enable(self) -> None:
        if not self.supported:
            raise RuntimeError("앱(.app)으로 실행할 때만 사용할 수 있습니다")
        self.dir.mkdir(parents=True, exist_ok=True)
        self.plist.write_bytes(plistlib.dumps(agent_plist(self.app)))
        self.runner(["launchctl", "bootstrap", f"gui/{os.getuid()}", str(self.plist)], capture_output=True)   # 이미 등록돼 있으면 무시

    def disable(self) -> None:
        self.runner(["launchctl", "bootout", f"gui/{os.getuid()}/{LABEL}"], capture_output=True)
        self.plist.unlink(missing_ok=True)


class Background:
    def __init__(self, engine, window=None, login: LoginItem | None = None):
        self.engine, self.window = engine, window
        self.login = login or LoginItem()
        self.cfg = {**DEFAULTS, **engine.s.get_setting("background", {})}
        self.quitting = False
        self.gui = False                       # 메뉴바/알림 등 macOS GUI 사용 여부
        self._items: dict = {}
        self._ctl = None
        self._item = None
        self._un = None
        self._last_notify = 0.0
        self._halt = threading.Event()
        engine.subscribers.append(self._on_msg)
        engine.background = self

    # ------------------------------------------------------------------ 설정
    def settings(self) -> dict:
        return {**self.cfg, "login_item": self.login.enabled(), "login_supported": self.login.supported, "gui": self.gui}

    def update(self, vals: dict) -> dict:
        changed = {}
        for k in ("keep_running", "notify"):
            if k in vals and isinstance(vals[k], bool) and vals[k] != self.cfg[k]:
                changed[k] = [self.cfg[k], vals[k]]; self.cfg[k] = vals[k]
        if vals.get("notify_min") in ("정보", "주의", "높음", "긴급") and vals["notify_min"] != self.cfg["notify_min"]:
            changed["notify_min"] = [self.cfg["notify_min"], vals["notify_min"]]; self.cfg["notify_min"] = vals["notify_min"]
        if "login_item" in vals and isinstance(vals["login_item"], bool) and vals["login_item"] != self.login.enabled():
            self.login.enable() if vals["login_item"] else self.login.disable()
            changed["login_item"] = [not vals["login_item"], vals["login_item"]]
        if changed:
            self.engine.s.set_setting("background", self.cfg)
            self.engine.s.audit("setting_change", "background", "app", changed)
        return self.settings()

    # ------------------------------------------------------------------ 창 / 종료
    def on_closing(self):
        """창의 닫기 버튼: 백그라운드 유지 설정이면 닫지 않고 숨긴다(False = 닫기 취소)."""
        if self.quitting or not self.cfg["keep_running"]:
            return True
        self.hide()
        return False

    def show(self) -> None:
        if self.window:
            self.window.show()

    def hide(self) -> None:
        if self.window:
            self.window.hide()

    def shutdown(self) -> None:
        """종료 직전 정리 (캡처/PCAP 자식 프로세스 종료, 세션 마감)."""
        self.quitting = True
        self._halt.set()
        try:
            self.engine.stop()
        except Exception:  # noqa: BLE001
            log.exception("종료 정리 실패")

    def quit(self) -> None:
        """앱 완전 종료 (메뉴바 '종료', 앱 안 종료 버튼)."""
        log.info("사용자 요청으로 종료")
        self.quitting = True
        try:
            from PyObjCTools import AppHelper
            import AppKit
            AppHelper.callAfter(AppKit.NSApp.terminate_, None)      # -> applicationShouldTerminate_ (아래에서 shutdown 연결)
        except Exception:  # noqa: BLE001
            self.shutdown()
            os._exit(0)

    # ------------------------------------------------------------------ 이벤트 -> macOS 알림
    def _on_msg(self, msg: dict) -> None:
        if msg.get("type") != "event" or not self.gui:
            return
        ev = msg["event"]
        if should_notify(ev["severity"], self.cfg):
            self.notify(f"{ev['severity']} · {ev.get('title') or ev['rule_id']}", ev["summary"][:140])

    def notify(self, title: str, body: str) -> None:
        if time.time() - self._last_notify < 3:             # 연속 이벤트로 알림이 쏟아지지 않게
            return
        self._last_notify = time.time()
        try:
            from PyObjCTools import AppHelper
            AppHelper.callAfter(self._notify_main, title, body)
        except Exception:  # noqa: BLE001
            self._notify_fallback(title, body)

    def _notify_main(self, title: str, body: str) -> None:
        try:
            if not FROZEN:
                raise RuntimeError("개발 모드")
            import UserNotifications as UN
            c = UN.UNMutableNotificationContent.alloc().init()
            c.setTitle_(title); c.setBody_(body); c.setSound_(UN.UNNotificationSound.defaultSound())
            req = UN.UNNotificationRequest.requestWithIdentifier_content_trigger_(str(uuid.uuid4()), c, None)
            UN.UNUserNotificationCenter.currentNotificationCenter().addNotificationRequest_withCompletionHandler_(req, None)
        except Exception:  # noqa: BLE001
            self._notify_fallback(title, body)

    @staticmethod
    def _notify_fallback(title: str, body: str) -> None:
        esc = lambda t: t.replace("\\", "\\\\").replace('"', '\\"')  # noqa: E731
        subprocess.Popen(["osascript", "-e", f'display notification "{esc(body)}" with title "{esc(title)}"'])

    # ------------------------------------------------------------------ macOS GUI (메뉴바 / Dock / 알림 권한)
    def setup(self) -> None:
        """webview.start(func) 로 GUI 루프가 시작된 뒤 호출."""
        try:
            from PyObjCTools import AppHelper
            AppHelper.callAfter(self._setup_main)
        except Exception:  # noqa: BLE001
            log.warning("메뉴바/알림을 사용할 수 없습니다", exc_info=True)

    def _setup_main(self) -> None:
        import AppKit
        import objc
        from webview.platforms.cocoa import BrowserView

        bg = self
        D = BrowserView.AppDelegate
        def should_terminate(_s, _app):                                                 # Cmd-Q / 종료 메뉴: 확인 없이 종료
            bg.shutdown(); return True
        D.applicationShouldTerminate_ = should_terminate
        def reopen(_s, _app, _flag):                                                    # Dock 아이콘 클릭: 숨긴 창 다시 열기
            bg.show(); return True
        objc.classAddMethods(D, [objc.selector(reopen, selector=b"applicationShouldHandleReopen:hasVisibleWindows:", signature=b"c@:@c")])

        class Ctl(AppKit.NSObject):
            def openWindow_(self, sender): bg.show()
            def ackAll_(self, sender): bg.engine.ack_all()
            def toggleKeep_(self, sender): bg.update({"keep_running": not bg.cfg["keep_running"]})
            def toggleLogin_(self, sender): bg.update({"login_item": not bg.login.enabled()})
            def quitApp_(self, sender): bg.quit()

        self._ctl = Ctl.alloc().init()
        item = AppKit.NSStatusBar.systemStatusBar().statusItemWithLength_(AppKit.NSVariableStatusItemLength)
        icon = RESOURCE / "assets" / "menubar.png"
        if icon.exists():
            img = AppKit.NSImage.alloc().initWithContentsOfFile_(str(icon))
            img.setSize_((18, 18)); img.setTemplate_(True)       # 템플릿 이미지: 라이트/다크 메뉴바에 자동 대응
            item.button().setImage_(img)
        else:
            item.button().setTitle_("🛡")
        menu = AppKit.NSMenu.alloc().init()

        def add(title, action=None, enabled=True, key="") -> AppKit.NSMenuItem:
            mi = AppKit.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_(title, action, key)
            if action:
                mi.setTarget_(self._ctl)
            mi.setEnabled_(enabled)
            menu.addItem_(mi)
            return mi

        self._items["state"] = add("상태 확인 중…", enabled=False)
        self._items["unread"] = add("미확인 이벤트 0건", enabled=False)
        self._items["last"] = add("최근 이벤트 없음", enabled=False)
        menu.addItem_(AppKit.NSMenuItem.separatorItem())
        add("WiFi Sentinel 열기", b"openWindow:")
        add("미확인 이벤트 모두 확인 처리", b"ackAll:")
        menu.addItem_(AppKit.NSMenuItem.separatorItem())
        self._items["keep"] = add("창을 닫아도 백그라운드 유지", b"toggleKeep:")
        if self.login.supported:
            self._items["login"] = add("로그인 시 자동 시작", b"toggleLogin:")
        menu.addItem_(AppKit.NSMenuItem.separatorItem())
        add("종료", b"quitApp:")
        item.setMenu_(menu)
        self._item = item
        self.gui = True
        try:                                                                              # 알림 권한 (처음 한 번 macOS 가 묻는다)
            if FROZEN:
                import UserNotifications as UN
                UN.UNUserNotificationCenter.currentNotificationCenter().requestAuthorizationWithOptions_completionHandler_(
                    UN.UNAuthorizationOptionAlert | UN.UNAuthorizationOptionSound, lambda granted, err: None)
        except Exception:  # noqa: BLE001
            log.warning("알림 권한 요청 실패", exc_info=True)
        threading.Thread(target=self._refresh_loop, daemon=True, name="menubar").start()
        log.info("백그라운드 모드 준비: 메뉴바 아이콘 표시 (로그인 시 자동 시작=%s)", self.login.enabled())

    def _refresh_loop(self) -> None:
        from PyObjCTools import AppHelper
        while not self._halt.wait(3):
            try:
                cap = self.engine.capture_status()
                row = self.engine.s.one("SELECT COUNT(*) n FROM security_events WHERE status='미확인' AND last_seen>?", (time.time() - 86400,))
                last = self.engine.s.one("SELECT severity, summary FROM security_events ORDER BY last_seen DESC LIMIT 1")
                AppHelper.callAfter(self._refresh_main, cap["status"], cap.get("error", ""), row["n"] if row else 0, last)
            except Exception:  # noqa: BLE001
                log.debug("메뉴바 갱신 실패", exc_info=True)

    def _refresh_main(self, status: str, err: str, unread: int, last: dict | None) -> None:
        state = {"running": "● 모니터링 중", "error": "⚠ 캡처 장애", "replay": "● 샘플 모드"}.get(status, "○ 중지됨")
        self._items["state"].setTitle_(state + (f" — {err[:40]}" if status == "error" and err else ""))
        self._items["unread"].setTitle_(f"미확인 이벤트 {unread}건")
        self._items["last"].setTitle_(f"최근: [{last['severity']}] {last['summary'][:36]}" if last else "최근 이벤트 없음")
        self._items["keep"].setState_(1 if self.cfg["keep_running"] else 0)
        if "login" in self._items:
            self._items["login"].setState_(1 if self.login.enabled() else 0)
        btn = self._item.button()
        btn.setTitle_(f" {unread}" if unread else "")             # 미확인이 있으면 아이콘 옆에 개수 표시
