import copy
import pytest
from app.config import DEFAULTS
from app.database.storage import Storage
from app.main import Engine
from app import sample


class FakeSender:
    def __init__(self, ok=True): self.calls, self.ok = [], ok
    def __call__(self, token, chat, text):
        self.calls.append(text); return (self.ok, "ok" if self.ok else "boom")


@pytest.fixture
def cfg(tmp_path):
    c = copy.deepcopy(DEFAULTS); c["data_dir"] = str(tmp_path); return c


@pytest.fixture
def engine(cfg):
    from app.alerts.telegram import TelegramNotifier
    cfg["alerts"]["telegram"].update(enabled=True, min_severity="주의")
    s = Storage(":memory:")
    n = TelegramNotifier(s, cfg["alerts"]["telegram"], "SECRET-TOKEN", "123", sender=FakeSender(), retry_delay=0)
    e = Engine(cfg, s, n, replay=True, learning_hours=0)
    e.local_ips = {sample.LOCAL}
    return e
