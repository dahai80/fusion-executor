# Tests for the overlay plane (issue #95): manager transport over a fake
# helper process + child dispatch logic. No AppKit needed — window behavior
# is live-verified on a real session (see issue evidence). The fake responds
# causally: each stdin flush produces its stdout events before EOF.

from __future__ import annotations

import json
import queue
import time

import pytest

from fusion_executor._overlay_app import dispatch_op
from fusion_executor.overlay import OverlayError, OverlayManager


class _StdinWriter:
    def __init__(self, in_q: queue.Queue):
        self._q = in_q
        self._buf: list[str] = []
        self.lines: list[str] = []

    def write(self, s: str) -> int:
        self._buf.append(s)
        return len(s)

    def flush(self) -> None:
        for chunk in "".join(self._buf).splitlines():
            line = chunk.strip()
            self.lines.append(line)
            self._q.put(line)
        self._buf = []

    def close(self) -> None:
        pass


class FakeProc:
    # handler(cmd dict) -> list of event dicts to emit; an empty/None result
    # ends stdout (EOF path).
    def __init__(self, handler):
        self.handler = handler
        self._in_q: queue.Queue = queue.Queue()
        self.stdin = _StdinWriter(self._in_q)
        self.stdout = self._gen()
        self.wait_called = False

    def _gen(self):
        while True:
            line = self._in_q.get()
            cmd = json.loads(line)
            events = self.handler(cmd)
            if not events:
                return
            for ev in events:
                yield json.dumps(ev) + "\n"

    def wait(self, timeout=None):
        self.wait_called = True
        return 0

    def terminate(self):
        pass


def test_send_before_start_raises():
    m = OverlayManager()
    with pytest.raises(OverlayError, match="not started"):
        m.show_highlight({"x": 0, "y": 0, "w": 10, "h": 10})
    with pytest.raises(OverlayError, match="not started"):
        m.clear_all()


def test_wait_op_matches_result_by_req_id():
    m = OverlayManager()
    fake = FakeProc(lambda cmd: [{"event": "result", "req_id": cmd["req_id"], "ok": True, "result": [{"id": "hl-1"}]}])
    m._spawn = lambda: fake
    m.start()
    assert m.list_overlays() == [{"id": "hl-1"}]
    sent = json.loads(fake.stdin.lines[0])
    assert sent == {"op": "list_overlays", "req_id": 1}
    m.stop()
    assert fake.wait_called


def test_fire_and_forget_ops_write_command_lines():
    m = OverlayManager()
    fake = FakeProc(lambda cmd: [])
    m._spawn = lambda: fake
    m.start()
    hid = m.show_highlight({"x": 5, "y": 6, "w": 7, "h": 8}, ttl_ms=1234)
    cid = m.show_confirm({"x": 1, "y": 2, "w": 3, "h": 4}, "Delete file")
    m.set_status("hello")
    lines = [json.loads(x) for x in fake.stdin.lines[:3]]
    assert lines[0]["op"] == "show_highlight" and lines[0]["ttl_ms"] == 1234
    assert lines[0]["id"] == hid
    assert lines[1]["op"] == "show_confirm" and lines[1]["label"] == "Delete file"
    assert lines[1]["id"] == cid
    assert lines[2] == {"op": "set_status", "text": "hello"}
    # no req_id on fire-and-forget commands
    assert all("req_id" not in ln for ln in lines)
    m.stop()


def test_confirm_event_routes_to_callback():
    got: list = []
    m = OverlayManager(on_confirm=lambda cid, ok: got.append((cid, ok)))
    fake = FakeProc(lambda cmd: [{"event": "confirm", "id": "cf-9", "confirmed": True}])
    m._spawn = lambda: fake
    m.start()
    m.show_highlight({"x": 0, "y": 0, "w": 1, "h": 1})  # triggers the handler
    deadline = time.monotonic() + 5
    while not got and time.monotonic() < deadline:
        time.sleep(0.02)
    m.stop()
    assert got == [("cf-9", True)]


def test_helper_eof_rejects_pending_wait():
    m = OverlayManager()
    fake = FakeProc(lambda cmd: None)  # EOF, no reply
    m._spawn = lambda: fake
    m.start()
    with pytest.raises(OverlayError, match="exited"):
        m.clear_all()


def test_failed_result_raises_with_error():
    m = OverlayManager()
    fake = FakeProc(lambda cmd: [{"event": "result", "req_id": cmd["req_id"], "ok": False, "error": "boom"}])
    m._spawn = lambda: fake
    m.start()
    with pytest.raises(OverlayError, match="boom"):
        m.list_overlays()


def test_stop_without_start_is_noop():
    m = OverlayManager()
    m.stop()  # must not raise


def test_start_is_idempotent():
    m = OverlayManager()
    spawned: list = []
    m._spawn = lambda: spawned.append(FakeProc(lambda cmd: None)) or spawned[-1]
    m.start()
    m.start()
    assert len(spawned) == 1
    m.stop()


class FakeOverlayUI:
    def __init__(self):
        self.calls: list = []

    def showHighlight_(self, spec):
        self.calls.append(("show_highlight", spec))

    def showConfirm_(self, spec):
        self.calls.append(("show_confirm", spec))

    def setStatus_(self, text):
        self.calls.append(("set_status", text))

    def destroyAll(self):
        self.calls.append(("clear_all",))

    def listOverlays(self):
        return [{"id": "x"}]

    def quit(self):
        self.calls.append(("quit",))


def test_dispatch_ops_route_to_ui():
    ui = FakeOverlayUI()
    assert dispatch_op(ui, "show_highlight", {"id": "a", "rect": {"x": 1, "y": 2, "w": 3, "h": 4}, "ttl_ms": 0}) is None
    assert dispatch_op(ui, "show_confirm", {"id": "b", "rect": {"x": 1, "y": 2, "w": 3, "h": 4}, "label": "Go"}) is None
    assert dispatch_op(ui, "set_status", {"text": "s"}) is None
    assert dispatch_op(ui, "clear_all", {}) is None
    assert dispatch_op(ui, "list_overlays", {}) == [{"id": "x"}]
    assert dispatch_op(ui, "quit", {}) is None
    kinds = [c[0] for c in ui.calls]
    assert kinds == ["show_highlight", "show_confirm", "set_status", "clear_all", "quit"]


def test_dispatch_unknown_op_raises():
    ui = FakeOverlayUI()
    with pytest.raises(ValueError, match="unknown overlay op"):
        dispatch_op(ui, "nope", {})


def test_dispatch_highlight_color_defaults():
    ui = FakeOverlayUI()
    dispatch_op(ui, "show_highlight", {"id": "a", "rect": {"x": 1, "y": 2, "w": 3, "h": 4}})
    spec = ui.calls[0][1]
    assert spec[2] == (0.35, 0.45, 1.0, 0.9)  # default indigo color
    assert spec[3] == 3000  # default ttl
