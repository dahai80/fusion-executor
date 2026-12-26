# Tests for the human-first HID override watcher (issue #94) and its
# ExecutionGate composition. All event injection is synthetic (plain dicts) —
# no Input Monitoring TCC needed on CI.

from __future__ import annotations

import pytest

from fusion_executor.execution_gate import BindingDenied, ExecutionGate
from fusion_executor.hid_override import HidOverrideError, HidOverrideWatcher


def mk_watcher(**kw) -> tuple[HidOverrideWatcher, list]:
    events: list = []
    w = HidOverrideWatcher(on_trigger=lambda reason, ts: events.append((reason, ts)), **kw)
    return w, events


def test_double_esc_within_window_suspends():
    w, fired = mk_watcher()
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1000, "source_pid": 0})
    assert not w.is_suspended()
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1300, "source_pid": 0})
    assert w.is_suspended()
    assert fired == [("double_esc", 1300)]
    assert w.state()["reason"] == "double_esc"


def test_double_esc_outside_window_no_suspend():
    w, fired = mk_watcher()
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1000, "source_pid": 0})
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1000 + 501, "source_pid": 0})
    assert not w.is_suspended()
    assert fired == []


def test_third_esc_re_arms_and_suspends():
    # esc at 0 and 1000 (too far apart), then 1100 -> within window of 1000
    w, _ = mk_watcher()
    for ts in (0, 1000, 1100):
        w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": ts, "source_pid": 0})
    assert w.is_suspended()


def test_mouse_displacement_over_threshold_suspends():
    w, fired = mk_watcher(mouse_px_threshold=30)
    w.handle_event({"type": "mouse_moved", "dx": 10, "dy": 5, "ts_ms": 1000, "source_pid": 0})
    assert not w.is_suspended()
    w.handle_event({"type": "mouse_moved", "dx": 12, "dy": 8, "ts_ms": 1100, "source_pid": 0})
    assert w.is_suspended()
    assert fired == [("mouse_displacement", 1100)]


def test_mouse_small_displacement_never_suspends():
    w, _ = mk_watcher(mouse_px_threshold=30)
    for i in range(10):
        w.handle_event({"type": "mouse_moved", "dx": 2, "dy": 1, "ts_ms": 1000 + i * 50, "source_pid": 0})
    assert not w.is_suspended()


def test_mouse_accumulator_resets_after_idle_window():
    w, fired = mk_watcher(mouse_px_threshold=30, mouse_window_ms=750)
    w.handle_event({"type": "mouse_moved", "dx": 25, "dy": 0, "ts_ms": 1000, "source_pid": 0})
    # far past the accumulation window: the 25px must have been discarded
    w.handle_event({"type": "mouse_moved", "dx": 20, "dy": 0, "ts_ms": 2000, "source_pid": 0})
    assert not w.is_suspended()
    assert fired == []


def test_own_pid_events_ignored():
    w, fired = mk_watcher(own_pid=4242)
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1000, "source_pid": 4242})
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1100, "source_pid": 4242})
    w.handle_event({"type": "mouse_moved", "dx": 500, "dy": 0, "ts_ms": 1200, "source_pid": 4242})
    assert not w.is_suspended()
    assert fired == []


def test_no_auto_resume_and_explicit_resume_only():
    w, _ = mk_watcher()
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1000, "source_pid": 0})
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1200, "source_pid": 0})
    assert w.is_suspended()
    # later events do not clear the latch
    w.handle_event({"type": "key_down", "keycode": 9, "ts_ms": 90000, "source_pid": 0})
    assert w.is_suspended()
    w.resume()
    assert not w.is_suspended()
    assert w.state()["reason"] == ""


def test_latch_set_before_on_trigger_notification():
    seen: list = []
    w = HidOverrideWatcher(
        on_trigger=lambda reason, ts: seen.append(w.is_suspended()),
    )
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1000, "source_pid": 0})
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1100, "source_pid": 0})
    assert seen == [True]


def test_trigger_callback_failure_does_not_drop_latch():
    def boom(reason, ts):
        raise RuntimeError("callback failed")

    w = HidOverrideWatcher(on_trigger=boom)
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1000, "source_pid": 0})
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1100, "source_pid": 0})
    assert w.is_suspended()


def test_already_suspended_ignores_further_triggers():
    w, fired = mk_watcher()
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1000, "source_pid": 0})
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1100, "source_pid": 0})
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1200, "source_pid": 0})
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1300, "source_pid": 0})
    assert fired == [("double_esc", 1100)]


def test_start_fail_closed_when_tap_unavailable():
    class DeadBackend:
        def install(self):
            raise RuntimeError("CGEventTapCreate returned None")

        def remove(self):
            pass

    w, _ = mk_watcher()
    with pytest.raises(HidOverrideError, match="Input Monitoring"):
        w.start(backend=DeadBackend())
    # no half-installed backend lingers
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1000, "source_pid": 0})
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1100, "source_pid": 0})
    assert w.is_suspended()


class FakeBackend:
    def __init__(self):
        self.installed = False
        self.removed = False

    def install(self):
        self.installed = True

    def remove(self):
        self.removed = True


def test_start_stop_lifecycle_with_fake_backend():
    w, _ = mk_watcher()
    backend = FakeBackend()
    w.start(backend=backend)
    assert backend.installed
    w.start(backend=FakeBackend())  # idempotent
    w.stop()
    assert backend.removed


def test_gate_composes_suspend_check_human_override(tmp_path):
    w, _ = mk_watcher()
    gate = ExecutionGate(tmp_path / "gate.json", suspend_check=w.is_suspended)
    binding = {
        "session_id": "s1",
        "epoch": 1,
        "lease_id": "l1",
        "operation_id": "o1",
        "step_id": "st1",
        "expires_at": 9_999_999_999,
    }
    gate.bind(binding)
    # human override BEFORE any effect: enqueue denied first, latch wins
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1000, "source_pid": 0})
    w.handle_event({"type": "key_down", "keycode": 53, "ts_ms": 1100, "source_pid": 0})
    with pytest.raises(BindingDenied, match="human_override"):
        gate.enqueue(binding, {"kind": "click"})
    # explicit resume restores the normal lease/epoch path
    w.resume()
    assert gate.enqueue(binding, {"kind": "click"})["queued"] is True
    assert gate.dequeue(binding)["status"] == "dequeued"
    assert gate.mark_step_fired(binding) == {"fired": True, "duplicate": False}


def test_gate_suspend_check_failure_fails_closed(tmp_path):
    gate = ExecutionGate(
        tmp_path / "gate.json",
        suspend_check=lambda: (_ for _ in ()).throw(RuntimeError("latch boom")),
    )
    binding = {
        "session_id": "s1",
        "epoch": 1,
        "lease_id": "l1",
        "operation_id": "o1",
        "step_id": "st1",
        "expires_at": 9_999_999_999,
    }
    gate.bind(binding)
    with pytest.raises(BindingDenied, match="human_override"):
        gate.check("pre_effect", binding)
