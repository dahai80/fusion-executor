# osagent-dual-1226 human-first override (issue #94, Phase 1).
# Global HID override listener: physical mouse displacement over the pixel
# threshold or a double-Esc (within the window) sets a LOCAL suspended latch
# within the latency budget — no IPC in the abort path. The latch immediately
# gates downstream GUI action dispatches: consumers compose it with the
# ExecutionGate (issue #91) via `suspend_check`, and/or check `is_suspended()`
# in their dispatch loop. Only an explicit resume() clears the latch — never a
# timeout. Events injected by this process are attributed via
# kCGEventSourceUnixProcessID and never trigger the override. The real
# CGEventTap backend (pyobjc Quartz, listen-only) is installed lazily; when the
# tap cannot be installed (missing Input Monitoring TCC) start() fails closed
# with an actionable error while automation is expected to run.

from __future__ import annotations

import logging
import os
import threading
import time
from collections.abc import Callable
from typing import Any

logger = logging.getLogger(__name__)

ESC_KEYCODE = 53
MOUSE_EVENT_TYPES = frozenset({"mouse_moved", "mouse_dragged"})
TRIGGER_REASONS = ("mouse_displacement", "double_esc")


class HidOverrideError(Exception):
    pass


def _now_ms() -> int:
    return int(time.time() * 1000)


class HidOverrideWatcher:
    # Watches synthesized HID events (real backend or injected dicts for
    # tests) and latches SUSPENDED on human-first override triggers.
    def __init__(
        self,
        *,
        mouse_px_threshold: int = 30,
        mouse_window_ms: int = 750,
        double_esc_window_ms: int = 500,
        on_trigger: Callable[[str, int], None] | None = None,
        own_pid: int | None = None,
    ):
        self.mouse_px_threshold = mouse_px_threshold
        self.mouse_window_ms = mouse_window_ms
        self.double_esc_window_ms = double_esc_window_ms
        self.on_trigger = on_trigger
        self.own_pid = os.getpid() if own_pid is None else own_pid
        self._latch = threading.Event()
        self._latch_reason = ""
        self._latch_ts_ms = 0
        self._last_esc_ms = 0
        self._mouse_accum_px = 0.0
        self._mouse_last_ms = 0
        self._lock = threading.Lock()
        self._backend: Any = None
        self._backend_lock = threading.Lock()

    # ── lifecycle ──

    def start(self, backend: Any = None) -> None:
        with self._backend_lock:
            if self._backend is not None:
                return
            if backend is None:
                backend = QuartzTapBackend(self.handle_event)
            try:
                backend.install()
            except Exception as e:
                # fail-closed: never run automation without the override tap
                raise HidOverrideError(
                    "HID override tap could not be installed "
                    "(grant Input Monitoring + Accessibility in System Settings "
                    "for the host process, then retry): "
                    f"{type(e).__name__}: {e}"
                ) from e
            self._backend = backend
            logger.info(
                "hid override watcher started threshold=%dpx esc_window=%dms pid=%d",
                self.mouse_px_threshold,
                self.double_esc_window_ms,
                self.own_pid,
            )

    def stop(self) -> None:
        with self._backend_lock:
            if self._backend is not None:
                try:
                    self._backend.remove()
                except Exception as e:
                    logger.warning("hid override backend remove failed: %s", e)
                self._backend = None
                logger.info("hid override watcher stopped")

    # ── latch ──

    def is_suspended(self) -> bool:
        return self._latch.is_set()

    def state(self) -> dict[str, Any]:
        return {
            "suspended": self._latch.is_set(),
            "reason": self._latch_reason,
            "ts_ms": self._latch_ts_ms,
        }

    def resume(self) -> dict[str, Any]:
        # explicit only — nothing else may clear the latch
        self._latch.clear()
        self._latch_reason = ""
        logger.info("hid override resumed (explicit)")
        return {"suspended": False}

    # ── event pipeline ──

    def handle_event(self, ev: dict[str, Any]) -> None:
        # ev: {type, ts_ms, keycode?, dx?, dy?, source_pid?}
        if self._latch.is_set():
            return
        source_pid = int(ev.get("source_pid") or 0)
        if source_pid == self.own_pid:
            return  # own injected event — never triggers the override
        etype = ev.get("type", "")
        ts = int(ev.get("ts_ms") or _now_ms())
        if etype == "key_down" and int(ev.get("keycode") or 0) == ESC_KEYCODE:
            self._handle_esc(ts)
        elif etype in MOUSE_EVENT_TYPES:
            self._handle_mouse(abs(float(ev.get("dx") or 0)) + abs(float(ev.get("dy") or 0)), ts)

    def _handle_esc(self, ts: int) -> None:
        with self._lock:
            if self._last_esc_ms and ts - self._last_esc_ms <= self.double_esc_window_ms:
                self._last_esc_ms = 0
                self._trigger("double_esc", ts)
            else:
                self._last_esc_ms = ts

    def _handle_mouse(self, delta_px: float, ts: int) -> None:
        with self._lock:
            if self._mouse_last_ms and ts - self._mouse_last_ms > self.mouse_window_ms:
                self._mouse_accum_px = 0.0
            self._mouse_accum_px += delta_px
            self._mouse_last_ms = ts
            if self._mouse_accum_px > self.mouse_px_threshold:
                self._mouse_accum_px = 0.0
                self._trigger("mouse_displacement", ts)

    def _trigger(self, reason: str, ts_ms: int) -> None:
        # latch FIRST (synchronous, no IPC), notification after
        self._latch.set()
        self._latch_reason = reason
        self._latch_ts_ms = ts_ms
        logger.warning("human override triggered reason=%s ts_ms=%d — latch SUSPENDED", reason, ts_ms)
        if self.on_trigger is not None:
            try:
                self.on_trigger(reason, ts_ms)
            except Exception as e:
                logger.error("on_trigger callback failed: %s", e)


# CGEvent field constants (CoreGraphics): source unix pid, keycode, mouse deltas
_FIELD_SOURCE_PID = 41
_FIELD_KEYCODE = 9
_FIELD_DELTA_X = 4
_FIELD_DELTA_Y = 5
_ETYPES = {
    10: "key_down",  # kCGEventKeyDown
    5: "mouse_moved",  # kCGEventMouseMoved
    6: "mouse_dragged",  # kCGEventLeftMouseDragged
    7: "mouse_dragged",  # kCGEventRightMouseDragged
    26: "mouse_dragged",  # kCGEventOtherMouseDragged
}
_TAP_LOCATION_HID = 1  # kCGSessionEventTap: hardware + session-posted input
_TAP_HEAD_INSERT = 0
_TAP_OPTION_LISTEN_ONLY = 1
_EVENT_MASK = sum(1 << et for et in _ETYPES)


class QuartzTapBackend:
    # Real backend: listen-only CGEventTap (ctypes — pyobjc cannot dispatch
    # CGEventTap callbacks), dedicated CFRunLoop thread. Converts CGEvents to
    # plain dicts for the watcher.
    def __init__(self, handler: Callable[[dict[str, Any]], None]):
        self.handler = handler
        self._tap = None
        self._run_source = None
        self._run_loop = None
        self._thread: threading.Thread | None = None
        self._cb_ref: Any = None

    def _load_libs(self):
        import ctypes
        import ctypes.util

        cg = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
        cf = ctypes.CDLL(ctypes.util.find_library("CoreFoundation"))
        cg.CGEventTapCreate.restype = ctypes.c_void_p
        cg.CGEventTapCreate.argtypes = [
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_uint64,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        cg.CGEventGetIntegerValueField.restype = ctypes.c_int64
        cg.CGEventGetIntegerValueField.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        cg.CGEventTapEnable.argtypes = [ctypes.c_void_p, ctypes.c_bool]
        cf.CFMachPortCreateRunLoopSource.restype = ctypes.c_void_p
        cf.CFMachPortCreateRunLoopSource.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_long]
        cf.CFRunLoopGetCurrent.restype = ctypes.c_void_p
        cf.CFRunLoopAddSource.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        cf.CFRunLoopRun.argtypes = []
        cf.CFRunLoopStop.argtypes = [ctypes.c_void_p]
        cf.CFStringCreateWithCString.restype = ctypes.c_void_p
        cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        return cg, cf

    def install(self) -> None:
        import ctypes

        cg, cf = self._load_libs()
        CFMachPortCallBack = ctypes.CFUNCTYPE(
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p
        )
        self._cb_ref = CFMachPortCallBack(self._callback)
        kcf_mode = cf.CFStringCreateWithCString(None, b"kCFRunLoopDefaultMode", 0x08000100)
        tap = cg.CGEventTapCreate(
            _TAP_LOCATION_HID,
            _TAP_HEAD_INSERT,
            _TAP_OPTION_LISTEN_ONLY,
            ctypes.c_uint64(_EVENT_MASK),
            ctypes.cast(self._cb_ref, ctypes.c_void_p),
            None,
        )
        if not tap:
            raise HidOverrideError("CGEventTapCreate returned None (Input Monitoring TCC denied?)")
        self._tap = tap
        self._run_source = cf.CFMachPortCreateRunLoopSource(None, tap, 0)
        self._cg = cg
        self._cf = cf
        self._kcf_mode = kcf_mode
        self._thread = threading.Thread(target=self._run, name="hid-override-tap", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        self._run_loop = self._cf.CFRunLoopGetCurrent()
        self._cf.CFRunLoopAddSource(self._run_loop, self._run_source, self._kcf_mode)
        logger.info("hid override tap run loop started")
        self._cf.CFRunLoopRun()

    def _callback(self, proxy, etype, event, refcon):
        try:
            ev_type = _ETYPES.get(int(etype), f"other:{int(etype)}")
            ev: dict[str, Any] = {
                "type": ev_type,
                "ts_ms": _now_ms(),
                "source_pid": int(self._cg.CGEventGetIntegerValueField(event, _FIELD_SOURCE_PID)),
            }
            if ev_type == "key_down":
                ev["keycode"] = int(self._cg.CGEventGetIntegerValueField(event, _FIELD_KEYCODE))
            elif ev_type in MOUSE_EVENT_TYPES:
                ev["dx"] = float(self._cg.CGEventGetIntegerValueField(event, _FIELD_DELTA_X))
                ev["dy"] = float(self._cg.CGEventGetIntegerValueField(event, _FIELD_DELTA_Y))
            self.handler(ev)
        except Exception as e:
            logger.error("hid override event handling failed: %s", e)
        return None

    def remove(self) -> None:
        if self._tap is not None:
            self._cg.CGEventTapEnable(self._tap, False)
            self._tap = None
        if self._run_loop is not None:
            self._cf.CFRunLoopStop(self._run_loop)
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
