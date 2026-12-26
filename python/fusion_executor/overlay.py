# osagent-dual-1226 non-blocking feedback plane (issue #95, Phase 1).
# Non-focus-stealing transparent overlay windows for agent intent feedback:
# highlight boxes (target before click / AWAITING_CONFIRM), a status bubble,
# and explicit confirm/cancel buttons. All windows are borderless
# NSStatusWindowLevel, can-join-all-spaces + full-screen-auxiliary, never
# activate and never steal key focus; highlight/status windows ignore mouse
# events, only confirm windows accept clicks on their buttons.
# sharingType = NSWindowSharingNone (kCGWindowSharingState 0) so screen
# capture never sees our own annotations (pairs with issue #93
# zero-self-capture). Content views are flipped (top-left origin) to match
# capture + CGEvent logical-point coordinates.
#
# macOS 26 hard-traps NSApplication UI off the process main thread
# (NSUpdateCycleInitialize called off the main thread), so the AppKit run
# loop lives in a dedicated helper subprocess (`python -m
# fusion_executor._overlay_app`) and the manager talks JSON lines over its
# stdin/stdout. This also crash-isolates the UI: a window-system failure
# cannot take down the consumer. clear_all() (HARD_ABORT, issue #94
# SUSPENDED) destroys every overlay synchronously. All public methods are
# thread-safe (callable from the osagent async loop).

from __future__ import annotations

import itertools
import json
import logging
import queue
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_HIGHLIGHT_TTL_MS = 3000
DEFAULT_COLOR = (0.35, 0.45, 1.0, 0.9)  # indigo, srgb
_SUBPROC_TIMEOUT_S = 10.0


class OverlayError(Exception):
    pass


def _now_ms() -> int:
    return int(time.time() * 1000)


class OverlayManager:
    def __init__(self, *, on_confirm: Callable[[str, bool], None] | None = None):
        self.on_confirm = on_confirm
        self._proc: subprocess.Popen | None = None
        self._req_counter = itertools.count(1)
        self._pending: dict[int, queue.SimpleQueue] = {}
        self._pending_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._start_lock = threading.Lock()
        self._closed = False

    # ── lifecycle ──

    def start(self) -> None:
        with self._start_lock:
            if self._proc is not None:
                return
            self._closed = False
            self._proc = self._spawn()
            threading.Thread(target=self._read_events, name="overlay-events", daemon=True).start()

    def _spawn(self) -> subprocess.Popen:
        return subprocess.Popen(
            [sys.executable, "-m", "fusion_executor._overlay_app"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
        )

    def stop(self) -> None:
        with self._start_lock:
            if self._proc is None:
                return
            try:
                self._send({"op": "clear_all"}, wait=False)
                self._send({"op": "quit"}, wait=False)
                try:
                    self._proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    self._proc.terminate()
            except (OSError, ValueError) as e:
                logger.warning("overlay helper shutdown: %s", e)
            self._proc = None
            self._closed = True
            logger.info("overlay manager stopped")

    # ── public API (thread-safe; callable from the osagent async loop) ──

    def show_highlight(
        self,
        rect: dict[str, float],
        *,
        color: tuple[float, float, float, float] = DEFAULT_COLOR,
        ttl_ms: int = DEFAULT_HIGHLIGHT_TTL_MS,
    ) -> str:
        ov_id = f"hl-{next(self._req_counter)}-{_now_ms()}"
        self._send(
            {"op": "show_highlight", "id": ov_id, "rect": rect, "color": list(color), "ttl_ms": ttl_ms},
            wait=False,
        )
        return ov_id

    def show_confirm(self, rect: dict[str, float], action_label: str) -> str:
        ov_id = f"cf-{next(self._req_counter)}-{_now_ms()}"
        self._send({"op": "show_confirm", "id": ov_id, "rect": rect, "label": action_label}, wait=False)
        return ov_id

    def set_status(self, text: str) -> None:
        self._send({"op": "set_status", "text": text}, wait=False)

    def clear_all(self) -> None:
        # HARD_ABORT path: synchronous destroy of every overlay
        self._send({"op": "clear_all"}, wait=True)

    def list_overlays(self) -> list[dict[str, Any]]:
        return self._send({"op": "list_overlays"}, wait=True) or []

    # ── transport ──

    def _send(self, cmd: dict[str, Any], *, wait: bool) -> Any:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise OverlayError("overlay manager not started — call start() first")
        req_id = None
        box: queue.SimpleQueue = queue.SimpleQueue()
        if wait:
            req_id = next(self._req_counter)
            cmd = dict(cmd, req_id=req_id)
            with self._pending_lock:
                self._pending[req_id] = box
        try:
            with self._write_lock:
                proc.stdin.write(json.dumps(cmd, ensure_ascii=False) + "\n")
                proc.stdin.flush()
        except (OSError, ValueError) as e:
            with self._pending_lock:
                self._pending.pop(req_id, None)
            raise OverlayError(f"overlay helper write failed: {e}") from e
        if not wait:
            return None
        try:
            ok, result = box.get(timeout=_SUBPROC_TIMEOUT_S)
        except queue.Empty as e:
            with self._pending_lock:
                self._pending.pop(req_id, None)
            raise OverlayError(f"overlay helper timed out after {_SUBPROC_TIMEOUT_S}s") from e
        if not ok:
            raise OverlayError(f"overlay UI operation failed: {result}")
        return result

    def _read_events(self) -> None:
        proc = self._proc
        assert proc is not None and proc.stdout is not None
        for line in proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                logger.warning("overlay helper sent non-JSON line: %.120s", line)
                continue
            kind = ev.get("event")
            if kind == "result":
                req_id = int(ev.get("req_id", -1))
                with self._pending_lock:
                    box = self._pending.pop(req_id, None)
                if box is not None:
                    box.put((bool(ev.get("ok")), ev.get("result") if ev.get("ok") else ev.get("error")))
            elif kind == "confirm":
                self._handle_confirm(str(ev.get("id", "")), bool(ev.get("confirmed")))
            elif kind == "failure":
                logger.error("overlay helper failure: %s", ev.get("message"))
        # EOF — helper exited
        logger.warning("overlay helper stdout closed")
        with self._pending_lock:
            pending = list(self._pending.values())
            self._pending.clear()
        for box in pending:
            box.put((False, "overlay helper exited"))
        self._closed = True

    def _handle_confirm(self, confirm_id: str, confirmed: bool) -> None:
        logger.info("overlay confirm id=%s confirmed=%s", confirm_id, confirmed)
        if self.on_confirm is not None:
            try:
                self.on_confirm(confirm_id, confirmed)
            except Exception as e:
                logger.error("on_confirm callback failed: %s", e)
