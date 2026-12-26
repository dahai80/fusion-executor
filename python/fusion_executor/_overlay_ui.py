# UI-thread side of the overlay plane (imported lazily by overlay.OverlayManager).
# All AppKit work happens here, on one dedicated thread running NSApplication;
# work items arrive as (fn, done_queue, wait) triples drained by a repeating
# NSTimer on the run loop. pyobjc selector rule: python methods on NSObject
# subclasses take AT MOST one explicit argument (multi-arg specs are packed
# into a tuple) and snake_case names are forbidden (each "_" becomes a ":").

from __future__ import annotations

import logging
import queue
import threading
import time
from collections.abc import Callable
from typing import Any

logger = logging.getLogger(__name__)

WINDOW_LEVEL_STATUS = 25  # NSStatusWindowLevel
TTL_CHECK_INTERVAL_S = 0.1


def _now_ms() -> int:
    return int(time.time() * 1000)


def _to_cocoa_y(rect: dict[str, float]) -> dict[str, float]:
    # input rect uses top-left logical coords (capture + CGEvent space);
    # NSWindow placement is bottom-left — convert via the main screen height
    import AppKit

    screen_h = float(AppKit.NSScreen.mainScreen().frame().size.height)
    y = float(rect["y"])
    h = float(rect["h"])
    return {"x": float(rect["x"]), "y": screen_h - y - h, "w": float(rect["w"]), "h": h}


def build_overlay_ui():
    return _build_app_kit()()


def _build_app_kit():
    import AppKit
    import Foundation

    class OverlayView(Foundation.NSView):
        # Flipped: top-left origin to match capture + CGEvent coords.
        _ov_color = (1.0, 0.0, 0.0, 0.9)

        def isFlipped(self):
            return True

        def drawRect_(self, rect):
            color = self._ov_color
            AppKit.NSColor.colorWithSRGBRed_green_blue_alpha_(color[0], color[1], color[2], color[3]).setStroke()
            path = AppKit.NSBezierPath.bezierPathWithRect_(self.bounds())
            path.setLineWidth_(3.0)
            path.stroke()
            AppKit.NSColor.colorWithSRGBRed_green_blue_alpha_(color[0], color[1], color[2], 0.10).setFill()
            AppKit.NSBezierPath.fillRect_(self.bounds())

    class ConfirmView(OverlayView):
        def drawRect_(self, rect):
            AppKit.NSColor.colorWithSRGBRed_green_blue_alpha_(0.1, 0.1, 0.12, 0.85).setFill()
            AppKit.NSBezierPath.fillRect_(self.bounds())

    class OverlayUI(Foundation.NSObject):
        def init(self):
            import objc

            self = objc.super(OverlayUI, self).init()
            if self is None:
                return None
            self.windows: dict[str, Any] = {}
            self.status_window: Any = None
            self.status_text: Any = None
            self._confirm_map: dict[str, Any] = {}
            self.expire_at: dict[str, int] = {}
            self.on_confirm_cb: Callable[[str, bool], None] | None = None
            self.on_failure_cb: Callable[[str], None] | None = None
            return self

        # ── run loop ──

        def startRunLoop_(self, payload):
            import AppKit

            self.work_queue = payload["work_queue"]
            self.on_confirm_cb = payload["on_confirm"]
            self.on_failure_cb = payload["on_failure"]
            app = AppKit.NSApplication.sharedApplication()
            app.setActivationPolicy_(AppKit.NSApplicationActivationPolicyAccessory)  # never activates
            timer = AppKit.NSTimer.timerWithTimeInterval_target_selector_userInfo_repeats_(
                0.03, self, "drain:", None, True
            )
            AppKit.NSRunLoop.currentRunLoop().addTimer_forMode_(timer, AppKit.NSRunLoopCommonModes)
            ttl_timer = AppKit.NSTimer.timerWithTimeInterval_target_selector_userInfo_repeats_(
                TTL_CHECK_INTERVAL_S, self, "expireSweep:", None, True
            )
            AppKit.NSRunLoop.currentRunLoop().addTimer_forMode_(ttl_timer, AppKit.NSRunLoopCommonModes)
            payload["ready"].set()
            if "on_ready" in payload:
                payload["on_ready"]()
            logger.info("overlay UI running (thread=%s)", threading.current_thread().name)
            app.run()

        def drain_(self, timer):
            while True:
                try:
                    fn, done, wait = self.work_queue.get_nowait()
                except queue.Empty:
                    return
                try:
                    result = fn(self)
                    if wait:
                        done.put((True, result))
                except Exception as e:
                    logger.error("overlay UI work item failed: %s", e)
                    if self.on_failure_cb is not None:
                        self.on_failure_cb(f"{type(e).__name__}: {e}")
                    if wait:
                        done.put((False, f"{type(e).__name__}: {e}"))

        def expireSweep_(self, timer):
            now = _now_ms()
            for ov_id, at in list(self.expire_at.items()):
                if now >= at:
                    self.closeOverlay_(ov_id)

        # ── window plumbing ──

        def buildOverlayWindow_(self, spec):
            # spec = (ov_id, rect, interactive, view_cls)
            import AppKit

            ov_id, rect, interactive, view_cls = spec
            rect = _to_cocoa_y(rect)
            frame = AppKit.NSMakeRect(rect["x"], rect["y"], rect["w"], rect["h"])
            win = AppKit.NSWindow.alloc().initWithContentRect_styleMask_backing_defer_(
                frame, AppKit.NSBorderlessWindowMask, AppKit.NSBackingStoreBuffered, False
            )
            win.setLevel_(WINDOW_LEVEL_STATUS)
            win.setOpaque_(False)
            win.setBackgroundColor_(AppKit.NSColor.clearColor())
            win.setHasShadow_(False)
            win.setIgnoresMouseEvents_(not interactive)
            win.setSharingType_(AppKit.NSWindowSharingNone)  # invisible to screen capture
            win.setCollectionBehavior_(
                AppKit.NSWindowCollectionBehaviorCanJoinAllSpaces | AppKit.NSWindowCollectionBehaviorFullScreenAuxiliary
            )
            view = view_cls.alloc().initWithFrame_(frame)
            self.windows[ov_id] = win
            return win, view

        # ── work-item entry points (run on the UI thread) ──

        def showHighlight_(self, spec):
            # spec = (ov_id, rect, color, ttl_ms)
            ov_id, rect, color, ttl_ms = spec
            win, view = self.buildOverlayWindow_((ov_id, rect, False, OverlayView))
            view._ov_color = tuple(color)
            win.setContentView_(view)
            win.orderFrontRegardless()  # no activate, no key focus
            if ttl_ms > 0:
                self.expire_at[ov_id] = _now_ms() + int(ttl_ms)
            logger.info("overlay highlight id=%s rect=%s ttl=%dms", ov_id, rect, ttl_ms)

        def showConfirm_(self, spec):
            # spec = (ov_id, rect, action_label)
            import AppKit

            ov_id, rect, action_label = spec
            rect = {
                "x": float(rect["x"]),
                "y": float(rect["y"]),
                "w": max(float(rect["w"]), 220.0),
                "h": max(float(rect["h"]), 56.0),
            }
            win, view = self.buildOverlayWindow_((ov_id, rect, True, ConfirmView))
            view._ov_color = (1.0, 0.6, 0.2, 0.95)
            label = AppKit.NSTextField.labelWithString_(f"{action_label} ?")
            label.setFrame_(AppKit.NSMakeRect(8, 30, rect["w"] - 16, 20))
            view.addSubview_(label)
            yes = AppKit.NSButton.buttonWithTitle_target_action_("Confirm", self, "confirmClicked:")
            yes.setBezelStyle_(AppKit.NSRoundedBezelStyle)
            yes.setTag_(1)
            yes.setFrame_(AppKit.NSMakeRect(8, 6, 90, 24))
            no = AppKit.NSButton.buttonWithTitle_target_action_("Cancel", self, "confirmClicked:")
            no.setBezelStyle_(AppKit.NSRoundedBezelStyle)
            no.setTag_(0)
            no.setFrame_(AppKit.NSMakeRect(106, 6, 90, 24))
            view.addSubview_(yes)
            view.addSubview_(no)
            win.setContentView_(view)
            win.orderFrontRegardless()
            self._confirm_map[ov_id] = win
            logger.info("overlay confirm id=%s rect=%s label=%s", ov_id, rect, action_label)

        def confirmClicked_(self, sender):
            win = sender.window()
            for ov_id, w in list(self._confirm_map.items()):
                if w is win:
                    confirmed = bool(sender.tag())
                    self.closeOverlay_(ov_id)
                    self.on_confirm_cb(ov_id, confirmed)
                    return

        def setStatus_(self, text: str) -> None:
            import AppKit

            if text == "":
                if self.status_window is not None:
                    self.status_window.orderOut_(None)
                return
            if self.status_window is None:
                frame = AppKit.NSMakeRect(16, 16, 320, 28)
                win = AppKit.NSWindow.alloc().initWithContentRect_styleMask_backing_defer_(
                    frame, AppKit.NSBorderlessWindowMask, AppKit.NSBackingStoreBuffered, False
                )
                win.setLevel_(WINDOW_LEVEL_STATUS + 1)
                win.setOpaque_(False)
                win.setBackgroundColor_(AppKit.NSColor.colorWithSRGBRed_green_blue_alpha_(0.1, 0.1, 0.12, 0.8))
                win.setHasShadow_(False)
                win.setIgnoresMouseEvents_(True)
                win.setSharingType_(AppKit.NSWindowSharingNone)
                win.setCollectionBehavior_(
                    AppKit.NSWindowCollectionBehaviorCanJoinAllSpaces
                    | AppKit.NSWindowCollectionBehaviorFullScreenAuxiliary
                )
                self.status_text = AppKit.NSTextField.labelWithString_(text)
                self.status_text.setFrame_(AppKit.NSMakeRect(8, 4, 304, 20))
                win.contentView().addSubview_(self.status_text)
                self.status_window = win
            else:
                self.status_text.setStringValue_(text)
            self.status_window.orderFrontRegardless()
            logger.info("overlay status set: %s", text)

        def destroyAll(self) -> None:
            for ov_id in list(self.windows):
                self.closeOverlay_(ov_id)
            if self.status_window is not None:
                self.status_window.orderOut_(None)
            logger.info("overlay destroyAll (HARD_ABORT) — %d windows closed", len(self.windows))

        def listOverlays(self) -> list[dict[str, Any]]:
            import AppKit

            screen_h = float(AppKit.NSScreen.mainScreen().frame().size.height)
            out = []
            for ov_id, win in self.windows.items():
                f = win.frame()
                out.append(
                    {
                        "id": ov_id,
                        "x": f.origin.x,
                        "y": screen_h - f.origin.y - f.size.height,  # back to top-left logical
                        "w": f.size.width,
                        "h": f.size.height,
                        "ttl_ms_left": max(0, self.expire_at.get(ov_id, 0) - _now_ms()),
                    }
                )
            return out

        def closeOverlay_(self, ov_id: str) -> None:
            win = self.windows.pop(ov_id, None)
            if win is not None:
                win.orderOut_(None)
                win.close()
            self.expire_at.pop(ov_id, None)
            self._confirm_map.pop(ov_id, None)

        def quit(self) -> None:
            import AppKit

            self.destroyAll()
            AppKit.NSApplication.sharedApplication().stop_(None)

    return OverlayUI
