# osagent-dual-1226 continuous perception plane (issue #93, Phase 1).
# ScreenCaptureKit continuous frame stream with two-level change gating:
# (1) SCStreamFrameInfoStatus / DirtyRects skip static frames; (2) 4x-stride
# NumPy tile diff drops cursor-blink noise. Emission policy per the design
# doc: drop < 0.08% changed area; dirty-ROI incremental 0.08-35%; full
# keyframe > 35% or 2000ms staleness or frontmost-app switch. Capture runs
# at 1x logical points (SCStreamConfiguration width/height = display logical
# size, so capture coords == VLM grounding coords == CGEvent click coords ==
# overlay coords), BGRA. The #95 overlay plane is excluded from capture two
# ways: its windows use NSWindowSharingNone (WindowServer refuses to
# deliver them) AND the content filter excludes windows owned by the overlay
# helper process. No capture when no subscriber: the stream starts on
# start() and stops on stop(). Subscriber payload:
# {frame_bgra: bytes, width, height, dirty_rois, seq, ts_ms, keyframe}.
# Screen Recording TCC required — start() fails closed with actionable error.

from __future__ import annotations

import ctypes
import logging
import struct
import threading
import time
from collections.abc import Callable
from typing import Any

import numpy as np

logger = logging.getLogger(__name__)

TILE_STRIDE = 4  # 4x-stride tile diff (design doc: cursor-blink noise filter)
STATIC_DROP_PCT = 0.08  # < 0.08% changed area -> drop
KEYFRAME_PCT = 35.0  # > 35% changed area -> full keyframe
STALENESS_MS = 2000  # no emission for this long -> force keyframe
# SCFrameStatusComplete == 0 on macOS 26 (pyobjc metadata: Idle=1, Blank=2,
# Suspended=3, Started=4, Stopped=5) — verified live, NOT the doc'd historic 1
SC_FRAME_STATUS_COMPLETE = 0


def _parse_dirty_rects(rects_val) -> list[dict[str, int]]:
    # attachment value: NSArray of dicts with X/Y/Width/Height NSNumber keys
    # (top-left origin, logical points) — empty/zero rect = no dirt
    out: list[dict[str, int]] = []
    if rects_val is None:
        return out
    try:
        for r in rects_val:
            w = int(r.get("Width", 0))
            h = int(r.get("Height", 0))
            if w <= 0 or h <= 0:
                continue
            out.append({"x": int(r.get("X", 0)), "y": int(r.get("Y", 0)), "w": w, "h": h})
    except (TypeError, KeyError, AttributeError):
        return out
    return out


class FrameStreamError(Exception):
    pass


def _now_ms() -> int:
    return int(time.time() * 1000)


def _pixel_buffer_view(pixel_buf) -> tuple[np.ndarray, int, int]:
    # CVPixelBuffer -> numpy BGRA view (ctypes: no pyobjc CoreVideo wheel)
    import objc

    # CoreMedia pyobjc returns the unbridged CVPixelBufferRef as a raw
    # PyObjCPointer (no CoreVideo bindings installed); ObjC-bridged CF types
    # go through pyobjc_id
    if type(pixel_buf).__name__ == "PyObjCPointer":
        buf_ptr = ctypes.c_void_p(pixel_buf.__pointer__)
    else:
        buf_ptr = ctypes.c_void_p(objc.pyobjc_id(pixel_buf))
    cv = ctypes.CDLL("/System/Library/Frameworks/CoreVideo.framework/CoreVideo")
    cv.CVPixelBufferGetWidth.restype = ctypes.c_ulong
    cv.CVPixelBufferGetHeight.restype = ctypes.c_ulong
    cv.CVPixelBufferGetBytesPerRow.restype = ctypes.c_ulong
    cv.CVPixelBufferGetBaseAddress.restype = ctypes.c_void_p
    cv.CVPixelBufferLockBaseAddress.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    w = int(cv.CVPixelBufferGetWidth(buf_ptr))
    h = int(cv.CVPixelBufferGetHeight(buf_ptr))
    bpr = int(cv.CVPixelBufferGetBytesPerRow(buf_ptr))
    cv.CVPixelBufferLockBaseAddress(buf_ptr, 0)
    base = cv.CVPixelBufferGetBaseAddress(buf_ptr)
    if not base:
        cv.CVPixelBufferUnlockBaseAddress(buf_ptr, 0)
        raise FrameStreamError("CVPixelBufferGetBaseAddress returned NULL")
    try:
        buf = (ctypes.c_ubyte * (bpr * h)).from_address(base)
        arr = np.frombuffer(buf, dtype=np.uint8, count=bpr * h).reshape(h, bpr)[:, : w * 4].reshape(h, w, 4).copy()
    finally:
        cv.CVPixelBufferUnlockBaseAddress(buf_ptr, 0)
    return arr, w, h


def changed_tiles(prev: np.ndarray, cur: np.ndarray, stride: int = TILE_STRIDE) -> tuple[float, list[dict[str, int]]]:
    # 4x-stride tile diff: returns (changed_area_pct, dirty_rois) where ROIs
    # are the bounding boxes of changed tiles in top-left logical coords.
    if prev is None or prev.shape != cur.shape:
        return 100.0, [{"x": 0, "y": 0, "w": int(cur.shape[1]), "h": int(cur.shape[0])}]
    h, w = cur.shape[:2]
    gs_prev = prev[::stride, ::stride, :3].astype(np.int16)
    gs_cur = cur[::stride, ::stride, :3].astype(np.int16)
    diff = np.abs(gs_prev - gs_cur).sum(axis=2)
    mask = diff > 18  # perceptual threshold: ignore compression dither
    total = mask.size
    if total == 0:
        return 0.0, []
    changed_pct = 100.0 * float(mask.sum()) / total
    if changed_pct == 0.0:
        return 0.0, []
    ys, xs = np.nonzero(mask)
    # group changed tiles into one bounding ROI per contiguous run (Phase 1:
    # single merged ROI; per-tile ROIs reserved for Phase 2)
    rois = [
        {
            "x": int(xs.min()) * stride,
            "y": int(ys.min()) * stride,
            "w": int((xs.max() - xs.min() + 1) * stride),
            "h": int((ys.max() - ys.min() + 1) * stride),
        }
    ]
    if rois[0]["w"] > w:
        rois[0]["w"] = w
    if rois[0]["h"] > h:
        rois[0]["h"] = h
    return changed_pct, rois


class FrameStream:
    def __init__(
        self,
        *,
        min_interval_ms: int = 100,
        static_drop_pct: float = STATIC_DROP_PCT,
        keyframe_pct: float = KEYFRAME_PCT,
        staleness_ms: int = STALENESS_MS,
    ):
        self.min_interval_ms = min_interval_ms
        self.static_drop_pct = static_drop_pct
        self.keyframe_pct = keyframe_pct
        self.staleness_ms = staleness_ms
        self._stream = None
        self._delegate = None
        self._lock = threading.Lock()
        self._callback: Callable[[dict], None] | None = None
        self._last_frame: np.ndarray | None = None
        self._last_emit_ms = 0
        self._seq = 0
        self._dropped = 0
        self._frontmost_bundle = ""
        self._running = False

    # ── lifecycle ──

    def start(self, callback: Callable[[dict], None]) -> None:
        with self._lock:
            if self._running:
                return
            try:
                self._install_stream(callback)
            except FrameStreamError:
                raise
            except Exception as e:
                # fail-closed with actionable guidance (Screen Recording TCC)
                raise FrameStreamError(
                    f"ScreenCaptureKit stream could not start ({type(e).__name__}: {e}). "
                    "Grant Screen Recording permission to the host process in "
                    "System Settings, then retry."
                ) from e
            self._running = True
            logger.info("frame stream started min_interval=%dms", self.min_interval_ms)

    def stop(self) -> None:
        with self._lock:
            if not self._running:
                return
            try:
                self._stream.stopCaptureWithCompletionHandler_(None)
            except Exception as e:
                logger.warning("frame stream stop error: %s", e)
            self._running = False
            self._stream = None
            self._delegate = None
            self._callback = None
            self._last_frame = None
            logger.info("frame stream stopped (emitted=%d dropped=%d)", self._seq, self._dropped)

    @property
    def stats(self) -> dict[str, int]:
        return {"seq": self._seq, "dropped": self._dropped}

    # ── SCStream plumbing ──

    def _install_stream(self, callback: Callable[[dict], None]) -> None:
        import threading

        import objc
        import Quartz
        import ScreenCaptureKit as SCK

        # pyobjc exposes the content fetch only as a completion-handler class
        # method (no currentShareableContent sync property in these bindings)
        done = threading.Event()
        holder: dict[str, Any] = {}

        def on_content(content, error):
            holder["content"] = content
            holder["error"] = error
            done.set()

        SCK.SCShareableContent.pyobjc_classMethods.getShareableContentExcludingDesktopWindows_onScreenWindowsOnly_completionHandler_(
            True, True, on_content
        )
        if not done.wait(timeout=10.0):
            raise FrameStreamError("SCShareableContent fetch timed out after 10s")
        if holder.get("error") is not None:
            raise FrameStreamError(f"SCShareableContent fetch failed: {holder['error']}")
        content = holder["content"]
        if content is None:
            raise FrameStreamError("SCShareableContent fetch returned no content")
        displays = content.displays()
        if not displays:
            raise FrameStreamError("no capturable display found")
        display = displays[0]
        logical_w = int(display.width())
        logical_h = int(display.height())

        # zero self-capture: exclude windows owned by our own process (the
        # overlay helper runs NSWindowSharingNone windows anyway)
        own_pid = Quartz.NSProcessInfo.processInfo().processIdentifier()
        excluded = [
            w
            for w in content.windows()
            if w.owningApplication() is not None and w.owningApplication().processID() == own_pid
        ]
        stream_filter = SCK.SCContentFilter.alloc().initWithDisplay_excludingWindows_(display, excluded)

        cfg = SCK.SCStreamConfiguration.alloc().init()
        cfg.setWidth_(logical_w)  # 1x logical points — GPU-side scaling
        cfg.setHeight_(logical_h)
        import CoreMedia

        cfg.setMinimumFrameInterval_(CoreMedia.CMTimeMake(1, max(1, int(1000 / max(1, self.min_interval_ms)))))
        cfg.setQueueDepth_(3)
        cfg.setShowsCursor_(True)
        cfg.setCapturesAudio_(False)
        # default delivery is 420v (planar, 1 byte/row-plane); force BGRA so
        # the subscriber payload is a flat 4-byte-per-pixel buffer
        cfg.setPixelFormat_(struct.unpack(">I", b"BGRA")[0])

        self._delegate = _make_output_delegate(self)
        stream = SCK.SCStream.alloc().initWithFilter_configuration_delegate_(stream_filter, cfg, self._delegate)
        # live-verified macOS 26.6.2: sample delivery REQUIRES an explicit
        # dispatch queue registered via addStreamOutput — the delegate-only
        # init variant starts without error but never fires callbacks
        lib_system = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        lib_system.dispatch_queue_create.restype = ctypes.c_void_p
        lib_system.dispatch_queue_create.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
        self._queue = objc.objc_object(c_void_p=lib_system.dispatch_queue_create(b"fusion-executor.frame-stream", None))
        ok, add_err = stream.addStreamOutput_type_sampleHandlerQueue_error_(self._delegate, 0, self._queue, None)
        if not ok:
            raise FrameStreamError(f"addStreamOutput failed: {add_err}")
        self._stream = stream
        self._callback = callback
        stream.startCaptureWithCompletionHandler_(None)
        logger.info("sck stream installed display=%dx%d excluded_windows=%d", logical_w, logical_h, len(excluded))

    # ── frame pipeline (called on the SCK delivery queue) ──

    def handle_sample_buffer(self, sample_buffer) -> None:
        import CoreMedia
        import ScreenCaptureKit as SCK

        # macOS 26: frame metadata lives in the sample-attachments dictionary
        # (CMGetAttachment with the SCStreamFrameInfo* keys returns None there
        # — live-verified); the array has one dict per sample
        attachments = CoreMedia.CMSampleBufferGetSampleAttachmentsArray(sample_buffer, True)
        if isinstance(attachments, tuple):
            attachments = attachments[0]
        if attachments is None or len(attachments) == 0:
            return
        meta = attachments[0]
        status = int(meta.get(SCK.SCStreamFrameInfoStatus, 0))
        if status != SC_FRAME_STATUS_COMPLETE:
            return
        dirty_rects = _parse_dirty_rects(meta.get(SCK.SCStreamFrameInfoDirtyRects))
        pixel_buf = CoreMedia.CMSampleBufferGetImageBuffer(sample_buffer)
        if pixel_buf is None:
            return
        try:
            frame, w, h = _pixel_buffer_view(pixel_buf)
        except FrameStreamError as e:
            logger.error("pixel buffer read failed: %s", e)
            return

        now = _now_ms()
        with self._lock:
            callback = self._callback
            if callback is None:
                return
            # level-1 gate: SCK reports zero dirty rects -> frame identical,
            # skip pixel work entirely (first frame always passes)
            if not dirty_rects and self._last_frame is not None:
                self._dropped += 1
                return
            changed_pct, rois = changed_tiles(self._last_frame, frame)
            keyframe = False
            if self._last_frame is None or now - self._last_emit_ms >= self.staleness_ms:
                keyframe = True
            else:
                bundle = self._frontmost_bundle_check()
                if bundle != self._frontmost_bundle:
                    self._frontmost_bundle = bundle
                    keyframe = True
            if changed_pct <= self.static_drop_pct and not keyframe:
                self._dropped += 1
                return  # static or cursor-blink noise
            if changed_pct > self.keyframe_pct:
                keyframe = True
                rois = [{"x": 0, "y": 0, "w": w, "h": h}]
            elif dirty_rects and not keyframe:
                rois = dirty_rects  # SCK dirty rects are the precise ROIs
            self._last_frame = frame
            self._last_emit_ms = now
            self._seq += 1
            payload = {
                "frame_bgra": frame.tobytes(),
                "width": w,
                "height": h,
                "dirty_rois": rois,
                "seq": self._seq,
                "ts_ms": now,
                "keyframe": keyframe,
                "changed_pct": round(changed_pct, 4),
            }
        try:
            callback(payload)
        except Exception as e:
            logger.error("frame subscriber callback failed: %s", e)

    def _frontmost_bundle_check(self) -> str:
        try:
            import Quartz

            app = Quartz.NSWorkspace.sharedWorkspace().frontmostApplication()
            return str(app.bundleIdentifier()) if app is not None else ""
        except Exception:
            return ""


def _make_output_delegate(owner: FrameStream):
    # SCStreamOutput + SCStreamDelegate implemented via pyobjc NSObject
    # subclass. Built lazily here (not at module import) so importing
    # fusion_executor.frame_stream on non-macOS / pyobjc-less CI still works.
    from Foundation import NSObject

    class _OutputDelegate(NSObject):
        def initWithOwner_(self, owner: FrameStream):
            self = objc.super(_OutputDelegate, self).init()
            if self is None:
                return None
            self._owner = owner
            return self

        def stream_didOutputSampleBuffer_ofType_(self, stream, sample_buffer, sample_type):
            try:
                self._owner.handle_sample_buffer(sample_buffer)
            except Exception as e:
                logger.error("frame delegate delivery failed: %s", e)
            return None

        def stream_didStopWithError_(self, stream, error):
            logger.error("sck stream stopped with error: %s", error)
            self._owner._running = False

    import objc

    return _OutputDelegate.alloc().initWithOwner_(owner)
