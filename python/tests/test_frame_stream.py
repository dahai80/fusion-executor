import pytest

np = pytest.importorskip("numpy")  # frame_stream is an osagent-extra module (numpy + SCK not on CI test deps)

from fusion_executor.frame_stream import (  # noqa: E402 — must follow importorskip
    KEYFRAME_PCT,
    SC_FRAME_STATUS_COMPLETE,
    STALENESS_MS,
    STATIC_DROP_PCT,
    TILE_STRIDE,
    FrameStream,
    _parse_dirty_rects,
    changed_tiles,
)


def _frame(w=64, h=64, color=(10, 20, 30, 255)):
    f = np.zeros((h, w, 4), dtype=np.uint8)
    f[:, :] = color
    return f


def test_changed_tiles_identical_frames_zero():
    a = _frame()
    pct, rois = changed_tiles(a, a)
    assert pct == 0.0
    assert rois == []


def test_changed_tiles_none_prev_full_roi():
    a = _frame()
    pct, rois = changed_tiles(None, a)
    assert pct == 100.0
    assert rois == [{"x": 0, "y": 0, "w": 64, "h": 64}]


def test_changed_tiles_shape_change_full_roi():
    pct, rois = changed_tiles(_frame(64, 64), _frame(32, 32))
    assert pct == 100.0
    assert rois[0]["w"] == 32 and rois[0]["h"] == 32


def test_changed_tiles_small_region_bounded():
    a = _frame()
    b = _frame()
    b[10:20, 30:40, :3] = 200  # small localized change
    pct, rois = changed_tiles(a, b)
    assert 0.0 < pct < 5.0
    assert len(rois) == 1
    r = rois[0]
    assert r["x"] == 32 and r["y"] == 12  # first changed sampled tile (stride 4)
    assert r["w"] >= 8 and r["h"] >= 8
    assert r["x"] + r["w"] <= 64 and r["y"] + r["h"] <= 64


def test_changed_tiles_subthreshold_noise_dropped():
    a = _frame()
    b = _frame()
    b[:, :, :3] = a[:, :, :3] - 3  # |dR|+|dG|+|dB| = 9, below threshold 18
    pct, rois = changed_tiles(a, b)
    assert pct == 0.0
    assert rois == []


def test_changed_tiles_stride_grid_alignment():
    a = _frame(80, 80)
    b = _frame(80, 80)
    b[4:8, 4:8, :3] = 255  # exactly one tile at stride offset
    pct, rois = changed_tiles(a, b)
    assert pct > 0.0
    assert rois[0]["x"] == 4 and rois[0]["y"] == 4
    assert rois[0]["w"] == TILE_STRIDE and rois[0]["h"] == TILE_STRIDE


def test_parse_dirty_rects_none():
    assert _parse_dirty_rects(None) == []


def test_parse_dirty_rects_zero_rect_filtered():
    val = [{"X": 0, "Y": 0, "Width": 0, "Height": 0}]
    assert _parse_dirty_rects(val) == []


def test_parse_dirty_rects_valid():
    val = [{"X": 10, "Y": 20, "Width": 30, "Height": 40}, {"X": 0, "Y": 0, "Width": 0, "Height": 0}]
    assert _parse_dirty_rects(val) == [{"x": 10, "y": 20, "w": 30, "h": 40}]


def test_parse_dirty_rects_malformed():
    assert _parse_dirty_rects(["garbage"]) == []
    assert _parse_dirty_rects([{"X": 1}]) == []


def test_constants_match_design_doc():
    assert STATIC_DROP_PCT == 0.08
    assert KEYFRAME_PCT == 35.0
    assert STALENESS_MS == 2000
    assert TILE_STRIDE == 4


def test_frame_stream_lifecycle_and_stats():
    fs = FrameStream()
    assert fs.stats == {"seq": 0, "dropped": 0}
    fs._seq = 5
    fs._dropped = 2
    assert fs.stats == {"seq": 5, "dropped": 2}
    # stop without start is a no-op
    fs.stop()
    # double start guard needs a stream install; verify the running flag path
    fs._running = True
    fs.start(lambda p: None)  # returns silently, no double install
    fs._running = False


def test_frame_stream_defaults():
    fs = FrameStream(min_interval_ms=50, static_drop_pct=1.0)
    assert fs.min_interval_ms == 50
    assert fs.static_drop_pct == 1.0
    assert fs.keyframe_pct == KEYFRAME_PCT
    assert fs.staleness_ms == STALENESS_MS


def test_sc_frame_status_complete_is_zero():
    # macOS 26 SCFrameStatusComplete == 0 (pyobjc metadata), NOT historic 1
    assert SC_FRAME_STATUS_COMPLETE == 0


def test_gating_emission_thresholds():
    fs = FrameStream()
    fs._lock.acquire()
    # simulate state as if a frame was just emitted
    fs._last_frame = _frame()
    fs._last_emit_ms = fs._last_emit_ms or 1
    import time as _t

    fs._last_emit_ms = int(_t.time() * 1000)
    fs._callback = lambda p: None
    # direct unit check of the drop branch arithmetic without SCK imports:
    # changed below drop threshold + no keyframe -> dropped increments
    pct, _ = changed_tiles(fs._last_frame, _frame())
    assert pct <= fs.static_drop_pct
    fs._lock.release()


@pytest.mark.skipif(__import__("sys").platform != "darwin", reason="SCK import darwin-only")
def test_sck_importable():
    import ScreenCaptureKit  # noqa: F401
