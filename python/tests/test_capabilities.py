from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pydantic
import pytest

from fusion_executor import ActionCapability, FusionSandboxExecutor, GuiCapabilities

CONTRACT_KEYS = {
    "background_read",
    "background_write",
    "requires_focus",
    "guest_ax",
    "idempotency_support",
}

READ_OPS = ["screenshot", "inspect_tree", "display_info", "wait"]
# Issue #87: pid-target background write modes — click (AXPress), type_text (AX set_value),
# key_press (CGEventPostToPid) verified to reach a named non-frontmost app. Scroll was
# attempted and REFUTED (pid-targeted wheel events never scrolled the non-frontmost app),
# so it stays an input op.
BG_WRITE_OPS = ["click", "type_text", "key_press"]
INPUT_OPS = [
    "focus_app",
    "hold_key",
    "scroll",
    "drag",
    "double_click",
    "triple_click",
    "right_click",
    "hover",
    "window_close",
    "window_minimize",
    "window_zoom",
    "window_resize",
    "move_path",
]


def test_capabilities_repro_hasattr():
    # Issue #82 repro: hasattr(FusionSandboxExecutor, "capabilities") was False.
    assert hasattr(FusionSandboxExecutor, "capabilities")


def test_capabilities_shape_and_schema_version():
    caps = FusionSandboxExecutor().capabilities()
    assert isinstance(caps, GuiCapabilities)
    assert caps.schema_version == 2
    assert len(caps.actions) == 20
    for name, cap in caps.actions.items():
        assert name.islower() and " " not in name, name
        assert set(cap.model_dump().keys()) == CONTRACT_KEYS
        assert all(isinstance(v, bool) for v in cap.model_dump().values())


def test_capabilities_honesty_read_ops():
    caps = FusionSandboxExecutor().capabilities()
    for name in READ_OPS:
        cap = caps.actions[name]
        assert cap.background_read is True, name
        assert cap.background_write is False, name
        assert cap.requires_focus is False, name
        assert cap.guest_ax is False, name
        assert cap.idempotency_support is False, name


def test_capabilities_honesty_bg_write_ops():
    # Issue #87: the 3 pid-target write ops claim background_write + no focus requirement
    # (verified against a non-frontmost app on macOS 26.6.2).
    caps = FusionSandboxExecutor().capabilities()
    for name in BG_WRITE_OPS:
        cap = caps.actions[name]
        assert cap.background_read is False, name
        assert cap.background_write is True, name
        assert cap.requires_focus is False, name
        assert cap.guest_ax is False, name
        assert cap.idempotency_support is False, name


def test_capabilities_honesty_input_ops():
    # Honesty bar: no background-write claim without real-app evidence (issue #82).
    # Remaining input ops post CGEvent HID / change foreground, so requires_focus is true.
    caps = FusionSandboxExecutor().capabilities()
    for name in INPUT_OPS:
        cap = caps.actions[name]
        assert cap.background_read is False, name
        assert cap.background_write is False, name
        assert cap.requires_focus is True, name


def test_action_capability_model_strict():
    with pytest.raises(pydantic.ValidationError):
        ActionCapability.model_validate({"background_read": True, "nope": 1})
    with pytest.raises(pydantic.ValidationError):
        GuiCapabilities.model_validate({"schema_version": 1, "extra": True})


def test_gui_capabilities_model_roundtrip():
    caps = FusionSandboxExecutor().capabilities()
    raw = json.loads(caps.model_dump_json())
    assert GuiCapabilities.model_validate(raw) == caps


@pytest.fixture
def server():
    sock = os.path.expanduser("~/.fusion-executor/test-capabilities.sock")
    if os.path.exists(sock):
        os.unlink(sock)
    Path(sock).parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, FUSION_EXECUTOR_SOCK=sock)
    proc = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "from fusion_executor import FusionSandboxExecutor; FusionSandboxExecutor().serve()",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    deadline = time.time() + 10.0
    while time.time() < deadline:
        if os.path.exists(sock):
            break
        time.sleep(0.1)
    else:
        proc.kill()
        pytest.fail("serve() socket never appeared")
    try:
        yield sock
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        if os.path.exists(sock):
            os.unlink(sock)


def _rpc(path: str, req: dict) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(15.0)
        s.connect(path)
        s.sendall((json.dumps(req) + "\n").encode("utf-8"))
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
    return json.loads(buf.decode("utf-8").strip())


def test_capabilities_over_uds(server: str):
    resp = _rpc(
        server,
        {"jsonrpc": "2.0", "id": 7, "method": "executor.capabilities", "params": {}},
    )
    assert resp["jsonrpc"] == "2.0"
    assert resp["id"] == 7
    assert "error" not in resp, resp.get("error")
    r = resp["result"]
    assert r["schema_version"] == 2
    assert len(r["actions"]) == 20
    assert set(r["actions"]["screenshot"].keys()) == CONTRACT_KEYS
    # Issue #87: click carries the verified pid-target background mode.
    assert r["actions"]["click"]["background_write"] is True
    assert r["actions"]["click"]["requires_focus"] is False
    assert r["actions"]["screenshot"]["background_read"] is True
