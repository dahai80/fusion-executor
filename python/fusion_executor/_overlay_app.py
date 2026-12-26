# Overlay helper process entry point: `python -m fusion_executor._overlay_app`.
# macOS 26 hard-traps NSApplication UI off the process main thread
# (NSUpdateCycleInitialize called off the main thread), so the overlay
# windows live in this dedicated child whose MAIN thread runs the NSApp run
# loop; stdin is read on a daemon thread and forwarded to the run loop
# queue. Protocol: one JSON object per line. Parent -> child: commands
# {op, ...optional req_id}. Child -> parent: events
# {event: result|confirm|failure|ready, ...}. Run by overlay.OverlayManager;
# do not invoke manually.

from __future__ import annotations

import json
import queue
import sys
import threading


def dispatch_op(ui, op: str, cmd: dict):
    if op == "show_highlight":
        ui.showHighlight_(
            (cmd["id"], cmd["rect"], tuple(cmd.get("color", [0.35, 0.45, 1.0, 0.9])), cmd.get("ttl_ms", 3000))
        )
        return None
    if op == "show_confirm":
        ui.showConfirm_((cmd["id"], cmd["rect"], cmd["label"]))
        return None
    if op == "set_status":
        ui.setStatus_(cmd.get("text", ""))
        return None
    if op == "clear_all":
        ui.destroyAll()
        return None
    if op == "list_overlays":
        return ui.listOverlays()
    if op == "quit":
        ui.quit()
        return None
    raise ValueError(f"unknown overlay op: {op}")


def main() -> None:
    from fusion_executor._overlay_ui import build_overlay_ui

    out_lock = threading.Lock()

    def emit(obj: dict) -> None:
        with out_lock:
            sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
            sys.stdout.flush()

    ui = build_overlay_ui()
    work: queue.Queue = queue.Queue()
    ready = threading.Event()

    def run_op(op: str, cmd: dict):
        return dispatch_op(ui, op, cmd)

    def on_confirm(cid: str, confirmed: bool) -> None:
        emit({"event": "confirm", "id": cid, "confirmed": confirmed})

    def on_failure(msg: str) -> None:
        emit({"event": "failure", "message": msg})

    def reader() -> None:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                cmd = json.loads(line)
            except ValueError as e:
                emit({"event": "failure", "message": f"bad command json: {e}"})
                continue
            op = cmd.get("op", "")
            req_id = cmd.get("req_id")

            def wrapper(_ui, op=op, cmd=cmd, req_id=req_id):
                try:
                    result = run_op(op, cmd)
                    if req_id is not None:
                        emit({"event": "result", "req_id": req_id, "ok": True, "result": result})
                except Exception as e:
                    if req_id is not None:
                        emit({"event": "result", "req_id": req_id, "ok": False, "error": f"{type(e).__name__}: {e}"})
                    else:
                        emit({"event": "failure", "message": f"{type(e).__name__}: {e}"})

            work.put((wrapper, None, False))
        # stdin EOF — parent is gone: tear down
        work.put((lambda ui_: ui_.quit(), None, False))

    threading.Thread(target=reader, name="overlay-stdin", daemon=True).start()
    # macOS 26 hard-traps AppKit UI off the process main thread — the NSApp
    # run loop MUST run here, on main; this call blocks until quit.
    ui.startRunLoop_(
        {
            "work_queue": work,
            "ready": ready,
            "on_ready": lambda: emit({"event": "ready"}),
            "on_confirm": on_confirm,
            "on_failure": on_failure,
        }
    )


if __name__ == "__main__":
    main()
