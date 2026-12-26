# V2.2.1 execution-gateway Task 12 — downstream execution gate (lease/epoch).
# Guards every queued or in-flight GUI/browser action with the commercial
# binding {session_id, epoch, lease_id, operation_id, step_id, expires_at}:
# checked at enqueue, dequeue, and immediately before the actual effect.
# Revocation bans the epoch FIRST (no new admits) and only then cancels the
# bound operations. Queue records are persisted (atomic tmp + fsync + rename)
# BEFORE the caller launches any worker, so a worker killed after enqueue
# cannot lose or silently drop the downstream action. Duplicate step IDs are
# idempotent and never repeated after revocation. Denial reasons are auditable.

from __future__ import annotations

import fcntl
import json
import logging
import os
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

GATE_STAGES = ("enqueue", "dequeue", "pre_effect")


# BindingDenied: binding rejected at a gate stage — `.reason` is the auditable
# denial code (binding_required / lease_expired / epoch_banned / lease_revoked /
# action_cancelled / action_not_queued).
class BindingDenied(Exception):
    def __init__(self, reason: str, message: str = ""):
        self.reason = reason
        super().__init__(message or f"binding denied: {reason}")


def _now() -> float:
    return time.time()


# Durable lease/epoch gate for downstream commercial actions.
class ExecutionGate:
    def __init__(
        self,
        path: Path,
        lock_timeout: float = 10.0,
        suspend_check: Callable[[], bool] | None = None,
    ):
        # suspend_check (issue #94): external human-override latch, composed
        # with lease/epoch checks — when it returns True the gate denies with
        # reason `human_override` BEFORE the binding verdict (fail-closed).
        self.suspend_check = suspend_check
        self.path = Path(path)
        self.lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        self.lock_timeout = lock_timeout
        self._proc_lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._state: dict[str, Any] = {
            "bindings": {},
            "queue": [],
            "fired_steps": [],
            "events": [],
            "banned_epochs": [],
            "revoked_leases": [],
        }
        self._load()

    # ── storage ──

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._state = {
                    "bindings": raw.get("bindings", {}),
                    "queue": raw.get("queue", []),
                    "fired_steps": raw.get("fired_steps", []),
                    "events": raw.get("events", []),
                    "banned_epochs": raw.get("banned_epochs", []),
                    "revoked_leases": raw.get("revoked_leases", []),
                }
        except (OSError, ValueError) as e:
            # fail visible: a corrupt gate store must not look like "no bindings"
            raise RuntimeError(f"execution gate store unreadable: {e}") from e

    def _persist(self, state: dict[str, Any] | None = None) -> None:
        if state is not None:
            self._state = state
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self._state, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)
        dir_fd = os.open(self.path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def _with_lock(self, fn):
        acquired = self._proc_lock.acquire(timeout=self.lock_timeout)
        if not acquired:
            raise RuntimeError(f"execution gate in-process lock busy after {self.lock_timeout}s")
        try:
            with open(self.lock_path, "w") as fh:
                import errno

                deadline = time.monotonic() + self.lock_timeout
                while True:
                    try:
                        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except OSError as e:
                        if e.errno not in (errno.EACCES, errno.EAGAIN):
                            raise
                        if time.monotonic() >= deadline:
                            raise RuntimeError(f"execution gate file lock busy after {self.lock_timeout}s") from e
                        time.sleep(0.01)
                try:
                    self._load()  # sibling-process writes visible before any decision
                    return fn()
                finally:
                    fcntl.flock(fh, fcntl.LOCK_UN)
        finally:
            self._proc_lock.release()

    # ── binding checks ──

    def bind(self, binding: dict[str, Any]) -> dict[str, Any]:
        def _apply():
            key = str(binding["lease_id"])
            self._state["bindings"][key] = dict(binding)
            self._event("binding", binding)
            self._persist()
            return dict(binding)

        return self._with_lock(_apply)

    def check(self, stage: str, binding: dict[str, Any]) -> dict[str, Any]:
        if stage not in GATE_STAGES:
            raise ValueError(f"unknown gate stage: {stage}")

        def _apply():
            verdict = self._verdict_locked(binding)
            if not verdict["allowed"]:
                self._event("denied", binding, reason=verdict["reason"], stage=stage)
                self._persist()
                raise BindingDenied(verdict["reason"], f"binding denied at {stage}: {verdict['reason']}")
            return verdict

        return self._with_lock(_apply)

    def _verdict_locked(self, binding: dict[str, Any]) -> dict[str, Any]:
        if self.suspend_check is not None:
            try:
                suspended = bool(self.suspend_check())
            except Exception as e:
                logger.error("suspend_check failed — treating as suspended (fail-closed): %s", e)
                suspended = True
            if suspended:
                return {"allowed": False, "reason": "human_override"}
        lease_id = str(binding.get("lease_id", ""))
        rec = self._state["bindings"].get(lease_id)
        if rec is None:
            return {"allowed": False, "reason": "binding_required"}
        expires_at = float(rec.get("expires_at", 0))
        if _now() >= expires_at:
            return {"allowed": False, "reason": "lease_expired"}
        epoch = int(rec.get("epoch", 0))
        if epoch in self._state.get("banned_epochs", []):
            return {"allowed": False, "reason": "epoch_banned"}
        if lease_id in self._state.get("revoked_leases", []):
            return {"allowed": False, "reason": "lease_revoked"}
        return {"allowed": True, "reason": ""}

    # ── durable downstream queue ──

    def enqueue(self, binding: dict[str, Any], action: dict[str, Any]) -> dict[str, Any]:
        def _apply():
            self._check_locked("enqueue", binding)
            rec = {
                "lease_id": binding["lease_id"],
                "operation_id": binding["operation_id"],
                "step_id": binding["step_id"],
                "epoch": binding["epoch"],
                "action": dict(action),
                "status": "queued",
                "queued_at": _now(),
            }
            self._state["queue"].append(rec)
            self._event("enqueued", binding)
            # persisted BEFORE returning: a worker killed after enqueue cannot
            # remove or lose the queued downstream action
            self._persist()
            logger.info(
                "gate enqueue lease=%s op=%s step=%s action=%s",
                binding["lease_id"],
                binding["operation_id"],
                binding["step_id"],
                action.get("kind", ""),
            )
            return {"queued": True, "step_id": binding["step_id"]}

        return self._with_lock(_apply)

    def dequeue(self, binding: dict[str, Any]) -> dict[str, Any]:
        def _apply():
            self._check_locked("dequeue", binding)
            step_id = str(binding["step_id"])
            for rec in self._state["queue"]:
                if str(rec.get("step_id")) == step_id:
                    if rec.get("status") == "cancelled":
                        self._event("denied", binding, reason="action_cancelled", stage="dequeue")
                        self._persist()
                        raise BindingDenied("action_cancelled", "queued action was cancelled")
                    rec["status"] = "dequeued"
                    rec["dequeued_at"] = _now()
                    self._event("dequeued", binding)
                    self._persist()
                    return dict(rec)
            raise BindingDenied("action_not_queued", f"no queued action for step {step_id}")

        return self._with_lock(_apply)

    def mark_step_fired(self, binding: dict[str, Any]) -> dict[str, Any]:
        def _apply():
            self._check_locked("pre_effect", binding)
            step_id = str(binding["step_id"])
            if step_id in self._state["fired_steps"]:
                self._event("duplicate_step", binding)
                self._persist()
                return {"fired": False, "duplicate": True}
            self._state["fired_steps"].append(step_id)
            self._event("step_fired", binding)
            self._persist()
            return {"fired": True, "duplicate": False}

        return self._with_lock(_apply)

    # ── revocation (ban first, then cancel) ──

    def revoke_epoch(self, epoch: int, actor: str = "") -> dict[str, Any]:
        def _apply():
            banned = self._state.setdefault("banned_epochs", [])
            if epoch not in banned:
                banned.append(epoch)
                self._event("epoch_banned", {"epoch": epoch}, actor=actor)
                self._persist()  # ban persisted BEFORE any cancellation
            cancelled = self._cancel_locked(epoch=epoch)
            self._ensure_cancel_event(epoch, None, None, cancelled)
            return {"epoch": epoch, "banned": True, "cancelled": cancelled}

        return self._with_lock(_apply)

    def revoke_lease(self, lease_id: str, actor: str = "") -> dict[str, Any]:
        def _apply():
            revoked = self._state.setdefault("revoked_leases", [])
            if lease_id not in revoked:
                revoked.append(lease_id)
                self._event("lease_revoked", {"lease_id": lease_id}, actor=actor)
                self._persist()  # revocation persisted BEFORE any cancellation
            cancelled = self._cancel_locked(lease_id=lease_id)
            self._ensure_cancel_event(None, lease_id, None, cancelled)
            return {"lease_id": lease_id, "revoked": True, "cancelled": cancelled}

        return self._with_lock(_apply)

    def cancel(self, epoch: int | None = None, lease_id: str | None = None, operation_id: str | None = None) -> int:
        def _apply():
            return self._cancel_locked(epoch=epoch, lease_id=lease_id, operation_id=operation_id)

        return self._with_lock(_apply)

    def _cancel_locked(
        self, epoch: int | None = None, lease_id: str | None = None, operation_id: str | None = None
    ) -> int:
        n = 0
        for rec in self._state["queue"]:
            if rec.get("status") not in ("queued", "dequeued"):
                continue
            if epoch is not None and int(rec.get("epoch", -1)) != int(epoch):
                continue
            if lease_id is not None and str(rec.get("lease_id")) != str(lease_id):
                continue
            if operation_id is not None and str(rec.get("operation_id")) != str(operation_id):
                continue
            rec["status"] = "cancelled"
            rec["cancelled_at"] = _now()
            n += 1
        if n:
            self._event(
                "operation_cancelled", {"epoch": epoch, "lease_id": lease_id, "operation_id": operation_id}, count=n
            )
            self._persist()
            logger.info(
                "gate cancelled queued actions count=%d epoch=%s lease=%s op=%s", n, epoch, lease_id, operation_id
            )
        return n

    def _ensure_cancel_event(self, epoch, lease_id, operation_id, n):
        # revocation always leaves an auditable cancellation record, even with
        # an empty queue — the ban persisted first, the cancel verdict follows
        events = self._state.setdefault("events", [])
        if not events or events[-1].get("kind") != "operation_cancelled":
            self._event(
                "operation_cancelled",
                {"epoch": epoch, "lease_id": lease_id, "operation_id": operation_id},
                count=n,
            )
            self._persist()

    # ── audit ──

    def audit(self) -> list[dict[str, Any]]:
        return list(self._state.get("events", []))

    def _event(self, kind: str, binding: dict[str, Any], **extra: Any) -> None:
        entry = {
            "kind": kind,
            "at": _now(),
            "lease_id": str(binding.get("lease_id", binding.get("lease_id", "") or "")),
            "operation_id": str(binding.get("operation_id", "")),
            "step_id": str(binding.get("step_id", "")),
        }
        entry.update(extra)
        self._state.setdefault("events", []).append(entry)

    def _check_locked(self, stage: str, binding: dict[str, Any]) -> None:
        verdict = self._verdict_locked(binding)
        if not verdict["allowed"]:
            self._event("denied", binding, reason=verdict["reason"], stage=stage)
            self._persist()
            raise BindingDenied(verdict["reason"], f"binding denied at {stage}: {verdict['reason']}")
