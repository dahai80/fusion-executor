# V2.2.1 execution-gateway Task 12 — executor recovery and downstream lease/epoch
# enforcement. Contract (docs/auto-business-v2.2/resource-ownership.md +
# execution-capability.md): GUI bindings {session_id, epoch, lease_id,
# operation_id, step_id, expires_at} are checked at enqueue, dequeue and
# immediately before the actual browser/input effect; revocation bans the epoch
# first and only then cancels; queued actions survive worker death; duplicate
# step IDs are idempotent and never repeated after revocation; denial reasons
# are auditable; ownership rollback (lease revocation) blocks queued GUI actions.

import json
import threading

import pytest

from fusion_executor.execution_gate import (
    BindingDenied,
    ExecutionGate,
)


def _binding(**over):
    base = {
        "session_id": "sess-1",
        "epoch": 4,
        "lease_id": "lease-1",
        "operation_id": "op-1",
        "step_id": "step-1",
        "expires_at": 4102444800.0,  # 2100-01-01, far future
    }
    base.update(over)
    return base


def _gate(tmp_path):
    return ExecutionGate(path=tmp_path / "gate.json")


class TestGateStages:
    def test_valid_binding_allowed_at_all_stages(self, tmp_path):
        gate = _gate(tmp_path)
        b = _binding()
        gate.bind(b)
        for stage in ("enqueue", "dequeue", "pre_effect"):
            verdict = gate.check(stage, b)
            assert verdict["allowed"] is True, verdict

    def test_lease_expiry_blocks_before_effect(self, tmp_path):
        gate = _gate(tmp_path)
        b = _binding(expires_at=1.0)  # long expired
        gate.bind(b)
        with pytest.raises(BindingDenied) as ei:
            gate.check("pre_effect", b)
        assert ei.value.reason == "lease_expired"
        for stage in ("enqueue", "dequeue"):
            with pytest.raises(BindingDenied):
                gate.check(stage, b)

    def test_epoch_revocation_bans_then_cancels(self, tmp_path):
        gate = _gate(tmp_path)
        gate.bind(_binding())
        order = []
        orig = gate._persist

        def _spy():
            if gate._state["events"]:
                order.append(gate._state["events"][-1]["kind"])
            return orig()

        gate._persist = _spy
        gate.revoke_epoch(4, actor="operator")
        assert order == ["epoch_banned", "operation_cancelled"], order
        with pytest.raises(BindingDenied) as ei:
            gate.check("pre_effect", _binding(step_id="step-2"))
        assert ei.value.reason == "epoch_banned"

    def test_ownership_rollback_blocks_queued_action(self, tmp_path):
        gate = _gate(tmp_path)
        gate.bind(_binding())
        gate.enqueue(_binding(step_id="s-q"), action={"kind": "click", "node": "n1"})
        gate.revoke_lease("lease-1", actor="operator")  # ownership rollback
        with pytest.raises(BindingDenied):
            gate.dequeue(_binding(step_id="s-q"))
        with pytest.raises(BindingDenied):
            gate.check("pre_effect", _binding(step_id="s-q"))

    def test_unknown_lease_fails_closed(self, tmp_path):
        gate = _gate(tmp_path)
        with pytest.raises(BindingDenied) as ei:
            gate.check("pre_effect", _binding(lease_id="never-bound"))
        assert ei.value.reason == "binding_required"

    def test_denial_reasons_auditable(self, tmp_path):
        gate = _gate(tmp_path)
        gate.bind(_binding(expires_at=1.0))
        with pytest.raises(BindingDenied):
            gate.check("enqueue", _binding(expires_at=1.0))
        audit = gate.audit()
        assert audit[-1]["reason"] == "lease_expired"
        assert audit[-1]["stage"] == "enqueue"
        assert audit[-1]["lease_id"] == "lease-1"


class TestStepIdempotency:
    def test_duplicate_step_id_is_idempotent(self, tmp_path):
        gate = _gate(tmp_path)
        b = _binding()
        gate.bind(b)
        first = gate.mark_step_fired(b)
        assert first["fired"] is True
        second = gate.mark_step_fired(_binding())
        assert second["fired"] is False  # already fired — never repeated
        assert second["duplicate"] is True

    def test_step_never_repeated_after_revocation(self, tmp_path):
        gate = _gate(tmp_path)
        gate.bind(_binding())
        gate.mark_step_fired(_binding())
        gate.revoke_epoch(4, actor="operator")
        with pytest.raises(BindingDenied):
            gate.mark_step_fired(_binding(step_id="step-2"))


class TestDurableQueue:
    def test_enqueue_persists_before_return(self, tmp_path):
        gate = _gate(tmp_path)
        gate.bind(_binding())
        rec = gate.enqueue(_binding(step_id="s-q"), action={"kind": "type_text", "text": "x"})
        assert rec["queued"] is True
        data = json.loads((tmp_path / "gate.json").read_text(encoding="utf-8"))
        queued = data["queue"]
        assert len(queued) == 1
        assert queued[0]["action"] == {"kind": "type_text", "text": "x"}

    def test_worker_death_keeps_queued_action(self, tmp_path):
        gate = _gate(tmp_path)
        gate.bind(_binding())
        gate.enqueue(_binding(step_id="s-q"), action={"kind": "click"})
        # worker dies before dequeuing: a fresh gate (process restart) still has it
        gate2 = ExecutionGate(path=tmp_path / "gate.json")
        rec = gate2.dequeue(_binding(step_id="s-q"))
        assert rec["action"] == {"kind": "click"}
        assert rec["status"] == "dequeued"

    def test_cancel_by_operation_lease_epoch(self, tmp_path):
        gate = _gate(tmp_path)
        gate.bind(_binding())
        gate.bind(_binding(operation_id="op-2", step_id="s2", lease_id="lease-2", epoch=5))
        gate.enqueue(_binding(step_id="s-a"), action={"kind": "click"})
        gate.enqueue(_binding(operation_id="op-2", step_id="s-b"), action={"kind": "click"})
        gate.enqueue(_binding(step_id="s-c", epoch=5, lease_id="lease-2"), action={"kind": "click"})
        n = gate.cancel(epoch=5)
        assert n == 1
        n = gate.cancel(lease_id="lease-1")
        assert n == 2
        n = gate.cancel(operation_id="op-x")
        assert n == 0

    def test_cancellation_tombstone_not_silent_removal(self, tmp_path):
        gate = _gate(tmp_path)
        gate.bind(_binding())
        gate.enqueue(_binding(step_id="s-q"), action={"kind": "click"})
        gate.cancel(operation_id="op-1")
        data = json.loads((tmp_path / "gate.json").read_text(encoding="utf-8"))
        assert data["queue"][0]["status"] == "cancelled"
        with pytest.raises(BindingDenied) as ei:
            gate.dequeue(_binding(step_id="s-q"))
        assert ei.value.reason == "action_cancelled"


class TestConcurrency:
    def test_concurrent_enqueue_serialized(self, tmp_path):
        gate = _gate(tmp_path)
        gate.bind(_binding())
        results = []

        def _worker(i):
            try:
                gate.enqueue(_binding(step_id=f"s-{i}"), action={"kind": "click", "i": i})
                results.append(i)
            except Exception:
                pass

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(5)
        assert len(results) == 8
        data = json.loads((tmp_path / "gate.json").read_text(encoding="utf-8"))
        assert len(data["queue"]) == 8
