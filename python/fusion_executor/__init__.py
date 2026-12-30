from __future__ import annotations

from .agent_loop import AgentLoop, AgentStep
from .artifact_bundle import ArtifactBundleBuilder, ArtifactBundleConfig, ArtifactError, image_tag_from_manifest
from .code_executor import CodeExecutionError, CodeSandboxProfile, SandboxedCodeExecutor
from .executor import FusionSandboxExecutor, Subscription
from .laya_tool_selector import DEFAULT_TOOL_WHITELIST, LayaToolSelector
from .models import (
    ActionCapability,
    Diagnostics,
    EditResult,
    ExecutionRequest,
    ExecutionResult,
    GlobEntry,
    GrepFileCount,
    GrepMatch,
    GrepOptions,
    GrepOutput,
    GuiCapabilities,
    GuiResult,
    MultiEditItem,
    RollbackPolicy,
    SandboxProfile,
    ShellInfo,
    ShellOutput,
    ShellStartResult,
    SnapshotInfo,
    TelemetrySample,
    ToolDecision,
)
from .task_service import RetryPolicy, TaskManager, TaskState, TaskStatus

__all__ = [
    "DEFAULT_TOOL_WHITELIST",
    "SYNTHETIC_EVENT_TAG",
    "ActionCapability",
    "AgentLoop",
    "AgentStep",
    "ArtifactBundleBuilder",
    "ArtifactBundleConfig",
    "ArtifactError",
    "CodeExecutionError",
    "CodeSandboxProfile",
    "Diagnostics",
    "EditResult",
    "ExecutionRequest",
    "ExecutionResult",
    "FusionSandboxExecutor",
    "GlobEntry",
    "GrepFileCount",
    "GrepMatch",
    "GrepOptions",
    "GrepOutput",
    "GuiCapabilities",
    "GuiResult",
    "LayaToolSelector",
    "MultiEditItem",
    "RetryPolicy",
    "RollbackPolicy",
    "SandboxProfile",
    "SandboxedCodeExecutor",
    "ShellInfo",
    "ShellOutput",
    "ShellStartResult",
    "SnapshotInfo",
    "Subscription",
    "TaskManager",
    "TaskState",
    "TaskStatus",
    "TelemetrySample",
    "ToolDecision",
    "image_tag_from_manifest",
]
# C-OPS-06: __version__ reads the build.rs-injected value (via fe-pyo3 version_info), no more hardcoded drift
# M-4: warn on import failure (Rule 12 fail-visible), never silently swallow ABI/link errors
try:
    from ._native import SYNTHETIC_EVENT_TAG as _SYNTHETIC_EVENT_TAG
    from ._native import version_info as _version_info

    __version__, _git_sha, _build_time = _version_info()
    __git_sha__ = _git_sha
    __build_time__ = _build_time
except Exception as _e:  # native extension not built/unavailable — fall back but warn, never silent
    import warnings

    warnings.warn(
        f"native extension load failed ({_e!r}); degraded functionality, __version__ falls back to 0.2.16",
        RuntimeWarning,
        stacklevel=2,
    )
    __version__ = "0.2.16"
    __git_sha__ = "unknown"
    __build_time__ = "0"
    _SYNTHETIC_EVENT_TAG = 0x465553494F4E3031

# Issue #104: magic stamped into CGEventField::eventSourceUserData on every executor-injected
# CGEvent — downstream listener taps (Swift/PyObjC) compare this verbatim to distinguish
# synthetic events from physical input. SSOT is FUSION_SYNTHETIC_EVENT_TAG in fe-gui.
SYNTHETIC_EVENT_TAG = _SYNTHETIC_EVENT_TAG
