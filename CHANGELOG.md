---
doc_id: fusion-executor/changelog
product: fusion-executor
class: platform
entry: service
doc_type: changelog
title: {zh: "fusion-executor 变更日志", en: "fusion-executor Changelog"}
audience: engineer
status: draft
version: 0.2.41
updated: 2026-12-29
owner: "@dahai"
source_of_truth:
  - CHANGELOG.md
  - pyproject.toml
---

# Changelog

All notable changes to fusion-executor are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/), semver versioning.

## [Unreleased]

## [0.2.41] — 2026-12

### Added
- Extendable GUI bundle allowlist (issue #102, requested by fusion-osagent): `FusionSandboxExecutor(extra_allowed_bundle_ids=["com.apple.systempreferences"])` appends caller-specified bundles to the RUN-12 default safe set (Terminal/TextEdit/finder) instead of the all-or-nothing `disable_bundle_allowlist=True` — downstream agents can admit one more first-party app while keeping the restricted default. Plumbing: `GuiConfig::with_extra_bundle_ids` (fe-gui — default set + extras, deduped, order preserved, empty strings skipped, never becomes unrestricted `None`) → `PyExecutor::new` `extra_allowed_bundle_ids` param (ignored when `disable_bundle_allowlist=True` — unrestricted wins) → Python kwarg + audit log line. Live-verified on macOS 26.6.2 (System Settings frontmost): `hover` with default config rejected (`bundle-not-allowed: com.apple.systempreferences`); with extras → `ok=true`. +1 Rust +1 Python test. 541 Rust + 418 Python green.

## [0.2.40] — 2026-12

### Fixed
- HID click-at-point fallback for AX elements without `kAXPressAction` (issue #100, reported by fusion-osagent): `Click` on elements lacking a press action (Finder file/list rows, sidebar items, desktop icons, many table rows) previously failed with `click-target-no-press-action`. `click()` (fe-gui) now falls back to a HID click at the element's center (`AXPosition` + `AXSize/2`) via a new `hid_click_at` helper — MouseMoved + LeftMouseDown + LeftMouseUp posted at the HID tap, the same CGEvent pattern as `right_click`/`hover`. Elements without `AXPosition` still fail closed with an actionable error. Foreground-only by design: HID clicks hit whatever is under the point, so the background pid-target path (issue #87) keeps AXPress-only semantics; the C-13 focused-app guard runs before the fallback exactly as before. No capability flips (`GUI_CAPABILITY_SCHEMA_VERSION` stays 2); `click` remains `requires_focus=true`. Live-verified on macOS 26.6.2: Finder desktop icon (AXImage, actions `[AXOpen, AXShowMenu]`, no AXPress) clicked via `ax_position` — `ok=true`, Finder selection changed Output → 图片 (pre-fix: `ok=false`, `click-target-no-press-action`). +1 trusted-independent unit test (`hid_click_at` helper). 540 Rust + 417 Python green.

## [0.2.39] — 2026-12

### Added
- ScreenCaptureKit continuous frame stream with two-level change gating (issue #93, Phase 1 of the osagent continuous perception plane): `FrameStream` (`python/fusion_executor/frame_stream.py`, pure-Python orchestration, Executor stays stateless M-ARCH-1) — SCShareableContent display filter with own-pid windows excluded (zero self-capture; the #95 overlay plane additionally excluded at the WindowServer level via `NSWindowSharingNone`), `SCStreamConfiguration` at 1x logical points (capture coords == VLM grounding coords == CGEvent click coords == overlay coords), BGRA flat payload, `min_interval_ms` frame interval, `start(callback)`/`stop()` lifecycle (no capture when no subscriber). Two-level gating per the design doc: level 1 — SCK dirty-rects skip frames the compositor says are unchanged; level 2 — 4x-stride NumPy tile diff drops cursor-blink noise; drop < 0.08% changed area, dirty-ROI incremental emission 0.08-35%, full keyframe > 35% or 2000ms staleness or frontmost-app switch. Subscriber payload `{frame_bgra, width, height, dirty_rois, seq, ts_ms, keyframe, changed_pct}`. macOS 26 quirks live-verified (26.6.2): sample delivery REQUIRES an explicit dispatch queue registered via `addStreamOutput_type_sampleHandlerQueue_error_` (delegate-only init starts without error but never fires callbacks — 46 frames with queue vs 0 without, same session); frame metadata lives in the sample attachments array (`CMSampleBufferGetSampleAttachmentsArray`, `CMGetAttachment` with `SCStreamFrameInfo*` keys returns None on macOS 26); `SCFrameStatusComplete == 0` on macOS 26 (pyobjc metadata: Idle=1 Blank=2 Suspended=3 Started=4 Stopped=5); default pixel format is 420v planar so `setPixelFormat_(BGRA)` must be set explicitly; pyobjc exposes SCShareableContent getters only as completion-handler class methods; no CoreVideo pyobjc wheel — CVPixelBuffer read via ctypes (unbridged ref arrives as `PyObjCPointer`). Screen Recording TCC fail-closed with actionable System Settings guidance. Live evidence: 7s session with app switches — 33 frames emitted / 23 dropped, SCK dirty-rect ROIs as precise per-region boxes, first frame full-screen keyframe, static periods fully dropped. +16 tests (`importorskip` numpy — hermetic CI). New `osagent` optional extra (`numpy>=2.0`, `pyobjc-framework-ScreenCaptureKit>=12.0`). No Rust changes. 539 Rust + 406 Python green.

## [0.2.38] — 2026-12

### Added
- Non-focus-stealing transparent overlay plane (issue #95, Phase 1 of the osagent non-blocking feedback plane): `OverlayManager` (`python/fusion_executor/overlay.py`) + helper subprocess `python -m fusion_executor._overlay_app` + `_overlay_ui.py` — highlight boxes, confirm dialogs, and a status bubble that never steal focus and are invisible to screen capture. Helper-subprocess architecture because macOS 26 hard-traps NSApplication UI off the process main thread (`NSUpdateCycleInitialize() is called off the main thread` — crash-report verified); the AppKit run loop runs on the child's MAIN thread, manager communicates JSON lines over stdin/stdout (req_id-matched responses, streamed confirm events, EOF rejects pending waiters, crash-isolated at the process boundary). Windows: borderless `NSStatusWindowLevel` (25/26), can-join-all-spaces + full-screen-auxiliary, never-activate (Accessory policy), `ignoresMouseEvents` except confirm buttons, `sharingType = NSWindowSharingNone` (`kCGWindowSharingState = 0`, capture-excluded — pairs with the #93 zero-self-capture filter), flipped content views matching capture + CGEvent logical-point coordinates, TTL sweep. API: `show_highlight(rect, color, ttl_ms)`, `show_confirm(rect, label)`, `set_status(text)`, `clear_all()` (synchronous HARD_ABORT destroy, composes with the #94 SUSPENDED latch), `stop()`. Live evidence (macOS 26.6.2): highlight + confirm + status bubble on-screen with CGWindowList bounds matching input top-left coords, frontmost app unchanged, `clear_all()` synchronous, clean stop. Synthetic cross-process clicks do not reach the status-level window in this environment (same event sanitization as the #94 keyboard posts); physical clicks route via standard AppKit machinery — confirm wiring unit-tested through dispatch + transport layers. +11 tests. No Rust changes. 539 Rust + 406 Python green.

## [0.2.37] — 2026-12

### Added
- Human-first HID override watcher (issue #94, Phase 1 of the osagent full-duplex human-first abort plane): `HidOverrideWatcher` (`python/fusion_executor/hid_override.py`, pure-Python orchestration, Executor stays stateless M-ARCH-1) — listen-only `CGEventTap` (ctypes backend, dedicated `CFRunLoop` thread; pyobjc cannot dispatch `CGEventTap` callbacks — verified silent no-callback live) latches LOCAL SUSPENDED synchronously in the event callback (no IPC in the abort path) on physical mouse displacement > 30px (windowed accumulator, 750ms idle reset) or double-Esc within 500ms; explicit `resume()` only, never auto-resume; `on_trigger(reason, ts_ms)` notification fires after the latch. Own-event attribution via `kCGEventSourceUnixProcessID == os.getpid()` — self-injected events never trigger. TCC fail-closed: tap creation failure raises `HidOverrideError` with actionable Input Monitoring + Accessibility guidance, `start()` never half-installs. `ExecutionGate` (issue #91) composes via new optional `suspend_check` callable checked in `_verdict_locked` before the lease/epoch verdict (denial reason `human_override`; a raising `suspend_check` treated as suspended — fail-closed). Live evidence (macOS 26.6.2): session-level tap installs + clean stop, cross-process posted mouse movement latched `mouse_displacement` at the 36px accumulation point, 500px self-post did not trigger. Note: synthetic cross-process keyboard posts do not traverse the tap on macOS 26 (surface as `kCGEventNull`) — Esc handling unit-tested over the same event pipeline; physical keyboard reaches the tap via the standard hardware path. +15 tests (synthetic event injection, no TCC needed on CI). No Rust changes. 539 Rust + 383 Python green.

## [0.2.36] — 2026-12

### Added
- Execution gate adoption (issue #91, from fusion-console auto-business execution-gateway Task 12): `ExecutionGate` (`python/fusion_executor/execution_gate.py`, pure-Python library, Executor stays stateless M-ARCH-1) — durable lease/epoch enforcement for downstream GUI/browser actions. Binding `{session_id, epoch, lease_id, operation_id, step_id, expires_at}` checked at enqueue / dequeue / pre_effect; revocation bans epoch first then cancels (audit event order asserted); queue persisted (atomic tmp + fsync + rename + dir fsync) before worker launch — worker death cannot lose a queued action, cancellation = tombstone never silent removal; duplicate step IDs idempotent, never repeated after revocation; unknown/expired/banned fail closed with auditable denial reasons; flock + in-process lock bounded timeout, sibling-process reload before decisions. Adopted with gate-compliance fixes (ruff UP006/UP045/SIM115, dead `DuplicateStep` removed, docstrings → comments). No `execute`/`gui_action` wiring yet — effect call sites bind at adoption time in the consumer flow (caller contract owned by fusion-console Task 12 acceptance). +13 tests. 539 Rust + 375 Python green.

## [0.2.35] — 2026-12

### Fixed
- Background target bundle resolution fallback (issue #89, follow-up to #87 / #84, unblocks fusion-osagent E3 catch-up): `background_target_bundle()` fell back to `NSRunningApplication.runningApplicationWithProcessIdentifier(pid).bundleIdentifier` (non-AX, LaunchServices) when the app-scoped `AXBundleIdentifier` read fails — the same isolation table #84 saw on the focused path (observed `kAXErrorAttributeUnsupported` on macOS 26.5 for valid pids), which had made every pid-targeted background write reject fail-closed (`background-target-unresolved`) with the allowlist enabled. Both paths failing still Err — C-13 stays fail-closed (dead pid rejects, error names both failed paths). Live-verified macOS 26.6.2 (Finder frontmost): pid-targeted `type_text` on non-frontmost TextEdit → `ok=true` with allowlist on, read-back `FE89MARKER`, frontmost unchanged. +2 Rust tests. 539 Rust + 366 Python green. Capability matrix unchanged (schema 2).

## [0.2.34] — 2026-12

### Added
- Background write mode for the GUI capability matrix (issue #87, unblocks fusion-osagent background mode / blocker E3): write-class `GuiAction`s `click`, `type_text` and `key_press` accept an optional `target_pid` and deliver the operation directly to that process — AXPress for click, AX `set_value` for type_text (M-SEC-04 secure-field gate kept), `CGEventPostToPid` for key_press — without moving the host pointer, changing the foreground app, or stealing keyboard focus. The C-13 bundle allowlist applies to the TARGET app's bundle (resolved via `AXUIElement::application(pid)` + `AXBundleIdentifier`); an unresolvable target pid is rejected fail-closed (`background-target-unresolved`). Omitting `target_pid` keeps the unchanged foreground path. `capabilities()` protocol `schema_version` 1 → 2: the three verified actions flip to `background_write=true` + `requires_focus=false`; all others keep the evidence-first false. **Scroll was attempted and refuted live** — pid-targeted wheel events never scrolled a non-frontmost app's overflow doc (TextEdit, dy=15/30/-30, visible range unchanged), so scroll keeps `background_write=false` and gains no `target_pid` field. Live evidence on macOS 26.6.2 with Finder frontmost throughout: AXPress closed the background TextEdit window (documents 1→0, autosave wrote the file), `set_value` replaced its text (readback `MARKER87`), a posted `Delete` chord edited it (`MARKER87` → `MARKER8`); frontmost app unchanged at every step. core-graphics gains the `elcapitan` feature (safe `post_to_pid` wrapper, 0 new unsafe). +4 Rust +4 Python tests. 537 Rust + 366 Python green.

## [0.2.33] — 2026-12

### Fixed
- Test-only: `gui_action_batch_sequential_collects` trusted-branch assertion made machine-independent (PR #86, follow-up to #85 / issue #84 — fixes the main-CI failure on the v0.2.32 release commit, run 51538426531). On a trusted AX machine the untargeted Click in the batch errors only when the focused app passes the C-13 allowlist; a C-13-denied app returns `Ok(ok:false)` instead. The test now asserts the machine-independent contract — the click never reports `ok:true`; `Err` or `Ok(ok:false)` both valid. No product-code changes; 534 Rust + 358 Python green.

## [0.2.32] — 2026-12

### Fixed
- fe-gui focused-app resolution on macOS 26.x (issue #84, blocks fusion-osagent live GUI AX acceptance — tracked from osagent PR #22): the systemwide `AXUIElementCopyAttributeValue(kAXFocusedApplicationAttribute)` read returns `kAXErrorCannotComplete` (-25204) persistently on fully trusted AX sessions (reproduced on 26.6.2, survives reboot; only that attribute is broken — systemwide `AXRole`, app-scoped reads, `NSWorkspace` all work), so every input-synthesis C-13 check and `inspect_tree` failed with `failed to get focused app` / empty-bundle `bundle-not-allowed`. Fix per the issue's suggested approach — treat the error as "fall back", not "reject": `focused_app()` keeps the primary systemwide read, and on error resolves the frontmost app via `NSWorkspace.sharedWorkspace().frontmostApplication` (bundle id + pid) + `AXUIElementCreateApplication(pid)`; `focused_app_bundle()` also falls back to the NSWorkspace bundle id when the app-scoped `AXBundleIdentifier` read fails. Both paths failing still returns Err — C-13 stays fail-closed. New deps `objc2` + `objc2-app-kit` (workspace deps, previously unused; NSWorkspace/NSRunningApplication features — safe generated bindings, 0 new unsafe). Live-verified on macOS 26.6.2: `-25204` reproduced, then `inspect_tree` ok=true with tree, `scroll` passes C-13, `key_press` reaches key validation past C-13. Also fixed a latent trusted-host flake in `gui_action_batch_sequential_collects` (PR #86: on a trusted machine an untargeted Click errors the batch only when the focused app passes the C-13 allowlist — a denied app returns Ok(ok:false) instead; the test now asserts the machine-independent contract: never ok:true, Err or C-13 denial both valid). +2 Rust tests (frontmost_via_workspace needs no TCC; focused_app_bundle primary-or-fallback chain). 534 Rust + 358 Python green.

## [0.2.31] — 2026-12

### Added
- Read-only GUI capability matrix query (issue #82, consumer: fusion-osagent computer-use runtime Task 8 — capability-honest host background execution): `executor.capabilities` UDS method + `FusionSandboxExecutor.capabilities()` returning `{schema_version: 1, actions: {name: ActionCapability}}` with explicit per-operation metadata (`background_read` / `background_write` / `requires_focus` / `guest_ax` / `idempotency_support`) instead of one optimistic global flag. fe-gui source of truth: `ActionCapability` struct + `GuiAction::capability()` as an exhaustive `match self` (adding a variant without classifying it is a compile error) + `gui_capability_matrix()` over all 20 variants + `GUI_CAPABILITY_SCHEMA_VERSION = 1`; fe-core `Executor::gui_capabilities()`; fe-ipc dispatch arm; fe-pyo3 `PyExecutor::capabilities()`. Honesty-first per the issue's bars: `background_write=false` and `idempotency_support=false` for every action until real-app evidence exists that a named non-frontmost window receives the operation without moving the host pointer / changing the foreground app / stealing keyboard focus, and until duplicate-request semantics across transport loss are defined; read ops (`screenshot`/`inspect_tree`/`display_info`/`wait`) report `background_read=true` + `requires_focus=false`; all 16 input/foreground ops report `requires_focus=true` (CGEvent HID posting / foreground-changing); `guest_ax=false` everywhere (AX/TCC is process-level). Connection-level UDS auth (M-SEC-01) already covers the read-only query. +3 Rust tests (20/20 matrix coverage with serde kind-tag parity, honesty classification, serde round-trip) + 7 Python tests (`hasattr` repro from the issue, shape, honesty bars, `_STRICT` model, UDS roundtrip through a real `serve()` socket).

### Fixed
- fe-security test-env alignment (test-only): `guard()` helper now trusts the directory `node` actually resolves to on PATH — dev machines with IDE-bundled interpreters early on PATH (observed: DevEco-Studio ships `node` at `/Applications/DevEco-Studio.app/Contents/tools/node/bin`) fail resolved-path validation, breaking 4 node-related tests (`allows_node_e_inline`, `d3_1_inline_interpreter_*`, `d311_blocks_inline_exec_payload_variants`). Tests exercise `validate()` logic only, never execute the binary; no-op on CI where `node` resolves inside baseline-trusted dirs.

## [0.2.30] — 2026-11

### Added
- Delivery-artifact builder for the software-factory pipeline (issue #80, consumer: cowork delivery node → fusion-site delivery card fusion-site#198): `ArtifactBundleBuilder` + `ArtifactBundleConfig` (`python/fusion_executor/artifact_bundle.py`, pure-Python orchestration layer — Executor stays stateless M-ARCH-1). `docker build` + optional `docker push` to a configured registry; artifact manifest (`artifact-manifest.json`, atomic write) records `image.tag` + `image.digest` registry-verified via the distribution v2 API (`docker inspect .RepoDigests` first, HTTP probe fallback; OCI index Accept support for docker 29 — observed `MANIFEST_UNKNOWN: accept header does not support OCI indexes` live, fixed). sha256 fingerprints of bundled `install_sh` (chmod +x) / `readme` / `deployment_manifest`; optional `openssl dgst -sha256` signature block self-verified with the derived pubkey before shipping (fail loud); `manifest_sha256`. Image tag byte-identical between artifact record and downstream render (plan ruling A2); negative path machine-checkable — no pushed image = no `image` key at all (`image_tag_from_manifest()` returns `None`). Registry `host:port` colon parsing handled (`rfind(':') > rfind('/')`); missing binary on PATH → visible `ArtifactError`. Library API only, no new port/daemon. +12 tests (11 unit w/ fake docker+curl + 1 live registry:2 E2E gated on docker daemon: build FROM scratch fixture → push → tag resolves 200 → negative bundle-only run).

## [0.2.29] — 2026-11

### Changed
- English-only source batch 2 (issue #78, monorepo-wide batch tracked in fusion#9): 5778 unmarked CJK lines across 37 source files translated to English — comments, doc comments/docstrings, log/error/panic messages, thiserror strings, `security_reason` literals, CLI help text. Covers all 12 Rust crates + build.rs files + bench, the full Python package, and test assertion messages synced in lockstep with the translated package/Rust strings (including the cross-layer fe-tools error wordings). Behavior byte-identical: blocklist regexes, seatbelt profile syntax, git arg arrays, wire/JSON keys, glob patterns all untouched (verified by token-stream diff + full test suites). Per the issue's marker policy, 15 lines keep Chinese with an `# i18n: user-facing` marker: 34 FORBIDDEN_ZH detection patterns in `ci/validate_docs.py` (matched against Chinese docs by design), 2 laya regex patterns containing a functional fullwidth colon, 7 fe-sandbox + 1 fe-shell multibyte UTF-8 fixtures. Gates: residual unmarked CJK = 0 (marker-aware scan); cargo fmt/clippy clean; cargo test workspace green; pytest 332 passed / 10 skipped (all environmental); ruff + docs validator clean.

## [0.2.28] — 2026-11

### Added
- Sandboxed code-mode execution backend implementing the harness `CodeExecutor` protocol (issue #75, protocol locked in fusion-harness#50): `SandboxedCodeExecutor` + `CodeSandboxProfile` (`python/fusion_executor/code_executor.py`). Model-written Python runs in a child process spawned through `FusionSandboxExecutor.run` — security guard, seatbelt (network deny by default), rlimits, RSS watchdog, and timeout all apply to the whole script run. Stub-call bridge: `namespace` maps stub names to real tool callables; the child rounds stub calls through an atomic-rename JSON file bridge and the parent services them against the real callables. Rollback on failure: pre-exec git snapshot (fe-core `auto_rollback` + manual fallback) **plus `git clean -fd` sweep** — `reset --hard` alone leaves untracked files a hallucinated script created (workspace documented as a dedicated scratch checkout). Error traceback payload: `CodeExecutionError` carries the child's full traceback in `str(exc)` so the harness error loop feeds `CodeExecutionError: <traceback>` back as the next model message. Weak-model blast radius: hallucinated code is caught by sandbox + rollback, never escapes (network deny verified live). Live E2E against the real `fusion_harness.code_mode.CodeModeTurn`: happy path, error-loop payload contract, outer-loop self-repair, rollback sweep, seatbelt network deny. +15 Python tests (CI stays hermetic with in-process fakes per the issue).

## [0.2.27] — 2026-11

### Changed
- CI retrofit per the fusion#2 efficiency checklist (issue #73): `concurrency` group by ref + `cancel-in-progress: true` on both `ci.yml` and `docs.yml` (rapid push/PR-update no longer queues stale macos runs — macos-latest capacity was the observed bottleneck); `paths-ignore: ["**.md"]` on ci.yml push+PR (docs-only commits skip test jobs); `cache: pip` added to the python job's setup-python (keyed on `pyproject.toml`) on top of the existing rust-cache. Assessed and deliberately not implemented (rationale in PR #74): test sharding via matrix (release build dominates each shard, net runner-minutes would rise) and a tiered fast-PR + nightly gate (single full per-PR gate already runs ~8 min uncontended; per-PR CI stays authoritative). Timing: python job 5:20-6:00 → 3:58; rust 6:00-10:51 → 5:29 (PR run 43793707039). Workflows-only diff, no product code.

## [0.2.26] — 2026-11

### Added
- Demo session touch injection (issue #69, iOS acceptance item resolved): `inject_touch(session_id, x, y, action="tap"|"swipe", x2, y2, duration_ms)` — iOS goes through idb (the XCTest-based UI automation stack), Android via `adb shell input tap/swipe`. Executor owns the idb companion lifecycle (`_ensure_companion`/`_stop_companion`): spawns `idb_companion --udid <udid> --only simulator`, parses the grpc port from its log, `idb connect`s the CLI, tears the companion down in `end_session`. Without owned-companion lifecycle the idb CLI either reuses a stale companion with an invalidated HID connection (`dtuhidd connection invalidated`) or fails with "Failed to connect to companion" — both observed and fixed. Live E2E verified on a booted iPhone simulator: tap round-trip ~327ms steady state (first tap ~5.3s HID handshake), swipe verified. Not the <30ms fe-gui native target — this is the demo-session remote-injection path via XCTest.
- Missing-tool failures stay visible: idb CLI / idb_companion absent → explicit `DemoSessionError` with install commands, never a silent skip.
- Dependencies are external tools, not package deps: `brew install facebook/fb/idb-companion` + `pip install fb-idb` (iOS touch only).

### Fixed
- Companion log handle now opened in a context manager (fd leak on early-exit path).

## [0.2.25] — 2026-11

### Added
- Demo session screen streaming (issue #69, partial): `open_stream(session_id)` — iOS kind serves an MJPEG stream over HTTP (stdlib `ThreadingHTTPServer`, `simctl io screenshot` snapshot loop to a temp file, bind-wait before URL issuance, idempotent re-open returns same URL); web kind verifies and returns the demo-app-provided stream page URL (`stream_path` config opt-in, e.g. noVNC `vnc.html`). Explicitly NOT the ~120ms WebRTC acceptance target: iOS touch injection has no public simctl API (needs XCTest stack) and MJPEG latency is ~0.5-1s — blocked upstream, documented in issue #69.
- Android demo session kind (issue #69, code path): `kind="android"` in `DemoSessionConfig` — Linux demo host + `/dev/kvm` pre-flight (visible `DemoSessionError` on non-Linux, never silent), docker `--privileged` emulator container (configurable `android_image`), `adb connect` + boot-completed poll (600s) + optional APK install + launch via monkey; capacity knob `max_android`; teardown = `docker rm -f` (data burned). Live verification blocked on a Linux+KVM host — code path + unit/preflight tests only.
- Per-session LLM metering readback (issue #69, verified): `session_cost(session_id)` — reads the session's own fk- key from state (workspace now `0o700`; key stored at rest) and queries gateway `GET /v1/cost` (own-key scope, gateway-owned metering). Live E2E verified end-to-end: demo session → scenario injection → in-container curl through gateway (stream mode) → `POST /api/v1/keys` fk- key → `/v1/cost` shows `by_key` entry + `total_tokens` > 0 → key revoked. NOTE gateway gap found during verification: non-stream `/v1/chat/completions` does not record cost (stream does) — upstream issue dahai80/fusion-gateway#639.
- `llm_api_key` now persisted in session state (0o700 workspace) so metering readback survives across processes.

### Fixed
- iOS live test in CI: headless GitHub runners boot simulators but app launch hangs (no GUI session) — test gated off CI via `GITHUB_ACTIONS`; simulator device discovery tolerant of slow cold-start simctl (120s + skip on failure); UDS shell-output roundtrip poll replaces fixed sleep (load-flake root cause).

## [0.2.24] — 2026-11

### Added
- Session-scoped demo host orchestration (issue #68): `DemoSessionManager` + `DemoSessionConfig` (`python/fusion_executor/demo_sessions.py`) — per-customer-click ephemeral demo stacks. Web kind: docker compose per-session project name + port from the registered demo range 11600-11669 (free-port probe) + healthcheck-gated readiness (reuses `PreviewStackRunner.up`, now with `extra_env` passthrough); TTL countdown → teardown, data burned (`compose down -v`); scenario/stub injection `inject_scenario(session_id, scenario_id)` runs the sample's recorded fixture via `docker compose exec`, every injection logged `[stub] <scenario> -> <cmd>` (hard rule: demo path never calls real third-party APIs); iOS kind: `xcrun simctl` boot + (optional) app install + launch + shutdown on Mac host, concurrency cap 2 with persisted queue (position + ETA, daemon dispatcher starts next when a slot frees), shorter TTL (15 min); per-session LLM attribution: `FUSION_LLM_API_KEY` (fk- key) + `FUSION_LLM_BASE_URL` (:11432 gateway, single metering point) injected into compose env; `get_session`/`end_session`/`rollup(slug)` health badges (healthy/maintenance/unknown); library API (HTTP surface owned by consumer). Deadlock fix in the making: `_lock` is an `RLock` (TTL arm inside capacity-held lock).
- Live E2E verified: web session up → healthy → scenario injection (stub file served, `[stub]` log emitted) → TTL teardown → cross-session burn check (session B sees no session A data); iOS: 2 simulators booted concurrently + queue position reported + shutdown_all clean; ports verified inside 11600-11669. +9 Python tests (`test_demo_sessions.py`, live classes skip when docker daemon / xcrun unavailable).
- Deferred (out of scope, tracked upstream): WebRTC/noVNC screen streaming (web container + simulator), Android emulator container (Linux demo host), gateway `/v1/cost` metering verification — follow-up issue filed.

## [0.2.23] — 2026-11

### Added
- Automated sandbox preview stack runner (issue #65, companion to fusion-cowork#422): `PreviewStackRunner` + `PreviewProject` (`python/fusion_executor/preview_stack.py`) — per-project docker compose overlay (ordered `compose_files` base→overlay + `profile`), synthetic demo data injection via project-provided `seed_cmd` (`docker compose exec`, never real customer data), health-check gate before URL issuance (`/healthz` poll; unhealthy stack auto-torn-down, no URL issued), preview URL `http://127.0.0.1:<host_port>/` with `PREVIEW_HOST_PORT`/`PREVIEW_SERVICE_PORT` env injection into compose, TTL auto-teardown (daemon timer) + explicit `teardown`/`teardown_all`, port-in-use pre-flight probe (fail visibly), state persisted `<workspace>/<name>.json`, idempotent `up` (healthy re-up returns same URL), `notify` hook for readiness notification (email channel owned by consumer, e.g. cowork cow#404). Provision = clone (https with ssh fallback) / `git pull --ff-only`. No CLI by design (library API for cowork pipeline consumption). Port-registry note: preview binds 127.0.0.1 ephemeral/unregistered test ports only — no new business ports in this repo (check-ports unchanged).
- Live E2E verified: fixture repo (nginx:alpine + overlay profile) → clone/compose up → health 200 → synthetic seed file served → idempotent re-up → teardown clean (0 leftover containers); unhealthy-stack auto-teardown verified. +8 Python tests (`test_preview_stack.py`, live class skipped when docker daemon unavailable).

## [0.2.22] — 2026-11

### Added
- Demo/test environment sandbox runner (issue #64): `DemoEnvRunner` (`python/fusion_executor/demo_env.py`) — guest runs ONE ai-* app, heavy deps consumed from the host. Provision (clone https w/ ssh fallback, shared venv, `pip install -e` when `pyproject.toml` present), start via the app's own `start.sh` (missing → visible error + manual hint, never silently skipped), `up`/`status`/`stop` idempotent actions, single-app-per-guest policy, host gateway probe (`/healthz` then `/v1/models`) informational only. App process runs via `shell_start` with `SandboxProfile(network=allow)` + env wiring `FUSION_LLM_BASE_URL`/`FUSION_MLX_URL` → host gateway. CLI: `--demo-up REPO_URL` / `--demo-status` / `--demo-stop` (+ `--demo-workspace` / `--demo-llm-url` / `--demo-env`).
- `shell_start` gains optional per-shell `sandbox: SandboxProfile` (4-layer additive plumb: fe-shell `ShellStartParams.sandbox_profile` → `SandboxConfig`, fe-ipc serde param, fe-pyo3 PyAny bridge, Python kwarg; `None` = byte-identical prior behavior).

## [0.2.21] — 2026-11

### Added
- fusion docs-system v1.1 adoption: `docs/product-page.md`, `docs/get-started.md`, `docs/api-reference.md`, `docs/config-reference.md`, `docs/troubleshooting.md`, `docs/guides/`, `ci/validate_docs.py` (frontmatter + link validator, stdlib only), `.github/workflows/docs.yml`; contract frontmatter on existing markdown docs. Grid classification: platform x service.

### Fixed
- CI runner label `macos-14` → `macos-latest` (macos-15) — unblocks queued jobs on retired-runner label.
- fe-security resolved-path check: trust `/opt/homebrew/opt/rustup/bin` (Homebrew rustup shim dir) — macos-15 runner PATH resolves bare `cargo` there; same trust class as the Homebrew prefix (package-manager-managed, root-owned).

## [0.2.20] — 2026-11

### Changed
- Single-point key/env resolution via `fusion_core.config` — issue #60: `client_key()` / `default_mlx_base_url()`, no hand-rolled resolvers, no secret default literals. Dev missing key = empty + warning; prod = RuntimeError. (PR #61)

## [0.2.19]

### Added
- Shared async batch-task service `TaskManager` — issue #57: task_id polling, queued→running→done/failed/cancelled state machine, retry backoff, SQLite persistence across restarts, `TASK_PROGRESS:` live progress protocol, result export/report.

> Note: this file was created during docs-system onboarding; sections before 0.2.20 are a summary. Per-version release history lives in `CLAUDE.md` (project status) and git tags.
