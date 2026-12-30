---
doc_id: fusion-executor/readme-cn
product: fusion-executor
class: platform
entry: service
doc_type: readme
title: {zh: "fusion-executor 中文说明", en: "fusion-executor README (Chinese)"}
audience: engineer
status: draft
version: 0.2.36
updated: 2026-12-24
owner: "@dahai"
source_of_truth:
  - README_CN.md
---
# fusion-executor

> **语言 / Language**: [English](README.md) | **中文**

受控执行沙箱 + macOS OS 级控制中枢。安全地运行 shell 命令 (Security Guard + PTY Sandbox)、驱动原生 GUI (Computer Use via Accessibility API)、失败回滚 (Git 快照)。替代 Claude SDK BashTool/FileEdit + Docker 沙箱, 但原生 — 无 Docker, macOS 进程隔离 + Git 快照, 初始化 <5ms。

Rust 核心 + PyO3/maturin Python 绑定。Fusion monorepo 第一个 maturin/PyO3 工程 (其余 23 个 Python 工程用 setuptools)。

**状态: v0.2.42 已发布** — 安全 + 沙箱 + 诊断切片 + Git 回滚 + UDS JSON-RPC IPC 服务 + macOS GUI (AXUIElement + CoreGraphics + CGEvent 按键合成 + 修饰键组合 + scroll/drag/wait + double_click/right_click/hover + 窗口控制 close/minimize/zoom/resize + 带版本号的逐动作 GUI 能力矩阵查询 `executor.capabilities`（issue #82，诚实优先 `background_write=false` 直到有真实应用证据）) + 实时 stdio 流式传输 (NDJSON chunk/done) + 截图 width/height metadata + 原生文件工具 (file_edit/glob/grep 本地化替代 Claude SDK FileEdit/Glob/Grep) + 外科补丁引擎 (Unified Diff apply + 函数级替换, 禁全文件重写) + Data Schema §4.1 补齐 (task_id/command/duration_sec) + 自动回滚 (FR-04 可选策略, git status 毁损检测触发) + 实时遥测 (10Hz CPU/内存 UDS 广播, GPU 调用方注入) + macOS seatbelt 运行时沙箱 (sandbox-exec, 禁网 + 13 危险二进制) + 跨节点回滚注册表 (FNV-1a repo 标识) + 双向 IPC server-push (BroadcastHub 三通道 telemetry/stdio/screenshot, 每订阅 scope 隔离) + Pydantic 严格 schema (extra=forbid)。诊断切片覆盖 8 语言 (Python/TS/Node/Bun/Rust/Go-panic/Swift/Go-compile)。20 GuiAction 变体 (含 DisplayInfo 显示器能力查询 + MovePath 批量鼠标移动路径), 审计 fe-gui scope 之外 0 手写 unsafe。glob/grep ripgrep parity (#7): 三种 grep 输出模式 (content/files_with_matches/count), -A/-B/-C 上下文行, multiline (-U), -g glob include/exclude, gitignore-aware glob walk。企业硬化 (v0.2.1~v0.2.3): ShellRegistry 移出无状态 Executor (M-ARCH-1) + 结构化 JSON 日志 + 按日滚动文件 + stderr tee + SIGHUP 热重载 (日志级别 + 白名单 extras) + Prometheus 指标 UDS 导出 (无 HTTP 端口) + 跨层 trace_id + 日志 span + glob E1 规范对齐 (#20, `*` 不跨 `/`, `**` 跨目录)。**v0.2.4 企业级可发布升级**: 产品就绪审计 (`audit/fusion-executor-audit-result-product-0827.md`, 6 真 CRITICAL + 33 MAJOR/MINOR + D3-1 内联解释器网关) 全部落地 (16 批次, 分支 `fix/enterprise-upgrade-0828`) — seatbelt 默认 True (4 层对齐) + resolved-path 白名单 (可信 bin 目录, 拒同名投毒) + 每任务 RSS watchdog (OOM kill, Darwin RLIMIT_AS no-op) + rlimit NOFILE/NPROC + ppid 树 kill (防 setsid 逃逸) + git 超时 + RepoLock 非 async + worktree gitdir + stream/exec 信号量分离 + prompt-injection sanitize + 默认 bundle 白名单 + 截图 Screen-Recording TCC 分离 + 子进程 pid 遥测 + 默认 socket `~/.fusion-executor/fe.sock` + Subscription 崩溃标记 + 内联解释器网关 (`python -c`/`node -e` 默认拦截, 受信调用方 opt-in) + D4 perf (LazyLock profile cache, 16KB 读取, 广播 fast-path, worker clamp) + fe-pyo3 首批 Rust 单元测试。**laya-mlx 确定性工具选择 (Issue #46)** — `LayaToolSelector` 双后端: Python API (默认, 直调 `laya_mlx.Agent.system_one()`, 无上游 endpoint 依赖) + HTTP (`backend="http"`, 调 fusion-mlx `POST /v1/laya/decide`, AC1); AC8 <15ms 两后端均满足: HTTP p50=6.2ms (服务端 warm 模型), python p50=7.2ms (fusion-mlx 停止时, Metal device 无争用); fusion-mlx 运行时 python 后端膨胀到 ~110-140ms (Metal device 多模型争用, 非 laya 延迟); `decide()` 含 `extract_params()` (noul/score + regex, Rule 5 确定性, 自然语言填充词确定性剥除 — issue #54); `AgentLoop` (AC7) 接进 `FusionSandboxExecutor.agent_run()` 生产路径 (选工具→执行→结果回灌→重复, max_steps=8, 同工具同参数重复终止)。**共享异步批量任务服务 (Issue #57)** — `TaskManager`: 提交批量任务返 `task_id` 轮询状态/进度, 状态机 queued → running → done/failed/cancelled, 重试指数退避 (完整策略持久化 `retry_json`), 失败原因记录, 结果导出/报告 JSON, 取消 (排队中/运行中 shell/运行中 async); shell 任务走 `shell_start`/`shell_output`/`kill_shell` (继承安全守卫 + seatbelt + 进程树 kill, `TASK_PROGRESS:` stdout 进度协议), async 任务进程内协程 (可选 `report_progress` 回调, 重启后 fail-fast "factory lost"); SQLite 持久化跨重启; 纯 Python 层 (Executor 保持 stateless, M-ARCH-1), 进程内库无新端口/daemon, 宿主应用自做 fusion-identity 鉴权 — 供 ~/fusion/business 任意业务应用使用 (首个消费方 ai-speech-exam G5) + 单点 key/env 解析 (Issue #60: `fusion_core.config` 的 `client_key()`/`default_mlx_base_url()`, 无自抄 resolver, 无 secret 默认值字面量 — dev 缺 key 空串 + warning, prod 缺 key RuntimeError) + fusion docs-system v1.1 落地 (docs/ 网格: product-page/get-started/api-reference/config-reference/troubleshooting/guides + `ci/validate_docs.py` frontmatter/链接校验器 + `docs.yml` workflow) + 演示/测试环境沙箱 runner (Issue #64: `DemoEnvRunner` — 每 guest 跑一个 ai-* app, provision = clone https (ssh 回退) + 共享 venv + `pip install -e`, 用 app 自带 `start.sh` 启动 (缺失 → 显式报错 + 手动启动提示, 绝不静默跳过), `up`/`status`/`stop` 幂等 + 单 app per guest 策略, 宿主网关探测仅提示性, app 进程跑在 `SandboxProfile(network=allow)` seatbelt 内, `FUSION_LLM_BASE_URL`/`FUSION_MLX_URL` 接宿主网关; CLI `--demo-up/--demo-status/--demo-stop`; `shell_start` 增加可选 per-shell `sandbox` profile, 4 层接线, `None` 字节级等价) + 自动化沙箱预览栈 runner (Issue #65: `PreviewStackRunner` — 每项目 docker compose overlay + preview profile, 经项目自带 `seed_cmd` 注入合成演示数据 (绝不用真实客户数据), URL 发放前健康检查门禁 (不健康栈自动拆除), TTL 自动拆除 + 显式 teardown, 端口占用预检, 幂等 `up`, `notify` 就绪通知钩子 (邮件通道归消费方所有); 库 API 供 cowork match-node 流水线消费, 无 CLI) + 会话级 demo 宿主编排与触摸注入 (Issue #68/#69: `DemoSessionManager` — web compose + iOS simctl 生命周期 + android kind + `open_stream` MJPEG/流页面 + `session_cost` metering 回读 (网关 non-stream 记账缺口已在上游修复并验证) + `inject_touch` 触摸注入 (iOS 走 idb/XCTest 栈, executor 自管 companion 生命周期, tap 稳态往返 ~327ms 实测; Android 走 `adb input`))。**529 Rust + 339 Python (3 skip) 测试全绿; clippy `--all-targets -D warnings` 净; fmt/ruff 净; maturin 构建。** 四轮审计全部缺陷修复 — 缺陷审计 (T1~T9, 68 defects) + 商用集成审计 (11 Blockers + 13 MAJOR/MINOR, FAIL → PASS) + 企业审计 (10 CRITICAL + 15 MAJOR + 12 MINOR, 全部落地) + 对抗性硬化 (0827: 18 CRITICAL + 18 LOGIC-BUG + 12 ARCHITECTURE + 7 PERFORMANCE + 12 MAINTAINABILITY = 67 findings, P0-P3 全落地) + 产品就绪审计 (0827-product: 6 CRITICAL + 33 MAJOR/MINOR, 企业级可发布)。可运行示例见 `examples/`, 文档地图见 `docs/INDEX.md`。

## 架构

12-crate Cargo workspace (resolver 2), 一个 PyO3 绑定 crate 由 maturin 构建。

```
fusion-executor/
├── Cargo.toml              # workspace 根 (镜像 fusion-design)
├── pyproject.toml          # maturin 构建后端, fusion_executor Python 包
├── crates/
│   ├── fe-core/            # 编排器: Executor pipeline, BLOCKING_RT
│   ├── fe-security/        # Security Guard: 正则黑名单 + 分词器 + 白名单
│   ├── fe-sandbox/         # PTY 子进程, 超时, 截断, OOM 上限
│   ├── fe-gui/             # macOS Computer Use: AXUIElement + CoreGraphics (P4)
│   ├── fe-rollback/        # git 快照/回滚 (P2) + 自动回滚 guard (v1.4)
│   ├── fe-diagnostics/     # Traceback 正则 + tree-sitter 切片 (P2)
│   ├── fe-ipc/             # UDS JSON-RPC 2.0 服务 (P3) + 双向 server-push BroadcastHub (v1.5 #14)
│   ├── fe-tools/           # 原生文件工具: file_edit/glob/grep + 补丁引擎 (v1.3)
│   ├── fe-telemetry/       # 实时遥测: 10Hz CPU/内存采样流 (v1.4)
│   ├── fe-shell/           # 后台 shell 注册表: poll-model 持久 shell (v1.8)
│   ├── fe-guard/           # fusion-guard 零信任授权 UDS 客户端镜像类型 (v0.2.6)
│   └── fe-pyo3/            # PyO3 绑定; maturin target → fusion_executor._native
├── python/
│   └── fusion_executor/    # Pydantic v2 模型 + FusionSandboxExecutor 薄封装
└── python/tests/           # pytest
```

核心 pipeline (fe-core): `validate(command)` → 若拦截返回 `exit_code=-1` → 否则 `sandbox.run()` → 返回 `ExecutionResult`。

### 关键约束

- `[workspace.lints.rust] unsafe_code = "deny"` — 11 crate 禁用 unsafe; fe-gui crate 级 `#![allow(unsafe_code)]` (3 处审计 FFI: AXIsProcessTrusted + AXValueGetValue ×2, rustc 1.96 `unsafe_extern_blocks` 强制)。
- `extension-module` 不在 workspace 默认 features (否则 `cargo test` 无法链接 libpython); maturin 通过 `pyproject features=["pyo3/extension-module"]` 注入。
- PTY 合并 stdout+stderr → 全入 stdout (stderr 空); traceback 在尾部可读。
- 退出码: 0=成功, -124=超时, -1=拦截/内部异常。

## 构建

```bash
cd /Users/dahai/fusion && source .venv/bin/activate   # 共享 venv (Python 3.14)
pip install maturin                                     # 首次
cd fusion-executor
maturin develop --release          # 编辑安装进共享 venv → fusion_executor._native
```

## 测试

```bash
cd /Users/dahai/fusion && source .venv/bin/activate && cd fusion-executor

# Rust (workspace — extension-module 默认关, cargo test 可链接 libpython)
cargo test --workspace
cargo test -p fe-sandbox                # 单 crate
cargo test -p fe-security

# Python
pytest python/tests
pytest python/tests/test_executor.py::test_run_echo -v   # 单测试

# 冒烟
python -c "from fusion_executor import FusionSandboxExecutor; print(repr(FusionSandboxExecutor().run('echo hi').stdout))"

# 启动 UDS server + 订阅广播 (v1.5 #14)
python -c "from fusion_executor import FusionSandboxExecutor; FusionSandboxExecutor().serve()"   # 另一终端
# 另一终端: 订阅 telemetry 推送
python -c "from fusion_executor import FusionSandboxExecutor; s=FusionSandboxExecutor().subscribe(['telemetry'], interval_ms=100); [print(next(s)) for _ in range(3)]; s.unsubscribe()"
```

## Lint

```bash
cargo clippy --workspace -- -D warnings
cargo fmt --all -- --check
ruff check .          # Python
ruff format .         # Python
```

## CLI 用法

```bash
fusion-executor "echo hi" --cwd /tmp --timeout 10
fusion-executor "echo hi" -v          # 详细 JSON 输出
```

## Python API

```python
from fusion_executor import FusionSandboxExecutor, ExecutionResult

ex = FusionSandboxExecutor()

# 同步执行 (脚本最简)
r: ExecutionResult = ex.run("echo hi")
assert r.exit_code == 0  # 0=成功, -124=超时, -1=拦截/内部异常
assert r.stdout == "hi\n"
assert not r.blocked_by_security

# 安全拦截
r = ex.run("rm -rf /")
assert r.blocked_by_security and r.exit_code == -1

# 超时
r = ex.run("python3 -c 'while True: pass'", timeout=1.0)
assert r.timed_out and r.exit_code == -124

# 诊断切片 — 失败命令返回结构化 Diagnostics (exit_code != 0 时)
r = ex.run("python3 -c \"raise ValueError('boom')\"")
assert r.diagnostics.error_type == "ValueError"
assert r.diagnostics.raw_trace is not None

# Git 快照 + 回滚 (caller-driven; executor 无状态)
snap = ex.snapshot_create(cwd="/path/to/repo")  # git stash create → SHA
ex.rollback(snap, cwd="/path/to/repo")  # git checkout -- . && git stash apply <id>

# 异步 (asyncio 调用者)
r = await ex.run_async("echo hi", task_id="t1", cwd="/tmp", timeout=30.0)

# 双向 server-push 订阅 (v1.5 #14 — 需运行中的 serve())
# 三通道: telemetry (10Hz CPU/内存) / stdio (跨连接命令流) / screenshot (周期截图)
sub = ex.subscribe(["telemetry", "stdio"], interval_ms=100, screenshot_interval_ms=1000)
for params in sub:  # __next__ yield executor.event 帧的 params (dict)
    print(params["channel"], params["data"])
sub.unsubscribe()  # 或 sub.close()
```

`run` 签名: `run(command, *, task_id=None, cwd=None, timeout=30.0, env_vars=None, enable_rollback_snapshot=True) -> ExecutionResult`。

`ExecutionResult` 字段: `exit_code, stdout, stderr, task_id, command, duration_sec, timed_out, blocked_by_security, security_reason, snapshot_id, diagnostics`。

### 原生文件工具 + 外科补丁引擎 (v1.3)

替代 Claude SDK FileEdit/Glob/Grep — 原生 Rust 实现, 经 fe-security 路径守卫 (拒绝逃逸 cwd / 越敏感目录), 原子写 (`.fe-tmp-{pid}` + rename)。

```python
from fusion_executor import FusionSandboxExecutor, EditResult, GlobEntry, GrepMatch

ex = FusionSandboxExecutor()

# file_edit — 唯一匹配精确替换 (>1 匹配拒绝, 避免误改)
r: EditResult = ex.file_edit("app.py", "x = 1", "x = 99", cwd="/repo")
assert r.ok and r.matches == 1

# glob — 通配符匹配, 返回相对 cwd 路径
entries: list[GlobEntry] = ex.glob("**/*.py", cwd="/repo")

# grep — 正则搜文件/目录 (递归, 跳二进制, 1000 命中上限)
hits: list[GrepMatch] = ex.grep(r"^import\s", ["app.py"], cwd="/repo")

# apply_patch — Unified Diff 应用 (diffy); 禁全文件重写 (new_range 全删 → 拒绝)
r = ex.apply_patch("--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,2 @@\n-x\n+x\n+y\n", cwd="/repo")

# replace_function — 函数级替换 (tree-sitter AST 定位, py/js/ts/rs); 无语法 → 正则兜底
r = ex.replace_function("mod.py", "old_fn", "def old_fn():\n    return 99\n", cwd="/repo")
```

`EditResult{ok, path, error, matches}`; `GlobEntry{path, is_dir}`; `GrepMatch{path, line_number, content}`。replace_function 找不到函数 → `ok=False, error="未找到函数 ..."`。

### 实时 stdio 流式传输 (v1.2)

`run_streaming` 生成器逐帧 yield — chunk 字符串先出, done 帧末尾出 `ExecutionResult`。底层经 4 层 (fe-sandbox `run_streaming` → fe-core `execute_streaming` → fe-pyo3 `NativeStreamIterator` → Python 生成器)。

```python
from fusion_executor import FusionSandboxExecutor, ExecutionResult

ex = FusionSandboxExecutor()
for frame in ex.run_streaming("echo hi", enable_rollback_snapshot=False):
    if isinstance(frame, ExecutionResult):
        print(f"done exit={frame.exit_code}")
    else:
        print(f"chunk: {frame!r}", end="")
```

帧格式 (`ExecutionStreamEvent`, serde tag="type"):
- chunk: `{"type":"chunk","data":"..."}` (逐行 stdout)
- done: `{"type":"done", exit_code:..., stdout:..., diagnostics:...}` (ExecutionResult 字段扁平化进同对象, 非嵌套)

拦截 (安全违规) → 仅单帧 done, 无 chunk。超时 → done 帧 `timed_out=True, exit_code=-124`。失败命令 → done 帧含 `diagnostics`。

### 服务端确定性取消 (v0.2.7 — Issue #32)

从服务端用**确定性**进程树 kill 取消正在运行的 `execute_stream` — 非协作式 "请停止" 请求。为调用方 (如 fusion-code) 中止失控长跑命令不留孤儿进程而设计。

`cancel_stream(stream_id)` 打开新的 UDS 连接发送 `executor.cancel {id}`, 其中 `stream_id` = `execute_stream` 调用的 JSON-RPC 请求 id。服务端解析运行中的流, 触发 fe-sandbox `run_streaming` 的 `tokio::select!` 正在等待的 oneshot, 然后执行 `kill_process_group_async` (SIGINT → 500ms 宽限 → SIGKILL 整个进程组, 再加 ppid 树后代遍历兜底 `setsid` 孤儿)。原流连接收到终止 Done 帧: `exit_code: -1` + `cancelled: true`。

- 取消**跨连接**: 第二条连接可取消另一条连接启动的流 (`StreamRegistry` 全服务端共享)。调用方保持 execute_stream 连接打开以读取终止 Done 帧。
- 未知 `stream_id` → 返 `False` (best-effort, 不抛异常)。
- 进程内 `run_streaming()` 路径 (无 `serve()` 运行) 不可取消 — 取消仅适用于经 UDS 服务端流。
- `ExecutionResult.cancelled: bool` 非取消路径恒 `False`; 仅真正触发取消时 `True`。

### 每命令沙箱 profile (v0.2.8 — Issue #34)

为分离的 executor 子进程启用 seatbelt/沙箱 — fusion-code G2 沙箱独立。每个 `ExecutionRequest` 携带可选 `sandbox: SandboxProfile`, 为该单条命令调优 macOS `sandbox-exec` profile。默认关 / opt-in: `None` profile 字节保留现有固定 profile (默认禁网 + 定向敏感路径 file-write deny), 现有部署行为完全一致。

```python
from fusion_executor import FusionSandboxExecutor, SandboxProfile

ex = FusionSandboxExecutor(allow_inline_interpreter=True)

# 默认 (None) — 行为同 v0.2.7
r = ex.run("echo hi")
assert r.exit_code == 0

# 每命令: 放行网络, 经 seatbelt deny process-exec 拦指定二进制
r = ex.run(
    "curl https://example.com",
    sandbox=SandboxProfile(network="allow", excluded_commands=["rm", "curl"]),
)

# fail-closed: sandbox-exec 不可用 且 fail_if_unavailable=True 时, 拦截命令 (exit_code -1) 不 spawn
r = ex.run("risky --flag", sandbox=SandboxProfile(fail_if_unavailable=True))
```

`SandboxProfile` 字段 (匹配 fusion-code `SandboxSettings`):

- `network: str | None` — `"allow"` 不注 network deny; `"deny"` (或 None) 保留 `deny network-outbound`。None 不覆盖默认。
- `filesystem: str | None` — `"allow"` 不注 FS deny; `"deny_write"` (默认) 保留定向敏感路径 file-write deny; `"deny"` 加全局 `file-write*` deny。
- `excluded_commands: list[str]` — 注入 `(deny process-exec (literal "<名>"))` 到 seatbelt profile。字符串经净化 (剥 `"`、`\`、控制符) 防 profile 语法注入。
- `fail_if_unavailable: bool` — `True` = sandbox-exec 不在 PATH 时 fail-closed (exit_code -1, 不 spawn); `False` (默认) = 静默降级到无 seatbelt 执行。

profile 是 additive RPC 字段 (`sandbox: { network?, filesystem?, excluded_commands? }`), 经 4 层自动流通 (fe-core `ExecutionRequest.sandbox` → fe-ipc `serde_json::from_value(params)` → fe-pyo3 PyAny→serde → Python Pydantic `_STRICT`)。现有 `executor.execute` / `execute_stream` UDS 方法接受它, 无方法级 wiring 改动。

### 自动回滚 (v1.4 — FR-04 可选策略)

`run()` / `run_streaming()` 接受可选 `auto_rollback: RollbackPolicy`。启用后, 命令失败 (`exit_code != 0`) 且检测到工作区文件改动 (`git status --porcelain` 非空) 时, 自动 `rollback(本次快照)`, 标记 `result.auto_rolled_back=True`。Executor 仍无状态 — guard 生命周期限单次执行, 不跨请求累积失败计数 (连续失败计数归 caller 自愈循环)。

```python
from fusion_executor import FusionSandboxExecutor, RollbackPolicy

ex = FusionSandboxExecutor()
policy = RollbackPolicy(max_consecutive_failures=3, file_damage_check=True)
# 命令写坏 app.py 后失败 → 自动回滚恢复 git 基线
r = ex.run(
    "python3 -c \"open('app.py','w').write('broken'); raise ValueError(1)\"",
    cwd="/repo",
    auto_rollback=policy,
)
assert r.exit_code != 0 and r.auto_rolled_back
```

`RollbackPolicy{max_consecutive_failures=3 (保留字段), file_damage_check=True}`。无快照 (`enable_rollback_snapshot=False`) → guard 跳过。非 git repo → 毁损检测失败视为 0 改动, 不回滚。

### 实时遥测 (v1.4 — GPU/CPU UDS 广播)

`telemetry_stream()` 生成器逐帧 yield `TelemetrySample` — 10Hz (可调 `interval_ms`) 进程 CPU/内存采样。GPU 字段默认 None (executor 不跑模型, 无 GPU 句柄), 由调用方注入。`max_samples>0` 达此值自动结束; 丢弃迭代器则采样任务自动停止 (通道关闭)。Executor 无状态: 每次调用独立流。

```python
from fusion_executor import FusionSandboxExecutor, TelemetrySample

ex = FusionSandboxExecutor()
for s in ex.telemetry_stream(interval_ms=100, max_samples=50):
    print(f"t={s.ts_ms}ms cpu={s.cpu_pct:.1f}% mem={s.mem_mb:.1f}MB")
    # s.gpu_pct / s.gpu_mem_mb 默认 None (serde skip, 调用方注入)
```

`TelemetrySample{ts_ms (毫秒, 调用方纪元), cpu_pct (单核倍数), mem_mb (常驻内存 MB), gpu_pct?, gpu_mem_mb?, task_id?}`。底层 fe-telemetry `start_stream(cfg, rt::Handle)` 在 `BLOCKING_RT` 上 spawn sysinfo 采样任务; 4 层 wiring (fe-telemetry → fe-core → fe-ipc `executor.telemetry_stream` 多帧 → fe-pyo3 `NativeTelemetryIterator` → Python 生成器)。

### 双向 server-push 订阅 (v1.5 #14 — fusion-studio §5 120Hz 看板广播)

`subscribe()` 开一条 UDS 连接订阅广播通道 — 一次订阅, server 持续推送 notification 帧, 客户端可在此连接上并发发别的请求 (duplex)。区别于 `telemetry_stream`/`execute_stream` (请求发起, 单流即停): 订阅是 **server 主动推**, 多连接共享同一源 (扇出)。

```python
from fusion_executor import FusionSandboxExecutor

ex = FusionSandboxExecutor()
# 三通道: telemetry (10Hz CPU/内存) / stdio (跨连接命令 chunk+done) / screenshot (周期截图)
sub = ex.subscribe(["telemetry", "stdio"], interval_ms=100, screenshot_interval_ms=1000)
print(sub.subscription_id)  # "sub-N"
for params in sub:
    print(params["channel"], params["data"])
    if ...:
        break
sub.unsubscribe()  # 或 sub.close()
```

三通道源 (fe-ipc `BroadcastHub` 内 lazy 启停, 0 订阅自退):
- **telemetry** — 单一 `executor.telemetry_stream` 扇出给所有 telemetry 订阅 (10Hz 默认, `interval_ms` 可调)。
- **stdio** — `execute`/`execute_stream` 处理器扇出 chunk/done 给所有 stdio 订阅 (**跨连接**: A 订阅, B 跑命令, A 收推送)。
- **screenshot** — 周期 `gui_action(Screenshot)` 采样扇出 (`screenshot_interval_ms` 默认 1000, 慢于 telemetry); TCC 未授权 → 帧 `data.ok=false`/error, 不崩 (走 fe-gui safe wrapper)。

推帧格式 (server 主动, **无 id** — JSON-RPC notification 约定; 客户端按有无 `id` 区分响应 vs 推送):
- `{"jsonrpc":"2.0","method":"executor.event","params":{"subscription_id":"sub-1","channel":"telemetry","data":{...}}}`

`Subscription` 纯 Python UDS 客户端 — 连接运行中的 `serve()` socket; `__next__` 过滤 `executor.event` 帧匹配本 sub_id, 跳过非 event 帧; `unsubscribe()` 发 unsubscribe + 关 socket。`SUB_CHANNELS = ("telemetry", "stdio", "screenshot")` — 未知通道 `ValueError`。fe-ipc 0 新增 unsafe (截图复用 fe-gui safe wrapper); fe-core Executor 保持无状态 (广播扇出是 IPC broker 关注点, 非 executor 状态)。

### 确定性工具选择 (v0.2.15 — Issue #46)

`LayaToolSelector` 用 laya-mlx typed decision model 替代 LLM 自由生成 tool call JSON — 消除 malformed JSON 和幻觉工具调用。

```python
from fusion_executor import LayaToolSelector, DEFAULT_TOOL_WHITELIST

selector = LayaToolSelector(min_confidence=0.7)  # 默认 Python 后端, 加载 laya 模型 (~17s 首次)

# HTTP 后端 (AC1): 调 fusion-mlx /v1/laya/decide, 无需本地 laya_mlx
selector = LayaToolSelector(
    backend="http",
    # 缺省走 fusion_core.config 单点解析 (issue #60):
    #   URL: FUSION_MLX_URL env, 默认 http://localhost:11434/v1
    #   key: FUSION_CLIENT_KEY env (迁移期旧名别名链在 fusion_core 内收敛)
    # 显式 mlx_url/api_key kwargs 优先
)

# choice 原语选工具 (~5-7ms warm)
d = selector.select_tool("edit src/auth.py to add rate limiting")
# → ToolDecision(tool_id="file_edit", confidence=0.82, probabilities={...})

# 一步到位: 选工具 + 提参数 (noul yes/no + score 0-N + regex 提值)
d = selector.decide("edit the file src/config.py to add timeout")
# → ToolDecision(tool_id="file_edit", params={"file_path": "src/config.py"})

# AgentLoop (AC7): 选工具 → 执行 → 结果回灌 → 重复
from fusion_executor import AgentLoop, FusionSandboxExecutor

loop = AgentLoop(selector, executor=FusionSandboxExecutor())
result = loop.run("run pytest then report results")
# → {steps: [...], completed: bool, final_tool: str, metrics: dict}

# 自定义白名单 (不同 workflow 不同工具集)
deploy_wl = {"deploy": "...", "rollback": "...", "scale": "...", "none": "..."}
d = selector.select_tool("rollback the last production deploy", whitelist=deploy_wl)

selector.metrics()  # {total, fell_back, fallback_rate, avg_latency_ms, per_tool}
```

**关键设计**:
- **双后端** — `backend="python"` (默认): 直调 `laya_mlx.Agent.system_one()`, warm 5-7ms, 无上游 endpoint 依赖; `backend="http"` (AC1): 调 fusion-mlx `POST /v1/laya/decide`, 无需本地 laya_mlx 安装, 适合多节点部署。key/URL 单点解析 (issue #60): `fusion_core.config` 的 `client_key()` (env `FUSION_CLIENT_KEY`, dev 缺省 `""` + warning / prod 缺省 `RuntimeError`) + `default_mlx_base_url()` (env `FUSION_MLX_URL`, 默认 `http://localhost:11434/v1`); 显式 `mlx_url`/`api_key` kwargs 优先; 本仓不自抄 `_resolve` 函数, 无 secret 默认值字面量。
- **max 概率门槛** (非 entropy confidence) — laya-mlx `confidence.py` 明确 entropy "not calibrated" 不跨 option 数迁移; endpoint 仅返 entropy `confidence`, 故门槛比较用 `max(probabilities)` (HTTP 后端) 或 `answer_confidence` (Python 后端)。`<min_confidence` (默认 0.7) → `fell_back=True`, `tool_id='llm_fallback'`, 调用方走 LLM 降级。
- **`tool_id='none'` 正向决策** — "无需工具" 不是不确定, 门槛不触发降级 (issue #46: none → skip tool calling)。
- **`extract_params` 确定性** — noul 判断参数是否出现 (yes/no) + score 判断数量 (0-N), regex 提取具体值 — 不用 LLM (Rule 5: 能确定性的不用模型)。自然语言填充词确定性剥除 (issue #54): `"run the command echo hi"` → `command="echo hi"` (regex 跳过 `the/a/following (command|cmd):?` 前缀 + `_strip_filler_prefix` 兜底); 提取按行锚定 (`re.MULTILINE`), agent loop 步骤 2+ 回灌的 result feedback 文本不会污染提取参数。`write_file`/`file_edit` 无 `content` 槽位 — by design: laya 421M 是分类器非生成器, 编辑内容由调用方/LLM 提供 (params 仅携带 file_path)。
- **AgentLoop (AC7)** — `AgentLoop(selector, executor)` 把 LayaToolSelector 接进 executor 管线: 选工具 → `FusionSandboxExecutor` 执行 → 结果回灌 conversation → 重复, 直至 none/降级/max_steps(8)。`extra_handlers` 注入 web_fetch/rag_query 等无原生 executor 方法的工具。
- **HF 模型缓存** — `~/.fusion-mlx/models` (fusion monorepo 约定); `HF_HUB_CACHE` env 覆盖; 镜像站 `HF_MIRROR=https://hf-mirror.com` (Python 后端需模型; HTTP 后端不需)。
- **可选依赖** — `laya_mlx` 未安装 → `ImportError` 带清晰提示 (非静默); 测试 `pytest.importorskip("laya_mlx")` + 模型缓存检查优雅跳过 (CI 路径); HTTP 后端测试 mock httpx, 不加载模型。

Issue #46 验收 (12 ACs, 诚实标注): AC1 HTTP `/v1/laya/decide` ✓, AC7 AgentLoop 接进 `FusionSandboxExecutor.agent_run()` ✓ (生产路径, 非 v0.2.14 死类), AC8 延迟 <15ms ✓ (HTTP 后端 p50=6.2ms 服务端 warm; python 后端 p50=7.2ms fusion-mlx 停止时; fusion-mlx 运行时 Metal device 多模型争用膨胀到 ~110ms — 并发负载下优先 `backend="http"`, 测试检测到 fusion-mlx 运行则 skip), AC9 结构完整性 100% ✓ (12/12, 按 AC 括注 "no malformed output" 99.9% 门槛=结构完整性, 非准确率; PRD "99.9% 工具执行成功" 指标定义 = 结构完整性), AC12 `--compare-llm` 基准 ✓ (laya 91.7%/p50=6.2ms vs LLM 91.7%/p50=477ms, LLM 结构完整性 91.7% free-text 风险 vs laya 100%, 提交证据 `benchmarks/results/laya-tool-selection/report.json` backend 字段标注)。**准确率 91.7% 是模型质量指标, 非 AC9 门槛** — laya 421M 分类器存在 miss（生产降级到 LLM 兜底）; 1 miss (conf 0.45<0.7) 生产中降级到 LLM。基准脚本 `scripts/bench_laya_tool_selector.py --backend http --compare-llm`, 示例 `examples/09_laya_tool_selector.py` + `examples/10_agent_loop.py`。

## 共享异步批量任务服务 (v0.2.19 — Issue #57)

`TaskManager` 是面向 `~/fusion/business` 任意业务应用的共享异步批量任务服务 (首个消费方 ai-speech-exam — 替换其过渡期本地 SQLite 队列, gap 项 G5)。提交批量任务, 拿 `task_id`, 轮询状态/进度, 读取结果 — 业务应用不再各自造 SQLite 队列 + worker 池。

- **纯 Python 层** (同 `agent_loop.py` / `laya_tool_selector.py` 模式) — Rust `Executor` 保持 stateless (M-ARCH-1)。进程内库, **无新端口/daemon**: 信任边界 = 进程边界; 宿主应用自做 fusion-identity 鉴权 (业务应用已持有服务凭证), executor 保持无 httpx 依赖设计。
- **状态机** — `queued → running → done/failed/cancelled`。失败且重试未耗尽 → 回 `queued` 带 `next_retry_at` 退避 (`RetryPolicy`: `max_retries`, 指数 `backoff_initial_sec × multiplier^(n-1)` 封顶 `backoff_max_sec`)。完整策略持久化为 `retry_json`, 退避参数跨重启不丢。
- **两种任务** — `submit_shell(command, ...)` 走 executor 后台 shell 路径 (`shell_start`/`shell_output`/`kill_shell`), 继承安全守卫 + seatbelt + 进程树 kill 语义, 运行中可取消 + 超时强制; `submit_async(factory, ...)` 运行进程内协程 (LLM 批量调用等)。async factory 是闭包 — 进程重启后 fail-fast `async factory lost (process restart)` (shell 任务正常恢复)。
- **实时进度** — shell 任务在 stdout 输出 `TASK_PROGRESS: 0.42` (0..1) 即解析进 `TaskStatus.progress`; async factory 签名带参时自动注入 `report_progress(p)` 回调。
- **持久化** — SQLite 于 `<data_dir>/tasks.db`, 跨重启存活。`status()` / `list_tasks(state)` / `result()` / `export(task_id)` (单任务 JSON) / `export_report()` (全任务报告 + 状态计数) — 导出落 `<data_dir>/exports/`。
- **取消** — 排队中即时取消; 运行中 shell 走 `kill_shell` 进程树 kill; 运行中 async 走 `Task.cancel()`。

```python
from fusion_executor import TaskManager, RetryPolicy, TaskState

tm = TaskManager("data/tasks", max_workers=4, poll_interval_sec=0.1)
await tm.start()
task_id = tm.submit_shell(
    "python3 batch_generate.py --all",
    name="bulk-generate",
    timeout_sec=600,
    retry=RetryPolicy(max_retries=2, backoff_initial_sec=1.0),
)
st = tm.status(task_id)  # TaskStatus: state, progress, attempts, failure_reason, result
while st.state in (TaskState.QUEUED, TaskState.RUNNING):
    await asyncio.sleep(0.5)
    st = tm.status(task_id)
if st.state == TaskState.DONE:
    print(tm.result(task_id))  # {"exit_code": 0, "output": "..."}
await tm.stop()
tm.close()
```

示例: `examples/11_task_service.py`。

## IPC 服务 (UDS JSON-RPC)

启动 UDS JSON-RPC 2.0 服务器 — 供 fusion-code (TypeScript) / fusion-studio (Swift) 经 Unix Domain Socket 调用:

```bash
python -c "from fusion_executor import FusionSandboxExecutor; FusionSandboxExecutor().serve()"
# Socket: /tmp/fusion-executor.sock (override FUSION_EXECUTOR_SOCK)
```

协议: 换行分隔 JSON-RPC 2.0, 错误码 -32700/-32600/-32601/-32603 + 扩展 -32010(安全)/-32011(超时)/-32012(回滚)/-32013(AX)。方法 `executor.health`/`execute`/`execute_stream`/`snapshot_create`/`rollback`/`diagnostics`/`gui_action`/`file_edit`/`glob`/`grep`/`apply_patch`/`replace_function`/`telemetry_stream`/`subscribe`/`unsubscribe`/`shutdown`。

`executor.execute_stream` 流式: 多帧 (chunk/done) 共用同一 id, 换行分隔逐帧写出 —
- chunk: `{"jsonrpc":"2.0","id":id,"result":{"type":"chunk","data":"..."}}`
- done: `{"jsonrpc":"2.0","id":id,"result":{"type":"done","result":{...ExecutionResult}}}` (UDS 路径 done 嵌套在 `result.result`, 与 PyO3 路径扁平不同 — 两条路径分离, 各自消费者读对应形状)

`executor.telemetry_stream` 流式: 多帧 sample 共用同一 id, 换行分隔逐帧写出 —
- sample: `{"jsonrpc":"2.0","id":id,"result":{"type":"sample","sample":{...TelemetrySample}}}` (params `interval_ms`(默认 100)/`max_samples`(默认 0=无限); GPU 字段 None 时 serde skip 省略)

`executor.subscribe` / `executor.unsubscribe` (v1.5 #14 双向 server-push) — 见上「双向 server-push 订阅」小节。subscribe 响应 `{ok:true, subscription_id:"sub-N"}`, 之后 server 持续推 notification 帧 (无 id, `method:"executor.event"`); 连接 duplex, 可并发发别的请求。params `channels`(`["telemetry","stdio","screenshot"]`)/`interval_ms`(默认 100)/`screenshot_interval_ms`(默认 1000)。

fusion-code TS 客户端 sketch 见 `docs/ipc-client-typescript.md`; fusion-studio 用现有 `IPCClient.swift udsCall` 指向同一 socket。

## 状态

- **P1 — 骨架 + 安全 + 沙箱** ✅ 完成
  - fe-security: 正则黑名单 + 分词器链式绕过防御 + 白名单 (38 单元测试)
  - fe-sandbox: PTY 执行 + 超时 kill + 截断 + OOM 环形缓冲 (9 单元测试)
  - fe-core: validate → sandbox → return pipeline
  - fe-pyo3: `execute_sync` 绑定; `maturin develop` 可用; `FusionSandboxExecutor.run("echo hi")` 工作
  - 退出闸门: 真实执行 echo/python; 拦截 `rm -rf /`/sudo 链/ncat; 1s 超时杀无限循环 (exit -124)
- **P2 — 诊断 + 回滚** ✅ 完成
  - fe-diagnostics: 8 语言 (Python/TS/Node/Bun/Rust/Go/Swift/Go-compile) traceback 正则提取 + 上下 20 行代码切片, 报错行标 `>` (12 单元测试)
  - fe-rollback: git CLI 快照/回滚 — `snapshot_create` (stash create/HEAD) + `rollback` (checkout + stash apply) + `rollback_file` 单文件 (3 单元测试)
  - fe-core: pipeline 加快照 (exec 前, 非致命) + 诊断切片 (exit_code!=0 时) + `snapshot_create_async`/`rollback_async` 公开
  - fe-pyo3: `NativeDiagnostics` + `diagnostics` 字段 + `snapshot_create`/`rollback` 方法; env_vars/enable_rollback_snapshot 透传
  - 退出闸门: `run("python3 -c 'raise ValueError'")` → `diagnostics.error_type == "ValueError"`; rollback 往返恢复被破坏文件
- **P3 — IPC 服务** ✅ 完成
  - fe-ipc: UDS JSON-RPC 2.0 server — `tokio::net::UnixListener` + 换行分隔 + per-connection spawn; socket `/tmp/fusion-executor.sock` (override `FUSION_EXECUTOR_SOCK`), unlink 旧 sock + chmod 0o666
  - 方法: `executor.health`/`execute`/`snapshot_create`/`rollback`/`diagnostics`/`gui_action`(P4 stub)/`shutdown`; 错误码 -32700/-32600/-32601/-32603 + 扩展 -32010..-32013
  - fe-pyo3: `NativeExecutor.serve(sock_path=None)` 绑定; `FusionSandboxExecutor.serve()` wrapper 永驻
  - 4 Rust 单元测试 (health/unknown -32601/malformed -32700/UDS execute) + 5 Python IPC 测试 (health/execute/diagnostics/unknown/snapshot+rollback 往返)
  - 退出闸门: 外部 raw-socket client 经 UDS 调 `executor.execute` echo → `exit_code=0 stdout="hi\n"`; fusion-code-style TS client sketch 见 `docs/ipc-client-typescript.md`; fusion-studio 用现有 `IPCClient.swift udsCall` 指向 `/tmp/fusion-executor.sock`
- **P4 — macOS GUI** ✅ 完成
  - fe-gui: `accessibility` 0.2 安全封装 (AXUIElement 树/聚焦/点击/键入/inspect) + 3 处审计 unsafe FFI (AXIsProcessTrusted + AXValueGetValue ×2); CoreGraphics `CGDisplay::screenshot` → PNG base64 (Layer B 视觉兜底)
  - GuiAction (tag=kind, snake_case): `focus_app`/`click`/`type_text`/`key_press`/`screenshot`/`inspect_tree`; GuiResult{ok, node_tree, screenshot_png_b64, error}
  - fe-core: `gui: GuiController` 字段 + `gui_action()` 方法; fe-ipc `executor.gui_action` 活 (非 stub); fe-pyo3 `NativeGuiResult` + `gui_action(action)` (json.dumps → serde 反序列化)
  - Python: `GuiResult` Pydantic + `FusionSandboxExecutor.gui_action(action: dict) -> GuiResult`
  - 6 Rust 单元测试 + 6 Python 测试 (model 往返/key_press 降级/坏 kind 降级/screenshot TCC-skip/UDS 往返/坏 kind UDS -32600)
  - 退出闸门: trusted 机 `gui_action({"kind":"screenshot"})` → 3.2MB PNG; `gui_action({"kind":"key_press","key":"Tab"})` → ok=False unsupported (v1, v1.1 修复)。GUI 测试 TCC 手动 (AX Accessibility + Screen Recording)
- **P5 — 加固** ✅ 完成
  - criterion 基准: `Executor::new` = 735µs (<5ms NFR ✓); `truncate_output` ~1.75GB/s (100K=3.9µs / 1M=412µs / 10M=5.7ms); `validate` 10k 复合命令 = 317ns (正则快路径拦截 rm -rf)
  - `truncate_output` 改 pub 供 bench; `ClickCandidate` type alias 消 clippy `type_complexity`; fe-gui `as u32` 冗余转换移除
  - Python 覆盖率 95% (>80% NFR ✓): cli.py 96% (in-process `main()` 测试) / executor.py 90% / models.py 100% / __init__.py 100%; 32 Python 测试 (+6 CLI +1 async +1 rollback-no-cwd)
  - clippy `--all-targets -D warnings` 净 (仅上游 block v0.1.6 future-incompat 通知, 非 fe 代码); `cargo fmt --check` + `ruff check/format` 净; `maturin develop --release` 构建
  - 退出闸门: 67 Rust + 32 Python 测试全绿; NFR 全达标
- **v1 完成** ✅
- **v1.1 — KeyPress 支持** ✅ 完成
  - fe-gui `key_press`: CGEvent 合成 keydown + keyup, post `CGEventTapLocation::HID`; `resolve_keycode` 键名 (大小写不敏感 + 别名: enter=return, esc=escape, up=up_arrow, cmd=command...) → `core_graphics::event::KeyCode` 常量 (40+ 键: Return/Tab/Space/Delete/Forward_delete/Escape/方向键/Home/End/PageUp-Down/Help/F1-F20/Command/Shift/Option/Control/Function/Caps_lock/Mute/Volume)
  - core-graphics 0.24 safe wrapper 封装了 unsafe FFI (CGEventSource::new / CGEvent::new_keyboard_event / post) — 本函数零手写 unsafe block, 复用 fe-gui crate 级 `#![allow(unsafe_code)]` scope
  - 未知键名 → `ok:false` + `unknown-key: ...` 错误含已知键名列表 (不 panic, trusted-independent)
  - +2 Rust 单元测试 (resolve_keycode 映射/未知键 None) + KeyPress 降级测试改写; +1 Python 测试 (keypress_when_trusted, TCC-skip)
  - 退出闸门: trusted 机 `gui_action({"kind":"key_press","key":"Tab"})` → ok=True (keydown+keyup posted); `{"key":"return"}` → ok=True; 未知键 → ok=False unknown-key。69 Rust + 33 Python 测试全绿
- **v1.2 — 流式 + 修饰键 + 截图尺寸** ✅ 完成
  - 实时 stdio 流式传输 (4 层): fe-sandbox `run_streaming` (mpsc `StreamEvent::Chunk{data}`/`Done(SandboxResult)`) → fe-core `execute_streaming` async (校验→快照→`run_streaming`→spawn 任务转发 chunk, Done 时跑诊断切片映射 ExecutionResult; `ExecutionStreamEvent` serde tag="type") → fe-ipc `executor.execute_stream` (多帧 NDJSON, id 复用, chunk `{type,data}`/done `{type,result:{ExecutionResult}}`) → fe-pyo3 `NativeStreamIterator` (`__iter__`/`__next__` via `py.detach` + BLOCKING_RT 收帧 + serde→json.loads) → Python `run_streaming` 生成器
  - 修饰键组合 (KeyPress): `key` 单键名 + `modifiers` 数组 (cmd/ctrl/alt/shift/fn); 顺序合成 — keydown modifiers→keydown key→keyup key→keyup modifiers (CGEvent flags); 单键仅, 无和弦
  - 截图尺寸 metadata: `GuiResult` 加 `screenshot_width`/`screenshot_height` (u32, PNG 像素); fe-gui 从 `CGImageRef` 宽高填充
  - +12 Rust 测试 (fe-core execute_streaming 4: echo/blocked/timeout/diagnostics; fe-ipc 2: stream chunks/done over UDS, blocked single frame) + 5 Python 测试 (streaming echo/blocked/timeout/diagnostics, UDS stream)
  - 退出闸门: 81 Rust + 40 Python 测试全绿; clippy/fmt/ruff 净; maturin 构建
- **v1.3 — Data Schema 补齐 + 原生文件工具 + 外科补丁引擎** ✅ 完成
  - Data Schema §4.1 补齐 (Gap #1): `ExecutionResult` 加 `task_id`/`command`/`duration_sec` 字段, 4 层贯穿 (fe-core serde struct → fe-pyo3 `NativeExecutionResult` → Python `ExecutionResult` Pydantic → fe-ipc done 帧回填)。`blocked_with` 带回 task_id/command; 拦截结果 `duration_sec=0.0`
  - fe-tools 新 crate (Gap #2): `file_edit` (唯一匹配精确替换, >1 拒绝, 原子写) / `glob` (通配符, 相对 cwd 路径, 规范化 base 修相对路径 bug) / `grep` (正则, 递归 walkdir, 跳二进制, 1000 上限)。依赖 fe-security `validate_cwd` 路径守卫 (拒逃逸 cwd / 越敏感目录)
  - 外科补丁引擎 (Gap #3, fe-tools): `apply_patch` (diffy Unified Diff apply; 全文件重写启发式 `new_range.start==0 && end==0` → 拒绝; target 从 `patch.modified()`/`original()` 取 `a/`/`b/` 前缀) + `replace_function` (tree-sitter AST 定位函数节点 — 栈式前序遍历修 tree-sitter 0.25 `Node::children(&mut cursor)` 借用问题, 无 `descendants()`; py/js/ts/tsx/rs 语法, 无则正则兜底; 字节切片替换 `[..span.start]+new_body+[span.end..]`)
  - 4 层接线: fe-core `tools: Tools` 字段 + 5 wrapper 方法 (`file_edit`/`glob`/`grep`/`apply_patch`/`replace_function`); fe-ipc `executor.file_edit`/`glob`/`grep`/`apply_patch`/`replace_function` 5 arm; fe-pyo3 `NativeEditResult`/`NativeGlobEntry`/`NativeGrepMatch` pyclass + 5 `#[pymethods]`; Python `EditResult`/`GlobEntry`/`GrepMatch` Pydantic + `FusionSandboxExecutor` 5 方法
  - clippy 修 `ExecutionStreamEvent::Done(ExecutionResult)` → `Done(Box<ExecutionResult>)` (large_enum_variant, Done 264B vs Chunk 24B; serde 对 Box 透明, 序列化不变)
  - +13 fe-tools Rust 单元测试 (file_edit 唯一/无匹配/歧义/未找到, glob, grep 命中/递归, apply_patch 简单/未找到, replace_function python/未找到/rust, guard_path 逃逸) + 12 Python 测试 (file_edit 唯一/歧义, glob, grep, apply_patch, replace_function python/未找到, file_edit/glob UDS 往返 subprocess 模式)
  - 退出闸门: 94 Rust + 52 Python 测试全绿; clippy `--all-targets -D warnings` 净 (仅上游 block v0.1.6 future-incompat); fmt/ruff 净; maturin 构建
- **v1.4 — 自动回滚 + 实时遥测 + GUI scroll/drag/wait** ✅ 完成
  - 自动回滚 (FR-04 可选策略, fe-core `AutoRollbackGuard` + fe-rollback): `RollbackPolicy{max_consecutive_failures (保留字段), file_damage_check}`; 命令失败 + `git status --porcelain` 非空 → `rollback(本次快照)` + `result.auto_rolled_back=True`; guard 限单次执行 (Executor 无状态, 连续失败计数归 caller); 4 层 wiring (fe-core `execute_async`/`execute_streaming` 构造 guard → fe-pyo3 `auto_rollback_policy` dict→serde → Python `RollbackPolicy` Pydantic + `run()`/`run_streaming()` kwargs); fe-rollback HEAD 基线 bug 修 (stash SHA != HEAD 时 stash apply, 相等则 skip)
  - 实时遥测 (fe-telemetry 新 crate): `TelemetrySample{ts_ms,cpu_pct,mem_mb,gpu_pct?,gpu_mem_mb?,task_id?}` + `TelemetryConfig{interval_ms=100(10Hz),max_samples=0(无限)}`; `start_stream(cfg, rt::Handle)` 在 `BLOCKING_RT` 上 spawn sysinfo 采样任务 (`refresh_processes_specifics(pid, mem+cpu)`, 首帧 sleep 后采); 通道关闭/max_samples 达则停; GPU 默认 None (调用方注入), serde `skip_serializing_if`; 4 层 wiring (fe-core `telemetry_stream(cfg)` → fe-ipc `executor.telemetry_stream` 多帧 sample → fe-pyo3 `NativeTelemetryIterator` `__next__` block_on(rx.recv) → Python `telemetry_stream()` 生成器 yield `TelemetrySample`); never-type fallback 修 (显式 `TelemetrySample` 类型标注)
  - GUI scroll/drag/wait (fe-gui CGEvent 合成): `scroll` (dx/dy 像素, CGEvent scrollWheel 单位轴) / `drag` (from x,y → to x,y, mouseMove+leftMouseDown+move+leftMouseUp) / `wait` (seconds 睡眠, 测试辅助); +14 Rust 单元测试 + 14 Python GUI 测试
  - +3 fe-telemetry Rust 单元测试 (stream 产样/通道关闭停止/序列化) +1 fe-core +1 fe-ipc (UDS telemetry 3 帧) +5 Python auto-rollback 测试 +3 Python telemetry 测试 (native iter/wrapper/UDS)
  - 退出闸门: 105 Rust + 60 Python 测试全绿; clippy `--all-targets -D warnings` 净 (仅上游 block v0.1.6 future-incompat); fmt/ruff 净; maturin 构建
- **v1.5 完成**
  - **#12 — 诊断切片扩语言 (TS/Go)** ✅ 完成
    - fe-diagnostics `Slicer` 正则 4→9 覆盖 8 语言: 新增 `ts_re` (tsc 括号 `file.ts(l,c): error TSxxxx:`) / `ts_dash_re` (tsc watch `file.ts:l:c - error TSxxxx:`) / `bun_re` (Bun 小写 `error:` + 裸 `at`) / `go_panic_re` (`(?s)` 跨行 `panic: ... goroutine ... \tfile.go:line`, 取末栈帧) / `go_compile_re` (`file.go:l:c: msg` 无 `error:` 关键字)。新增 `extract_ts`/`extract_bun`/`extract_go_panic`/`extract_go_compile` 方法; `slice()` 排序 ts→python→node→bun→rust→go_panic→swift→go_compile (按扩展名/关键字互不冲突)。零新依赖 (纯文本行切片)
    - fe-security 白名单 +`go` +`tsc` (否则真实 `go build`/`tsc --noEmit` 被 Stage-2 拦截无 E2E)
    - +5 fe-diagnostics 单元测试 +1 白名单测试。真实工具链 E2E: tsc 7.0.2 `TS2322`/`bad.ts`/line 2 ✓; `go build` `compile error`/`main.go`/line 6 ✓; `go run` panic `panic.go`/line 7 ✓。诊断自动经 execute→ExecutionResult.diagnostics 流通 (exit_code!=0), 无 4 层 wiring
  - **#13 — GUI 更多动作** ✅ 完成
    - fe-gui `GuiAction` 9→16 变体: 新增 `double_click` (ax_label/ax_position, CGEvent 2× LeftMouseDown/Up, 第二击 `EventField::MOUSE_EVENT_CLICK_STATE=2`) / `right_click` (ax_label/ax_position, CGEvent RightMouseDown/Up + `CGMouseButton::Right`) / `hover` (ax_position, CGEvent MouseMoved 无按键) / `window_close` / `window_minimize` / `window_zoom` (bundle_id, AX 按钮属性 `kAXCloseButtonAttribute`/`kAXMinimizeButtonAttribute`/`kAXZoomButtonAttribute` → `press()`) / `window_resize` (bundle_id + width/height, 拖右下角 resize 把手 — 读 AXPosition+AXSize 算坐标, 复用 `drag()` CGEvent; 非 AXValueCreate 设 AXSize 避免新增 unsafe block, 留在既定 3 处 unsafe scope 内)
    - `resolve_click_position` helper 共用 click/double_click/right_click (ax_position 优先, 否则 ax_label→AX 树定位读 AXPosition; 无二者报错)
    - **4 层 auto-flow**: fe-core/fe-ipc/fe-pyo3 在 GuiAction enum 级反序列化后 dispatch — 新变体零 wiring 自动流通 (仅 fe-gui 改 enum+execute+方法+测试); Python `gui_action(action: dict)` 通用无 per-variant 逻辑
    - **0 新增 unsafe**: 全走 accessibility 0.2 safe wrapper (attribute/press) + core-graphics 0.24 safe wrapper (CGEvent/set_integer_value_field); 复用 fe-gui crate 级 `#![allow(unsafe_code)]` scope
    - +5 fe-gui Rust 单元测试 (serde 往返/snake_case/window 降级/pointer 降级/no-target) +2 Python 测试 (new_variants_degrade CI 路径 / pointer_variants_when_trusted TCC 路径; `_ax_access_trusted()` 探测分离 TCC Accessibility 与 Screen Recording 两权限)
    - 退出闸门: trusted 机 hover/double_click/right_click 带坐标 → `ok=True` (CGEvent posted); window_* 需真实 GUI 会话 (AX 窗口树) 沙箱内降级。116 Rust + 62 Python 测试全绿; clippy `--all-targets -D warnings` 净 (仅上游 block v0.1.6); fmt/ruff 净; maturin 构建
  - **#14 — 双向 IPC server-push (订阅/广播)** ✅ 完成
    - fe-ipc `BroadcastHub` (Arc 共享) — IPC broker 关注点, **fe-core Executor 保持无状态** (广播扇出不进 executor)。registry: sub_id → Subscriber{conn_id, channels, tx}; conn/sub counter AtomicU64; telemetry_task/screenshot_task `Mutex<Option<JoinHandle>>` lazy 启停 (0 订阅自退, 下次 subscribe 重启; 源方法取 `&self` 非 `self: Arc<Self>` — 避免自移后 `.take()`)
    - 连接 DUPLEX: `handle_conn` 拆 read_task (分发请求) + push_task (写 server-push 帧) 共享 `Arc<AsyncMutex<OwnedWriteHalf>>` (锁下行写原子); 每连接 `mpsc::channel<Value>(128)` push 帧 + oneshot close
    - 三广播源: **telemetry** (单一 `executor.telemetry_stream` 扇出, 10Hz 默认 `interval_ms=100`) / **stdio** (execute/execute_stream 处理器调 `hub.broadcast_stdio()` 扇出 chunk/done — **跨连接** A 订阅 B 跑命令 A 收推送) / **screenshot** (周期 `gui_action(Screenshot)` 采样 `spawn_blocking`, `screenshot_interval_ms=1000` 慢于 telemetry; TCC 未授权 → 帧 data.ok=false 不崩, 复用 fe-gui safe wrapper)
    - 推帧格式: `{"jsonrpc":"2.0","method":"executor.event","params":{"subscription_id":"sub-N","channel":..,"data":..}}` — **无 id** (notification 约定), 客户端按有无 id 区分响应 vs 推送。`collect_targets(channel)` 锁外 try_send (快照 sub_id+tx 后释放锁)
    - fe-ipc **0 新增 unsafe** (截图复用 fe-gui safe wrapper, crate 仍 `unsafe_code="deny"`)。fe-pyo3 无改动 — server-push 需运行中 server, 纯 Python UDS 客户端 `Subscription` 连接 `serve()` socket
    - Python `Subscription` 纯 Python UDS 客户端: `_open()` 连接+发 subscribe+读响应设 `_sub_id`; `__next__` 过滤 `executor.event` 帧匹配 sub_id, 跳过非 event 帧; `unsubscribe()` 发 unsubscribe+关 socket; `SUB_CHANNELS=("telemetry","stdio","screenshot")` 未知通道 `ValueError`。`FusionSandboxExecutor.subscribe(channels, *, sock_path, interval_ms, screenshot_interval_ms) -> Subscription`
    - +7 fe-ipc Rust 单元测试 (subscribe telemetry 推帧/missing channels -32600/unsubscribe 停推/stdio 跨连接广播 + 原有 health/unknown/malformed/execute/stream) +3 Python 测试 (subscribe telemetry 推帧/stdio 跨连接广播/未知通道 ValueError); 测试用 `UnixStream::into_split()` → `(OwnedReadHalf, OwnedWriteHalf)` 避借用后移
    - 退出闸门: 120 Rust + 70 Python (6 skip TCC) 测试全绿; clippy `--all-targets -D warnings` 净 (仅上游 block v0.1.6); fmt/ruff 净; maturin 构建
- **v1.5 完成** (#12 诊断切片扩语言 + #13 GUI 更多动作 + #14 双向 IPC server-push) — 120 Rust + 70 Python (6 skip TCC) 测试全绿; 10 crates; clippy `--all-targets -D warnings` 净 (仅上游 block v0.1.6 future-incompat); `cargo fmt --check` + `ruff check/format` 净; `maturin develop --release` 构建。零新增 unsafe (#13/#14 均走 safe wrapper)。下一步: v1.6 或按需。
- **审计 T1~T9 — 缺陷审计 (2026-08-24/25)** ✅ 完成
  - 跨 fe-security/fe-sandbox/fe-ipc/fe-tools/fe-rollback/fe-core/fe-pyo3+fe-telemetry/Python 层/fe-diagnostics 共 68 defects, 全修复: kill 升级 + killpg + 死锁/OOM 守卫, socket 0o600 + 行上限 + semaphore, 原子 NamedTempFile 写 + 全文件重写拒绝 + glob 逐命中校验 + grep 64MB 上限, git `reset --hard` 单步 + tag 前缀 snapshot_id + `is_valid_ref`, 前后 git-status diff (无误回滚) + streaming abort+timeout + worker_threads(1), 墙钟 ts_ms + Drop abort + `py.detach` 释放 GIL + fail-loud PyRuntimeError + serve 信号/清理, Subscription GC + stream 测试抗竞态, tail_lines 保 traceback 段头 + python_re 贪心最深帧 + swift_re 扩展名守卫。Commit `36e8790`。
- **审计 0825 — 商用集成审计 (2026-08-25)** ✅ 完成 — **FAIL → PASS**
  - 10 CRITICAL / 23 MAJOR / 4 MINOR。商用级集成 11 Blockers 落地 (commit `0341ccb`): B1 macOS seatbelt 运行时沙箱 (sandbox-exec 禁网 + 13 危险二进制), B2 read-path `validate_argv` + diagnostics 富化 guard, B3 `guard_path` canonicalize + `..` 永久 reject, B4 rollback path 接入 fe-security, B5 BLOCKING_RT worker_threads(1)→(N), B6 `run_streaming` 可取消 + kill 子进程, B7 `read_capped_line` chunked + in-loop cap, B8 file tools 大小上限 (64MB) + flock 原子写, B9 rollback registry + FNV-1a repo 标识 snapshot_id, B10 stdio 每订阅 scope 过滤 (跨租户隔离), B11 Pydantic `extra="forbid"` + Rust serde schema 同步。
  - 13 MAJOR/MINOR 扫尾 (#45): GUI wait 释放 GIL, kill grace 50ms→500ms, truncate 字节偏移, partial stdout 保留, exec semaphore, request multiplexing, glob cap+ignore, grep cap(2000)+max_depth(20)+ignore, apply_patch 多文件切分 + 聚合全文件重写拒绝, diagnostics 读 stdout (PTY 合并), telemetry 严格 `model_validate`, `replace_function` 无 grammar fail-loud `Err`, `Subscription` 可配 `idle_timeout`, `serve(path)` resolved-path + version 同步。
  - 出口: **223 Rust + 113 Python (6 skip TCC) 测试全绿**; clippy `--all-targets -D warnings` 净; `cargo fmt --check` + `ruff check/format` 净; `maturin develop --release` 构建。
- **v0.2.0 ~ v0.2.3 企业硬化** ✅ — v0.2.0 fe-shell 后台任务 API (poll 模型持久 shell 注册表, PR #16/#18) + v0.2.0 发布; v0.2.1~v0.2.2 架构 + 运维硬化 (M-ARCH-1 ShellRegistry 移出无状态 Executor + M-OPS-01 结构化 JSON 日志 + M-OPS-02 Prometheus 指标 UDS 导出 + M-OPS-06 跨层 trace_id + m-OPS-02 SIGHUP 热重载); v0.2.3 企业硬化发布 (审计 0826 CRITICALs + PR #19 + glob E1 规范对齐 #20)。审计 0826 (企业级商用): 10 CRITICAL + 15 MAJOR + 12 MINOR 全落地。审计 0827 (对抗性硬化): 18 CRITICAL + 18 LOGIC-BUG + 12 ARCHITECTURE + 7 PERFORMANCE + 12 MAINTAINABILITY = 67 findings, P0-P3 全落地 (分支 `fix/audit0827-p0-p3`, #94-#105)。架构审计 0827 (31 findings: 12C+17M+2MIN) + 架构 Batch 1-13 全落地 (ARCH-1..7, RUN-1..12, IMPL-1..12, PR #25)。出口随各版本: 419 Rust + 190 Python 测试全绿; clippy `--all-targets -D warnings` 净 (仅上游 block v0.1.6 future-incompat); fmt/ruff 净; maturin 构建。
- **v0.2.4 已发布** ✅ — 企业级可发布升级。产品就绪审计 (`audit/fusion-executor-audit-result-product-0827.md`, 基线 `9b96aeb`) 6 真 CRITICAL + 33 MAJOR/MINOR + D3-1 内联解释器网关, 全部落地 (16 批次, 分支 `fix/enterprise-upgrade-0828`)。要点: (1) **D3-1 内联解释器网关** — `python -c`/`node -e`/`ruby -e`/`perl -e` 默认拦截 (企业硬化, 防 agent 生成 payload); 受信调用方经 `with_allow_inline_interpreter(true)` opt-in。(2) **ARCH-1 seatbelt 默认 True** — 4 层对齐 (Rust serde `default_true` + executor.py + Pydantic), 漂移断言测试锁定。(3) **ARCH-2 resolved-path 白名单** — 二进制 basename 校验 + 绝对路径 `starts_with(trusted_bin_dirs)` (拒 `/tmp/python3` 同名投毒), venv bin 自动注册。(4) **D3-4 每任务 RSS watchdog** — sysinfo 轮询子进程树 RSS, OOM kill (exit -124, `oom_killed=true`), 因 Darwin RLIMIT_AS no-op。(5) **RUN-3 stream/exec 信号量分离** — 16 并发 exec + 64 并发 stream, 长流不饿死短命令。(6) **IMPL-7 prompt-injection sanitize** — 单一 chokepoint sanitize `file_path`/`raw_trace`/`error_type` (换行切分 + 注入模式中和 + 大小上限)。(7) **D4 perf** — LazyLock profile cache + 16KB 读取 + 广播 fast-path + exec_sem gauge + worker clamp(2,8)。(8) **ARCH-3 集成骨架** — `examples/08_integrate_fusion_code.py` + fusion-code 单向 issue (ARCH-7 调用方熔断文档化)。(9) **fe-pyo3 首批 Rust 单元测试** (D1-1 From 转换覆盖)。(10) 文档: 默认 socket `~/.fusion-executor/fe.sock`, 默认 bundle 白名单 (Terminal/TextEdit/Finder), 截图 Screen-Recording TCC 分离, NFS flock warn。跨工程 Issue #23 (fusion-guard Phase 3) 延期 — 超范围。出口: **476 Rust + 195 Python (6 skip TCC) 测试全绿**; clippy `--all-targets -D warnings` 净 (仅上游 block v0.1.6 future-incompat); fmt/ruff 净; maturin 构建。
- **v0.2.42 已发布** ✅ — tag `v0.2.42`，squash-merge 到 `main`。Issue #104（合成事件标记，fusion-osagent 语音控制抢占面消费）：executor 注入的每个 CGEvent 现在在 post 前都打上 `FUSION_SYNTHETIC_EVENT_TAG`（`0x465553494F4E3031`，ASCII "FUSION01"），写入 `CGEventField::EVENT_SOURCE_USER_DATA`，下游监听 tap（Swift/PyObjC `CGEventTap`）据此区分合成与物理输入——语音控制 abort watcher 不能被 executor 自己的注入自我抢占。fe-gui 全部 19 个 HID post 站点覆盖（前台 HID 路径 + #87 `post_to_pid` 后台路径）；字段对目标应用不可见；向后兼容（物理事件 `ud=0x0`，缺席可观测）。fe-pyo3 导出 `SYNTHETIC_EVENT_TAG`；`fusion_executor.SYNTHETIC_EVENT_TAG` 模块导出（原生值 + 非 native 导入回退字面量）。实测 macOS 26.6.2：ctypes CGEventTap 捕获 executor hover 与 keyDown/keyUp 均带 `ud=0x465553494f4e3031 src_pid=executor_pid`，209 个物理事件未标记。+1 Rust +1 Python 测试。542 Rust + 418 Python 绿。
- **v0.2.41 已发布** ✅ — tag `v0.2.41`，squash-merge 到 `main`。Issue #102（可扩展 GUI bundle 白名单，fusion-osagent 提出）：新增 `extra_allowed_bundle_ids` 构造参数，把指定 bundle（如 `com.apple.systempreferences`）追加到 RUN-12 默认安全集，替代一刀切的 `disable_bundle_allowlist=True`——保持受限默认的同时放行指定第一方应用。`GuiConfig::with_extra_bundle_ids`（去重，绝不变为无限制 None）；设置 disable 标志时忽略。实测：System Settings hover 默认被拒，加 extras 后放行。+1 Rust +1 Python 测试。541 Rust + 418 Python 绿。
- **v0.2.40 已发布** ✅ — tag `v0.2.40`，squash-merge 到 `main`。Issue #100（无 `kAXPressAction` 的 AX 元素 HID 定点点击回退，fusion-osagent 报告）：缺少按压动作的元素（Finder 文件/列表行、侧栏项、桌面图标、多数表格行）此前点击报 `click-target-no-press-action`；`click()` 现回退到元素中心（`AXPosition` + `AXSize/2`）的 HID 点击，新增 `hid_click_at` 助手（MouseMoved + LeftMouseDown + LeftMouseUp，HID tap，与 `right_click`/`hover` 同一 CGEvent 模式）。无 `AXPosition` 仍 fail-closed。仅前台生效——后台 pid 定向路径（issue #87）保持纯 AXPress；C-13 前台应用守卫不变；能力矩阵不变（schema 仍为 2）。macOS 26.6.2 实测：Finder 桌面图标（AXImage，无 AXPress）经 `ax_position` 点击 `ok=true`，选中项变化（修复前 `click-target-no-press-action`）。+1 个不依赖信任的单元测试。540 Rust + 417 Python 绿。
- **v0.2.39 已发布** ✅ — tag `v0.2.39`，squash-merge 到 `main`。Issue #93（ScreenCaptureKit 连续帧流 + 两级变化门控，osagent 连续感知面 Phase 1）：`FrameStream`（`python/fusion_executor/frame_stream.py`）— 1x 逻辑点 BGRA 采集（采集坐标 == VLM grounding 坐标 == CGEvent 点击坐标 == overlay 坐标），内容过滤器排除自身 pid 窗口（零自采集；#95 overlay 在 WindowServer 层经 `NSWindowSharingNone` 二次排除），`start(callback)`/`stop()` 生命周期。两级门控：SCK dirty-rects 跳过合成器未变帧，4x 步长 NumPy tile diff 滤除光标闪烁噪声；< 0.08% 变化面积丢弃，0.08–35% 增量脏区发射，> 35% 或 2000ms 停滞或前台切换发全帧 keyframe。macOS 26 实测怪癖：样本投递必须经 `addStreamOutput` 显式注册 dispatch queue（仅 delegate 的 init 不报错但永不回调）、元数据在 sample-attachments 数组（`CMGetAttachment` 在 macOS 26 返回 None）、`SCFrameStatusComplete == 0`、默认 420v 像素格式需显式设 BGRA fourcc、无 CoreVideo pyobjc wheel（ctypes 读 CVPixelBuffer）。TCC fail-closed。实测：7 秒含应用切换会话 33 发射 / 23 丢弃，脏区 ROI 精确到区域。+16 测试（importorskip 保持 CI 封闭）；新增 `osagent` optional extra（numpy + SCK bindings）。无 Rust 改动。539 Rust + 406 Python 全绿。
- **v0.2.38 已发布** ✅ — tag `v0.2.38`，squash-merge 到 `main`。Issue #95（不抢焦点的透明覆盖层，osagent 非阻塞反馈面 Phase 1）：`OverlayManager`（`python/fusion_executor/overlay.py`）+ 辅助子进程 `python -m fusion_executor._overlay_app` + `_overlay_ui.py` — 高亮框、确认对话框、状态气泡，绝不抢焦点且对屏幕采集不可见。采用辅助子进程架构，因为 macOS 26 对非主线程的 NSApplication UI 直接陷阱（`NSUpdateCycleInitialize() is called off the main thread`，崩溃报告验证）；AppKit run loop 跑在子进程主线程上，管理器经 stdin/stdout 以 JSON 行通信（req_id 匹配响应、确认事件流式上抛、EOF 拒绝所有等待方、进程边界崩溃隔离）。窗口：无边框 `NSStatusWindowLevel`（25/26）、join-all-spaces + full-screen-auxiliary、Accessory 策略永不激活、除确认按钮外 `ignoresMouseEvents`、`sharingType = NSWindowSharingNone`（`kCGWindowSharingState = 0`，采集排除 — 与 #93 零自采集过滤器配套）、翻转内容视图对齐采集 + CGEvent 逻辑点坐标、高亮 TTL 清扫。macOS 26.6.2 实测：高亮 + 确认 + 状态气泡上屏且 CGWindowList 边界与输入左上坐标一致，前台应用不变，`clear_all()` 同步返回，干净停止；合成跨进程点击到不了 status 层窗口（与 #94 键盘投递同一净化机制），物理点击走 AppKit 标准路径 — 确认链路由 dispatch + 传输层单元测试覆盖。+11 测试。无 Rust 改动。539 Rust + 406 Python 全绿。
- **v0.2.37 已发布** ✅ — tag `v0.2.37`，squash-merge 到 `main`。Issue #94（human-first HID override 监听器，osagent 全双工人先中断面 Phase 1）：`HidOverrideWatcher`（`python/fusion_executor/hid_override.py`，纯 Python，Executor 保持 stateless M-ARCH-1）— listen-only `CGEventTap`（ctypes 后端，独立 `CFRunLoop` 线程；pyobjc 无法分发 `CGEventTap` 回调，实测静默不回调）在事件回调内同步置本地 SUSPENDED 锁存（中断路径无 IPC）：物理鼠标位移 > 30px（窗口化累加器，750ms 空闲重置）或 500ms 内双击 Esc 触发；仅显式 `resume()` 解除，绝不超时自动恢复；锁存后发 `on_trigger(reason, ts_ms)` 通知。自身注入事件经 `kCGEventSourceUnixProcessID` 归因，绝不触发。TCC fail-closed（tap 安装失败抛错并给出 Input Monitoring + Accessibility 指引）。与 `ExecutionGate`（issue #91）组合：新增可选 `suspend_check`，在 lease/epoch 判定之前检查（拒绝原因 `human_override`；回调抛异常按挂起处理，fail-closed）。macOS 26.6.2 实测：session tap 安装 + 干净停止，跨进程投递鼠标位移在 36px 累计点触发 `mouse_displacement` 锁存，500px 自投递不触发；合成跨进程键盘投递在 macOS 26 不经过 tap（表现为 `kCGEventNull`）— Esc 由同一管线的单元测试覆盖，物理键盘走标准硬件路径。+15 测试。无 Rust 改动。539 Rust + 383 Python 全绿。
- **v0.2.36 已发布** ✅ — tag `v0.2.36`，squash-merge 到 `main`。Issue #91（execution gate 采纳，来自 fusion-console auto-business execution-gateway Task 12）：`ExecutionGate` — 下游 GUI/浏览器动作的持久化 lease/epoch 门禁。绑定 `{session_id, epoch, lease_id, operation_id, step_id, expires_at}` 在 enqueue/dequeue/pre_effect 三段核对；撤销先封禁 epoch 再取消（审计事件顺序有断言）；队列在 worker 启动前持久化（atomic tmp + fsync + rename + dir fsync，worker 死亡不丢已排队动作；取消 = 墓碑，绝不静默移除）；重复 step id 幂等且撤销后绝不重放；未知/过期/封禁 fail-closed 且拒绝原因可审计；flock + 进程内锁限时，决策前重载兄弟进程写入。纯 Python 库，Executor 保持 stateless M-ARCH-1；暂未接线 execute/gui_action — 生效调用点在消费方接线（调用方契约归 fusion-console Task 12 验收）。+13 测试。539 Rust + 375 Python 全绿。
- **v0.2.35 已发布** ✅ — tag `v0.2.35`，squash-merge 到 `main`。Issue #89（后台目标 bundle 解析回退，#87/#84 后续，解除 fusion-osagent E3 追赶路径）：app 级 `AXBundleIdentifier` 读取失败时，`background_target_bundle()` 回退到 `NSRunningApplication.runningApplicationWithProcessIdentifier(pid).bundleIdentifier`（非 AX，LaunchServices）— 与 #84 前台路径同一失效表（macOS 26.5 上有效 pid 报 `kAXErrorAttributeUnsupported`），此前开启白名单时所有 pid 定向后台写均被 fail-closed 拒绝（`background-target-unresolved`）。两条路径都失败仍 Err — C-13 保持 fail-closed（死 pid 拒绝，错误信息点名两条失败路径）。macOS 26.6.2 实测（Finder 前台不变）：对非前台 TextEdit 做 pid 定向 `type_text` → 开白名单下 `ok=true`，回读 `FE89MARKER`。+2 Rust 测试。539 Rust + 366 Python 全绿。能力矩阵不变（schema 2）。
- **v0.2.34 已发布** ✅ — tag `v0.2.34`，squash-merge 到 `main`。Issue #87（后台写模式，解除 fusion-osagent 后台模式 / 阻塞项 E3）：写类 `GuiAction` 的 `click`、`type_text`、`key_press` 新增可选 `target_pid` — AXPress / AX `set_value`（保留 M-SEC-04 安全输入域门禁）/ `CGEventPostToPid` 将操作直达指定非前台应用，不移动宿主指针、不改变前台、不抢焦点。C-13 bundle 白名单作用于目标应用；pid 无法解析时 fail-closed 拒绝（`background-target-unresolved`）。省略 `target_pid` 保持前台路径不变。`capabilities()` `schema_version` 1→2：三个实测验证的动作翻转为 `background_write=true`+`requires_focus=false`；其余保持证据优先的 false。**Scroll 已实测并否证** — pid 定向滚轮事件无法滚动非前台应用的溢出文档（TextEdit，dy=15/30/-30，可见范围不变）；scroll 保持 `background_write=false`，不设 `target_pid` 字段。macOS 26.6.2 实测证据（全程 Finder 前台不变）：后台 AXPress 关闭后台 TextEdit 窗口（文档 1→0，自动保存落盘）、`set_value` 替换其文本（回读 `MARKER87`）、投递 `Delete` 组合键完成编辑（`MARKER87`→`MARKER8`）。core-graphics 启用 `elcapitan` feature（安全 `post_to_pid`，0 新 unsafe）。+4 Rust +4 Python 测试。537 Rust + 366 Python 全绿。
- **v0.2.33 已发布** ✅ — tag `v0.2.33`，squash-merge 到 `main`。仅测试补丁（PR #86，#85 / issue #84 的后续）：`gui_action_batch_sequential_collects` trusted 分支断言改为机器无关 — 修复 v0.2.32 发布 commit 上 main CI 的失败（受信 AX 机器上，仅当前台应用通过 C-13 白名单时未定向 Click 才报错；被 C-13 拒绝的应用返回 `Ok(ok:false)`）。测试现断言机器无关契约：click 绝不报 `ok:true`；`Err` 或 `Ok(ok:false)` 均有效。无产品代码改动。534 Rust + 358 Python 全绿。
- **v0.2.32 已发布** ✅ — tag `v0.2.32`，squash-merge 到 `main`。Issue #84（macOS 26.x fe-gui 前台应用解析失效，阻塞 fusion-osagent live GUI AX 验收）：systemwide `AXFocusedApplication` 读取在完全受信会话下持续返回 `kAXErrorCannotComplete` (-25204)（26.6.2 复现，重启不清除；仅该属性坏）。按 issue 建议方式修复 — 视为"回退"而非"拒绝"：`focused_app()` 在 systemwide 读取失败时经 `NSWorkspace.frontmostApplication`（bundle+pid）+ `AXUIElementCreateApplication(pid)` 解析前台应用；`focused_app_bundle()` 在 app 级 `AXBundleIdentifier` 读取失败时同样回退到 NSWorkspace bundle id。两条路径都失败仍返 Err — C-13 保持 fail-closed。新依赖 `objc2`/`objc2-app-kit`（workspace 既有依赖，此前未用；0 新 unsafe）。macOS 26.6.2 实测：inspect_tree ok、C-13 白名单通过、key_press 越过 C-13 到达按键校验。+2 Rust 测试；顺带修复 trusted 主机上 batch 测试的潜在 flake。534 Rust + 358 Python 全绿。
- **v0.2.31 已发布** ✅ — tag `v0.2.31`，squash-merge 到 `main`。Issue #82（能力诚实的主机后台执行，消费方：fusion-osagent computer-use runtime Task 8）：只读 GUI 能力矩阵查询 — `executor.capabilities` UDS 方法 + `FusionSandboxExecutor.capabilities()` 返回 `{schema_version: 1, actions: {name: ActionCapability}}`，逐动作显式元数据（`background_read`/`background_write`/`requires_focus`/`guest_ax`/`idempotency_support`），替代单一乐观全局标志。fe-gui `GuiAction::capability()` = 穷举 match（新增变体未分类即编译错误）+ `gui_capability_matrix()` 覆盖全部 20 个变体。诚实优先：真实应用证据出现前 `background_write=false`、`idempotency_support=false`；读操作（`screenshot`/`inspect_tree`/`display_info`/`wait`）`background_read=true` + `requires_focus=false`；16 个输入/前台操作 `requires_focus=true`。4 层接线（fe-gui → fe-core → fe-ipc → fe-pyo3 → Python `_STRICT` 模型）。+3 Rust +7 Python 测试。仅测试修复：fe-security `guard()` 信任 PATH 实际解析的 `node` 目录（DevEco-Studio 自带 node 在开发机上打红 4 个用例）。
- **v0.2.30 已发布** ✅ — tag `v0.2.30`，squash-merge 到 `main`。Issue #80（软件工厂管线的交付产物构建器，消费方：cowork 交付节点 → fusion-site 交付卡 fusion-site#198）：`ArtifactBundleBuilder` + `ArtifactBundleConfig`（`python/fusion_executor/artifact_bundle.py`）— docker build + 可选推送到配置的 registry，`artifact-manifest.json` 记录 registry 验证过的镜像 tag + digest（distribution v2 探测，docker 29 的 OCI index Accept），install.sh/readme/部署清单的 sha256 指纹，可选 openssl 签名块（发货前自验签），manifest_sha256。tag 在产物记录与下游渲染间字节一致（plan ruling A2）；未推送镜像 = manifest 无 `image` key（负路径可机检）。+12 测试，含 live registry:2 E2E。
- **v0.2.29 已发布** ✅ — tag `v0.2.29`，squash-merge 到 `main`。Issue #78（源码英文化第二批，monorepo 全仓批次见 fusion#9）：37 个源文件共 5778 行未标记 CJK 翻译为英文 — 注释、docstring、日志/错误/panic 消息、thiserror 字符串、`security_reason` 字面量、CLI 帮助文本；测试断言同步翻译。行为字节级不变（正则/seatbelt 语法/git 参数/wire key 均未动，token 流 diff + 全量测试套件验证）。15 行按 issue 的 `# i18n: user-facing` 标记策略保留中文（validate_docs.py 34 条 FORBIDDEN_ZH 检测模式、2 处 laya 全角冒号正则、8 处多字节 UTF-8 fixture）。残留未标记 CJK = 0；全部门禁绿。
- **v0.2.28 已发布** ✅ — tag `v0.2.28`，squash-merge 到 `main`。Issue #75（沙箱化 code-mode 执行后端，实现 harness `CodeExecutor` 协议，fusion-harness#50）：`SandboxedCodeExecutor` + `CodeSandboxProfile`（`python/fusion_executor/code_executor.py`）— 模型生成的 Python 在子进程里跑，经 `FusionSandboxExecutor.run` 拉起（安全守卫 + seatbelt 默认禁网 + rlimit + RSS watchdog + 超时，覆盖整个脚本运行）；stub 调用桥（namespace 把 stub 名映射到真实工具 callable，子进程经原子重命名的 JSON 文件桥发起 stub 调用，父进程对真实 callable 服务）；失败回滚 = 执行前 git 快照 + `git clean -fd` 清扫（仅 `reset --hard` 清不掉幻觉脚本新建的未跟踪文件；工作区约定为专用 scratch checkout）；错误 traceback 载荷：`CodeExecutionError` 的 `str(exc)` 携带子进程完整 traceback，harness 错误回路把它以 `CodeExecutionError: <traceback>` 形式作为下一条模型消息回灌。弱模型爆炸半径：幻觉代码被沙箱 + 回滚兜住，绝不逃逸（禁网已实测）。对着真实 `fusion_harness.code_mode.CodeModeTurn` 做 live E2E：happy path、错误回路 payload 契约、外层自修复重试、回滚清扫、seatbelt 禁网全过。+15 Python 测试（CI 按约定用进程内 fake 保持 hermetic）。无 Rust 改动。**529 Rust + 339 Python (3 skip) 测试全绿**；clippy/fmt/ruff 净；maturin 构建通过。
- **v0.2.27 已发布** ✅ — tag `v0.2.27`，squash-merge 到 `main`。Issue #73（CI 效率改造，meta dahai80/fusion#2）：两个 workflow 加 `concurrency` cancel-in-progress（陈旧 macos run 不再堆积占容量）、ci.yml 加 `paths-ignore **.md`（纯文档提交跳过测试 job）、python job 补 `cache: pip`。sharding 与 nightly 分级评估后不实施（理由见 PR #74）。时长：python job 5:20-6:00 → 3:58，rust 6:00-10:51 → 5:29。仅改 workflow，无产品代码、无测试改动。
- **v0.2.26 已发布** ✅ — tag `v0.2.26`，squash-merge 到 `main`。Issue #69 验收项（iOS 触摸注入）解决：新增 `inject_touch(session_id, x, y, action="tap"|"swipe", x2, y2, duration_ms)`（`DemoSessionManager`）。iOS 走 idb（XCTest UI 自动化栈），executor 全权管理 companion 生命周期（`_ensure_companion` 拉起 `idb_companion --udid <udid> --only simulator`、从日志解析 grpc 端口、`idb connect localhost <port>`，`_stop_companion` 在 `end_session` 收割）：无自管生命周期时 idb CLI 会复用 HID 连接已失效的旧 companion（`dtuhidd connection invalidated`）或报 `Failed to connect to companion` — 均实测复现并修复。Android 会话对称支持 `adb shell input tap/swipe`。真机模拟器实测：tap 稳态往返 ~327ms（首跳 ~5.3s 为 HID 握手），swipe 验证通过；非 fe-gui 原生 <30ms 指标 — 这是走 XCTest 的演示会话远程注入路径。参数前置校验（action 白名单、坐标非负、swipe 必须给 x2/y2）、`[touch]` 延迟日志、缺工具显式报错附安装命令。+6 Python 测试（companion 生命周期由 live 类覆盖，CI 门控跳过）。无 Rust 改动。**529 Rust + 339 Python (3 skip) 测试全绿**；clippy/fmt/ruff 净；maturin 构建通过。
- **v0.2.25 已发布** ✅ — tag `v0.2.25`, 合入 `main`。Issue #69 (demo 宿主流化 + Android kind + 计量核验 — 按设计部分落地, 受阻项如实记录): **流化** — `open_stream(session_id)`: iOS kind 提供 MJPEG 流 (stdlib ThreadingHTTPServer + `simctl io screenshot` 快照循环写临时文件, URL 发放前 bind 等待, 重复调用幂等), web kind 核验并返回演示应用自带流页面 URL (`stream_path` 主动声明, 如 noVNC `vnc.html`); 明确不是 ~120ms WebRTC 验收目标 — iOS 触摸注入无公开 simctl API (需 XCTest 栈), MJPEG 延迟 ~0.5-1s (上游阻塞, 已记录); **Android kind** — `kind="android"`: Linux demo 宿主 + `/dev/kvm` 预检 (非 Linux 显式报错, 绝不静默), docker `--privileged` 模拟器容器, `adb connect` + boot-completed 轮询 (600s) + 可选 APK 安装 + monkey 启动, `max_android` 容量旋钮, 拆除 `docker rm -f` (数据烧毁); live 验证受 Linux+KVM 宿主阻塞 (仅代码路径 + 预检测试); **计量** — `session_cost(session_id)` 从 0o700 state 读会话自有 fk- key, 查网关 `GET /v1/cost` (own-key scope); live E2E 经真实网关端到端验证: demo 会话 → scenario 注入 → 容器内 curl (stream 模式) → fk- key → `/v1/cost` 出现 `by_key` 条目 + tokens > 0 → key 撤销; 验证中发现网关缺口并提上游 (fusion-gateway#639: non-stream chat 不记账)。+12 Python 测试。**529 Rust + 321 Python (2 skip) 测试全绿**; clippy/fmt/ruff 净; maturin 构建。Issue #69 保持 open (WebRTC ~120ms + 触摸往返、Android live 验证受平台 API/硬件阻塞)。

- **v0.2.24 已发布** ✅ — Issue #68 (会话级 demo 宿主编排: web compose + iOS Simulator + stub scenario 注入; fusion-executor 拥有会话级 demo 工作负载生命周期, supervisor 不参与 — 只管长驻 daemon)。新增 `DemoSessionManager` + `DemoSessionConfig` (`python/fusion_executor/demo_sessions.py`): **web kind** — 每会话隔离 docker compose 栈 (唯一项目名 + 注册 demo 段 11600-11669 端口 + 健康门禁, 复用 `PreviewStackRunner.up` 新增 `extra_env` 透传), TTL 倒计时 → 拆除 + 数据烧毁; **scenario/stub 层** — `inject_scenario` 经 `docker compose exec` 回放样例录制 fixture, 每次注入记 `[stub] <事件> -> fixture` (demo 路径绝不调真实第三方 API); **iOS kind** — `xcrun simctl` boot + 可选 install + launch + shutdown, 并发上限 2, 持久化队列带位置 + ETA + daemon dispatcher, 短 TTL 15 分钟; **每会话 LLM 归因** — `FUSION_LLM_API_KEY` (fk- key) + `FUSION_LLM_BASE_URL` → 网关 :11432 (唯一计量点); `get_session`/`end_session`/`rollup` 健康徽章 (healthy/maintenance/unknown); 库 API (HTTP 面归消费方)。live E2E: web up → 健康 → scenario 注入 (stub 可访问 + `[stub]` 日志) → 拆除 → 跨会话烧毁验证; iOS 双模拟器并发 + 队列位置 + 干净关闭; 端口在 demo 段内。+9 Python 测试 (无 docker daemon / xcrun 时 live 类跳过)。延后上游 (follow-up issue): WebRTC/noVNC 流化、Android 模拟器容器、网关 /v1/cost 计量核验。**529 Rust + 309 Python (2 skip) 测试全绿**; clippy/fmt/ruff 净; maturin 构建。Issue #68 关闭 (核心生命周期; 流化见 follow-up)。
- **v0.2.23 已发布** ✅ — Issue #65 (自动化沙箱预览栈, 配套 fusion-cowork#422 match 节点; owner 指派: 沙箱部署演示是 executor 能力)。新增 `PreviewStackRunner` + `PreviewProject` (`python/fusion_executor/preview_stack.py`): 每项目 compose overlay (有序 `compose_files` base→overlay + `profile`), provision = clone (https 带 ssh 回退) / `git pull --ff-only`, `docker compose up -d --build` 注入 `PREVIEW_HOST_PORT`/`PREVIEW_SERVICE_PORT` env, 经项目自带 `seed_cmd` 通过 `docker compose exec` 注入合成演示数据 (绝不用真实客户数据 — business 红线 6), URL 发放前健康检查门禁 (urllib 轮询; 不健康栈自动拆除, 不发 URL), 预览 URL `http://127.0.0.1:<host_port>/`, TTL 自动拆除 (daemon timer) + 显式 `teardown`/`teardown_all`, 端口占用预检 (显式失败), 状态持久化 `<workspace>/<name>.json`, 幂等 `up`, `notify` 钩子供就绪通知 (邮件通道归消费方 — cowork cow#404)。仅库 API (无 CLI) — cowork 流水线消费。端口隔离: 只绑 127.0.0.1 未注册测试端口, 本仓无新业务端口 (check-ports 不变)。live E2E 验证: fixture 仓库 (nginx:alpine + overlay profile) 全生命周期 — up → 健康 200 → 合成 seed 文件可访问 → 幂等重 up → 拆除干净 (0 残留容器); 不健康自动拆除验证。+8 Python 测试 (`test_preview_stack.py`, docker daemon 不可用时 live 类跳过)。无 Rust 变更。**529 Rust + 300 Python (2 skip) 测试全绿**; clippy/fmt/ruff 净; maturin 构建。Issue #65 已关闭。
- **v0.2.22 已发布** ✅ — Issue #64 (演示/测试环境沙箱: 每 guest 跑一个 ai-* app, LLM 调用走宿主网关)。(1) **`DemoEnvRunner`** (`python/fusion_executor/demo_env.py`) — provision (clone https 带 ssh 回退, 共享 venv 用 `sys.executable -m venv`, 有 `pyproject.toml` 就 `pip install -e`), 用 app 自带 `start.sh` 启动 (缺失 → 显式 `DemoEnvError` + 手动启动提示, 绝不静默跳过), `up`/`status`/`stop` 幂等动作, 单 app per guest 策略 (运行中第二次 `up` → 报错; 同 repo 重复 up → 幂等同 shell_id), stop 后 stale 状态可复用, 宿主网关探测 (`/healthz` 再 `/v1/models`, 标准库 urllib) 仅提示性 — 网关不可达 app 照常启动。app 进程走 `shell_start`, `SandboxProfile(network="allow", filesystem="deny_write")` seatbelt + env 接线 `FUSION_LLM_BASE_URL`/`FUSION_MLX_URL` → 宿主网关 + `VIRTUAL_ENV` → guest venv。状态持久化 `<workspace>/state.json` (原子写)。CLI: `--demo-up REPO_URL` / `--demo-status` / `--demo-stop` (+ `--demo-workspace` / `--demo-llm-url` / `--demo-env K=V`)。(2) **`shell_start` 增加可选 per-shell `sandbox: SandboxProfile`** — 4 层增量接线 (fe-shell `ShellStartParams.sandbox_profile` → `SandboxConfig`, fe-ipc serde 参数, fe-pyo3 PyAny 桥, Python kwarg; `None` 字节级等价旧行为)。live E2E 验证: up 经 seatbelt 端到端拉起 app (clone+venv+start.sh 白名单放行), env 接线在 app 输出尾部可见, status/stop 镜像, 幂等 up, 单 app 拒绝, 无 start.sh 显式失败, 探测不可达不阻断。+10 Python 测试 (`test_demo_env.py`) + 2 fe-shell Rust 测试; `sandbox=None` 时无 Rust 行为变化。**529 Rust + 292 Python (2 skip) 测试全绿**; clippy/fmt/ruff 净; maturin 构建。Issue #64 已关闭。
- **v0.2.21 已发布** ✅ — fusion docs-system v1.1 落地 + CI 解堵。(1) **docs-system 契约** — 新 `docs/` 网格 (`product-page` / `get-started` / `api-reference` / `config-reference` / `troubleshooting` / `guides/` / `api-protocol-reference`), 既有 markdown 文档加契约 frontmatter, 新增 `AGENTS.md`, `ci/validate_docs.py` (frontmatter + 链接校验, 仅标准库), `.github/workflows/docs.yml`。网格分类: platform x service。(2) **CI runner 标签** — 两 job `macos-14` → `macos-latest` (macos-15), 解除退役 runner 标签排队堵塞。(3) **fe-security resolved-path 检查** — 信任 `/opt/homebrew/opt/rustup/bin` (Homebrew rustup shim 目录; macos-15 runner PATH 下裸 `cargo` 解析到这里, 排在 `/opt/homebrew/bin` 之前; 与 Homebrew prefix 同信任级)。无 API 变更, 无 Python 行为变化。161 fe-security Rust 测试全绿; fmt/ruff 净; maturin 构建。
- **v0.2.20 已发布** ✅ — Issue #60 (P1: 采用 `fusion_core.config` 单点配置解析, config Phase 2.2)。(1) **key/URL 单点解析** — `LayaToolSelector` HTTP 后端 + bench 脚本 + AC8 测试改走 `from fusion_core.config import client_key, default_mlx_base_url` (显式 `api_key`/`mlx_url` kwargs 仍优先); 删除手写模块级 env 读取。按 config-conventions §2/§3: 本仓不自抄 `_resolve_*` 函数, 无 secret 默认值字面量 — dev 缺 key = `""` + 一次性 warning, `FUSION_PROFILE=prod` 缺 key = `RuntimeError`。(2) **删除硬编码 `"fg-admin-key"` 兜底** — fusion-mlx 无服务端 key 时允许匿名 localhost 访问, `client_key()` 迁移期别名链保持已配置 key 场景行为不变, 该字面量兜底是死代码且违反规范。(3) **依赖接线** — `pyproject.toml` 加 `fusion-core>=0.7.0` (bare 约束, 同 fusion-rag; 本地 monorepo 由共享 venv editable 安装满足); CI 在 maturin 前显式装 git pin `dahai80/fusion-core@v0.7.0`。(4) 范围护栏: executor.py 的 guard socket env 读取**不**迁移到 `default_guard_sock()` — 该函数恒返路径, 会把文档化的 guard 默认 OFF 翻成 ON。+8 Python 测试 (`test_config_resolution.py`, 无模型依赖, CI 可跑)。验收全过: workspace `scripts/check-env.py` 本仓 0 非 baseline 发现; `grep -rn 'def _resolve.*key'` 空; dev 行为无变化。**528 Rust + 282 Python (2 skip) 测试全绿**; clippy/fmt/ruff 净; maturin 构建。Issue #60 已关闭。
- **v0.2.19 已发布** ✅ — Issue #57 (共享异步批量任务服务, ai-speech-exam gap G5 提出)。新增 `fusion_executor/task_service.py`: `TaskManager` + `RetryPolicy` + `TaskState` + `TaskStatus` — 提交批量任务返 `task_id`, 轮询状态/进度, 状态机 queued → running → done/failed/cancelled, 重试指数退避 (完整策略持久化 `retry_json`), 失败原因记录, 结果导出/报告 JSON, 取消 (排队中/运行中 shell/运行中 async)。shell 任务走 `shell_start`/`shell_output`/`kill_shell` (继承安全守卫 + seatbelt + 进程树 kill, 超时强制, `TASK_PROGRESS:` stdout 进度协议); async 任务进程内协程 + 可选 `report_progress` 回调 (重启后 fail-fast "async factory lost")。SQLite 持久化 `<data_dir>/tasks.db` 跨重启。设计: 纯 Python 层 (Executor 保持 stateless, M-ARCH-1), 进程内库 — 无新端口/daemon, 无 httpx 依赖; 宿主应用自做 fusion-identity 鉴权 (进程边界 = 信任边界)。无 Rust 变更。+21 Python 测试 (`test_task_service.py`); 示例 `examples/11_task_service.py` 实跑验证。**528 Rust + 274 Python (2 skip) 测试全绿**; clippy/fmt/ruff 净; maturin 构建。Issue #57 已关闭。ai-speech-exam 无 git 仓库 — G5 迁移 (过渡队列 → `TaskManager`) 由该项目侧自行跟踪, 非 GitHub issue。
- **v0.2.18 已发布** ✅ — issues #53/#54/#55 (laya E2E 后续)。**#54 (bug) — 参数提取把完整 prompt 当 command → security guard 拒**: regex 不跳填充词, `"run the command echo hello world"` 提取 `command="the command echo hello world"` → guard 拒 binary "the"。修复 (确定性, Rule 5): 提取 regex 跳过 `(the|a|an|this|that|following) (command|cmd):?` 前缀 + `_strip_filler_prefix` 兜底 (嵌套填充 ≤3 层, 真实命令不剥); `_regex_extract` 加 `re.MULTILINE` 行尾锚定 — agent loop 步骤 2+ 回灌的 result feedback 文本不再污染提取参数 (原 `$` 匹配串尾 → command 逐轮膨胀, 同工具终止永不触发)。真实 E2E 验证: `agent_run('run the command echo hello world')` → 步骤 1 执行 `echo hello world` (exit 0), 步骤 2 同工具同参数 → 终止 completed。**#53 (enhancement) — 以已实现关闭**: 仓库从未用 `router_questions()`/`_DOMAIN_TO_TOOL` domain 映射 (grep 验证) — `select_tool` 直接把工具白名单作为 laya `choice` criteria (issue 提议的修复=现有设计); bench 91.7%/12-case + 实测 6/7; 描述调优实验反而更差 (shell_exec "run pytest" 翻到 none 0.53) — 残留 miss 是 laya 421M 模型质量。**#55 (caveats) — 已文档化**: 指标定义 (PRD "99.9% 工具执行成功" = 结构完整性, 准确率另列), 无 `content` 槽位 by design (laya 分类器非生成器 — 编辑内容由调用方/LLM 提供), Metal 争用→优先 HTTP 指引。+3 Python 测试 (filler-strip + MULTILINE 锚定 + 真模型 decide)。**528 Rust + 269 Python (3 skip) 测试全绿**; clippy/fmt/ruff 净; maturin 构建。
- **v0.2.17 已发布** ✅ — AC8 laya 测试 flaky-skip 修复 (仅测试代码, 无生产代码变更): `test_warm_latency_under_15ms` 捕获 `httpx.RequestError` (广于 `ConnectError` — 覆盖 TimeoutException/ReadError) + 探活超时 1.0→3.0s; `test_http_backend_latency_under_15ms` 探活 `status_code != 200` 时 skip (422/503 模型加载期间误报失败)。环境有效时测试仍验证 AC8 <15ms; skip 是诚实环境护栏。
- **v0.2.16 已发布** ✅ — #46 AC8 延迟测试诚实修复。根因: `test_warm_latency_under_15ms` (python 后端, in-process MLX eval) 在 fusion-mlx 运行时测得 ~110-140ms — **MLX Metal device 多模型争用** (fusion-mlx 已加载模型与 in-process laya eval 争用同一 Metal device, 延迟膨胀 15-20x)。非 laya 延迟回归 — fusion-mlx 停止时 python 后端 p50=7.2ms (满足 AC8 <15ms)。v0.2.12 同样 114ms (同争用); CI 跳过 laya 模块 (无模型缓存) 故从未捕获。(1) `test_warm_latency_under_15ms` 检测 fusion-mlx 运行 → skip (隔离 AC8 测量免设备争用)。(2) 加 `test_http_backend_latency_under_15ms` (AC8 经 HTTP, 生产默认, 无 server 时 skip)。(3) 基准脚本记录 `backend` 字段 + fusion-mlx 争用检测告警。(4) 重生成 `benchmarks/results/laya-tool-selection/report.json` (backend=http) — laya 91.7%/p50=6.2ms vs LLM 91.7%/p50=477ms。**528 Rust + 260 Python (8 skip) 测试全绿**; clippy/fmt/ruff 净; maturin 构建。
- **v0.2.15 已发布** ✅ — #46 再开 (agent loop 未接线 + 99.9% 偷降 + 无 LLM baseline 证据) 修复。(1) **AgentLoop 接进 `FusionSandboxExecutor.agent_run()`** — 生产路径: `executor.agent_run(request, *, max_steps=8, backend="http", ...)` 内部构造 `LayaToolSelector` + `AgentLoop`, 选工具→执行(经 self)→回灌→重复。v0.2.14 的 `AgentLoop` 是死类 (executor.py 零引用, 违反 "不接线不算完成")。现可经主公共 API 调用。加同工具同参数重复终止启发式 (laya 421M 无 "done" 原语, 重复同决策=任务完成/无进展)。(2) **99.9% 诚实修复** — `structural_success` 改名 `structural_integrity` (避免 "success" 暗示准确率)。AC9 99.9% = 结构完整性 (按 AC 括注 "no malformed output"), 实测 100% ✓。准确率 11/12=91.7% 是模型质量指标, 非 AC9 门槛; 1 miss (conf 0.45<0.7) 生产降级到 LLM。v0.2.14 模糊声称 "all ACs met"。(3) **LLM baseline 实跑 + 提交** — `benchmarks/results/laya-tool-selection/report.json`: laya 91.7%/p50=5.5ms vs LLM (Qwen3.5-4B) 100%/p50=387ms (laya 70x 快, LLM 更准 — 诚实权衡)。v0.2.14 声称 "LLM p50=342ms" 无提交证据。(4) 白名单描述调优 (shell_exec/code_search/none 更可分)。+5 Python 测试 (`TestAgentRunOnExecutor` + 同工具终止)。示例 `examples/10_agent_loop.py`。**528 Rust + 260 Python (8 skip) 测试全绿**; clippy/fmt/ruff 净; maturin 构建。Issue #46 AC7 接线 (Python API; UDS 暂缓 — fe-ipc 纯 Rust, laya 是 Python)。
- **v0.2.14 已发布** ✅ — #22 验收修复 + #46 再验收 (HTTP 后端 AC1 + AgentLoop AC7)。(1) **#22 验收失败根因** — v0.2.12 仅用 Python API 后端, 未满足 #46 AC1 字面要求 ("calls `/v1/laya/decide`"); 再验收的 HTTP 后端代码未提交 → `laya_tool_selector.py` ruff format 失败 → #22 "ruff format clean" 验收项断裂。修复 = 完成 HTTP 后端 + AgentLoop 并提交发版。(2) **#46 HTTP 后端 (AC1)** — `LayaToolSelector(backend="http", mlx_url=..., api_key=...)` 调 fusion-mlx `POST /v1/laya/decide` (`{prompt, questions, model}` → `{answers, model, latency_ms, usage}`), 无需本地 laya_mlx 安装。`FUSION_MLX_URL` / `FUSION_MLX_API_KEY` env 覆盖默认。(3) **confidence 修复** — endpoint 仅返 entropy `confidence` (laya docs: "not calibrated"), 无 `answer_confidence`; 门槛比较改用 `max(probabilities)` (HTTP 后端), Python 后端仍用 `answer_confidence`。(4) **AgentLoop (AC7)** — 新 `fusion_executor/agent_loop.py`: `AgentLoop(selector, executor)` 选工具 → `FusionSandboxExecutor` 执行 → 结果回灌 conversation → 重复, 直至 none/降级/max_steps(8)。`extra_handlers` 注入 web_fetch/rag_query 等无原生 executor 方法的工具。`AgentStep.to_dict()` 供审计/回放。`metrics()` → `{steps, none, fallback, exec_errors, exec:<tool>}`。(5) **基准 (AC9/AC12)** — `scripts/bench_laya_tool_selector.py` 加结构成功率指标 (目标 99.9%, 实测 12/12=100%) + `--compare-llm` 对照臂。14 新 AgentLoop/HTTP 测试 (mock, 不加载模型)。**528 Rust + 260 Python (1 skip) 测试全绿**; clippy `--all-targets -D warnings` 净; fmt/ruff 净; maturin 构建。Issue #46 已关闭。
- **v0.2.12 已发布** ✅ — laya-mlx 确定性工具选择 (Issue #46) + CLAUDE.md 精简 + 12-crate 漂移修复。(1) **#46 LayaToolSelector** — 新 `fusion_executor/laya_tool_selector.py` 直调 `laya_mlx.Agent.system_one()` (Python API, 非 fusion-mlx HTTP — 更低延迟, 无上游 endpoint 依赖)。`choice` 原语从可配白名单选工具 (8 默认工具) ~5-7ms warm; `answer_confidence` (max prob, 非 entropy — laya docs: entropy "not calibrated") 门槛降级: `<0.7` → `fell_back=True`, `tool_id='llm_fallback'`; `tool_id='none'` 跳过工具调用 (正向决策, 不降级)。`decide()` = `select_tool()` + `extract_params()` (noul yes/no + score 0-N 问题 → regex 提值, Rule 5 确定性)。`ToolDecision` Pydantic 模型 (tool_id/confidence/probabilities/params/fell_back/latency_ms/model/usage)。指标: `selector.metrics()` → `{total, fell_back, fallback_rate, avg_latency_ms, per_tool}`。基准: 11/12 正确 (91.7%), p50=6.5ms (<15ms ✓)。(2) **display_info headless skip** — `test_gui_action_display_info_trusted_independent` 在 0 活跃显示器时 skip (headless/SSH, ok=True + 空列表是正确行为)。(3) **CLAUDE.md 精简** 73KB→25KB (逐版本 changelog → 当前态摘要 + 历史指针; 陈旧 `architecture/`→`../architecture/` 路径修正; 12-crate 声明; `docs/` 加入 Key Paths)。(4) **README/docs 10-crate→12-crate 漂移** 修复。**528 Rust + 238 Python (8 skip) 测试全绿**; clippy `--all-targets -D warnings` 净 (仅上游 block v0.1.6 future-incompat); fmt/ruff 净; maturin 构建。Issue #46 已关闭。
- **v0.2.11 已发布** ✅ — GUI 显示器能力查询 + 批量鼠标移动路径 (Issues #43/#44)。(1) **#43 DisplayInfo + inspect_tree 填 scale_factor** — 新增 `GuiAction::DisplayInfo{}` 变体, 经 `CGDisplay::active_displays()` 列举所有活跃显示器 → JSON 数组 `[{id, scale, bounds:{x,y,w,h}, primary}]`, 作增量字段 `GuiResult.displays: Option<String>` 暴露 (非 display_info 结果为 None, 向后兼容)。trusted-independent (CGDisplay API 无需 TCC)。共享 `compute_scale_factor()` helper (`CGDisplay::main().pixels_wide() / bounds().width`, 下限 ≥1.0) 现同时填 `inspect_tree` 与 `screenshot` 的 `scale_factor` (原仅 screenshot), 移除硬编码 2.0 依赖。4 层 wiring: fe-gui 结构体 + execute 早期返回分发 (ax_trusted 闸门前, trusted-independent) → fe-pyo3 `#[pyo3(get)] displays` + From → Python Pydantic `displays: str | None` + 构造; fe-ipc/fe-core 经 enum 级 serde 反序列化+分发 auto-flow。(2) **#44 MovePath** — 新增 `GuiAction::MovePath{points: Vec<(f64,f64)>, duration_ms: u64}`, 单次原子 UDS 往返完成有序点序列路径 (避免 N 次 `hover` 往返)。线性插值, 每段 8 帧 `CGEvent::MouseMoved`, `duration_ms` 跨段均分定速。`<2` 点拒绝 (trusted-independent)。`focused_not_allowed` 闸门。0 新增 unsafe block — 全走 core-graphics 0.24 safe wrapper (`CGDisplay::active_displays`/`new`/`bounds`/`pixels_wide`/`is_main`, `CGEvent::new_mouse_event`), 复用 fe-gui 既有 crate 级 `#![allow(unsafe_code)]` scope。GuiAction 18→20 变体。+3 fe-gui Rust 单元测试 (move_path/display_info serde 往返 + snake_case, move_path 空/单点拒绝, display_info trusted-independent 形状) +3 Python 测试 (display_info trusted-independent ok=True + displays JSON 字段, move_path pointer-when-trusted, move_path <2 点拒绝)。**528 Rust + 231 Python (1 skip TCC) 测试全绿**; clippy `--all-targets -D warnings` 净 (仅上游 block v0.1.6 future-incompat); fmt/ruff 净; maturin 构建。Issues #43/#44 已关闭。
- **v0.2.10 已发布** ✅ — GUI 坐标映射 + 批量动作 + 敏感区域遮罩 (Issues #38/#39/#40)。(1) **#38 scale_factor 坐标契约** — `GuiResult.scale_factor: f32` (物理 PNG 像素 / 逻辑点; Retina=2.0, 非 Retina=1.0) 桥接两坐标空间: `GuiAction` x/y 输入 + `inspect_tree` AXPosition = 逻辑点, `screenshot_width`/`screenshot_height` = 物理像素。调用方换算 `pixel = point * scale_factor`。由 `CGDisplay::main().bounds().size.width` (逻辑) vs `img.width()` (物理) 计算。4 层 wiring (Rust serde → fe-pyo3 `#[pyo3(get)]` + From → Python Pydantic → fe-ipc done frame serde-flatten)。(2) **#39 gui_action_batch** — 顺序多动作管线, 收集每步 `GuiResult`; 非事务 (单步失败不中止后续, 调用方据每步 `ok` 自决重试/补偿)。`GuiController::gui_action_batch(Vec<GuiAction>) -> Vec<GuiResult>` → fe-core wrapper → fe-ipc `executor.gui_action_batch` arm → fe-pyo3 `gui_action_batch(&PyAny)` (json.dumps → serde) → Python `FusionSandboxExecutor.gui_action_batch(actions: list[dict]) -> list[GuiResult]` (校验 list + 每元素 dict 含 str kind)。(3) **#40 截图敏感区域遮罩** — `GuiAction::Screenshot` 增 `mask_sensitive: bool` (serde 默认 false); 为 true 时 `collect_secure_rects()` 遍历 AX 树 (`MAX_TREE_DEPTH=8`/`MAX_TREE_NODES=500` 上限) 找 `kAXSecureTextFieldSubrole` 元素, 读其 `AXPosition`+`AXSize` (逻辑点矩形), 再 `mask_rgba_inplace()` 经 `scale_factor` 换算物理像素, Y 翻转 (CGContext 原点左下 vs PNG/AX 左上), RGBA 涂黑 (0,0,0,255)。受 `ax_trusted()` 门控 — `mask_sensitive=true` + 未授权 → `warn!` + 跳过遮罩, fail-visible 不崩。截图重构: `cgimage_to_png_b64` 拆为 `cgimage_to_rgba` (CGImage → RGBA 字节缓冲, M-12.3 预乘 α 注释锚定于此) + `rgba_to_png_b64` (RGBA → PNG base64), 使遮罩能在两步间改写字节缓冲。0 新增 unsafe block (复用 fe-gui 既有 3 处 unsafe, 遮罩纯 Rust 字节操作)。+7 Rust 单元测试 + 9 Python 测试。**526 Rust + 222 Python (7 skip TCC) 测试全绿**; clippy `--all-targets -D warnings` 净 (仅上游 block v0.1.6 future-incompat); fmt/ruff 净; maturin 构建。Issues #38/#39/#40 已关闭。
- **v0.1.0 已发布** ✅ — 打 tag `v0.1.0` (annotated), 推到 `origin`。首个稳定版。可运行示例见 `examples/` (Python API 01~07 + TypeScript UDS client), 文档地图见 `docs/INDEX.md`。
