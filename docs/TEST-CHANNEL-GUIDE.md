# `mb` 解耦临时测试通道与资源守卫指南

这份文档既是给人看的系统说明书，也是**直接给大模型（LLM）看的操作手册**，确保以后隔再久也能一眼看懂 `mb` 的运行机制与最佳用法。

## 1. 一分钟看懂整体架构

```mermaid
flowchart LR
  subgraph Sandbox["沙箱 / 大模型侧（生产者，不指定设备）"]
    W["1. 写临时脚本<br/>tests/rightnow/*.ps1|.py|.sh"]
    D["2. mb test watch -daemon<br/>(Linux inotify 事件驱动 / 150ms 轮询, 15m 空闲退出)<br/>或无参 mb test wait"]
    S["单文件状态机<br/>.reports/_state.json<br/>(心跳 + 活跃任务表)"]
    R["5. 单文件日志报告<br/>.reports/&lt;job_id&gt;.log<br/>(本地实时流式/远端统一格式，兼容旧 .json)"]
    W --> D
    D <--> S
    D --> R
  end

  subgraph Relay["盲中继（零 E2EE 密钥）"]
    M["mb-relay<br/>长轮询即时唤醒"]
  end

  subgraph Worker["隔离消费节点（如 home-runner）"]
    C["3. enable_test_consumer: true<br/>校验 SHA-256 + 扩展名白名单<br/>+ 实时内存守卫 (90% / 512MB)"]
    E["4. 临时目录执行<br/>跑完自动清理 + 进程树强杀"]
    C --> E
  end

  subgraph Fallback["低频 / 重型兜底通道"]
    G["GitHub 通道<br/>(push 分支 / CI / 15s 兜底)"]
  end

  D -- "主通道: E2EE test_run" --> M
  M -- "零延迟推送" --> C
  E -- "结构化 JSON 回执" --> M
  M --> D
  Sandbox -. "长时回归 / 中继不可达" .-> G
```

`mb` 采用 **双通道 + 生产者/消费者解耦 + 分级资源守卫** 设计：

1. **高频即时通道（`mb` 盲中继长轮询，默认首选）**
   - 适合短时、高频、需要秒级反馈的临时测试脚本与诊断任务。
   - Worker 与 `mb-relay` 保持长轮询连接，有任务到达时**零延迟即时唤醒**（不需要 1 秒 1 次的空转轮询），也不需要额外维护私有 GitHub 中转仓。
   - 沙箱休眠友好：无需在沙箱里常驻后台守护进程，`mb test wait` / `mb test status` 每次调用时按脚本 `sha256` 自动做幂等对账（`job_id = <stem>-<sha256[:8]>`），未执行过的脚本才派发，已有匹配报告的脚本直接复用。
2. **低频兜底通道（GitHub 通道，约 15 秒轮询）**
   - 适合长时、低频、不需要立即反馈的任务，或作为 `mb` 通道不可达时的兜底链路（例如通过 GitHub Actions / Issue 队列或 `MB_GH_REPO` Tier-3 兜底）。
   - 正常开发调试优先走 `mb` 即时通道；跨分钟级批处理、定时回归或极端断网场景再切到 GitHub 低频通道。
3. **生产者–消费者彻底解耦**
   - **大模型（生产者）**：只负责在项目本地目录 `tests/rightnow/` 下写临时测试脚本（`.py` / `.ps1` / `.cmd` / `.sh`），然后执行 `mb test wait`（或 `mb test status` / `mb test cancel <job_id>`）并直接用 `view_file` 读取 `tests/rightnow/.reports/<job_id>.log`（同时向后兼容旧版 `.json` 报告）。大模型**不指定目标设备、不主动向特定机器发送脚本路径**。
   - **项目绑定文件（`.mb-test-binding.json`）**：在首次会话时一次性把当前项目绑定到某个消费池（如 `pool:windows-sandbox`）。如果中途绑定文件丢失，大模型直接询问用户并重新执行 `mb test bind`。
   - **执行节点（消费者）**：只要节点显式开启 `"enable_test_consumer": true`，收到加密包后机械化校验 `sha256`、扩展名白名单与大小上限（256 KiB），写入临时目录执行，结束后自动清理临时目录并回传结构化 JSON 报告。后续将执行节点迁移到容器或虚拟机即可获得更强隔离，上层流程零改动。

---

## 2. 安全开关与 `worker.json` 配置

### Opt-In 安全开关：`enable_test_consumer`

- **默认值：`false`（物理拒接）**。未开启时，节点收到 `test_run` 会直接返回 `403 rejected`，不会写入任何临时文件。
- **推荐节点策略**：
  - 隔离执行节点（如 `home-runner` 非管理员账户、独立容器、未来虚拟机）：开启 `"enable_test_consumer": true`。
  - 高权限主力节点（如 `home` 管理员、`ii`、`work`）：默认保持 `"enable_test_consumer": false`。**如果用户明确要求在某节点上启用临时测试消费能力，可在对应节点的 `worker.json` 中显式设置为 `true` 并重启 worker。**

### 分级并发与实时资源守卫参数

为了解决旧版固定 `concurrency: 2` 容易报 `worker busy` 的问题，同时避免重任务把宿主机跑死，`worker.json` 支持以下配置：

```json
{
  "relay_urls": ["https://mb.example.com"],
  "ingress_token": "<MB_INGRESS_TOKEN>",
  "node_name": "home-runner",
  "queues": {
    "home-runner": "<derived-key>",
    "pool:windows-sandbox": "<derived-pool-key>"
  },
  "default_cwd": "D:\\RunnerWorkspace",
  "concurrency": 8,
  "enable_test_consumer": true,
  "max_mem_pct": 90,
  "min_avail_mem_mb": 512
}
```

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `enable_test_consumer` | `false` | 是否允许消费 `test_run` 临时脚本（隔离节点开启；其它节点默认关闭，明确要求时可开启） |
| `concurrency` | `8` | `normal` / `heavy` 主执行车道并发上限（原默认 `2` 已放宽为 `8`） |
| `max_mem_pct` | `90` | 实时宿主内存占用率红线（%），超过时拒接新的 `normal` / `heavy` 任务；设为负数（如 `-1`）可关闭 |
| `min_avail_mem_mb` | `512` | 实时宿主可用内存下限（MB），低于时拒接新的 `normal` / `heavy` 任务；设为负数（如 `-1`）可关闭 |

### 快慢车道与“君子协定” (`-weight`)

| 车道 / 权重 | 适用命令 | 准入规则 |
| --- | --- | --- |
| **控制面零阻塞** | `mb ping`、`mb test status`、`mb test cancel` | 永远绕过执行槽位与内存水位，即使节点满载也能秒级查状态、杀任务 |
| **快车道 (`-weight light`)** | `echo`、`git status`、`ls`、轻量探测脚本 | 独立快车道信号量（容量 `max(32, concurrency*4)`），**绕过重任务槽位与内存水位**，来一百条也不阻塞 |
| **标准车道 (`-weight normal`，默认)** | 常规脚本、单测、文件操作 | 走主并发槽位（默认 8）+ 实时宿主内存水位检查（Linux 读 `/proc/meminfo`，Windows 调 `GlobalMemoryStatusEx`，零外部依赖） |
| **重任务车道 (`-weight heavy`)** | `cargo test`、`mvn test`、全量编译、压测 | 走主并发槽位 + 实时内存水位检查；超载时返回 `429 worker busy: host memory pressure ...` |

---

## 3. 给大模型的使用案例（LLM Playbook）

以下是给 AI Agent / 大模型的标准操作示范。**核心纪律：跑临时测试时，只往 `tests/rightnow/` 写脚本，再调用 `mb test wait/status/cancel`，绝不在测试命令中指定目标机器名。**

### 案例 1：项目首次绑定测试池（一次性）

开始一个新项目或首次使用测试通道时，先绑定消费池（如果不知道该绑哪个池，先问用户）：

```bash
mb test bind -pool pool:windows-sandbox
```

执行后会做三件事：
1. 在项目根目录写入 `.mb-test-binding.json`（记录 `pool`、`dir`、默认 `timeout` 与 `weight`）。
2. 自动创建 `tests/rightnow/` 和 `tests/rightnow/.reports/`。
3. 自动向绑定池发一次 `ping` 探测，并检查响应节点是否已开启 `enable_test_consumer: true`、以及当前内存水位。

> 建议在项目的 `.gitignore` 中加入：
> ```gitignore
> tests/rightnow/
> .mb-test-binding.json
> ```

### 案例 2：标准临时测试闭环（写脚本 → 等待 → 读报告）

大模型只需把自包含测试脚本写入 `tests/rightnow/`（支持 `.py` / `.ps1` / `.cmd` / `.sh`）：

```bash
cat << 'EOF' > tests/rightnow/check_toolchain.py
import platform, shutil, sys
print("os:", platform.platform())
print("python:", sys.version.split()[0])
print("git:", shutil.which("git"))
EOF

# 方式 A：单次幂等同步并等待结果（永远不要传脚本文件名参数，自动按 sha256 对账并写入 .reports/<job_id>.log）
mb test wait -weight light

# 方式 B：高频连续调试时，后台拉起 10–20ms 监听（自动维护单个 _state.json 心跳+活跃表，写脚本即自动跑完落盘报告）
mb test watch -daemon -weight light
```

典型输出：

```text
=== check_toolchain-3f8a91c2 (check_toolchain.py) status=ok exit=0 node=home-runner duration=142ms ===
os: Windows-10-10.0.22631-SP0
python: 3.12.4
git: C:\Program Files\Git\cmd\git.EXE
report: tests/rightnow/.reports/check_toolchain-3f8a91c2.log
```

单文件增量日志 `.reports/<job_id>.log` 格式（本地与远端统一，免 JSON 转义，支持 `view_file(StartLine=...)` 增量追读；同时兼容读取旧版 `.json`）：

```text
=== MB_JOB_START {"job_id":"check_toolchain-3f8a91c2","filename":"check_toolchain.py","sha256":"...","pool":"pool:windows-sandbox","started_at":1797816000} ===
os: Windows-10-10.0.22631-SP0
python: 3.12.4
git: C:\Program Files\Git\cmd\git.EXE
=== MB_JOB_END {"ok":true,"job_id":"check_toolchain-3f8a91c2","node":"home-runner","filename":"check_toolchain.py","sha256":"...","status":"ok","exit_code":0,"duration_ms":142,"started_at":1797816000,"finished_at":1797816000} ===
```

- **本地通道（`-pool local`）**：任务启动立即写入 `MB_JOB_START`，标准输出/错误实时追加落盘（上限放宽至 **4 MiB**、超时上限放宽至 **600s**），大模型可用 `view_file(StartLine=N)` 按行号增量读取长任务进度，看到 `=== MB_JOB_END {...} ===` 即结束。
- **远端通道（`pool:*` / 节点队列）**：派发时立即写入 `MB_JOB_START`；对超过 `800ms` 的长任务，watcher 通过快车道 `test_status(include_log=true, log_offset=N)` 每 `1.2s` 增量拉取远端输出并实时追加到同一个 `.log`（远端 worker `v1.3.0+` 上限 **256 KiB**；旧版 `v1.2.0` worker 自动平滑退化为完结时一次性落盘），结束时原子写入完整输出与 `MB_JOB_END`。
- **旧版兼容**：`mb test wait` / `status` / `watch` 优先识别已带 `MB_JOB_END` 的 `.log`，若不存在则自动回退读取旧版 `.reports/<job_id>.json`。如需 CLI 直接输出 JSON，仍可使用 `mb test wait -json`。

> **幂等特性**：如果脚本内容没改，再次运行 `mb test wait` 会直接复用已有报告，不会重复执行；修改脚本内容后 `sha256` 变化，会自动生成新的 `job_id` 并重新执行。如需强制重跑同一份脚本，可加 `-force`。

### 全局监听模式（`mb test watch -daemon`）与目录注册表

高频连续修改测试脚本或跨兄弟项目开发时，开场只需执行一次 `mb test watch -daemon` 即可拉起**全局单守护进程**（Linux 原生 `inotify` 事件驱动 + `250ms` 兜底扫描，非 Linux 默认 `150ms` 自适应节流，空闲 `15m` 自动退出，保留 `-single` 仅盯单项目）：
- **自动目录注册表**：每次 `mb test bind` 自动把项目根目录登记到 `~/.config/mb/watch-registry.json`，全局监听 20ms 内热加载生效，各项目严格按各自的 `.mb-test-binding.json` 路由到对应池（远端池 / `local` 互不串台）。
- **全局单文件状态机**：原子维护 `~/.config/mb/watch-state.json`（含 `pid`、`heartbeat_unix_ms`、`projects` 监听列表、`active` 活跃任务表），一眼可核对当前监听的全部目录。
- **单项目多设备通道（`v1.3.4+`）**：`tests/rightnow/` 跑默认设备，`tests/local/` 自动跑本机沙箱；如需同一项目向多个指定远端设备发脚本，可执行 `mb test bind -add-channel <node>`（或在 `.mb-test-binding.json` 中配 `"channels": {"tests/<node>": "<node>"}`），往对应 `tests/<node>/` 落脚本即可精准投递并独立读 `.reports/<job_id>.log`，全程零命令行。
- **防 FUSE 掉挂静默摘除与可观测性（`v1.3.3+`）**：已注册项目若因 FUSE/CoW 工作树暂时未挂载导致 `.mb-test-binding.json` 不可见，**不再从 `watch-registry.json` 静默摘除**，而是标记为 `status: "degraded"`（附 `degraded_reason` 如 `unmounted_or_empty`），重挂恢复可读后自动切回 `active`。支持 `mb test watch -status` 一键查看所有纳管项目的通道与健康态。
- **二进制自动热更新（`v1.3.2+`）**：全局监听每秒轻量检查自身可执行文件指纹（`mtime/size/inode` + 连续两拍稳定校验）；检测到 `mb` 被新版本替换或收到 `SIGHUP` 时自动进入 `draining` 状态，等 `active` 在途任务全部写完 `.log` 后通过 `syscall.Exec` 原地无缝热切换（Linux 保持 PID、参数和日志句柄不变，Windows 脱离拉起新进程后退出）。也可随时执行 `mb test watch -restart` 显式触发优雅热重载。
- **单文件探活 + 活跃态**：原子维护 `tests/rightnow/.reports/_state.json`（含 `pid`、`heartbeat_unix_ms`、`active` 活跃任务表），不再分散多个 `.heartbeat`/`.running` 零碎文件。
- **自动防重与休眠恢复**：重复启动时若检测到 `_state.json` 心跳新鲜（`< 5s`）会自动和平退出（`already_running: true`）；若沙箱休眠导致心跳过期，下次启动自动接管，无需手动清锁。
- **单文件增量日志与终态哨兵**：报告统一写入 `.reports/<job_id>.log`（以 `=== MB_JOB_START {...} ===` 开头、`=== MB_JOB_END {...} ===` 结尾，向后兼容读取旧版 `.json`）。本地池支持运行中实时追加，大模型可直接用 `view_file(StartLine=...)` 增量追读；看到 `MB_JOB_END` 即表示完整输出完毕。
- **边界防护**：内置 1 拍（10–20ms）写入稳定性检查避免抓取半截脚本；内存 `completed` 去重避免重复派发；遇到 `busy` 或瞬时网络错按 5 秒退避最多重试 3 次，不会每 10ms 打爆远端。
- **重要纪律**：调用 `mb test wait` 时**永远不要在命令行传 `.ps1`/`.py`/`.sh` 脚本文件名**，一律跑无参 `mb test wait`（或 `mb test wait -weight light`）。

### 备用：本地沙箱通道（`-pool local`，临时备用）

- 沙箱内日常脚本**默认走直接模式**（直接执行 `python3` / `bash` / `go test` / `cargo test`，零弹窗、零额外开销）。
- 全局监听（`mb test watch -daemon`）会自动为所有已绑定远端池的项目并行开启伴生本地通道 `tests/local/`（无需修改 `.mb-test-binding.json`，超时上限 **600s**，实时输出 4 MiB `.log`；如需禁用可在绑定文件中设 `"local_dir": "none"`）。若纯本地项目需要独立绑定，仍可执行 `.reports/<job_id>.log` 实时流式报告（4 MiB 上限）或后台热监听，可临时绑定本地备用通道：`mb test bind -pool local -dir tests/local`，随后 `mb test wait` / `mb test watch -daemon` 会在本机临时目录直接执行并实时追加输出同格式日志（`node: "local"`）。

### 案例 3：中途丢失绑定时的处理

如果项目里没有 `.mb-test-binding.json`（例如新建了 worktree 或切换了工作目录），`mb test wait` / `mb test status` 会明确报错：

```text
ERROR: missing .mb-test-binding.json in current project; ask the user which pool to bind and run: mb test bind -pool <queue>
```

**大模型此时应当**：直接询问用户当前项目要绑定到哪个测试池（例如 `pool:windows-sandbox`），得到确认后执行 `mb test bind -pool <queue>`，再继续 `mb test wait`。

### 案例 4：查询运行状态与紧急打断卡死脚本

当某个测试脚本耗时过长或怀疑死循环时，可以通过控制面快车道实时查询与打断（即使节点主槽位已满也能立即响应）：

```bash
# 查看本地脚本状态 + 远端正在运行/最近完成的任务
mb test status

# 立即向消费池发送取消信号（远端会直接杀掉整个子进程树）
mb test cancel slow_probe-a1b2c3d4
```

被取消的脚本会立即返回 `status=cancelled`、`exit_code=130`。

### 案例 5：配合 `-weight` 做轻重命令分流

对于常规 `mb exec` / `mb batch` 巡检命令，大模型应按“君子协定”主动标注权重：

```bash
# 极轻探测命令：走快车道，不被重构建阻塞，也不受内存水位拦截
mb exec -to home-runner -weight light "git status -sb"
mb batch -to ii -weight light -step "branch::git branch --show-current" -step "disk::df -h /workspace"

# 重型编译/测试：走主车道 + 实时内存守卫
mb test wait -weight heavy -timeout 120
```

### 案例 6：何时走 GitHub 15 秒低频兜底通道

- **走 `mb` 即时通道**：临时验证脚本、单模块复现、环境探测、需要几秒内看结果的交互式调试。
- **走 GitHub 通道（~15s 轮询或 CI）**：
  - 耗时超过 120 秒的全量回归测试或长期构建任务；
  - 定时批量任务、不需要大模型在线等待结果的异步流水线；
  - `mb` 主/备中继全部不可达时的应急兜底。

---

## 4. 常见问题速查

| 现象 / 报错 | 原因 | 解决方法 |
| --- | --- | --- |
| `403 rejected: test consumer is disabled on this node` | 目标节点未开启 `enable_test_consumer` | 确认是否绑错池；若确实需要该节点消费，在目标节点 `worker.json` 中设置 `"enable_test_consumer": true` 并重启 worker |
| `429 worker busy: host memory pressure` | 宿主内存占用 ≥ `max_mem_pct` 或可用内存 < `min_avail_mem_mb` | 用 `mb ping -to <node>` 查看 `mem_used_pct`、`mem_avail_mb`、`active_tasks`，等重任务结束或改用 `-weight light` |
| `sha256 mismatch` | 传输内容与摘要不一致 | 检查脚本是否在写入中途被修改，重新运行 `mb test wait` |
| `unsupported script extension` | 脚本扩展名不在白名单内 | 仅支持 `.py`、`.ps1`、`.cmd`、`.sh` |
| `missing .mb-test-binding.json` | 当前项目未绑定测试池 | 询问用户目标池并运行 `mb test bind -pool <queue>` |
