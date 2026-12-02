# RabbitControl 任务书（AI 唯一入口）

> **你只需要读这一个文件。** 需要细节时按文中指出的路径去查 `docs/reference/`。
> 本文档是**权威**的；`docs/reference/` 是参考材料，与本文冲突时以本文为准。

---

## 0. 三十秒速览

| 项 | 内容 |
|---|---|
| 产品 | 低延迟远程桌面控制软件（类 RustDesk） |
| 语言 | **Rust**（已定，不再讨论） |
| 被控端优先级 | **macOS 为 P0**，Windows 为 P1，Linux 为 P2 |
| 核心命题 | 打赢 RustDesk 的**实际**帧率与延迟 |
| 当前状态 | **`rabbitcontrol-core v0.2.35` 发版——深度 P2P 复现修复与两轮独立复审全部闭环**：针对 `v0.2.31`–`v0.2.34` P2P 改动执行「先复现 → 全量修复 → 两轮独立零信任复审」，全部 **9 项 P1 + 7 项 P2** 经复现测试 100% 实证存在并全部修复，复审 Round 1 揪出的 1 P1 + 2 P2 同步闭环，Round 2 复审给出 **`VERDICT: PASS (0 P0 / 0 P1 / 0 P2)`**（全仓 `fmt`/`clippy -D warnings`/`nextest`/`doc-tests` 全绿，新增 13 项确定性回归单测）。详见 §12、§13。 |
| 上次发版验收（受控工况） | **已发版（`core v0.2.25` / `apple-media v0.2.22` / `android-media 0.2.25` / `macos v0.2.23` 四仓全绿正式发布，双仓真机 A/B 与独立对抗评审全闭环，未提下游 Issue）**：100% 实证并根治 3K@120Hz 拖动窗口掉帧/飙丢包/不跟手与稳态掉帧三大问题（并实证后台窗口被任意前景应用遮挡掉 60Hz 属 macOS WindowServer 后台合成降频机制）——① `rc-net` / `rc-session`：`MIN_PACING_RATE_BPS 24→36 Mbps`、`Pacer` 稳态窗口扩至 `40ms`（`>=24M` 底限 `192 KiB`、`<24M` 窄带保 `64 KiB`、上限 `384 KiB`）、编码前背压收紧至 `12ms`（`48–96 KiB`）、`effective_coalesce_horizon` 降至 `12M` 彻底消除 Apple AVE 3K@120 硬件码率下限（`26–32 Mbps`）撞爆 Pacer 引发的 `5–10%` 假丢包与 IDR 风暴；② `Transport::notify_fec_recovered` + `FrameAssembler::drain_fec_recovered_headers()` 回填 `ArrivalTracker`，杜绝 FEC 已恢复分片 500ms 后过期计为假 NACK；③ `quinn` 升级为角色非对称 `transport_config_for_role`（Host→Controller 视频 `pkt=32 / ack_eliciting=8 / 5ms`，Controller→Host 输入 `pkt=3 / ack_eliciting=0 / 1ms / reorder=2`），叠加 `input_window=1ms` + `InputBatcher::has_pending()` 1ms poll 上限 + `HostSession::run` 1ms 休眠 + `HostSession::tick` `Some(vec![])` 置 `busy=true` + `ClientSession` `net_stats_cache` 10ms 节流与 `ControllerPipeline` 90Hz+ 3/3 对齐；④ `macos`：`rc-input-macos` 置 `CGEventSourceSetLocalEventsSuppressionInterval(0.0)`、补全 `MOUSE_EVENT_DELTA_X/Y`（整点量化防亚像素漂移）、贯通 `MOUSE_EVENT_NUMBER` 与拖拽 `CLICK_STATE`；`rc-platform-macos` 将真机 `CGEventPost` 卸载至 `QOS_CLASS_USER_INTERACTIVE` 非阻塞 `rc-input-inject` 线程（队尾 Move 合并、释放事件零丢弃）；`rc-encode-vt` 上浮码率与 `set_bitrate` 均避开 `in_flight>0` 同步排空（12 帧/100ms 兜底）；`rc-capture-macos` 撤除 `Sparse120Pacer` 60fps 限帧并对齐 `SCK_SURFACE_POOL_DEPTH=8`；`rc-ui` 前端 Stage 补齐 `user-select:none / touch-action:none`、`.sn-hud-wrap { pointer-events:none }`、`setPointerCapture`、`pointercancel`/`lostpointercapture`/`blur` 安全松键与 `2ms` 移动合批。真机 A/B：`D1` 洁净 6ms LAN 拖动从 `54–68fps / 5.3–10.0% loss / 36–37ms frm / pDrop=178–267 / 46 IDR` 提升至 **`120fps / 0.00% loss / 24.4ms frm / pDrop=0 / 0 IDR / 输入 3.6–4.2ms`**；`D2` 2.5% Wi-Fi 丢包从 `50–65fps / 9–14%` 提升至 **`64–99fps / 0.18–0.50%`**；`V1a`（`120fps / 0 drops`）与 `deep3`（`R4 16.36ms / R5 18.42ms`）零回退；四仓 CI & Release 全绿，详参 §12–§13 |
| 你的第一个动作 | 读完 §1–§5，然后接 §8 的第一张任务卡 |

---

## 1. 必须理解的一件事：我们到底在解决什么问题

RustDesk 的参数上限是 120fps，但实际用起来很卡。**我们读过它的源码**，找到了精确原因（不是猜的）：

| # | RustDesk 的实际做法 | 源码位置 | 后果 |
|---|---|---|---|
| **Q3** | 接收端队列 **120 帧** | `src/client.rs:114` `VIDEO_QUEUE_SIZE` | **画面晚 2 秒** |
| **Q1** | `INIT_FPS = 15`，连接后前 1 秒强制 15fps | `src/server/video_qos.rs:54,828` | 起步只有 15fps |
| **Q4** | 帧率升 `+1`、降用除法（不对称） | `video_qos.rs:546` vs `:523` | 恢复要 9 秒+ |
| **Q5** | 静止时重复编码同一帧最多 10 次 | `video_service.rs:729,935` | 纯浪费 |
| **Q2** | 帧率判定依赖 **1Hz** 网络探针 | `connection.rs:510` | 感知慢 1 秒 |
| **Q6** | 延迟测量被队列污染（源码注释自认） | `video_qos.rs:43-44` | 数据失真 |

**这六条就是我们的产品定义。** Q1–Q6 每一条都必须在代码里有对应实现、在测试里有覆盖、在验收里有可测指标。

详细论证见 [`reference/adr/0004-rustdesk-fork-evaluation.md`](docs/reference/adr/0004-rustdesk-fork-evaluation.md)。

### 1.1 一句话记住

> **任何队列深度超过 2 帧的设计，都是在复刻 RustDesk 最大的问题。**

---

## 2. 六条不可违反的铁律

违反任一条，任务视为未完成（不论测试是否绿）。

### 铁律 1：队列深度硬上限 = 2 帧

- 编码在途：`SchedulerConfig::max_in_flight = 2`（已有）
- 网络重组：`DEFAULT_MAX_CONCURRENT_FRAMES = 2`
- 解码队列：≤2
- 呈现队列：1

**禁止**为了「减少丢帧」调大这些值。丢帧是正确行为。

### 铁律 2：静止画面零编码

捕获返回 `None`（无变化）→ **什么都不做**，继续循环。
禁止重复编码同一帧，禁止为了「保活」发送媒体帧。保活走控制通道心跳。

### 铁律 3：内循环用 `cargo check`，禁止 `cargo build`

| 目的 | 命令 | 耗时 |
|---|---|---|
| 检查类型 | `cargo check -p <crate>` | ~0.1s |
| 跑测试 | `cargo test -p <crate>` | ~1s |
| 全量（提交前） | `cargo test --workspace` | ~1.5s |

`cargo build` 慢 3–10 倍且无额外验值。

### 铁律 4：时间必须注入，禁止在可测逻辑里读时钟

```rust
// ❌ 无法测试，必然 flaky
fn decide(&self) -> bool { Instant::now() < self.deadline }

// ✅ 时间由调用方传入
fn decide(&self, now_us: u32) -> bool { now_us < self.deadline }
```

参考 `crates/rc-sched/src/lib.rs`：18 个测试全部精确、无 sleep。

### 铁律 5：`rc-types` 是稳定层，`#[cfg]` 只在工厂函数

- 改 `rc-types` 会触发全 workspace 重编 → 只放数据结构/错误/newtype，不放 trait
- `#[cfg(target_os)]` **只允许出现在工厂函数内**，业务层必须平台无关

### 铁律 6：不用 ffmpeg，热路径直调系统 API

- macOS：`ScreenCaptureKit` + `VideoToolbox`
- Windows：DXGI Desktop Duplication + NVENC
- **禁止**引入 `ffmpeg-next` / `ffmpeg-sys` / 任何 ffmpeg 绑定
- 软件编码兜底用 `openh264` crate（它不依赖 ffmpeg）

---

## 3. 技术栈与关键决策

| 项 | 决策 | 依据 |
|---|---|---|
| 语言 | **Rust** | [ADR-0003](docs/reference/adr/0003-final-rust-decision.md)：低延迟要求媒体管线 in-process |
| 传输 | **QUIC（`quinn`）**，媒体走 datagram，控制走 reliable stream | [03-protocol](docs/reference/design/03-protocol.md) |
| 不做 | fork RustDesk | [ADR-0004](docs/reference/adr/0004-rustdesk-fork-evaluation.md)：AGPL-3.0 + 190k 行 |
| 编码 | macOS `VideoToolbox`（P0）、Windows NVENC（P1）；**`RealTime=true` 必须设** | [04-platforms](docs/reference/design/04-platforms.md) |
| 采集 | macOS `ScreenCaptureKit`（P0）、DXGI（P1） | 同上 |
| 服务端 | 语言待定（Go/Rust 均可），接口先按 protobuf 定死 | 不阻塞 M1 |

### 3.1 延迟预算（必须逐项兑现）

1080p60 局域网，端到端 **22ms**，SLO 25ms：

| 阶段 | 预算 |
|---|---|
| 屏幕变化 → 采集返回 | 4ms |
| 脏区分析 | 1ms |
| 调度排队 | 0ms |
| 编码（VT/NVENC 最快档） | 5ms |
| 打包 + FEC | 1ms |
| 网络（局域网） | 5ms |
| 重组 + 抖动缓冲 | 1ms |
| 解码 | 3ms |
| 呈现 | 2ms |
| **合计** | **22ms** |

**回环模式（M1 Gate）不含网络段，门槛 = 18ms。**

---

## 4. 工程结构

```
rabbitControl/
├── TASK.md                    ← 你正在读的文件（唯一入口）
├── AGENTS.md                  ← 编排纪律（多 agent 时看）
├── Cargo.toml                 ← workspace + 编译提速 profile
├── crates/
│   ├── rc-types/          ✅ 27 测试        数据结构、错误、ID、像素格式
│   ├── rc-diff/           ✅ 13 测试        脏区检测、重复帧判定
│   ├── rc-sched/          ✅ 18 测试        帧调度器（核心）
│   ├── rc-fec/            ✅ 18 测试        XOR 块 FEC
│   ├── rc-proto/          ✅ 16 测试        媒体包头二进制编解码
│   ├── rc-trace/          ✅ 15 测试        帧时间线埋点
│   ├── rc-capture/        ✅  8 测试        采集抽象层（CaptureBackend + 假后端）
│   ├── rc-capture-macos/  ✅ 11 测试 (+2)   macOS ScreenCaptureKit 采集（+2 真机/权限 ignore，已全绿）
│   ├── rc-encode/         ✅  9 测试        编码抽象层（Encoder + 假编码器）
│   ├── rc-encode-vt/      ✅ 16 测试 (+3)   macOS VideoToolbox H.264 硬编（+3 真机 ignore，已全绿）
│   ├── rc-decode/         ✅  3 测试        解码抽象层（Decoder + 假解码器）
│   ├── rc-decode-vt/      ✅  8 测试 (+2)   macOS VideoToolbox H.264 硬解（+2 真机 ignore）
│   ├── rc-render/         ✅  8 测试        呈现抽象层（Renderer + 假渲染器）
│   ├── rc-render-macos/   ✅  8 测试 (+1)   macOS Metal 零拷贝呈现（+1 真机 ignore）
│   ├── rc-input-macos/    ✅  8 测试 (+1)   macOS CGEvent 输入注入（+1 权限 ignore）
│   ├── rc-loopback/       ✅ 58 测试        回环测量框架、Q1–Q6 验收与 Gate 报告
│   ├── rc-pipeline/       ✅ 13 测试        M1 端到端管线编排（延迟/拖动/静态 CPU 达标，60s FPS 与静屏零编码待收口，见 §12）
│   ├── rc-cli/            ✅ 17 测试        诊断/验收 CLI（loopback / probe）
│   └── (待建) rc-net/（QUIC）、Windows（DXGI/NVENC/输入）、Linux、rc-encode-sw/（软件兜底）
└── docs/reference/    参考材料（31 篇，不要求全读）
    ├── adr/           决策记录
    ├── design/        设计文档
    ├── impl/          实现规格（API 契约、线格式、测试规范）
    └── tickets/       原始任务卡（本文 §8 已重新排序）
```

### 4.1 依赖方向（只能向下）

```
rc-cli / rc-pipeline
     ↑
rc-net, rc-loopback
     ↑
rc-capture-*, rc-encode-*, rc-decode, rc-render, rc-sched
     ↑
rc-diff, rc-fec, rc-proto, rc-trace
     ↑
rc-types   ← 最稳定，几乎不改
```

---

## 5. 参考实现（照抄，不要自创）

写新代码前，**先找一个结构最接近的现成 crate 读一遍**。这是提高一次通过率最有效的方法。

| 你要写的 | 读这个 | 学什么 |
|---|---|---|
| 状态机 / 决策逻辑 | [`crates/rc-sched/src/lib.rs`](crates/rc-sched/src/lib.rs) | 枚举代替 bool、时间注入、边界测试 |
| 纯算法 / 数据处理 | [`crates/rc-diff/src/lib.rs`](crates/rc-diff/src/lib.rs) | 缓冲复用、越界处理、真实 bug 回归 |
| 编解码 / 线格式 | [`crates/rc-proto/src/lib.rs`](crates/rc-proto/src/lib.rs) | 逐字节固定向量、错误带偏移量 |
| 编解码对称性 | [`crates/rc-fec/src/lib.rs`](crates/rc-fec/src/lib.rs) | 穷举式验证（每个丢包位置都测） |
| 诊断 / 统计 | [`crates/rc-trace/src/lib.rs`](crates/rc-trace/src/lib.rs) | 零分配热路径、JSON 导出、百分位 |
| 数据结构 / newtype | [`crates/rc-types/src/lib.rs`](crates/rc-types/src/lib.rs) | lint 声明、不变量校验 |

**照抄风格。** 参考实现里没有的模式，先问，不要发明。

---

## 6. 平台优先级（2026-11-20 变更）

| 优先 | 平台 | 状态 | 说明 |
|---|---|---|---|
| **P0** | **macOS 13+ (Apple Silicon)** | 主线 | 用户主要远控目标；开发机即是 |
| P1 | Windows 10 2004+ / 11 | 次要 | 用户次要目标；需物理机验证 GPU |
| P2 | Linux (X11 / Wayland) | 后续 | 归档，暂不投入 |

**这意味着：**
- 主线任务 = **T12（macOS 采集）→ T08（M1 Gate）**
- Windows 任务（T03/T04/T05/T10）**降为 P1，可延后**
- Linux 任务（T11）**P2，暂不做**

### 6.1 macOS 特有约束（必须提前知道）

| 坑 | 后果 | 处理 |
|---|---|---|
| 三重授权（屏幕录制/辅助功能/输入监控） | 缺一则无法工作 | 启动即检测 + 引导到系统设置 |
| `kVTCompressionPropertyKey_RealTime` 未设 | **延迟 +20–40ms** | 必须设为 `true` |
| TCC 按「签名 + bundle id」记录 | 重编译后权限失效 | 开发期用固定签名 |
| `SCStream` 不可复用 | 停止后 restart 崩溃 | 必须重建实例 |
| Retina 2x | 带宽翻倍 | 按逻辑分辨率下采样 |

---

## 7. 工作流程（每个任务固定六步）

```
1. 读 §8 指定的任务卡（docs/reference/tickets/Txx-*.md）
2. 读 §5 指定的参考实现
3. 写实现 + 写测试
4. cargo check -p <crate>       ← 反复，每次 ~0.1s
5. cargo test -p <crate>        ← 反复
6. cargo test --workspace       ← 提交前
7. 按本文 §9 自检 + 任务卡「验收标准」逐项确认
```

### 7.1 提交前必跑

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

三条全绿才算完成。

---

## 8. 任务顺序（按此执行，不要跳）

### 阶段 A：立起测量骨架（当前阶段，全部可在 macOS 完成）

| 序 | 任务 | 卡 | 产出 | 前置 |
|---|---|---|---|---|
| **A1** | 回环框架骨架 | [T02](docs/reference/tickets/T02-loopback-skeleton.md) | `rc-loopback`，假后端跑通 Q1–Q6 指标 | 无 |
| **A2** | CLI 入口 | [T07](docs/reference/tickets/T07-cli.md) | `rc-cli loopback/probe`，可执行验收 | A1 |

**A 阶段出口指标（全部可在假后端上验证）：**

| 指标 | 门槛 |
|---|---|
| 报告 JSON 字段完整度 | 与 `impl/40-diagnostics.md` §4 schema 逐字段一致 |
| `static_content` 时 `fps.encoded` | **== 0**（Q5） |
| `convergence_ms` | **≤1000**（Q1/Q4） |
| 任意队列深度 | **≤2**（Q3） |
| `seed` 固定后重跑 | 结果完全一致 |
| 报告中的一致性不变式 | 全部成立 |

```bash
cargo run -p rc-cli -- loopback --static-content --duration 30s --report /tmp/a.json
jq '.fps.encoded' /tmp/a.json          # 必须为 0
jq '.gate.passed' /tmp/a.json          # 必须 true
```

> **为什么先做这个**：没有它，后面所有延迟数字都无法验证，只能靠猜。
> 它是「让 AI 能自己判断改得对不对」的关键设施。

### 阶段 B：macOS 真实管线（P0 主线）

| 序 | 任务 | 卡 | 产出 | 前置 |
|---|---|---|---|---|
| **B1** | macOS 采集 + VideoToolbox 编码 | [T12](docs/reference/tickets/T12-capture-macos.md) | `rc-capture-macos` + `rc-encode-vt` | A1 |
| **B2** | 解码与呈现 | [T05](docs/reference/tickets/T05-decode-render.md)（**需改 macOS 版**） | `rc-decode` + `rc-render` | B1 |
| **B3** | **M1 Gate 端到端串联** | [T08](docs/reference/tickets/T08-m1-pipeline.md)（**需改 macOS 版**） | `rc-pipeline`，跑出真实延迟 | B1, B2 |

**B1 出口指标（先于 B2，因为它是产品成立的前提）：**

| 指标 | 门槛 | 不达标怎么办 |
|---|---|---|
| VideoToolbox 单帧编码 P50 | **≤5ms** | 5–8ms 可重分配预算；>8ms 必须调整目标 |
| 采集 1080p60 帧率 | ≥58 | 检查 `SCStream` 配置 |
| 零拷贝验证 | 无 CPU 往返 | GPU 采样器确认 |
| `RealTime=true` 已生效 | 是 | 验证延迟分布 |

**B3 是硬门槛**，必须全部通过才进入阶段 C：

| 指标 | 门槛 |
|---|---|
| 端到端延迟 P50（1080p60，回环，不含网络） | **≤18ms** |
| 端到端延迟 P99 | ≤35ms |
| Displayed FPS | **≥58** |
| 静态画面 CPU（单核） | **≤8%** |
| 拖动窗口时 FPS | ≥55 |
| `unfinished` 帧数 | == 0 |
| `convergence_ms` | ≤1000 |
| `static` 时编码帧数 | == 0 |
| 队列深度 | ≤2 |
| `--encoder-slowdown 2.0` 时延迟 | 不增长 |

### 阶段 C：网络与输入

| 序 | 任务 | 卡 | 前置 |
|---|---|---|---|
| C1 | QUIC 传输 | [T09](docs/reference/tickets/T09-net-quic.md) | 可与 B 并行（无平台依赖） |
| C2 | 输入通道 | [T10](docs/reference/tickets/T10-input-channel.md) | C1 |

**C 阶段出口指标：**

| 指标 | 门槛 |
|---|---|
| 输入延迟（点击→对端响应） | **≤ RTT + 5ms** |
| 100KB 帧分片重组 | 逐字节一致 |
| 3% 丢包下重组成功率 | >95%（FEC 生效） |
| `DEFAULT_MAX_CONCURRENT_FRAMES` | **== 2** |

### 阶段 D：Windows 支持（P1，延后）

| 序 | 任务 | 卡 | 前置 |
|---|---|---|---|
| D1 | Windows DXGI 采集 | [T03](docs/reference/tickets/T03-capture-windows.md) | B3 完成 |
| D2 | NVENC 编码 | [T04](docs/reference/tickets/T04-encode-nvenc.md) | D1 |
| D3 | Windows 输入 | [T10](docs/reference/tickets/T10-input-channel.md)（Windows 部分） | C1 |

**D 阶段出口指标：** Windows 平台达到与 B3 同等的延迟与帧率（NVENC 单帧 P50 ≤6ms）。
弱网表现见 §9.1 的 3% 丢包场景。

#### Windows 统一测试与统一修复清单（2026-11-21 记账，用户裁决：后面统一测、统一修）

进入 D 阶段（拿到 Windows 真机）后**一次性**处理，不做零散补丁。当前全部处于「已记账、待真机」状态：

| # | 待办 | 现状（文件） | 真机上要做什么 |
|---|---|---|---|
| W1 | SendInput 注入实现 | `crates/rc-input-win/src/inject.rs` 骨架恒 `Err`（cfg(windows)，本机不参与编译故未盲写） | 实现 `SendInput` 注入 + `KEYEVENTF_SCANCODE`，补齐 `injector_failure_is_returned_not_panicked` 的 win 侧真跑 |
| W2 | I10 注入后 `GetCursorPos` 校准 | 同上，仅 extern 声明 + TODO（`inject.rs:134-138`） | 注入后读光标位置比对、超差重注/上报；按卡内硬性条目验收 |
| W3 | Windows 捕获器 | `crates/rc-input-win/src/capture.rs` 骨架（`WH_MOUSE_LL` 需专用消息循环线程） | RawInput / 底层钩子捕获 → `InputEvent`；坑 3/4/5（多显示器负坐标、布局差异用扫描码、钩子消息循环）见 T10 卡 |
| W4 | `cargo test -p rc-input-win` 真跑 | macOS 上编译为空、**0 假测试**（骨架里刻意不写空过测试） | 卡内 11 项测试名在 win 侧全量真跑 |
| W5 | T10 卡真机手动验收（Windows 部分） | 未执行（`T10-input-channel.md:157-171`） | 1000Hz 划动包数实测、Shift 大写、Win 键、连点 10 次、Ctrl+Alt+Del 特殊通道 |
| W6 | UAC 提权窗口注入 | T10 卡坑 2（需 SYSTEM） | 记 TODO 或按需实现 |

**纪律**：W1–W5 在 Windows 真机到位前**不写任何 cfg(windows) 实现代码**——本机编译不经过，写了就是未验证代码（先测后拆）；到机后按本清单开一轮 workflow 统一实现、统一测试、统一回写本表。

### 阶段 E：Linux（P2，暂不做）

[T11](docs/reference/tickets/T11-capture-linux.md) — 归档待命。

### 阶段 F：产品化

软件编码兜底 [T06](docs/reference/tickets/T06-encode-software.md)（CI 无 GPU 时需要）、
服务端、打包、自动更新。详见 [`reference/design/06-milestones.md`](docs/reference/design/06-milestones.md) 的 M5/M6。

**F 阶段（发布前）出口指标：**

| 指标 | 门槛 |
|---|---|
| 画面冻结（>500ms） | 30 分钟会话内 **0 次** |
| 8 小时长跑 | 无崩溃、内存增长 <5% |
| 点击连接到出画面 | <800ms |
| 盲测优于 RustDesk | **≥70% 选 RC**（5 人 × 3 场景） |
| 4K 局域网 | FPS ≥45、P50 ≤60ms |

---

## 9. 完成定义（每项都要有证据）

| # | 检查 | 验证命令 |
|---|---|---|
| D1 | 编译 | `cargo check -p <crate> --all-targets` |
| D2 | 该 crate 测试 | `cargo test -p <crate>` → `N passed; 0 failed` |
| D3 | 全仓不受影响 | `cargo test --workspace` → 数量 ≥ 107 + 新增 |
| D4 | clippy | `cargo clippy --workspace --all-targets -- -D warnings` |
| D5 | 格式 | `cargo fmt --all -- --check` |
| D6 | 无新增 unsafe（业务层） | `grep -rn "unsafe" crates/<crate>/src` |
| D7 | 无 `Box<dyn Error>` 跨 crate | `grep -rn "Box<dyn Error>" crates/<crate>/src` |
| D8 | 无 ffmpeg 依赖 | `grep -rn ffmpeg crates/` |
| D9 | 队列深度 ≤2 | 检查相关常量 |

**报告格式（缺「验证证据」一节视为未完成）：**

```markdown
## 完成情况
### 改动文件
### 验证证据
$ cargo test -p rc-xxx
test result: ok. 12 passed; 0 failed
$ cargo test --workspace
合计 119 passed; 0 failed
### 实现说明（关键决策 1-3 句）
### 未完成 / 已知问题（若无则写「无」）
```

### 9.1 产品级验收指标（SLO 矩阵）

**这一节是产品能否成立的判据。** 上面的 D1–D9 是「代码质量」，这一节是「产品能力」。

权威定义见 [`reference/design/01-overview.md`](docs/reference/design/01-overview.md) §4；此处为必须随身携带的摘要。

| 场景 | 分辨率 | Displayed FPS | 延迟 P50 | 延迟 P99 | 画质策略 |
|---|---|---|---|---|---|
| **局域网千兆/有线** | 1080p60 | **60** | **≤25ms** | **≤40ms** | 高质量 |
| 同城 Wi-Fi 6（RTT 20ms） | 1080p60 | ≥50 | ≤50ms | ≤80ms | 平衡 |
| 跨地域（RTT 80ms, 1% 丢包） | 1080p60 | ≥40 | ≤110ms | ≤180ms | 平衡 |
| 弱网（RTT 80ms, **3% 丢包**） | 1080p | ≥30 | ≤150ms | ≤250ms | 降质保帧 |
| 4K 局域网 | 3840×2160 | ≥45 | ≤60ms | ≤100ms | 高质量 |
| **静态画面** | — | — | — | — | **CPU ≤8% 单核** |

#### 附加质量标准（不可协商）

| 指标 | 门槛 | 为什么关键 |
|---|---|---|
| 画面冻结（>500ms 无更新） | 30 分钟会话内 **0 次** | 用户抱怨「卡」的主要来源 |
| `Displayed FPS` 与 `Encoded FPS` 差值 | **<5%** | 差值大 = 帧在半路被丢，编码再快也没用 |
| 会话中断（非网络原因） | <0.5% | 稳定性 |
| 8 小时会话内存增长 | <5% | 长会话可用性 |
| 点击连接到出画面 | <800ms | 启动速度感知 |
| 主观盲测优于 RustDesk | **≥70% 选 RC** | 最终判据（5 人 × 3 场景） |

#### 各阶段负责验证哪些指标

**不要把全部指标堆到 M1——M1 只验证「本机能测的部分」。**

| 阶段 | 验证指标 | 本阶段不测 |
|---|---|---|
| **A**（T02/T07） | 报告 schema 完整、`static` 时编码帧数 ==0、`convergence_ms ≤1000`、队列 ≤2 | 真实延迟（假后端） |
| **B3**（T08） | 局域网 1080p60：**P50 ≤18ms（回环）、P99 ≤35ms、Displayed FPS ≥58、静态 CPU ≤8%、拖动 FPS ≥55** | 网络相关指标 |
| **C**（T09/T10） | 输入延迟 ≤ RTT+5ms | 弱网（需损伤注入） |
| **D**（M2/M3） | 3% 丢包：无冻结、FPS ≥30；连接迁移不断流 | 4K |
| **E**（M4） | 4K：FPS ≥45、P50 ≤60ms；跨平台互连 | — |
| **发布前** | 盲测 ≥70%、8h 长跑、冻结 0 次 | — |

#### 关键性能前提实测结论

VideoToolbox `RealTime=true` + `EnableLowLatencyRateControl=true` 单段编码与 B3 真机全链（`sck → videotoolbox → videotoolbox → metal`，隐私幕布，`max_in_flight=2`）均已完成深度调优与真机终验。**2026-11-21 M1 Gate 终验全项通过**（终验配置：回退 SCK PTS 节拍过滤 + `max_in_flight=2`，隐私幕布 72fps 低熵动画供给）：动态 60s **P50 = 11.283ms** / P99 = 21.203ms / **70.0fps** / 队列峰值 2 / 4201 帧全部上屏（budget=0、stale=1）/ `unfinished=0` / 不变式与账目全过；运动 15s P50 = 11.164ms / P99 = 20.431ms / 69.47fps / 1042 帧全上屏；静态 30s 单核 CPU 稳态均值 **1.51%**（全均值 2.13%、峰值 18.2% 仅启动段）/ `encoded=displayed=122`（全部为真实系统变化，`dropped_repeat=0`，Q5「静止画面重复编码」红线未破）。单段编码 P95 从 17.98ms 降至 10.72–11.29ms（P50 9.22–9.40ms）。详细数据、修正记录与幕布工具用法见 §12 表与 §13。

---

## 10. 绝对禁止

| 禁止 | 原因 |
|---|---|
| 引入 ffmpeg 依赖 | 用户明确要求；热路径必须直调系统 API |
| 把队列深度改成 >2 | 复刻 RustDesk 的核心缺陷 |
| 静止画面重复编码 | 违反 Q5 |
| 为了让代码编译通过而删测试/放宽断言 | 等于删掉验证 |
| 用 `#[allow(...)]` 掩盖警告 | 掩盖真实问题 |
| 把 `unsafe` 放进业务层 crate | 业务层必须平台无关 |
| 在可测逻辑里读 `Instant::now()` | 测试会 flaky |
| 跨 crate 用 `Box<dyn Error>` | 调用方无法穷举分支 |
| 返回假数据让功能「看起来能用」 | 下一个人会以为已完成 |
| 修改 `rc-types` 现有字段语义 | 破坏所有下游 |
| 跳过 M1 Gate 直接做网络/Windows | 基线未验证，后续全是空中楼阁 |

---

## 11. 卡住时的处理顺序

1. 查 [`reference/impl/20-crate-contracts.md`](docs/reference/impl/20-crate-contracts.md) 有没有确切签名
2. 查 §5 的参考实现里有没有同类处理
3. 查 [`reference/design/04-platforms.md`](docs/reference/design/04-platforms.md) 的坑列表
4. 查 [`reference/impl/40-diagnostics.md`](docs/reference/impl/40-diagnostics.md) 的排查顺序
5. 都没有 → 在代码写 `// TODO(question): <具体问题>`，**停下并报告**

**禁止自己发明架构。** 契约不一致时报告，不要私自改接口。

---

## 12. 当前实测基线

> 2026-11-20 ~ 2026-11-28 完整历史实测明细（120+ 条）已无损归档至 [docs/archive/TASK-LOG-2026-11.md](docs/archive/TASK-LOG-2026-11.md)。下表仅保留当前权威有效基线，每行保持精简。

| 指标 / 场景（所属仓库与配置） | 实测结果 | 门槛 / 结论 |
|---|---|---|
| **手机热点（`ApdmRandom` 多段 CGNAT）+ Fake-IP TUN（`198.18.0.0/15`）双轨 P2P 与生日打洞/TCP P2P 修复 + 三轮五大并发维度终审 & 四仓无补丁正式发版（`core v0.2.30` / `apple-media v0.2.27` / `android-media 0.2.30` / `macos v0.2.28`，`2026-12-02`）** | **1) 真机网络拓扑与 4-STUN 实证（本机被控端 `192.168.50.23` → `172.16.1.1` → `192.168.31.1` → ISP CGNAT `100.117.0.1` → `117.14.138.62`）**：单本地 UDP 端口（`61047`）向 4 台国内公网 STUN 探测全部返回 **`117.14.138.62:3073`**，实证被控端虽为 4 层 NAT + CGNAT 但为稳定 **EIM（Port-Restricted Cone）**，Mac mini 手机热点（`223.160.134.187`）为多段随机分配 `ApdmRandom`；<br>**2) 三轮独立只读并发安全对抗评审（锁竞争/死锁/风暴/阻塞/乱序）**：Round 1（3 P0 + 12 P1 + 9 P2）与 Round 2（4 P1 + 2 P2）全闭环 → Round 3 独立终审获 **`VERDICT: PASS (0 P0 / 0 P1 / 0 P2)`**；<br>**3) 四仓无补丁全量门禁与正式发版**：<br>- **`rabbitcontrol-core v0.2.30`**（`f606f2b`, `fmt` + `clippy -D warnings` 零警告 + `rc-client-core` **`516 passed / 1 skipped`** + 全仓 **`1,260 passed / 0 failed / 2 skipped`** + `doc-tests` 绿；`Core CI` `46810449138` 7/7 绿、`Core Release Orchestrator` `46810739329`、`Finalize Core Release` `46811204048` & `46811531897` 全绿，`isDraft: false`, 9 份跨平台资产齐全，已回填中文 Release Notes）；<br>- **`rabbitcontrol-apple-media v0.2.27`**（`c6a48eb`, 无补丁锁 `core v0.2.30`，`61 unit + 1 doc-test passed`；联动 `Release xcframework` `46810772481` 与 tag `46810995003` 全绿，`isDraft: false`, 2 份资产齐全，已回填中文 Release Notes）；<br>- **`rabbitcontrol-android-media 0.2.30`**（`e879327`, 仅留 16 KB ELF 链接标志，锁 `core v0.2.30`，`34 passed, 0 failed`；联动 `Release Android Native Runtime` `46810775797` 与 `CI` `46811011114` 全绿）；<br>- **`rabbitcontrol-macos v0.2.28`**（`ba9c6e1`, 无 `.cargo/` 锁 `core v0.2.30` + `apple-media v0.2.27`，`fmt`/JS/零 `.innerHTML`/`bash -n`/`clippy -D warnings` 零警告 + **`415 passed / 26 skipped + 4 doc-tests`**；`macOS CI` `46811711195` 与 `macOS Release` `46811716009` 全绿，`arm64` + `x86_64` 双架构签名 DMG + `SHA256SUMS.txt` 发布并回填中文 Release Notes；按用户指令未提下游 Issue） | 三轮五大并发维度终审 `0 P0 / 0 P1 / 0 P2`、四仓无补丁全绿正式发布 ✅ |
| **Route C P2P 全栈五仓无补丁全量门禁、§13 拆分、五大并发安全维度复盘与正式发版终验（`server v0.1.13` / `core v0.2.28` / `apple-media v0.2.25` / `android-media 0.2.28` / `macos v0.2.26`，无 `.cargo/` `[patch]`，`2026-12-02`）** | **`rabbitcontrol-server v0.1.13`**（`1d94dbb`, `fmt` + `clippy -D warnings` 零警告 + **`146 passed, 0 failed`**，`Server CI` `46768897675` 全 4 job 绿、`Docker Release` `46769785752` 多架构 amd64/arm64 镜像与 GitHub Release 已发布并回填中文说明）；<br>**`rabbitcontrol-core v0.2.28`**（`b93bcdf`, `fmt` + `clippy -D warnings` 零警告 + `cargo nextest` **`1,250 passed, 0 failed, 2 skipped`** + doc-tests 全绿，`Core CI` `46768934815` 全 7 job 绿、`Core Release Orchestrator` `46769324652`、Dispatched `apple-media` `46769370386` & `android-media` `46769369024`、`Finalize Core Release` `46769909437` & `46771515350`，`isDraft: false`, `publishedAt: 2026-12-01T23:37:37Z`, 9 项资产齐备并回填中文说明）；<br>**`rabbitcontrol-apple-media v0.2.25`**（`b181312`, 无 `.cargo/` 锁 `core v0.2.28`，**`61 unit + 1 doc-test passed`**，`Release xcframework` `46769619303` `success`，已发布并回填中文说明）；<br>**`rabbitcontrol-android-media 0.2.28`**（`c19b3a8`, 仅留 16 KB ELF 链接标志，锁 `core v0.2.28`，**`34 passed, 0 failed`**，`CI` `46769658425` `success`）；<br>**`rabbitcontrol-macos v0.2.26`**（`47019ad`, 无 `.cargo/` 锁 `core v0.2.28` + `apple-media v0.2.25`，`fmt`/JS 安全门禁/`bash -n`/`clippy -D warnings` 零警告 + **`415 passed, 0 failed, 26 skipped`** + **`4 doc-tests passed`**，`macOS CI` `46770431140` `success`，`macOS Release` `46770538945` `success`，双架构 arm64/x86_64 签名 DMG 与 `SHA256SUMS.txt` 已发布并回填中文说明；按用户指令未提下游 Issue）；<br>**独立只读对抗评审**：分阶段评审 + 跨三仓终审 + §13 拆分评审 + 五大并发安全维度两轮深挖（17 项全闭环）均收敛至 **`0 issues`** | 五仓无补丁全绿正式发布、§13 零违例、五大并发维度 `0 issues` 闭环、不动媒体热路径 ✅ |
| **Still Refine `0 fps` 假死与 `30M@120Hz` 周期掉 ~40fps 根治真机 A/B 与双仓对抗评审闭环（本地未提交，`core` + `macos`，M1 Pro macOS 27.2，`2026-12-01`）** | **1) Wi-Fi AP 64 KiB 突发与静屏恢复 A/B（`scratch/diag_frm` `probe_v1_v2` & `probe_deep_rootcause` release，`3024×1964@120fps 30M HEVC`）**：<br>- `V1a` (`45M / 64 KiB AP`, 默认 pacing, `StillOFF`)：Before `0.0 fps` 持续 10s / `ap_tail_drops=3,113` → After **`119–121 fps` / `0.00%` 稳态丢包 / `ap_tail_drops=0` / `pDrop=0` / `freeze 11–14ms`**；<br>- `V2` (`45M / 64 KiB AP`, `StillON`, 每 3s 静屏 700ms→恢复运动)：Before `pDrop=213–398` / `loss=8.38%` / `idr=3/0→3/4`（伪重试与恢复连发多 IDR）→ After **`pDrop=0` / `loss=0.00%` / `ap_tail_drops=0` / `idr=1/1`（单次静屏尾帧闭环）/ 瞬时恢复 `120–121 fps` / 交付 `87` 片无损 Tile**；<br>- `D1`（`Pacer` `270 KiB` 重试 IDR #2 追尾在途 IDR #1）：Before `SELF-ABANDONED RETRY IDR = true`（255/255 自毁）→ After **`SELF-ABANDONED RETRY IDR = false`（仅淘汰旧 IDR #1 254 包，重试 IDR #2 100% 完整）**；<br>- `D3c`（`45M / 64 KiB AP`, `StillOFF`）与 `D3d`（`StillON`）：Before `maxFreeze = 4,862 ms` & `5,074 ms`（5s 级 `0 fps`）+ BWE 震荡 `24→15.36M` → After `D3c` **15s `114–121 fps / 0.00% loss / bweM=30.0 / 0 drops / freeze 12–17ms`**、`D3d` **`t=3..15s` `0.00% loss / bweM=30.0 / idr=1/1 / 119–120fps 瞬时恢复 / 147 片无损 Tile**；<br>**2) 客户端叠加层、编码在途改码率与 1.5% 丢包 / AWDL 抗性（`probe_still_and_40fps` release，`3024×1964@120fps`）**：<br>- `MetalRenderer::apply_still_tile`（`clear_still_tiles()` 后首片）：Before `P50=2.54ms / max=5.81ms`（23.75 MiB 整屏 `vec![0]`）→ After **`P50=0.01ms / max=0.01ms`**（**250×**），`clear + 16-tile burst` `8.6ms → 0.16–0.19ms`；<br>- `VtEncoder::set_bitrate(in_flight > 0)` 阻塞：Before `30M→24M max=17.87ms` → After **`P50=0.00ms / max=0.00ms`**；<br>- `B2`（`30M`, `1.5%` 持续随机丢包）与 `B4`（`30M`, 每 4s `AWDL 45ms` 断流）：接入 15ms 编码前背压 + IDR 感知 XOR FEC（`6/5/4`）后，`B2` **`bweM=30.0` 全程 14s 零塌陷、`86–120 fps`、`txPacerDrop=0`（11/14s）**，`B4` **`txPacerDrop=0` 全程、`loss=0.00%`、`idrReq=1`、`106–120 fps`**；<br>**3) `frm` 帧延迟零回退复测（`deep3` release，`2816×1824` & `2830×1838` HEVC QUIC）**：`R1 60fps 6M` **`20.91 / 21.95 / 22.83 ms`**（`0.00%` loss）、`R4 120fps 8M` **`17.52 / 24.87 ms`**（`118.1 fps`）、`R5 120fps 14M` **`20.17 / 22.16 ms`**（`119.3 fps`）、`R6 60fps 6M` **`21.16 / 25.63 ms`**（`60.0 fps`）；<br>**4) 双仓全量门禁与独立只读对抗评审闭环**：`core` `fmt` + `clippy --workspace --all-targets -- -D warnings` 零警告 + `nextest` **`1,178 passed, 0 failed, 2 skipped`** + doc-tests 绿（评审 `1 P0 / 2 P1 / 3 P2` 全闭环）；`macos` `fmt` + `clippy --workspace --all-targets -- -D warnings` 零警告 + `nextest` **`410 passed, 0 failed, 26 skipped`** + `2 doc-tests` 绿（评审 `0 P0 / 3 P1 / 4 P2` 全闭环） | Still Refine 0fps 假死 100% 根治、`30M@120Hz` 稳定锁满、1.5% 丢包与 AWDL 零级联塌陷、`frm` 零回退、双仓评审全闭环 ✅ |
| **`frm` 高延迟三大根因根治真机 A/B 与双仓对抗评审闭环（本地未提交，`core` + `macos`，M1 Pro macOS 27.2，`2026-12-01`）** | **1) 真实载荷 QUIC E2E A/B（`scratch/diag_frm` `deep3` release，真实 `VtEncoder` + `VtDecoder` + `MetalRenderer(async_present=true)` + 对称 UDP 延迟代理，12–25 KiB HEVC 帧，稳态 `t>3.5s`）**：<br>- `R1` (`2816×1824@60fps 6M, 13.2ms RTT`)：Before `HUD frm P50/95/max = 40.4/64.4/68.1ms`, `loss=4.05%`, `max_pacer_q=382.9KiB` → After **`20.81 / 21.62 / 22.34 ms`**, **`0.00%` loss**, `enc=7.62ms`, `pacer+net=11.40ms`, `max_pacer_q=41.1KiB`（**P50 −19.6ms / P95 −42.8ms**）；<br>- `R2` (`60fps 6M + IDR/1s`)：Before `41.1/79.7ms`, `loss=7.24%` → After **`19.20 / 25.12 / 36.37 ms`**, **`0.00%` loss**, `max_pacer_q=58.2KiB`；<br>- `R3` (`60fps 8M, 13.2ms RTT, 10M 限速`)：After **`28.98 / 35.04 ms`**, **`0.00%` loss**, `59.8 fps`, `max_pacer_q=61.9KiB`；<br>- `R4` (`2816×1824@120fps 8M, 11ms RTT`)：Before `41.4/72.4ms` → After **`16.18 / 23.70 / 29.50 ms`**, **`0.00%` loss**, `119.0 fps`, `enc=7.65ms`, `pacer+net=6.64ms`, `dec=1.59ms`（**P50 −25.2ms / −60.9%**）；<br>- `R5` (`120fps 14M, 11ms RTT`)：After **`17.90 / 18.74 / 21.72 ms`**, **`0.00%` loss**, `119.3 fps`；<br>- `R6` (`2830×1838@60fps 6M, 13.2ms RTT`)：Before `68–80.2ms` → After **`21.08 / 22.11 / 25.59 ms`**, **`0.00%` loss**, `59.8 fps`；<br>**2) 真实 `NSWindow + NSRunLoop` 硬件扫描上屏（`deep2` release，`MTLDrawable::addPresentedHandler` 真时钟 `entry→scanout`）**：`OLD(sync+pace120)` `call 4.38ms / entry→scanout P50=14.38ms` → `NEW(async+paceOFF)` **`call 0.01ms / entry→scanout P50=9.60–10.76ms`（−3.6~−5.1ms 真扫描延迟）**、`scan_IFI P50=8.33ms`；`VSYNC_ON` `call 0.01ms / drop0=0 / scan_IFI P50/95=8.33/8.34ms` 且零解码线程阻塞（`WIN-120-VSYNC_ON` `idr_reqs 12→0`）；<br>**3) Apple AVE `ExpectedFrameRate` 验证（`deep7`/`deep8`）**：`HEVC`/`H264` 接受上限 `99_999`，3K60 `21.1–33.3 → 7.5–7.6ms`（`5.7/6.0M`、`13.2/14.0M` 码率精准，无 3s 悬崖）、3K120 `13.0 → 7.5ms`、H264 3K60 `35.5 → 12.3ms`；`1080p60 LLRC=true` 维持 `params.fps` 不变；<br>**4) 双仓全量门禁与对抗评审**：`core` `fmt --check` + `clippy --workspace --all-targets -- -D warnings` 零警告 + `cargo test --workspace --lib` **999 passed, 0 failed**（18 suites，含 IDR FEC 冗余包保护 & 256 KiB BwProbe 零自淘汰单测）；`macos` `fmt --check` + `clippy --workspace --lib --bins -- -D warnings` 零警告 + `cargo test --workspace --lib` **224 passed, 0 failed, 14 hardware-ignored**（9 suites，含 `async_present` 并发 `resize`/`set_vsync`/`apply_still_tile` 与 `boost_refresh_frame_limit` 单测）；双仓只读对抗评审（`core` 1 P0 / 3 P1、`macos` 2 生产 P0 / 6 P1）全部修复闭环并复验通过 | 三类根因全部实证根治：`120fps 11ms RTT` 逼近硬件物理地板 **`16.18ms`**、`60fps 6M` 稳在 **`20.81ms`**、0% 丢包、对抗评审全闭环 ✅ |
| **四仓无补丁全量门禁、对抗评审闭环与正式发版终验（`core v0.2.22` / `apple-media v0.2.19` / `android-media 0.2.22` / `macos v0.2.20`，无 `.cargo/` `[patch]`，`2026-12-01`）** | **`core v0.2.22`**（`23177059005aa375638c68d2c8ed1f2926595cfc`, `Core CI` `46466463691` 全 7 job 绿、`Core Release Orchestrator` `46469856801`、Dispatched `apple-media` `46469910814` & `android-media` `46469908464`、`Finalize Core Release` `46470570798` & `46472270890`，`isDraft: false`, `publishedAt: 2026-11-30T17:21:02Z`, 9 项资产已发布并回填中文说明）；**`apple-media v0.2.19`**（`0807f561d760175554eaf525c9bc70c86d9b35df`, 无 `.cargo/`，**`61 unit + 1 doc-test passed`**，`Release xcframework` `46470161766` `success`，`isDraft: false`, `publishedAt: 2026-11-30T17:17:48Z`, 2 项资产已发布并回填中文说明）；**`android-media 0.2.22`**（`main@16079bd1474fc15a0ec5de4c2d59784fa43dafff`, **`34 passed, 0 failed`**，`CI` `46470270811` `success`）；**`macos v0.2.20`**（`19088e51191d9e6211a587df2c9ff0f67180729f`, 无 `.cargo/` 锁 `core v0.2.22` + `apple-media v0.2.19`，**`407 passed + 4 doc-tests passed`**，`macOS CI` `46470999568` `success`，`macOS Release` `46471141300` `success`，`isDraft: false`, `publishedAt: 2026-11-30T17:48:53Z`, 双架构 arm64/x86_64 DMG 共 5 项资产已发布并回填中文说明；按用户指令未提下游 Issue） | 评审 0 P0 / 6 P1 全部闭环，四仓无补丁全绿发布 ✅ |
| **窗口化 120Hz 掉帧/高 `frm` 延迟与 Wi-Fi 抖动高丢包根治 A/B 与双仓终验（`core v0.2.22` + `macos v0.2.20`，M1 Pro macOS 27.2，`2026-12-01`）** | **1) QUIC / Pacer / FEC / MTU 隔离 A/B（`repro-quic-loss` release，120fps 21 Mbps P-frame + 220–350 KB IDR，5s）**：<br>- `AB1b` (`12ms RTT, 1.5ms jitter, 0% loss, mtu=1200`)：Before `H_txLoss=29–45%` / `hFec=true (+22%)` / `H_cwnd=46–56K` → After **`120.0 fps` / `0.00% HUD loss` / `H_txLoss=0.0%` / `hFec=false` / `H_cwnd=258K` / `0` `quinn` 静默丢包**；<br>- `AB2b` (`18ms RTT, 1.5ms jitter, 0% loss`)：Before **`17.0 fps` / `46.18% HUD loss` / `+7,056` `quinn` 静默丢包** → After **`120.0 fps` / `0.00% HUD loss` / `H_txLoss=0.0%` / `hFec=false` / `H_cwnd=259K` / `0` `quinn` 丢包**；<br>- `AB3a/AB3b` (`12ms RTT, 2ms jitter, 1% loss, 6.8M & 21M`)：HUD 丢包精确收敛至 **`0.86%–1.03%`**（消除 6× 放大），`H_txLoss=0.6%–0.9%`，`0` `quinn` 丢包；<br>- `AB4` (`6.8M + 350KB IDR, 1.5% loss`)：Before `8.2 fps` / `+5,066` 静默丢包（32× 放大）→ After **`88.8 fps` / `1.63% HUD loss` / `0` `quinn` 丢包**；<br>**2) Apple Silicon `aarch64` NEON Q10 `nv12_bt709_to_rgba8`（`2816×1824`, 30-run release）**：Before 标量浮点 `16.61 ms` → After **`1.99 ms P50` / `1.90 ms min`（8.3× 提速，与 Q10 标量逐字节一致且距 BT.709 浮点 `<= 1 LSB`）**；<br>**3) 真机硬件环回（`./scripts/macos-dev-run.sh cli --release -- loopback --backend real`，`SCK → CapMailbox → VT → VT → Metal`）**：`1920×1080@60fps` 5s **`p50=9.77ms` / `p95=11.36ms` / `60.0fps` (`300/300`, `0` 丢帧, `max_queue_depth=1`, Gate PASSED)**；`1512×982@120fps` 5s **`p50=12.5ms` / `119.8fps` / `max_queue_depth=2`**；<br>**4) 双仓全量门禁与只读对抗评审**：`core` `fmt` + `clippy --workspace --all-targets -- -D warnings` 零警告 + 全量 `nextest` + doc-tests 绿；`macos` `fmt` + `clippy --workspace --all-targets -- -D warnings` 零警告 + `407` 单测 + `4` doc-tests 绿；独立只读对抗评审 `0 P0 / 6 P1` 全部闭环复测通过 | 0 `quinn` 静默丢包、0% 假丢包/误开 FEC、120fps 稳定、NEON 8.3× 加速、评审 0 P0 / 6 P1 闭环 ✅ |
| **四仓无补丁全量门禁、对抗评审闭环与正式发版终验（`core v0.2.21` / `apple-media v0.2.18` / `android-media 0.2.21` / `macos v0.2.19`，无 `.cargo/` `[patch]`，`2026-11-30`）** | **`core v0.2.21`**（`6fce6de29c9a0fa245fc7d67dc8ab32924b04da7`, `fmt` + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings` 零警告、**`1,169 passed, 0 failed, 2 skipped`** + doc-tests 全绿；`Core CI` `46423779266` 全 7 job 绿、`Core Release Orchestrator` `46424919308`、Dispatched `apple-media` `46424959199` & `android-media` `46424962573`、`Finalize Core Release` `46425439211` & `46426071088`，`isDraft: false`, `publishedAt: 2026-11-30T13:12:51Z`, 9 项资产已发布并回填中文说明）；**`apple-media v0.2.18`**（`649bf0584c08ffc0f893fa34bac516a7cf5aba80`, 无 `.cargo/`，**`61 unit + 1 doc-test passed`**，`Release xcframework` `46425364565` `success`，`isDraft: false`, `publishedAt: 2026-11-30T13:16:26Z`, 2 项资产已发布并回填中文说明）；**`android-media 0.2.21`**（`main@9b6d6474dff112ad1a6a36ebe4d84ea646263634`, 仅留 16 KB ELF 链接标志，**`34 passed, 0 failed`**，`Android CI` `46425390243` `success`）；**`macos v0.2.19`**（`7ead5e440c879dc415d9e4b3b39dd372fe356f56`, 无 `.cargo/` 锁 `core v0.2.21` + `apple-media v0.2.18`，`fmt`/JS/零 `.innerHTML`/`bash -n`/`RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings` 零警告、**`406 passed, 0 failed, 26 skipped`** + **4 doc-tests passed**，`macOS CI` `46426375117` `success`，`macOS Release` `46426561911` `success`，`isDraft: false`, `publishedAt: 2026-11-30T13:31:30Z`, 双架构 arm64/x86_64 DMG 共 5 项资产已发布并回填中文说明；按用户指令本轮未提下游 Issue） | 评审 2 P0 / 6 P1 / 7 P2 全部闭环，四仓无补丁全绿发布 ✅ |
|---|---|---|
| **Phase B 120Hz `1% Low` 根因隔离验证与双仓修复后真机实测（本地未提交，`core` + `macos`，M1 Pro macOS 27.2，`2026-11-30`）** | **隔离探针实证（100% 覆盖全链路）**：① 纯净 `SCStream` 无同屏接收窗（`SckCleanProbe.app` `com.rabbitcontrol.localdev`, `1512×982@120`, `kCMTimeZero`, `queueDepth=10`）：**`479/479` 帧 `100.0%` 锁拍 `8.333ms`、`1% Low = 119.99 fps`、`jitter = 0.001ms`、`hitch = 0.00ms/s`**（排除 SCK）；② `PasteboardSynchronize` 排雷（`P50/99 = 0.000ms`），实锤被控热循环 `poll_host_cursor_shape`（`P50=1.08 / P99=9.06 / max=56.09ms`）与 `CGSessionCopyCurrentDictionary`（`max=10.83ms`）；③ `VtEncoder` 3-deep 在途写 `VTSessionSetProperty(AverageBitRate/MinAllowedFrameQP)` 实锤 **`3.04–3.15ms` P50 / `4.52–5.54ms` max 同步卡顿**，拖垮 `1512×982@120 H.264` `1% Low 85.5 → 50.5fps`、`3024×1964@120 HEVC` `81.2 → 60.0fps`；④ 单窗 Metal 节拍（`verify_metal_sweetspot`）：`vsync=OFF` + `AntiBurstPacer` **`drop0 = 0/360`、`avg = 120.40fps`、`1% Low = 67.5–78.3fps`、`lock = 83.3–94.1%`、`ready→pres = 3.06ms`**（vs `vsync=ON` WindowServer 合成税 `+19–37ms`）；<br>**修复后 `bench_target` 单跑（`verify_bench_target.py`, 5s）**：`emit 114.81 → 120.18fps`、`pres 109.81 → 119.58fps`、`drop 4.36% → 0.50%`、`1% Low 48.0 → 65.3fps`、`hitch 43.56 → 9.66ms/s`、`lock 72.5% → 83.1%`；<br>**修复后真机 `S3-motion-120` 15s（`RC_DEV_BUNDLE_ID=com.rabbitcontrol.localdev ./scripts/macos-dev-run.sh cli --release --features bench-metrics -- bench run --suite s3 --runs 1`，后台含 `UURemoteServer 14.3% + replayd 5.8% + scrcpy 3.1%`）**：**E2E P50/95/99/max `27.76/37.05/40.39/47.59 → 22.14/25.02/27.27/34.19 ms`**（−20%~−32%）、**`A1` P50/99/max `4.07/13.59/22.52 → 3.06/8.61/10.40 ms`**、**`A4` 采→编 P50/99 `3.98/14.52 → 0.04/4.24 ms`**（−71%）、**`skipped_source 219 → 99`**（−55%）、**管线掉帧 `59/1823 (3.24%) → 11/1702 (0.65%)`**（−80%）、`IFI P50 7.58 → 8.21ms`、`avg=112.6fps` / `1% Low=58.4fps`（3s `RC_BENCH_DEBUG` 实证 `sck_cb→enc_done P50/99/max = 7.59/8.52/8.79ms`、`enc_done→dec_done P50/99 = 0.95/1.12ms`、`slot_ovw=0`；同场 `PACER=1 vs 0` A/B：掉帧 `4.85% → 0.57%`、`avg 104.5 → 116.4fps`、`1% Low 49.7 → 59.1fps`、`hitch 55.2 → 19.7ms/s`；单机同屏 2 窗 `vsync=false` 合成器双峰拍击 `5.5/11.1ms` + `320×200` 自唤醒为单机测试伪影，双机无此现象）；<br>**同机含 `UURemoteServer` 负载下 `bench synth --mode quic --rtt-ms 11`**（5s）：`1512×982@120 HEVC 16M` **`116.5fps`**（`Enc 6.35ms, Dec 1.01/1.18ms, E2E 15.04ms, c=0, decerr=0, lost=0`）；<br>**双仓测试与静态门禁**：`core` `fmt` + `clippy -p rc-client-core --all-targets -- -D warnings` 零警告 + `rc-client-core` **`405 passed, 0 failed`**（含新增 `background_probe_does_not_block_hot_reads_and_updates_snapshots`）；`macos` `rustfmt` + `clippy --workspace --lib --bins -- -D warnings` 零警告 + 改动 crate（`rc-encode-vt` 37 / `rc-platform-macos` 6 / `rc-render-macos` 14）**`57 passed, 0 failed`** | 四类真根因全部实证并闭环：E2E P99 降 `13.1ms`、管线掉帧降 `80%`、编解码抖动 `<1.2ms`；单机 S3 `1% Low ~58-60fps` 已确证为同屏双窗合成拍击与非 VSync 权衡（单窗 `0` 丢帧 / `3.06ms` 延迟） ✅ |
|---|---|---|
| **四仓无补丁全量门禁、CI 与正式发版终验（`core v0.2.20` / `apple-media v0.2.17` / `android-media 0.2.20` / `macos v0.2.18`，无 `.cargo/` `[patch]`，`2026-11-30`）** | **`core v0.2.20`**（`f9e383547be46110c259cfa50abe7ea2b1bbf526`, **`1,167 passed, 0 failed, 2 skipped`** + doc-tests 全绿；`Core CI` `46398281405` 全 7 job 绿、`Orchestrator` `46398711310`、Dispatched `apple-media` `46398768497` & `android-media` `46398770173`、`Finalize` `46399266750` & `46399638208`，`isDraft: false`, `publishedAt: 2026-11-30T10:24:20Z`, 9 项资产已发布并回填中文说明）；**`apple-media v0.2.17`**（`7f0a301f0d28451beb0c03ea9390592d81b62fa6`, 无 `.cargo/`，**`61 unit + 1 doc-test passed`**，`Release xcframework` `46398981706` `success`，`isDraft: false`, `publishedAt: 2026-11-30T10:25:54Z`, 2 项资产已发布并回填中文说明）；**`android-media 0.2.20`**（`main@35be5a9a7167caee5cef573e197fbf0a9c2acfc9`, 仅留 16 KB ELF 链接标志，**`34 passed, 0 failed`**，`Android CI` `46399006964` `success`）；**`macos v0.2.18`**（`07117d48f4bbd8ca5094670f27acdffe650ad4f4`, 无 `.cargo/` 锁 `core v0.2.20` + `apple-media v0.2.17`，`fmt`/JS/零 `.innerHTML`/`bash -n`/`clippy -D warnings`/`nextest` + `4 doc-tests` 全绿，`macOS CI` `46399789139` `success`，`macOS Release` `46399933276` `success`，双架构 arm64/x86_64 DMG 共 5 项资产已发布并回填中文说明；按用户指令本轮不提下游 Issue） | 四仓无补丁全绿发布；可直接双端安装 `v0.2.18` 实测 ✅ |
| **真机 SCK + Metal 光学基准 `S3-motion-120`（`RabbitControlDev.app` `com.rabbitcontrol.localdev` 全三项 TCC，M1 Pro `1512x982@120`，本次三仓修复终版未提交，`2026-11-30`）** | `rc-cli --release --features bench-metrics -- bench run --suite s3 --runs 1`（`bench_target` 全屏 120Hz 激励，15.01s）：**`avg_fps = 117.50 fps`**（`cap=1823, enc=1764, pres=1764`，编码后零丢帧）、**`1% Low = 60.00 fps`**（`ifi_p50/p95/p99/max = 7.58 / 12.99 / 16.67 / 23.18 ms`）、**`0.1% Low = 53.32 fps`**、**`hitch = 17.48 ms/s`**（较上次 `66.76 ms/s` **−74%**）、`ifi_jitter = 8.33 ms`、`sustained_drop = 0.0%`、`mailbox_overwrites = 26`、`A1=4.07ms / A2=0.00ms / A3=0.02ms / A4=3.98ms`、`e2e_presented P50/95/99 = 27.76 / 37.05 / 40.39 ms` | `Avg 117.5 fps` 突破 `>=115` 门槛、`Hitch 66.8→17.5 ms/s`、`sustained_drop=0%`、零长卡死；剩余 1% Low (`60 fps` = 单次 120Hz VSync 跨格 16.67ms) 为同机双窗/Phase B 节拍微调项 ⚠️ |
| **对抗评审 `31f65c2b` 全量缺口闭环后三仓终验（0 ms & 11 ms RTT，本地未提交，`core` + `apple-media` + `macos` 合体 `rc-cli --release --features bench-metrics`，M1 Pro，`2026-11-30`）** | **三仓静态与测试门禁**：`core` 全仓 18 crate `fmt` + `clippy --workspace --all-targets -- -D warnings` 零警告 + 全量 `nextest` 通过（含新增外部回归测试：`out_of_order_error_callback_preserves_healthy_front_reference_frame`、`two_slot_limit_protects_live_in_flight_idr_when_p1_and_p2_arrive_early`、`actively_streaming_large_idr_survives_beyond_8ms_total_duration`、`controller_tick_unblocks_parked_p_frame_and_tracks_hard_errors_vs_decoded_idr`、`multi_packet_whole_frame_drops_report_packet_weighted_loss_rate`、`wire_seq_wraparound_and_pipeline_rebuild_reset_do_not_inject_false_loss`）；`apple-media` `fmt` + `clippy --all-targets -D warnings` 零警告 + `nextest` 全绿（含恢复 IDR/末帧不跳过与 250ms 超时销毁重建测试）；`macos` `fmt` + `clippy --lib --bins -D warnings` 零警告 + `nextest --lib` 全绿（含 `pipelined_tracker_all_slots_orphaned_triggers_rebuild_and_releases_guards`、`pipelined_tracker_strict_fifo_front_submit_id_ordering`）；<br>**`bench codec` `3024×1964@120 HEVC` (120f)**：`16M` `Sync 9.89/13.58ms (93.1fps)` / **`Pipe2 16.06/17.23ms (119.2fps)`** / **`DecPipe2 1.93/2.00ms (1009.2fps)`**；`30M` `Pipe2 16.04/20.50ms (115.7fps)` / `DecPipe2 1.94/2.05ms (986.3fps)`；<br>**`bench synth` `3024×1964@120 HEVC QUIC`（0 ms RTT）**：`8M` (5s) **`119.4 fps`** (`599/599/600`, `7.7M`, Enc `11.06/16.41ms`, Dec `1.58/1.78ms`, E2E `13.10/18.48ms`, `MaxFreeze 11.34ms`, `0/0/0`)；**`16M` (5s)** **`119.5 fps`** (`599/599/600`, `15.3M`, Enc **`10.02/15.94ms`**, Dec **`1.57/1.70ms`**, E2E **`12.28/18.30ms`**, `MaxFreeze 11.70ms`, `0/0/0`)；`30M` Run 1 (5s) **`119.2 fps`** (`598/598/600`, `28.6M`, Enc `10.62/15.63ms`, E2E `13.36/18.53ms`, `0/0/0`)；`30M` Run 2 (7s) **`119.6 fps`** (`839/839/840`, `28.7M`, Enc `14.92/15.57ms`, Dec `1.56/1.72ms`, E2E `17.38/18.44ms`, **`MaxFreeze 10.89ms`**, `0/0/0`)；`4K@120 30M` (5s) **`94.4 fps`** (`475/475/600`, `23.2M`, `decerr=0, lost=0`, `MaxFreeze 17.45ms`)；<br>**`bench synth` `3024×1964@120 HEVC QUIC`（11 ms 对称 UDP 延迟代理，`--rtt-ms 11`）**：`16M` (5s) **`119.0 fps`** (`597/598/600`, `14.8M`, Enc `10.35/17.03ms`, Dec `1.60/1.78ms`, E2E **`18.77/25.50ms`**, **`MaxFreeze 13.26ms`**, `c=0, decerr=0, lost=0`)；**`30M` Run 1/2 (7s × 2)** **`119.3 / 119.3 fps`** (`837/837/840` & `837/838/840`, `27.8–28.0M`, Enc `14.57–14.61 / 16.48–16.55ms`, Dec `1.58–1.59 / 1.75–1.78ms`, E2E **`23.33–23.42 / 26.14–26.15ms`**, **`MaxFreeze 12.40–13.14ms`**, `h=[b=1] c=0 decerr=0 lost=0`) | 0 ms 与 11 ms RTT 均稳满 **`119.0–119.6 fps`**、零解码错误、零网络丢包；`16M` E2E (`12.28ms`) 反超 `v0.2.17` (`12.60ms`)，彻底击穿 72fps 假天花板 ✅ |
| **三仓合体停争抢后真机 3K/4K@120 复测（本地未提交，`core` + `apple-media` + `macos` 合体 `rc-cli --release --features bench-metrics`，停掉 `rc-host-agent` / `UURemoteServer` 空闲，M1 Pro，`2026-11-30`）** | **`bench synth` `3024×1964@120 HEVC QUIC`**：`8M` (5s) **`119.4 fps`** (`599/599/600`, `7.7M`, Enc `11.89/20.38 ms`, Dec `1.60/1.76 ms`, E2E `13.91/22.26 ms`, **`MaxFreeze 10.97 ms`**, `drops=0, c=0, decerr=0, lost=0`)；`16M` (5s) **`119.5 fps`** (`599/599/600`, `15.3M`, Enc `11.59/15.94 ms`, Dec `1.57/1.74 ms`, E2E `13.87/18.27 ms`, **`MaxFreeze 11.27 ms`**, `drops=0, decerr=0, lost=0`)；`30M` Run 1 (5s) **`119.5 fps`** (`599/599/600`, `28.7M`, Enc **`10.89/15.57 ms`**, Dec **`1.57/1.78 ms`**, E2E **`13.67/18.50 ms`**, **`MaxFreeze 12.10 ms`**, `drops=0, decerr=0, lost=0`)；`30M` Run 2 (7s) **`119.6 fps`** (`839/839/840`, `28.7M`, Enc `14.94/15.65 ms`, Dec `1.57/1.73 ms`, E2E `17.40/18.66 ms`, **`MaxFreeze 11.15 ms`**, `drops=0, decerr=0, lost=0`)；<br>**`bench synth` `3024×1964@120 HEVC inproc 16M` (5s)**：**`119.1 fps`** (`598/598/600`, `15.3M`, Enc `12.53/21.76 ms`, Dec `1.97/3.17 ms`, E2E `14.71/24.86 ms`, `MaxFreeze 12.82 ms`, `drops=0, decerr=0, lost=0`)；<br>**`bench synth` `3840×2160@120 HEVC QUIC 30M` (5s)**：**`93.2 fps`** (`469/469/600`, `22.9M`, Enc `27.64/31.35 ms`, Dec `1.94/2.73 ms`, E2E `30.84/34.83 ms`, `MaxFreeze 17.52 ms`, `h=[b=128 s=0 r=0 err=0] c=0 decerr=0 lost=0`)；<br>**`bench codec` `3024×1964@120 HEVC` (120f)**：`16M` `Sync 12.39/15.28ms (81.2fps)` / **`Pipe2 16.13/17.56ms (118.0fps)`** / `DecPipe2 1.93/2.00ms (986.4fps)`；`30M` `Sync 12.05/13.68ms (85.2fps)` / **`Pipe2 16.04/17.79ms (118.5fps)`** / `DecPipe2 1.94/2.01ms (1001.4fps)`（注：此时仍有 `scrcpy` 1M 后台解码进程 4.3% CPU） | 3K@120 `8M/16M/30M` 全部稳满 **`119.4–119.6 fps`**、零丢帧、零解码错误、`MaxFreeze <= 12.1ms`，完全追平历史最佳 `v0.2.17` (`119.3 fps`) ✅ |
| **三仓全链恢复/防假死/丢包统计/异步解码预算重构与真机漏斗验证（本地未提交，`core` + `apple-media` + `macos` 经临时 `--config` 联调，M1 Pro，`2026-11-30`）** | **`core`（18 crate）**：`cargo fmt` + `cargo clippy --workspace --all-targets -- -D warnings` 零警告，全量单测/集成测通过（含新增 9 项反例回归：`out_of_order_p_frame_does_not_evict_nearly_complete_idr`、`single_packet_p_arriving_before_idr_tail_displays_both_frames_without_idr_request`、`async_fatal_error_is_not_swallowed_by_take_keyframe_request`、`idr_controller_escalates_watchdog_stall_to_decoder_need_keyframe`、`consecutive_pre_encode_stale_p_drops_do_not_trigger_spurious_keyframe_request`、`single_packet_whole_frame_drops_report_accurate_10pct_loss`、`direct_bwe_does_not_ramp_bitrate_without_media_packet_delivery` 等）；<br>**`apple-media`（3 crate）**：`fmt` + `clippy --workspace --all-targets -- -D warnings` 零警告，**`60 passed, 0 failed`**（`rc-decode-vt` 26 + `rc-media-apple` 14 + `rc-mobile-ffi` 20，含 `idr_frame_dropped_flag_returns_recoverable_need_keyframe_not_fatal`、`transient_idr_callback_error_recovers_before_persistent_fatal_threshold`、`async_decode_budget_skips_late_present_without_breaking_dpb`）；<br>**`macos`（10 crate）**：`fmt` + `clippy --workspace --lib --bins -- -D warnings` 零警告，**`216 lib passed, 0 failed, 14 hardware-ignored`**（`rc-encode-vt` 34/34）；<br>**真机三仓合体 `rc-cli --release --features bench-metrics -- bench synth`（5s，`3024×1964@120 HEVC`，后台存在活动 `/Applications/RabbitControl.app/Contents/MacOS/rc-host-agent` + `scrcpy` 共享媒体引擎）**：`16M QUIC` **`97.6 fps`**（`Disp/Enc/Cap = 490/490/600`）、`12.6M`、Enc `27.67/33.40 ms`、Dec **`1.68/1.89 ms`**、E2E `29.96/35.75 ms`、**`MaxFreeze = 24.82 ms`**、`h=[b=108 s=0 r=0 err=0] c=0 decerr=0 lost=0`；`30M QUIC` **`85.2 fps`**（`428/428/600`）、`20.6M`、`Dec 1.71/2.00 ms`、**`MaxFreeze = 28.49 ms`**、`c=0 decerr=0 lost=0`；`30M inproc` **`94.4 fps`**（`475/475/598`）、`22.6M`、**`MaxFreeze = 34.74 ms`**、`c=0 decerr=0 lost=0`；隔离 `bench codec`（120f，`8M/16M/30M` 同场）：`Sync 13.0–13.4ms (71fps)` / `Pipe2 17.0–17.1ms (95.3–96.6fps)` / `DecPipe2 1.93ms (985–1018fps)`，且 `SpatialAdaptiveQPLevel=Disable` 零报错生效 | 全部 8 项诊断缺陷 + 编码超时断链三仓根治闭环；真机 100% 编码帧无损上屏、`decerr=0`、`lost=0`、`MaxFreeze <= 35ms` ✅ |
| **四仓无补丁全量门禁、CI 与正式发版终验（`core v0.2.19` / `apple-media v0.2.16` / `android-media 0.2.19` / `macos v0.2.17`，无 `.cargo/` `[patch]`，`2026-11-30`）** | **`core v0.2.19`**（`b1ba756aac3690b1f634806bef9f93d7b4551389`, **`1,152 passed, 0 failed, 2 ignored`**；Core CI `46365029724` 全 7 job 绿、Orchestrator `46365269895`、Finalize `46365634497` & `46365869282`，`isDraft: false`, `publishedAt: 2026-11-30T06:22:47Z`, 9 项资产已发布；下游 `win#10` / `ios#11` / `android#15`）；**`apple-media v0.2.16`**（`31b8ef8b9bb9db517e5936bb2faa0a49e763ce45`, 无 `.cargo/`，**`57 unit + 1 doc-test passed`**, `Release xcframework` `46366263235` `success`, `isDraft: false`, `publishedAt: 2026-11-30T06:33:00Z`, 2 项资产已发布）；**`android-media 0.2.19`**（`main@fe3e4df07d63782ae5638b853d15f91e42e23766`, `.cargo/config.toml` 仅保留 16 KB ELF 链接标志，**`34 passed, 0 failed`**, Android CI `46366233795` `success`）；**`macos v0.2.17`**（`9bd99b94b5a44ebae40019e57bc97806ef49eb6b`, 无 `.cargo/` 锁 `core v0.2.19` + `apple-media v0.2.16`，`cargo nextest run --workspace --no-fail-fast` **`399 passed, 26 skipped`** + `cargo test --doc --workspace` **`4 passed, 0 failed, 0 ignored`**, `macOS CI` `46373347832` `success`, `macOS Release` `46373452870` `success`, `isDraft: false`, `publishedAt: 2026-11-30T07:32:35Z`, 双架构 DMG 等 5 项资产已发布）；<br>*Phase B 待收敛项*：`S3-motion-120` 真机采集平滑度仍存缺口（Avg **`103.70 fps`** / `1% Low = 48.34 fps` / `IFI P95 = 16.67 ms` / `Hitch = 66.76 ms/s` vs `BENCHMARK_MACOS.md` 目标 `Avg >= 115` / `1% Low >= 95` / `Hitch <= 15 ms/s`） | 四仓无补丁全绿发布；下一步 Phase B 专攻 `S3-motion-120` 平滑度缺口 ✅ |
| **真机 8 向滚轮端到端与 AppKit `NSScrollView` 方向验证（`env -u RC_DEV_BUNDLE_ID ./scripts/macos-dev-run.sh`，`com.rabbitcontrol.dev`，M1 Pro，未提交 `[patch]`）**（`macos` `rc-ui --release --test session_flow_macos -- --ignored wheel_direction_real_machine --nocapture` + `swift -`，`2026-11-30`） | 替换 `crates/rc-ui/tests/session_flow_macos.rs` `wheel_direction_real_machine` 空桩为真实 QUIC + `CGEventPost` + `CGEventTap` 8 用例验证（Pixel DOWN/UP/RIGHT/LEFT `dy=-30/+30, dx=-24/+24` + Line DOWN/UP/RIGHT/LEFT `dy=-3/+3, dx=-3/+3`）：**`1 passed, 0 failed`（`1.76s`）**；只读 Swift AppKit `NSScrollView`（`isFlipped=true`）实测全部 8 个生成 `CGEvent` 滚轮事件均准确滚动对应方向（DOWN `origin.y +30`、UP `-30`、RIGHT `origin.x +24/+30`、LEFT `-24/-30`）；`cargo test -p rc-ui -- --test-threads=1` **`189 passed, 0 failed, 5 ignored`** | 8/8 方向真机与 AppKit 地面真值 100% 一致 ✅ |
| **全 TCC 光学端到端鼠标滚轮基准 `S8-mouse-wheel`（`env -u RC_DEV_BUNDLE_ID ./scripts/macos-dev-run.sh`，`com.rabbitcontrol.dev`，`1512x982@120`，M1 Pro，未提交 `[patch]`）**（`macos` `rc-cli --release --features bench-metrics -- bench run --suite s8 --runs 1`，`2026-11-30`） | **`wheel_i2p_ms P50/95 = 31.38 / 70.03 ms`**（`n=18`, `P99 = 73.49 ms`）、**`wheel_inject_to_app_ms P50/95 = 2.40 / 8.58 ms`**（`P99 = 9.56 ms`）、**`wheel_delivered_ratio_pct = 99.77%`**；视频节拍 **`104.87 fps`**（`cap=1385, pres=1259`, `1% Low 46.80 fps`）、`e2e_presented P50/95 = 22.17 / 29.63 ms`、`hitch = 64.39 ms/s`、`sustained_drop = 0.0%` | 滚轮 `99.77%` 交付、注入到应用 `2.40 ms`、`0.0%` 持续掉帧 ✅ |
| **全 TCC 授权真机输入注入、指针精度与光学 I2P/鼠标/键盘验证（`env -u RC_DEV_BUNDLE_ID ./scripts/macos-dev-run.sh`，`com.rabbitcontrol.dev`，`screen_recording=true, accessibility=true, input_monitoring=true`，M1 Pro，未提交 `[patch]`）**（`macos` release，`2026-11-30`） | **`rc-input-macos --release -- --ignored --nocapture --test-threads=1`**：**4 passed, 0 failed**（`1.03s`，`capture<-inject` 20/20 样本 P50 **`247.58µs`** / min `155.54µs`、`capture_inject_loopback` `8->8->5` `ScreenBounds 1512x982`、`wheel_line_unit_roundtrip`、`inject_moves_cursor`）；<br>**`rc-ui --release --test session_flow_macos -- --ignored real_hardware_aspect_and_pointer_accuracy --nocapture`**：**1 passed, 0 failed**（`2.19s`，`dock_left_chrome=0.46pt`、`center=0.68pt`、`top_right=0.40pt`，均 `<=2.0pt`；`max_fps=380`、`120fps` 切分辨率与显示恢复全过）；<br>**光学条码 `rc-cli --release --features bench-metrics -- bench run`（`runs=1`）**：`S4-step-i2p` `step_i2p P50/95=32.77/66.79ms`, `avg=99.0fps`, `1% Low=40.0fps`, `E2E P50/95=23.12/33.33ms`；`S5-drag-track` `drag_spatial_lag P50=37.48px`, `drag_equiv_lag P50/95=31.23/39.36ms`, `lag_jitter=8.13ms`, `avg=98.9fps`；`S6-idle-wakeup` `wakeup_first_frame P50=86.65ms`, `wakeup_ramp P50=139.28ms`, `avg=74.0fps`；`S7-mouse-click-drag` `click_i2p P50/95=32.36/59.17ms`, `double_click_recognized=100.0%`, `avg=99.9fps`；`S9-mouse-quic-e2e` **`quic_input_oneway P50/95=0.169/0.688ms`**, **`pointer_accuracy_err P50/95=0.323/0.694px`**, `step_i2p P50=29.82ms`, `avg=103.7fps`；`S11-mouse-cursor-sync` **`cursor_split_slow P50=4.86px`** (`<=8px`), **`cursor_settle P50=23.19ms`** (`<=35ms`), `pointer_accuracy_err P50=0.283px`；`S12-key-typing-quic` `key_i2p P50=33.11ms`, `key_up_i2p P50=32.57ms`, **`keys 52/52`（`0.0%` drop, `0` OOO, `0` stuck）**, `avg=104.5fps` | 三项 TCC 权限齐备：`rc-input-macos` 4/4、指针精度 `<=0.68pt`、QUIC 输入单向 `0.17ms`、键鼠 `0%` 丢键/光标收敛全达标 ✅ |
| **TCC 授权真机硬件验证（`env -u RC_DEV_BUNDLE_ID ./scripts/macos-dev-run.sh`，`com.rabbitcontrol.dev`，`screen_recording=true, accessibility=false, input_monitoring=false`，M1 Pro，未提交 `[patch]`）**（`macos` release，`curtain --mode anim` 前景动态刺激，`2026-11-30`） | **`loopback --backend real --resolution 1920x1080 --fps 60 --duration 15s`**（`curtain --fps 60`，`capture=sck encoder=videotoolbox decoder=videotoolbox renderer=metal`）：P50 **`11.38 ms`** / P95 **`21.22 ms`** / P99 **`24.94 ms`**、`displayed=55.87 fps`（`838/839`）、`max_queue_depth_seen=2`、`dropped_budget=0`、`lost_in_network=0`（**Gate PASSED**）；*注*：`loopback --backend real --resolution 3024x1964 --fps 120` 按 `PipelineConfig::default()` 硬编码 `H.264 @ 8Mbps`（`max_queue_depth=2` 门禁）测得 `75.0 fps / 34.78 ms / max_queue_depth_seen=3`（**Gate FAILED**），而生产 3K@120 HEVC QUIC 见下 `real_hardware_sustained_120fps`；<br>**`test rc-capture-macos --release -- --ignored --nocapture --test-threads=1`**（`curtain --fps 60`）：**2 passed, 0 failed**（`sck_captures_at_60fps`: `count=117, dt p50=16667µs`；`sck_stream_rebuilds_after_stop`）；<br>**`test rc-encode-vt --release -- --ignored --nocapture --test-threads=1`**：**6 passed, 0 failed**（1080p 输入→输出 P50/95 = **`9.58 / 11.15 ms`**，`submit->callback` P50 = **`8.98 ms`**）；<br>**`test rc-ui --release --test session_flow_macos -- --ignored real_hardware_sustained_120fps --nocapture`**（`curtain --mode anim --fps 120`, `1512x982` HiDPI `120Hz` QUIC）：恢复 `kCMTimeZero` 前（`minimum_frame_interval_us=8_333µs`）**FAILED**（`median_last_15 < 100.0`）→ 恢复 `kCMTimeZero` 后（`minimum_frame_interval_us(>=120)=0`）**PASSED（`ok`, `25.74s`）**；<br>**光学条码 `rc-cli --release --features bench-metrics -- bench run`**（`1512x982`, `runs=1`）：`S1-static-idle` `pres=0`（`0.0fps, cap=33, hitch=0.0ms/s`）；`S2-motion-60` **`60.70 fps`**（`cap=915, pres=911`）、`1% Low 32.18 fps`、`e2e_presented P50/95 = 29.17 / 44.96 ms`；`S3-motion-120`（`8_333µs` → **`kCMTimeZero`**）：`cap 1421 → 1691 (112.7 fps)`、`pres 1376 (91.72 fps) → 1556 (103.70 fps)`、`skipped 323 → 219`、`1% Low 42.03 → 48.34 fps`、`hitch 91.72 → 66.76 ms/s`、`A4 3.10 → 2.08 ms`、`e2e_presented P50/95 24.01/32.30 → 22.12/29.20 ms`；<br>*受限项*：该阶段因 `accessibility=false`、`input_monitoring=false` 暂跳过 `rc-input-macos` 与 `S4–S13`（随后全授权复测见上行） | `real_hardware_sustained_120fps`、`1080p60 real loopback`、`rc-capture-macos` (2/2)、`rc-encode-vt` (6/6) 与修复后 `S1–S3` 全部通过 ✅ |
| **本地 post-`v0.2.18`/`v0.2.16` 真机修复与合成/弱网/HUD 验证轮（未提交发版）**（`core` + `macos` 本地 `.cargo/config.toml` `[patch]`，`rc-cli --features bench-metrics` release，M1 Pro，`2026-11-30`） | **`macos` `rc-cli bench codec --resolution 3024x1964 --fps 120 --codec hevc --bitrate 16000000 --frames 120`（Before `v0.2.16` `30c148c` → After `[patch]` `speed_over_quality_for(HEVC, Balanced)=true`）**：Sync P50/95 `16.05/17.91 ms (61.1 fps)` → **`9.18/12.76 ms (101.8 fps)`**、Pipe2 P50/95 `28.89/29.93 ms (67.6 fps)` → **`15.47/18.08 ms (123.3 fps)`**；另 `1080p@60` H.264 **`6.17/8.13 ms` (`153.8 / Pipe2 138.1 fps`)**、HEVC **`6.58/9.62 ms` (`144.0 / Pipe2 135.8 fps`)**，`3024x1964@60` HEVC **`9.28/11.71 ms` (`103.6 / Pipe2 117.4 fps`)**；<br>**`macos` `rc-cli bench synth --mode quic --resolution 3024x1964 --fps 120 --codec hevc`（Before `v0.2.16` `16M` → After 本地 `[patch]`）**：`16M` Before `68.5 fps (276/480)`、Enc `39.15/42.88 ms`、E2E `41.58/45.29 ms`、`drops=202 (h=202)` → After（5s）**`119.2 fps` (`598/600`)**、`14.7 Mbps`、Enc **`10.04/16.34 ms`**、Dec **`1.75/1.89 ms`**、E2E **`12.60/18.81 ms`** (`drops=0, lost=0`)；`8M`（5s）**`119.2 fps` (`598/600`)**、`7.3 Mbps`、Enc **`10.11/16.57 ms`**、Dec **`1.71/1.82 ms`**、E2E **`12.23/18.69 ms`** (`drops=0, lost=0`)；`384 KiB` Pacer 复测 `8M`（5s）**`119.3 fps` (`599/601`)**、`7.7 Mbps`、Enc **`9.40/15.52 ms`**、Dec **`1.70/1.81 ms`**、E2E **`11.56/17.64 ms`** (`drops=0, h=0, c=0, decerr=0, lost=0`)；<br>**`core` `cargo test -p rc-net quic_delay_5ms_mixed_bursts_zero_rx_loss -- --nocapture`**（`UdpDelayProxy` 5ms RTT 0% 丢包，120fps @ `32 Mbps` pacing）：`frames_sent=240, arrived=2988, nacks=0, loss_rate=0.0000, tx_dropped=0`；<br>**双仓全门禁**：`core` **1,152 passed** (0 failed, 2 ignored)，`macos` `[patch]` **399 unit/integration + 4 doc = 403 passed** (0 failed, 26 hardware/GUI-ignored) | `0 P0 / 0 P1 / 0 P2`，根治 2× HEVC 退化与 5ms LAN Pacer 帧内截断丢包（3K@120 `68.5 → 119.2 fps`, `41.58 → 12.60 ms`） ✅ |
| **Wave F1–F3 四仓无补丁全量门禁、CI 与正式发版终验 + M1 Pro 弱网/合成复测**（`core v0.2.18` / `apple-media v0.2.15` / `android-media main@cf06d87` / `macos v0.2.16` 无补丁；`rc-cli bench synth` 为发版前 `[patch]` 构建 M1 Pro 实测，`2026-11-30`） | **`core v0.2.18`**（`50c10d3`, **1,145 passed**, 0 failed, 2 ignored；Core CI `46345469374` 全 7 job 绿、Orchestrator `46345698854`、Finalize `46346046601` & `46346476242`，9 项资产已发布）；**`apple-media v0.2.15`**（`ab7940d`, 无 `.cargo/`，**58 passed**, 0 failed；`Release xcframework` `46346835171` 绿，2 项资产已发布）；**`android-media main@cf06d87`**（无 `[patch]` 保留 16 KB ELF 链接标志，**34 passed**, 0 failed；Android CI `46346810807` 绿）；**`macos v0.2.16`**（`30c148c`, 无 `.cargo/` 锁 `core v0.2.18` + `apple-media v0.2.15`，**398 passed + 4 doc-tests passed**, 0 failed, 26 hardware/GUI-ignored；`macOS CI` `46348041012`、`macOS Release` `46348170684`，双架构 arm64/x86_64 DMG 共 5 项资产已发布）；<br>**`core` Release 弱网与延迟专项**（`cargo test --release -p rc-net -p rc-pipeline -p rc-session -- --test-threads=1 --nocapture`）：**415 passed**（`rc-net` 69 + `rc-pipeline` 52 + `rc-session` 294），5% UDP 丢包 24-pkt 帧经 `tx_loss_rate()` + 多块 XOR FEC 从 **`15/48 (lost=33)` 提升至 `38/48 (lost=10)`**（`max_tx_loss=0.3847`, `sender_rx_loss=0.0000`），`HostSession` 真 QUIC 丢包 **3% → `fec_active=true, smoothed_loss=0.0282, client_displayed=57`** / **5% → `fec_active=true, smoothed_loss=0.0406, client_displayed=50`**，`connection_survives_packet_loss` (3% UDP loss) **`299/300` (`0.997`), `cwnd=59586`**（修前 `28733`）、`rtt_us=227`、`host_loss=0.0224`，`mtls_vs_non_mtls_latency_benchmark` dg `p50=66µs / p99=281µs`、ctrl `p50=60µs / p99=152µs`；<br>**`macos` Clean-link `rc-cli bench synth`（发版前 `[patch]` 构建，HEVC，M1 Pro `load avg 11.28`）**：`quic 1920x1080@60 14M` 2-run **`59.8 / 59.6 fps (300/300)`**、Enc P95 **`6.80 / 6.74 ms`**、E2E P50/95 **`8.27/11.26 & 8.27/10.96 ms`**（`drops=0, lost=0`）；`quic 3024x1964@120 16M` run 2 **`68.5 fps (345/600)`**、`8.9 Mbps`、Enc P50/95 `39.25/42.92 ms`、Dec `1.76/1.87 ms`、E2E **`41.67/45.35 ms`**（`lost=0, decerr=0`；run 1 初拍 `65.3 fps / 41.76 ms / c=1, decerr=1`） | `0 P0 / 0 P1 / 0 P2`，四仓无 `.cargo/` 补丁全绿发布；clean link 零回退且 3%/5% 丢包恢复与 cwnd 显著改善 ✅ |
| **Track B Wave B1–B3 / Phase R3 四仓无补丁全量门禁、CI 与正式发版终验**（`core v0.2.17` / `apple-media v0.2.14` / `android-media main@d816056` / `macos v0.2.15`，`2026-11-30`） | `core v0.2.17`（`5d62394`）**1,134 passed** (0 failed, 2 ignored；Core CI `46335737841` 全 7 job 绿、Orchestrator `46335959418`、Finalize `46336298902` & `46336576455`，9 项资产已发布)；`apple-media v0.2.14`（`e82ae62`，无 `.cargo/`）**58 passed** (0 failed, 0 ignored；`Release xcframework` `46336989570`，2 项资产已发布)；`android-media main@d816056`（`1461375`+`d816056`，无 `[patch]` 保留 16 KB ELF 链接标志）**34 passed** (0 failed, 0 ignored；Android CI `46336933452` 绿)；`macos v0.2.15`（`c05d6a1`，无 `.cargo/` 锁 `core v0.2.17` + `apple-media v0.2.14`）**398 passed + 4 doc-tests passed** (0 failed, 26 hardware/GUI-ignored；`macOS CI` `46338124958`、`macOS Release` `46338212901` 双架构 DMG + 校验和共 5 项资产已发布)；另 Wave B3 阶段 `cargo test --release -p rc-capture-macos -p rc-encode-vt -p rc-render-macos -- --test-threads=1 --nocapture` **93 unit + 2 doc = 95 passed** (9 ignored) | 0 failed / `0 P0 / 0 P1 / 0 P2`，四仓无 `.cargo/` 补丁全绿发布 ✅ |
| **Track B `rc-cli bench synth` Before（`v0.2.16/v0.2.14`）vs After（发版前终版 Track B `[patch]` 构建）**（`macos` `cargo run --release -p rc-cli --features bench-metrics -- bench synth`，HEVC，M1 Pro；Before `load avg 4.38` → After `6.29`，`2026-11-30`） | **`quic 3024x1964@120`（`16M`, 5s, 2-run）**：FPS `68.3 / 68.3` → **`68.6 / 68.8`**（`346/601`, `346/600`），Mbps `8.8 → 8.9`，Enc P50/95 `39.57/43.05 & 39.74/43.08` → **`39.20/42.78 & 39.19/42.84 ms`**，Dec `1.82/2.11 & 1.82/2.10` → **`1.77/1.89 & 1.77/1.88 ms`**，E2E `42.18/45.55 & 42.30/45.65` → **`41.73/45.22 & 41.63/45.26 ms`**，drops `253 → 252` (`lost=0`)；<br>**`quic 1920x1080@60`（`14M`, 5s, 2-run）**：FPS `59.4 / 59.6` → **`59.6 / 59.8`** (`300/300`)，`8.1M → 8.1M`，Enc `6.72/7.37 & 6.84/7.57` → **`6.62/7.23 & 6.64/7.12 ms`**，Dec `1.16/1.70 & 1.19/1.76` → **`1.07/1.68 & 1.11/1.67 ms`**，E2E `8.58/11.34 & 8.75/11.46` → **`8.25/11.02 & 8.31/11.16 ms`** (`drops=0, lost=0`)；<br>**`inproc 3024x1964@60`（`4M/8M/14M/30M/60M`, 3s）**：FPS `59.5/59.2/59.4/59.4/59.5` → **`59.2/59.8/59.9/59.5/59.9`**，Mbps `3.7/7.1/12.3/21.0/27.7` → **`3.8/7.5/13.2/21.0/27.8`**，Enc P50/95 `15.90/18.53 · 16.48/19.84 · 17.05/20.51 · 16.84/20.34 · 16.91/21.02` → **`15.66/16.63 · 15.73/16.71 · 15.71/16.31 · 15.65/16.79 · 16.06/17.57 ms`**，E2E P50/95 `17.81/20.57 · 18.57/22.12 · 19.37/22.82 · 19.19/22.62 · 19.28/23.37` → **`17.56/18.68 · 17.61/19.14 · 17.65/18.38 · 17.59/18.91 · 18.20/20.02 ms`** (`drops=0, lost=0`) | 零回退、clean link 无额外开销 ✅ |
| **Track B 自适应 XOR FEC 与 `rc-net`/`rc-pipeline`/`rc-session` Release**（`core` `cargo test --release -p rc-net -p rc-pipeline -p rc-session -- --test-threads=1 --nocapture`，`2026-11-30`） | **409 passed** (`rc-net` 65 / `rc-pipeline` 51 / `rc-session` 293)；`connection_survives_packet_loss` (3% UDP loss, `seed=42`)：**297/300 (0.990), lost=3 → 299/300 (0.997), lost=1**（proxy `1662/36/1698 → 1665/36/1701`, `cwnd=28733, rtt_us=205, host loss_rate=0.0224`）；`mtls_vs_non_mtls_latency_benchmark`：handshake `avg=0.63/p50=0.64` → **`0.59/0.61 ms`**，datagram RTT `p50=61/p99=210` → **`62/191 us`**，control RTT `p50=60/p99=179` → **`60/160 us`**；`fec_no_parity_when_loss_is_zero` / `zero_loss_emits_zero_parity_packets_and_three_percent_loss_recovers_in_controller` / `host_fec_loss_hysteresis_zero_overhead_and_deadband` 全绿 | 3% 丢包 299/300 恢复，0%/`<=0.5%` 零 parity 包 ✅ |
| **Track B Opt B1/B2 Swift VT 探针（发版前终版 Track B 探针，`swift -`, `420v`, HEVC `1.35x`, `llrc=false`, `SAQP=0`）**（`macos` M1 Pro，`2026-11-30`） | **Opt B2 `S-Sparse120`**（`3024x1964@120` `MinQP=24`, 2.0s `<1%` `240x240` → 30f 突滚）：`120fps_const (pts=8333us)` steady `4.63M` / total `6.12M` / wake `[13.71,13.51,13.12]ms` / `[175,123,101]KB` → **`40fps_clamped (pts=8333us)` steady `3.20M` (−31%)** / **total `5.02M`** / **wake `[13.82,13.68,13.28]ms` (0ms DVFS 惩罚)** / **`[104,74,64]KB` (−40%)**（`60fps_vfr 5.91M` / `40fps_vfr 4.71M` 反升）；<br>**Opt B1 `S-MotionScroll`**（`3024x1964@60`, 180f, `14M/30M/60M`）：`14M` 自然 QP 已 `>=27`（@60 `11.99M` / @120 `12.44M`）；`30M` `HighDetail` `27.86/28.03/28.19M`、`Moderate` `QP=27` **`1.63M` (−13.3% vs `QP=24` `1.88M`)**；`60M` `HighDetail` `QP=27` **`44.35M` (−20.9% vs `QP=19` `56.07M`, −18.5% vs `QP=24` `54.43M`)**、`Moderate` `QP=27` **`1.67M` (−17.3% vs `QP=19` `2.02M`, −9.7% vs `QP=24` `1.85M`)**，Enc P50 `12.06–12.41ms` | Opt B2 省 31% 码率且零唤醒延迟；Opt B1 于 `>14M` 最高省 20.9% ✅ |
| **编译与五仓全量门禁**（`core` / `macos` / `apple-media` / `android-media` / `server`，2026-11-29） | `core v0.2.15` **1,103 passed** (0 failed, 2 ignored)；`apple-media v0.2.12` **46 passed** (0 failed, 0 ignored)；`android-media`（同步 `v0.2.15`）**25 passed** (0 failed, 0 ignored，NDK 16 KB ELF CI 绿)；`macos v0.2.13`（无 `.cargo/` 本地补丁，锁 `core v0.2.15` + `apple-media v0.2.12`）**全仓通过** (0 failed，含 `window-bench` clippy 与 JS DOM 门禁)；`server` **130 passed**；`fmt`/`clippy -D warnings`/JS/bash 门禁全绿 | 0 failed / 0 警告 ✅ |
| **Track A Wave 1–3 四仓无补丁全量门禁、CI 与发版终验**（`core v0.2.16` / `apple-media v0.2.13` / `android-media main@392ea34` / `macos v0.2.14`，2026-11-30） | `core v0.2.16`（`18f06da`）**1,121 passed** (0 failed, 2 ignored；Core CI `46322512003`、Orchestrator `46322710661`/`46323438458`、Finalize `46323692991`、9 项资产已发布)；`apple-media v0.2.13`（`48e7ff5`，无 `.cargo/`）**58 passed** (0 failed, 0 ignored；`Release xcframework` `46324035659` 绿)；`android-media main@392ea34`（去 `[patch]` 保留 16 KB ELF 链接标志）**34 passed** (0 failed, 0 ignored；CI `46323096459` 绿)；`macos v0.2.14`（`0bcdd8c`，无 `.cargo/` 锁 `core v0.2.16` + `apple-media v0.2.13`）**392 passed** (0 failed, 26 ignored；`macOS CI` `46325047882`、`macOS Release` `46325107694` 双架构 DMG 已发布) | 0 failed / `0 P0 / 0 P1 / 0 P2` ✅ |
| **Track A Wave 3 5 档 MinQP 阶梯与手动码率基准（After）**（`macos` `rc-cli --features bench-metrics` release + Swift VT probe，M1 Pro，2026-11-30） | **`inproc 3024×1964@60 HEVC (3s)`**（Before→After）：4M/8M/14M/30M/60M 实测 **`3.7 / 7.5 / 13.2 / 21.0 / 27.7 Mbps`**（Before `3.2/6.4/11.0/17.1/23.9M`）、**`59.1–59.9 fps`**（Before `49.9–51.2fps`）、Enc P50 **`16.54 / 15.96 / 16.33 / 16.00 / 16.21 ms`**（Before `~31.5ms`，减半）、**`drops=0`**（Before `25–29`）；<br>**`quic 3024×1964@120 HEVC 16M (5s, 2-run)`**：`68.5 / 68.8 fps`、`8.9 Mbps`、Enc P50 `39.21 / 39.23ms`、`lost=0, decerr=0`（系统 `load avg 5.37` vs Wave 0 空载 `71.2fps / 9.2–9.3M / 38.47–38.61ms`）；<br>**Swift 5 档 VT probe**（`MinQP=30/27/24/21/16`, `180f@60`, steady 30..179, `OSStatus=0`）：`3024×1964@60 llrc=false` Pattern B **`10.87 / 15.50 / 21.24 / 33.97 / 34.85 Mbps`**、Pattern A 4M **`0.47 Mbps` (−23.0%)**；`1920×1080@60 llrc=true` Pattern B **`2.70 / 3.67 / 6.50 / 18.20 / 45.37 Mbps`**；Enc P50 无回退（3K `12.2–12.9ms` / 1080p `1.4–9.1ms`）；`rc-encode-vt` `--ignored` 运行态测试 `1 passed` | 5 档单调区分、Enc P50 减半、0 掉帧 ✅ |
| **VT `MinAllowedFrameQP` & `SpatialAdaptiveQPLevel` 真机运行态**（`macos` `rc-encode-vt`，`--ignored`） | `Hevc 3024x1964@120 llrc=false`：MinQP `14M=Some(0) → 60M=Some(0) → 14M=Some(0)`、`SAQP_dis=Some(0)`；`Hevc/H264 1920x1080@60 llrc=true`：MinQP 三态 `Some(0)`、`SAQP_dis=None` | 动态跨档 40M 生效，OSStatus 全 `0` ✅ |
| **已发版与当前基线版本**（`TokenBoom` 多仓） | `spec v1.0.1`、`server v0.1.12`、`core v0.2.16`（`18f06da`，手动码率直透 + 重连隔离重放 + UU 3 模光标 + `RequestIdr` + 软硬解解耦）、`apple-media v0.2.13`（`48e7ff5`，`CFNetwork` 代理 + `SPS+PPS` + FFI 媒体开关）、`android-media` 同步 `core v0.2.16`（`392ea34`，16 KB ELF CI 绿）、`macos v0.2.14`（`0bcdd8c`，5 档 QP + `4M` + UU 光标 CSS/DOM + 真自启/防休眠 + 双架构 DMG）、`android bc598b8` | 详见 §13 发布记录 |
| **SCK 60fps 真机采集**（`macos` `rc-capture-macos`，`macos-dev-run.sh`） | `FrameMailbox` 替换后 2s 采集 **149 帧 (74.5fps)**，`dt` p50=16.67ms；`sck_stream_rebuilds_after_stop` 通过 | ≥116 帧/2s ✅ |
| **VideoToolbox 1080p 硬件编解码**（`macos` `rc-encode-vt`/`rc-decode-vt` release） | 编码（300f, `LLRC=on`）：P50 **9.16ms** / P95 **10.79ms**，PSNR 56.18dB；解码：P50 **0.93ms** / P95 **1.74ms** | 编/解达标 ✅ |
| **Metal 真实窗口呈现**（`macos` `rc-render-macos` `window_present` 60s soak） | 3,600 帧 P50 **0.210–0.369ms** / P99 **1.128–1.812ms**，`late=0`、`unfinished=0` | ≤2ms ✅ |
| **M1 Gate 假后端基线**（`core` `--backend auto`，1080p60 60s / 静态 30s / 4×减速） | 60s P50 **9.20ms** / P99 **20.60ms** / **59.9fps** / conv 1000ms；静态 `encoded=0`；4× 减速队列峰值 1 有界不涨 | 全项 ✅ |
| **M1 Gate 真机终验**（`macos` `--backend real`，SCK→VT→VT→Metal 1080p60 60s） | **P50 11.283ms** / **P99 21.203ms** / **70.00fps**（4,201 帧零丢帧）/ conv 1000ms / 队列峰值 2；15s 持续运动 P50 11.164ms / 69.47fps；30s 静屏单核 CPU **1.51%** (`repeat=0`) | P50≤18 / P99≤35 / ≥58fps ✅ |
| **M2 localhost 双进程真机**（`macos` `rc-cli` release，60s 640×360 / 90s 1080p） | 60s 首帧 **630ms** / P50 **10.8ms** / P99 **18.5ms** / **68.3fps** / 输入单向 **1.29ms**；1080p90s 首帧 677ms / P50 17.2ms / P99 26.3ms / 零丢包 | Gate 全过 ✅ |
| **M2 2h localhost Soak**（`core`+`macos` fake 1080p60，7,211s） | **0 崩溃**，host/client 内存 **−38.5% / −20.2%**，P50 **3.98ms** / P99 **8.52ms**，70.5min 纪元刷新无感重建（179,975 帧零丢包） | 内存 <5% / 0 崩溃 ✅ |
| **QUIC 传输与输入通道**（`core` `rc-net`/`rc-input` + `macos` `rc-input-macos`） | 3% 丢包 297–300/300 帧重组（99–100%）；urgent 独立流 9µs 入队超越 ~118 控制消息；NAT rebind 存活；1000Hz 鼠标 ≤300 包/s；120Hz 微滚轮 `MouseWheelPixel` **100%** 交付（修前 0%） | 全项 ✅ |
| **音频与 W2/W3/W4 工具引擎**（`core` `rc-audio`/`rc-tools` + `macos` `rc-ui`） | IMA-ADPCM 4:1 + SCK 独立音频流；W2 64KiB 分块文件传输；W3 多 PTY（上限 8，256KiB 回放，Owner/Guest 严格隔离）；W4 非阻塞 TCP 端口转发 | 端到端全绿 ✅ |
| **ECC PKI / mTLS 与 Relay E2EE 延迟**（`core` `mtls_bench` / `mtls_loopback`） | 握手 P50 **0.57–0.61ms**；UDP mTLS P50 **1.33–1.44ms**；Relay E2EE P50 **1.04–1.06ms** / P99 **1.44ms**；datagram RTT 59–61µs | 全链 P-256 mTLS ✅ |
| **Retina HiDPI 1:1 直出 + `LLRC_MAX_PIXELS`**（`core v0.2.9` + `macos`，M1 Pro） | `3024×1964@60` HEVC `Pipe2` **54.7 → 113.9 fps**（`+108%`，P50 `36.09 → 17.07ms`）；`3456×2234@60` **91.3fps**；`1080p60` `LLRC=on` 零回退 | HiDPI 满帧 ✅ |
| **120Hz 3-deep 编码流水线**（`core` `rc-pipeline` + `macos` `rc-encode-vt`） | `>=120fps -> max_in_flight=3`：`2774×1802@120` HEVC `inproc` **119.5 fps** / `quic` **119.3 fps**（E2E P50 14.42ms，0 丢帧） | 突破 100fps 墙 ✅ |
| **重构 Stage-A：三大万行文件拆解**（`core v0.2.10` + `macos v0.2.9`） | `session_bridge.rs` (12.8kL→26 文件, ≤770L)、`host_bridge.rs` (16.9kL→27 文件, ≤954L) + `bridge_shared.rs`（交叉引用 0/0）、`commands.rs` (13.6kL→25 文件, ≤970L) | 评审 0 issues ✅ |
| **重构 Batch 1：万行信令模块与增量编译**（`server` + `core`，2026-11-29） | `signal.rs` (13.0kL→23 文件, ≤856L)：`check` **3.04→1.67s (−45.1%)** / `test` **7.14→4.12s (−42.3%)**；`signal_client.rs` (11.6kL→18 文件, ≤885L)：`check` **−23.6%** / `test` **4.58→2.85s (−37.9%)** | 万行文件清零 ✅ |
| **重构 Batch 2：六大 `4,000L+` 模块拆解**（`server` + `core`，2026-11-29） | `server` `store/`(17)、`api/`(11)、`relay/`(10, `splice.rs` 未动)；`core` `p2p/`(12)、`auth_client/`(9)、`relay_transport/`(11)；最大生产文件 ≤798L / 函数 ≤237L | 6/6 评审 0 issues ✅ |
| **重构 Batch 3：`rc-session` 测试抽离 + 前端 JS 拆解**（`core` + `macos`，2026-11-29） | `host_session`/`client_session` 生产代码 SHA-256 逐字节一致 + 11 测试文件（109/109 单测）；`session.js`/`app.js` 各拆为 10 个扁平 JS（≤924L / ≤860L，零 `.innerHTML`） | 3/3 评审 0 issues ✅ |
| **macOS 三大媒体 FFI 测试抽离**（`macos`，2026-11-29） | `rc-capture-macos` / `rc-encode-vt` / `rc-render-macos` 仅抽离 `#[cfg(test)]`（新文件 ≤917L），5/5 生产/feature 段 SHA-256 与 `HEAD` 逐字节一致，84/84 测试清单等价 | 评审 0 issues ✅ |
| **带宽/延迟/FPS/画质联合修复 A/B**（`core v0.2.12` + `macos v0.2.11`，M1 Pro 真机 QUIC+Pacer，3-run 中位） | `typing30_1080p60_hevc_14M`：**17.09→0.60 Mbps (−96.5%)**，E2E **86.18/119.29→9.32/10.68ms (−89%)**，丢帧 **44→0**；`motion_2040x1324_120_hevc_14M`：1% Low **70.1→79.0 (+13%)**，Enc P95 **20.56→12.34ms (−40%)**，E2E **−39%**；120fps HiDPI 默认（`2774×1802 30M`→`2040×1324 14M`）：**31.1→14.0M (−55%)**，`bench codec` Sync **106.1→185.2fps (+74.5%)**；`light15` Y-PSNR p10/p50 **52.7/55.3 dB**（+4.8 dB P10） | A/B 全面达标 & 评审 0 issues ✅ |
| **UDP P2P `34.8 Mbps`/`41 fps`/`52.3 ms` 修复与 16M 合成 QUIC 基准**（`core`+`macos` 本地 `[patch]`，`rc-cli --features bench-metrics` release，`2026×1316@120 HEVC 16M` 5s） | **119.6 fps**（`599/600`），实测 **15.3 Mbps**，Enc P50/P95 **5.36 / 11.69 ms**，Dec P50/P95 **1.17 / 1.29 ms**，E2E P50/P95 **7.33 / 13.56 ms**（`drops=0, h=0, c=0, decerr=0, lost=0`） | fps≥115 / ≤17M / E2E P50<12ms / 0 丢帧 ✅ |
| **大文件全面模块化拆分 + A/B 性能优化复核**（`core` + `macos` `[patch]`，release `--features bench-metrics`，3-run 中位） | **Before**：`codec` 5.20/5.69ms (`189.9fps`)；`inproc` 119.5fps E2E **6.72/13.42ms**；`quic` 119.5fps E2E **7.41/14.17ms**；`mTLS` 66/67µs。<br>**Final（全拆分 + 保留 Opt A，回退 Opt B）**：`codec` **5.16/5.35ms (`194.3fps`)**；`inproc` **119.6fps** E2E **6.61/12.95ms**；`quic` **119.5fps** E2E **7.41/13.54ms**（P95 −0.63ms，Opt A `7.34ms`）；`mTLS` **69/67µs**；零丢帧 (`drops=0, lost=0`) | 全红线零退化，P95/编解码稳中有进，双仓 `>1,200L` 生产文件 **0 个** ✅ |
| **评审 P0/P1/P2 修复后复核**（`core` + `macos` `[patch]`，`rc-cli --features bench-metrics` release 1080p@120 H.264 QUIC 3-run & `rc-net` `mtls_loopback`） | `quic`（3-run 中位）：**119.5 fps**（`599/600`），**13.5 Mbps**，Enc **6.14/12.35ms**、Dec **1.22/2.18ms**、E2E **8.11/14.38ms**（`drops=0, h=0, c=0, decerr=0, lost=0`）；`mtls_loopback`：handshake **0.68ms**，steady-state datagram/control RTT P50 **72µs / 63µs** | E2E P50≤12ms / ≥115fps / 0 丢帧 ✅ |
| **14" MBP 120Hz UFO Test 对标 A/B**（独立 `vt_ab_bench` M1 Pro，`3024×1964@120` HEVC，`120` 帧定频 + NV12 Y-PSNR，2026-11-29） | **Before (`2026×1316@120`, 16M / 30M)**：**15.26 / 28.46 Mbps**（P 帧 14.22 / 27.14M）、文本 PSNR **21.07 / 21.24 dB**、120.0 / 119.9 fps；**After (`3024×1964@120`, `MinAllowedFrameQP=24` + `SpatialAdaptiveQPLevel=0`)**：**6.03 Mbps**（P 帧 **4.02 Mbps**）、文本/运动 PSNR **43.03 / 46.79 dB**（**+21.8 dB**）、Enc P50 **14.54 ms**（比 `SAQP=Default` 的 24.96ms **−42%**）、**118.8 fps** (`drops=0`)；全屏重滚 (`scroll_3024`) **16.41 Mbps** / P50 **12.40 ms** / **119.1 fps**（非限频极速 **124.4 fps**） | 对齐并反超竞品 (`5.8M@112fps`)：带宽 −60%～−79%，Retina 清晰度 +21.8 dB ✅ |
| **1:1 Retina `3024×1964@120` 生产全链路验证**（`core`+`macos` `[patch]`，`rc-cli --features bench-metrics` release，`2026-11-29`） | `bench codec` `3024×1964@120 HEVC`：**Sync 8.95/10.25ms (108.7fps)**，**Pipe2 15.48/16.56ms (125.0fps)**，**DecSync 1.67/2.45ms**，**DecPipe2 1.94/2.06ms (1018.7fps)**；`bench synth quic 3024×1964@120`（5s 满熵压测）：**119.2 fps** (`598/600`)，**Enc 10.17/16.48ms**，**Dec 1.76/1.94ms**，**E2E 13.37/19.59ms** (`drops=0, h=0, c=0, decerr=0`)；`1080p60 quic`：**59.5 fps**, `7.9M`, E2E **8.45/11.15ms** (`drops=0, lost=0`) | 全高熵 1:1 3K@120 稳态近 120fps / E2E P50 13.4ms / 0 丢帧；`core 1,095` & `macos 377 passed` ✅ |
| **编解码 / 零拷贝解码 / QUIC 无 `ProbeRTT` 拥塞与 DPLPMTUD 联合优化 A/B（Round 3 `0 P0/P1/P2` 终验 & 多仓发版）**（`core v0.2.15` + `apple-media v0.2.12` + `macos v0.2.13`，2026-11-29） | **B5 (`core` `rc-net` release)**：mTLS 握手 **0.80→0.67ms** (`-16%`)，Datagram RTT P99 **368→286µs** (`-22%`)，Control RTT P99 **365→287µs** (`-21%`, P50 `67→60µs`)，3% 丢包 **298/300 (`0.993`)** 且代理总发包 **2263→1695 (`-25%`)**，`cwnd=32230`；<br>**B1/B3 (`macos` `rc-cli --features bench-metrics` release, 3-run 中位)**：`3024×1964@120 HEVC` `codec` DecSync **1.65/2.93→1.63/1.82ms (`-38%` P95, `556.8→602.4fps`)**、DecPipe2 **1.95/2.97→1.94/2.04ms (`-31%` P95, `961.8→1021.5fps`)**；`1080p60 HEVC` `codec` Sync P95 **10.47→8.87ms (`-15.3%`)**、DecPipe2 **2422.7→2480.8fps**；`1080p120 H.264` QUIC 码率 **13.5→12.8M (`-5.2%`)** (`119.6fps`, `drops=0, lost=0`)；`3K@120 HEVC` 15s 持续 QUIC **15.3→14.6M (`-4.6%`)**、**119.8fps (`1799/1800, drops=0, lost=0`)**；<br>**B2/B4 (`3K inproc` & 直调 `./target/release/rc-cli bench run` S1–S3；`RabbitControlDev.app` 缺 TCC 且 `accessibility=false` 跳过 S4–S6；After 窗存在 Chrome ~66%+WindowServer ~47% 背景负载)**：`S3-motion-120` 实测优于空载基线（**102.3→103.5fps**, `1%Low 49.8→50.7`, **Hitch `81.6→77.8ms/s` (`-3.8`)**）；`S2` 对比同负载对照组 `Isolate-2B`：主延迟 **30.49→29.78ms (`-0.71ms`)** (`OK`)；`B2 inproc` 比对照组 P50/P95 **12.56/19.55→12.22/19.17ms**；`S1` `pres=0` | `core v0.2.15` (`1,103`) / `apple-media v0.2.12` (`46`) / `android-media` (`25`) / `macos v0.2.13` 独立门禁与双架构 DMG Release 全绿 ✅ |
| **3K@120Hz 窗口拖动掉帧/飙丢包/不跟手与稳态掉帧全链根治 A/B**（`core v0.2.25` + `macos v0.2.23` 本地 `[patch]`，M1 Pro 120Hz 真机 `probe_bug1_bug3_ab` / `probe_v1_v2` / `deep3` release，2026-12-01） | **`D1`（6ms LAN 洁净 45M/64KiB AP，0% 丢包，3024×1964@120 HEVC 14M 拖动）**：Before `54–68 fps / 5.3–10.0% loss / frmP50 36–37ms / pDrop=178–267/s / 46 IDR` → After **`120 fps`（稳态锁满）/ `0.00% loss`（`nack=0`）/ `frmP50 24.4–24.8ms` / `pDrop=0` / `0 IDR` / 输入 `P50 3.6–3.7ms, P95 4.1–4.3ms`**；<br>**`D2`（6ms LAN + 2.5% Wi-Fi 随机丢包，3024×1964@120 HEVC 14M 拖动）**：Before `50–65 fps / 9–14% loss / pDrop=150+/s` → After **`64–99 fps` / FEC 后实显 `0.18–0.50% loss` / `pDrop=0`**；<br>**回归复核**：`V1a`（`45M/64KiB AP`）**`119–121 fps / 0.00% loss / ap_tail_drops=0`**；`V2`（Still Refine ON）`87` QOI 瓦片 **`0.00% loss` / 瞬回 `120 fps`**；`deep3` `R1 19.40ms`、`R4 16.36ms`、`R5 119.5fps / 18.42ms` 零回退 | 洁净拖动锁 120fps / 0 丢包 / 0 自毁 IDR / 亚 4ms 输入，零回归 ✅ |
| **前台 TestUFO 与开窗实况**（2026-12-01，被控端 M1 Pro、macOS 27.2.1、正式版 macos v0.2.23，UDP LAN、2816×1824 HEVC、120 fps 目标） | 15:16:16 与 15:16:25 网页均显示 120 fps；对应系统视频采集窗口均为 600 帧/5 s，控制端 HUD 分别为 120 与 84 fps（12.5 / 20.6 Mbps，loss 0.8% / 0.9%）。15:17:09 其他应用在前台，系统窗口 572 帧/5 s，HUD 90 fps、loss 0.0%。整场已记录的 215.062 s 累计 23,751 个系统视频样本；硬编整场 218.913 s 接收并处理 21,626 帧，硬编报告丢弃 0。 | 前台 HUD 未持续达到 120 fps；系统健康监控计数包含可能被采集回调过滤的样本。缺逐帧双端对账。 |
| **1 秒同钟双端帧级对账调试日志真机验证**（2026-12-01，`core` + `macos` 本地 `[patch]`，`./scripts/macos-dev-run.sh test rc-cli --test diag_debug_log_e2e -- --ignored --nocapture`，M1 Pro `SCStream → VtEncoder → QuicTransport → VtDecoder → MetalRenderer`，`3024×1964@120` HEVC 环回） | 稳态 1 秒窗口双端 UTC 墙钟偏差 `≤3ms` 且逐帧守恒：Host `sck_cb=120 = sck_nc(2)+sck_ed(0)+sck_ovw(0)+sck_deliv(118)` → `cap_ovw=0 / tx_bp=0 / sch_*=0 / enc_in=118 / enc_ok=118 / pacer_df=0 / q_tx=0/785`；Client `hud_fps=118 / disp=118 = m_pres(116)+m_sup(2)+m_nodraw(0)` / `nk_part=0 / nk_hole=0(0f) / broken_ms=0`；首秒大 IDR（`enc_max_kb=293.0 / pq_max_kb=299.2`）精准捕获 `tx_bp=6`。`core` + `macos` `clippy -D warnings` 与专项单测全绿 | 覆盖全部缺失观测项，单帧对账闭合 ✅ |
| **双 Mac 实机 Wi-Fi 1 秒同钟日志抓样定位（修前基线）**（2026-12-01，正式版 `macos v0.2.24` / `core v0.2.26`，M1 Pro Host `/Library/Application Support/RabbitControl/logs/debug-host.log` + Mac mini `172.16.99.7` Client `/Users/yii/.config/rabbitcontrol/logs/debug-client.log`，`09:01:52–09:02:45Z` 53s，`2816×1824@144`，`UDP_LAN_MTLS`） | 采集/硬编/渲染全链路零异常（Host `sck_ovw=0, cap_ovw=0, sch_*=0, enc_rej/post/err=0`；Client `q_drop=0, err=0, m_nodraw=0, m_pres≈disp`）；但 Wi-Fi 稳态 `0.2–0.9%` 随机丢包下 `fec=0`、`cwnd_kb` 被锁死在 `136–150 KB`，每次 `200–308 KB` IDR/拖窗突发撞 `q_bp=149..563` → `tx_bp=5..20`、`pacer_df=7..22`、`q_tx=42..98`（4–6.7%）、`rtt` 尖峰 `137.9 / 213.9ms` 触发 `pace 45M→8.0M` 跌入 `64 KiB` 悬崖（2 秒 `pacer_df=29` → Client `nk_hole=345(29f)`, `hud_loss=11.14%`, `hud_fps=67`；全程 97.3% HUD loss 源自 Host `pacer_df` 自淘汰 `nk_hole=1196 pkts/56f` vs `nk_part=33 pkts`），叠加 `REORDER_GRACE_US=8ms` 引发 `ev_stale=1 / ev_cap=1..3 / late_ev=2..4 / broken_ms=158..280ms` | 100% 钉死 5 项网络/拥塞/Pacer/FEC/重组根因，已于 `core v0.2.27` / `macos v0.2.25` 全量修复，待双 Mac 升级复测 ✅ |
| **Wi-Fi 巨型 IDR 突发尾丢 & 0fps 风暴复现与修复 A/B**（2026-12-02，修前实机基线：`macos v0.2.26` / `core v0.2.28` 双端 Mac mini 1s 日志 `01:27:36–54Z` & `01:37:12–23Z`，`2816×1824@144`, `UDP_LAN_MTLS`；修复验证：`core v0.2.29` `crates/rc-session/tests/repro_wifi_idr_storm.rs` `REPRO-1B` 确定性 + `REPRO-2` 真 `QuicTransport` 经 `34 Mbps / 64 KiB` Wi-Fi AP FIFO 代理 + `0.6%` 随机丢包 + `330 KB` IDR） | **实机修前**：稳态 P 帧 `0.5–2.3%` 丢包下 FEC 稳守 `116–120fps / broken_ms=0`；但 330KB IDR + 25% FEC（~429KB）以 `36–45M` 灌爆 AP FIFO 触发连续尾丢，`ev_cap=16..23 / late_ev=130..184 / broken_ms=346..1000ms / hud_fps=0..28`（`rtt=456ms` 时双 421KB IDR 在 Pacer 相撞 `pacer_df=3(341 pkts) / q_bp=2095 / hud_fps=0`）。<br>**`REPRO-1B`（330KB IDR 遇 4 包连续尾丢）**：Before `disp=0, ev_cap=26, late_ev=384, idr_rx=0/6` → After **`disp=342, ev_cap=1, late_ev=0, idr_rx=2/2`**。<br>**`REPRO-2`（真 QUIC + 34M/64KiB AP FIFO，6s）**：Before `min_fps_sec=0 (0,0,0,0,0), max_ev_cap_sec=23, max_late_ev_sec=222, total_ap_tail=692, idr_rx=0/10` → After **`min_fps_sec=120 (120,120,120,120), max_ev_cap_sec=0, max_late_ev_sec=0, broken_ms=0, total_ap_tail=80 (+0 after s=1), pacer_df=0`** | 彻底消除 Wi-Fi 巨型 IDR 连续尾丢与 0fps 雪崩，洁净局域网 `<0.5%` 零回退 ✅ |
| **蜂窝热点 CGNAT × 4 层家宽 NAT 实测与 Van der Corput 生日扫描根治**（2026-12-02，`rabbitcontrol-core` 本地工作树；实机探针：`Mac mini` 蜂窝 `172.20.10.1 -> 223.160.134.187` `/tmp/rc_cell_probe.py` + 本机 Host `192.168.50.23 -> 117.14.138.62` Python STUN/RCSP + `v0.2.28` `04:52–04:53Z` 双端日志） | **实机探针**：① Host 4 层 NAT 跨 3 公网 IP（`82.157.235.85` / B 站 / 芒果 TV）均映 `4389`、15s 静置与关口重绑双栈不变、抗 `1024` 端口 @ `220 pps` 喷洒（`4794→4794`）= 真 EIM 锥形；② 蜂窝 CGNAT 跨 4 公网 IP 均单出口 `223.160.134.187`，`128/128` 并发辅口全通，呈 6 段 PBA 连续块（长 `4–31`，间距 `~372`），32 口 RCSP `27/32`（~15% 单轮丢包）；<br>**算法对照（2,000 相位遍历实测 128 蜂窝口）**：旧 `Weyl-1024` (`39877×55≡28 mod 64512`) 最大空洞 **`145`**（Wave 1 为 `173`），命中率仅 **`75.90%`**（日志实际 `base=15006` 更是 **0 命中**）→ 新 `VDC-1024` 最大空洞 **`63`**（**`100.00%`**），`VDC-2048` 最大空洞 **`31–32`**（**`100.00%`**，每相位稳撞 **`>=2` / 均 4–5 口**，对 27 口命中率 `40.75% → 82.50%`）；<br>**单测门禁**：`rc-client-core` `fmt` + `clippy -D warnings` + `cargo nextest run -p rc-client-core --lib` **`484 passed, 0 failed`** + `doc-tests` 全绿 | 4 项根因全修并补齐 4 项回归单测，待双端实机复测 ✅ |
| **移动 5G PBA 步长 `378` 谐波共振破案 & `Kronecker-Phi` + 5 项 P2P 根治（四仓发版）**（2026-12-02，`core v0.2.32` `16186c2` / `apple-media v0.2.29` `e6e81c5` / `android-media 0.2.32` `f4d1f49` / `macos v0.2.30` `1796099`；真机抓包：M1 Pro Host `rc-host-agent` `en0` `tcpdump` `/tmp/rc_wire.pcap` + Mac mini 移动 5G 热点 `v0.2.29` `07:18–07:19Z` 4/4 连胜 + 3 阶段 Python 直连/AB/同步起跑验证） | **真机抓包 & 探针**：① `60 pps` 直连 `0.46s` 通（`aux[21]=22948`）；② `320 pps + 48B RCP2 + AF_INET6 + SO_REUSEPORT` `0.10s` 通（`aux[19]=9560`）；③ 100% 复刻 `v0.2.29` 同步起跑（0 预扫、Client 提前 `0.5s`、`64→128` 辅口）`2.12s` 通（`aux[83]=56086`）；④ `v0.2.29` 实机 `07:18–07:19Z` **4/4 全胜**：`2.46s (45293)`、`~1s (45671)`、**`0.29s (46049, p1)`**、`1.99s (46427)`（`UDP_P2P`, `mTLS=1`, `RTT=58.8–65.8ms`），4 口精确步长 **`+378`**；<br>**算法仿真（500 轮，6 块 × `stride=378`）**：原 `VDC-2048`（`64512/2048=31.5`, `378/31.5=12` 精确共振）块宽 `12/16/20` 命中率仅 **`40.0% / 51.4% / 65.0%`** → 新 `Kronecker-Phi-2048`（`0x9E37_79B9_7F4A_7C15`）全部提升至 **`100.0% / 100.0% / 100.0%`**（`N=2048` 最大间距 `48`，覆盖 `64/128/256/372/378/512/1000/1024` 全部 PBA 步长）；<br>**验证与发版门禁**：`core` `1,269 passed, 2 skipped` + `Core CI` `46838925372` / `Release` `46839882998` / `Finalize` `46841045653`（`isDraft=false`, 9 份产物）；`apple-media v0.2.29` `46839917967` / `46840211064`；`android-media 0.2.32` `46839921255` / `46840232032`；`macos v0.2.30` `macOS CI` `46841045166` / `macOS Release` `46841226880`（`isDraft=false`, 双架构签名 DMG 5 份产物）；三轮对抗评审 **`VERDICT: PASS (0 P0 / 0 P1 / 0 P2)`** | 四仓 CI 与正式 Release 全绿发布，共振根因彻底消除 ✅ |
| **Host 4 层 NAT `nf_conntrack` 先入站投毒实证破案 & 抗投毒错峰多波次 + Wave 4 原位换新**（2026-12-02，`rabbitcontrol-core` 本地工作树；实测：M1 Pro Host `117.14.138.62` ↔ Mac mini 移动 5G 热点 `223.160.134.187` 4 组速率 A/B + `beijing3` `82.157.235.85` 5v5 逆序 `tcpdump` 对照 + 2,000 轮蒙特卡洛仿真） | **实机铁证**：① 4 组冷启动速率 A/B（`60/120/180/320 pps`）：`60/120 pps` 败、`180 pps` `2.65s` 胜（`winner=62388`, `idx=27`）、`320 pps` `2.31s` 胜（`winner=63161`, `idx=337`），连真实 `v0.2.30 (17:10:51)` 也在 Wave 2 后 `70ms`（`2.57s`）胜且 100% `Client rx_req=0`；② `beijing3 ↔ 117.14.138.62` 5v5 逆序对照：A 组（Host 先发）**5/5（100%，15/15 包）**全通，B 组（远端先发 1 包后再由 Host 开洞）**0/5（0%，0/15 包）**黑洞并抓到 `117.14.138.62` 回发 `ICMP host unreachable`；<br>**蒙特卡洛仿真（2,000 轮，含 Client 抢跑 `380ms`）**：投毒 NAT 冷启动命中率由 `v0.2.30` **`40.9%`（均匀）/ `43.8%`（5G PBA）** 提升至 **`98.8%` / `100.0%`**（新 Client 配旧 `v0.2.30` Host 亦达 **`97.8%` / `99.5%`**），正常不投毒 Cone NAT 达 **`99.8% / 100.0%`**；<br>**本地门禁与评审**：`rabbitcontrol-core` `fmt` + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings` + `nextest` **`1,273 passed, 2 skipped`** + `doc-tests` 全绿；两轮独立只读对抗评审 **`VERDICT: PASS (0 P0 / 0 P1 / 0 P2)`** | 投毒根因 100% 实证闭环，冷启动胜率 `43.8% → 100.0%`，零风暴/零 FD 泄漏 ✅ |

显著变差时先查 `Cargo.toml` 的 profile 与 `.cargo/config.toml` 是否被改。

---

## 13. 过程记录（近期）

> 2026-11-20 ~ 2026-11-28 完整历史过程记录与排错日志已无损归档至 [docs/archive/TASK-LOG-2026-11.md](docs/archive/TASK-LOG-2026-11.md)。

### 已归档里程碑速览（2026-11-20 ~ 2026-11-28）
- **Phase A–C / T01–T12 / M1 Gate**：完成基础协议与 `rc-sched`（`max_in_flight=2`）、macOS SCK `FrameMailbox` + VT 编解码 + Metal 零拷贝呈现，真实 1080p60 60s 环回达 P50 11.28ms / 70fps 全项通过。
- **M2 / T13–T22（会话、鉴权、输入、剪贴板、托盘与 Tauri UI）**：落地 `rc-session`、`rc-net` urgent 输入独立流与 NAT rebind、`rc-host-macos`、PBKDF2 鉴权与审批、剪贴板同步、`rc-ui` 一体端及 2h soak 0 崩溃闭环。
- **全功能与 ECC PKI/mTLS（M3–M9）**：补齐 `rc-audio`、W2 文件传输 / W3 多 PTY 终端（Owner/Guest 隔离）/ W4 端口转发、P2P v2.1 + `Relay-first 400ms` + Make-Before-Break，以及全链 ECDSA P-256 PKI、Ed25519 PoP 自控与 `:21117` 强制 mTLS。
- **多仓解耦与统一错误规范**：拆分 `TokenBoom` 独立仓库（`rabbitcontrol-spec v1.0.1` / `core` / `apple-media` / `macos` / `server` / `android`），通过 4 个 IoC 注册口保持 `core` 零平台依赖。
- **流畅度与多端协作专项（2026-11-28）**：根治 120Hz 微增量像素滚轮（`0% → 100%` 交付）、整体流畅度、`#6` 硬件上报、`#7/#8` 多控制端「被控中」全端同步与弹窗接管、`#11` 原生分辨率保护。

### 近期记录（2026-11-28 ~ 2026-11-29）

- **2026-11-28 — macOS Retina/HiDPI 1:1 清晰度根治、`auto` 码率与 `LLRC_MAX_PIXELS` 守卫（`core v0.2.9` + `macos`）**：
  - 根因：`core v0.2.8` 删除 HiDPI 采集升级使 14" MBP 锁死在 1× 逻辑 `1512×982`，且 `rc-encode-vt` 在 `fps<90` 启用 LLRC 导致 `3024×1964@60` 被限速至 54.7fps。
  - 修复：`host_bridge` 新增 `compute_hidpi_stream_target`（不动 OS 显示模式，在像素率预算内直出 1:1 物理 `backing`：`3024×1964@60` / `3456×2234@60`），`app_prefs` 与 `session.js` 默认切至 `auto` 动态码率（`3024×1964@60` 给 `50 Mbps`），`rc-encode-vt` 增加 `LLRC_MAX_PIXELS = 2_600_000` 守卫使 3K@60 升至 **113.9 fps** 且 `1080p60` 零回退。

- **2026-11-28 — Stage-A 三大万行文件拆解重构（`core v0.2.10` + `macos v0.2.9`，独立评审 0 issues）**：
  - `session_bridge.rs`（12.8kL → 26 文件，最大 770L）、`host_bridge.rs`（16.9kL → 27 文件，最大 954L）+ 抽离 `bridge_shared.rs`（实现生产代码 0/0 双向解耦）、`commands.rs`（13.6kL → 25 文件，最大 970L，122 条 IPC 全通过 ACL 校验）；零 API/热路径改动。

- **2026-11-29 — 5 项体验与架构收敛（`core` + `macos` 本地 `[patch]` 联调）**：
  - ① `markdown.js` 纯 DOM 渲染三处更新日志（零 `.innerHTML`）；② `rc-pipeline` 与 `rc-encode-vt` 统一 `>=120fps -> 3-deep`，`2774×1802@120` 达 **119.5 fps**；③ S1 HUD 展示逻辑+物理双分辨率；④ 开放非本机开启 `allow_remote_control` 的 Android/移动端入口；⑤ 合并独立被控悬浮窗为主窗全局横幅，并将托盘子系统从 `metal_attach.rs` 抽离至 `status_bar.rs`（支持「断开所有远控」）。

- **2026-11-29 — Batch 1–3 核心模块拆解与 macOS FFI 测试抽离（未 commit/push，全员独立对抗评审 0 issues）**：
  - **Batch 1**：`server/backend/src/signal.rs`（13.0kL → 23 文件，增量 `check −45.1%` / `test −42.3%`）与 `core/.../signal_client.rs`（11.6kL → 18 文件，`check −23.6%` / `test −37.9%`），全工作区 `>=10,000L` Rust 文件清零。
  - **Batch 2**：拆解 6 个 `4,000L+` 核心模块——`server` `store/`(17)·`api/`(11)·`relay/`(10，`splice.rs` 未动) 与 `core` `p2p/`(12)·`auth_client/`(9)·`relay_transport/`(11)，最大生产文件 ≤798L。
  - **Batch 3**：严守 §10.1 热路径红线，`rc-session` `host_session`/`client_session` 仅抽离尾部测试（生产代码 SHA-256 逐字节一致，109/109 单测）；`macos` `session.js`/`app.js` 各拆为 10 个扁平 JS（≤924L / ≤860L，评审顺修 `getActiveSessionInfo` 非活跃态误重置 `toolPermissions` 竞态）。
  - **macOS FFI 测试抽离**：`rc-capture-macos`/`rc-encode-vt`/`rc-render-macos` 仅抽离 `#[cfg(test)]`，5/5 生产/feature 段 SHA-256 与 `HEAD` 逐字节一致，`window-bench` clippy 0 警告。

- **2026-11-29 — VBR 带宽膨胀、Pacer 2.0×/字节上限、120fps HiDPI 预算与 UDP DirectBWE 修复（`core v0.2.12` + `apple-media v0.2.10` + `macos v0.2.11`，对抗评审 0 issues）**：
  - `core`：Pacer 提至 `2.0×` + `100ms`（`384 KiB..2 MiB`）字节上限驱逐（保护在途 IDR 且原子清理中断 P 帧头片）；高刷 HiDPI 像素率校准为 `HEVC_HIGH_REFRESH_MAX_PIXEL_RATE = 320M px/s`（`>=90fps`）；默认码率回调至 `14 Mbps`、阻尼 Relay BWE（`3s/+12.5%`）、UDP `DirectBweController`（基于 `Transport::rx_loss_counters()` 区间增量丢包）及 `StillRefine` 收紧（`500ms / 384 KiB/s / 15%`）。
  - `macos`：VT `DataRateLimits` 收紧为 `1.5×`（严格 `<` Pacer `2.0×`），以 `MonotonicVfrPts` 替代合成 CFR PTS（含 `u32` 回绕与 `LLRC=false` Apple AVE DVFS 钳制），`sck.rs` 区分 `dirty_ratio <= 0.0`（`Some(Rect(0,0,0,0))`）与未知/全屏（`None`），移除 `in_flight_count()==0` 饥饿锁并平滑 `ContentAdaptiveRateController`，前端 `session-state.js` / `session-quality.js` 同步 `320M` 与 `14M` 默认档。
  - **M1 Pro 真机 A/B**：`typing30` 带宽 `−96.5%` / E2E `−89%` / 丢帧 `44→0`；`2040×1324@120` 运动 1% Low `+13%` / Enc P95 `−40%` / E2E `−39%`；120fps HiDPI 默认带宽 `−55%` / Sync `+74.5%`（`106.1→185.2fps`）。

- **2026-11-29 — UDP P2P 实网 `34.8 Mbps / 41 fps / 52.3 ms` 根因排查与双仓修复（`core` + `macos`，本地已验未提交）**：
  - **四重叠加根因**：① 旧版升级存留 `prefs.bitrate_bps = 50M/80M/120M` 经 `macos/crates/rc-ui/src/commands/session.rs` 注入 `Hello`/`Welcome` 协商上限，随后 `ClientSession::settle_bw`（`rc-session/src/client_session/mod.rs`）与 `HostSession`（`host_session/mod.rs`）未按控制端手动/`auto` 上限钳制 `Probe`，将实际码率反向抬回 `35 Mbps+`；② `ControllerPipeline::push_datagram`（`rc-pipeline/src/controller.rs`）在帧未凑齐前即调 `evict_stale(seq)`，导致跨帧 UDP 乱序直接杀死前帧、触发 `async_chain_broken` 并丢弃 P 帧且统计仍报 `0.0% loss`，同时 `HostPipeline::process_frame`（`rc-pipeline/src/host.rs`）在 3-deep 流水线等待期间未用 `idr_in_flight` 去重，单次 `IdrRequest` 连发 `2–3` 张连续 IDR 形成自激风暴；③ `quinn` `datagram_send_buffer_size`（`rc-net/src/quic.rs`）原为 `4 MiB`，在 Pacer 快于 BBR 物理带宽时于本地静默堆积出 `52.3 ms frm.` 而 Stream A 探针 RTT 仍为 `11.2 ms`；④ `app_prefs::recommended_auto_bitrate_bps`（`core`）与 `session-quality.js`（`macos`）`auto` 档仍给 `24–50M`，且 `ContentAdaptiveRateController` 轻载比例（`0.45×/0.35×`）偏高。
  - **修复落地**：`core` 拆分 `evict_overflow` 与仅凑齐后调用的 `evict_older_than`、在 `HostPipeline` 新增 `idr_in_flight: Option<FrameSeq>` 去重并支持失败/预算淘汰恢复 `pending_idr`、新增 `ClientSession::set_manual_bitrate_cap` 及两端 `Probe` 上限钳制、将 `DATAGRAM_SEND_BUFFER_BYTES` 收窄至 `512 KiB` 并把 `recommended_auto_bitrate_bps` 调整为 `10M / 14M / 16M / 24M / 36M`（`core` 全仓 **1,092 passed**）；`macos` 令 `"auto"` 起步固定使用 `14 Mbps`、同步前端 `10M/14M/16M/24M/36M` 档位、将 `ContentAdaptiveRateController` 轻载收敛至 `0.55× / 0.25× / 0.20×` 及 `DataRateLimits` 收紧为 `1.35×`（临时 `[patch]` 联合 `macos` **376 passed**，已剥离还原并验证未打补丁检查通过）。
  - **真机合成验证**：`cargo run --release -p rc-cli --features bench-metrics -- bench synth --mode quic --resolution 2026x1316 --fps 120 --codec hevc --bitrate 16000000 --duration 5s` 实测 **119.6 fps**、`599/600`、**15.3 Mbps**、E2E P50/P95 **7.33 / 13.56 ms**、零丢帧。

- **2026-11-29 — `core` + `macos` 剩余大文件模块化拆分、测试外置与热路径 A/B 性能优化（未提交发版，双仓生产文件 `>1,200L` 清零）**：
  - **严格遵循 `AGENTS.md §十三`**：先在发布版建立 3-run `Before` 基准（`bench codec`、`bench synth inproc/quic`、`rc-net` mTLS），再分波次拆分全部超限文件，每波次独立复测确认零退化：
  - **热路径拆分（Wave 1 & 2）**：`core` 拆分 `rc-net/{quic,pacer}`、`rc-pipeline/{controller,host}`、`rc-session/{host_session,client_session}`；`macos` 拆分 `rc-encode-vt`（`lib.rs` 805L + `tests.rs`、`ffi/{mod,raw,session_config,decode_verify}.rs`）、`rc-capture-macos/ffi/{mod,dirty_rects,stream_handler,display_power}.rs`、`rc-render-macos/ffi/{mod,window_bench}.rs`。Wave 1/2 复测 `inproc E2E P50/95` 为 `6.65/12.94 ms`（较 Before `6.72/13.42 ms` 略优）、`quic` `7.35/13.59 ms`、零丢帧。
  - **性能优化 A/B 对比（Wave 3，仅保留确定胜出项）**：
    - **Opt Group A（保留）**：`rc-net` `Pacer` 使用 `QueuedPacket` 入队预解析 `MediaHeader`（消除淘汰/追踪重复解析）、`pacer_worker` 复用 `due` 缓冲、`QuicTransport::poll` 先行无锁排空就绪通道、新增默认实现的 `Transport::send_datagrams_owned`（及 `core` 内 4 个包装器转发与 `HostSession::send_datagrams_owned_best_effort` 零拷贝移交整帧分片，不破坏未打 `[patch]` 的 `macos` 编译）。实测 `quic` 中位 `119.6 fps` / E2E P50 **7.34 ms**（Before `7.41 ms`）、mTLS datagram RTT `66 µs`。
    - **Opt Group B（对比后回退）**：`ControllerPipeline` `AsyncSharedInbox` 原子跳过互斥锁、`cnt==1` 单包快路径与 `HostPipeline` `WakeSignal` 原子代次在 M1 Pro 实测中反令 `inproc Dec P95` 从 `1.33ms` 波动至 `1.77ms`、`E2E P50` 升至 `6.78–6.83ms`（`dirty` 原子变量跨核缓存行乒乓抵消了无竞争 `os_unfair_lock` 优势），遂整组回退，保留最优 Wave 1 + Opt Group A 状态。
  - **非热路径全部拆分（Wave 4）**：`core` 拆分 `upnp/`、`updater/`、`switchable_transport/`、`file_transfer/`、`terminal/`、`portmap/`、`proto/`、`auth/`、`still_refine/`、`proxy/`、`app_prefs/`、`display_ctrl/`、`codec_selector/` 并抽离 `rc-loopback/src/lib.rs`、`lan_discovery/`、`cert_manager/`、`ui_error/`、`report/` 测试；`macos` 拆分 `rc-ui`（`main.rs` 606L + `main_app/` + `main_tests.rs`、`state/`、`bin/rc-host-agent/`、`updater_macos/`、`service_manager/`、`service_ipc/`、`window/`）、`rc-cli/{bench/runner,cmd/host}`、`rc-platform-macos`、`rc-input-macos/capture/`、`rc-capture-macos/sck/`、`rc-audio-macos/macos_capture/`，以及 3 个静态 JS 模块（`terminal-*.js` + `terminal.js` 共 6 文件零 `.innerHTML`、`transfer-*.js` 3 文件、`overlay-lock-update.js` + `overlay.js` 并同步 HTML 与 `remote_update_ui.rs`）。全仓审计确认 **双仓非生成生产文件 `> 1,200L` 均为 0 个**（最大：`core` `nat.rs` 1,183L，`macos` `metal_attach.rs` 1,162L）。
  - **终验门禁**：`core` `fmt`/`clippy -D warnings`/`1,092 passed`、`macos`（`[patch]`）`fmt`/JS 安全门禁/`bash -n`/`clippy -D warnings`/`376 passed`；Final 3-run 基准 `codec` `194.3fps (5.16/5.35ms)`、`inproc` `119.6fps (6.61/12.95ms)`、`quic` `119.5fps (7.41/13.54ms)`；随后移除临时 `.cargo/config.toml` 并还原 `Cargo.lock`，独立 `cargo check --workspace --all-targets` 通过。

- **2026-11-29 — 对抗评审 2 P0 + 9 P1 + P2 全量修复与回归闭环（`core v0.2.14` + `macos v0.2.12` 已提交发布）**：
  - **跨平台 P0 与条件编译 P1**：收敛 `core` `rc-tools/{file_transfer,terminal}/mod.rs` Unix 专用 `#[cfg(test)] use`（改为 `#[cfg(all(test, unix))]`），收敛 `macos` `rc-ui` `updater_macos/{mod,dmg_and_mount,install_and_verify}.rs` 与 `main_app/{mod,window_lifecycle}.rs` 非 macOS `unused_imports`/`dead_code`（`#[cfg(target_os = "macos")]` / `#[cfg(any(target_os = "macos", test))]`）。
  - **状态机与唤醒 P1 修复（含回归单测）**：① `HostSession` 新增 `negotiated_bitrate_cap` 保存初始握手码率上限，防止拥塞低谷 `reconfigure_stream` 锁死远端 `Probe` 上限（新增单测 `host_reconfigure_during_probe_dip_preserves_negotiated_bitrate_ceiling`）；② `HostPipeline` 移除 `frame.is_keyframe` 对 `pending_idr` 的无条件清零，防止旧 IDR 完成时吞掉 `CapMsg::Rebuilt` 置位的新关键帧请求（新增单测 `rebuilt_pending_idr_survives_prior_in_flight_idr_completion`）；③ `QuicTransport::poll` 记录 `last_ext_wake_seq` 消除进入慢路径前调用 `wake_handle()` 的漏唤醒，并将 `deadline = Instant::now()` 移入慢路径；④ `session_loop/reconnect.rs` 在 `ReconnectOutcome::Rebuilt` 后重新同步 `set_manual_bitrate_cap`。
  - **§13 测试抽离与 P2 收口**：外置 `upnp/mod.rs` 的 `map_udp_port_internal` 与 `rc-net/src/lib.rs` 内联测试、清理 `host_session/mod.rs` 测试专用 import、移除 `rc-ui` `state/{mod,session_sync}.rs` 与 `rc-encode-vt/src/ffi/mod.rs` 超限 `#[cfg(test)]` 辅助代码、补齐 `HostSession::tick` `if report.datagrams_sent > 0 { ... }` 发送门控、修正 20+ 处注释/文档链接与 `terminal-sessions.js` 变量名及 `commands/session.rs` `.trim()`。
  - **复验全绿**：`core` `fmt`/`clippy -D warnings`/`1,094 passed`（`cargo doc` 拆仓模块 0 unresolved link）；`macos`（临时 `[patch]`）`fmt`/JS/bash 门禁/`clippy -D warnings`（含 `window-bench`）/`376 passed`；1080p@120 H.264 `quic` 3-run 中位 **119.5 fps**、E2E **8.11/14.38 ms**、零丢帧；`mtls_loopback` steady-state RTT **72µs / 63µs**；双仓手写非测试 `.rs`/`.js` 文件 `>1,200L` 均 **0 个**；已删除临时 `.cargo/config.toml` 并还原 `Cargo.lock`，独立 `macos` `cargo check --workspace --all-targets` 通过，`rabbitcontrol-android/` 零改动。

- **2026-11-29 — 14" MBP 120Hz UFO Test 高带宽低清晰度根治：`750M` 1:1 Retina + `MinAllowedFrameQP` + `SpatialAdaptiveQPLevel=Disable`（`core` + `macos` `[patch]`，本地已验未提交）**：
  - **实测根因**（独立 `vt_ab_bench` 对标测试）：① 原 `HEVC_HIGH_REFRESH_MAX_PIXEL_RATE = 320M` 在 120fps 下将 `1512×982 (HiDPI)`（物理 `3024×1964`）强制 `0.67×` 缩成 `2026×1316`，双向双线性重采样令 2px Retina 文本 PSNR 从 **45.7 dB 暴跌至 21.2 dB（−24.5 dB）**，同时恒速横移（`16 px/帧 → 10.72 px/帧`）变成每帧非整数亚像素相移，破坏 HEVC 帧间 skip 预测并驱动 VideoToolbox ABR 把 `16M / 30M` 预算吃满（实测 **15.26 / 28.46 Mbps**）；② macOS 15+ 默认启用 `SpatialAdaptiveQPLevel=Default`，在原生 `3024×1964@120` 下帧级空间预分析将编码 P50 拖到 ~25ms；关闭后编码 P50 降至 **13.18–14.54ms（−42%~−47%）**、推满 **119+ fps**。
  - **改动**：
    - `core`：`display_ctrl/mod.rs` 将 `HEVC_STANDARD_REFRESH_MAX_PIXEL_RATE` 与 `HEVC_HIGH_REFRESH_MAX_PIXEL_RATE` 统一上调至 **`750_000_000`**（保障 `3024×1964@120` 1:1 直出同时仍保护 16" MBP `3456×2234@120` 与 4K `3840×2160@120`）；`rc-pipeline/src/host/mod.rs` 新增 `effective_host_target_latency_us`（仅 `> 2.6M px` 时将 host 调度 deadline 从 `22ms` 放宽至 `45ms` 防高分 P95 假超时诱发 IDR 风暴，`<= 2.6M px` 严守 22ms 红线）；同步 `hidpi_and_codec.rs` / `display_ctrl/tests.rs` / `host/tests.rs`。
    - `macos`：`rc-encode-vt/src/ffi/{raw.rs, session_config.rs}` 通过 `dlsym(RTLD_DEFAULT, ...)` 运行期动态解析（保 `minimumSystemVersion = 13.0` 零硬链接），常规档（`<= 40M`）注入 `MinAllowedFrameQP = 24`（`> 40M` 放宽至 `18`）且 `!low_latency_rc` 关闭 `SpatialAdaptiveQPLevel`（`0`）；`rc-platform-macos` 与前端 `session-state.js` / `stream_menus_ui.rs` 同步 `750M` 甜点上限。
  - **实测验证**：UFO Test 原生 `3024×1964@120` 从 `15.26/28.46 Mbps & 21.2 dB` 改善为 **`6.03 Mbps`（P 帧 `4.02M`）& `43.03/46.79 dB` & `118.8 fps`**；生产 `rc-cli bench synth quic 3024×1964@120`（5s 满熵压测）达 **`119.2 fps` (`598/600`) / Enc `10.17/16.48ms` / E2E `13.37/19.59ms` / 0 丢帧**；复测 `core` **`1,100 passed`**、`macos`（`[patch]`）**`379 passed`**、`apple-media` **`44 passed`**。

- **2026-11-29 — Round 1–3 对抗评审全项修复闭环（`core` + `macos` + `apple-media` 全员 `0 P0 / 0 P1`，三仓已合入 `main` 暂不发 tag）**：
  - **`core` 协议协商与预算边界修复**：① `rc-pipeline::default_codec_capabilities(true)` 同步 HEVC `max_pixel_rate = 750_000_000`；② `PipelineConfig::validate` 拒绝 `target_latency_us == 0`，`effective_host_target_latency_us` 对 `> 2.6M px` 启用 `45_000 µs` 弹性上限；③ 新增 `ControllerPipeline::update_stream_resolution`（`Arc<AtomicU64>`）及 `ClientSession::update_stream_resolution`，于 `session_bridge` `DisplayControlMsg::Capabilities` 随流动态刷新 >2.6M px P 帧解码预算，并在 `session_loop/reconnect.rs` `ReconnectOutcome::Rebuilt` 后同步刷新；④ Round 2 修复 `session_bridge/display_ctrl.rs::handle_display_ctrl_msg`（P1-1）：改用 `&self.client_decode_caps` 而非 `Capabilities.decode_caps`（host 自身解码能力）计算控制端高刷甜点；抽出 `codec_selector::negotiate_codec_max_pixel_rate`（硬件最优优先，供 `HostCodecNegotiator` 与控制端共享），`host_bridge` / `display_ctrl` 将对端协商上限注入 HiDPI 与甜点判定并修正 `SuggestHevc` 推荐当前分辨率，追加回归单测后达 **`1,100 passed`**（Round 3 复审 `0 P0 / 0 P1`）。
  - **`macos` FFI 安全、动态切换与前端对齐**：① `rc-encode-vt/src/ffi/raw.rs` 将 `dlsym` 查询收敛为 `unsafe fn(&'static CStr)` + `const CStr::from_bytes_with_nul` + `ptr::read_unaligned`，补充跨 `40M` 档位 `min_allowed_frame_qp_for_ceiling`（`<=40M -> 24`，`>40M -> 18`）动态重设与边界单测，真机 `--ignored` 探针实测 `MinQP 14M=Some(0) -> 60M=Some(0) -> 14M=Some(0)` 与 `SAQP_dis=Some(0)`（Round 2 补齐 `optional_spatial_adaptive_qp_level_key().is_some()` 条件以兼容 macOS 13/14）；② `rc-platform-macos` 编解码双端能力同步 `750M`；③ `rc-ui` 修复 `stream_menus_ui.rs` Step 5 与 Step 5b 验证顺序并清除 `MACOS_CLIENT_CAPABILITIES.md` 过期 `2774x1802` / `0.45x` / `14-120M` 描述（`[patch]` 联调 `379 passed`，删除 `.cargo/` 补丁并恢复 `Cargo.lock` 后对 `v0.2.14` 独立验证 **`378 passed`**）。
  - **`apple-media`**：将 `av1_obu` / `codec_bench` / `ui_error` 与 `rc-decode-vt` 测试按 §13 拆分外置，并将 `#![deny(unsafe_op_in_unsafe_fn)]` 与 `#![deny(clippy::undocumented_unsafe_blocks)]` 提升至 `crates/rc-media-apple/benches/codec_bench/main.rs` crate 根，清理 4 个子模块冗余 `#![allow(unsafe_code)]`，Round 2 对抗评审 **`0 P0 / 0 P1`** 并全量通过 `fmt` / `clippy -D warnings` / `44 passed`。

- **已知待闭环项（Open Items）**：
  - **下游三端同步消费已发版核心仓（`win` / `ios` / `android`）**：已分别建立跟踪 Issue（`TokenBoom/rabbitcontrol-win#6`、`TokenBoom/rabbitcontrol-ios#7`、`TokenBoom/rabbitcontrol-android#8`）同步 `core v0.2.15`（及 `apple-media v0.2.12` / `android-media` 16 KB `.so`）升级与验收，待对应端侧仓合入关闭。
  - **历史项已闭环**：Batch 1–3 与 macOS FFI 测试抽离、`750M` 1:1 Retina + `MinAllowedFrameQP` 与本轮联合优化已按 §十一完成 `core v0.2.15` / `apple-media v0.2.12` / `android-media` / `macos v0.2.13` 全链发版，临时 `.cargo/` `[patch]` 已清除。

- **2026-11-29 — QUIC 无 `ProbeRTT` 拥塞 + DPLPMTUD + 零拷贝 `CMBlockBuffer` 解码池 + VideoToolbox/SCK 真机 A/B 调优、Round 1–3 对抗评审与多仓联动发版（`core v0.2.15` + `apple-media v0.2.12` + `android-media` + `macos v0.2.13` 已发布）**：
  - **采纳优化**：
    1. `rabbitcontrol-core`（`v0.2.15`）：`rc-net/src/quic/{cc.rs, endpoint.rs}` 以无 `ProbeRTT` 断崖的 `RealtimeCc`（`128 KiB` 初始窗、`16×MTU` 下限且构造/上限对称钳位、35ms 排队梯度抑胀、单倍数字节粒度 AIMD 及 `app_limited` 钳位）替代 BBRv1，开启 `MtuDiscoveryConfig` 与 `AckFrequencyConfig(threshold=8, max_delay=5ms, reorder=2)`；`rc-net` + `rc-session` + `rc-pipeline` + `rc-client-core` 接入 `Transport::max_media_payload_hint()` 与 `HostSession::effective_max_packet_payload()`（LAN `bind_mtls_lan_endpoint` 与 P2P `p2p/quic.rs` 配 `mtu=1280`，全路径统一 `[MIN_PACKET_PAYLOAD, MAX_PAYLOAD]` 钳位，补齐 `P2pHeldTransport` / `SwitchableTransport` / `CancellableHostTransport` / `BridgeTransport` / `LanQuicTransport` 转发与 `E2eeRelayTransport` 批量零拷贝转发）；`rc-net/src/reassemble.rs` 新增 `FrameAssembler::with_fec`。
    2. `rabbitcontrol-apple-media`（`v0.2.12`）：`rc-decode-vt/src/ffi/block_buf.rs` 通过 `CMBlockBufferCustomBlockSource` 零拷贝移交 AVCC/HVCC/AV1 `Vec<u8>`（以 `Arc<AtomicBool>` 杜绝失败路径双重释放并在 `Box::into_raw` 后派生指针）经 `FreeBlock` 自动回收到 `AvccBufferPool`（上限 4 个、单块 `<=4 MiB`），并由 `dlsym(RTLD_DEFAULT, ...)` best-effort 写入 `OutputPoolRequestedMinimumBufferCount=4`、`AllowBitstreamToChangeFrameDimensions=true`。
    3. `rabbitcontrol-macos`（`v0.2.13`）：`rc-encode-vt` 对全场景 HEVC `dlsym` best-effort 设置 `AllowOpenGOP=false`（硬编会话测试加 `#[ignore]`）；`rc-capture-macos` 通过 `respondsToSelector(setShouldBeOpaque:)` 于 macOS 14+ 设置 `setShouldBeOpaque(true)`；`rc-cli/src/bench/synth.rs` 改用 `send_datagrams_owned(pkts)` 批量入队。
  - **实测淘汰 / 未合入项（严格按 A/B 证据与 SDK 契约回退）**：Stage 2 探针淘汰 `VBVBufferDuration`/`VBR`/`CQF`（3K HEVC 编码耗时翻倍 `11.87→21.55ms`）、`MaxQP=38`（`97.8→132.8KB`）与 `MaximumRealTimeFrameRate=120`（无法抑制 AVE 降频）；真机 Isolate-1 回退 `ReferenceBufferCount=2`（导致 `S2-motion-60` `1%Low 34.3→31.3`、`Hitch 7.7→11.7ms/s`）；对抗评审移除被 `quinn-udp` 逐包 `IP_TOS` cmsg 覆盖的 `sock_ref.set_tos_v4(0x88)`，并移除与 `VTDecompressionPropertyKey_RealTime = true` 在 Apple SDK 文档中明确互斥（UB）的 `kVTDecompressionPropertyKey_MaximizePowerEfficiency = false`。
  - **多仓发版与下游派单闭环**：Round 3 独立对抗评审获 `0 P0 / 0 P1 / 0 P2` 后严格按 §十一顺序发版：① `apple-media` 修正文档注释合入 `main`（`4680265`）；② `core` 升版打 tag `v0.2.15`（`27e3c4c`），Core CI `46271326650` 全 7 job 通过、Core Release Orchestrator `46271513292` 触发双平台桥接仓自动构建并回传 9 项已签名资产；③ `apple-media` 锁定 `core v0.2.15` 并发布 `v0.2.12`（Release xcframework `46272347839` 通过），`android-media` 同步 `core v0.2.15`（`06b36aa`，CI `46272371837` 含 16 KB ELF 对齐通过）；④ `macos` 锁定 `core v0.2.15` + `apple-media v0.2.12`、移除 `.cargo/` 补丁后发布 `v0.2.13`（`macOS CI 46272804393` & `macOS Release 46272858936` 双架构 DMG + `SHA256SUMS.txt` 全绿）；⑤ 已创建下游跟踪 Issue：`rabbitcontrol-win#6`、`rabbitcontrol-ios#7`、`rabbitcontrol-android#8`。

- **2026-11-30 — Track A Wave 1–3 跨仓全体验与架构收敛：5 档 QP 阶梯、手动码率隔离、UU 3 模光标、系统能力补齐与四仓正式发版（已剥离临时 `.cargo/` `[patch]` 并完成提交、CI 与 Release 发布）**：
  - **`rabbitcontrol-core`（Wave 1）**：① `rc-encode`/`rc-pipeline`/`rc-session` 新增 `Encoder::set_bitrate_manual`、`HostPipeline::{set_bitrate_manual, effective_fps}`、`HostSession::on_set_bitrate` 手动/探测分流及 `ClientSession::settle_bw` 在 `manual_bitrate_cap.is_some()` 时禁止 `Probe` 反向覆盖；② `rc-client-core` 补齐鉴权期 `pending_control` 隔离（`streaming_started` 门控 + 断线清空）、`Reconnecting` 缓存 `SetBitrate` 与 `Rebuilt` 重放手动码率及期望分辨率/帧率、`path_switch` `Negotiated` 同步、`SetCodec(Hevc)` 主机校验与失效 pin 清理、`host_bridge` `on_detached_replaced` 权威重置与 `SetPrivacyMode`/`SetMouseMode` 失败回滚、`handle_set_stream` 同步 `codec_negotiator` 及移除空闲 `still_refine` 轮询；③ 解耦 `UiSessionConfig::prefer_hardware`（平台真后端）与 `prefer_hardware_decode`（硬解 vs 软解），新增 `SessionCommand::RequestIdr` / `SessionHandle::request_idr`，`app_prefs` 新增 `autostart`、`keep_awake_mode`（`never|10m|30m|1h`）与 `"4m"`（`4_000_000`）档位，并将 `display_ctrl/mod.rs` 拆分为 `mod.rs`（798L）+ `advisory.rs`（429L）。
  - **UU 3 模光标（`smart` / `remote` / `local`）与 P0 架构闭环**：`core` 新增 `DisplayControlMsg::CursorShapeUpdate`、`ClientPlatformHooks::poll_host_cursor_shape`（`host_bridge` 40ms 轮询与 64-ID 缓存）与 `Renderer::{set_cursor_shape, set_cursor_compositing}`；针对静态桌面（铁律 2 零视频帧）下 Metal `(0,0)` 光标不重绘的 P0 冻结问题，禁用渲染器叠加绘制（全模式 `apply_renderer_cursor(None, false, false)`）并扩展 `SessionUpdate::CursorShapeState`（`visible, has_custom_shape, shape_id, width, height, hotspot_x, hotspot_y, rgba_b64`），由 `rc-ui` WKWebView CSS/DOM 硬件光标平面（Retina 2× 缩放 + 64 项 `shape_id` 缓存）渲染 `smart` 光标。
  - **三平台同步落地（Wave 2）**：① `rabbitcontrol-macos` 实现 `rc-encode-vt` 5 档 `MinAllowedFrameQP` 阶梯（`<=4M:30, <=8M:27, <=14M:24, <=30M:21, >30M:16`）与 `set_bitrate_manual`、`rc-capture-macos`/`rc-platform-macos` `CGCursorIsVisible` + `NSCursor` 采集、`rc-ui` `流畅 4M` 档位、`LaunchAgent` 自启与 `caffeinate` 防休眠、清除 `#opt-drag-send` 与 O1 伪按钮、`watch_only` 锁死、快照重放及 `MACOS_CLIENT_CAPABILITIES.md` 同步；② `rabbitcontrol-apple-media` 落地 `CFNetworkCopySystemProxySettings` 系统代理探测、`rc-decode-vt` `SPS+PPS` 重建及 `rc-mobile-ffi` `prefer_hardware_decode` 开关；③ `rabbitcontrol-android-media` 接入 `prefer_hardware_decode`、`RequestIdr`、Android 系统代理回调并将 `ndk_media.rs`/`runtime.rs` 拆分为 `ndk_media/`/`runtime/` 子模块（全部 `.rs` `<=954L`，保留 16 KB ELF 链接标志）。
  - **验收与发布闭环（Wave 2–3）**：独立对抗评审 **`0 P0 / 0 P1 / 0 P2`**，M1 Pro 实测验证 `3024×1964@60 inproc` 5 档单调区分（`3.7/7.5/13.2/21.0/27.7 Mbps`，Enc P50 `31.5→~16.2ms`，`drops=0`）与 Swift 5 档探针单调生效。已按 `AGENTS.md §十一` 剥离全部 `.cargo/` 临时补丁并完成四仓联动发布与验证：① `TokenBoom/rabbitcontrol-core` `v0.2.16`（`18f06da`，`1,121 passed`，Core CI `46322512003`，Orchestrator `46322710661`/`46323438458`，Finalize `46323692991`，9 项资产发布于 `https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.16`）；② `TokenBoom/rabbitcontrol-apple-media` `v0.2.13`（`48e7ff5`，`58 passed`，`Release xcframework` `46324035659`，发布于 `https://github.com/TokenBoom/rabbitcontrol-apple-media/releases/tag/v0.2.13`）；③ `TokenBoom/rabbitcontrol-android-media` `main@392ea34`（`34 passed`，CI `46323096459` 绿含 16 KB ELF 对齐）；④ `TokenBoom/rabbitcontrol-macos` `v0.2.14`（`0bcdd8c`，`392 passed`，`macOS CI` `46325047882`，`macOS Release` `46325107694`，双架构 DMG 发布于 `https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.2.14`）；⑤ 已创建下游跟踪 Issue：`rabbitcontrol-win#7`、`rabbitcontrol-ios#8`、`rabbitcontrol-android#12`。

- **2026-11-30 — Track B Wave B1–B3 & Phase R3：`StillRefine` 端到端无损文字补帧、Loss-Adaptive XOR FEC、VideoToolbox Opt B1/B2 与四仓联动发版（已剥离临时 `.cargo/` 补丁并完成全绿 CI / Release）**：
  - **`StillRefine` 端到端与零运动热路径开销**（`core` + `macos`）：`rc-capture::StillSnapshotSource` 抽象在 `rc-capture-macos::SckStillSnapshotSource` 热路径仅存 `Arc<PixelBufferHandle>`（零拷贝零色域转换），仅静止期按需将 BGRA / NV12 (`'420v'`/`'420f'`, BT.709) 转为 `Rgba8`；`HostStillRefineController::should_collect_snapshot` + `StillTileGrid::has_ready_tiles` + `HostSession::encoded_frame_count()` 保证运动/输入/关闭态零 `snapshot_still_frame()` 调用；`rc-render-macos` 新增惰性分配 `StillOverlayPlane`（`fs_still_overlay` 最近邻叠加 + O(1) `clear_still_tiles` 零残影）；`app_prefs::StreamPrefsPatch` / `UiSessionConfig` / `SessionHandle::set_still_refinement_enabled` 与 `macos` `rc-ui` 工具栏/设置开关（默认开启，支持运行期切换与 Capabilities capability 门控）全面打通。
  - **Loss-Adaptive XOR FEC（零丢包零开销）**：`HostSession::update_fec_loss_rate` 采用 EMA（`alpha=0.25`）+ 滞回死区（`<=0.5%` 归零不发 parity 且不预留 MTU 冗余头预算；`>=1.0%` 启用自适应 XOR FEC）；`ControllerPipeline` 接入 `FrameAssembler::with_fec` + `DeliveryTracker::mark_delivered_external` 并修复 `stamp_and_track_datagrams` 奇数包组 XOR `frame_seq_offset` 对齐，3% UDP 丢包实测帧重组由 `297/300 (lost=3)` 升至 **`299/300 (lost=1)`** 且 0% 丢包零开销。
  - **Opt B2 `Sparse120Pacer`（`40fps_clamped`，clamped `8_333us` PTS 关键发现）**：在 `target_fps >= 90`、连续 `<5%` 局部脏区且无输入时限速至 `40fps`（`24_000us` 步距），输入/`>=5%` 脏区/IDR 0ms 瞬时旁路。Swift VT 实测揭示**必须维持 `MonotonicVfrPts(120, false)` 的 clamped `8_333us` PTS**：真 VFR `pts_dt`（`16_667us`/`25_000us`）会放大单帧比特预算使稳态码率反升（`5.91M`/`4.71M`），而 `40fps_clamped` 稳态码率降至 **`3.20 Mbps`（−31%）**、唤醒突发包减 **`−40%`** 且 **0ms AVE DVFS 唤醒惩罚**。
  - **Opt B1 `MotionAdaptiveQpController`（`>14M` 滚屏节能发现）**：采用 plan/commit 分离设计，在 `ceiling_bps > 14_000_000` 且 `dirty_ratio >= 0.30` 持续 `>=4` 帧时抬升 `+3 MinAllowedFrameQP`（`[0.15, 0.30)` 滞回，IDR/低脏区/降档 1 帧回弹）。实测表明 `14M` 档全屏滚屏自然 QP 已达 `>=27`（仅高码率档收益明显，`30M/60M` `ModerateScroll` 降 **`−13.3% / −17.3%`**、`60M HighDetailScroll` 降 **`−20.9%`**）；A/B 回归门禁（`bench synth` / Swift VT）在发版前终版 Track B `[patch]` 构建上全胜（`rc-sched` 零改动，双仓非测试 `.rs`/`.js` 文件均 `<=1,103L`）。
  - **发版前深度对抗审计与修复（Phase R1–R2，`0 P0 / 0 P1 / 0 P2`）**：外置 `rc-capture/src/lib.rs`（`tests/still_snapshot.rs`）、`rc-net/src/reassemble.rs`（`tests/reassemble_fec.rs`）与 `rc-render-macos/src/renderer.rs`（`renderer_tests.rs`）内联测试；`io_pump.rs` 对 `enqueued == 0` 增加 100ms `still_snapshot_retry_after` 退避冷却；`still_refine_e2e.rs` 输入脉冲收紧为 `60ms × 10`；修正 `session-quality.js` Track B 对端版本门槛（`'0.2.14' -> '0.2.15'`）及 `stream_menus_ui.rs`；修正 `android-media` `UiSessionConfig::default()` 前向兼容（`1461375`）。
  - **四仓正式发版与下游派单（Phase R3）**：已剥离全部临时 `.cargo/` `[patch]` 并按 §十一完成联动发布：① `TokenBoom/rabbitcontrol-core` **`v0.2.17`**（`5d62394be68bf0fab8a1df89cdac94a039d607d3`，`1,134 passed, 0 failed, 2 ignored`，Core CI `46335737841` 全 7 job 绿、Orchestrator `46335959418`、Finalize `46336298902` & `46336576455`，9 项资产发布于 `https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.17`）；② `TokenBoom/rabbitcontrol-apple-media` **`v0.2.14`**（`e82ae62391945b2518d6d375e9494795`，`58 passed, 0 failed`，`Release xcframework` `46336989570`，2 项资产发布于 `https://github.com/TokenBoom/rabbitcontrol-apple-media/releases/tag/v0.2.14`）；③ `TokenBoom/rabbitcontrol-android-media` **`main@d81605658ac7205f5ed6378758212a9ef0c6ff63`**（`1461375`+`d816056`，`34 passed, 0 failed`，Android CI `46336933452` 含 16 KB ELF 对齐全绿）；④ `TokenBoom/rabbitcontrol-macos` **`v0.2.15`**（`c05d6a1f4f0fce7e8b391d4577e7f70998746d2f`，`398 passed, 0 failed, 26 ignored + 4 doc-tests passed`，`macOS CI` `46338124958`、`macOS Release` `46338212901`，双架构 DMG + 校验和共 5 项资产发布于 `https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.2.15`）；⑤ 已创建下游跟踪 Issue：`TokenBoom/rabbitcontrol-win#8`、`TokenBoom/rabbitcontrol-ios#9`、`TokenBoom/rabbitcontrol-android#13`。

- **2026-11-30 — Wave F1–F3 修复、系统级主动扫尾与四仓正式发版（`core v0.2.18` / `apple-media v0.2.15` / `android-media main@cf06d87` / `macos v0.2.16`，`0 P0 / 0 P1 / 0 P2`）**：
  - **Bug B1（Host TX 单向发流零丢包感知导致自适应 FEC 永不激活）**：`HostSession::update_fec_loss_rate` 原读取 `Transport::stats().loss_rate`，而 Host 侧仅发不收媒体包时 RX 统计恒为 `0.0000`。新增 `rc_net::Transport::tx_loss_rate(&self) -> f32`（默认回退 `stats().loss_rate`），`QuicTransport` 通过基于 `conn.stats().path.{lost_packets, sent_packets}` 的滑动窗口 `TxLossTracker`（`>=200ms` 或 `>=16` 包刷新）上报真实发送端丢包率，`HostSession::update_fec_loss_rate` 切换至 `tx_loss_rate()`，并补齐 `rc-client-core` 全部 8 个 `impl Transport` 包装器的 `tx_loss_rate` 转发（`TcpRelayTransport` 直走 `self.tx.recent_loss_rate()`）。
  - **Bug B2（高分/大 IDR 帧 100+ 包单组 XOR 无法在 5% 丢包下恢复）**：`FecSender::wrap_frame` 与 `FecReceiver`（`rc-net/src/fec_adapter.rs`）升级为按丢包率自适应多子块 XOR FEC（`block_size = 16 / 10 / 6` 包并做尾块均衡 `>= min_group_size`），在 parity 包中写入 `capture_ts = Timestamp(start_idx)` 与 `packet_cnt = chunk_len`，按 `(fec_group, seq)` 独立恢复且不破坏 `FrameAssembler::try_fec_recover` 与 `stamp_and_track_datagrams`。
  - **Bug C（队列膨胀、cwnd 背压与直连 BWE 恢复迟滞）**：收紧 `Pacer`（`PACER_MAX_QUEUE_MS 100→45`、`MIN_PACER_QUEUE_BYTES 384→64 KiB` 保留单帧 IDR 防自逐出、`MAX_PACER_QUEUE_BYTES 2 MiB→512 KiB`，新增 `Pacer::effective_rate_bps()` 与 `set_cwnd_rate_cap`）及 `QuicTransport` `DATAGRAM_SEND_BUFFER_BYTES`（`512→128 KiB`）；`pacer_worker` 在 `path.rtt >= 2ms` 时注入 `cwnd` 速率上限；`RealtimeCc` 将 `MIN_WINDOW_MTU_FACTOR` 从 `16` 提至 `40` 并缓和丢包回退（`70/85% → 75/90%`）；`DirectBweController`（`rc-client-core/src/session_bridge/routing.rs`）将 `DIRECT_BWE_RAMP_COOLDOWN` 从 `4s` 缩至 `2s`、回升步进从 `+12.5% (min 500 kbps)` 提至 `+20% (min 1 Mbps)`。
  - **Bug A（Smart 鼠标隐形光标与需点击才刷新）**：`macos/crates/rc-ui/ui/assets/js/session-input.js` 修正 `syncCursorVisibility(forceRefresh)` 在 `smart` 模式下遇到 `visible === false` 时绝不置 `cursor: none`（回退 OS 默认光标，仅 `remote` 模式隐藏），并在 `cacheCursorShapeIfReady` 校验解码 RGBA Alpha 字节（拒绝全零透明位图）；绑定 `stage` `pointerenter` 与 `window` `focus` 立即刷新光标无需点击；同步在 `rc-capture-macos/src/ffi/cursor_probe.rs` 新增 `has_visible_alpha` / `finalize_cursor_info` 过滤全零 Alpha 宿主光标。
  - **系统级主动扫尾**：① `rc-client-core` 补齐 `BridgeTransport`/`LanQuicTransport` 缺失的 `send_datagrams_batch`/`send_datagrams_owned` 转发与 `E2eeRelayTransport` 缺失的 `rx_loss_counters`/`has_live_rtt`/`max_media_payload_hint` 转发；② `HostStillRefineController`（`still_refine/{mod,receiver}.rs` + `io_pump.rs`）新增 `MAX_STILL_TILES_PER_ROUND = 6`、`MAX_STILL_ENCODE_BUDGET = 2ms`、`has_cached_snapshot()` 与 `enqueue_next_slice_with()` 增量切片编码并在完成/输入/动态帧/重置/关闭时即时释放 `CpuFrame`；③ 修复 `handle_set_media_paused(false)` 与 `detached::on_detached_resumed` 重置光标缓存并重发 `MouseModeState`，以及 `session_loop/tick.rs` 在任意未命中缓存的 `CursorShapeUpdate` 时清空 `last_cursor_shape_id`；④ `macos` 侧上调 `SCK_SURFACE_POOL_DEPTH 8→10`、修复 `Sparse120Pacer` 非单调 PTS 回跳保护（`pts_us >= prev && pts_us - prev < 24_000`）、`VtEncoder::set_bitrate` 单次 FFI 写入精确 `MinAllowedFrameQP`（`set_bitrate_with_ceiling_and_qp` + `preview_target_qp_for_ceiling`）及 `session-lifecycle.js` / `session-hud.js` 切态/重连光标清理（同步 `MACOS_CLIENT_CAPABILITIES.md`）。发版前 `[patch]` 构建 M1 Pro 实测验证 clean link 零回退，5% UDP 丢包恢复从 `15/48` 跃升至 `38/48`。
  - **四仓正式发版与下游派单闭环**：已剥离全部临时 `.cargo/` `[patch]` 并按 §十一完成联动发布：① `TokenBoom/rabbitcontrol-core` **`v0.2.18`**（`50c10d3bb229b3d1efabd6202111c94d8a055f76`，`1,145 passed, 0 failed, 2 ignored`，Core CI `46345469374` 全 7 job 绿、Orchestrator `46345698854`、Dispatched `apple-media` `46345728216` & `android-media` `46345728226`、Finalize `46346046601` & `46346476242`，`isDraft: false`，9 项资产发布于 `https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.18`）；② `TokenBoom/rabbitcontrol-apple-media` **`v0.2.15`**（`ab7940d13af7f407dd7469e71475a52953b3688f`，`58 passed, 0 failed`，`Release xcframework` `46346835171`，`isDraft: false`，2 项资产发布于 `https://github.com/TokenBoom/rabbitcontrol-apple-media/releases/tag/v0.2.15`）；③ `TokenBoom/rabbitcontrol-android-media` **`main@cf06d87aed54ad3e5b80c3312a251c444dea95bc`**（同步 `core v0.2.18`，`34 passed, 0 failed`，Android CI `46346810807` 含 16 KB ELF 对齐全绿）；④ `TokenBoom/rabbitcontrol-macos` **`v0.2.16`**（`30c148ce198c0326da5f2b8bf1ddc4a02bcd66d2`，无补丁 **`398 passed, 0 failed, 26 ignored + 4 doc-tests passed`**，`macOS CI` `46348041012`、`macOS Release` `46348170684`，`isDraft: false`，双架构 DMG 共 5 项资产发布于 `https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.2.16`）；⑤ 已创建下游跟踪 Issue：`TokenBoom/rabbitcontrol-win#9`、`TokenBoom/rabbitcontrol-ios#10`、`TokenBoom/rabbitcontrol-android#14`。

- **2026-11-30 — post-`v0.2.18`/`v0.2.16` 真机问题修复、全 TCC 验证与四仓无补丁联动发版（`core v0.2.19` / `apple-media v0.2.16` / `android-media 0.2.19` / `macos v0.2.17`，`0 P0 / 0 P1 / 0 P2`）**：
  - **2× Apple Silicon HEVC 编码退化（`69 fps / 50 ms frm.`）**：M1 Pro `3024×1964@120 HEVC` 实测确认 `PrioritizeEncodingSpeedOverQuality = false`（`Codec::Hevc + Preset::Balanced`）使编码翻倍（`16.05/28.89 ms → 9.18/15.47 ms`，`67.6 fps → 123.3 fps`）。`rabbitcontrol-macos/crates/rc-encode-vt/src/{lib.rs, tests.rs}` 将 `speed_over_quality_for` 收敛为对 `H.264` 与 `HEVC` 的 `Fastest | Fast | Balanced` 均返回 `true`（仅 `HighQuality | Slowest` 返回 `false`）并保留 `E6CacheKey` 区分。
  - **5.1 ms LAN `10.4%` 假丢包与 HUD 终身锁死（`Pacer` 帧内截断 + `quinn` 尾部淘汰 + `LossEstimator`）**：
    - `rabbitcontrol-core/crates/rc-net/src/pacer/{mod.rs, tests.rs}` 新增 `started_frame_seq` 与 `is_started()`（在 `poll_into` 更新、`purge_frame` 与空队列清理），上调 `PACER_MAX_QUEUE_MS`（`45→60`）与 `MIN_PACER_QUEUE_BYTES`（`64→128 KiB`），并在 byte-cap / hard-cap 淘汰路径严格禁止对已发首包的帧中途清尾（仅在 `>= MAX_PACER_QUEUE_PACKETS` 极限 OOM 时兜底），新 P 帧无法容纳时整帧原子丢弃；
    - `crates/rc-net/src/quic/{mod.rs, workers.rs}` 将 `DATAGRAM_SEND_BUFFER_BYTES` 从 `128 KiB` 升至 `512 KiB`、将 `pacer_worker` `cwnd_cap` 乘数从 `5/4` 调为 `9/10`（保持 `>= 4_000_000` 与 `path.rtt >= 2ms`）；`tests/loopback.rs` 新增 `UdpDelayProxy` 5ms RTT 验证实现 `nacks=0, loss_rate=0.0000`；
    - `crates/rc-client-core/src/session_bridge/{display_ctrl.rs, session_loop/{mod.rs, tick.rs, path_switch.rs, reconnect.rs}, tests/routing_and_rtt.rs}` 新增 `HudLossWindow`（`DEFAULT_HUD_LOSS_WINDOW_SAMPLES = 4`，基于 `rx_loss_counters()` 增量计算 ~4s 滑窗真实丢包率并在计数回落/`Rebuilt` 时清零、仅 `None` 回退 `net.loss_rate`）接入 `sample_hud_with_loss_window`。
  - **Smart 鼠标可见性与免点击激活打磨（`rabbitcontrol-macos`）**：`crates/rc-ui/ui/assets/js/session-input.js` 新增 `Image` 异步预加载（`img.onload` 确认 `naturalWidth > 0` 后入缓存并刷新）、`syncCursorVisibility(true)` 触发 `requestAnimationFrame`（`cursorRefreshSeq` 保护）真帧翻转以及首次 `pointermove`/`mouseover`（`needsFirstPointerMoveCursorRefresh`）免点击刷新；`crates/rc-ui/src/window/mod.rs`（`show_tool_window_with_url` 调 `win.set_focus()`）、`crates/rc-ui/src/metal_attach.rs`（挂载/卸载视图后调用 `invalidateCursorRectsForView:`）及 `crates/rc-capture-macos/src/ffi/{cursor_probe.rs, mod.rs, tests.rs}`（`resolve_cursor_visibility` 先采 `NSCursor` 再看已弃用的 `CGCursorIsVisible()`）联合打通，测试覆盖 `stream_menus_ui.rs`（`6 passed`）与 `ffi/tests.rs`。
  - **第 4 项真机根因发现与修复（`v0.2.14` `0bcdd8c` SCK `minimum_frame_interval_us(>=120)=8_333µs` 恢复 `kCMTimeZero`）**：获 `screen_recording=true` TCC 授权后，真机 `real_hardware_sustained_120fps` 初测因 `median_last_15 < 100.0` 失败，且光学 `S3-motion-120` 仅 `91.72 fps`（`captured=1421`, `skipped_source_frames=323`）。排查定位 `rabbitcontrol-macos/crates/rc-capture-macos/src/ffi/{stream_handler.rs, mod.rs, tests.rs}` 中非零 `8_333µs` 导致 SCK 触发 vsync 相位混叠掉帧；将 `fps >= 120` 恢复为 `0`（`CMTime { value: 0, timescale: 1 } = kCMTimeZero`，与 `<120` 的 `900_000/fps` 留余量并存），`0 P0 / 0 P1 / 0 P2` 复核后 `real_hardware_sustained_120fps` **`25.74s` 通过**、`S3-motion-120` 跃升至 **`103.70 fps`（`cap 1691`, `hitch 91.72→66.76 ms/s`, `A4 3.10→2.08ms`, `e2e 24.01→22.12ms`）**。
  - **全 TCC 三项权限真机输入/精度/光学全套终验与过期断言修正**：三项权限（`screen_recording / accessibility / input_monitoring = true`）齐备后，`rc-input-macos --release -- --ignored` **4/4 通过**（`capture<-inject` P50 **`247.58µs`**），光学 `S4/S5/S6/S7/S9/S11/S12` 全部通关（`quic_input_oneway P50 = 0.169ms`、`pointer_accuracy_err P50 = 0.283–0.323px`、`100%` 双击识别、`cursor_split_slow = 4.86px`、`cursor_settle = 23.19ms`、`52/52` 键 `0.0%` 丢键/`0` 乱序/`0` 卡键）。初测 `real_hardware_aspect_and_pointer_accuracy` 命中旧断言 `init_presets.0 == 144`（实际 `DisplayConfig::max_fps = 380`），在 `rabbitcontrol-macos/crates/rc-ui/tests/session_flow_macos.rs:145` 修正为 `380`（保留 `neg_fps == 144` 校验）后复测 **`2.19s` 通过**（三点指针误差 `0.46pt / 0.68pt / 0.40pt <= 2.0pt`、120fps 切换与显示恢复全过）。
  - **外部复核 4 项后续修复与闭环（`0 P0 / 0 P1 / 0 P2`）**：① `rabbitcontrol-core/crates/rc-net/src/pacer/mod.rs` 将 `MIN_PACER_QUEUE_BYTES` 从 `128 KiB` 升至 `384 KiB`，避免低码率（`8M`）HiDPI IDR 驱逐 `P1` 触发连续 IDR 循环；`rc-cli bench synth --mode quic --resolution 3024x1964 --fps 120 --codec hevc --bitrate 8000000 --duration 5s` 实测 **`119.3 fps`（`599/601`）、`7.7M`、Enc `9.40/15.52ms`、Dec `1.70/1.81ms`、E2E `11.56/17.64ms`、`drops=0 h=0 c=0 decerr=0 lost=0`**；② `Pacer::poll_into` 在瞬时队空时保留 `started_frame_seq`，消除 `send_datagram()` 逐包出队竞态；③ `rabbitcontrol-core/crates/rc-client-core/src/session_bridge/session_loop/path_switch.rs` 在已提交 `path_switch` 时调用 `HudLossWindow::reset()`，避免跨路径沿用旧路径丢包滑动窗口；④ `rabbitcontrol-macos/crates/rc-ui/ui/assets/js/session-input.js` 将光标重刷改为双 `requestAnimationFrame` 并增加 `cursorRefreshSeq` + `cancelCursorRefreshRaf()` 取消守卫。
  - **滚轮 8 向真机与 AppKit `NSScrollView` 验证闭环**：在 `rabbitcontrol-macos/crates/rc-ui/tests/session_flow_macos.rs` 将 `wheel_direction_real_machine` 空桩替换为真实 QUIC + `CGEventPost` + `CGEventTap` 8 用例验证（Pixel DOWN/UP/RIGHT/LEFT 与 Line DOWN/UP/RIGHT/LEFT），经 `env -u RC_DEV_BUNDLE_ID ./scripts/macos-dev-run.sh test rc-ui --release --test session_flow_macos -- --ignored wheel_direction_real_machine --nocapture` **`1/1` 通过（`1.76s`）**；只读 Swift AppKit `NSScrollView`（`isFlipped=true`）确认全部 8 个 `CGEvent`（`PIXEL` `dy=-30/+30, dx=-24/+24` 与 `LINE` `dy=-3/+3, dx=-3/+3`）均按预期滚动（`origin.y +30/-30`、`origin.x +24/+30` / `-24/-30`）；`rc-ui` 常规测试 **`189 passed, 0 failed, 5 ignored`**。
  - **`TxLossTracker` 统计窗口防亚窗口锯齿修复**：`Core CI` Ubuntu nextest 暴露 `TxLossTracker::sample`（`rabbitcontrol-core/crates/rc-net/src/quic/mod.rs`）原 `delta_sent >= 16` + 0.5 EMA 会在 60 包帧突发 pre-ACK 期间或 3% 链路偶发连续零丢包切片下剧烈锯齿（高侧飙至 `34.6%`、低侧跌破 `0.5%` 误关 FEC，`host_session_real_quic_loss_activates_multiblock_fec_at_3pct_and_5pct` `smoothed=0.0046`）。收口为 `>=200ms && delta_sent >= 16`（低包率兜底 `>=500ms && delta_sent > 0`）配合快升慢降 EMA（升 `0.5` / 降 `0.25`）并补单测 `tx_loss_tracker_ignores_subwindow_pre_ack_bursts_and_recovers_on_clean_link` 后，`5%` 多块 FEC 复测提升至 **`45/48` (`max_tx_loss=0.0752`)**、`HostSession` 真 QUIC 3%/5% 丢包稳态分别收于 **`0.0262` / `0.0525`**，`core` 全仓 **`1,152 passed`**。
  - **全量门禁**：`core` `fmt` / `clippy -D warnings` / **`1,152 passed`**（0 failed, 2 ignored；含 `rc_net 75`、`rc_client_core 439`）；`macos`（本地 `.cargo/config.toml` `[patch]`）`fmt` / JS / `bash -n` / `clippy -D warnings` / **`399 + 4 doc = 403 passed`**（0 failed, 26 hardware/GUI-ignored）；合成 3K@120 QUIC 16M 实测 **`119.2 fps / 12.60 ms E2E / drops=0, lost=0`**、`8M` 实测 **`119.3 fps / 11.56 ms E2E / drops=0, lost=0`**，真机 1080p60 环回 **`11.38 ms / 55.87 fps`**，真机 `real_hardware_sustained_120fps`、`real_hardware_aspect_and_pointer_accuracy`、`wheel_direction_real_machine`（8/8）、`rc-input-macos` 4/4 与光学 `S1–S9/S11/S12`（含 `S8-mouse-wheel` `wheel_delivered_ratio_pct = 99.77%`, `wheel_inject_to_app_ms P50/95 = 2.40 / 8.58 ms`, `wheel_i2p_ms P50/95 = 31.38 / 70.03 ms`, `104.87 fps`）全部通过（`0 P0 / 0 P1 / 0 P2`）。
  - **四仓无补丁正式发版、下游派单与 Phase B 接续项**：已按用户要求先剥离全部临时 `.cargo/` `[patch]` 并完成四仓无补丁正式发布：① `TokenBoom/rabbitcontrol-core` **`v0.2.19`**（`b1ba756aac3690b1f634806bef9f93d7b4551389`，`1,152 passed, 0 failed, 2 ignored`，Core CI `46365029724` 全 7 job 绿、Orchestrator `46365269895`、Dispatched `apple-media` `46365305475` & `android-media` `46365305292`、Finalize `46365634497` & `46365869282`，`isDraft: false`, `publishedAt: 2026-11-30T06:22:47Z`，9 项资产发布于 `https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.19`，并创建下游跟踪 Issue：`TokenBoom/rabbitcontrol-win#10`、`TokenBoom/rabbitcontrol-ios#11`、`TokenBoom/rabbitcontrol-android#15`）；② `TokenBoom/rabbitcontrol-apple-media` **`v0.2.16`**（`31b8ef8b9bb9db517e5936bb2faa0a49e763ce45`，无 `.cargo/`，`57 unit + 1 doc-test passed`，`Release xcframework` `46366263235` `success`，`isDraft: false`, `publishedAt: 2026-11-30T06:33:00Z`，2 项资产发布于 `https://github.com/TokenBoom/rabbitcontrol-apple-media/releases/tag/v0.2.16`）；③ `TokenBoom/rabbitcontrol-android-media` **`0.2.19`**（`main@fe3e4df07d63782ae5638b853d15f91e42e23766`，`.cargo/config.toml` 仅保留 16 KB ELF 链接标志，`34 passed, 0 failed`，Android CI `46366233795` `success`）；④ `TokenBoom/rabbitcontrol-macos` **`v0.2.17`**（`9bd99b94b5a44ebae40019e57bc97806ef49eb6b`，无 `.cargo/`，`cargo nextest run --workspace --no-fail-fast` `399 passed, 26 skipped` + `cargo test --doc --workspace` `4 passed, 0 failed, 0 ignored`，`macOS CI` `46373347832` `success`，`macOS Release` `46373452870` `success`，`isDraft: false`, `publishedAt: 2026-11-30T07:32:35Z`，5 项资产 `RabbitControl-0.2.17-arm64.dmg` / `.sha256` / `RabbitControl-0.2.17-x86_64.dmg` / `.sha256` / `SHA256SUMS.txt` 发布于 `https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.2.17`）。紧接下一任务进入 **Phase B**，定位并收敛 `S3-motion-120` 真机采集平滑度缺口（当前实测 Avg `103.70 fps` / `1% Low = 48.34 fps` / `IFI P95 = 16.67 ms` / `Hitch = 66.76 ms/s` vs `BENCHMARK_MACOS.md` 目标 `Avg >= 115` / `1% Low >= 95` / `Hitch <= 15 ms/s`）。

- **2026-11-30 — 三仓全链架构重构：彻底消除 3K@120 编码断链、微乱序双杀、解码线程退出与错误被吞、静屏 IDR 盖死、整帧丢包失明与基准报表失真（本地未提交发版）**：
  - **1) 接收端重组器保序防误杀（`rabbitcontrol-core` `rc-net/src/reassemble.rs`、`rc-pipeline/src/controller/mod.rs`、`rc-session/src/watchdog.rs`）**：重构 `FrameAssembler` 引入有界 `ready_pending` 与 `REORDER_GRACE_US = 8_000µs`——仅新到达完整 **IDR** 才立即淘汰更老残帧；新到达 **P** 帧若发现更老残帧仍在 8ms 乱序宽限内则暂存等待而不误杀，旧残帧收齐后通过 `drain_ready()` 严格升序连续交付（超 8ms 的真丢包残帧立即淘汰恢复）；同步新增 `try_fec_recover_evicting()` 并在 `DeliveryTracker::observe` 中实施“在途优先于 `highest_retired`”，避免微乱序吞掉 IDR 闭环。反例验证 120fps 0.1ms 乱序从 `0 帧 + IDR 请求` 变为 `2 帧全上屏 + 0 丢失 + 0 IDR`。
  - **2) Apple 解码器 `FrameDropped` 识别、IDR 瞬态恢复与异步预算解耦（`rabbitcontrol-apple-media` `rc-decode-vt/src/{ffi/mod.rs, lib.rs, tests.rs}`）**：回调捕获 `info_flags` 并识别 `kVTDecodeInfo_FrameDropped (1 << 1)` 归类为 `DecodeFailure::FrameDropped`，统一收口 `VtDecoder::handle_decode_failure`——无论 IDR 还是 P 帧触发 `FrameDropped` 均返回可恢复 `Ok(DecodeOutput::NeedKeyframe)`，绝不杀死解码线程；IDR 瞬态 `Callback` 错误前 4 次主动失效重置会话并请求新 IDR，仅连续 5 次失败才上抛致命错误；异步路径引入 `PIPELINED_DECODE_WATCHDOG = 250ms` 防挂死看门狗，同时执行单帧软预算（`should_skip_late_async_present`）：超时完成帧正常更新 DPB（不断链、不触发 IDR）但返回 `DecodeOutput::Nothing` 跳过过期渲染（`rc-pipeline/src/controller/{async_worker.rs, codec_swap.rs}` 同步将 `Nothing` 记为 `Outcome::DroppedStale`、将 IDR 预算设为 `50ms` 避免冷启动误跳过）。
  - **3) 异步解码致命错误锁存与首帧后假死守卫（`rabbitcontrol-core` `rc-pipeline/src/controller/{mod.rs, async_worker.rs}`、`rc-client-core/src/session_bridge/session_loop/{mod.rs, tick.rs}`）**：异步解码线程增加 RAII `WorkerAliveGuard`，`ControllerPipeline` 增加 `latched_fatal_error`、`has_fatal_error(&self)` 与 `drain_async_state()`——`take_keyframe_request()` 与 `take_decode_failure()` 只锁存不消费致命错误，后续 `push_datagram()` 必然报错；`SessionLoopState` 补齐全周期 `has_fatal_error()` 检测与首帧后连续 5 个 HUD 周期“有流量 + 0 上屏 + 解码错误增长”熔断，杜绝“连接在、30 Mbps 流量在、画面永久定格”。
  - **4) `IdrController` 优先级抢占升级与 `rc-sched` R2 纠偏（`rabbitcontrol-core` `rc-session/src/watchdog.rs`、`rc-sched/src/lib.rs`）**：`IdrController` 引入 `DecoderNeedKeyframe > WatchdogStall` 优先级——静屏 `WatchdogStall` 在途时若解码器发出 `DecoderNeedKeyframe`，立即升级 `self.reason` 并通过 `escalated_resend` 抢占补发 1 次高优先级请求，彻底解决静屏抑制盖死解码恢复；`Scheduler::on_captured` R2 编码前超期分支修正 `needs_keyframe = !kind.is_droppable()` 且不累加 `consecutive_drops`，避免未入编 P 帧在过载时误插昂贵 IDR。
  - **5) 连续 `wire_seq` 整帧丢包追踪与直连 BWE 停流升码率护栏（`rabbitcontrol-core` `rc-proto/src/lib.rs`、`rc-net/src/quic/tracker.rs`、`rc-pipeline/src/host/mod.rs`、`rc-client-core/src/session_bridge/routing.rs`）**：复用 `MediaHeader` 保留字节 `30..32` 与 `HeaderFlags::HAS_WIRE_SEQ (1 << 6)`（100% 向后兼容旧对端），仅由 `HostPipeline` 对实际编码发出的帧递增 `next_wire_seq`（静屏重复与编码前丢帧不递增）；`ArrivalTracker` 据此追踪 `missing_wire` 空洞（16 帧乱序窗或 500ms 结算，且乱序补到放行入账），240 丢 24 单包帧精确报告 `10.0%` 丢包；`DirectBweController::on_probe` 新增 `DIRECT_BWE_MIN_RAMP_SAMPLES = 8` 护栏，无视频交付时禁止仅凭低延迟 Pong 盲目推高目标码率。
  - **6) `rc-encode-vt` 硬件看门狗、全链路漏斗报表与 3K@120 瓶颈定性（`rabbitcontrol-macos` `rc-encode-vt/src/{ffi/{mod.rs, session_config.rs, tests.rs}, lib.rs}`、`rc-cli/src/bench/synth.rs`）**：保留并补齐 `rc-encode-vt` 500ms 硬件看门狗、`PipelinedTracker` 参考链屏障/孤儿守卫及 `SpatialAdaptiveQPLevel=Disable` 异常日志；重构 `bench synth` 区分 `Disp/Enc/Cap`、`h=[b/s/r/err]` 与 `MaxFreeze`。初测在后台存在活动 `rc-host-agent` + `UURemoteServer`（18.8% CPU）并发争抢同一 Apple Media Engine 时仅得 `97.6 fps`（同窗原版 `v0.2.17` 亦为 `96.6–97.1 fps`）；**停掉后台编码争抢进程后实测立刻满帧恢复**：`3024×1964@120 HEVC QUIC` `8M` **`119.4 fps`** / `16M` **`119.5 fps`** / `30M` **`119.5 fps` (5s) & `119.6 fps` (7s, `839/839/840`)**，全档 `drops=0, h=0, c=0, decerr=0, lost=0`、Enc P50 `10.89–11.89ms`、Dec P50 `1.57–1.60ms`、E2E P50 `13.67–13.91ms`、`MaxFreeze 10.97–12.10ms`，`bench codec Pipe2` 恢复至 `118.0–118.5 fps`（`DecPipe2 986–1001 fps`），`4K@120 30M` 亦从 `75 fps` 升至 **`93.2 fps` (`469/469`, `decerr=0`, `MaxFreeze 17.52ms`)**，彻底证实重构零性能回退并完全站稳 120fps。

  - **7) 对抗评审 `31f65c2b` 全部 6 类代码级缺口核实与根治收口（`core` + `apple-media` + `macos`）**：
    - **P0-1 主机端 `recv_encoded` 错误带 `token` + 严格 FIFO 保序 + 全孤儿重建**：`rc-encode::Encoder::recv_encoded` 升级为 `Result<Option<(u64, Result<EncodedFrame>)>>`（与 `Decoder::recv_decoded` 对称），`rc-pipeline/src/host/encode_loop.rs` 按精确 `token` 移除失败帧，消灭乱序错误回调误删队首健康参考帧；`rc-encode-vt/src/ffi/{mod.rs, session_config.rs}` 新增 `ready_callbacks` 严格按 `front_submit_id()` FIFO 交付 HEVC 码流，并在 `all_slots_orphaned()` 时由 `VtEncoder::rebuild_session_for_wedged_orphans()` 安全 `Invalidate` + 重建会话并释放全部旧守卫。
    - **P0-2 重组器 2 槽活跃 IDR 保护 + 会话时钟推进**：`rc-net/src/reassemble.rs` 为 `PartialFrame` 增加 `last_seen_us`，在 `max_concurrent_frames = 2`（铁律 1）容量满时保护仍在 8ms 活跃收包的在途 IDR 不被后续 P2 误杀（并将新增测试外置至 `crates/rc-net/tests/reassemble_order.rs` 遵守 §13）；`rc-pipeline` 新增 `ControllerPipeline::tick(now_us)` 与 `has_partial` 放行守卫，接入 `ClientSession::post_poll_tick` 确保断流/静屏下也能按会话时钟清理并交付暂存帧。
    - **P1-3 恢复闭环口径统一**：`ControllerPipeline` 新增 `drain_decoded_idrs()` 与 `hard_decode_errors()`，`ClientSession` 改由本地**真正解码成功**的 IDR 确认 `IdrController` 恢复（避免丢 IDR 时提前归零退避）；`rc-decode-vt` 修正 `should_skip_late_async_present` 绝不跳过恢复 IDR 或队尾末帧，并在 250ms 看门狗 `DecodeFailure::Timeout` 时主动销毁卡死解码会话等待重建；`rc-client-core/.../tick.rs` 首帧后 5 周期检测改用 `hard_decode_errors` 防止持续网络丢包触发可恢复 `NeedKeyframe` 误杀健康会话。
    - **P1-4 `wire_seq` 按包数加权与重建归零保护**：`rc-net/src/quic/tracker.rs` 维护完成帧平均分片数 Q4 EMA（`avg_pkts_per_frame_q4`），将整帧丢失按真实包数折算进 `LossEstimator`（3K 50-pkt 帧 10% 整帧丢包精确报 ~10%）；对超过 `±256` 的大跳变（管线重建归零）自动重锚定并清空旧空洞；同步更新 `docs/reference/impl/10-wire-format.md`。
    - **P1-5 11 ms RTT 基准验证**：`rc-cli bench synth` 新增 `--rtt-ms` 对称 UDP 延迟代理实测 `3024×1964@120 HEVC QUIC` 11 ms RTT 下 `16M` 达 **`119.0 fps`（E2E 18.77ms）**、`30M` 两轮 7s 均达 **`119.3 fps`（837/837/840，E2E 23.33–23.42ms，MaxFreeze 12.40–13.14ms，c=0, decerr=0, lost=0）**，证伪此前因后台并发硬编导致的 72fps 假天花板。

- **2026-11-30 — Phase B 120Hz `1% Low` 根因全链隔离排查与双仓修复（本地未提交发版）**：
  - **1) 全链隔离实证定性**：逐段构建独立探针验证全部疑似因素：① 排雷 `SCStream`（`SckCleanProbe.app` 无同屏接收窗下 `1512×982@120` 达 `479/479` `100.0%` 锁拍 `119.99fps 1% Low`、`0.00ms/s` hitch）与 `PasteboardSynchronize`（`P99 = 0.000ms`）；② 实锤 4 类真实根因：被控热线程同步调 `poll_host_cursor_shape`（`P99=9.06 / max=56.09ms`）与 `is_screen_locked`（`max=10.83ms`）、`VtEncoder` 在途写 `VTSessionSetProperty` 同步卡顿 `3.0–5.5ms`、`CAMetalLayer displaySyncEnabled=false` 无节拍平滑导致突发撞帧丢弃（`presentedTime==0`）与 `7.5ms` 亚周期抖动，以及单机 `S3` 探针源/runner 失真（旧 `bench_target` 单跑 `1% Low` 仅 `48fps`、同屏 `320×200` 接收窗自唤醒 `SCStream` 达 `148fps`、旧单线程同步解码与 `last_present` 覆写吞帧）。
  - **2) 被控热循环零阻塞后台系统探测（`rabbitcontrol-core` `crates/rc-client-core/src/host_bridge/session_loop/{sys_probe.rs, mod.rs, io_pump.rs}`）**：新增零 `unsafe` RAII `HostSystemProbeWorker`（`rc-host-sys-probe` 后台线程），每 `40ms` 仅在智能光标激活时采 `poll_host_cursor_shape()`、每 `250ms` 采 `is_screen_locked()` / `is_display_asleep()`；热循环仅做原子读与 `try_lock` 非阻塞消费，附单测 `background_probe_does_not_block_hot_reads_and_updates_snapshots`（`rc-client-core 405 passed`）。
  - **3) `VtEncoder` 在途写属性门控（`rabbitcontrol-macos` `crates/rc-encode-vt/src/{lib.rs, tests.rs}`）**：`apply_content_adaptive_bitrate` 传入实时 `in_flight` 深度，码率向下衰减仅在 `in_flight == 0` 执行；新增 `allow_dynamic_motion_qp(fps, in_flight) = fps < 90 && in_flight == 0`，消除 `>=90fps` 与满载流水线上的 `3–5.5ms` 硬件编码同步停顿（保留 IDR/大运动瞬时上攻），真机 `S3` 实测 `sck_cb→enc_done P50/95/99/max = 7.59/8.25/8.52/8.79ms`（波动 `<1ms`）。
  - **4) Metal 低延迟防突发平滑器与三缓冲保留（`rabbitcontrol-macos` `crates/rc-render-macos/src/{renderer.rs, renderer_tests.rs, ffi/mod.rs}`、`crates/rc-platform-macos/src/lib.rs`）**：实现纯 Rust 零锁 `AntiBurstPacer` 并暴露 `MetalRenderer::set_pacing_fps(Option<u32>)`（默认 `None` 保微基准原义，`rc-platform-macos` 对实时视频渲染默认启用 `Some(fps.max(120))`），在保持 `vsync = false` 超低延迟（`ready→pres 3.06ms`，避免 macOS `displaySyncEnabled=true` 的 `+19–37ms` WindowServer 合成延迟）前提下吸收早到突发撞帧（单窗 `drop0 = 0/360`，`S3` A/B 掉帧 `4.85% → 0.57%`、hitch `−64%`）；同步实证 macOS 120Hz ProMotion 下 `maximumDrawableCount = 2` 会因 WindowServer 回收略超 1 拍而在全屏连续提交掉到 `109fps`，故无论 VSync 开关均保留 `maximumDrawableCount = 3`。
  - **5) `S3` 光学基准去失真与真机复测（`rabbitcontrol-macos` `crates/rc-render-macos/tests/bench_target.rs`、`crates/rc-cli/src/bench/runner/codec_and_render.rs`）**：`bench_target` 连续动画模式改为网格锚定推进（单跑 `114.8→120.2fps`、`drop 4.36%→0.50%`、`hitch 43.6→9.7ms/s`）；`rc-cli` 拆出独立 `2-deep` 异步解码+FIFO 呈现线程（消除 `last_present` 吞帧与 `1ms` 盲睡）、对齐 `3-deep` 编码、去重同屏自唤醒 `frame_id` 并如实累计 `cap_slot_overwrites`。15s 真机 `S3`（后台含 `UURemoteServer 14.3% + replayd 5.8% + scrcpy 3.1%` 争抢）：E2E P50/95/99/max 从 `27.76/37.05/40.39/47.59ms` 降至 **`22.14/25.02/27.27/34.19ms`**、`A4` P99 `14.52 → 4.24ms`、管线掉帧 `3.24% → 0.65%`、`skipped_source 219 → 99`；同时查明单机同屏双 `vsync=false` 窗引发 WindowServer `5.5/11.1ms` 拍击为单机测量固有上限，双机真实远控无此同屏干扰。
  - **6) 双仓只读对抗评审闭环与四仓无补丁正式发版（`core v0.2.21` / `apple-media v0.2.18` / `android-media 0.2.21` / `macos v0.2.19`，按用户指令本轮未提下游 Issue）**：
    - **`core` 评审闭环（1 P0 / 2 P1 / 3 P2）**：按 `AGENTS.md §13.2` 外拆 `sys_probe_tests.rs` 并改为通道确定性同步；新增 `screen_epoch` 栅栏 `HostSystemProbeWorker::sync_screen_locked` 并在 `on_detached_resumed` / `on_detached_replaced` / `handle_set_media_paused(false)` 调用，堵住陈旧 `false` 探测误解锁单向 `TerminalLockGate` 的 P0 缺口；`spawn` 改返回 `Option<Self>` 保回退、`!cursor_active` 回落 250ms 休眠、`capture_suspended` 上升沿即时唤醒、`step_detached`/`finish()` 及时停采；在 `rc-render::Renderer` 新增默认空操作 `set_pacing_fps(Option<u32>)` 并经 `session_bridge` 建连/切帧率/重连非阻塞透传 `Some(fps.max(120))`。
    - **`macos` 评审闭环（1 P0 / 4 P1 / 4 P2）**：`codec_and_render.rs` 在 `VtDecoder` 会话重置（`in_flight_count() == 0`）时清空僵尸 `dec_in_flight` token 并增加 200ms 退出排空上限，消除退出挂死与中段通道死锁 P0，并补齐 `UdpRxGuard` / `renderer` 错误路径清理与 `1..=65_534` 回绕算术；`MetalRenderer` 实现 `Renderer::set_pacing_fps` 彻底解除 `>120fps` 限帧、`AntiBurstPacer` 晚到帧改锚 `now` 防止后续追赶突发撞帧、自旋尾收紧至 `300µs` 且移至 `CVPixelBuffer` 校验之后；`ContentAdaptiveRateController` 在 `allow_decay=false` 时仍于全屏运动清零 `low_demand_streak`、`MotionAdaptiveQpController` 保留 `fps < 90` 在途时冷静清连击与 IDR 1 帧回落；`bench_target` 重锚阈值收紧至 `next_tick + tick < now` 并同步修正 `MACOS_CLIENT_CAPABILITIES.md` 表述。
    - **正式发版**：`core v0.2.21`（`6fce6de`，CI `46423779266` / Orchestrator `46424919308` / Finalize `46425439211` & `46426071088`，`1,169 passed`，9 项资产发布）、`apple-media v0.2.18`（`649bf05`，`Release xcframework` `46425364565`，`61+1 passed`，2 项资产发布）、`android-media 0.2.21`（`9b6d647`，`Android CI` `46425390243`，`34 passed`）、`macos v0.2.19`（`7ead5e4`，`macOS CI` `46426375117` / `macOS Release` `46426561911`，`406+4 passed`，双架构 DMG 共 5 项资产发布）全部无 `.cargo/` 补丁绿灯收口并回填中文更新说明。

- **2026-12-01 — 窗口化 120Hz 掉 60fps / `frm` 飙升 80ms 与 Wi-Fi 抖动高丢包全链根治（`core v0.2.22` + `macos v0.2.20`，双仓只读对抗评审 `0 P0 / 6 P1` 全部闭环）**：
  - **根因集 1（开启 Still Refine 时窗口化 120Hz 掉 60fps + `frm` 80.2ms）**：① 局部运动（如窗口化 Chrome TestUFO 中段条带）令静态外围 Tile 超过 500ms 静止阈值，而每帧动态到达又清零 `pacer`，导致 `HostStillRefineController` 每帧同步触发整屏 `snapshot_still_frame()` 死循环；② 线上 `nv12_bt709_to_rgba8` 标量浮点耗时 `16.61 ms/次`（`2830×1838`）；③ `HostPipeline` `cap_tx(1)` 阻塞背压在抖动时堆积 2–3 帧陈旧帧；④ `rc-capture-macos` `compute_dirty_info` 误将已为输出像素空间的 `SCStreamFrameInfoDirtyRects` 再乘 `output_res / backing_res`。
    - **修复**：`rc-client-core/src/still_refine/receiver.rs` 新增 `last_dynamic_frame_ms` 与 `GLOBAL_MOTION_QUIET_CAP_MS = 250` 全局运动静默门控（高频局部动画期间严格零快照抓帧，同时保留 `500–600ms` 终端光标闪烁间隙补帧）；`rc-capture/src/lib.rs` 新增默认 `is_realtime_source()`、`rc-capture-macos/src/sck/mod.rs` 返回 `true`，`rc-pipeline/src/host/{mod,encode_loop}.rs` 以 `CapMailbox` 在实时源上直接覆写陈旧帧（锁外释放旧 `CVPixelBuffer`、合并 `dirty`/`dirty_rects` 且保留非重复标记、有序队列保控制事件不丢）；`rc-capture-macos/src/ffi/still_snapshot.rs` 实现 `aarch64` NEON 16 像素 Q10 定点 `nv12_bt709_to_rgba8`（`16.61 → 1.99 ms`, 8.3×，与标量 Q10 逐字节一致且距浮点 `<= 1 LSB`）与 NEON `bgra_to_rgba8`；`rc-capture-macos/src/ffi/dirty_rects.rs` 按真机实测优先采用 `output_res` 坐标并仅在 `max_extent > output_res * 1.05` 且 `backing_res > output_res` 时回退缩放。
  - **根因集 2（关闭 Still Refine 后仍严重丢包掉帧至 60–70fps）**：通过 `sample` + `repro-quic-loss` 100% 实证三连放大链——① `rc-net/src/quic/endpoint.rs` 默认 `packet_threshold=3 / reordering_threshold=2 / time_threshold=9/8` 在 `12ms RTT + 1.5ms` Wi-Fi 抖动下误判 `15%–45%` 假丢包，误开满载 FEC（+22%）并把 `RealtimeCc` 砸死在 `40×MTU = 46.8 KiB` 地板；② `p2p/quic.rs` 与 `host_bridge/pipeline_factory.rs` 传入 `mtu=1280` 触发 `quinn` `MtuDiscovery` 假黑洞与 `drop_oversized()`；③ `pacer_worker` 不检查 `conn.datagram_send_buffer_space()` 直接调用 `send_datagram(drop=true)`，当 `cwnd` 地板低于视频码率时 `quinn` 512 KiB 缓冲静默撕毁队头帧/IDR（`AB2b` `+7,056` 静默丢包 `46.18%`、`AB4` 32× 放大）；另非 16 对齐 `2830×1838` 迫使 VideoToolbox 串行 `VTPixelTransferSessionTransferImage`（+3.15ms/帧）且每包 `conn.stats()` / 每轮 `conn.remote_address()` 与 `smol-1` 争抢 `quinn` 全局锁。
    - **修复**：`endpoint.rs` 调整 `packet_threshold(32)` / `reordering_threshold(32)` / `time_threshold(1.75)`；`cc.rs` 抬升 `DEFAULT_INITIAL_WINDOW_BYTES = 256 KiB`、`MIN_WINDOW_MTU_FACTOR = 96`；`pacer/mod.rs` + `quic/workers.rs` 新增 `poll_coalesced_into_capped`、`reanchor_release`、`QUINN_DATAGRAM_BACKPRESSURE_HIGH_WATER = 64 KiB` 背压门控、`10ms` `conn.stats()` 限频与 `QuicTransport::poll` `10ms` `remote_address()` 限频；`p2p/quic.rs` 与 `pipeline_factory.rs` 统一 `DEFAULT_MTU = 1200`，降采样分辨率 16 像素向下对齐（`2830×1838 → 2816×1824`）。
  - **独立只读对抗评审闭环（0 P0 / 6 P1）**：① `core` 闭环背压解阻 `reanchor_release` 防欠债微突发、`pacer_cv` 停机持锁同步 + 远端断连退出 + 背压期刷新 `cwnd_cap`、`CapMailbox::push_frame` 首行 `stop_flag` 门控与 `frame.dirty`/重复帧脏区保留、`pipeline_factory` 放宽 1..15px 16 对齐；② `macos` 闭环 NEON 安全函数按切片长度自夹紧、`compute_dirty_info` `has_larger_backing` 防放大流反向缩放，以及紧密步幅/窄 UV/饱和角点 NEON vs Q10 逐字节一致性单测。

- **2026-12-01 — `frm` 延迟高三大根因 100% 实证根治、对抗评审闭环与四仓正式发版（`core v0.2.23` / `apple-media v0.2.20` / `android-media 0.2.23` / `macos v0.2.21`）**：
  - **1) 根因 1（`+5.3~+28.3ms`）：Apple AVE `3 × ExpectedFrameRate` 启动高频窗降频悬崖（`rabbitcontrol-macos` `crates/rc-encode-vt/src/{ffi/{session_config.rs, mod.rs}, lib.rs, tests.rs}`）**：
    - 真机实证 `LLRC=false`（`>2.6M px` 或 `>=90fps`）下 Apple AVE 硬件编码器在前 `3 × ExpectedFrameRate` 帧保持 `7.5–7.8ms` 高时钟，跨过该阈值后固定跳变降频（3K60 飙至 `21–36ms`、3K120 飙至 `13–14ms`、H.264 3K60 飙至 `35.5ms`），而码控由真实 `PTS` 驱动不受 `ExpectedFrameRate` 失真；且 `LLRC=true`（1080p60 及以下）须保持真实 `params.fps`（传 `100_000` 会破坏 LLRC）。
    - **修复**：仅在 `!low_latency_rc` 分支按降序阶梯 `VT_AVE_BOOST_EXPECTED_FPS_LADDER = [99_999, 50_000, 10_000, 1_000]` 择优写入 `ExpectedFrameRate`（不接受则逐级回退至 `params.fps`），并在累计提交帧数逼近 `3 × applied_expected_fps - 2_000`（`297_997` 帧 ≈ 120fps 连续 41.4 分钟）且完全空闲（`in_flight == 0 && !has_orphaned`）时通过 `maybe_refresh_session_for_ave_boost()` 原地无感重建会话刷新高时钟窗（失败时 `defer_boost_refresh(600)` 防每帧重试风暴）。
  - **2) 根因 2（`+4.1~+19.5ms`）：`AntiBurstPacer` 同步休眠与 `CAMetalLayer::nextDrawable()` 耦合在解码线程（`rabbitcontrol-macos` `crates/rc-render-macos/src/{ffi/mod.rs, renderer.rs, renderer_tests.rs}`、`crates/rc-platform-macos/src/lib.rs`、`crates/rc-cli/src/bench/runner/{mod.rs, codec_and_render.rs}`、`rabbitcontrol-core` `crates/rc-client-core/src/session_bridge/{adapters.rs, session_loop/{mod.rs, tick.rs, reconnect.rs}}`）**：
    - 真机 `NSWindow + NSRunLoop` 实证 `AntiBurstPacer` 在 `rc-ctrl-decode` 线程同步休眠 `4.16ms` 不仅直接增加 `+4.1–4.9ms` 真实扫描延迟，还触发解码队列回压并在 0% 丢包下诱发 `12–35` 次假 IDR 风暴。
    - **修复**：生产默认关闭 `AntiBurstPacer`（`set_pacing_fps(None)`，`rc-client-core` 改为简洁的 `pending_pacing_disable: bool` + `sync_renderer_pacing_disabled()`），并在 `MetalRenderer` 新增 `async_present: bool` 独立 P 核 QoS（`QOS_CLASS_USER_INTERACTIVE`）`rc-metal-present` 1-slot 最新帧异步呈现线程：入口锁外同步完成 `retain_and_validate_buffer` 校验与 `+1` 保活，worker 在锁外等待 `nextDrawable()` 后再检一次邮箱执行 latest-frame-wins 切换，彻底解耦 `rc-ctrl-decode` 与 WindowServer/VSync。
  - **3) 根因 3（`+10~+45ms` P95/max 尖峰与自毁丢包）：`Pacer` `384 KiB` 固定底限 × `2×` Pacing 倍率 × `quinn` `64 KiB` 隐形缓冲（`rabbitcontrol-core` `crates/rc-net/src/{pacer/{mod.rs, tests.rs}, quic/workers.rs}`、`crates/rc-session/src/host_session/{stream_reconfig.rs, tests/capabilities_and_busy.rs}`）**：
    - 实证 6–8 Mbps 目标码率下 `2×` pacing（`12–16 Mbps`）叠加 `MIN_PACER_QUEUE_BYTES = 384 KiB` 允许堆积 `200–256ms` 稳态排队，`R1/R2` 在 0% 丢包洁净链路上飙出 `44.5–58.9ms` 网络段延迟与 `4–7%` 自毁丢包。
    - **修复**：`compute_pacing_rate_bps` 提至 `3.0×`（`MIN_PACING_RATE_BPS = 24 Mbps`）；`Pacer` 稳态预算收紧为 `PACER_MAX_QUEUE_MS = 25ms`、`MIN_PACER_QUEUE_BYTES = 64 KiB`、`MAX_STEADY_PACER_QUEUE_BYTES = 288 KiB`（完整容纳 256 KiB `BwProbeRequest` `264,448 B` 突发不自淘汰），同时增量维护 `queued_idr_bytes` 仅在有在途 IDR 时动态叠加 `clamp(queued_idr_bytes / 2, 64 KiB, 128 KiB)` 保护紧随的 P 帧；`QUINN_DATAGRAM_BACKPRESSURE_HIGH_WATER` 收紧至 `32 KiB`（`QUINN_BACKPRESSURE_WAIT = 250µs`）。
  - **4) 双仓独立只读对抗评审全量闭环**：
    - **`core` 评审闭环（1 P0 / 3 P1 / 4 P2）**：修复 FEC 冗余包（仅置 `PARITY` 无 `IDR` 标志）与同 `frame_seq` IDR 在 `Pacer` 中的身份提升（`last_idr_frame_seq` + 队内校验），杜绝 P 帧溢出误选 IDR 冗余包整帧误删在途 IDR（新增回归单测 `pacer_idr_fec_parity_packets_are_protected_as_idr_and_never_evict_idr`）；稳态封顶由 `256 → 288 KiB` 保 256 KiB `BwProbe` 零自淘汰；动态 IDR 余量扩至 `64–128 KiB` 覆盖 220–300 KiB HiDPI IDR 排空期；`quinn` 高水位回调至 `32 KiB` 兼顾高码率 LAN；`rc-client-core` 清理 `pending_pacing_disable: bool` 并在重连 `Rebuilt` 清零。
    - **`macos` 评审闭环（2 生产 P0 / 6 P1 / 4 P2）**：在异步模式下将全部 `CAMetalLayer` 操作（`nextDrawable` / `setDrawableSize` / `setDisplaySyncEnabled`）严格收口至唯一 `rc-metal-present` 线程，并将 `apply_still_tile` 重呈现改为锁外投递邮箱（仅当 `mb.latest.is_none()` 且 `frame_tag = None`），彻底消除 ABBA 1 秒死锁、乱序提交与跨线程 `CAMetalLayer` 竞态；光标投影改按已取 drawable 实际纹理尺寸计算；整拍包入 `autoreleasepool`、新增 panic 安全 `WorkerExitGuard`、`async_worker` 字段排在 `core` 之前确保 `GpuContext` 在调用方线程释放、`set_present_timing_sink(None)` 清空邮箱防基准串帧；`rc-encode-vt` 补齐 `defer_boost_refresh(600)` 防失败重试风暴、`fps==0` 夹紧与 `LLRC=true` 显式 `None`。
  - **5) 四仓发版记录（按用户指示暂不提下游 Issue）**：
    - `rabbitcontrol-core` `v0.2.23`（`7bee111`）：`Core CI`（`46555035535`）7 job 全绿，`Core Release Orchestrator`（`46555332681`）+ 双平台联动构建 + `Finalize Core Release` 全绿正式发布（`isDraft=false`，9 份产物齐全，已回填中文 Release Notes）。
    - `rabbitcontrol-apple-media` `v0.2.20`（`92b92e6`）：同步 `core v0.2.23`，`Release xcframework`（`46555685217`）全绿发布（已回填中文 Release Notes）。
    - `rabbitcontrol-android-media` `0.2.23`（`58f34d6`）：同步 `core v0.2.23`，云端 `CI`（`46555613146`，含 NDK `arm64-v8a` + 16 KB 页对齐校验）与 `core` 联动 `Release Android Native Runtime`（`46555364437`）均全绿。
    - `rabbitcontrol-macos` `v0.2.21`（`952fd91`）：脱 `[patch]` 同步 `core v0.2.23` + `apple-media v0.2.20`，本地全量门禁 + `macOS CI`（`46556280853`）+ `macOS Release`（`46556446096`，`arm64` + `x86_64` 双架构签名 DMG + `SHA256SUMS.txt`）全绿发布（已回填中文 Release Notes）。

- **2026-12-01 — Still Refine `0 fps` 假死与 `30M@120Hz` 周期掉 ~40fps 全链根因根治、真机 A/B 复测与双仓对抗评审闭环（本地已验未发版）**：
  - **1) `30M@120Hz` 周期掉至 ~40fps 与 BWE 振荡根因与修复**：
    - 实证 `v0.2.23` 的 `3.0×` Pacing（`30M→90 Mbps`）在真实 Wi-Fi AP/NIC 64 KiB 队列上突发灌爆尾丢（`V1a` `3,113` 尾丢、10s `0 fps`；`D3c` 精确复现线上 `24M→19.2M→15.36M→18.43M→22.12M` 振荡与 `4.86s 0 fps`），且 `275 KiB` IDR 排空期 Pacer 淘汰事后 P 帧引发参考链断裂→级联 IDR 风暴（`B2/B4` `txPacerDrop=304–460`）。
    - **修复**：`rc-session/src/host_session/stream_reconfig.rs` 将 `compute_pacing_rate_bps` 调整为 `1.5×` 并保留 `MIN_PACING_RATE_BPS = 24 Mbps`（`6–14M` 保持 `24M` 零回退、`30M` 降至 `45M`）+ `on_set_bitrate` 非手动相同码率去重；`rc-pipeline/src/host/mod.rs` + `rc-session/src/host_session/mod.rs` 在具备实时 RTT/Pacer 的传输（QUIC）上引入 15ms（`48–128 KiB`）编码前背压 `set_tx_queue_congested`（仅跳过非 IDR 帧，保 `TileDiff`/编码参考链 100% 完整，并计入 `sched_stats()` 与 `trace.summary()` 对齐）；`rc-net/src/{pacer/mod.rs, quic/workers.rs, fec_adapter.rs}` 将 IDR 动态余量升至 `3/4`（`64–192 KiB`）、`quinn` 高水位回调至 `48 KiB`、XOR FEC 升级为 IDR 感知子块（IDR `6/5/4`、P `8/6/4`）；`macos` `rc-encode-vt/src/lib.rs` 实现 `set_bitrate` 在途延迟落盘（消除 `30M→24M` 高达 `17.87ms` 的 AVE 同步排空停顿）；`rc-capture-macos/src/sck/mod.rs` 将 `Sparse120Pacer` 调优为 `<1.5% / 1.5s / 2.0s / 60fps (14.5ms)`，杜绝终端/小窗动画 500ms 后掉至 40fps。
  - **2) 开启 Still Refine 出现数秒 `0 fps` 假死根因与修复**：
    - 实证 4 条叠加链：① 静屏 `>500ms` 期间被控端静默抑制 `WatchdogStall` 且不回 `IdrAck`，控制端每 150ms 重试，恢复运动瞬间连编 2–3 张 `235 KiB` IDR 与 Still Refine 瓦片对撞（`V2` `pDrop=213/398`、`8.38%` 自激丢包）；② `Pacer::enqueue` `hard_cap_hit` 分支缺 `!is_same_media_frame` 判定，导致重试 IDR #2 追尾在途 IDR #1 时自毁全部 255 包并发出幽灵 `IdrAck`（`D1` 100% 复现）；③ 被控端 Still Refine 仅看本地 `tx_dropped_datagrams` 对真实 QUIC 丢包失明且 `48 KiB` 突发在 Stream A 队头阻塞 `IdrAck`（`D3d` `5.07s 0 fps`）；④ 客户端 `rc-render-macos/src/ffi/still_overlay.rs` 每次 `clear_still_tiles()→upload_still_tile()` 分配并上传 `23.75 MiB` 全零缓冲阻塞会话线程 `2.54–5.81ms`（16 片突发 `8.6ms > 8ms` 重组宽限）。
    - **修复**：`rc-net/src/pacer/mod.rs` 修正 `hard_cap_hit` 优先淘汰被新 IDR 取代的旧帧绝不自毁入站重试 IDR；`rc-session` 在静屏合法抑制时回发 `IdrAck { frame_seq: last_seq }` 并以 `IdrController::on_ack_with_delivery(..., static_tail_completed)` 立即闭环，同时分离 `idr_requests_forwarded()`；`rc-pipeline` 扩 `ASYNC_DECODE_TOTAL_CAP=4`（排队仍 `<=2`）并新增电平触发 `is_waiting_for_keyframe()`；`rc-client-core` 收紧 Still Refine 至 `192 KiB/s` / 单片突发、接入 `transport_tx_loss_rate().max(fec_smoothed_loss())` 与 500ms 真实 IDR 退避、控制端增加每拍 `<=2` 片 / `<=1.5ms` 与 `waiting_for_idr` 旁路；`macos` `rc-render-macos/src/ffi/still_overlay.rs` 改为脏矩形精准追踪（上限 64，溢出退回 256 KiB 带状清零）+ 复用 `zero_buf`/`swizzle_buf`，将 `clear→upload` 从 `2.54–5.81ms` 压至 `0.01ms`。
  - **3) 双仓独立只读对抗评审全部修复闭环**：
    - `core`（`1 P0 / 2 P1 / 3 P2 / 7 Nit`）：P0-1 分离 `idr_requests_forwarded()` 消除静屏 500ms `WatchdogStall` 误暂停 Still Refine 饿死；P1-1 编码前背压仅限 `has_live_rtt()`（QUIC）保护 `RelayBitrateController` 256 KiB AIMD 降速；P1-2 `ControllerExecMode::Async` 增加电平触发 `decoder_waiting_keyframe`；P2-1 `static_tail_completed` 严格校验 `last_complete() == Some(frame_seq) && !is_idr`；P2-2 缓存 `last_tx_loss_rate` 消除同拍重复 `conn.stats()` 锁；P2-3 `tx_backpressure_drops` 并入 `sched_stats()` 对齐 `trace.summary()`。
    - `macos`（`0 P0 / 3 P1 / 4 P2 / 3 Nit`）：P1-1 延迟码率待生效期间跳过 `apply_content_adaptive_bitrate` 写属性并在下调后的强制 IDR 协同落盘；P1-2 `recv_encoded` 仅在 `in_flight == 0` 落盘禁止阻塞已完成帧；P1-3 `rebuild_session_for_wedged_orphans` 先建新会话成功再提交状态防失步；P2-4 `upload_still_tile` 入口前置校验格式/边界/长度并限制 `swizzle_buf` 峰值保留；P2-5 `set_bitrate_manual` FFI 成功后再清 `pending_bitrate_update`；P2-6 失败单次空闲兜底重试并补齐状态机单测；`rc-capture-macos` 同步 `60fps_clamped` 文档并将 `THROTTLED_INTERVAL_US` 设为 `14_500µs` 留足 2.17ms 120Hz 负抖动余量。
    - 双仓终验全绿（`core 1,178 passed + doc-tests`、`macos 410 passed + 2 doc-tests`、`probe_v1_v2` 评审后复测全绿，`MACOS_CLIENT_CAPABILITIES.md` 已同步）。
  - **4) 四仓无补丁正式发版记录（未提下游 Issue）**：
    - `rabbitcontrol-core` `v0.2.24`（`1c0309c`）：`Core CI`（`46574928154`）、`Core Release Orchestrator`（`46574933272`）、双平台 `Finalize Core Release`（`46575320969` & `46575719721`）全绿正式发布（`isDraft=false`，9 份产物齐全，已回填中文 Release Notes）。
    - `rabbitcontrol-apple-media` `v0.2.21`（`042bd0e`）：同步 `core v0.2.24`，本地 `61 + 1 doc-test` 通过，联动构建（`46574965233`）与 tag `Release xcframework`（`46575134905`）全绿发布（`isDraft=false`，2 份产物齐全，已回填中文 Release Notes）。
    - `rabbitcontrol-android-media` `0.2.24`（`4aab4b2`）：同步 `core v0.2.24`，本地 `34 passed`，云端 `CI`（`46575172304`，含 NDK `arm64-v8a` + 16 KB 页对齐校验）与联动 `Release Android Native Runtime`（`46574965405`）全绿。
    - `rabbitcontrol-macos` `v0.2.22`（`839c899`）：无 `.cargo/` 补丁锁定 `core v0.2.24` + `apple-media v0.2.21`，本地 `clippy -D warnings` + `410 passed`，云端 `macOS CI`（`46575859597`）与 `macOS Release`（`46575864235`，`arm64` + `x86_64` 双架构签名 DMG + `SHA256SUMS.txt` 共 5 份产物）全绿正式发布（`isDraft=false`，已回填中文 Release Notes）。

- **2026-12-01 — 3K@120Hz 拖动窗口飙丢包/掉帧/不跟手与稳态掉帧全链根治、OS 级背景 60Hz 实证、对抗评审闭环与四仓正式发版（`core v0.2.25` / `apple-media v0.2.22` / `android-media 0.2.25` / `macos v0.2.23`）**：
  - **1) 拖动窗口猛增丢包率（`4.2–10.0%`）与掉帧至 ~57fps 核弹级根因与修复**：
    - 真机 `probe_vt_bitrate_bug` / `probe_vt_rc_fix` / `probe_bug1_bug3_ab` 100% 实证：在 `3024×1964@120 HEVC`（`LLRC=false`）复杂拖动画面下，Apple AVE 存在硬件码率下限（即使设 `AverageBitRate=6M/14M` + `DataRateLimits=1.35×` 实际仍输出 `26.4–31.9 Mbps`，单帧 `25–35 KB`、峰值 `52–98 KB`）。旧代码将 `MIN_PACING_RATE_BPS=24M` 与 `MIN_PACER_QUEUE_BYTES=64 KiB` 配对，导致 3 帧硬件在途帧（`~96–135 KB`）在 0% 丢包洁净 LAN 上直接撞爆 Pacer 64 KiB 淘汰墙（`D1` 实测 `pDrop=178–267/s`、`5.3–10.0%` 假丢包、`46` 次 IDR 风暴、`54–68fps`、`frm 36–37ms`），叠加 `ArrivalTracker` 对 FEC 恢复分片失明导致已恢复分片 500ms 后过期计入假 NACK，引发 BWE 将码率砸死在 `5.7 Mbps` 死循环。
    - **修复**：`rc-session/src/host_session/stream_reconfig.rs` 抬升 `MIN_PACING_RATE_BPS = 36 Mbps`；`rc-net/src/pacer/mod.rs` 将稳态窗口扩至 `40ms`、`>=24M` 高速路径下限升至 `192 KiB`（`<24M` 窄带/弱网保持 `64 KiB` 防 WAN 缓冲膨胀）、上限 `384 KiB`；`rc-session/src/host_session/mod.rs` 将编码前背压收紧至 `12ms`（`48–96 KiB`），保证距 Pacer 淘汰墙恒留 `>=96 KiB` 余量且在 `Some(vec![])` 时置 `report.busy = true` 消除 500µs 尾部空睡；`rc-net/src/quic/workers.rs` 将 `effective_coalesce_horizon` 门槛降至 `12 Mbps`；新增 `Transport::notify_fec_recovered` + `FrameAssembler::drain_fec_recovered_headers()`（容量上限 256）并在 `rc-client-core` 全部 7 个生产 `Transport` 包装与 `ClientSession` 透传回填 `ArrivalTracker`。
  - **2) 拖动窗口不跟手全链根因与修复**：
    - `rc-net/src/quic/endpoint.rs` 升级为角色非对称 `transport_config_for_role(Role)`（并经对抗评审纠正 `quinn` `AckFrequencyConfig` 下发方向）：`Role::Host` 对出向视频保 `packet_threshold=32 / time_threshold=1.75 / ack_eliciting=8 / max_ack_delay=5ms / reordering=32`；`Role::Controller` 对出向输入设 `packet_threshold=3 / time_threshold=1.25 / ack_eliciting=0 / max_ack_delay=1ms / reordering=2`，使拖拽丢包 3 包即快传、逐包 1ms 内确认；
    - `rc-client-core/src/session_bridge/connect/mod.rs` 将 `input_window` 收紧至 `1ms`、`rc-input/src/batch.rs` 新增 `has_pending()` 供 `ClientSession::tick` 收紧 `poll_budget` 至 `1ms`、`HostSession::run` 空闲等待收紧至 `1ms`、移除 `host_bridge/session_loop/mod.rs` 重复 `pump_clipboard`；`ClientSession` 增加 `10ms` `net_stats_cache` 节流（断线/重连/停机即时刷新清零）避免每拍多次争抢 `quinn` 全局锁；`ControllerPipeline` `>=90fps` 将重组窗口与异步解码队深对齐为 `3/3`（`total_cap=5`）；
    - `macos`：`rc-input-macos/src/ffi/mod.rs` 写入 `CGEventSourceSetLocalEventsSuppressionInterval(0.0)` 消除默认 250ms 抑制卡顿，补齐整点量化 `MOUSE_EVENT_DELTA_X/Y`（消除亚像素慢拖归零漂移）、贯通 `Down→Dragged→Up` 的 `MOUSE_EVENT_NUMBER` 与拖拽 `CLICK_STATE`；`rc-platform-macos/src/lib.rs` 将 `InputActivityInjector` 升级为 `QOS_CLASS_USER_INTERACTIVE` 专用 `rc-input-inject` 非阻塞后台线程（连续 `MouseMove` 队尾合并、释放事件永不丢弃、按钮前定位移动永不误删、Drop 优雅排空）；`rc-encode-vt/src/lib.rs` 将内容自适应上浮码率与 `set_bitrate` 均纳入 `in_flight==0` 延迟落盘 + `12 帧 / 100ms` 兜底防饥饿；`rc-capture-macos` 撤除 `Sparse120Pacer` 60fps 主动限帧并设 `SCK_SURFACE_POOL_DEPTH=8`；`rc-ui/ui` 为 `.sn-stage` 增补 `user-select:none / touch-action:none`、为 `.sn-hud-wrap` 设 `pointer-events:none`、`session-input.js` 降移动合批至 `2ms` 并接入 `setPointerCapture` 与 `pointercancel`/`lostpointercapture`/`window.blur` 全量安全松键。
  - **3) 后台 TestUFO 被任意前景应用遮挡掉至 60Hz 根因 100% OS 级实证**：
    - 独立裸 `SCStream` 真机探针（`probe_vt_align_and_promotion` / `probe_bug2_promotion` / `probe_bug2_check_os`）实证：前景 120Hz 窗口下裸 `SCStream` 回调 `108–113 fps`；一旦任意其他应用成为前景激活窗口，即便后台窗口 `CADisplayLink` 仍以 `120 fps` 回调（故 TestUFO 网页仍显示 `120 fps READY*`）且即便叠加 `2×2` `NSStatusWindowLevel` 120Hz 悬浮 Metal 助推窗，**macOS WindowServer 自身仍会将非激活后台应用窗口的合成与 `SCStream` 出帧节拍降至 `60–75 Hz`（`dt = 10–20ms`）**。我方同时彻底移除了 `Sparse120Pacer` 的 60fps 限帧确保软件侧绝不额外降频。
  - **4) 双仓独立只读对抗评审全量闭环**：
    - `core`（`1 P0 / 3 P1 / 3 P2`）：P0-1 纠正 `quinn` `AckFrequencyConfig` 为发给对端的语义并修正 `ack_eliciting_threshold(0)` / `reordering_threshold(2)`；P1-2 在 `on_disconnected`/`on_bye_refresh`/`tick_reconnect`/`Rebuilt` 全路径清零 `last_net_stats_at`；P1-3 将 `>=90fps` `FrameAssembler` 从 `4` 对齐为 `3` 匹配 `async_queue_cap=3` 防 IDR 同拍凑齐溢链；P1-4 `Pacer` 按 `<24M` 保持 `64 KiB` 底限防窄带 WAN 缓冲膨胀并修正死代码下限；P2-5/6/7 为 `fec_recovered_headers` 加 256 上限与 `drain_in_flight` 清理、修断链 doc link、补 `E2eeRelayTransport::notify_fec_recovered`。
    - `macos`（`0 P0 / 5 P1 / 4 P2`）：P1-1 `VtEncoder` 增加 `deferred_attack_frames` 12 帧兜底防止静载衰减后连续 120fps 运动永久饿死低码率并清死参；P1-2 `InputActivityInjector` 溢出严禁丢弃松键/松鼠或按钮前 `MouseMove` 并合并连续尺寸更新；P1-3/4/5 `session-input.js` 将 `e.preventDefault()` 移入守卫后、新增 `capturedButtonsMask` + `releaseCapturedButtons` 兜住 `pointercancel (button=-1)`、`lostpointercapture`、`window.blur` 与切观看模式松键；P2-1 `CgPoster` 改用整点量化 `last_delta_pos` 防亚像素慢拖丢位移并补单测。
  - **5) 四仓无补丁正式发版记录（未提下游 Issue）**：
    - `rabbitcontrol-core` `v0.2.25`（`cd5f8f1`）：`Core CI`（`46589285802`）、`Core Release Orchestrator`（`46589290181`）、双平台 `Finalize Core Release`（`46589760724` & `46590151014`）全绿正式发布（`isDraft=false`，9 份产物齐全，已回填中文 Release Notes；本地 `1,180 passed`）。
    - `rabbitcontrol-apple-media` `v0.2.22`（`221b145`）：同步 `core v0.2.25`，本地 `61 passed`，联动构建（`46589330327`）与 tag `Release xcframework`（`46589506975`）全绿发布（`isDraft=false`，2 份产物齐全，已回填中文 Release Notes）。
    - `rabbitcontrol-android-media` `0.2.25`（`e700b6f`）：同步 `core v0.2.25`，本地 `34 passed`，云端 `CI`（`46589528178`）与联动 `Release Android Native Runtime`（`46589329689`）全绿。
    - `rabbitcontrol-macos` `v0.2.23`（`5590a5e`）：无 `.cargo/` 补丁锁定 `core v0.2.25` + `apple-media v0.2.22`，本地 `clippy -D warnings` + `412 + 4 doc-tests` 通过，云端 `macOS CI`（`46590185912`）与 `macOS Release`（`46590191007`，`arm64` + `x86_64` 双架构签名 DMG + `SHA256SUMS.txt` 共 5 份产物）全绿正式发布（`isDraft=false`，已回填中文 Release Notes）。

- **2026-12-01 — 正式版 TestUFO 前台掉帧与快速拖窗丢包现场复核（归因待补齐）**。从被控端已有的 macOS 统一日志提取 15:15:39–15:19:18 同一场会话，以截图菜单栏时钟对齐。`replayd` 的 `SCCaptureSession setupHealthMonitor` 提供每 5 秒的视频样本数，按视频会话筛选并排除音频用流。`rc-host-agent` 的 `VTCompressionSessionInvalidate` 与 `VTEncoderXPCService` 的 `Input / Proc / Drop` 双向核对了硬编总数。5 秒源端窗口与 1 秒 HUD 的统计周期不同。现场无法用固定后台 60 Hz 解释前台低谷。
  - 系统样本数已比硬编整场输入多 2,125。`macos/crates/rc-capture-macos/src/ffi/stream_handler.rs` 会过滤 Idle 和空脏区样本，`core/crates/rc-pipeline/src/host/encode_loop.rs` 可覆盖未消费的旧帧，`core/crates/rc-pipeline/src/host/mod.rs` 可在队列拥塞时编码前跳帧；各项贡献尚无现场分项计数。
  - 快速拖窗时另有 HUD 样本（3024×1964 HEVC，57 fps，4.2% loss），与上述 2816×1824 三个截图分开计。`core/crates/rc-client-core/src/session_bridge/display_ctrl.rs` 按最近约 4 秒媒体分片缺失估算 loss；`core/crates/rc-pipeline/src/controller/mod.rs` 会在残帧淘汰后等待关键帧。定位 20 fps 低谷与 4% 缺片起点，仍需在同秒对齐编码前丢帧、发送队列淘汰、接收端重组淘汰、等待关键帧时长和 Metal 实际呈现。

- **2026-12-01 — 落地并正式发版「设置 → 常规 → 诊断与日志（调试日志输出）」与 1 秒同钟双端帧级对账闭环（`core v0.2.26` / `apple-media v0.2.23` / `android-media 0.2.26` / `macos v0.2.24`，未提下游 Issue）**：
  - **目标**：针对上条未决的 2,125 帧差额与 4% 缺片起点归因，提供零侵入、一键开关的 1 秒 UTC 墙钟双端对账日志，取代手工翻 macOS 统一日志。
  - **核心仓（`rabbitcontrol-core`）**：
    - `rc-capture` / `rc-render` 新增无锁原子 `CaptureDiagCounters`（`callbacks_total`、`filtered_non_complete`、`filtered_empty_dirty`、`mailbox_overwrites`、`delivered_frames`）与 `RenderDiagCounters`（`presented_drawables`、`superseded_frames`、`no_drawable_drops`）及默认 trait 方法 `diag_counters()`；
    - `rc-net` 新增 `TransportTxDiag` / `TransportRxDiag`、`Pacer::dropped_frames()`、`ArrivalTracker::nacks_breakdown()`（精确拆分 `nk_part` 真实局部缺片与 `nk_hole` 整帧空洞及受影响帧数）与 `quic_backpressure_waits`；`rc-client-core` 全部 7 个生产 `Transport` 包装与 `SharedRenderer` 透传；
    - `rc-pipeline` / `rc-session` 暴露 `HostPipelineDiagSnapshot`（`CapMailbox::overwritten_frames()`、`tx_bp`、`sch_rep`/`sch_stale`/`sch_bud`、`enc_in`/`enc_rej`/`enc_ok`/`enc_post`/`enc_err`、`enc_max_kb`、`idr_s`）与 `ControllerDiagSnapshot`（`ev_cap`/`ev_stale`/`late_ev`、`fec`、`broken_ms` 精确墙钟时长与 `broken_p`、`q_drop`、`idr_rx`、`disp`）；
    - `rc-client-core/src/debug_log.rs` 实现默认关闭（单次 `AtomicBool::load(Relaxed)` 零开销，支持 `RC_DEBUG_LOG=1` 覆写）、惰性后台 `rc-debug-log` 异步写线程（`sync_channel(256)` 满则丢弃绝不阻塞媒体热路径）、16 MiB `.1` 轮转、UTC ISO+`ms` 对齐的 `HostDebugTracker` / `ClientDebugTracker`，接入 `host_bridge` 与 `session_bridge`（与 `HUD_INTERVAL` 1:1 对齐，并同步记录 BWE `SetBitrate` 事件）；持久化 `AppPrefs.debug_log_enabled` 与 `config_paths::logs_dir()`。
  - **macOS 仓（`rabbitcontrol-macos`）**：
    - `rc-capture-macos` 与 `rc-render-macos` 接入上述无锁计数器；
    - `rc-ui` 在「设置 → 常规 → 诊断与日志」（`settings.html` + `bridge.js` + `prefs_general.rs` + `permissions/default.toml`）新增开关、路径回显与「打开日志目录」（`open_debug_log_dir`），启动与运行期保存热同步至 `rc-ui` 和后台 `rc-host-agent`（`ReloadPrefs`）。
  - **真机与单测验证**：M1 Pro 真机硬件环回（`./scripts/macos-dev-run.sh test rc-cli --test diag_debug_log_e2e`）实证双端 1 秒对账精确至单帧守恒，随后移除临时 E2E 测试文件；按 §13.2 将 `debug_log` 单测外拆至 `debug_log_tests.rs`。
  - **四仓无补丁正式发版记录**：
    - `rabbitcontrol-core` `v0.2.26`（`965ffc3`）：本地 `clippy -D warnings` + `1,184 passed`，云端 `Core CI`（`46605822324`）、`Core Release Orchestrator`（`46606909367`）、`Finalize Core Release`（`46607437892`）全绿正式发布（`isDraft=false`，9 份产物齐全，已回填中文 Release Notes）；
    - `rabbitcontrol-apple-media` `v0.2.23`（`020c183`）：无补丁同步 `core v0.2.26`，本地 `clippy -D warnings` + 单测/doc-test 全绿，云端联动构建（`46606966180`）与 tag `Release xcframework`（`46607196325`）全绿正式发布（`isDraft=false`，已回填中文 Release Notes）；
    - `rabbitcontrol-android-media` `0.2.26`（`ef18973`）：无补丁同步 `core v0.2.26`，本地 `clippy -D warnings` + `--locked` 单测全绿，云端 `CI`（`46607269380`）与联动 `Release Android Native Runtime`（`46606963590`）全绿；
    - `rabbitcontrol-macos` `v0.2.24`（`8b2e5a4`）：删除本地 `.cargo/` 补丁锁定 `core v0.2.26` + `apple-media v0.2.23`，本地 `fmt`/JS 门禁/`clippy -D warnings` + `413 passed` + `4 doc-tests` 全绿，云端 `macOS CI`（`46608100951`）与 `macOS Release`（`46608271161`，`x86_64` 首跑遇 runner 偶发 `hdiutil: Resource temporarily unavailable` 后重跑失败 job 全绿，`arm64` + `x86_64` 双架构签名 DMG + `SHA256SUMS.txt` 共 5 份产物）全绿正式发布（`isDraft=false`，已回填中文 Release Notes）。

- **2026-12-01 — 双 Mac 实机 1 秒调试日志 100% 钉死 Wi-Fi 120fps 掉帧/拖窗丢包 5 项根因、一次性修复、对抗评审闭环与四仓正式发版（`core v0.2.27` / `apple-media v0.2.24` / `android-media 0.2.27` / `macos v0.2.25`，未提下游 Issue）**：
  - **1) 实机双端 1 秒对账日志排除与定责（彻底闭环 2026-12-01 遗留归因）**：
    - 拉取被控端本机 `/Library/Application Support/RabbitControl/logs/debug-host.log` 与 Mac mini 控制端（via `termark exec`，`/Users/yii/.config/rabbitcontrol/logs/debug-client.log`）53 秒同钟日志（`09:01:52–09:02:45Z`，`2816×1824@144`，`UDP_LAN_MTLS`）。
    - **100% 排除**：Host 采集/编码链路 `sck_ovw=0, cap_ovw=0, sch_*=0, enc_rej/post/err=0`；Client 解码/渲染链路 `q_drop=0, err=0, m_nodraw=0, m_pres≈disp`。
    - **100% 钉死 5 项真实根因**：① `RealtimeCc` 在 Wi-Fi 稳态 `0.2–0.9%` 随机丢包下反复 `window*=0.90` 并锁死 `ssthresh=window`，把 `cwnd_kb` 钉死在 `136–150 KB`（`96×MTU`），导致每次 `200–308 KB` IDR/拖窗突发撞穿 `cwnd` 与 `quinn` `48 KiB` 背压墙（`q_bp=149..563` → `tx_bp=5..20`, `pacer_df=7..22`）；② `FEC_ENABLE_THRESHOLD=1.0%` 使 `0.2–0.92%` 区间全程 `fec=0`，单包丢失即断链并触发 `201 KB` IDR；③ `200–308 KB` IDR 以 `45 Mbps` + `250µs` 合并发包打爆 Wi-Fi AP（`q_tx=42..98` 丢包 `4–6.7%`，`rtt` 飙至 `137.9 / 213.9ms`）；④ `compute_cwnd_rate_cap` 无单次尖峰防护，单次 `137.9ms` RTT 尖峰直接将 `pace` 从 `45M` 骤砍至 `8.0M`，跌入 `Pacer` `<24M → 64 KiB` 悬崖并 2 秒自淘汰 `pacer_df=29` 帧（Client `nk_hole=345(29f)`、`hud_loss=11.14%`、`hud_fps=67`；全程 97.3% HUD loss 实为 Host `pacer_df` 自淘汰）；⑤ `FrameAssembler` `REORDER_GRACE_US=8ms` 短于单次 Wi-Fi 空口重传（`10–15ms`），引发 `ev_stale=1 / ev_cap=1..3 / late_ev=2..4 / broken_ms=158..280ms`。
  - **2) 5 项根因修复（`rabbitcontrol-core` `d44e6b1`）**：
    - `crates/rc-net/src/quic/cc.rs`：`DEFAULT_INITIAL_WINDOW_BYTES = 512 KiB`；引入双下限（清队列随机丢包保底 `CLEAN_PATH_MIN_WINDOW_MTU_FACTOR = 200`，一旦触发 `apply_queue_delay_guard` 或 `is_persistent_congestion` 回退 `MIN_WINDOW_MTU_FACTOR = 96`）；`app_limited && clean_queue`（`queue_delay <= 10ms`）按 `bytes / 8` 线性回升至 `512 KiB`（WAN 真实排队链路维持标准 AIMD）。
    - `crates/rc-net/src/quic/workers.rs`：新增 `CwndCapTracker`（支持 QUIC `remote_address()` 路径迁移重置、15s 滑动 `min_rtt` 窗口、`< 1s` 单次尖峰钳位 `max(min_rtt * 3, 25ms)`、`>= 1s` 持续拥塞使用真实 RTT）；新增按码率自适应 `quinn_backpressure_high_water(rate_bps)`（`48–128 KiB`，约 20ms 突发预算）。
    - `crates/rc-net/src/pacer/mod.rs`：`poll_into_limited(now, horizon)` 对队头 `front.is_idr` 不使用 `250µs` 提前合并（`deadline = if front.is_idr { now } else { horizon }`），消除 IDR 头部及 P→IDR 边界微突发。
    - `crates/rc-net/src/fec_adapter.rs` & `crates/rc-session/src/host_session/mod.rs`：`FEC_ENABLE_THRESHOLD = 0.002 (0.20%)` / `FEC_DISABLE_THRESHOLD = 0.0005 (0.05%)`（`0.00%` 洁净局域网零开销）；`< 1%` 轻丢包档 P 帧 `block_size = 12`（~8%）、IDR `block_size = 8`（~12.5%），校验包紧跟每个数据块交织发送（~1ms 即时纠错）。
    - `crates/rc-net/src/reassemble.rs`、`rc-pipeline/src/controller/mod.rs`、`rc-session`、`rc-client-core`：`REORDER_GRACE_US = 20_000` / `IDR_REORDER_GRACE_US = 30_000`；修正 `gc_with_capture_ts` 直接按帧 `last_seen_us` 判定超时；`>=90fps` 流启用 `max_concurrent_frames = 3` 与 `async_queue_cap = 4 / async_total_cap = 6`，并补齐 `update_stream_fps`、`highest_delivered_is_idr` 保护及 `ReconnectOutcome::Resumed` 保留实时帧率。
  - **3) 独立只读对抗评审闭环（`4 P1 + 3 P2` 全修复并补回归单测）**：修复 P1-1 `app_limited` 死分支与清队列快速恢复门控、P1-2 `CwndCapTracker` 路径迁移重置、P1-3 `gc_with_capture_ts` 基于 `last_seen_us` 避免卡死帧滞留 44ms、P1-4 `async_queue_cap=4 / async_total_cap=6` + `highest_delivered_is_idr` + `Resumed` 保留 `current_fps`，以及 P2-1/2/3（`bytes==0` 守卫、`poll_into_limited` 边界去微突发、单测与注释同步）。
  - **4) 四仓无补丁正式发版记录**：
    - `rabbitcontrol-core` `v0.2.27`（`d44e6b1`）：本地 `fmt` / `clippy -D warnings` / `cargo nextest` **1,187 passed, 0 failed** + `doc-tests` 全绿；云端 `Core CI`（`46618389154`，7/7）、`Core Release Orchestrator`（`46618791878`）、`Finalize Core Release`（`46620111643`）全绿正式发布（`isDraft=false`，9 份产物齐全，已回填中文 Release Notes）；
    - `rabbitcontrol-apple-media` `v0.2.24`（`c050007`）：无补丁同步 `core v0.2.27`，本地 `clippy -D warnings` + 单测/doc-test 全绿，云端联动构建（`46618836381`）与 tag `Release xcframework`（`46619070091`）全绿正式发布（`isDraft=false`，2 份产物齐全，已回填中文 Release Notes）；
    - `rabbitcontrol-android-media` `0.2.27`（`1beec7f`）：无补丁同步 `core v0.2.27`，本地 `clippy -D warnings` + `--locked` 单测全绿，云端 `CI`（`46619094972`）与联动 `Release Android Native Runtime`（`46618839166`）全绿；
    - `rabbitcontrol-macos` `v0.2.25`（`b0d9ba2`）：无 `.cargo/` 补丁锁定 `core v0.2.27` + `apple-media v0.2.24` 并同步 `docs/MACOS_CLIENT_CAPABILITIES.md`，本地 `fmt`/JS 安全门禁/`bash -n`/`clippy -D warnings` + **413 passed** + `4 doc-tests` 全绿，云端 `macOS CI`（`46619964040`）与 `macOS Release`（`46620067079`，`arm64` + `x86_64` 双架构签名 DMG + `SHA256SUMS.txt` 共 5 份产物）全绿正式发布（`isDraft=false`，已回填中文 Release Notes）。

- **2026-12-01 — Route C P2P 全栈落地（Tier 2b TCP 同时打开直连 + 强制 mTLS / 4 级网卡过滤与双轨 TUN 旁路 / 防风暴硬预算 / P2P 根因日志 / macOS 切网接线，本地未提交，分阶段独立对抗评审 `0 issues`）**：
  - **1) Scheme A `:21116` TLS `TcpProbe` 与信令协调（`rabbitcontrol-server` + `rabbitcontrol-core/crates/rc-client-core/src/signal_client`）**：复用现有 `:21116` TLS 信令监听端口承接轻量 `TcpProbe` 外网地址探测（不新增公网端口），并在信令协议侧独立隔离 `tcp_punch_offer` / `tcp_punch_coord` 有界队列（防污染主信令与 UDP 打洞通道）；`rabbitcontrol-server` 全量测试 **`142 passed`**。
  - **2) Tier 2b TCP Simultaneous Open、`RCPT` 单边仲裁与强制 ECC TLS 1.3 mTLS（`rabbitcontrol-core/crates/rc-client-core/src/tcp_p2p/` & `relay_transport/`）**：使用 `SO_REUSEADDR`/`SO_REUSEPORT` 复用 `TcpProbe` 源端口并发尝试 TCP 同时打开 + `TcpListener` 接收入站，经 48 字节 `RCPT` HMAC-SHA256 预握手并由 **Client 单边胜出仲裁**锁定唯一套接字，落选套接字立即释放；唯一胜出连接通过 `E2eeRelayTransport::from_direct_tcp_stream` 升级为强制 ECC TLS 1.3 双向 mTLS 传输，并为其隔离独立 `RelayShutdownHandle.cancel` 避免中断/取消句柄串扰或挂死，mTLS 证书校验失败严禁静默降级；纳入 `SwitchableTransport` 与 `RuntimePathMonitor` 支持 `Relay -> TCP P2P` 升迁、`TCP P2P -> UDP P2P` 慢周期升迁复探（`180s -> 360s -> 600s`）及弱网向 Relay 无损降级。
  - **3) 4 级 `net_iface` 网卡过滤、双轨 TUN 旁路与防风暴硬上限（`rabbitcontrol-core/crates/rc-client-core/src/{net_iface,p2p,tcp_p2p,switchable_transport}`）**：实现 4 级网卡分类过滤（筛除虚拟/容器/回环/杂项接口）与 VPN/TUN 劫持检测双轨旁路（Track A 默认路由 + Track B 经 macOS `ifconfig -v` 提取物理网卡并以 `IP_BOUND_IF` 绑定物理出口并发打洞）；引入 `PunchRateBudget` 硬上限（标准 UDP `<= 600 pkts` / `<= 48` 辅助 socket / `<= 180 pps`，轻量复探 `<= 30 pps` / `<= 80 pkts`，TCP 出向 `SYN <= 12`）与 `should_punch` 退避收敛；`rabbitcontrol-core` 全量 `nextest` **`1,240 passed, 0 failed, 2 skipped`**。
  - **4) P2P 根因结构化调试日志（`rabbitcontrol-core/crates/rc-client-core/src/debug_log.rs`）**：在既有默认关闭零热路径开销的异步日志通道上扩展 20 项 `P2pFailCause` 根因分类（含 `Ok` 及代理旁路、无候选、租约错配、自/对端 UDP 阻断、TUN 劫持嫌疑、黑洞、单向回包、鉴权错配、对端离线、QUIC 超时、mTLS 校验失败、TCP 探测/不支持/打洞超时/`RCPT` 失败及三类取消原因），与设置页「常规 → 调试日志输出」开关共用启停与 `debug-host.log` / `debug-client.log` 轮转落盘。
  - **5) macOS 端薄接线与文档同步（`rabbitcontrol-macos`）**：在 `crates/rc-ui/src/commands/network_reconnect.rs` 抽离 `handle_network_route_changed` 与 `notify_active_session_network_changed` 并在 `main.rs` 接入 `NetworkMonitorHandle`，网络/网卡/VPN 变更时自动调用 `SessionHandle::notify_network_changed()`（重置 `RuntimePathMonitor` 退避并触发切网快速直连复探）与 `SessionCommand::ProbeNow`；更新 `session-state.js`（`formatTransportBadge` / `isDirectTransport`）与 `session-hud.js` 干净呈现 `TCP P2P` 直连标签，补齐单测与 `stream_menus_ui.rs` DOM 断言并同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md`。临时 `[patch]` 联合验证 `fmt` / `clippy --workspace --all-targets -- -D warnings` / `nextest` **`414 passed, 0 failed, 26 skipped`** / JS 语法与零 `.innerHTML` 门禁全绿，清理 `.cargo/config.toml` 并还原 `Cargo.lock` 完毕。
  - **6) Stage 7 跨三仓整体只读对抗评审闭环**：复核三仓线协议一致、零媒体热路径改动、零 `unsafe`、零 `tokio` 污染及 `apple-media` / `android-media` 下游兼容；修复 2 项中危跨仓问题并补齐回归单测。
  - **7) §13 生产/测试严格分离与超大文件模块化拆分（复审 `0 issues`）**：外拆 `bridge_shared_tests.rs` / `platform_tests.rs` / `lib_tests.rs` 与 `debug_log_tests.rs` 线程局部覆写、`p2p/tests/mod.rs` 包装函数；将 `tcp_p2p/punch.rs` 拆为 `types.rs`/`handshake.rs`/`punch.rs`（均 `< 730` 行），将 `p2p/punch.rs` 拆为 `socket.rs`/`punch_loop.rs`/`punch.rs`（均 `< 570` 行）；三仓修改/新建生产文件零内联测试、全部合规。
  - **8) 五大并发安全维度（锁竞争/死锁/风暴/阻塞/乱序）深度对抗复盘与 17 项隐患全闭环（二次复审 `VERDICT: PASS (0 issues)`）**：
    - **服务端（`rabbitcontrol-server`）**：① `SignalMsg::Error` 增加可选 `session_id` 避免 TCP 打洞错误误杀并发信令；② `TcpPunch*` 增加可选 `nonce` 隔离 Track A/B 在途坐标；③ `PendingTcpPunch.initiator_conn_id` + Dekker 后置复核 + `EnqueueError::Closed` 刷新分支回滚彻底消除 `kick_device`/`activate_peer` TOCTOU 竞态；④ 引入 O(1) `by_peer` 索引与惰性 TTL/FIFO 淘汰的 `PendingTcpPunchStore` 消除全局 `Mutex` 上 O(N) 扫描（`146 passed`）。
    - **核心（`rabbitcontrol-core`）**：① `signal_client` 接入 `Error.session_id`、`nonce` 匹配、`signal_conn_gen` 断线即唤醒与双栈缓存免阻塞 DNS + `stop_flag` 透传；② `p2p` 封堵多辅助口交替绕过 `AckRateLimiter`、为 v1 补齐限速、限制单次 RX 抽包上限 `128`、反应式 ACK 施加每秒 PPS 硬顶、Wave 2 先占辅助槽位后清 Wave 1；③ `relay_first.rs` 为 `relay_cancel` / `bg_p2p_cancel` 加 RAII 退出取消守卫；④ `switchable_transport` 新增后台异步回收线程 `reaper.rs` 杜绝 120fps 媒体线程同步 drop 阻塞 250ms–5s，`CapState::Pending` 排队等待不误杀 Relay-first 升级（且为 `Role::Host` 设 `CAP_PROBE_WINDOW + 1s` 超时转 `Legacy` 异步回收），`Degrade` 镜像 `SwitchPrepare` 到 `candidate` 解决 100% 黑洞降级超时，`RuntimePathMonitor` 增加 5 分钟 3 次切网复位滑窗；⑤ `host_bridge` 为 `P2pReprobeOffer`/`UseInitialRelay`/`RelayAllocReady` 加原子并发门控与 5s 冷却、移除后台拨号线程误清 `disconnect_flag` 写操作、修复 `Relay <-> TcpP2p` 热切后 `RelayBitrateController` 码率锁死（`1,250 passed / 2 skipped`）。
    - **macOS（`rabbitcontrol-macos`）**：在共享库 `rc_ui::network_monitor` 落地 `NETWORK_RECONNECT_COOLDOWN`（3s）与 `should_trigger_network_reconnect`，同步保护前台 GUI（`commands/network_reconnect.rs`）与系统后台服务（`bin/rc-host-agent/main.rs`）：`online -> offline` 仅发 `ProbeNow` + 清 LAN 绝不触发信令重连或耗尽自动重连配额，`online -> online` 3s 内合并去抖，`offline -> online` 真实恢复即时放行（`415 passed / 26 skipped`）。
  - **9) 五仓无补丁正式发版记录（2026-12-02，按用户指令本轮未提下游 Issue）**：
    - `rabbitcontrol-server v0.1.13`（`1d94dbb`）：`Server CI` `46768897675`（4/4）与 `Docker Release` `46769785752`（amd64/arm64 多架构镜像 + GitHub Release）全绿，已回填中文 Release Notes；
    - `rabbitcontrol-core v0.2.28`（`b93bcdf`）：`Core CI` `46768934815`（7/7）、`Core Release Orchestrator` `46769324652`、`Finalize Core Release` `46769909437` & `46771515350` 全绿，`isDraft: false`、9 项跨平台产物齐全，已回填中文 Release Notes；
    - `rabbitcontrol-apple-media v0.2.25`（`b181312`）：无补丁锁 `core v0.2.28`，`61 unit + 1 doc-test passed`，`Release xcframework` `46769619303` 与核心联动 `46769370386` 全绿，已回填中文 Release Notes；
    - `rabbitcontrol-android-media 0.2.28`（`c19b3a8`）：无补丁锁 `core v0.2.28`，`34 passed`，`CI` `46769658425` 与核心联动 `46769369024` 全绿；
    - `rabbitcontrol-macos v0.2.26`（`47019ad`）：无补丁锁 `core v0.2.28` + `apple-media v0.2.25`，`415 passed / 26 skipped + 4 doc-tests`，`macOS CI` `46770431140` 与 `macOS Release` `46770538945`（arm64 + x86_64 双架构签名 DMG + `SHA256SUMS.txt`）全绿，已回填中文 Release Notes。

- **2026-12-02 — Wi-Fi 巨型 IDR 连续尾丢 0fps 风暴根治 + 方案 B 光标 `scale_pct` Retina 无损渲染 & 四仓无补丁正式发版（`core v0.2.29` / `apple-media v0.2.26` / `android-media 0.2.29` / `macos v0.2.27`）**：
  - **1) 实机日志双端归因与 100% 复现（`rabbitcontrol-core/crates/rc-session/tests/repro_wifi_idr_storm.rs`）**：分析 2026-12-02 Mac mini 双端 1s 日志（`v0.2.26`，`01:27:36–54Z` 与 `01:37:12–23Z`），实证稳态 P 帧在 `0.5–2.3%` 随机丢包下靠 FEC 稳守 `116–120fps / broken_ms=0`，但每张 `295–330 KB` 巨型 IDR 叠加 25% FEC（`380–429 KB`）在 `MIN_PACING_RATE_BPS=36M` 下灌爆 Wi-Fi AP FIFO 引发连续多包尾丢 → 相邻 `block=4` XOR FEC 无法恢复 ≥2 连续丢包 → `FrameAssembler::protect_oldest_idr` 借尾部续包死守已死 IDR 并在第 0 包连杀后续 P 帧（`ev_cap=16..23 / late_ev=130..184 / broken_ms=346..1000ms`）；在 `rtt=456ms`（`pace=6.08M`）下两张 421KB IDR 于 512 KiB Pacer 相撞导致 `pacer_df=3(341 pkts) / q_bp=2095 / hud_fps=0`。编写 `REPRO-1`（离线确定性）与 `REPRO-2`（真 `QuicTransport` + 34M/64KiB UDP AP FIFO 代理）在改代码前 100% 复现该风暴。
  - **2) 核心四件套修复（`rabbitcontrol-core`）**：
    - `crates/rc-net/src/fec_adapter.rs`：升级 `FecSender` / `FecReceiver` 为跨步交织 XOR FEC（大 IDR `>=64` 包启用 `stride=8` 零额外带宽抗连续 8 包尾丢，大 IDR 冗余梯度收敛为 `<1%:10 / 1–3%:8 / >=3%:6`；`encode_done_ts` 透传 `stride` 且 `0->1` 向后兼容，超级块强制每组 `>=4` 保旧端零误恢复；按 `block_size` 推导跨步避免 `<1%` P 帧开销膨胀）。
    - `crates/rc-net/src/reassemble.rs`：`PartialFrame` 新增 `contiguous_prefix` / `highest_idx_seen` / `prefix_stalled_since_us` 与 `is_idr_unrecoverable`（`IDR_PREFIX_STALL_GRACE_US = 80ms`，`IDR_MAX_PROTECT_US = 320ms`），彻底阻断已死 IDR 借尾部续包无限续命连杀新 P 帧，同时保证 12–16 Mbps 降速档健康 IDR 完整排空。
    - `crates/rc-net/src/{pacer/mod.rs, lib.rs, quic/mod.rs}` & `crates/rc-client-core/`：新增 `Pacer::queued_idr_bytes()`、`Transport::tx_queued_idr_bytes()` 与 `TransportTxDiag::pacer_queued_idr_bytes` 并透传全部 8 个生产 `Transport` 包装层。
    - `crates/rc-session/src/host_session/{stream_reconfig.rs, mod.rs, control.rs, handshake.rs, lifecycle.rs}`：落地 `compute_pacing_rate_bps_for_loss`（`<0.5%` 维持 `1.5×/36M` 零回退，`0.5–2%: 1.25×/24M`，`2–4%: 1.05×/16M`，`>=4%: 0.85×/12M`），编码前 12ms 背压下限随低速下探至 `16 KiB`；在途 IDR `>24 KiB` 时门控 P 帧，在途 IDR 排空期内（`350ms` 上限）延迟重复 `IdrRequest` 防双巨型 IDR 碰撞，并在断连/重连/热切/暂停/恢复时完整重置状态。
  - **3) 方案 B 光标逻辑缩放元数据 `scale_pct` 与 macOS Retina 无损渲染（`rabbitcontrol-core` + `rabbitcontrol-macos`）**：
    - 实证 macOS `Terminal.app` 光标为 `IBeamMRCursor_18x36.tiff`（`NSImage.size = 9×18 pt`，2× `CGImage = 18×36 px`），被旧前端 `w > 36 || h > 36` 启发式漏判导致放大 2 倍。
    - `core` 在 `HostCursorSnapshot`、`DisplayControlMsg::CursorShapeUpdate`（`#[serde(default, skip_serializing_if = "is_zero_u16")]`）、`HostBridge`（含 `last_cursor_scale_pct` 去重）、`SessionUpdate::CursorShapeState` 与 `SessionBridge` 全链透传 `scale_pct: u16`。
    - `macos` 在 `rc-capture-macos/src/ffi/cursor_probe.rs` 新增 `compute_cursor_target_dims_and_scale`（`kCGInterpolationHigh` 将 Retina/5×/10× Rep 归一化为精确 `2×` `scale_pct=200` 或 `1×` `scale_pct=100`，纳入 FNV-1a `shape_id`）；`rc-ui/ui/assets/js/session-input.js` 对精确 `2×` 且 `<=128px` 光标渲染 `-webkit-image-set(url(1x) 1x, url(2x) 2x) hx hy, url(1x) hx hy, auto`，并保留旧被控端 `scale_pct == 0` 启发式回退；同步更新 `rabbitcontrol-macos/docs/MACOS_CLIENT_CAPABILITIES.md`。
  - **4) 双仓独立只读对抗评审闭环（`5 P1 + 5 P2` 全部修复并补单测）**：
    - `core` 评审揪出并修复 4 项 P1 + 2 项 P2：重连/热切/恢复时 `last_applied_pacing_bps` 与延迟 IDR 状态未重置、慢速 12–24M 健康 IDR 触发旧 `120ms/30ms` 误杀、`partition_fec_superblocks` 用 `min_interleave_group` 致 `<1%` P 帧开销膨胀至 20–25%、`<24M` 降速时 `48 KiB` 背压底限过高，以及 `idr_requests_forwarded_total` 漏计数与 `checked_mul` / `scale_pct` 缓存防御。
    - `macos` 评审直接用本机 `WKWebView` 实测揪出 1 项 P1 + 3 项 P2：WKWebView 将 `-webkit-image-set(...)` 回读规范化为 `image-set(...)` 导致 `dom.stage.style.cursor === stageCursor` 恒为 `false` 进而禁用双 rAF 刷新（引入 `(lastAppliedStageCursorRaw, lastAppliedStageCursorReadback)` 配对检测彻底修复）、`preloadingCursorKeys` 跨 epoch / 双图失败竞态、`compute_cursor_target_dims_and_scale` `img_*_pt` 上限缺失，以及补齐 mocked-`Image` 双图 Retina 与 CSSOM 回读自动化测试。
  - **5) 四仓无补丁正式发版记录（2026-12-02）**：
    - `rabbitcontrol-core v0.2.29`（`712cc13`）：`Core CI` `46794726454`（7/7）、`Core Release` `467950...`、`Finalize Core Release` `467959...` 全绿正式发布（`isDraft=false`，9 份跨平台产物齐全，已回填中文 Release Notes）；
    - `rabbitcontrol-apple-media v0.2.26`（`00ed314`）：无补丁锁 `core v0.2.29`，`Release xcframework` `467953...` 与联动构建 `467951...` 全绿正式发布（`isDraft=false`，2 份产物齐全，已回填中文 Release Notes）；
    - `rabbitcontrol-android-media 0.2.29`（`df434cc`）：无补丁锁 `core v0.2.29`，`CI` `467953...` 与联动 `Release` `467951...` 全绿；
    - `rabbitcontrol-macos v0.2.27`（`31cc413`）：无 `.cargo/` 补丁锁 `core v0.2.29` + `apple-media v0.2.26`，`macOS CI` `46796080945` 与 `macOS Release` `46796187684`（`arm64` + `x86_64` 双架构签名 DMG + `SHA256SUMS.txt`）全绿正式发布（`isDraft=false`，已回填中文 Release Notes）。

- **2026-12-02 — 手机热点（`ApdmRandom` 多段 CGNAT）+ Fake-IP TUN（`198.18.0.0/15`）P2P 直连失败双端取证、核心仓根治、三轮五大并发维度终审 & 四仓无补丁正式发版（`core v0.2.30` / `apple-media v0.2.27` / `android-media 0.2.30` / `macos v0.2.28`，按指令未发下游 Issue）**：
  - **1) 双端日志与 4-STUN 100% 根因实证**：拉取本机被控端 `debug-host.log` 与 Mac mini 控制端（via `termark`）`debug-client.log`/`server.json`，并在被控端单 UDP 口对 4 台国内 STUN 实测（全映射 `117.14.138.62:3073`），确认被控端虽处 4 层 NAT + ISP CGNAT（`192.168.50.254 → 172.16.1.1 → 192.168.31.1 → 100.117.0.1`，故 UPnP/PCP/NAT-PMP 返回非公网 IP）但为稳定 EIM（Port-Restricted Cone）；控制端切手机热点（`223.160.134.187`）为多段随机分配 `ApdmRandom`。钉死 4 组代码缺陷：① 开 TUN（`utun11`, `198.18.0.1`）时 `server_host` 被 Fake-IP DNS 解析成 `198.18.x.x`，Track B 绑定物理口 `en1` 发往 `198.18.x.x` 100% 黑洞（`want=0` / `TcpProbe 超时`），且 Track A 抢光全部 48 个辅助口令 Track B `aux=0`；TCP P2P 优先 Track A 撞 TUN 0ms 假 SYN-ACK 导致 `rcpt_bad=5`；② UDP 生日打洞中不可达目标（手机侧不可达 IPv6）未剪枝且白烧总包预算（`tx=384 + err_unreach=210 = 594` 于 3.8s `capped=1`）、Phase 2 `scan_budget = 6 - 5 = 1` 令被控端仅扫约 99 端口（生日碰撞率 ~3.4%）、Wave 2 直接 `clear()` Wave 1 辅助口且将跨网段私网地址塞入辅助口；③ TCP P2P 不可达白烧 `syn_sent`，且 Wave 1/2 重拨同目标触发 `EADDRINUSE` 后错误回退至随机本地端口 `0` 破坏同时打开；④ `light_reprobe`（30 pps）下主口每 30ms 保活（33.3 pps）会饿死辅助口。
  - **2) 核心仓修复落地（零 `unsafe`、零服务端协议变更、零媒体热路径改动）**：
    - **Fake-IP TUN 物理网卡 DNS 旁路与双轨公平配额**：新增 `crates/rc-client-core/src/net_iface/dns_bypass.rs`（纯 Rust RFC 1035 DNS `A` 编解码 + `apply_outbound_interface` 绑定物理网卡查询 + 60s 有界 TTL 缓存 + 过滤 `198.18.0.0/15` + 严格 fail-closed）；`net_iface/mod.rs` 新增 `physical_bypass_candidates` 返回全部可用物理网卡；`signal_client/handle.rs` 将 UDP/TCP 物理口外网探测接入 `resolve_non_fake_target_for_interface`；`session_bridge/routing.rs` 在 `ProxyFakeTun` 下将 Track A 辅助口封顶为 `max_aux / 4`、Track B 遍历物理候选且全探测失败即刻中止不空跑 8s，TCP P2P 在 `ProxyFakeTun` 下优先尝试 Track B 再回退 Track A。
    - **UDP 非对称生日打洞强化**：`p2p/types.rs` 新增 `MAX_AUX_SOCKETS_BIRTHDAY_CAP = 128`、`P2pCandidates.max_aux_override` 并上调单拍发送配额 `6 → 8`；`p2p/budget.rs` 保留 `standard()`（`600 / 48 / 180`）不变，新增 `birthday_asymmetric()`（`1,600 pkts / 128 aux / 220 pps`）、`for_nat_pair()` 与 `refund_failed_packet()` 及 `ENETDOWN`/`EHOSTDOWN` 识别；`p2p/socket.rs` 拆分 `SendPacketOutcome` 对硬不可达内核错退款；`p2p/punch_loop.rs` 实现硬不可达即时/2 次剪枝、Phase 2 扫描/辅助口激活时主口每 4 拍（`120ms`）节流保活并释放全额 `scan_budget`、跨网段私网过滤、Wave 2 扩展保留 Wave 1 辅助口（`extend`）与 `TwoWaveConeScan` Wave 2 续扫全 1,024 端口。
    - **TCP P2P 精准剪枝与同四元组去重**：`tcp_p2p/{types.rs, handshake.rs, punch.rs}` 新增 `OutboundAttempt::Unreachable`（不消耗 `syn_sent`）与 `PendingDial::target()`，移除同四元组 `EADDRINUSE` 回退随机源口 `0` 的误逻辑，Wave 0/1/2 跳过已剪枝或仍在途的目标。
  - **3) 三轮五大并发安全维度（锁竞争/死锁/风暴/阻塞/乱序）深度对抗评审闭环（终审 `VERDICT: PASS (0 P0 / 0 P1 / 0 P2)`）**：
    - **Round 1（3 P0 + 12 P1 + 9 P2 全修）**：① `p2p/socket.rs` 根治 `send_paced_scan_batch` 遇 `EHOSTUNREACH` 退款不计数引发单拍 1,024 次 syscall / 68k/s 互斥锁风暴（引入 L3 `UnreachableTracker` + 硬上限 `attempts < max_batch`）；② `p2p/budget.rs` 引入 `PacketLease { sec_window_epoch, burst_cap }` 杜绝跨 1s 窗口错退与令牌突破 `burst_cap`，新增 `shared_elapsed_since_start` 消除双轨 Phase 1 饿死、`release_aux_sockets` 防止槽位泄漏及按 OS `#[cfg]` 精确隔离 errno；③ `p2p/punch_loop.rs` & `punch.rs` 提前已确认辅口周期 Ack 优先级、重采样 `send_now`、限制 `drain_aux_sockets_rx` 3ms 切片与 `cancel`/`deadline`、支持 `aux_override_active` + `AtomicBoolResetGuard` 在 Track B 早退时自动释放全部辅口；④ `session_bridge/routing.rs` & `signal_client/{handle,shared_state}.rs` 限制物理候选上限 `MAX_PHYSICAL_BYPASS_CANDIDATES = 3`、TCP P2P 改为两阶段零 Offer 探活选首可达口 + 共享 `overall_deadline`（`<= 9s`）、`tcp_punch_offer_history` 严禁多轮重试消费无 nonce coord、消除 `device_id -> status` 嵌套锁与超时二次叠加、修复双栈 IPv6 短路与纯 IPv6 错落 Fake-IPv4；⑤ `tcp_p2p/{handshake,punch}.rs` 增加 `client_select_lock -> winner` 串行化写 48B 防写失败误杀并发健康流，并按 `dead_ips` 剪枝；
    - **Round 2（4 P1 + 2 P2 全修）→ Round 3 终审 `VERDICT: PASS (0 P0 / 0 P1 / 0 P2)`**：① `p2p/punch_loop.rs` 为 `'aux_loop` 补齐二维游标 `(aux_cursor, aux_dest_cursor)` 彻底消除 `light_reprobe` 多目标低速活锁，引入 `try_expand_aux_gated` + `last_aux_attempt_key` + `aux_spawn_failed` 消除 5ms 周期锁竞争与 `EMFILE` 重试风暴，并统一 `init_punch_loop_state` `initial_aux_spawned = !spawned.is_empty()`；② `net_iface/dns_bypass.rs` 升级 `DnsBypassCacheState { clear_epoch, entries }` 彻底封堵切网清空后在途旧查询 ABA 复活毒化，且仅在 `wave2_sent`（完整双波探测）超时后写 5s 负缓存；③ `session_bridge/routing.rs` 为 UDP/TCP 多物理网卡探活改用公平时间切片（3 网卡均分 `500ms/600ms`），杜绝死网卡饿死健康网卡。
  - **4) 验证与四仓无补丁正式发版记录（2026-12-02，未提下游 Issue）**：
    - 外拆 `crates/rc-client-core/src/session_bridge/tcp_routing.rs`（371 行）使 `routing.rs` 回落至 1,213 行严格满足 §13 单文件红线；外部测试文件新增 6 项回归单测。
    - `rabbitcontrol-core v0.2.30`（`f606f2b`）：本地 `fmt`/`clippy -D warnings`/`1,260 passed, 2 skipped`/`doc-tests` 全绿；云端 `Core CI` `46810449138`（7/7）、`Core Release Orchestrator` `46810739329`、`Finalize Core Release` `46811204048` & `46811531897` 全绿正式发布（`isDraft=false`, `publishedAt=2026-12-02T04:40:37Z`, 9 份跨平台产物齐全，已回填中文 Release Notes）；
    - `rabbitcontrol-apple-media v0.2.27`（`c6a48eb`）：无补丁锁 `core v0.2.30`，本地 `61 unit + 1 doc-test passed`，云端联动 `Release xcframework` `46810772481` 与 tag `46810995003` 全绿正式发布（`isDraft=false`, 2 份产物齐全，已回填中文 Release Notes）；
    - `rabbitcontrol-android-media 0.2.30`（`e879327`）：无补丁锁 `core v0.2.30`（仅留 16 KB ELF 链接标志），本地 `34 passed`，云端联动 `Release Android Native Runtime` `46810775797` 与 `CI` `46811011114` 全绿；
    - `rabbitcontrol-macos v0.2.28`（`ba9c6e1`）：无 `.cargo/` 补丁锁 `core v0.2.30` + `apple-media v0.2.27` 并同步 `docs/MACOS_CLIENT_CAPABILITIES.md`，本地 `fmt`/JS/零 `.innerHTML`/`bash -n`/`clippy -D warnings` + `415 passed / 26 skipped + 4 doc-tests` 全绿；云端 `macOS CI` `46811711195` 与 `macOS Release` `46811716009`（`arm64` + `x86_64` 双架构签名 DMG + `SHA256SUMS.txt`）全绿正式发布并回填中文 Release Notes。

- **2026-12-02 — `v0.2.28` 蜂窝实机打洞失败复盘、4 项算法/调度根治、两轮并发安全终审与四仓无补丁正式发版（`core v0.2.31` / `apple-media v0.2.28` / `android-media 0.2.31` / `macos v0.2.29`，未提下游 Issue）**：
  - **1) 实机日志与双端网络实测**：复盘 `04:52:40Z–04:53:35Z` 三次试连（`ad6887e0` / `757fe6a7` / `34fdbb39`）证实 `v0.2.28` 的 Fake-IP TUN 48ms Track B 旁路、TCP 物理网卡优先（`rcpt_bad=0`）与 Host L3 剪枝（`err_unreach 210→4`）全部生效；实测被控端 4 层 NAT 为真 EIM 锥形且抗 1024 喷洒，Mac mini 蜂窝热点（`/tmp/rc_cell_probe.py`）为单公网 IP `223.160.134.187`、`128/128` 并发辅口全通、呈 6 段长 `4–31` 间距 `~372` 的 PBA 连续块且单轮约 15% UDP 丢包。
  - **2) 4 项根因修复（`rabbitcontrol-core` 11 文件）**：
    - `crates/rc-client-core/src/nat.rs` & `src/p2p/strategy.rs`：发现原 `RANDOM_PORT_WEYL_STEP = 39_877` 存在 `39877×55≡28 (mod 64512)` 共振聚团，导致 `Weyl-1024` 最大空洞高达 `145`（Wave 1 为 `173`），对实测 128 蜂窝口仅 `75.90%` 命中且在日志 `base=15006` 上直接 0 命中；替换为位反转 Van der Corput 均匀分层网格（`512/1024/2048` 精确最大空洞 `126/63/32`，2,000 相位遍历 128 蜂窝口 100.00% 命中且每轮至少 2–5 口同时碰撞），新增 `predict_symmetric_ports_in_range_seeded` 并在 `strategy.rs` 按 `SHA256(session_id || punch_secret)` 旋转相位避免重连踩同一盲区。
    - `crates/rc-client-core/src/p2p/{types.rs, budget.rs, punch_loop.rs}`：`CONE_SCAN_BUDGET_PER_WAVE` 升至 `1_024`（双波次 2,048 口），`MAX_PREDICTED_PORTS_PER_TICK`/`MAX_AUX_PROBES_PER_TICK` 升至 `12`，`birthday_asymmetric` 调优至 `240/320 pps`、`64→128 aux`、`2,400 pkts`（`standard()` 保持不变）；`TwoWaveConeScan` 在 Phase 1（`0..350ms`）门控不空烧扫描包，Wave 2 切波时无缝续扫 `w1[split..] -> w2 -> w1[..split]`（`HashSet` O(N) 去重）确保全部 2,048 口在对端 128 辅口全开期完整覆盖。
    - `crates/rc-client-core/src/session_bridge/routing.rs` & `src/p2p/punch_loop.rs`：Fake-IP TUN 场景 Track A 辅口上限收紧至 `max_aux / 8`（16/128）并在 `send_probe_tick` 内做本轨 `1/4` 节拍 + 单拍最多 2 辅口软限流（严禁传入降速 `phase_max_pps` 污染共享 `SharedPunchRateBudget` 令牌桶/burst_cap），把 `>90%` 发包预算让给物理直出 Track B；一旦 `track_b_alive` 翻 `false` 或 Track A 收到合法包立即恢复 100% 满速。
    - `crates/rc-client-core/src/host_bridge/{queues.rs, transport_worker.rs}`：新增 `BoundedRelayIncomingQueue::has_pending_newer_for_peer_or_takeover`，`race_incoming_hello` 在未握手成功前检测到同对端更新 `session_id` 或同账号接管即刻取消上一轮残留 14s UDP 打洞，退出前有界 `150ms` 等待旧 `p2p_rx_slot` 释放 `LocalUdpPortLease` 与 `LocalUdpPortHoldGuard` 防止新会话抢绑退化 `lease=0`。
  - **3) 独立只读并发安全对抗评审（两轮收敛至 `VERDICT: PASS (0 P0 / 0 P1 / 0 P2)`）与本地验证**：
    - Round 1 揪出 1 P1 + 1 P2 并当场修复：① `P1-1`（`transport_worker.rs` `HandshakeTransportOutcome::Failed` `!can_fallback_relay` 与 `BuildError` 早退分支绕过 `cancel_and_drain_p2p` 且漏设 `session_cancel`/`relay_cancel` → 改为统一 `session_cancel.store(true, Release); break;` 收口至统一尾声，确保 5 取消标志全置位且有界 `150ms` 排空 `p2p_rx_slot` 归还 `LocalUdpPortLease`）；② `P2-1`（`punch_loop.rs` Fake-IP TUN 节流态下 Cone 侧 `scan_budget` 仍发 `12` 包/拍 → 对称封顶 `MAX_THROTTLED_PROBES_PER_TICK = 2` 并补回归断言 `1 base + 2 scan = 3 pkts`）；
    - Round 2 复审 5 维度（锁竞争 / 死锁 / 风暴 / 阻塞 / 乱序）全部 **PASS**（`0 P0 / 0 P1 / 0 P2`）；
    - 将 `nat.rs` 内联测试整体外拆至 `nat_tests.rs`（`nat.rs` 回落至 686 行满足 §13 红线）。
  - **4) 四仓无补丁正式发版记录（2026-12-02，按要求未提下游 Issue）**：
    - `rabbitcontrol-core v0.2.31`（`4192b05`）：本地 `fmt`/`clippy -D warnings`/`1,264 passed, 2 skipped`/`doc-tests` 全绿；云端 `Core CI` `46820046795`（7/7）、`Core Release Orchestrator` `46820366196`、`Finalize Core Release` `46820806349` & `46821239010` 全绿正式发布（`isDraft=false`, `publishedAt=2026-12-02T06:00:23Z`, 9 份跨平台产物齐全，已回填中文 Release Notes）；
    - `rabbitcontrol-apple-media v0.2.28`（`8a381ef`）：无补丁锁 `core v0.2.31`，本地 `61 unit + 1 doc-test passed`，云端联动 `Release xcframework` `46820401131` 与 tag `46820605312` 全绿正式发布（`isDraft=false`, `publishedAt=2026-12-02T06:02:01Z`, 2 份产物齐全，已回填中文 Release Notes）；
    - `rabbitcontrol-android-media 0.2.31`（`c9e11eb`）：无补丁锁 `core v0.2.31`（仅留 16 KB ELF 链接标志），本地 `34 passed`，云端联动 `Release Android Native Runtime` `46820404180` 与 `CI` `46820641979` 全绿；
    - `rabbitcontrol-macos v0.2.29`（`753aff4`）：无 `.cargo/` 补丁锁 `core v0.2.31` + `apple-media v0.2.28` 并同步 `docs/MACOS_CLIENT_CAPABILITIES.md`，本地 `fmt`/JS/零 `.innerHTML`/`bash -n`/`clippy -D warnings` + `415 passed / 26 skipped + 4 doc-tests` 全绿；云端 `macOS CI` `46821321260` 与 `macOS Release` `46821447623`（`arm64` + `x86_64` 双架构签名 DMG + `SHA256SUMS.txt`）全绿正式发布（`isDraft=false`, `publishedAt=2026-12-02T06:10:50Z`, 5 份产物齐全，已回填中文 Release Notes）。

- **2026-12-02 — `v0.2.29` 移动 5G 热点「先连挂 2 次后 4/4 秒通」真机抓包破案（`VDC-2048` 与 PBA 步长 `378` 精确谐波共振）+ `Kronecker-Phi` 与 5 项 P2P 根治 + 五维并发终审（`VERDICT: PASS (0 P0 / 0 P1 / 0 P2)`）+ 四仓正式发版（`core v0.2.32` / `apple-media v0.2.29` / `android-media 0.2.32` / `macos v0.2.30`，未提下游 Issue）**：
  - **1) 现场对比与抓包实证**：`v0.2.29` 实机 `06:13` 连续两次 `rx_req=0`，但三阶段控制变量探针（`60 pps` `0.46s`、`320 pps + 48B RCP2 + AF_INET6 + SO_REUSEPORT` `0.10s`、100% 复刻 `v0.2.29` 0 预扫同步起跑 `2.12s`）全部秒通；随后在 Host `en0` 开 `tcpdump`（`/tmp/rc_wire.pcap`）跑同进程 `rc-host-agent`（`pid 54521`, `59648 -> 117.14.138.62:4295`），`v0.2.29` `07:18–07:19Z` **4/4 连续直连成功**（`2.46s / ~1s / 0.29s / 1.99s`，`mTLS=1`，`RTT=58.8–65.8ms`），4 次命中端口精确为 **`45293 → 45671 → 46049 → 46427`（精确步长 `+378`）**。
  - **2) 根因定位**：`VDC-2048` 网格在 `1024..65535`（`span=64,512`）上的步距为 `64512/2048 = 31.5`（Wave 1 为 `63`），恰好满足 `378 / 31.5 = 12` 与 `378 / 63 = 6` 精确整数谐波共振，令移动 5G 6 个 PBA 块全部锁死在同一 `mod 31.5` 相位（块宽 12/16/20 时单次命中率跌至 `40.0% / 51.4% / 65.0%`，踩中则 4/4 秒通、错位则 6 块全空）。同时只读代码审计还抓出 4 处真实缺陷。
  - **3) 核心仓 5 项修复与两轮并发对抗评审闭环（`rabbitcontrol-core` 本地工作树）**：
    - `crates/rc-client-core/src/nat.rs` & `nat_tests.rs`：用 64 位无理数黄金分割 Kronecker 序列（`GOLDEN_RATIO_64 = 0x9E37_79B9_7F4A_7C15`）替换 `push_van_der_corput_ports`，打破任意整数步长共振（`stride=378` 6×16 PBA 命中率 `51.4% → 100.0%`，`N=2048` 最大间距 `48`）；并限制窄 `PortRangeHint` 最多占用 `max_ports / 4`（小预算 `1/2`）名额，避免 4 样本全落 `IanaDynamic`/`LinuxEphemeral` 时把 2,048 扫描名额 100% 锁死在半区；
    - `crates/rc-client-core/src/signal_client/udp_probe.rs`：`probe_aux_pair_burst`（`m3/m4`）与 `probe_udp_external_addr_on_interface_inner`（Track B 物理网卡探测）改用匿名 `000000000`（echo-only RCSP v1），禁止一次性临时口覆盖服务端 `EphemeralStore` 主端口；
    - `crates/rc-client-core/src/p2p/punch.rs`：先执行 `prepare_punch_socket_and_targets_inner` 绑定 `local_udp_port`，再执行 `wait_start_after_delay(start_after_ms)`，消灭释放探测口与重绑打洞口之间的 `15–500ms` 端口空窗期及内核 `ICMP Port Unreachable`；
    - `crates/rc-client-core/src/signal_client/port_hold.rs` & `udp_probe.rs`：`SlotPortHold::drop` 重绑探测口后补发 `RCSP` 刷新；Round 1 并发评审揪出 2 P1 + 1 P2（`try_clone()` 游离 FD 带出锁外与并发 `acquire_port_hold` 竞争、`socket_is_ipv6` 重绑变族未更新、刷新 `nonce` 未入 `recent_nonces` 导致回包被丢弃）→ 全部修复：强制 `sock.set_nonblocking(true).ok()?`、将 `socket_is_ipv6` 与 `recent_nonces` 迁入 `UdpProbeSlotState` 并在锁内直接非阻塞发包与原子更新；Round 2 复审 **`VERDICT: PASS (0 P0 / 0 P1 / 0 P2)`**；
    - `crates/rc-client-core/src/p2p/{socket.rs, strategy.rs}`：`UDP_START` 日志补全 `v6`、`peer_range`、`targets_sample`（最多 4 项）与 `scan_cnt`（`!is_debug_log_enabled()` 零分配）。
  - **4) 五维零信任加固与终审（锁竞争 / 死锁 / 风暴 / 阻塞 / 乱序）**：
    - 在零信任复查中主动揪出并彻底消除 3 项潜伏隐患：① `udp_probe.rs` 移除 `run_initial_probe_round` 与 `verify_external_mapping_reachability` 的 `try_clone()` 游离 FD（改为每次非阻塞 `send_to`/`recv_from` 微秒级持 `slot.state` 锁、绝不跨 `sleep`），确保 `acquire_local_udp_port_for_p2p` 同步清零全部内核 FD 且新增 `SlotProbeOutcome::Aborted` 杜绝被抢占时将 `nat_profile` 误写为 `UdpBlocked`；② 为 `send_lightweight_refresh`、`probe_once_on_slot`、`probe_aux_pair_burst` 与 `verify_external_mapping_reachability` 补齐 `MAX_UDP_PROBE_DRAIN_PER_STEP = 64` 单拍排空上限及每次循环 `deadline` 检查，并将 `send_lightweight_refresh` 的 `update_nat_profile_observed` 移至释放 `slot.state` 之后（消除 `slot.state -> nat_profile` 嵌套锁边），同时支持 `guard.sock == None`（异步 QUIC 关闭竞态）自动自愈重绑；③ `punch.rs` 按先声明 `port_lease` 后声明 `socket` 的顺序绑定局部变量，利用 Rust 逆序 Drop 保证取消/超时/错误/unwind 全路径严格先关 FD 再还 `LOCAL_UDP_PORT_LEASES` 租约。
    - 独立只读对抗评审（`ee55a728-b2de-45d8-a408-0afa9b2ac674`）覆核全量 10 文件 diff + 调用方 + `rc-server` 匿名限流，给出 **`VERDICT: PASS (0 P0 / 0 P1 / 0 P2)`**。
  - **5) 四仓本地验证与正式发版（全部零补丁，未提下游 Issue）**：
    - `rabbitcontrol-core v0.2.32`（`16186c2`）：本地 `fmt` + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings` + `1,269 passed, 2 skipped` + `doc-tests` 全绿；云端 `Core CI` `46838925372`、`Core Release Orchestrator` `46839882998`、`Finalize Core Release` `46840476916` / `46841045653` 全绿正式发布（`isDraft=false`, `publishedAt=2026-12-02T08:25:11Z`, 9 份跨平台产物齐全，已回填中文 Release Notes）；
    - `rabbitcontrol-apple-media v0.2.29`（`e6e81c5`）：无补丁锁 `core v0.2.32`，本地 `fmt`/`clippy`/`nextest`/`doc-tests` 全绿，云端联动 `Release xcframework` `46839917967` 与 tag 发版 `46840211064` 全绿，已回填中文 Release Notes；
    - `rabbitcontrol-android-media 0.2.32`（`f4d1f49`）：无补丁锁 `core v0.2.32`（仅留 16 KB ELF 链接标志），本地 `fmt`/`bash -n`/`clippy`/`nextest --locked`/`doc-tests` 全绿，云端联动 `Release Android Native Runtime` `46839921255` 与 `CI` `46840232032` 全绿；
    - `rabbitcontrol-macos v0.2.30`（`1796099`）：无 `.cargo/` 补丁锁 `core v0.2.32` + `apple-media v0.2.29` 并同步 `docs/MACOS_CLIENT_CAPABILITIES.md`，本地 `fmt`/JS/零 `.innerHTML`/`bash -n`/`clippy -D warnings` + `nextest` + `4 doc-tests` 全绿；云端 `macOS CI` `46841045166` 与 `macOS Release` `46841226880`（`arm64` + `x86_64` 双架构签名 DMG + `SHA256SUMS.txt`）全绿正式发布（`isDraft=false`, `publishedAt=2026-12-02T08:34:50Z`, 5 份产物齐全，已回填中文 Release Notes）。

- **2026-12-02 — `v0.2.30` 概率性 P2P 失败实证破案（Host 4 层 NAT `nf_conntrack` 先入站投毒）与抗投毒错峰多波次 + Wave 4 零 TOCTOU 原位换新修复（`rabbitcontrol-core` 本地已闭环，待发版）**：
  - **1) 问题现象与多维度排障**：`macos v0.2.30` 上线后，中国移动 5G 热点（`223.160.134.187`，`apdm_random`）↔ 本地 4 层 NAT（`117.14.138.62`，`cone_unverified`）呈概率性成败：冷启动连败多轮，但紧接失败后 10s 内重连却 5/5 秒通（`146–687ms`），且所有成功日志 `Client rx_req=0, rx_ack>=1`。先后排除了 Host NAT 2,048 洞口淘汰（0 淘汰）、Host 入站限流（64 口 @ 320 pps 0 丢包）、Host 外网口漂移（`4064` 稳定）、移动 5G 128 辅口封杀（`beijing3:21119` 抓包 256/256 全通，6 段连续 PBA 块，Kronecker-Phi 200/200 命中）及 320 pps 限速假说（4 组速率 A/B 中 `60/120 pps` 败而 `180/320 pps` 均在 Wave 2 首包 `2.65s / 2.31s` 命中 Host 早期已开的 `idx=27 / idx=337` 端口）。
  - **2) 5 vs 5 决定性根因铁证**：在 `beijing3 (82.157.235.85)` 与本机 Host（`117.14.138.62`）间执行同端口逆序对照——A 组（Host 先发、远端后发，`56000..56004`）**5/5（15/15 包）全通**；B 组（远端先发 1 个未开洞包，2s 后 Host 再发 3 包、`beijing3` 再发重试，`56010..56014`）**0/5（0/15 包）全黑洞**，且 `beijing3` `tcpdump` 抓到 `117.14.138.62` 回发 `ICMP host unreachable`。证实 Host 某层 Linux `nf_conntrack` 为未开洞入站包创建约 30s `UNREPLIED` 拦截状态项，占用回复五元组导致后续 Host 扫描到该端口时发生 NAT 端口碰撞被强行改写源端口。由此精准解释 `v0.2.30` 冷启动 `~40%–44%` 胜率：Wave 1（`0.35s` 64 口）在 Host 扫描 0 端口时全部自我投毒，唯一碰撞窗口仅剩 Wave 2（`2.50s` +64 口）撞向 Host 彼时已开的 ~540 洞口（`1 - e^(-540×64/64512) ≈ 42%`）。
  - **3) 根治实现（`rabbitcontrol-core` 6 文件）**：
    - `crates/rc-client-core/src/p2p/{types.rs, budget.rs, strategy.rs, socket.rs, punch_loop.rs}`：
      - **Cone 侧提前预开洞**：`birthday_asymmetric` `phase2a_max_pps` 升至 `320`（峰值仍严格 `<= 320 pps`）；新增 `CONE_SCAN_PREOPEN_DELAY = 150ms` 与 `effective_phase_elapsed`（仅当 `max_total_pkts > max_phase1_pkts` 时于 `150ms` 切入 `p2a` 预开洞，严格保留 `phase1_only` 25 包冷却红线）；活跃扫描期基线保活拉宽至 `CONE_SCAN_BASE_KEEPALIVE_TICKS = 16`（480ms），省下 ~280 跨站私网包加速 2,048 洞口覆盖。
      - **Symmetric 侧抗投毒错峰多波次 + 终波原位换新**：长窗口（`>= 7s`，如 `P2P_ONLY_PUNCH_TIMEOUT = 8s` 与 `relay_first` 后台升级）改为 `16@0.35s → 40@2.50s → 72@4.50s → 6.50s` 调用 `rotate_birthday_aux_in_place` 零 TOCTOU 原位换新为 `128` 个全新未投毒辅口（仅申领差额槽位防兄弟轨抢占，先 `clear` 释旧 FD 再原地绑定新口保证并发 FD 与预算预留严格 `<= 128`，失败/取消精确退槽；`drain_aux_sockets_rx` `swap_remove` 同步归还 1 槽位；短超时 `< 5.5s` 保持原双波逻辑）；新增 `AuxPunchSocket.sent_probes` 实现“新波次 2 轮全速突发 + 前 3 波 `pre_wave4_keepalive` 按总包数 `<= 3 包/拍`（~100 pps）温和保活”，即便多目标（`dest_len = 4`）也为终波留足预算。
  - **4) 两轮独立只读对抗评审与全量验证**：
    - Round 1 揪出 2 项 P2（`P2-1` 多目标 `dest_len >= 4` 下 `pre_wave4_keepalive` 按 `3 * dest_len` 放大烧预算；`P2-2` `150..350ms` 仍受 `max_phase1_pkts = 25` 门控在多基线目标下无法真正预开洞）→ 当场全部修复并补齐多目标及 `150..350ms` 真实发包回归测试；
    - Round 2 复审（`ddc533ad-dbfc-4621-811c-36656c558371`）给出 **`VERDICT: PASS (0 P0 / 0 P1 / 0 P2)`**；
    - 本地 `fmt` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo nextest run --workspace`（**`1,275 passed, 2 skipped`**，含新增 4 项抗投毒/原位换新/预开洞单测与 2 项 `InterfaceDiscoverer`/中文 Windows 兜底单测）+ `cargo test --workspace --doc` 全绿。
  - **5) 响应 `core#10`：放开跨端 `register_interface_discoverer` 钩子 + Windows 兜底治本**：
    - `crates/rc-client-core/src/platform.rs` & `net_iface/mod.rs`：新增 `RawNetworkInterface`、`InterfaceDiscoverer`、`register_interface_discoverer` 与 `normalize_raw_interfaces`（采集由各平台独立实现，回环/链路本地/重复地址清洗与 `198.18.0.0/15` Fake-IP 强拦截统一留核），兼容可选 `kind_hint` 且保持 `#![deny(unsafe_code)]` 与零平台依赖；
    - Windows 内置兜底升级为 `cmd /C chcp 65001 >nul & ipconfig` + `CREATE_NO_WINDOW (0x0800_0000)`，同步支持中文横幅 `Windows IP 配置` 与全角括号，`upnp/gateway.rs` 的 `netsh` 同步补齐 `CREATE_NO_WINDOW`。
- **2026-12-02 — `v0.2.34` 独立对抗评审 P1/P2 全量加固（四仓联动 `core v0.2.34` / `apple-media v0.2.31` / `android-media 0.2.34` / `macos v0.2.32`）**：
  - `rabbitcontrol-core`：`net_iface/mod.rs` 新增公共跨语言 JSON 解析入口 `parse_raw_interfaces_json`（消除 `apple-media` / `android-media` 重复实现，使用 `deserialize_null_default` 兼容显式 JSON `null` 并剥离 Java `InetAddress.toString()` 前导 `/`）；`normalize_raw_interfaces` 修正混合 IPv4 代理 TUN 携带 `OverlayVpn` 提示时强制 `ProxyFakeTun`、禁止粗粒度 `Some(Physical)` 覆盖核心名称识别的 `ContainerBridge`/`OverlayVpn`、同名合并采用更严格分类提示；Windows 兜底升级为 `cmd /D /C chcp 65001 >nul 2>nul & ipconfig` 且空解析回落直调 `ipconfig`；`p2p/punch_loop.rs` 补齐 `TwoWaveConeScan` 150ms 预开洞在 `phase1_only()` 冷却模式下的守卫；`p2p/punch.rs` 在 Wave 4 原位换新清空前补一次 `drain_aux_sockets_rx` 消除最后 5ms 回包丢弃窗口。
  - `rabbitcontrol-apple-media` & `rabbitcontrol-macos`：修复 `getifaddrs` `sockaddr` 未对齐引用强转与缺失 `sa_len` 校验（统一改 `ptr::read_unaligned`）；补齐 `IFF_RUNNING`、`SIOCGIFMEDIA`（过滤 `IFM_AVALID && !IFM_ACTIVE` 断线物理口）与 `SIOCGIFAFLAG_IN6`（过滤 `DEPRECATED | TENTATIVE | DUPLICATED | DETACHED` IPv6）；`apple-media` 对 iOS `NWPathMonitor` 推送的无 IP 条目自动用 `getifaddrs` 补全 IP 且修正首推先写锁再注册顺序。
  - `rabbitcontrol-android-media`：复用 `core::parse_raw_interfaces_json`，修正首推先写锁再注册顺序，JNI 返回值改用 `JNI_TRUE`/`JNI_FALSE`。
- **2026-12-02 — `v0.2.31`–`v0.2.34` P2P 专项深度对抗评审：100% 复现、全量修复与两轮终审闭环（`rabbitcontrol-core v0.2.35` 发版）**：
  - **1) 先复现（修改前 `HEAD 26b33a9` 实跑红灯实证）**：新增 `crates/rc-client-core/src/p2p/tests/repro_audit.rs` 与 `signal_client/tests/repro_audit.rs`，逐一在未改代码上跑出确定性失败——`P1-1` Round 2 `clear()` 泄漏 24 槽位；`P1-2` 3ms 切片在 72 口第 32 口截断丢弃第 71 口合法 Ack；`P1-3` `phase1_only` 在 `wave2_at` 仍加载 128 扫描目标；`P1-4` Happy Eyeballs 释放首拍（`send_tick_count=3`）跳过 IPv4 基线目标；`P1-5` `network_change_reprobe(max_aux=16)` Wave 2 膨胀至 15/16；`P1-6` `clear_active_writer` 后持有 `Arc` 克隆的旧探针仍在槽位表并污染 `nat_profile`；`P1-8` `LegacyPhase2`/`ConeUnverifiedProgressive` 在 Track B 退出后卡死在 2/6 辅口；`P1-9` IPv6 信令下纯 IPv4 物理网卡探测失败；`P2-1` 短窗口在 1.2s 提前锁死 `p2b_aux_expanded`；`P2-2` Wave 2 新波次被旧 Wave 1 拖慢（`old0 delta=1, new_r2_done=4/24`）；`P2-3` Wave 1 回绕后 Wave 2 仍先扫旧端口；`P2-5` `reconnect_epoch` 递增后探针仍阻塞 `1.403s`。
  - **2) 全量修复（9 P1 + 7 P2）**：
    - `p2p/{types,codec,socket,punch_loop,punch}.rs` & `session_bridge/routing.rs`：`PunchLoopState` 实现 `Drop` + `clear_aux_sockets` + `take_winning_aux_socket` 杜绝槽位泄漏；`drain_aux_sockets_rx_with_slice(..., None)` 无截断终局收割且守卫半确认态；三处 `TwoWaveConeScan` 入口统一 `allows_phase2_scan`；`maybe_release_happy_eyeballs_v4` + `base_probe_due` 保障释放首拍必发 IPv4 基线；`TwoWaveBirthdayAux` 按 `budget_cfg.max_aux_sockets` 约束 `target_total`；`is_track_throttled` 与 `effective_per_track_aux_limit` 分离 Fake-IP 限流（含 `phase1_only` `Some(0)` 与基线每拍 `<= 2` 封顶）和 OverlayVpn 50% 公平分摊；`LegacyPhase2`/`ConeUnverifiedProgressive` 补 Track B 退出后配额补齐；Wave 2/3 新波次突发期跳过已满 2 轮旧辅口；`send_paced_scan_batch` 返回 `wrapped` 驱动 `wave1_wrapped`；`codec.rs` 改 `std::hint::black_box` 常量时间比对。
    - `signal_client/{port_hold,udp_probe,shared_state,worker,handle}.rs`：`P2pHeldTransport::new` 在 `!holds_local_port_lease()` 时立即归还 `port_hold`；`PersistentUdpProbe::close(&self)` + `clear_active_writer` 先释锁关旧探针再清空 `nat_profile`/`rtt_ms`，所有写入在锁内复查 `is_aborted()`/`is_closed()` 彻底消除被动断线 TOCTOU；`run_initial_probe_round_cancelable` 接入 `reconnect_epoch` 5ms 中断；双栈缓存 `udp_probe_addr_v4`/`v6` 并按物理网卡地址族匹配；`set_read_timeout` 失败 fail-closed。
    - `host_bridge/{types,transport_dial,transport_worker,session_loop/io_pump}.rs`：新增 `ActiveUdpWorkerTracker` 统一追踪 `rc-host-p2p-dial`、`rc-host-bg-p2p-upgrade` 与 `rc-host-reprobe-p2p`（显式控制局部绑定析构顺序先于 `_worker_guard`），握手前/后退出均执行有界 `<= 150ms` 排空杜绝 `lease=0` 撞锁。
  - **3) 两轮独立复审闭环（`4526616a-78e7-4f57-a08f-19b830975b44`）**：Round 1 揪出 1 P1（被动断线 `clear_active_writer` 顺序与 `nat_profile` 锁外检查 TOCTOU）+ 2 P2（`rc-host-bg-p2p-upgrade` 漏追踪与闭包析构顺序、测试跨平台健壮性）→ 全部修复后 Round 2 返回 **`VERDICT: PASS (0 P0 / 0 P1 / 0 P2)`**。

---

## 14. 快速索引

| 我需要 | 文件 |
|---|---|
| 为什么这么设计 | [`reference/design/02-architecture.md`](docs/reference/design/02-architecture.md)（**开头 §0 是 Q1–Q6**） |
| 确切 API 签名 | [`reference/impl/20-crate-contracts.md`](docs/reference/impl/20-crate-contracts.md) |
| 线格式逐字节 | [`reference/impl/10-wire-format.md`](docs/reference/impl/10-wire-format.md) |
| 测试怎么写 | [`reference/impl/30-testing.md`](docs/reference/impl/30-testing.md) |
| 延迟怎么测 | [`reference/impl/40-diagnostics.md`](docs/reference/impl/40-diagnostics.md) |
| 平台坑 | [`reference/design/04-platforms.md`](docs/reference/design/04-platforms.md) |
| 完整里程碑 | [`reference/design/06-milestones.md`](docs/reference/design/06-milestones.md) |
| 为什么不用 Go / 不 fork | [`reference/adr/`](docs/reference/adr/) |
| 原始任务卡全集 | [`reference/tickets/`](docs/reference/tickets/) |
| 历史实测基线与过程日志（2026-11） | [`archive/TASK-LOG-2026-11.md`](docs/archive/TASK-LOG-2026-11.md) |
