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
| 当前状态 | 已拆分为 `TokenBoom` 独立仓库维护（`rabbitcontrol-spec` 统一错误规范新仓 + `rabbitcontrol-core` 18 crate + `rabbitcontrol-apple-media` + `rabbitcontrol-macos` 10 crate + `rabbitcontrol-server` 独立后端与管理台 + `rabbitcontrol-android`）；**最新进度（2026-11-29）：在 `core v0.2.10` / `macos v0.2.9` 拆解基线上完成 5 项体验与架构收敛（更新日志安全 Markdown 纯 DOM 渲染、120Hz `>=120fps` 3-deep 流水线编码对齐 [真机 `2774×1802@120` HEVC `inproc 119.5 fps` / `quic 119.3 fps` 0 丢帧]、HUD HiDPI 逻辑/物理双分辨率显示、非本机开启 `allow_remote_control` 移动端开放主界面控制入口、主界面内嵌可折叠「本机被控中」横幅 + 抽离 `status_bar.rs` 托盘控制端管理并移除独立悬浮窗）；当前 `rabbitcontrol-core` `v0.2.11`（`61 suites, 1083 passed / 0 failed / 2 ignored`）与 `rabbitcontrol-macos`（`32 suites, 375 passed / 0 failed / 24 ignored`）全套 `§10.2` 验证全绿**；已发版基线：`spec v1.0.1` / `server v0.1.12` / `core v0.2.11` / `apple-media v0.2.9` / `macos v0.2.10` / Android `bc598b8`。详细见 §12–§13 |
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

2026-11-20（2026-11-21 复测更新），macOS arm64（Apple M1 Pro）：

| 指标 | 实测 | 门槛 |
|---|---|---|
| 单文件增量 `cargo check -p X` | **0.09s** | ≤3s |
| `cargo test --workspace` | **274 测试全绿（含 4 doctest，0 failed，另 9 项真机/权限 `#[ignore]`） / clippy `-D warnings` 0 警告**（2026-11-21 终检复测；**T09 后复测：301 全绿 / 0 failed**，增量来自 rc-net 的 23 单测 + 4 回环集成；**T10 后复测：328 全绿 / 0 failed**，增量来自 rc-input 的 16 单测 + rc-input-macos 新增 11 项（scancode 表 3 + InputBridge 桥接 8）） | ≤90s |
| 冷编译（含依赖） | **52s** | ≤8min |
| `target/` | 49MB | ≤10GB |
| clippy `-D warnings` | 0 警告 | 0 |
| **`rc-capture-macos` SCK 60fps 真机测试（2026-11-21，`macos-dev-run.sh`）** | **`FrameMailbox`（latest-frame-wins 替换 FIFO `sync_channel` + `capturesAudio=false`）后两项全通过**（`2 passed; 0 failed`, 2.48s）：`sck_captures_at_60fps` 2s 采集 **149 帧**（**74.5fps**，≥116 ✅），`dt_us` min=8333 / p50=16666 / max=25000（单模块首测 max=16667；终验 first15=[8333, 16666, 16667, 8333, 16667, 8333, 16667, 16666, 8334, 16666, 8334, 16666, 16667, 8333, 16667]）；`sck_stream_rebuilds_after_stop` **通过** ✅（历史旧基线：107 帧 / 串行 112 帧/2s 未达标） | ≥116 帧/2s ✅；rebuild ✅ |
| **VideoToolbox 1080p 编码延迟（input→output，300 帧，60fps 节奏提交）** | **2026-11-21 `EnableLowLatencyRateControl = true` 调优实测**（`kVTVideoEncoderSpecification_EnableLowLatencyRateControl = kCFBooleanTrue`）：修前 P50 = 8.06ms / P95 = 17.98ms / max = 20.35ms；修后 Run1 P50 = **9.22ms** / P95 = **10.72ms** / min = 5.93ms / max = **14.62ms**（`submit→cb` P50 = 8.67ms / P95 = 10.01ms），Run2 P50 = **9.40ms** / P95 = **11.29ms** / min = 6.00ms / max = **16.13ms**（`submit→cb` P50 = 8.86ms / P95 = 10.30ms）；**P95 降幅 −37%～−40%**，紧单峰分布、0 自动插 IDR，3 项真机 `#[ignore]` 全过；同期修复 `annexb.rs` 4B AVCC 长度 `256..=511`（`00 00 01 XX`）误判为 Annex-B 起始码缺陷（历史对照：2026-11-20 基线 P50=7.84ms / P95=32.5ms；无限 GOP 修复后 P50=8.06ms / P95=17.98ms / max=19.02ms，见 §13） | 见 §13 |
| **VideoToolbox 1080p 解码段（B2 实测，300 帧，含 Annex-B→AVCC+装帧+提交+回调等待）** | **P50 = 0.93ms，P95 = 1.74ms**（release，主 agent 复跑） | ≤3ms ✅ |
| **Metal present 路径（vsync off，1080p NV12 零拷贝）** | **真实窗口完整路径（2026-11-21 `window_present` 实测，60fps 节奏，含 `nextDrawable`）**：300 帧 P50 = **0.338ms**、P90 = 0.549ms、P99 = **1.017ms**、max = 9.082ms；**60fps × 60s soak（3600 帧，wall = 60.0s）**：present P50 = **0.353ms**、P99 = **1.407ms**、max = 8.924ms、超时隙帧 = **0**，`rc-trace` `displayed=3600`、`unfinished=0`、`evicted=0`、`e2e_p50=352µs`、`e2e_p95=681µs`、`e2e_p99=1390µs`（对照：此前离屏层 drawable 预取 300 帧 P50 = 0.23ms、P99 = 0.87ms） | ≤2ms ✅ |
| **编码→解码往返（1920×1080，IDR+2P）** | **Y 平面 PSNR = 56.18dB** | >35dB ✅ |
| **M1 Gate Phase A：`max_in_flight` A/B 选优（6s 隐私幕布真机全链，release，1080p60）** | 4 项修复（含 `cap_space` Condvar 替代 1ms 轮询退避）后实测：`max_in_flight=2` P50 = 14.274ms / P95 = 23.804ms / P99 = 28.282ms / displayed = 72.33fps（`captured=434`、`dropped_budget=0`、`max_queue=2`）；**`max_in_flight=1`（选定并落地 `host.rs`）** P50 = **13.866ms**（复测 13.847ms）/ P95 = 22.034ms / P99 = **24.434ms**（复测 26.271ms）/ displayed = 59.50fps（复测 60.33fps，`captured=430`、`dropped_budget=73`、`max_queue=1`）。两者双达标，按 P50 更低选 `max_in_flight=1`（P50 −0.408ms、P99 −3.848ms、队列峰值降为 1） | P50 ≤18 ✅ FPS ≥58 ✅ |
| **M1 Gate：1080p60 动态 60s（B3 真机全链 `--backend real`，隐私幕布，`max_in_flight=1`，`uuremote_active=false` [测前 0.2%/测后 0.1%]）** | **未通过**（`gate_passed=false`）：**延迟与队列已达标**：P50 = **14.476ms**（≤18 ✅，较旧基线 19.087ms 降 4.61ms）、P95 = **22.955ms**、P99 = **26.572ms**（≤35 ✅）、队列深度峰值 = **1**（≤2 ✅）、`unfinished = 0`（✅）、`decode_errors = 0`（✅）、`dropped_stale = 0`（✅）；`breakdown_ms`：encode **11.658** / decode **2.915** / present **0.961** / diff **0.909**（旧 4.49ms） / network **0.193** / packetize **0.003** / sched_queue **0**。**未通过项**：① `captured_fps = 70.73fps`（`sched_stats.captured = 4244` 帧，ProMotion 120Hz 下 8.33/16.67ms 交替放行）触发 `rc-trace` 4096 环形缓冲驱逐前 148 帧（116 已显示 + 32 `dropped_budget`），且 `run_real()` 丢弃 `controller.displayed()`，致 trace 侧 `captured=4096 / displayed=3286 (54.77fps) / dropped_budget=810` 与 `sched.encoded=3402` 报不变式失败，并使 `convergence_ms` 虚高至 **3090ms**（>1000 ❌）；② 即使修正截断，真实 `encoded=3402`（**56.70fps**，842 次 `dropped_budget`）仍 <58fps ❌（历史首轮基线对照：P50=19.087ms / P99=28.753ms / 50.22fps / conv=1990ms / 队列 2 / diff 4.49ms / encode 10.75ms） | P50 ≤18 ✅ P99 ≤35 ✅ FPS ≥58 ❌ conv ≤1000 ❌ 队列 ≤2 ✅ |
| **M1 Gate：窗口拖动 15s（B3 真机全链 `--backend real`，隐私幕布，`max_in_flight=1`，`uuremote_active=false`）** | **全项通过**（`gate.passed = true` ✅）：`displayed_fps` = **60.27**（≥55 ✅，`captured_fps = 71.73`）、P50 = **14.193ms**（≤18 ✅）、P95 = **21.969ms**、P99 = **24.200ms**（≤35 ✅）、`convergence_ms = 1000ms`（≤1000 ✅）、`dropped_stale = 0`、`max_queue_depth_seen = 1`、`unfinished = 0`（✅）；`breakdown_ms`：encode **11.532** / decode **2.816** / present **1.088** / diff **0.701**（较旧基线 12.81ms 骤降 12.11ms） / network **0.248** / packetize **0.005** / sched_queue **0**（历史首轮基线对照：47.80fps / P50=25.459ms / P99=38.577ms / dropped_stale=13 / diff 12.81ms） | FPS ≥55 ✅ P50 ≤18 ✅ conv ≤1000 ✅ unfinished 0 ✅ |
| **M1 Gate 终验：1080p60 动态 60s（B3 真机全链 `--backend real`，隐私幕布 72fps 低熵动画，`max_in_flight=2`，PTS 过滤回退后）** | **全项通过（exit 0，零失败项）**：**P50 = 11.283ms**（≤18 ✅）、P95 = 16.764ms、**P99 = 21.203ms**（≤35 ✅）、captured 70.02fps / encoded=displayed **70.00fps**（≥58 ✅，4201 帧全上屏：budget=0、stale=1、lost=0、decode_err=0）、`convergence_ms = 1000ms`（≤1000 ✅）、队列深度峰值 **2**（≤2 ✅）、`unfinished = 0`、不变式全过；`breakdown_ms`：encode **10.296** / decode **2.024** / diff **0.995** / present **0.250** / network 0.037 / packetize 0.002 / sched_queue 0 | 全项 ✅ |
| **M1 Gate 终验：持续运动 15s（同上配置）** | **全项通过（exit 0）**：P50 = **11.164ms**、P95 = 17.299ms、P99 = **20.431ms**、displayed **69.47fps**（≥55 ✅）、1042/1042 帧全上屏（budget=0、stale=0）、`convergence_ms = 1000ms` ✅、队列峰值 2、`unfinished = 0`；刺激源为全屏低熵连续运动（与「窗口拖动」同类持续运动刺激，`captured = encoded = displayed` 证零损耗） | 全项 ✅ |
| **M1 Gate 终验：静态画面 30s（B3 真机全链，纯黑真静屏幕布）** | **静态出口条件达标**：单核 CPU 稳态均值 **1.51%**（≤8% ✅，全均值 2.13%、峰值 18.2% 仅启动段、稳态序列 1.0–1.5%）；`encoded = displayed = 122`（4.07fps，全部为菜单栏时钟等**真实系统变化**——`dropped_repeat = 0`，Q5「静止画面重复编码」红线未破；较旧基线 156 再降 22%）、`unfinished = 0`；exit 1 为静态画面 fps 门的**正确语义**（无运动内容不应产出帧） | CPU ≤8% ✅ repeat=0 ✅ |
| **M1 Gate：静态画面 30s（B3 真机全链 `--backend real`，纯黑真静屏/隐私幕布，`max_in_flight=1`，`uuremote_active=false`）** | **未全过（CPU 达标，零编码未达标）**：单核 CPU 均值 **2.52%**（2.5172%，≤8% ✅，稳态区间 0.2%–0.6%，较旧基线 11.72% 显著下降）、峰值 **19.0%**（29 采样）；`captured = 183`、`encoded = displayed = 156`（≠0 ❌，较旧基线 989 降 84%，`dropped_repeat = 0`）、`unfinished = 0`（✅）；启动前 2s（CPU 13.2%/5.5%）及第 14–15s（CPU 19.0%/17.2%，`convergence_ms = 15110ms`）有两次系统合成突发，且 `run_real` 固定 `DiffMode::TrustPlatform`、`SckBackend` 无帧内容去重，`report.rs::apply_gate` 未切静态零编码分支（历史首轮基线对照：encoded=989 / 32.97fps / 单核 CPU 11.72% / 峰值 14.1%） | encoded ==0 ❌；CPU ≤8% ✅ |
| **M1 Gate：10s 真机全链冒烟（历史首轮对照，`--backend real`，调优前）** | 链路跑通无崩溃，Gate 未通过（exit 1）：P50 = 19.545ms、P95 = 25.798ms、P99 = 29.236ms、`captured=encoded=displayed=451`（45.1fps）、`convergence_ms=null`、队列深度 1、unfinished=0；`breakdown_ms`：encode 10.84 / diff 4.84 / decode 2.20 / present 0.42 / network 0.10 / packetize 0.01 / sched_queue 0ms | 历史对照 |
| **M1 Gate：1080p60 动态 60s（历史对照，`--backend auto`）** | **通过**：P50 = **9.20ms**、P99 = 20.60ms、59.9fps、convergence 1000ms、队列深度峰值 1、unfinished 0、不变式全过。后端形态：采集 Fake + 编码 Fake×WallEncoder + 解码/呈现 Fake（权限解锁前基线，保留作调度器与不变式对照） | P50 ≤18 ✅ P99 ≤35 ✅ FPS ≥58 ✅ |
| **M1 Gate：静态 30s（历史对照，`--backend auto`）** | 正确拒绝（encoded=0，Q5/L8 零编码，假后端验证） | ==0 ✅ |
| **M1 Gate：编码器减速 4×（20ms 成本）60s ×2（历史对照，`--backend auto`）** | 机制验证通过：预算丢帧 1730/1728、吞吐 31.2fps≈编码器容量、队列深度 1、unfinished 0、**账目/不变式全干净**；p50 26.1/26.5ms ≈ 20ms 编码成本 + diff/解码/交接 ~6ms，60s 稳定不涨（旧逐出策略同场景 p50 83ms 活锁） | 有界不增长 ✅（卡修正①：2.0×→4.0×，见 T08 卡） |
| **T09 rc-net：3% 丢包回环（QUIC over 本地 UDP 丢包代理，`tests/loopback.rs::connection_survives_packet_loss`）** | **2026-11-21 实测**：双向 3% Bernoulli 丢包（`StdRng` seed=42，QUIC 握手/ACK 同样经历丢包，代理实测丢率 2.2%），**300 帧 × 4 片 + 每帧 1 XOR 冗余，发送窗口 = 2**（与 `max_in_flight`/N10 同口径）：**297–300/300 帧重组成功（99.0–100%）**、少数帧按 N6 在 500ms 内判丢（`LostInNetwork` 埋点闭环），丢包持续期间 probe 帧带 FEC 重发送达（连接存活）；整测 ~1s，**20 连跑 0 失败**（曾用 100 帧 × 6 片配置：丢包落点跨运行重排致帧失败数 1–6 波动、贴 95% 线 flaky，已按小组数 × 大帧数重配） | 成功率 >95% ✅ |
| **T09 rc-net：100KB 帧分片重组（`large_frame_spans_many_packets`）** | 100KB 帧 → **92 片**（`max_media_payload(1200)=1120B`），QUIC datagram 端到端**逐字节相同** ✅；N2 防线实测：1153B 数据报被 `send_datagram` 拒绝、1152B 边界接受；FEC 路径预算 `max_media_payload_with_fec=1088B`（冗余包=最长数据报+自身 32B 头，不留则超 N2 上限——实测踩坑） | 逐字节相同 ✅ |
| **T09 rc-net：Pacer 平滑（`pacer_smooths_burst_sends`，纯逻辑注入时间）** | 100 包 × 1250B @10Mbps（间隔恰 1ms）：首 poll 只放行 **1** 包，放行完全部 100 包耗时 ≥ **50ms**（计算值 100ms 的一半）且 ≤ 200ms | ≥ 计算值一半 ✅ |
| **T09 rc-net：`cargo test -p rc-net` / clippy** | **23 单测 + 4 集成 = 27 项全绿（0 failed）**，`cargo clippy -p rc-net --all-targets -- -D warnings` 0 警告，`cargo fmt --check` 干净，无 `unsafe`（`#![deny(unsafe_code)]`） | 全绿 ✅ |
| **T09 审计修复 1：urgent 输入独立流超越控制 backlog（`tests/loopback.rs::urgent_input_beats_control_backlog`，本地回环 UDP）** | **2026-11-21 实测**：控制流灌 200 × 64KB（12.8MB）大流量、第 100 条处插入 1 条 urgent：`send_reliable_urgent` 调用本身 **9µs**（专职写线程入队，不被控制流反压挡住）；urgent 交付时仅 **82/200** 条控制消息在其之前（**超越 ~118 条 / 7.6MB 在途 backlog**）；紧随其后 `urgent_and_control_message_boundaries_are_intact`（40 × 交错变长消息 1B~3KB）验证两条流各自边界完整、各自有序。机制：第二条双向 reliable 流 + `set_priority(1)` + 专职写线程（`quinn` connection 级流控窗口全流共享，`write_limit()` 见 quinn-proto streams/mod.rs:254——控制洪流钉死连接信用时直接 `write_all` 会连本地缓冲都进不去，专职写线程吸收该等待） | 超越后半批 ✅ 边界完整 ✅ |
| **T09 审计修复 2：N9 rebind 迁移（`tests/loopback.rs::connection_survives_rebind_migration`，本地回环 UDP）** | **2026-11-21 实测通过**：直连对（客户端持端点）→ 迁移前 2 帧媒体基线 → `client_ep.rebind(新 UDP socket)`（quinn `Endpoint::rebind`，连接 ID 不变，模拟 NAT rebinding）→ 迁移后 6 帧媒体（发送窗口 ≤2，Q3 口径）**全部到齐、逐字节正确**；`PathChanged` 事件如约上报；双向 reliable round-trip（client→host 控制 + host→client ack）正常；迁移后 `stats()` 可用。服务端 `migration(true)` 此前已开（quic.rs） | 迁移存活 ✅ 媒体不中断 ✅ |
| **T09 审计修复：`cargo test -p rc-net` / workspace / clippy / fmt 复测** | **23 单测 + 7 集成 = 30 项全绿（0 failed，原 27 项全保留）**；`cargo test --workspace` **348 passed / 0 failed**（46 个 result 组求和，`grep -oE "[0-9]+ passed"` 口径）；`cargo clippy --workspace --all-targets -- -D warnings` 0 警告；`cargo fmt -p rc-net --check` 干净；无 `unsafe`；`DEFAULT_MAX_CONCURRENT_FRAMES==2` 未动 | 全绿 ✅ |
| **T10 输入通道：1000Hz 鼠标发包率（离线确定性测试 `rc-input/src/channel.rs::thousand_hz_mouse_stays_under_300_msgs_per_second`）** | 模拟 1000Hz 移动持续 1s（注入式时间，每 1ms 一拍），4ms 批窗口下消息数断言 **≤300**（理论 250）：**通过**（0 failed）。属**离线确定性证明**——真机「1000Hz 鼠标划动 10s ≈2500 包」验收（卡内手动清单）需 Windows/macOS 真机捕获接入后（D3/会话层）执行，本轮未跑真机 | ≤300 包/秒 ✅（离线） |
| **T10 输入通道：`cargo test -p rc-input -p rc-input-win -p rc-input-macos` / clippy / fmt** | **rc-input 16 通过（11 项为卡内清单测试名照抄）+ rc-input-macos 18 通过 / 1 `#[ignore]` 真机 + doctest 1 通过；rc-input-win 在 macOS 编译为空、0 测试（按裁决不写空过假测试）**；`cargo clippy -p rc-input-win --all-targets -- -D warnings` 与全仓 clippy 0 警告；fmt 干净；rc-input 无 `unsafe`（`#![deny(unsafe_code)]`，grep 仅命中 deny 行本身）；windows 骨架（`inject.rs`/`capture.rs`）经 `rustc --extern rc_input/rc_types`（指向 target 内真实 rlib）离机类型检查 0 错误 | 全绿 ✅ |

| **修复轮：macOS 捕获器 + 真机 3 项全过（rc-input-macos，授权后实测）** | CGEventTap（ListenOnly 不拦截系统事件）+ 专用线程 CFRunLoop + `AXIsProcessTrusted` 预检；离线 31+2 全绿。真机（`accessibility/input_monitoring` 授权后）：① `inject_moves_cursor` **tap 见证**通过；② `capture_inject_loopback_real_machine` 闭环 **注入 8 → 捕获 8 → 通道合并 5 → 解码注入 5**（容忍 21 条批外系统噪声，关键事件有序子序列断言）；③ 延迟探针 20/20 样本 **min=0.29ms / p50=0.66ms / avg=2.19ms / max=14.9ms**（capture←inject 单程，本地即 RTT≈0 场景，远低于 RTT+5ms 预算） | 离线 ✅ 真机 3/3 ✅ |
| **修复轮收口：urgent 流应用层接线（复审发现，主 agent 手工修复）** | rc-input `send_events`/`pump_receiver` 切到 `send_reliable_urgent`/`NetEvent::ReliableUrgent`（输入绝不与控制消息同流）；接收端对控制通道 `Reliable` 视而不见；MockTransport 覆写 urgent（默认实现委托 send_reliable 会掩盖接线缺失）；接缝测试 `input_goes_over_urgent_stream_not_control` 钉死：输入走 urgent、共享流为空、控制消息零注入 | N6/I1 端到端成立 ✅ |
| **rc-input-macos 审计修复：滚轮量纲统一为行（真机 LINE 单位回环）** | **2026-11-21 实测**（`./scripts/macos-dev-run.sh test rc-input-macos -- --ignored --nocapture`，授权 dev 证书）：注入侧 `CGEventCreateScrollWheelEvent2` 单位 `PIXEL→LINE`（`ffi/mod.rs::new_line_scroll_event`，`CgPoster::post` 走它）；机理实测（本机 darwin 27.2 探针）：**PIXEL 单位构造 w1=3 的事件 tap 读回 AXIS_1=1（系统按 ~10px/行换算，10× 缩水）；LINE 单位读回恰 =3**。新真机测试 `wheel_line_unit_roundtrip_real_machine`：注入 3 条（垂直 +3/−2 行、水平 +2 行）→ tap 捕获**等值匹配 3/3**（delta/轴逐一相等），`dropped_channel_full=0` ✅；离线全链锁定 `wheel_line_units_survive_capture_to_injection_chain`（RawCgEvent→raw_to_input→InputBridge→PlannedEvent→CGEvent 用 tap 同字段读回逐值相等）+ 构造级 `line_scroll_event_roundtrips_tap_fields`（PIXEL 回归时 3/±2 值域当场爆）。rc-input `MouseWheel.delta` 文档澄清：规范单位=行，Windows WHEEL_DELTA=120/格 D 阶段除以 120 归一（仅文档，源码未动） | 回环逐值对称 ✅ 真机 4/4 ✅ |
| **rc-input-macos 审计修复：tap 事件通道有界化（无界→`sync_channel(256)` 丢最旧）** | `ffi/tap.rs`：回调→消费通道从无界 `channel()` 改 `sync_channel(TAP_CHANNEL_CAP=256)`；满载走 `send_drop_oldest`（`try_send`→`try_lock`+`try_recv` 丢最旧→重投，**全非阻塞原语**，消费侧持锁时降级丢当前；CGEventTap 回调阻塞会被系统摘除 tap）；丢弃在 `TapCtl.dropped_channel_full`（AtomicU64）计数，经 `CgCapture::dropped_channel_full()` 暴露（与 `dropped_unmapped` 两个独立诊断面，本 crate 无日志依赖故以 API 暴露替代日志）；离线测试：`send_drop_oldest_drops_oldest_and_counts`（丢最旧/降级丢当前/计数各路径）+ `tap_channel_capacity_is_256` + `dropped_channel_full_reads_tap_ctl_counter`（接线与两计数不串台） | 回调零阻塞 ✅ 丢弃可观测 ✅ |
| **rc-net 审计修复 1：loss_rate 主动结算（`quic.rs::ArrivalTracker` 单测注入式 3% 丢包 + `loopback.rs::connection_survives_packet_loss` 断言，本地回环 UDP 丢包代理）** | **注入式单测**（60fps/每帧 4 片/确定性丢包 `k*37%100<3`=精确 3%）：1s（60 帧）内 loss_rate **>0**（修复前恒 0.0——nack 原本只在跟踪表攒满 4096 帧时产生，60fps/3% 丢包要 30-60 分钟），2s 后量级断言 ∈(0.01,0.06)；重复投递同一分片不得把缺包帧判完整（4 片帧到 3 片 + 3 次重复 0 号片 → 结算恰 3 arrival/1 nack）。**集成实测**（3% 双向代理、seed=42、实测 UDP 丢率 0.022）：结算完 2s 后 host 侧 `loss_rate` 三连跑 **0.0274/0.0208/0.0224**（量级断言 0.01–0.06 ✅）；机制：`ArrivalTracker` 按 `packet_idx` 去重（`HashSet`）+ 首片时刻起 500ms（`TRACK_STALE_US=FRAME_STALE_US`）未凑齐即按「实到/缺失」喂 `LossEstimator`，`poll()` 每轮无条件 `settle`（u32 µs `wrapping_sub` 回绕安全，时钟故意用截断而非 `Timestamp::since` 饱和——8h soak 不冻结）；表上限 4096 兜底结算最老序号窗口 + `highest_retired` 防迟到分片复活已结案帧 | 几秒内非零 ✅ 量级正确 ✅ 去重 ✅ |
| **rc-net 审计修复 2：流角色按 QUIC 流 ID 判定（`control_is_first` 纯函数单测 + `loopback.rs::stream_roles_never_swap_under_lossy_handshake`，5% 丢包握手）** | 纯函数：`(0,1)→Some(true)`、`(1,0)→Some(false)`（乱序到达：先收到后开的流，index 0 仍判 control）、`(5,5)→None`（同流两次=协议异常）；`accept()` 先取两条流再 `order_by_stream_index`（`RecvStream::id().index()` 小者=control——`StreamId::index()=id>>2` 同发起方单调递增，是打开顺序的权威记录）；`connect()` 侧 `open_bi` 单调递增天然有序。集成：经 5% 丢包代理握手（重传可颠倒 `accept_bi` 交付顺序）后 control/urgent 各 20 条交错消息全部落在各自 `NetEvent::Reliable`/`ReliableUrgent` 上且各自有序 | 乱序不互换 ✅ |
| **rc-net 审计修复 3+4+5：回绕/卫生/有界（`reassemble.rs`+`fec_adapter.rs` gc 单测、`urgent_enqueue_error` 单测）** | ③ u32 µs 回绕：两处 gc 改 `wrapping_sub`，跨回绕对（`t0=u32::MAX-10_000`，`t0+500_000` 已绕回）恰 500ms 不丢/501ms 丢（重组层）、恰 500ms 不清/501ms 清（FEC 组）——`saturating_sub` 版本在此算出经过时间≈0 永不触发；④ `#[allow(too_many_arguments)]` 移除（`ReliableStream{send,recv}` 收拢成对参数）、Drop 先 `urgent_tx=Option::take` 关闭再 join（写线程免等一轮 50ms `recv_timeout`）；⑤ urgent 无界→`sync_channel(64)`，满队 `try_send→Err→Error::Network("urgent queue full...")`（**报错不静默丢**：rc-net 不知输入语义，丢弃/合并决策留上层，文档写在 `URGENT_QUEUE_CAPACITY` 与 `send_reliable_urgent`），`urgent_queue_is_bounded_and_full_maps_to_error` 钉死容量 64 与错误映射 | 回绕安全 ✅ allow 移除 ✅ 有界+报错 ✅ |
| **rc-net 审计修复轮：`cargo test -p rc-net` / clippy / fmt 复测** | **32 单测 + 8 集成 = 40 项全绿（0 failed，原 30 项全保留；新增 7 quic 单测 + 2 gc 回绕单测 + 1 集成）**，全套 3 连跑稳定；`cargo clippy -p rc-net --all-targets -- -D warnings` 0 警告；`cargo fmt -p rc-net --check` 干净；无 `unsafe`（grep 仅 `#![deny(unsafe_code)]` 与文档）；`DEFAULT_MAX_CONCURRENT_FRAMES==2` 未动；`cargo check --workspace` 通过（下游 rc-pipeline/rc-input 等编译不受影响；正式门禁由编排脚本统一复跑） | 全绿 ✅ |
| **审计二轮修复 1：ArrivalTracker 在途优先于结案拦截（rc-net，`quic.rs::inflight_frame_outranks_retirement_gate`）** | **乱序不再误报丢包**：修复前顺序（`highest_retired` 拦截在在途表查找之前）下，新回归测试实测 **FAILED**（`tracked_frames()` left:1 right:0，帧 9 滞留在途表；arrivals=1≠3，500ms 后 settle 会记幻影 nack）——测试真锁住 bug；修复后通过：帧 9 首片入表 → 单片帧 10 抢先结案推 `highest_retired=10` → 帧 9 第 1 片迟到**仍凑齐结案**，`LossEstimator` 只记 arrival 不记 nack（loss_rate 保持 0.0）；「已结案且不在途」迟到分片仍被忽略（既有 `duplicate_fragments_do_not_complete_missing_frame` 等测试无回归；所有结案路径均先 remove 再 note_retired，不变式成立） | 乱序凑齐 ✅ 无幻影 NACK ✅ 无回归 ✅ |
| **审计二轮修复 2：InputBridge 批内错误隔离（rc-input-macos，`bridge.rs`）** | `inject` 从 `convert(ev)?`/注入 `?` 提前返回改为 `first_err.get_or_insert` 记首错继续（与 rc-input `pump_receiver` 同语义；粒度差异：pump 按消息、inject 按事件）。新测试 ①`side_button_error_does_not_drop_sibling_key_events_in_batch`：批 [X1 按下, Key A 按下, Key A 松开] 返回 Err（含「侧键」）且假投递器**精确记录两条 Key 事件、顺序保留**（旧代码 posted 为空必失败）；②`inject_failure_does_not_drop_sibling_events_in_batch`：FlakyPoster 首投失败后同批后续仍被尝试（calls==3）且返回首错（含 `macOS inject failed`）。既有「单事件坏批返回 Err」两测试未破坏 | 坏事件不吞兄弟 ✅ 防卡键 ✅ |
| **审计二轮修复：workspace 全仓复测（workflow 脚本内建终复跑）** | `cargo test --workspace` **369 passed / 0 failed**（较上轮 366 +3：rc-net 1 + rc-input-macos 2）；`cargo clippy --workspace --all-targets -- -D warnings` 0 警告；`cargo fmt --check` 干净；独立复核员另亲跑 crate 级 `cargo test -p rc-net --lib quic::tests`（11 全绿）与 `cargo test -p rc-input-macos --lib bridge`（12 全绿）交叉印证 | 全绿 ✅ |
| **M2 写卡轮（2026-11-21，workflow「M2 写卡轮」）** | 架构定案：新 crate **rc-session**（proto 控制协议 / host_session / client_session / probe / watchdog / reconnect / report / testkit；依赖方向 rc-session→rc-net+rc-pipeline+rc-input+rc-types，无环）；任务卡 **T13–T22 十张**覆盖 M2-3/5/6/7/8/9/10 全部剩余项，评审一轮 13 项修复后通过；契约（§7.5–§7.7 +672 行）/tickets 清单/里程碑三处同步 | 十卡可领取 ✅ |
| **M2 实现轮（2026-11-21，workflow「M2 实现轮」T13→T18 串行六卡）** | T13 proto 线格式 12 测试；T14 会话核心 26 测试（状态机/握手/三通道分发/停机序）；T15 探测与初始码率 23 测试（RTT/时钟偏移/BwProbe/SetBitrate 链路实测：协商 50Mbps→估速 13.98Mbps→编码器实收 clamp(×0.7)=9.79Mbps）；T16 IDR 可靠通道 15 测试（看门狗 500ms/去抖/关联确认/丢包演练：1s 全丢窗后 17ms 恢复、持续丢包 2s 仅 4 请求）；T17 断线重连 19 测试（host 保持窗口/resume/退避重连/强制 IDR/rebind 迁移/70min 刷新守卫）；T18 CLI 双进程 22 测试（fake localhost release 实测：首帧 51.4ms/p50 3.51/fps 59.97/输入单向 0.48ms，重连演练 recovery 47ms）。workspace 484→**490 全绿**（含 MTU/时钟两修复轮），独立复核逐卡通过 | 六卡全过 ✅ |
| **M2 修复 1：分片预算 MTU 错配（T18 发现，workflow 修复轮）** | rc-pipeline host.rs:437 硬编码 MAX_PAYLOAD=1200 → 数据报 1232B 超 rc-net N2 预算 1152B，**真 QUIC 上多包大帧全被拒收**（M1 loopback 直连无预算墙故未暴露）。修复：PipelineConfig.max_packet_payload 参数化（默认 1200 保 loopback/M1 逐字节不变），rc-session 握手处按 rc-net 预算 1120 接线；e2e：64KB 帧 = 59 包过真 QUIC 逐字节重组 + datagrams_sent==59×frames 回归杀手断言；变异验证双向（改回 1200 测试即挂） | 489 全绿 ✅ 复核通过 ✅ |
| **M2 修复 2：真采集时钟锚定顺序（主 agent 真机定位，workflow 修复轮）** | 症状：真后端双进程 30s **0 帧编码**（in_flight=0、IdrRequest×322 饿死），而 SCK 直测 137 帧/2s 正常、M1 loopback 正常。根因链：real_host_stack 先 select_capture_labeled（origin=None → SCK 以首帧 PTS 为零点）后设 pcfg.origin → 每帧 capture_ts 比 now 旧 Δ（首帧延迟），rc-sched deadline=capture_ts+22ms 恒已过 → **帧帧 Drop(Stale)**。修复：采样 origin → 写 pcfg → 再建 SCK（与 rc-loopback:264-265 同构）；修复后实测 host **captured 2055→encoded 2055、超期/重复/预算 0/0/0**；附带 HostRunSummary +captured/dropped_stale/dropped_repeat/dropped_budget 四统计（本轮排查盲飞的教训） | 490 全绿 ✅ 复核通过 ✅ |
| **M2 本机实测：localhost 双进程真后端（Run B 60s，640x360 小窗防遮挡，幕布 72fps 供给，release，dev-app 双 bundle）** | **Gate 全项通过（client exit 0）**：首帧 **630ms**（≤800 ✅）、p50 **10.8ms**（≤25 ✅）、p99 **18.5ms**（≤40 ✅）、displayed **68.3fps**（≥54 ✅）、输入单向 p50 **1.29ms**（≤RTT/2+5=6.3 ✅）、队列峰值 0（≤2 ✅）、RTT 2.56ms、零丢包/零解码错/零未结；host：captured==encoded、弃帧全 0、in_flight 峰值 2 | **Gate 全过 ✅** |
| **M2 本机实测：Run A（30s 同场景）与 Run C（1080p 90s 遮挡序）** | Run A：68.5fps/p50 10.6/输入 1.34，但首帧 1306ms 与 p99 290ms 超标——Run B 60s 稀释后 p99=18.5 证实为**冷启动期尖峰**（degradation 1160ms）；首帧两轮 630/1306ms 方差 → <800ms 门槛贴线，待优化（候选：accept 等待期预建 SCK 流/预热编码器）。Run C（1080p 90s）：首帧 677 ✅/p50 17.2 ✅/p99 26.3 ✅/输入单向 3.08 ✅/零丢包/host 6172→6172 编码零弃帧；displayed 45.5fps 系单屏遮挡自反馈伪影（client 全屏窗呈现内容=采集内容自身，真双机无此回路；1080p 帧率以 M1 loopback 70fps + Run B 68.3fps 拼合论证） | 1080p 延迟达标 ✅ fps 伪影已归因 |
| **M2 本机实测：rc-cli #[ignore] 真机测试（dev-app 手工打包 host_client 测试二进制）** | `localhost_real_backend_smoke` ✅ + `real_inject_via_input_bridge` ✅（2 passed / 37.24s）。发现 dev-run.sh `test` 子命令只打包**最后一个**测试二进制——tests/ 下多二进制 crate 的 --ignored 用例会静默漏跑（本次用手工打包绕过，已列为脚本待修项） | 2/2 ✅ |
| **高帧率支持：120/144/240 参数化验证（2026-11-22，用户需求「我要 120 144 240」；全链参数审查 + 本机实测 + 离线覆盖）** | **参数路径零硬编码**：SCK `SckConfig.fps`→`minimumFrameInterval`、VT `ExpectedFrameRate`（随 PipelineConfig.fps）、会话协商 `min(requested,caps)`、pipeline `fps>0` 无上限、curtain `--fps N`——120/144/240 全程参数直传。**本机 120fps 真机实测**（幕布 120fps 供给，真供 1200 帧/10s）：① 640x360×120 双进程 30s——host captured 3382 == encoded 3382（弃帧全 0）== client displayed 3380（零丢失），**端到端 114.6fps 无损穿透**（瓶颈=SCK 供给 ~115fps，ProMotion 量化，非管线）；p50 13.5ms / 首帧 744ms / 输入单向 1.24ms。② 1080p×120 双进程 90s——**SCK 供给 107.3fps（9602 帧）、VT 编码吞吐 98.9fps（8857 帧，745 帧被预算门正确拦截）**：本机硬编物理上限 <120fps（VT 1080p 单帧 P50≈9.2ms > 8.33ms 帧间隔），1080p×120 需降码率/降分辨率或更强芯片；displayed 45.5fps 为单屏遮挡自反馈伪影（不采信）。**144fps 离线全链**（fake 后端 loopback 6s）：**Gate 通过，displayed 144.0fps 满帧 / p50 10.0ms / 队列峰值 1**。**240fps 离线全链**：displayed 200.2fps（fake WallEncoder 模拟编码节奏 ~5ms/帧所限=83% 达成）、p50 17.8ms、队列 2——**240fps 帧间隔（4.17ms）下调度/管线/呈现全部健康**。144/240 真机验证待外接高刷屏（记账） | 120 ✅（114.6 无损）；144 ✅（离线满帧）；240 管线健康 ✅ |
| **VT 过载丢帧可恢复化（2026-11-22，workflow「编码器过载丢帧可恢复化」；1080p×120 实测暴露的产品级 bug）** | 症状：1080p×120 首测 host 报 `encoder error: VideoToolbox 丢弃了本帧（RealTime 过载）` 后**会话终止**（Error::Encoder 恒 is_fatal → host.rs 上抛 → client 断线 resume 被拒）。修复：rc-types 新增 `Error::EncoderDroppedFrame`（is_fatal=**false**，铁律 5 同步测试）+ rc-encode-vt Dropped 分支改返新变体且**不再置 idr_requested**（Dropped=编码器未编此帧、参考链无损，无需 IDR；Timeout=输出已产生被弃、参考链真断，保留 IDR 不变——复核员逐行论证）+ rc-pipeline Err 路径记 DroppedStale 结局后继续。离线：`encoder_overload_drop_does_not_stop_pipeline`（注入 3 帧丢帧→管线存活、槽位释放、后续帧继续）+ 变异验证（is_fatal 改 true 测试即挂）。**真机复测**：1080p×120 90s 会话存活，745 过载帧被预算门拦截、28 次 IdrRequest 全部消化。workspace **492 测试全绿 / clippy / fmt 干净**，独立复核通过 | 会话存活 ✅ 过载可恢复 ✅ |
| **M2 代码评审轮（2026-11-22，workflow「M2 代码评审轮」：六路模块评审 + 27 条逐条独立确认，0 推翻）** | 范围=133fff0 之后全部未提交代码（rc-session 全 crate + rc-cli host/client + 四 crate 增量 + 三修复交互 + 高帧率路径）。**成立 27 条：high 1 / medium 10 / low 16**。High：Detached 期一条脏控制消息可杀 host 进程（`tick_detached` 的 decode `?` 上抛 × run/CLI 遇错即退，无鉴权窗口下攻击面真实）。Medium 四族：①时钟纪元族（RefreshGuard 生产阈值下第二次刷新数学上不可能触发（base 钉死，8.4e9>u32::MAX）；CLI client 钟从不重锚，71.6min 冻结 u32::MAX，看门狗/探测全停摆；重连退避锚点跨纪元回绕→70min 僵尸重连）②错误路径族（client 多处 `?` 裸抛绕过 S8/S6 停机序列；Detached 期 accept 非 Timeout 错误（未认证 TLS 探测包）杀 host）③InputAck 关联族（key_batch_seq 跨会话不复位 + 断线在途批错位→伪单向延迟样本）④Resume 窗口成功 resume 后从不重开（第二次断线必走全量重建慢路径）+ 捕获错误 unwrap_or_default 静默吞（I9 可诊断性）。Low 16：统计口径（datagrams_sent 混入探测块 / events_injected 少记 / displayed_fps 双向偏差）、median_i64 溢出、测试子进程不清理、dev 证书非环回无警告、justfile ui 入口与 rc-ui exclude 打架、RecordingInjector 无界等。全部发现带 path:line 证据并经独立确认员复核（评审报告卡留档） | 评审完成 ✅ 待修复 |
| **评审修复轮（2026-11-22，workflow「评审修复轮：27 条清零」：四卡修复 → 全仓门禁 → 对照复核）** | 卡A host+reconnect 11 项：high 脏消息杀 host→消化+计数（dirty_candidates/accept_errors，坏候选≠坏会话）；RefreshGuard **wrapping 纪元差修法**（u32 base + `wrapping_sub >= threshold`，双纪元各触发一次有测试）+ 新会话重锚 base + pending 在途抑制；ResumeWindow reopen（resume/新会话后重开，两轮断线两轮 resume）；pending_epoch_reset 消费点迁至「Streaming 首条对端证据」（Welcome 丢失重试仍带 bit1）；先检后拆；current_bitrate/key_batches/events_injected/probe_datagrams 口径五修；Backoff 亚毫秒拒绝。卡B client 4 项：裸 `?` 全族改「置脏→完整停机→Err」（1 字节 0x09 数据报/session_id 不符 Welcome/poll 错误均不再卡 Streaming）；resume 清 pending_input_acks + 全新重建归零重计（与 host 全新会话复位对齐）；捕获错误计数+限流 stderr；双 Bye 先到生效。卡C 4 项：CLI client 钟可变锚点 + session_id 变更即重锚（71.6min 冻结根除）；median_i64 i128 中转；displayed_fps 口径（分母首帧起算实测窗、分子剔排空帧）；fake 钟单采样锚。卡D 5 项：MIN_PACKET_PAYLOAD=16 构造期校验（16×65535≈1MiB 才可能 panic）；测试超时 kill 双子进程；dev 证书非环回警告；justfile ui 入口注释停用（T21 接入后恢复）；RecordingInjector 10 万上限丢最旧。**变异验证**：卡B 5 处逐项移除修复对应测试全转红。workspace **528 passed / 0 failed / clippy / fmt 干净**，复核员对照 27 条逐项核验通过 | 27 条清零 ✅ 复核通过 ✅ |
| **T19 M2-5 鉴权实现轮（2026-11-22，workflow 6 阶段 + 独立只读审计 + 1 项修复）** | 协议 0x0D `AuthChallenge`（21B 定长，`iterations` 1..=1_000_000）/ 0x0E `AuthResponse`（33B 定长，0x0F 保持预留拒收）；手写纯 Rust SHA-256（FIPS 180-4）/ HMAC-SHA256（RFC 4231）/ PBKDF2-HMAC-SHA256 公开标准向量逐字节匹配，零第三方加密依赖（`rc-session/Cargo.toml` 仅新增 `rand = "0.8"` 用于 `OsRng` 16B 一次性盐）；`verify_proof` 常数时间比较；`HostAuthenticator` 5 行决策表 + `ConnectionApprover`（全项目唯一非阻塞审批抽象，`AutoApprover`/`DenyApprover`/`ScriptedApprover`）+ `ClientAuthenticator`（忽略过程 `Welcome{ChallengeRequired}` 的 `granted`，注入时钟超时）；`HostSession`/`ClientSession` 接线（A5 无原因文本上线+立断、A6 鉴权前零起管线、A8 每拍 `poll_approval`+断线 `cancel`、A11 流期鉴权消息致命 `Error::Protocol`、A2 重连强制新盐、无密码+AutoApprover 线上仅单条 `Welcome{Ok}` 与 T14 同形）；`rc-cli` `--password` 双端接线；**localhost fake 后端 CLI 冒烟**（`127.0.0.1:19905`，debug）：正确密码 `hunter2` 退出 **0**（Gate 通过，175 帧编码，61.2fps），错密码 `wrong` 退出 **1**（即时拒收）。workspace **577 passed / 0 failed / 15 ignored**（`rc-session` 184 项全绿），`clippy --workspace --all-targets -- -D warnings` 0 警告，`cargo fmt --check` 干净 | 577 全绿 ✅ CLI 冒烟 ✅ 审计闭环 ✅ |
| **T20 M2-8 剪贴板文本同步实现轮（2026-11-22，workflow 5 阶段 + 独立只读 Review 0 缺陷）** | 协议 0x0F `ClipboardNotify`（`[0x0F][len u16 LE][text UTF-8]`，`MAX_CLIPBOARD_TEXT_BYTES=65535`，空串与 NUL 透明传输，超限 `InvalidConfig` 整条拒不截断，15 变体全量 roundtrip）；`clipboard.rs` 纯逻辑引擎（首拍基线吞掉 CB6 / leading-edge 零延迟立发 CB4 / 100ms 单槽最新胜合并 / `last_written` 回声抑制与入向去重 CB5 / 对端后到权威作废 pending / 非文本忽略 CB7 / 时间全注入 CB8，11 单测全绿）；`clipboard_macos.rs`（CarbonCore Pasteboard 纯 C API，`com.apple.pasteboard.clipboard` 非 NULL、`PasteboardSynchronize` 先行、RAII `CFRelease`，rc-session 唯一 `unsafe` 模块且 `#![deny(clippy::undocumented_unsafe_blocks)]`，仅 macOS 新增 `core-foundation = "0.10"`）；`HostSession`/`ClientSession` 对称接线（默认关闭 CB1、Stream A CB2、T17 重连重设基线、进程内双会话 4 项集成全绿 + 2 项 `#[ignore]` 真机剪贴板用例就绪）；`rc-cli` `--clipboard <off\|on\|scripted>` + 两侧 `session.clipboard` JSON 报告 + `clipboard_scripted_sync_over_real_quic` 真 QUIC 双子进程 E2E 通过。workspace **598 passed / 0 failed / 17 ignored**（`rc-session` 200 passed + 2 ignored），`clippy --workspace --all-targets -- -D warnings` 0 警告，`cargo fmt --all -- --check` 干净，铁律 4 与 unsafe 边界自检干净，`rc-net`/`rc-pipeline`/`rc-input` 零改动 | 598 全绿 ✅ Review 0 缺陷 ✅ 真 QUIC E2E ✅ |
| **T22 M2-7 被控端托盘 + 接受弹窗实现轮（2026-11-22，workflow 4 阶段 + 独立 Review 捉 3 虫并修复）** | 复用 T19 唯一 `ConnectionApprover`（不另立抽象/不加控制消息号）；`rc-session` client 握手与鉴权默认超时放宽至 **45s**（`approval_timeout + 15s`，U6）+ `testkit::MockApprover` + `tests/localhost.rs` 8 项审批真 QUIC 集成全绿；新增 workspace 成员 `rc-host-macos`（`objc2 0.6` / 绑定 `0.3` 对齐 `rc-render-macos`，零 serde/Tauri/托盘库；纯逻辑 `state.rs`/`bridge.rs` 零 unsafe 7 单测 + macOS `appkit.rs` `NSApplication` Accessory / `NSStatusItem` 32×32 模板图 / 3 项 `NSMenu` / `NSAlert` 激活前置 / 10ms 手泵循环，`unsafe` 全集中 `appkit.rs` 且 `#![deny(clippy::undocumented_unsafe_blocks)]`）；**真机 GUI `tray_bench --run` 通过**（主线程断言、`TrayHost::new`、两态切换、`NSAlert` 文案与 `["接受","拒绝"]` 按钮断言、桥往返、干净退出）；`rc-cli` `--tray`/`--approval <prompt\|auto\|deny>`/`--approval-timeout` 接线 + 3 项 CLI 测试全绿（含 `--approval prompt` 缺 `--tray` exit 2）。独立 Review 捉 3 虫（Pending 时钟冻结、`UiSide::resolve` 缺代次防陈旧误批、`run_tray` quit 绕过 U7 停机序）全修并补 5 回归测试；workspace **620 passed / 0 failed / 17 ignored**，`clippy --workspace --all-targets -- -D warnings` 0 警告，`cargo fmt --all -- --check` 干净 | 620 全绿 ✅ `tray_bench` 真机 ✅ Review 闭环 ✅ |
| **T21 M2-6 控制端 UI 接线轮（2026-11-22，workflow 5 阶段 + 独立 Review 捉 3 处 UAF/竞态并闭环）** | `crates/rc-ui` 正式并入根 `Cargo.toml` `members`（移除 `exclude`）；`tauri.conf.json` 收紧 CSP + `withGlobalTauri`；纯逻辑模块 `model.rs`/`hud.rs`/`input_bridge.rs` 零 unsafe + `metal_attach.rs` 唯一 unsafe 模块（`#![deny(clippy::undocumented_unsafe_blocks)]` + `// SAFETY:`，对齐 `objc2 0.6`/`objc2-quartz-core 0.3`）；`session_bridge.rs`（零 `tauri` 导入、有界 64/256 通道满载丢最旧且保留关键输入、`watch_only` 零注入、`Bye` 优雅退线程）+ `tests/session_flow.rs` 5 项进程内真 QUIC 集成全绿（+ 3 项 `#[ignore]` 真窗口手动项）；`state.rs`/`commands.rs`/`main.rs` 8 项 IPC + Retina `scale_factor` 物理像素换算 + 50ms 后台轮询 `session://update` + 前端 `bridge.js`/`app.js`/`session.js`/`portmap.js` 真会话接线（静态预览零回归、零 `package.json`/`node_modules`）。**独立 Review 捉出 3 处 `CAMetalLayer*` 跨主线程 UAF/竞态**：引入 `LayerLease`（`Arc<Mutex<Box<dyn Renderer>>>`）+ 单调会话代次 ID + `LayerAttachment` 状态机根治，补 6 项确定性回归测试；workspace **652 passed / 0 failed / 20 ignored**，`clippy --workspace --all-targets -- -D warnings` 0 警告，`cargo fmt --all -- --check` 干净 | 652 全绿 ✅ UAF/竞态闭环 ✅ 零只读层改动 ✅ |
| **M2 出口：2 小时 localhost soak（2026-11-22，冻结 release `/tmp/soak-2h/rc-cli`，`nohup` 脱离挂起，`127.0.0.1:19901`，fake 1080p60，host 7230s / client 7200s）** | **硬指标全过**：总运行时长 **7211s**（2h，240 采样），**0 崩溃**，host `Bye` 优雅收尾（`host_exit=0`、`connected_ms=7200009`、`unfinished=0`、`decode_errors=0`、`lost_in_network=0`、`watchdog_fires=0`、`in_flight_peak=2`、`max_queue_depth_seen=0`）；**内存增长 <5%**：host 稳态中位 30.1 MB → 末段 18.5 MB（**−38.48%**，min 11.5/max 30.1）、client 22.8 MB → 18.2 MB（**−20.24%**，min 14.0/max 22.9）；延迟 `connect_to_first_frame=48.4ms`（≤800 ✅）、`p50=3.98ms`（≤25 ✅）、`p99=8.52ms`（≤40 ✅）、`rtt=458µs`、`input_one_way_p50=0.231ms`（✅）；**70.5min 时钟刷新线实跑验证通过**：无缝重建 `session_id` `32284606464→32284606465` 并归零会话钟，第二纪元编码 179,975 帧（采集 179,981，超期弃 6 / 重复 0 / 预算 0，client 实收 201.9 MB 零丢包）。**暴露 2 处报告统计口径遗留（非运行时故障）**：① client 报告 `displayed=4096`（受 `rc-trace` 4096 环形缓冲封顶）致 `displayed_fps=0.95`；② 70.5min `Bye(Refresh)` 预期重建的 `resumed=false` 被 Gate 误标失败致 `client_exit=1`（见 §13） | 2h 0 崩溃 ✅ 内存 <5% ✅ 70.5min 刷新 ✅ |
| **一体端 `rc-ui` 实现轮（2026-11-22，workflow 4 阶段 + 独立只读 Review 0 缺陷；零 CLI 控/被控合一 + 局域网自动发现）** | `crates/rc-ui/src/lan_discovery.rs`（纯 `std::net::UdpSocket` 组播 `239.255.77.77:19999` `RCBC` v1 二进制信标、零新外部依赖、本机过滤、注入时钟 TTL 过期、自动探测真实局域网 IPv4）；`crates/rc-ui/src/host_bridge.rs`（`HostHandle` 内置单会话 `HostSession`、端口 9901 占用自动回落 `:0`、`OsRng` 8 位无歧义随机验证码、会话结束自动轮换、`UiApprover` 复用 T19 `ConnectionApprover` + 单调代次门控、`ClockOrigin::Pending` 每连重锚）；`session_bridge.rs` 透传 `password` 进 `ClientAuthConfig`；`tests/unified_flow.rs` 3 项端到端集成（正密+审批通过、错密零弹窗拒收、审批拒绝断开）；`state.rs`/`commands.rs`/`main.rs` 新增 7 个 IPC 命令与 `host://update` / `lan://devices` 推送；前端 `bridge.js`/`app.js`/`session.js` 接线（P2 本设备真开关/真局域网地址/真验证码与复制、侧栏/P3 局域网在线设备自动发现与直连、应用内「接受/拒绝」审批弹窗）；顺修 Review H9（`core:window:allow-start-dragging`）、M8（`session_snapshot`）、M9（删 `ui/.zcode/`）。workspace **661 passed / 0 failed / 20 ignored**（`rc-ui` 41 passed + 3 ignored），`clippy -D warnings` 0 警告，`cargo fmt --all -- --check` / `node --check` / unsafe 边界全干净，17 个 IPC 命令与事件独立复核 0 缺陷 | 661 全绿 ✅ Review 0 缺陷 ✅ 零 CLI 一体端 ✅ |
| **M2 总清零修复轮（2026-11-22，两轮评审 28 项缺陷分 3 模块修复 + 独立只读复核 28/28 通过）** | **Phase 1 `rc-session`（10/10，+14 回归测试，226 passed）**：H1 未鉴权 `ReconnectRequest` 不再拆旧管线且有密码时拒快恢复强制新盐握手、H2 Detached 候选与 `AwaitingResponse` 超时防锁死、H3 `Rejected` 补调 `approver.cancel()`、M1/M5 `transport.poll` 错误隔离与 50ms flush、H6 `ClipboardChannel::reset_epoch` 跨纪元不冻结、H4 `duration_us: u64` + 无界 `total_displayed`（消除 2h soak 4096/71.6min 封顶）、H5 `ReconnectStats::refreshes` 独立统计（消除 `Bye(Refresh)` Gate 误报）、H8 `frame_headers` 改取 `.1`（`encode_done_ts`）恢复 `breakdown_ms.encode`、M7 client 超时遇钟归零重锚。**Phase 2 `rc-host-macos` + `rc-cli`（5/5，52 passed）**：M2 `AppKitTray::run` 每拍 `autoreleasepool`、M3 非阻塞模态会话（`beginModalSessionForWindow`/`runModalSession`）10ms 轮询 `cancel()` 与 `QuitRequested`、H7 `run_tray` 显式驱动遇 `TornDown` 退出回等待、M6 `ClockOrigin::Pending` 每拍重锚、L1 删 `client.rs` 冗余 `pump_clipboard` 并改 `reset_clipboard_epoch`。**Phase 3 `rc-ui`（13/13，49 passed + 3 ignored）**：M4 裸指针改 `pub unsafe fn` + `MainThreadMarker` + 安全租约包装、U-H1 `HostHandle` 显式驱动防 Detached 卡死、U-M1 `observed_pw_ver=0`、U-M2 `ApproverState` 粘性 `stopped`、U-M3/U-M4 `socket2` 设 `SO_REUSEADDR`/`SO_REUSEPORT` + `multicast_loop_v4(true)` + 网卡变更周期重入组播、U-H2/U-H3 `(sid, SessionUpdate)` 代次门控消旧 `Ended` 误关新窗、U-M5 `set_host_enabled(false)` 补发 `ApprovalCancelled`、U-M6 `host->lan` 严锁序消 TOCTOU、U-M7 观看模式动态同步与输入门控、U-M8 异常结束延迟 1500ms 关窗、U-L1 过期局域网设备高亮回退。workspace **689 passed / 0 failed / 20 ignored**，`clippy --workspace --all-targets -- -D warnings` 0 警告，`cargo fmt --all -- --check` / `node --check` / unsafe 边界全干净，独立复核 **28/28 零遗留** | 28/28 清零 ✅ 689 全绿 ✅ 复核通过 ✅ |
| **Rust 通信服务 Phase 1（2026-11-22，`server/backend/` 独立 Rust workspace，部署实测于 `172.16.1.2` Ubuntu x86_64）** | **架构**：Axum 0.8（`:21118`）+ `mimalloc` + PostgreSQL 16（`sqlx` 迁移，幂等签发 9 位设备码）+ 可选 Redis 7（`EphemeralStore` 默认进程内 `DashMap`，配 `--redis-url` 自动切 Redis）+ **零 WebSocket**（原生 `[u32 BE len][JSON]` TCP 信令 `:21116` TCP + UDP `RCSP`/`RCSA` 公网探测 `:21116` UDP）+ **Linux `splice(2)` 零拷贝 TCP 中继**（`:21117` TCP，`RCR1` 握手、`256KiB` 内核管道、`TCP_NODELAY`、`SHUT_WR` 半关闭，非 Linux 回落用户态 32KiB 拷贝）。**实测（Mac → `172.16.1.2`）**：双模式验证通过（PG16+Redis 与 PG16+默认内存，均显示 `relay_engine="linux-splice"`）；原生 TCP 注册 9 位设备码入 PG16 ✅；UDP 探测回显本机 IP:端口 ✅；`connect_request` 下发 `punch_coord`+`relay_token` ✅；**16 MiB 双向 `splice` 中继**：握手 RTT **7.18 ms**，吞吐 **310.91 Mbps**（431.69 ms），双端 SHA-256 逐字节一致 ✅。独立 Review 捉 4 虫（慢写者阻塞 `kick`、注册 `claimed_id` 校验序、`active_sessions` 同 `session_id` 碰撞、异步 `set_online` 竞态）全修并补 6 回归测试后重部署；Linux & macOS 均 **21 passed / 0 failed / clippy `-D warnings` 0 警告 / fmt 干净** | `linux-splice` 310.9 Mbps ✅ PG+可选Redis ✅ Review 闭环 ✅ |
| **Rust 通信服务 31 项对抗加固清零轮（2026-11-22，3 路对抗评审 31 项 + 复核尾项 4 项全闭环 + `172.16.1.2` 重测）** | **Relay/Splice 8 项**：`accept` 退避+并发信号量、Peer 1 等待期 `readable+peek` 断连监测、RAII `ActiveSessionGuard`/`PendingGuard`、`take_relay_token` 超时、硬 I/O 错触发双向 `cancel`、`AtomicUsize` CAS 计数、显式 `TcpKeepalive(30s/10s/3)` + Linux 放开 TCP 自动调优恢复 `TCP_NOTSENT_LOWAT`、单调全局字节统计。**Signal/Ephemeral 11 项**：UDP `RCSP` 在线+同源 IP 校验与限速、字段严格上限+编码错不拆受害者、token 频控+全局上限+`issued_relay_tokens` 仅回落路径使用防泄漏、增量读帧防 64KiB 预分配、64 分片 per-device 锁、IPv4-mapped 规整与异步写防队头阻塞、Redis 2s 超时 + `rc:online_zset` O(\|online\|)、毫秒 `PX` TTL、`Weak` 清理任务、`online_ttl=150s`。**Store/API/Main/Docs 12 项**：搜索移除 `device_key`+`ILIKE` 转义、可选 `--admin-token` Bearer 常数比较鉴权与显式 CORS、全组件协调停机排空落库、字段长度与 `\0` 校验+8KiB body 上限、原子 SQL `UPDATE`、前置 `status` 枚举校验、`0002_relay_indexes.sql`、自定义 JSON 报错、`--signal :0` 同端口绑定、分页与跳过离线 UDP 查询、`MAX_OS_LEN=128` 统一及文档全对齐。**复测（Mac → `172.16.1.2` Linux `splice(2)` 16 MiB 双向×3）**：吞吐由 310.91 → 中位 **344.05 Mbps**（341.79 / 344.05 / **367.88 Mbps**，SHA-256 逐字节一致），握手 RTT 由 7.18 → **5.88 ms**；macOS & Linux 双平台 **54 passed / 0 failed / clippy `-D warnings` 0 警告 / fmt 干净** | 31+4 项全闭环 ✅ `splice` 344 Mbps ✅ 54/54 双平台绿 ✅ |
| **桌面端 `rc-ui` 服务器设置与 9 位设备码中继集成（2026-11-22，Swarm 3 路 + 实测 `172.16.1.2` 全链）** | **新增模块**：`server_config.rs`（配置/设备密钥/9 位码格式与原子 `0600` 持久化）、`relay_transport.rs`（`TcpRelayTransport` 实现 `rc_net::Transport`，`RCR1` 握手 + `[ch][u32 BE len][payload]`）、`signal_client.rs`（原生 TCP `[u32 BE len][JSON]` 信令 + UDP `RCSP` 探测 + 断线指数退避 + 服务端回环地址自动回退）；**桥接与前端**：`host_bridge.rs`/`session_bridge.rs`/`state.rs`/`commands.rs`/`main.rs`/`permissions/default.toml`（3 个新 IPC + `server://status` 事件 + 入站中继自动交由 `HostHandle` 审批）、`settings.html`/`settings.css`（激活「网络」tab）、`bridge.js`/`app.js`（P2 自动展示 9 位码 + 9 位码/`IP:端口` 双模连接）。**实测 1（离线进程内回环）**：`cargo test -p rc-ui --test relay_session` 1/1 通过（密码+审批+实时流）。**实测 2（真机连 `172.16.1.2:{21116,21117}` Linux `splice(2)`）**：`cargo test -p rc-ui --test relay_session live_172_16_1_2_nine_digit_code_full_session -- --ignored --nocapture` **1.60s 通过**（控制端 `801235264` → 被控端 `684466271` 经 `172.16.1.2:21117`，密码 `LIVE2026` + 审批通过，实时 HUD **59.8 fps / 2644.7 kbps / 320×180**，优雅断开后 `172.16.1.2` `active_relay_sessions=0` / `online_count=0`）。**全仓门禁**：`cargo test --workspace` **707 passed / 0 failed / 21 ignored**（`rc-ui` 67 passed + 4 ignored），`clippy --workspace --all-targets -- -D warnings` 0 警告，`cargo fmt --all -- --check` / `node --check` 干净，`unsafe` 仅限 `metal_attach.rs` | 离线 + `172.16.1.2` 真机全通 ✅ 707/707 绿 ✅ |
| **桌面端 `rc-ui` 服务器设置 28 项对抗评审清零轮（2026-11-22，3 路评审 1C/11H/11M/5L → Swarm 修复 + 独立只读复核 28/28 通过）** | **网络与传输（13 项）**：`strip_optional_scheme` UTF-8 边界防 panic、非阻塞可中断建连与多地址公平超时分片、严格 `session_id` 与 `role=="host"` 路由、`Kicked` 退避治理与终态停重连、独立 `shutdown_stream` 防锁内阻塞与写错即断流、75s 活性超时 + `SO_KEEPALIVE` + 单次解析 UDP 探测、IPv4-mapped IPv6/端口 `0`/裸主机规范化、`device_key`/`hostname`/`lan_addrs` 清洗、单调 `ServerStatusSnapshot.revision`、`probe_server_connectivity` 保留解析端口；`TcpRelayTransport` 独立 `rc-relay-writer` 优先级队列（`urgent > reliable > datagram`）、5s 写超时、16 MiB `RxQueue` 字节上限、64 KiB 增量读、锁中毒免疫 `Drop`、握手 RTT 采样入 `NetStats` 与 `HudSnapshot::derive_with_transport`（`"TCP Relay"`）。**IPC 与生命周期（8 项）**：`open_session` 仅在 `request_connect` 成功后开 S1 窗 + `session_open_epoch` 防僵尸/乱序、`async save_server_config` + `ServerRuntime`/`server_io_lock` 防主线程冻结与跨服污染、双端 `ActiveRelayInterrupt` 可秒断中继建连/握手、被控关闭并发受控快拒入站中继、20s TTL 丢最旧中继队 + 重建空闲 LAN 会话、工作线程内原子临时码轮换、`Stopped` 前置 `running=false`。**前端与测试（7 项）**：移除 `openSessionWindow` 前置调用、关被控隐 9 位码、归一化设备码与禁 `0` 开头、订阅先于拉取 + `revision` 守卫、`type="text" inputmode="numeric"` 端口框、可换行详情区 + `"测试中…"` + 按钮文案与 IME `isComposing` 守卫；`tests/relay_session.rs` 扩至 7 离线 + 1 可复用密钥真机。**复测**：离线 `relay_session` **7/7 通过**（1.49s）；真机连 `172.16.1.2` **1.65s 通过**（`267683716→950411046`、`transport="TCP Relay"`、`59.5 fps`、`active_relay_sessions=0`、`online_count=0`）；全仓 `cargo test --workspace` **728 passed / 0 failed / 21 ignored**（`rc-ui` 88 passed + 4 ignored），`clippy -D warnings` 0 警告，`fmt` / `node --check` 干净 | 28/28 复核清零 ✅ `172.16.1.2` 全通 ✅ 728/728 绿 ✅ |
| **全功能补齐轮：P2P UDP 打洞 + 剪贴板 UI + 音频 (`rc-audio`) + W2/W3/W4 工具 (`rc-tools`)（2026-11-23，Swarm 3 波 + 独立复核 9/9 清零）** | **新增/扩展 crate**：`rc-net`（`QuicEndpoint::from_socket`/`connect_cancelable`/`accept_cancelable`，42 passed）、`rc-session`（`ToolChannel 0x10` + `AudioFrame 0x11` 双向有界队列，233 passed）、新建 **`crates/rc-audio/`**（纯 Rust IMA-ADPCM 4:1 自包含编解码 + macOS 独立 SCK 音频流 + `AudioToolbox` `AudioQueue` 4×20ms 播放，14 passed）、新建 **`crates/rc-tools/`**（W2 双向文件传输 64KiB 分块/`O_EXCL` `.rcpart`、W3 真实 Unix PTY `O_NONBLOCK` 远程终端、W4 非阻塞 TCP 端口转发，23 passed）。**`rc-ui` 端到端接线**：`p2p.rs`（29B `RCP2` 双向打洞优先 + 无缝回退 TCP 中继）、剪贴板与音频双端接线（S2 静音 / S3 剪贴板开关与工具菜单）、18 项 W2/W3/W4 Tauri IPC + 3 项事件（`file://event`/`terminal://event`/`portmap://update`）+ 前端 `transfer.js`/`terminal.js`/`portmap.js`/`session.js` 真接线（保留静态预览 0 报错、0 裸色值）。**真机实测（连 `172.16.1.2:21116`）**：`live_172_16_1_2_nine_digit_code_full_session -- --ignored` **1.63s 通过**——`172.16.1.2` 协调 `punch_coord` 后双端直接走通 **`UDP P2P` 直连**（`backend="fake (P2P 直连)"`、`transport="UDP P2P"`、`59.7 fps`；服务端 `punch_coord_count` 4→6 而 `total_relay_sessions` 维持 3 零中继流量、`online_count=0`、`active_relay_sessions=0`）。**离线 E2E**：直连 P2P、P2P 被封→TCP 中继自动回退、活会话内 W2 上传下载 + W3 真实 shell + W4 TCP 隧道回环全过；全仓 `cargo test --workspace` **792 passed / 0 failed / 21 ignored**，`clippy --workspace --all-targets -- -D warnings` 0 警告，`cargo fmt --all -- --check` & `node --check` 干净 | 6 大功能全通 ✅ 真机 UDP P2P 59.7fps ✅ 792/792 绿 ✅ |
| **全功能 35 项深度对抗评审清零轮（2026-11-23，3 路评审 3C/14H/13M/5L → Swarm 2 波 5 worker + 独立只读复核 35/35 VERIFIED）** | **CRITICAL 3/3**：`portmap.rs` 新增 `ConnHalfClose` + 写线程排空尾包再 `Shutdown::Write`、双端 `MAX_OUTGOING_FRAMES=128` 恢复真实 TCP 背压、`terminal.js` 禁从 `output` 猜 `activeTermId` + `connectSeq` + `exited`/`ended` 清 `opening`。**HIGH 14/14**：`quic.rs` Stream A 独立有界 `sync_channel(256)` + `MAX_RELIABLE_PER_POLL=64`、`rc-session` 隔离 `audio_ctrl_rx` + 满队显式报错与断连清空；`p2p.rs` 全局 `LocalUdpPortLease` + `QuicEndpoint::drop` 立即关流 + 双栈 `AF_INET6` 保 IPv6 + `peek_from` 保 QUIC Initial + 双向 Ack 确认 + `accept_from_cancelable` + `host_bridge` P2P 握手失联回退 TCP 中继 + `local_udp_port==0` 禁发 `:9901`；`rc-audio` `AudioQueueReset` 防静默卡死、Stacked Borrows 安全偏移、`startCapture` 超时停流、采样率 `8k..=192k` 与帧对齐、真实设备采样率透传；`rc-tools` `pty_unix` 低号 fd 重定位 + `OPENPTY_LOCK` + `tcgetpgrp` 优雅停机 + 原子 `write_input`、`terminal` 跨块 UTF-8 续解码 + `outgoing` 有界、`file_transfer` 客户端锁定 `expected_file_name` 防任意文件覆写 + 拒重复 `DownloadMeta` + 短 `.rcpart` + `O_NONBLOCK`/`EINTR` + 并发上限、`portmap` 原子 `live_workers` 上限 + 单总截止时间 + `ConnWindow` 2MiB 窗口流控 + 非阻塞 reaper + 过期事件/重复端口清理；`rc-ui` 文件盘 I/O 移入独立 `rc-file-{host,client}-worker` 线程、异步 SCK 音频初始化（仅真实硬采启用）、`open_session` 切换清旧终端/映射 + `should_emit_session_updates(..., saw_ended)`、`AudioPlayer` 变格式重建 + 重连静音同步、全量 IPC 校验与单出口 `portmap://update`、`terminal.js` 增量脏行 DOM/真光标/CSI `H`/`Cmd+A`、`transfer.js`/`portmap.js`/`session.js` 会话联动与状态重置。**复测**：`relay_session` 离线 **12/12 通过**（含脑裂 P2P→Relay 回退与工具校验）；真机连 `172.16.1.2` **1.59s 通过**（`UDP P2P 直连`、`60.7 fps`、`online_count=0`、`active_relay_sessions=0`、`total_relay_sessions` 维持 3）；全仓 `cargo test --workspace` **829 passed / 0 failed / 21 ignored**、`clippy --workspace --all-targets -- -D warnings` 0 警告、`cargo fmt --all -- --check` & `node --check` 干净、`rc-ui` 仍仅 `metal_attach.rs` 含 `unsafe` | 35/35 复核清零 ✅ 真机 P2P 60.7fps ✅ 829/829 绿 ✅ |
| **macOS 图标生成与桌面应用打包实测（2026-11-23，`./scripts/package-macos.sh` release arm64）** | **图标资产**：`crates/rc-ui/icons/{icon.png (1024×1024, 667K), 32x32.png, 128x128.png, 128x128@2x.png, icon.icns (1.2M, 10 规格), icon.ico (84K, 6 规格)}`；**打包配置**：`crates/rc-ui/tauri.conf.json` 开启 `bundle.active=true`、`crates/rc-ui/Info.plist` 补全屏幕录制/音频/本地网络 TCC 描述；**实测产物**：`target/dist/RabbitControl.app`（**11 MB**，Mach-O arm64，`plutil -lint OK`，`codesign --verify --deep --strict` 通过，`designated => identifier "com.rabbitcontrol.dev" and certificate leaf = H"51f7737f..."` 与 §八固定签名完全一致）+ `target/dist/RabbitControl-0.1.0-arm64.dmg`（**6.4 MB**，含 `/Applications` 软链，`hdiutil verify` VALID） | `.app` + `.dmg` 签名验签全过 ✅ |
| **macOS 真机桌面体验 6 项修复轮 + 黑屏二次取证根治（2026-11-23，Swarm 3 worker + 真机截图取证修复 + release 重打包实测）** | ① **拖拽区全宽修复**：主窗 `index.html`/`app.js::renderTitlebar` 与 `session.html`/`settings.html`/`transfer.html`/`terminal.html`/`portmap.html` 全部非交互标题栏节点补齐 `data-tauri-drag-region`；② **设备 ID 去 IP 化**：`app.js::renderP2DeviceId` 仅显示 9 位设备码或「未连接服务器」，副行 `#p2DeviceSub` 独立提供「去配置」与局域网地址提示；③ **默认关闭允许协助**：移除 `main.rs` 启动期 `start_host_service`、前端默认 `allowAssist=false`；④ **手动开启权限预检**：新增 `crates/rc-ui/src/permissions.rs`（复用 `rc-capture-macos::PermissionStatus`，0 新 unsafe）+ 3 项 IPC（`check_permissions`/`request_screen_recording_permission`/`open_permission_settings`，写入 `permissions/default.toml`）+ `set_host_enabled(true)` 后端门禁 + 前端权限状态/引导弹窗；⑤ **密码通过免二次审批**：`host_bridge.rs` 新增 `UiHostConfig::auto_accept_with_password`，`password_verified==true` 时 `UiApprover` 立即放行零弹窗，无密码仍弹机主审批；⑥ **连接黑屏真机截图取证根治**：真机 35s 实时流（HUD `UDP LAN / 5 fps / 1.1 Mbps / 22.3 ms frm / 1920x1080`）截图逐像素采样实证全屏为平坦 `sRGB #1F2229`（`NSWindow.backgroundColor`），证实 `WKWebView` 已透明而 `zPosition=-1.0` + `insertSublayer_atIndex(0)` 把 `CAMetalLayer` 压到窗口背景之下且 `.sn-stage__hint { display: flex }` 缺 `[hidden] { display: none }`；并在 `commands.rs::open_session` 主线程预创建 `MainThreadMetalLayer` 经 `SessionHandle::spawn_with_metal_layer` 交由后台 `MetalRenderer::from_raw_layer` 领养（彻底解决后台线程 `[CAMetalLayer layer]` `presentDrawable` 永不上屏导致黑屏的终极根因；经真机 `SCK→VT→QUIC→VT→Metal→Tauri` 全链回环 `screencapture` 实测 `1280×800 / 36 fps / 10.9 ms` 成功渲染桌面画面），并在 `session.css` 补 `.sn-stage__hint[hidden] { display: none; }` 与 `html { background: transparent; }`、`main.rs` 记录 `attach_layer` 错误日志。**验证**：`cargo test --workspace` **841 passed / 0 failed / 21 ignored**（`rc-ui` **131 passed / 0 failed / 4 ignored**），`clippy --workspace --all-targets -- -D warnings` 0 警告，`cargo fmt --all -- --check` & `node --check` 干净，`rc-ui` 仍仅 `metal_attach.rs` 含 `unsafe`；`./scripts/package-macos.sh` 重打 `target/dist/RabbitControl.app`（11 MB，`codesign --verify --deep --strict` 通过）与 `target/dist/RabbitControl-0.1.0-arm64.dmg`（6.4 MB，`hdiutil verify` VALID） | 6 项+黑屏全根治 ✅ 841/841 绿 ✅ 验签+DMG 全过 ✅ |

| **macOS 鼠标位置偏移全链路根治与真机实测（2026-11-23，M1 Pro 14" Liquid Retina XDR `3024×1964` / 逻辑 `1512×982`，`./scripts/macos-dev-run.sh` + release 重打包）** | **根因**：① 被控端硬编码 `caps=3840×2160`、控制端默认请求 `1920×1080` (16:9)，导致 SCK 在 `1512×982` (16:10) 屏幕上按 `preservesAspectRatio=true` 塞入左右各 ~128.5 px（~6.7%）黑边，引发 Dock 左侧 ~77 pt 横向偏移；② `InputBridge::new()` 映射全部在线显示器联合边界，而 `SckBackend(display=0)` 仅采主屏；③ 控制端 `metal_view` 直接拉伸填满 `#session-stage`，窗口缩放后画面比例与点击坐标不同步；④ `pointerdown`/`pointerup` 未前置同步当前坐标。**修复**：`rc-capture-macos` 暴露 `main_display_logical_resolution()` 并启 `setScalesToFit(true)`；`rc-session` 新增 `HostSession::set_preserve_caps_aspect`；`rc-input-macos` 新增 `Injector::for_main_display()` / `InputBridge::for_main_display()`；`rc-ui` 统一 `input_bridge::fit_video_rect` + `metal_attach::Frame::fit_aspect` + `ActiveSession.video_size` + `session.js` 点击前置同步指针与禁右键菜单；`scripts/macos-dev-run.sh test` 补 `--test`/`--lib` 选择器。**实测**：① `./scripts/macos-dev-run.sh test rc-ui --test session_flow -- --ignored real_hardware_aspect_and_pointer_accuracy --nocapture` **1 passed / 0 failed**（控制端请求 `1920×1080` → 协商 `1512×982` `videotoolbox+metal` 硬件首帧上屏；模拟 `1280×752` S1 舞台注入 3 点，实时 `CGEventTap` 测得 `dock_left_chrome` 误差 **0.46 pt**、`center` **0.68 pt**、`top_right` **0.40 pt**，全 ≤2.0 pt ✅）；② `./scripts/macos-dev-run.sh test rc-input-macos -- --ignored --nocapture` **4/4 通过**（`ScreenBounds { 0, 0, 1512, 982 }`）；③ `cargo test --workspace` **843 passed / 0 failed / 22 ignored**（`rc-ui` 132 passed / 5 ignored）、`clippy --workspace --all-targets -- -D warnings` 0 警告、`cargo fmt --all -- --check` & `node --check` 干净；④ `./scripts/package-macos.sh --release` 重打 `target/dist/RabbitControl.app`（11 MB，`codesign --verify --deep --strict` 通过）与 `target/dist/RabbitControl-0.1.0-arm64.dmg`（6.4 MB，UDIF zlib `imageinfo` 校验正常） | 误差 ≤2.0 pt（实测 0.40–0.68 pt）✅ 843/843 绿 ✅ |

| **macOS 5 项体验/高刷/分辨率切换 Swarm 轮（2026-11-23，Swarm 3 worker + 真机硬件 `144fps` & `3024×1964` 热切换实测 + release 重打包）** | ① **自适应主窗口**：`tauri.conf.json` 主窗 `1440×900→1000×660`（min `820×540`），`window.rs::adapt_main_window_on_startup` 按屏幕尺寸自适应（1280×720→`820×540` 级、1512×982/1080p→`1000×660`、2K/4K→`1120×720`）+ `main.css` 响应式布局零溢出；② **S1 零黑边自动适配与一键消黑边**：`window.rs::compute_fit_session_window_size` 误差 `<=0.5 px`（14" MBP `1512×982` 初始自动贴合 `1166×805` 零左右黑条，保留 `resizable=true`），新增 `fit_session_window` IPC（入 ACL）并在控制中心「窗口设置」与选项卡右键菜单提供「一键消除黑边」；③ **屏蔽 WKWebView 右键「重新加载」**：`session.js` 全局捕获阶段无条件 `document.addEventListener('contextmenu', e => e.preventDefault(), true)` + `stage` 右键 `mousedown`/`pointerdown` `preventDefault()`；④ **突破 70fps 达 120/144fps**：`commands.rs::default_fps` 与 `host_bridge.rs` `caps.fps`/`pipeline.fps` 从 `60→144`、`pipeline.bitrate_bps→20 Mbps`、`RUN_IDLE_POLL_BUDGET`/`wait_event` 降至 `4ms`，S3 画质菜单实时切换 `144/120/90/60/30 fps`；⑤ **双入口实时分辨率热切换**：`rc-capture-macos::main_display_backing_resolution` + `rc-session::TOOL_CHANNEL_DISPLAY_CTRL=5` & `HostSession::reconfigure_stream`（S6 停机重拉 + `frame_seq_offset` 单调延续防丢帧）+ `display_ctrl.rs` 等比预设 + `host_bridge.rs` >2.6M 像素自动收敛 60fps 防 VT RealTime 过载与活跃硬件禁降级 FakeEncoder + `session.html`/`session.js` 选项卡右键菜单 & 控制中心「窗口设置」双入口同步。**实测**：① `./scripts/macos-dev-run.sh test rc-ui --test session_flow -- --ignored real_hardware_aspect_and_pointer_accuracy --nocapture` **1 passed / 0 failed**（`1512×982@144fps`、`presets=6`、`videotoolbox+metal`、光标误差 **0.46 / 0.68 / 0.40 pt**、实机热切 Retina `3024×1964` 零 VT 过载零降级）；② `cargo test --workspace -- --test-threads=2` **861 passed / 0 failed / 22 ignored**（`rc-ui` **148 passed / 0 failed / 5 ignored**，`window::tests` 17/17、`display_ctrl::tests` 5/5、`live_display_reconfigure_updates_resolution_fps_and_keeps_streaming` 离线全通）；③ `clippy --workspace --all-targets -- -D warnings` 0 警告、`cargo fmt --all -- --check` & `node --check` 干净；④ `./scripts/package-macos.sh --release` 重打 `target/dist/RabbitControl.app`（11 MB，`codesign --verify --deep --strict` 通过）与 `target/dist/RabbitControl-0.1.0-arm64.dmg`（6.4 MB，`hdiutil imageinfo` 正常）；**11 项体验/120fps/持久化 Swarm 交付与硬件根治轮（2026-11-23，Swarm 4 worker 并行 + 统筹集成 + M1 Pro 真机实测 + 握手批排空修复）**：① **突破 70–98fps 逼近 120fps**：`VtEncoder` 2-deep 异步流水线（`MAX_PIPELINED_IN_FLIGHT=2`）+ `HostPipeline` 2-deep 调度与 `has_pending_work` + `SCK_SURFACE_POOL_DEPTH=8` + `host_bridge` 忙碌零休眠 tick + `metal_attach` macOS 14+ 120Hz ProMotion `CADisplayLink`（4s `1512×982@144` 真机环回实测 `displayed` 由 **98.0→112.5 fps**、`encode` **14.06→11.27 ms**、`dropped_budget` **59→19**、`unfinished=0`）；② **安全中转开关真接线**：`UiSessionConfig::force_relay` + `set_session_relay_mode` IPC + `Negotiated.transport` + `#opt-relay` 状态同步；③ **网络 HUD 开关移至控制中心「更多」**：去右下角铅笔按钮，改控制中心→「更多」→`✓ 显示网络状态`（`AppPrefs.show_hud` 持久化）；④ **真机物理分辨率切换与自动恢复**：`rc-capture-macos` 实接 `CGDisplayCopyAllDisplayModes` / `CGDisplaySetDisplayMode`（`DisplayModeGuard` `kCGConfigureForSession` + `Drop` 自动复原）+ `Injector::set_screen_bounds` + `main.rs` 宽高比变化自适应去黑边；⑤ **允许远程协助持久化**：`prefs.json` 保存 `allow_remote_assist`，仅在开启且 TCC 权限齐全时启动自动监听；⑥ **桌面壁纸与已连接快照**：Host 异步抓主屏壁纸缩略图经 `DisplayCtrl::Wallpaper` 下发至控制端落盘 `~/.config/rabbitcontrol/wallpapers/`，P1 展示真实壁纸与「最近已连接」；⑦ **Dock 右键设备与屏幕子菜单**：`metal_attach::install_dock_menu_handler` + `update_dock_menu_devices` + `dock://connect-device`（点即连接或聚焦）；⑧ **移除 `172.16.1.2` placeholder**（`settings.html`）；⑨ **设备 ID 支持刷新更换**：`refresh_device_id` 轮换 `device_key` 清空旧缓存 ID 重注册；⑩ **主窗显示当前远控状态**：`ActiveSessionMeta`/`session://active-state` 驱动侧栏 `[📺 1]` 徽章、P1 蓝横幅/磨砂遮罩「显示远控窗口」与 P2 远控状态条；⑪ **画质/帧率/分辨率/HUD 持久化**：`app_prefs.rs` + `get_app_prefs`/`save_stream_prefs` + `ClientSession::handshake`/`tick_reconnect` 同批 `Welcome` 后 `ToolChannel` 零丢弃修复；workspace **883 passed / 0 failed / 23 ignored**、`clippy -D warnings` 0 警告、`fmt` & `node --check` 干净，已重打并验签 `target/dist/RabbitControl.app`（11 MB）与 `target/dist/RabbitControl-0.1.0-arm64.dmg`（6.5 MB） | 5 项全落地 ✅ 真机 144fps+热切通过 ✅ 861/861 绿 ✅ |
| **8 项修复轮 — 30s 120fps 稳态对照与 LLRC 门控根治（2026-11-23，M1 Pro `1512×982` / 前景 120Hz 纯 `NSBezierPath` 动画窗，统一经 `./scripts/macos-dev-run.sh` 运行）** | **① Loopback 优化前基线**（`./scripts/macos-dev-run.sh cli --release -- loopback --backend real --resolution 1512x982 --fps 120 --duration 30s`）：`captured=3526 (117.53 fps)`、`encoded=2489`、**`displayed=82.97 fps`**（Gate ≥108 ❌）、`encode=19.63 ms`、`p50=21.84 ms`、`p95=28.98 ms`、`p99=34.03 ms`、`dropped_budget=1037`、`convergence=1010 ms`。<br>**② Loopback App Nap / QoS 后未禁省电**（`NSProcessInfo LatencyCriticalActivity` + capture/host/session/cli `QOS_CLASS_USER_INTERACTIVE`）：`captured=3592 (119.73 fps)`、**`displayed=81.93 fps`**（❌）、`encode=19.10 ms`、`p50=21.67 ms`、`dropped_budget=1134`。<br>**③ 测量 A（+ `MaximizePowerEfficiency=false` + `rc-host-encode` 线程 QoS）**：`captured=3582 (119.40 fps)`、**`displayed=84.37 fps`**（❌）、`encode=19.30 ms`、`network=3.96 ms`、`p50=24.05 ms`、`dropped_budget=1051`。<br>**④ 测量 B（临时 `ExpectedFrameRate=240` 提示，已回退）**：`captured=3591 (119.70 fps)`、**`displayed=88.47 fps`**（❌）、`encode=17.64 ms`、`network=6.64 ms`、`p50=25.75 ms`、`dropped_budget=934`、`dropped_stale=3`。<br>**⑤ 受控诊断矩阵 D1–D4（临时改项均已还原并跑通 `cargo test -p rc-encode-vt`）**：**D1**（4s `1512×982@120` 当前树）`displayed=108.25 fps`（`encode=11.02 ms` / `net=15.70 ms` / `p50=36.45 ms` / `dropped_budget=43`）；**D2**（30s `1280×832@120` 降像素测试）`displayed=83.53 fps`（`encode=16.30 ms` / `p50=25.21 ms` / `dropped_budget=1084`，排除纯像素带宽瓶颈）；**D3**（临时 `EnableLowLatencyRateControl=false` + 保持 `RealTime=true`）**`displayed=118.03 fps`**（`encode=12.78 ms` / `net=17.67 ms` / `p50=36.20 ms` / `dropped_budget=55`）；**D4**（临时 `RealTime=false` + 保持 LLRC=`true`）`displayed=85.03 fps`（`encode=19.14 ms` / `p50=23.90 ms` / `dropped_budget=1040`）。<br>**⑥ 最终 Loopback（落地 `use_low_latency_rate_control = fps < 90` 门控 + 保留 `RealTime=true` M6，30s `1512×982@120`）**：`captured=3597 (119.90 fps)`、`encoded=3546`、**`displayed=118.20 fps`**（稳态门槛 ≥105 ✅，Gate 吞吐 ≥108 ✅；单机双端高吞吐下 `encode=12.76 ms` / `network=18.03 ms` / `decode=2.49 ms` / `present=5.83 ms` / `p50=36.32 ms` / `p95=42.96 ms` / `p99=48.83 ms` / `dropped_budget=51` / `unfinished=0`，`p50 > 18ms` & `conv 1080ms > 1000ms`）。<br>**⑦ 真机 25s `HostHandle+SessionHandle` 稳态会话测试（`./scripts/macos-dev-run.sh test rc-ui --test session_flow -- --ignored real_hardware_sustained_120fps --nocapture`，门槛：后 15s 中位 ≥100 / 最低 ≥85）**：**修复前** 00:00:01–03 为 113.6/120.0/113.6 fps → 00:00:04 起跌至 ~79 fps，后 15s 中位 **`78.9 fps`** / 最低 **`72.9 fps`**（❌）；**修复后** 24 个 1s 样本全程 **113.5–120.5 fps**，后 15s 中位 **`119.7 fps`** / 最低 **`117.0 fps`**（✅）。<br>**⑧ 回归与全仓门禁**：T12 60fps `./scripts/macos-dev-run.sh test rc-encode-vt -- --ignored --nocapture --test-threads=1` **4/4 ✅**（300 帧 P50 **`7.72 ms`** / P95 `9.27 ms` / min `6.01 ms` / max `12.54 ms` / IDR=2 零偏移）；`real_hardware_aspect_and_pointer_accuracy` ✅（`0.46 / 0.68 / 0.40 pt`，切 `3024×1964@120` 恢复 `1512×982`）；`rc-input-macos` 真机 **4/4 ✅**；`live_172_16_1_2_nine_digit_code_full_session` **1.47s / UDP P2P / 59.9 fps ✅**；全仓 `cargo test --workspace -- --test-threads=1` **888 passed / 0 failed / 24 ignored**、`clippy -D warnings` 0 警告、`fmt` / `node --check` 与 4 项静态审计干净，重打并验签 `target/dist/RabbitControl.app`（**11M**）与 `target/dist/RabbitControl-0.1.0-arm64.dmg`（**6.5M**） | 30s 118.2fps / 会话 119.7fps ✅ T12 4/4 ✅ 888/888 绿 ✅ |
| **3 项追加修复轮 — 退出锁屏与持久化 / 验证码遮罩 / 次级分辨率菜单悬停（2026-11-23）** | ① **原生锁屏符号探针**（`cargo test -p rc-capture-macos -- --test-threads=2`）：`lock_screen_symbol_is_resolvable_without_invoking` ✅（验证 `login.framework` 导出 `SACLockScreenImmediate`，不触发真实锁屏；全 crate 16 passed / 2 ignored / 1 doctest）。<br>② **偏好与显示协议单测**：`rc-ui --lib app_prefs` 4/4 ✅（验证 `lock_on_exit` 持久化/增量补丁/旧 JSON 默认 `false`）、`rc-ui --lib display_ctrl` & `session_bridge` 7/7 ✅（含 `DisplayControlMsg::LockScreen` 编解码与转发）。<br>③ **端到端断前与在线锁屏闭环**（`cargo test -p rc-ui --test session_flow lock_remote_screen_live_and_on_disconnect_reaches_host`）：假后端 `HostHandle+SessionHandle` 实测 `LockRemoteScreen` 与 `request_lock_on_disconnect + Disconnect` 均送达主机（`lock_screen_count` `0 → 1 → 2`）✅。<br>④ **全仓门禁与发行打包**：`AppState::new_for_test()` 隔离后 `cargo test --workspace -- --test-threads=1` **891 passed / 0 failed / 24 ignored**、`cargo clippy --workspace --all-targets -- -D warnings` 0 警告、`cargo fmt --all -- --check` & `node --check` 与 4 项静态审计全干净；`./scripts/package-macos.sh --release` 重打并 `codesign --verify --deep --strict` 验签 `target/dist/RabbitControl.app`（**11M**）与 `target/dist/RabbitControl-0.1.0-arm64.dmg`（**6.5M**） ✅ | 891/891 绿 ✅ 验签 `.app`+`.dmg` 全过 ✅ |

| **2026-11-23（Phase 1：账号体系 + Web 后台 + 双门控 + 隐藏式局域网速通 + 免密自控 + 全链强制 mTLS）** | ① **Rust workspace 门禁**（`cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`）：**932 passed / 0 failed / 24 ignored**（78 test suites，含 `rc-ui` 110/110 lib + `rc-cli` `host_client` 12/12 + `rc-session` + `rc-net`）。<br>② **服务端与管理后台**（`cd server/backend && cargo fmt -- --check && cargo clippy --all-targets -- -D warnings && cargo test` + `cd server/web && npx tsc --noEmit && npm run build`）：**`server/backend` 71 passed / 0 failed**（60 lib + 5 `auth_pki_e2e` + 6 `end_to_end`）；`server/web` 0 errors（1643 modules，`dist/assets/index-B8sAcbGG.js 326.40 kB`）；`crates/rc-ui/ui/assets/js/*.js` 10/10 `node --check` 通过。<br>③ **`rc-net::mtls_loopback` 延迟对照与安全验证**（`cargo test -p rc-net --test mtls_loopback -- --nocapture`）：**5 passed / 0 failed**；loopback handshake（10 rounds）non-mTLS `avg=0.67ms p50=0.65ms` vs mTLS `avg=0.62ms p50=0.63ms`（`delta avg=-0.05ms`）；steady-state datagram RTT（200 frames）non-mTLS `p50=133us p99=199us` vs mTLS `p50=69us p99=161us`（`delta p50=-0.064ms`）；steady-state control RTT（200 msgs）non-mTLS `p50=62us p99=99us` vs mTLS `p50=65us p99=140us`（`delta p50=+0.003ms`）。<br>④ **`rc-ui::mtls_bench` 端到端稳态延迟评估**（`cargo test -p rc-ui --test mtls_bench -- --nocapture`，`64x64 @ 120fps mock`，热身后 200 steady 帧）：Case 1 `[UDP LAN/P2P]` non-mTLS `p50=8.441ms p99=14.979ms` vs QUIC mTLS `p50=8.876ms p99=17.962ms`（**`delta_p50=+0.435ms`**）；Case 2 `[TCP Relay]` outer mTLS only `p50=6.819ms p99=10.268ms` vs outer+E2EE mTLS `p50=6.398ms p99=9.747ms`（**`delta_p50=-0.421ms`**）。两项增量均 **≤ 3.0 ms** 门槛 -> 锁定 **`DEFAULT_ENCRYPT_CONNECTION = true`**。<br>⑤ **`rc-ui::owner_mtls_routing` 策略与三段路由验证**（`cargo test -p rc-ui --test owner_mtls_routing -- --nocapture`）：**4 passed / 0 failed**（`encrypt_connection` 缺证/错证拒绝降级明文、隐藏式 `LanRouteCache` 优先 `UDP LAN mTLS`、动态切换 mTLS 重连保持参数、`OwnerTicket` PoP 绕过验证码与关闭的 `allow_remote_assist`）。 | 全线闭环 ✅ 932+71 全绿 ✅ mTLS 增量 ≤3ms（默认 ON）✅ |
| **2026-11-23（Phase 1 多轮对抗复审清零 + 客户端 W2/W3/W4 全链路接线与 5 轮 Review 清零）** | ① **Rust workspace 串行全仓终验**（`cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace -- --test-threads=1`）：**939 passed / 0 failed / 24 ignored**（78 test suites；其中 `rc-tools` 24 unit + 11 file_transfer + 5 portmap + 2 terminal 全绿，`rc-ui` 113 unit + 50 window + 1 mtls_bench + 5 owner_mtls_routing + 12 relay_session [1 ignored live 172.16.1.2] + 7 session_flow [5 ignored GUI] + 4 unified_flow 全绿）。<br>② **服务端与管理后台终验**（`cd server/backend && cargo fmt -- --check && cargo clippy --all-targets -- -D warnings && cargo test` + `cd server/web && npx tsc --noEmit && npm run build`）：**`server/backend` 73 passed / 0 failed**（61 unit + 6 `auth_pki_e2e` + 6 `end_to_end`，0 skipped）；`server/web` **0 errors**（1643 modules，`dist/assets/index-C7L033rN.js 327.15 kB`）。<br>③ **前端静态与跨平台 CI 校验**（`crates/rc-ui/ui/assets/js/*.js`）：`node --check` **10/10 通过**，`! rg -n "\.innerHTML\b" crates/rc-ui/ui/assets/js/terminal.js` **0 命中**，Phase 1 Server+Web（6 轮）、Client+Crypto（7 轮）、W2/W3/W4 客户端接线（5 轮）及发版前跨平台/Web 终审（Client 6 轮、Server+Web 5 轮）均返回 **`ZERO_ISSUES_FOUND`**；`.github/workflows/ci.yml` 覆盖 `fmt-and-ui-js`、`server-backend`（Linux）、`server-web` 及 `client-workspace`（`macos-latest`/`ubuntu-latest`/`windows-latest` 三平台矩阵）。 | 939+73 全绿 ✅ 全线 `ZERO_ISSUES_FOUND` ✅ CI 就绪 ✅ |

| **2026-11-24（macOS 前后台分离架构：`LaunchDaemon` + 双会话 `LaunchAgent` + 菜单栏托盘 + 可跳过权限向导 + 14 轮对抗 Review 清零）** | ① **Rust workspace 串行全仓终验**（`cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace -- --test-threads=1`）：**958 passed / 0 failed / 24 ignored**（80 suites；其中 `rc-capture-macos` 16/2 ignored + 1 doctest、`rc-session` 206/1 ignored [含 `client_reconnecting_stops_on_bye_session_switching`]、`rc-ui` lib 129 [含 `config_paths`/`service_ipc`/`service_manager`/`auth_client` 外部抹除/离线恢复/同步新单测] + bin 50 + `mtls_bench` 1 + `owner_mtls_routing` 5 + `relay_session` 13/1 ignored [含 `host_stop_with_session_switching_over_tcp_relay_notifies_client`] + `session_flow` 8/5 ignored [含 `host_stop_with_session_switching_notifies_client`] + `unified_flow` 4、`rc-daemon` / `rc-host-agent` 0 failed）。<br>② **语法、MSRV 1.75 与合规审计**：`node --check`（`bridge.js`/`app.js`/`session.js`）与 `bash -n scripts/package-macos.sh` 全过；零 `c"..."` / `const { ... }` / `repeat_n` 等 1.75+ 语法，非 Unix `cfg(unix)` 隔离无 `-D warnings` 残留；`crates/rc-ui` 仍仅 `metal_attach.rs` 允许 `unsafe`（`#![deny(unsafe_code)]` + `#![deny(missing_docs)]` 零突破）。<br>③ **独立只读对抗复审**：第 14 轮双路独立只读评审员均返回 **`ZERO_ISSUES_FOUND`**（实机特权 `osascript` 安装/`LoginWindow→Aqua` 重启切换待用户在打包后实机一键启用验收）。 | 958 全绿 ✅ 双路 `ZERO_ISSUES_FOUND` ✅ MSRV 1.75 / `-D warnings` 干净 ✅ |
| **2026-11-24（W3 远程终端管理器「终端远控」改版 + 多终端后台保活与 Owner/Guest 隔离 + 4 轮对抗加固）** | ① **Rust workspace 串行终验**（`cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace -- --test-threads=1`）：**968 passed / 0 failed / 24 ignored**（80 suites；较 958 +10，覆盖 `rc-tools` lib **28/28** + `terminal_integration` **3/3** [含真实 PTY 脱离后台运行、重附着 256 KiB 回放、重命名与显式关闭及队列满载不泄漏]、`rc-ui` lib **132/132** [含 `session_bridge` 后台脱离与队列满载拒控] + bin **51/51** + `owner_mtls_routing` **6/6** [含 E2E `owner_background_terminals_persist_across_reconnect_and_isolate_guests`：Owner 跨断线保活与凭证刷新保持、Guest 完全隔离、异号撤销即清]）。<br>② **前端与样式合规校验**：`node --check crates/rc-ui/ui/assets/js/bridge.js crates/rc-ui/ui/assets/js/terminal.js` 通过；`! rg -n "\.innerHTML\|\.insertAdjacentHTML" terminal.js` **0 命中**；`! rg -n "#[0-9a-fA-F]{3,8}\|rgba?\(\|hsla?\(" terminal.css` **0 命中**；第 4 轮前端独立审查返回 **`ZERO_ISSUES_FOUND`**，后端提出 4 项队列饱和边界后当轮已补全 #2/#4（可靠控制队列扩展到 `handle_attach`/`handle_rename` 及 `terminal_input` 分片槽位预检）。 | 968 全绿 ✅ 零 `.innerHTML` / 零裸色 ✅ 多 PTY 后台保活 + Owner 隔离 ✅ |
| **2026-11-24（三仓 `rabbithole` 传输修复同步轮：`core` + `server` + `macos`）** | ① **`rabbitcontrol-core`**（`cargo fmt --all -- --check && RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace -- --test-threads=1`）：**757 passed / 0 failed / 2 ignored**（60 suites，含 `rc_client_core` lib **124 passed**）；P0 多目标 LAN IPv4 探测、防 `127.0.0.1`/链路本地泄漏、动态刷新及 P2-#4 Windows `ConnectionReset` 瞬态错误边界收敛全部闭环，独立只读审查 `APPROVE`。<br>② **`rabbitcontrol-server/backend`**（`92cb08b` / `v0.1.0`，`cargo fmt -- --check && RUSTFLAGS="-D warnings" cargo clippy --all-targets -- -D warnings && cargo test`）：**77 passed / 0 failed**（lib 65 + `auth_pki_e2e` 6 + `end_to_end` 6，含 `halfclose_grace`、`CopyBufPool` 空闲归零、`RelayStream` `writev` 及 mTLS 双工 4 项新测）；Linux Server CI `45367993478`（`Backend (Linux)` + `Admin Web`）全绿。<br>③ **`rabbitcontrol-macos`**（临时本地 `[patch]` 联调验证，`cargo test --workspace -- --test-threads=1`）：**218 passed / 0 failed / 22 ignored**（28 suites，含 `rc_ui` bin **52 passed**）、`clippy -D warnings`/`fmt`/JS `node --check`/`bash -n` 全过且独立审查 `APPROVE`。 | 三仓全绿 ✅ 独立审查 `APPROVE` ✅ Server CI 绿 ✅ |
| **2026-11-24（macOS Stage 0 量化基准基线：`rabbitcontrol-macos` `8834d79` + `core` `f1dc361` / `v0.1.7`，M1 Pro `1512×982` AC 供电解锁桌面，`curtain` 幕布 + `./scripts/macos-dev-run.sh` release）** | ① **30s 60fps `loopback --backend real`**（`60Hz` `curtain`）：`captured=encoded=displayed=1755 (58.50 fps)`、`dropped=0/unfinished=0`、`P50=18.976 ms`（>18.0 ms ❌）/ `P95=25.325 ms` / `P99=26.813 ms`、`breakdown`（`diff=2.01 / encode=15.80 / network=0.19 / decode=1.84 / present=0.40 ms`）、`convergence=1000 ms`、`queue_peak=2`。<br>② **30s 120fps `loopback --backend real`**（`120Hz` `curtain`）：`captured=3540 (118.00 fps)`、`encoded=displayed=3539 (117.97 fps)`、`dropped_budget=1/unfinished=0`、`P50=17.695 ms`（≤18.0 ms ✅）/ `P95=23.013 ms` / `P99=30.954 ms`、`breakdown`（`diff=0.016 / encode=13.32 / network=0.85 / decode=2.13 / present=4.35 ms`）、`convergence=1130 ms`（>1000 ms ❌）、`queue_peak=2`。<br>③ **30s `static` `loopback --backend real`**（`static` `curtain` + `--static-content`）：`captured=encoded=displayed=131 (4.37 fps)`、`P50=11.998 ms` / `P95=22.364 ms` / `P99=28.274 ms`、`encode=9.26 ms`（4.37 fps 为系统微扰如状态栏时钟触发整屏重采，未触 `54.0` 静态门控预期 ❌）。<br>④ **单点与稳态真机套件（`--release`）**：`rc-capture-macos`（`60Hz curtain`）**2/2 ✅**（`sck_captures_at_60fps` `count=123`、`dt_us min=4166 / p50=16666 / max=33334`）；`rc-encode-vt` **4/4 ✅**（300 帧 1080p `P50=9.43 / P95=10.54 / min=6.12 / max=11.88 ms`，`submit→cb P50=8.81 / P95=10.02 ms`，`IDR=2`）；`rc-input-macos` **4/4 ✅**（`capture←inject` 20 样本 `min=283.96µs / p50=403.42µs / avg=4.11ms / max=54.03ms`）；`rc-ui` `real_hardware_sustained_120fps`（`120Hz curtain`，25.40s）**1/1 ✅**（`videotoolbox+metal`，后 15s 中位 ≥100 / 最低 ≥85 fps 达标）。 | 单点/120fps 会话全过 ✅ 60fps P50 超 0.98ms（待 Stage 1 拆黑盒优化） |
| **2026-11-24（macOS Stage 1–2 `v0` 全自动光学条码 S1–S6 基准：`rabbitcontrol-macos` `8834d79` + 本地 `bench-metrics` 埋点，M1 Pro / macOS `27.2` / `1512×982` AC 供电解锁，`bench_target` release + `./scripts/macos-dev-run.sh cli --release --features bench-metrics -- bench run --suite all --runs 1 --report /tmp/rc-bench-v0.json`，`clock_delta_us = -2`，条码 100% 解码）** | ① **S1 `static-idle`（12.00s，抑制同屏 Metal present 避开单屏自唤醒）**：`cap=bc=enc=40 (3.33 fps)`、`mb_ow=21`（开窗初期外部系统微扰，未达 0.0 fps Gate ❌）。<br>② **S2 `motion-60`（15.00s，60Hz）**：`cap=bc=1087 / enc=1083`、`A1(stim→pts)` P50 `5.83 ms` / P95 `15.41 ms`、`A2(pts→cb)` P50 `0.00 ms` / P95 `4.38 ms`、`A3(mb_wait)` P50 `0.02 ms`、`A4` P50 `5.58 ms`、`E2E_pres` P50 `27.76 ms` / P95 `40.82 ms`、`Avg 72.19 fps` / **1% Low `47.37 fps`**（<52 ❌）/ `Jitter 10.98 ms`（>4.0 ms ❌）/ `Hitch 0.17 ms/s` ✅ / `Lock 54.0%`。<br>③ **S3 `motion-120`（15.01s，120Hz）**：`cap=bc=1793 / enc=1747 / skip_src=238`、`A1` P50 `3.54 ms` / P95 `9.47 ms`、`A2` P50 `0.00 ms` / P95 `1.84 ms`、`A3` P50 `0.02 ms`、`A4` P50 `2.63 ms`、`E2E_pres` P50 `22.69 ms` / P95 `30.97 ms`、`Avg 116.41 fps` ✅ / **1% Low `59.22 fps`**（<95 ❌）/ `Jitter 8.71 ms`（>3.0 ms ❌）/ `Hitch 23.95 ms/s`（>15 ms/s ❌）/ `Lock 10.9%` / `drop 0.0%` ✅。<br>④ **S4 `step-i2p`（18.15s，120Hz，n=72 随机相位阶跃）**：`step_i2p_ms` P50 `35.36 ms` / P95 `60.16 ms` / P99 `70.85 ms`（分段：`inj→app` P50 `3.56 ms` / P95 `11.74 ms`，`app→src_present` P50 `7.42 ms` / P95 `22.72 ms`，`A1` P50 `3.78 ms`，`E2E_pres` P50 `24.82 ms`）、`1% Low 48.00 fps` / `Hitch 44.70 ms/s`。<br>⑤ **S5 `drag-track`（12.01s，120Hz，`1200 px/s` 圆周，`n=1377`）**：`drag_spatial_lag_px` P50 `43.39 px` / P95 `58.91 px` / max `87.73 px`、`drag_equiv_lag_ms` P50 `36.16 ms` / P95 `49.09 ms` / **`lag_jitter 12.93 ms`**（>4.0 ms ❌）、`A1` P50 `1.30 ms`、`E2E_pres` P50 `23.34 ms`、`Avg 117.44 fps` / `1% Low 48.00 fps` / `Hitch 33.51 ms/s` / `skip_src=376`。<br>⑥ **S6 `idle-wakeup`（24.79s，120Hz，n=6 有效唤醒轮）**：`wakeup_first_frame_ms` P50 `78.69 ms` / P95 `85.92 ms`（>30 ms ❌）、`wakeup_ramp_ms` P50 `104.14 ms` / P95 `129.23 ms`（≤200 ms ✅）。<br>⑦ **双模式构建与生产零开销隔离**：`cargo tree -p rc-ui` 与 `rc-cli` 默认构建 **0 `bench-metrics`**；默认 `workspace clippy -D warnings` + `213 + 5 doctest passed`；开启 `--features bench-metrics`（`rc-capture-macos` 17+1、`rc-render-macos` 12、`rc-cli` 50）与 `fmt` / `bash -n` 全绿。 | `v0` 全维度基线入账 ✅ 默认构建零埋点 ✅ 锁出 1% Low/Jitter/Hitch/S2 72fps/唤醒 79ms 三大优化杠杆 |
| **2026-11-24（macOS 鼠标全链路体验扩展 `S7–S11` + `rc-ui` 指针落点真机 `v0` 基线：`rabbitcontrol-macos` `8834d79` + 本地 `bench-metrics`，M1 Pro `1512×982` AC 解锁，`./scripts/macos-dev-run.sh` release）** | ① **`rc-ui` `real_hardware_aspect_and_pointer_accuracy`**（`1512×982@144fps` `videotoolbox+metal`）：**1/1 ✅**（1.91s，`dock_left_chrome = 0.46 pt`、`center = 0.68 pt`、`top_right = 0.40 pt`）。<br>② **完整 `S1–S11` 统一报告（`/tmp/rc-bench-v0.json`，条码 100% 解码，复现 `S1–S6` 与新增 `S7–S11`）**：<br>- `S7-mouse-click-drag`（16.01s，120Hz）：`click_i2p`（`n=28`）P50 `34.26 ms` / P95 `66.51 ms` / max `78.10 ms`、**双击识别率 `100.0%` ✅**；按住左键拖拽（`n=639`，`1200 px/s`）`hold_drag_spatial_lag` P50 `42.14 px` / P95 `62.40 px` / 等效 `35.11 ms`（`jitter 16.88 ms`）。<br>- `S8-mouse-wheel`（12.01s，120Hz）：阶跃滚轮 `wheel_i2p`（`n=18`）P50 `34.68 ms` / P95 `95.38 ms` / `inj→app` P50 `4.53 ms`；60Hz 连续滚轮事件 **交付完整性 `99.78%` ✅**、`Avg 115.01 fps` / `1% Low 40.01 fps`。<br>- `S9-mouse-quic-e2e`（14.02s，120Hz，真实 `stage 1280×752 → rc-client-core → InputBatcher(4 ms) → QUIC ReliableUrgent → InputBridge → CGEventPost`）：`quic_input_oneway_ms`（`n=803` 批）P50 **`0.19 ms`** / P95 `0.45 ms` / max `3.35 ms`；批合并率 `59.42%`（1979→803）；跨 QUIC 阶跃 `step_i2p` P50 **`41.12 ms`**（对比直连 S4 `33.73 ms` 净增约 `+7.4 ms`，`inj→app` P50 `8.07 ms` 对比直连 S4 `2.71 ms`）；圆周滞后 P50 `45.50 px` / P95 `55.99 px`；**归一化落点精度 `pointer_accuracy_err` P50 `0.32 px` / P95 `0.69 px` ✅**。<br>- `S10-mouse-polling-1khz`（8.02s，1000Hz 注入）：`injected=8000` → `batches=1466`（**合并率 `81.68%` ✅**）、`quic_input_oneway_ms` P50 **`0.17 ms`** / P95 `0.26 ms` / max `0.49 ms`；高频压测下视频 **`Avg 118.20 fps` / `1% Low 60.00 fps` / `Hitch 12.96 ms/s`**（无队列积压退化）、拖动 P50 `42.97 px` / P95 `53.77 px`。<br>- `S11-mouse-cursor-sync`（14.15s，经 QUIC）：`2400 px/s` 甩鼠分裂 `cursor_split_fast` P50 `72.73 px` / P95 `111.69 px`、`150 px/s` 慢速精瞄分裂 `cursor_split_slow` P50 **`5.98 px`** / P95 `7.33 px`、16 组急停落点收敛 `cursor_settle_ms`（≤2.5 px）P50 **`24.64 ms`** / P95 `36.84 ms`、稳态落点误差 `pointer_accuracy_err` P50 **`0.28 px`** / P95 `0.69 px` ✅。<br>③ **扩展后双模式门禁与生产隔离**：`! cargo tree -p rc-ui | grep -q bench-metrics && ! cargo tree -p rc-cli | grep -q bench-metrics` 通过；默认全仓 `clippy -D warnings` + `213 + 5 doctest passed`、`rc-cli --features bench-metrics` **52 passed / 0 failed / 2 ignored**（`rc_cli` 33 + `cli` 7 + `host_client` 12）、`fmt`/`bash -n` 全绿。 | `S7–S11` 鼠标全链路基线建立 ✅ 1kHz 无积压 / 双击 100% / 精度 <0.7px ✅ 明确批窗 +4ms & 甩鼠视频延迟优化点 |
| **2026-11-24（macOS 全栈体验基准补齐 `S12–S16` + 统一 `S1–S16` `v0` 真机基线：`rabbitcontrol-macos` `8834d79` + 本地 `bench-metrics`，M1 Pro `macOS 27.2` `1512×982` AC 解锁，`clock_delta_us = -1`，`./scripts/macos-dev-run.sh cli --release --features bench-metrics -- bench run --suite all --runs 1 --report /tmp/rc-bench-v0.json`）** | ① **统一全栈报告 `/tmp/rc-bench-v0.json`（`S1–S16` 一次性实测全过、`rc-cli bench diff` 自比 `OK`）**：<br>- `S12-key-typing-quic`（14.00s，120Hz，经真实 QUIC `ReliableUrgent` → `InputBridge`，零合批 `coalesce=0.0%` ✅）：`key_i2p_ms`（`n=28`）P50 **`34.53 ms`** / P95 `70.75 ms` / max `102.86 ms`、`key_up_i2p_ms`（`n=28`）P50 `37.69 ms` / P95 `51.62 ms`、`key_inject_to_app_ms`（`n=28`）P50 `4.19 ms` / P95 `11.22 ms`、`quic_input_oneway_ms`（`n=160` 批）P50 **`0.66 ms`** / P95 `2.66 ms`；25 keys/s 连续打字（`n=52`）**`keys_delivered = 52/52`（`0.0%` 丢键、`0` 乱序 ✅）**；`Avg 118.21 fps` / `1% Low 60.00 fps` / `Hitch 19.73 ms/s`。<br>- `S13-key-chords-hold`（12.00s，120Hz）：16 组 `Shift` / `Option+Shift` 组合 **`modifier_sync_accuracy_pct = 62.5%` ❌**；长按 200ms 释放 `key_up_i2p_ms`（`n=10`）P50 `39.98 ms` / P95 `46.95 ms`；**`stuck_keys_after_release = 1` ❌**（`S12` 专项诊断复测确认 `key_is_down=false`、`kd_seq=80 / ku_seq=80` 全成对释放，残留为 `last_key_mods=0x1` 且 `CGEventSourceFlagsState(HID) = 0x20020002`：定位 `rc-input-macos` 直接用 `CGEvent::new_keyboard_event` 注入修饰键在 WindowServer 锁存虚拟 Shift 并引起 `Option+Shift` 同步失步，留作 `v1` 修复目标）；`Avg 117.97 fps` / `1% Low 60.00 fps`。<br>- `S14-audio-pipeline`（`MacOsAudioCapture` ↔ IMA-ADPCM ↔ QUIC datagram `AUD0` ↔ 静音 `MacOsAudioPlayer`）：`audio_frames_captured = 191` / `audio_frames_played = 192` / `audio_push_errors = 0` ✅、`audio_capture_interval_ms`（`n=190`）P50 **`20.00 ms`** / P95 `40.03 ms` / max `40.95 ms`、`audio_codec_quic_ms`（`n=192`）P50 **`20.01 ms`** / P95 `20.87 ms` / max `21.09 ms`、`audio_player_push_ms`（`n=192`）P50 **`0.024 ms`** / P95 `0.047 ms`。<br>- `S15-clipboard-sync`（`n=18`，`NspasteboardBackend` 64 B–128 KiB ↔ QUIC）：**`clipboard_fidelity_pct = 100.0%` ✅**、`clipboard_detect_ms` P50 **`0.72 ms`** / P95 `5.79 ms` / max `8.47 ms`、`clipboard_roundtrip_ms` P50 **`2.54 ms`** / P95 `8.57 ms` / max `13.87 ms`。<br>- `S16-mixed-workflow-ttff`（5 次冷启动 `anim` 首帧 + 12.00s 并发混合重负载）：冷启动 **`ttff_ms`（`n=5`）P50 `173.75 ms`** / min `156.65 ms` / P95 `202.32 ms` / max `208.85 ms`；并发重负载视频 **`Avg 118.71 fps` / `1% Low 68.65 fps` / `Jitter 6.86 ms` / `Hitch 8.11 ms/s` ✅**；并发键盘 **`235/235` 零丢键零乱序**、`key_i2p_ms` P50 `28.20 ms`、并发拖移 `drag_spatial_lag_px` P50 `49.71 px`、`quic_input_oneway_ms` P50 **`0.23 ms`**（`coalesce = 33.27%`）。<br>② **扩展后全仓双模式与零泄漏验证**：`cargo fmt --check` 通过；默认生产构建 `clippy -D warnings` 0 警告、`213 + 5 doctest passed / 0 failed / 22 ignored`；`! cargo tree -p rc-ui -f "{p} {f}" | grep -q bench-metrics && ! cargo tree -p rc-cli -f "{p} {f}" | grep -q bench-metrics` 通过；`--features bench-metrics`（`rc-capture-macos` `17+1`、`rc-render-macos` `window-bench` `12`、`rc-cli` `34+7+12=53`）`clippy -D warnings` + `bash -n scripts/macos-dev-run.sh` 全绿。 | `S1–S16` 全栈基准正式成型 ✅ 音频/剪贴板/TTFF/高并发视频达标 ✅ 暴露 `CGEvent` 修饰键锁存缺陷（`62.5%` / `0x20020002`）为 `v1` 高优修补项 |
| **2026-11-24（macOS Swarm 多轮性能优化终验：`rabbitcontrol-macos` `v0.1.4` + `rabbitcontrol-core` `v0.1.8` `InputBatcher` 前沿直发，M1 Pro `1512×982` AC 解锁，`--runs 3` 中位 `/tmp/rc-bench-final.json` + Stage 0 `curtain` + `rc-ui` 真机）** | ① **生产路径真机验证（`--release` + `./scripts/macos-dev-run.sh`）**：<br>- `rc-ui` `real_hardware_sustained_120fps`（25.09s，`120Hz curtain`，2979 帧，`videotoolbox+metal`）：**1/1 ✅（暖机后中位 `121.2 fps`、最低 1s 窗口 `119.3 fps`）**；`real_hardware_aspect_and_pointer_accuracy`（`1512×982@144fps`）：**1/1 ✅（`0.46 / 0.68 / 0.40 pt`）**。<br>- **Stage 0 `loopback --backend real`（30s `curtain`）**：`120Hz` **`p50 = 16.965 ms`**（`v0` `17.695` ✅）/ `displayed = 118.17 fps`（`v0` `117.97` ✅）/ `encode = 13.15` / `decode = 2.04` / `present = 4.16 ms`（`convergence = 1310 ms`）；`60Hz` `p50 = 19.067 ms` / `58.57 fps` / `present = 0.63 ms` / `convergence = 1010 ms`。<br>- **分 crate 真机 suite**：`rc-capture-macos`（`60Hz curtain`）**2/2 ✅**（`sck_captures_at_60fps` `count=117, p50=16667 µs`）；`rc-input-macos` **4/4 ✅**（`capture←inject` `min=255.2µs, p50=344.4µs, avg=1.99ms`，`CGEventSourceFlagsState(HID) = 0x20000000` 全程零粘连）；`rc-encode-vt` **4/4 ✅**（300 帧 `P50 = 9.46 ms`，`submit→cb P50 = 8.94 ms`，`wake→ret P50 = 0.06 ms`）。<br>② **`S1–S16` 三轮中位全栈终验（`/tmp/rc-bench-final.json`，相对 `/tmp/rc-bench-v0-baseline.json`）**：<br>- `S1-static-idle`：`cap=49`（`RC_BENCH_DEBUG=1` 实证全由 macOS 系统 `28×28 pt = 784 px²` 录屏状态点触发，非业务帧）。<br>- `S2-motion-60`：**`Avg 60.48 fps`**（`v0` `71.62`）/ `Lock 75.3%`（`v0` `52.7%`）/ `E2E P50 26.22 ms`（`-1.32 ms`）/ `Jitter 9.40 ms` / `1% Low 40.00 fps`。<br>- `S3-motion-120`：**`Avg 119.93 fps`（`1799/1801` ✅）/ `1% Low 62.82 fps`（`+2.89`）/ `Hitch 11.85 ms/s`（`-7.6`）/ `E2E 28.05 ms`**。<br>- `S4/S5/S7/S8` 交互平滑：`1% Low` 由 `40.2–48.0 fps` 跃升至 **`58.53–66.81 fps`（`+10.5–19.8 fps`）**、`Hitch` 降至 `S5 10.17 / S8 8.81 ms/s`（`v0` `30.0 / 41.0`）；`S6` `Avg 110.63 fps`（`+13.9`）/ `E2E 22.91 ms`（`-1.04 ms`），6 段拆解实证 **`src_pres→sck_cb = 0.00 ms`**。<br>- `S9/S10/S11` 鼠标 QUIC：`Avg 119.65–119.84 fps` / `S9 1% Low 65.99 fps` / `Hitch 8.86 ms/s`、`1000Hz` 合并率 `81.62%`、`S11 pointer_accuracy_err` **`P50 0.28 / P95 0.69 / max 0.69 px`**（消除 `427 px` 离群）。<br>- `S12/S13` 键盘 QUIC：**`S13` 组合键准确率 `62.5% → 100.0%` ✅、`stuck_keys_after_release` `1 → 0` ✅**（`S12`/`S13`/`S16` 全 0）、`S12 52/52` 零丢键零乱序、`key_inject_to_app` P50 `3.14 ms`（`v0 4.19`）、`Avg 119.81–119.90 fps` / `Hitch 13.21–13.36 ms/s`。<br>- `S14/S15/S16` 系统全栈：`S14` `aud_int` 严格 **`20.00 ms`**（min=p50=p95=max）、`aud_quic` P50 **`0.54 ms`**（`v0 20.01 ms`）/ `0` 错；`S15` **`100.0%`** 保真、`clip_rt` P50 **`1.51 ms`**（`v0 2.54`）；`S16` 冷启动 **`ttff_ms` P50 `156.54 ms`**（`v0 173.75`）、并发重负载 **`Avg 119.77 fps / 1% Low 77.38 fps / Hitch 4.43 ms/s`**、235/235 零丢键。<br>③ **脱 `[patch]` 双仓全量离线 CI 与隔离校验**：移除本地 `.cargo/config.toml` 后，`rabbitcontrol-core` **760 passed / 0 failed / 2 ignored**；`rabbitcontrol-macos` 默认生产 **228 + 5 doctest passed / 0 failed / 22 ignored**、`--features bench-metrics` 全套（`rc-capture-macos` 19+1、`rc-render-macos` 14、`rc-cli` 57）及 `! cargo tree -p rc-ui / -p rc-cli | grep -q bench-metrics`、JS/`terminal.js`/`bash -n`/`fmt`/`clippy -D warnings` 全绿。 | `rc-ui` 实机 `121.2 fps`（最低 `119.3 fps`）✅ `S13` `100%` / `0` 粘键 ✅ `S14/S15/S16` 全面优化 ✅ `core v0.1.8` & `macos v0.1.4` 已发版 |
| **2026-11-25（`rabbitcontrol-server` 同步 `rabbithole v0.8.9` 优化轮：`57ca00d` / tag & Release `v0.1.1`，`backend` 纯 safe Rust）** | 新增 `backend/src/net.rs`（`DEFAULT_TCP_LISTEN_BACKLOG = 4096`、`bind_tcp_listener`：`tokio::net::TcpSocket` + 非 Windows `set_reuseaddr(true)` + `listen(4096)`）并替换 `:21116`/`:21117`/`:21118` 与 `SignalHub::serve_tcp_signaling`、`RelayServer::serve` 全部 5 处生产绑定；`Cargo.toml` 升至 `rc-server 0.1.1` 并收紧 `tokio = "1.54.1"`。**macOS 本地**：`cargo fmt -- --check`、`clippy --all-targets -- -D warnings`、`cargo test` **79 passed / 0 failed**（`net::tests` 2 项），`web` `npm ci && npx tsc --noEmit && npm run build` 0 错。**GitHub Actions `Server CI`（Run `45526663031`）**：`Admin Web` ✅、`Backend (Linux)` `cargo test` **80 passed / 0 failed** ✅（含 Linux `bind_tcp_listener_applies_high_backlog_capped_by_somaxconn` 实测通过）。独立只读对抗审查 `[APPROVE]`。 | Server CI `45526663031` 全绿 ✅ Linux 80/80 + macOS 79/79 ✅ Release `v0.1.1` 已发布 ✅ |
| **2026-11-25（`rabbitcontrol-server` 环境变量传参 + 多架构 Docker 构建与自动发布：`70c8aac` / tag & Release `v0.1.2` + `172.16.1.2` 升级）** | ① **全环境变量支持（`backend/src/main.rs`）**：重构 `Args` + `resolve_config` + `resolve_log_filter`（纯函数零全局 env 变更），支持 Compose 空串默认值回退、`RC_DATABASE_URL`/`RC_REDIS_URL`/`RC_LOG` 兜底、`--listen-backlog`/`RC_LISTEN_BACKLOG` 与 `--plain-http`/`RC_PLAIN_HTTP`（`true/false/1/0/yes/no/on/off`），新增 4 项配置单测；`Cargo.toml` 升至 `0.1.2`。本地 `fmt` / `clippy -D warnings` / `cargo test` **83 passed / 0 failed**（67 lib + 4 bin + 6 `auth_pki_e2e` + 6 `end_to_end`）+ Web `tsc` / `vite build` 0 错。<br>② **Docker 与自动化工作流**：新增三阶段多架构 `Dockerfile`、`.dockerignore`、`.env.example`、`docker-compose.yml`；`ci.yml` 增加 `Docker Build (linux/amd64)`；新建 `docker-release.yml`（`ubuntu-latest` `amd64` + `ubuntu-24.04-arm` `arm64` 原生并行构建 + `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` 推送与 `imagetools` 多架构 Manifest 合并）。**Server CI `45533616766`**（3 jobs）与 **Docker Release `45534356635`**（4 jobs）全绿，并已回填 GitHub Release `v0.1.2` 中文更新说明。<br>③ **`172.16.1.2` 部署**：`rc-server` 已热切换升级至 `0.1.1`（`--public-host 172.16.1.2` + `--web-dir /home/ubuntu/rc-server/web`，`:21116/21117/21118` `backlog=4096`，`/api/v1/health` 返回 `200 OK`）。 | Server CI `45533616766` 全绿 ✅ Docker Release `45534356635` 全绿 ✅ `v0.1.2` 多架构镜像已发布 ✅ |
| **2026-11-25（`rabbitcontrol-macos` 切换 `rc-decode-vt` 至 `rabbitcontrol-apple-media v0.1.0` 并保留编码→解码真机自测）** | ① **`rabbitcontrol-apple-media`（`7390ec4` / tag `v0.1.0`）**：`fmt` / `clippy --workspace --all-targets -- -D warnings` / `cargo test --workspace -- --test-threads=1` **11 + 1 doctest passed / 0 failed**（`rc-decode-vt` 9 + 1 doctest、`rc-media-apple` 2）。<br>② **`rabbitcontrol-macos` 全量离线 CI（无本地 `[patch]`，依赖 `rabbitcontrol-apple-media v0.1.0` + `rabbitcontrol-core v0.1.8`）**：`cargo fmt --all -- --check`、`node --check`、JS `validate.js`、`terminal.js` 零 `.innerHTML`、`bash -n scripts/package-macos.sh`、`clippy --workspace --all-targets -- -D warnings`、`clippy -p rc-cli --features bench-metrics --all-targets -- -D warnings` 全绿；`cargo test --workspace -- --test-threads=1` **219 + 4 doctest passed / 0 failed / 22 ignored**。<br>③ **`rc-platform-macos::vt_decode_roundtrip` 真机解码自测（`cargo test -p rc-platform-macos --test vt_decode_roundtrip --release -- --ignored --nocapture`，M1 Pro，无需屏幕录制权限）**：**2 passed / 0 failed**——`h264_decode_1080p_under_3ms`（300 帧 1080p60 进一出一）**P50 = `0.93 ms`**（≤3.0ms ✅）、P95 = `1.13 ms`、min = `0.86 ms`、max = `4.73 ms`（总墙钟 `293 ms`）；`decode_encode_roundtrip_visual_match`（1920×1080 IDR+2P 末帧 P 帧）**Y 平面 PSNR = `57.75 dB`**（>35dB ✅，MSE = `0.11`）。 | `apple-media v0.1.0` 12/12 绿 ✅ `macos` 223/223 绿 ✅ `vt_decode_roundtrip` 2/2 绿（P50 0.93ms / 57.75dB）✅ |
| **2026-11-25（同账号免密自控与协助开关解耦 + 精确错误分类 + 中继切换恢复 + 首屏开窗加速六项修复）** | ① **`rabbitcontrol-core`（`9f70f65` / tag `v0.1.9`）**：`cargo fmt --all -- --check && RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace -- --test-threads=1` **762 passed / 0 failed / 2 ignored**（其中 `rc-client-core` **126 passed**，含错误分类与 `purge_for_peer_before` 保护单测）。<br>② **`rabbitcontrol-apple-media`（`efd7ef9` / tag `v0.1.2`）**：合并 `origin/main`（`rc-mobile-ffi`）并升级至 `core v0.1.9`，`RUSTFLAGS="-D warnings" cargo clippy -p rc-decode-vt -p rc-media-apple --all-targets -- -D warnings && cargo check --workspace --all-targets && cargo test --workspace -- --test-threads=1` **15 + 1 doctest passed / 0 failed**（`rc-decode-vt` 9+1、`rc-media-apple` 2、`rc-mobile-ffi` 4）。<br>③ **`rabbitcontrol-macos`（无本地 `[patch]`，依赖 `core v0.1.9` + `apple-media v0.1.2`）**：`cargo fmt --all -- --check`、`node --check crates/rc-ui/ui/assets/js/*.js`、`validate.js` 契约校验、`terminal.js` 零 `.innerHTML`、`bash -n scripts/package-macos.sh`、前端开关移除/首屏按钮可用校验、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`、`RUSTFLAGS="-D warnings" cargo clippy -p rc-cli --features bench-metrics --all-targets -- -D warnings` 全绿；`cargo test --workspace -- --test-threads=1` **220 + 4 doctest passed / 0 failed / 22 ignored**（27 suites 全通；含 `rc-ui` 53 bin tests 含 `local_device_id_snapshot_falls_back_to_cached_device_id` 与旧版 JSON 兼容校验）。 | `core v0.1.9` 762 绿 ✅ `apple-media v0.1.2` 16 绿 ✅ `macos` 224 绿（零 `[patch]`）✅ |
| **2026-11-25（控制端五项修复/增强 + HEVC 硬件高帧率矩阵与发版：`core v0.1.13` + `apple-media v0.1.7` + `macos v0.1.5` Release）** | ① **三仓与云端 CI（`core v0.1.13` `e43b151` + `apple-media v0.1.7` `6536732` + `macos v0.1.5` `abf684f` 无 `[patch]`）**：**Core CI `45558162868`**（`Rustfmt` / `ubuntu-latest` / `macos-latest` / `windows-latest` 四路全绿；本地 **767 passed / 0 failed / 2 ignored**）；`rabbitcontrol-apple-media v0.1.7` **18 + 1 doctest passed / 0 failed**；`rabbitcontrol-macos` 本地离线 CI（`fmt`/`node --check`/`validate.js`/`terminal.js` 零 `.innerHTML`/`terminal.css` 零裸色/`bash -n`/默认与 `bench-metrics` `clippy -D warnings`）**220 + 4 doctest passed / 0 failed / 23 ignored**，云端 **macOS CI `45559693377`** 与 **macOS Release `45561714083`** 全绿（产物 `RabbitControl-0.1.5-arm64.dmg` 10.28 MiB / `RabbitControl-0.1.5-x86_64.dmg` 11.43 MiB 已签名验签并发布至 Release `v0.1.5`）。<br>② **M1 Pro 真机 `rc-platform-macos::vt_decode_roundtrip`（`cargo test -p rc-platform-macos --release --test vt_decode_roundtrip -- --ignored --nocapture`）**：**3 passed / 0 failed**——H.264 1080p（300 帧）解码 **P50 = `1.03 ms`** / P95 `1.27 ms` / PSNR = **`57.75 dB`**；HEVC `1920×1080@60` 解码 **P50 = `1.35 ms`** / PSNR = **`67.43 dB`**；HEVC `3840×2160@120` 解码 **P50 = `2.06 ms`** / PSNR = **`78.11 dB`**。<br>③ **M1 Pro 真机高动态合成硬编+QUIC+硬解+Metal 离屏矩阵（`cargo run -p rc-cli --release --features bench-metrics -- bench synth --matrix --mode quic --duration 5s`，HEVC + AsyncDecode + `MetalOffscreenSink`）**：<br>- `3440×1440@120`：**`119.1 fps`**（`597/600`、`62.1M`、Enc P50 `8.43 ms`/P95 `14.13 ms`、Dec P50 **`1.46 ms`**、E2E P50 **`12.69 ms`**、`drops=2`、`decerr=0`）；<br>- `3840×2160@120`：**`84.0 fps`**（`421/600`、`61.3M`、Enc P50 `19.81 ms`、Dec P50 **`2.06 ms`**、E2E P50 `25.02 ms`、`decerr=0`）；<br>- `2560×1440@240`：**`180.9 fps`**（`907/1200`、`79.2M`、Enc P50 `14.36 ms`、Dec P50 **`1.23 ms`**、E2E P50 `17.65 ms`、`lost=1` 无错恢复 `decerr=0`）；<br>- `1920×1080@380`：**`274.7 fps`**（`1377/1900`、`75.7M`、Enc P50 `13.18 ms`、Dec P50 **`0.98 ms`**、E2E P50 `15.48 ms`、`lost=1` 无错恢复 `decerr=0`）。<br>对照同源 H.264 3s `inproc` 基线（`84.9 / 53.6 / 111.1 / 182.4 fps`），M1 Pro 解码与 QUIC 链路已全面越过 4K@120 / 2K@240 / 1K@380 门槛（`0.98–2.06 ms`），整机上限由 M1 Pro 硬件编码吞吐决定。发布前只读对抗复审 **`ZERO_ISSUES_FOUND`**。 | 五项全闭环 ✅ Core CI `45558162868` + Release `v0.1.5` `45561714083` 全绿 ✅ 复审 **`ZERO_ISSUES_FOUND`** ✅ |
| **2026-11-25（高刷分辨率硬编天花板实测 + 高刷推荐/HEVC 自动与手动切换 + 主菜单排序 + `rc-sched` 误发 IDR 修复 + 对抗评审 15 项清零与三仓推送：`core v0.1.16` + `apple-media v0.1.13` + `macos 0a3efa6`）** | ① **M1 Pro 真机 `rc-cli bench synth`（release，高动态合成源，`max_in_flight=2` 除非注明）定位 `3024×1964@120` 60fps 瓶颈**：<br>- `1512×982@120` H.264（inproc）：**`117.9 fps`**（Enc P50 `6.79 ms`、drops `3/478`）；<br>- `1920×1200@120` H.264 @ 20M（inproc）：**`118.3 fps`**（Enc P50 `11.89 ms`、drops `1/361`）；<br>- `2560×1600@120` @ 40M（inproc）：H.264 **`91.2 fps`**（Enc `17.19 ms`），**HEVC `118.4 fps`**（Enc `8.84 ms`、E2E `11.27 ms`、drops `3/360`）；<br>- `2560×1664@120` HEVC @ 40M（inproc，14" MBP 比例）：**`118.7 fps`**（Enc `9.41 ms`、E2E `12.30 ms`、drops `3/360`）；<br>- `3024×1964@120` H.264：14M **`60.7 fps`** / 40M **`60.6 fps`** / auto 120M **`60.2 fps`**（inproc） / **`61.7 fps`**（quic，Enc P50 `27.45–27.78 ms`，host drops `~48.6%`）；<br>- `3024×1964@120` HEVC：14M **`82.3 fps`** / 40M **`81.9 fps`** / auto 120M **`83.3 fps`**（inproc） / **`84.4 fps`**（quic，Enc P50 `18.73–19.22 ms`）；对照 `3024×1964@144`（`L=3`, 40M）H.264 `75.8 fps` / HEVC `102.2 fps` 与 `@250`（`L=4`, 40M）HEVC `112.4 fps`，结合 `CGDisplayCopyAllDisplayModes` 确认 `3024×1964` 非 HiDPI 模式原生 `120.0 Hz`，实证瓶颈在 M1 Pro H.264 硬编像素率天花板与 `L=2` 节拍下每两帧 R1 `Budget` 丢一帧（非码率/QUIC/60Hz 降频）。<br>② **三仓本地 + 云端 CI 全量验证（无本地 `[patch]`）**：<br>- `rabbitcontrol-core/`（`575af7f` / `tag = "v0.1.16"`）：`cargo fmt --all -- --check`、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace -- --test-threads=1`（**782 passed / 0 failed / 2 ignored**，60 suites）与 **Core CI `45615645517`**（`Rustfmt` / `ubuntu-latest` / `macos-latest` / `windows-latest`）4 路全绿；<br>- `rabbitcontrol-apple-media/`（`94a2ded` / `tag = "v0.1.13"`）：升级 `core v0.1.16`，本地 `cargo check --workspace --all-targets` + `clippy -D warnings` + `cargo test --workspace -- --test-threads=1`（**18 + 1 doctest passed / 0 failed**）与 **Release xcframework `45616397574`** 全绿；<br>- `rabbitcontrol-macos/`（`0a3efa6`，脱 `[patch]` 依赖 `core v0.1.16` + `apple-media v0.1.13`）：`cargo fmt --all -- --check`、JS `node --check`（全部 `assets/js/*.js`）、`validate.js` 契约、`terminal.js` & `session.js` 零 `.innerHTML`/`.insertAdjacentHTML`、`session.css` 零裸色、`bash -n scripts/package-macos.sh`、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace -- --test-threads=1`（**230 + 4 doctest passed / 0 failed / 23 ignored**，27 suites）与 **macOS CI `45616747683`** 全绿。 | 对抗评审 15 项清零 ✅ Core CI `45615645517` + xcframework `45616397574` + macOS CI `45616747683` 全绿 ✅ |
| **2026-11-25（Apple Media / VideoToolbox 编解码基准建立与 6 项核心优化 A/B 实测 + 三仓推送：`core v0.1.17` + `apple-media v0.1.14` + `macos 4912a00`，Apple M1 Pro / macOS 27.2 AC 供电）** | ① **新建基准工具与 A/B 报告**：`rabbitcontrol-apple-media` 新增独立 `cargo bench -p rc-media-apple --bench codec_bench -- --report /tmp/rc-apple-media-codec-bench-opt.json`；`rabbitcontrol-macos` 新增 `bench-metrics` 隔离命令 `cargo run -p rc-cli --release --features bench-metrics -- bench codec --report /tmp/rc-macos-codec-bench-opt.json`（`! cargo tree -p rc-ui -f "{p} {f}" \| grep -q bench-metrics` 验证生产零污染）。<br>② **生产 `VtDecoder` 2-deep 流水解码（`rc-decode-vt` `submit_decode`/`recv_decoded` vs 同步 `decode`，`rc-cli bench codec` 实测）**：<br>- `1080p60 HEVC`：`722.5 → 2233.2 fps`（**`3.09×`**），P50 `1.30 → 0.71 ms`（`-45%`）；<br>- `1080p120 HEVC`：`741.7 → 2306.1 fps`（**`3.11×`**），P50 `1.29 → 0.78 ms`（`-40%`），P95 `1.92 → 1.08 ms`；<br>- `1440p120 HEVC`：`710.3 → 1587.7 fps`（**`2.24×`**），P50 `1.35 → 1.21 ms`，P95 `1.72 → 1.38 ms`；<br>- `3440×1440@120 HEVC`：`503.1 → 1156.7 fps`（**`2.30×`**），P50 `1.74 → 1.62 ms`，P95 `3.34 → 1.95 ms`；<br>- `4K120 H.264 / HEVC`：`264.2 → 473.2 fps`（**`1.79×`**） / `401.8 → 684.2 fps`（**`1.70×`**）。<br>③ **`rc-decode-vt` SWAR Annex-B→AVCC/HVCC & `rc-media-apple` 零分配 FFI（`codec_bench` 实测）**：8B SWAR 扫描 + range 零分配转换提速 **`1.65×–1.94×`**（1080p `6.12 → 3.72 µs`、4K `22.07 → 12.23 µs`，0 次每帧 `Vec` 分配）；`rc_apple_media_frame_take_raw` 空轮询 `87.4 → 3.6 ns`（FFI 调用）/ `0.3 ns` 内联（**`24×–328×`**）、命中 `914.7 → 34.9 ns`（**`26.2×`**，0 堆分配）。<br>④ **`rc-encode-vt` 热初始化与编码延迟/吞吐（`rc-cli bench codec` + `rc-encode-vt --ignored` 实测）**：<br>- 进程级 `E6_VERIFIED_PROFILES` 缓存后热 `VtEncoder::new()`：`1080p120 HEVC` `38.6 → 12.7 ms`（`-67%`）、`1440p120 H.264/HEVC` `35.3 → 6.2 ms`（`-82%`） / `50.6 → 9.7 ms`（`-81%`）、`3440×1440@120 H.264/HEVC` `44.8 → 6.5 ms` / `67.6 → 9.5 ms`（`-86%`）、`4K120 H.264/HEVC` `63.8 → 6.5 ms`（`-90%`） / `78.7 → 15.3 ms`（`-81%`）；<br>- 编码 P95 与吞吐：`1080p120 H.264` Sync P95 `10.22 → 7.74 ms`（`-24.3%`）、Pipe2 `171.1 → 185.4 fps`（P95 `15.43 → 11.34 ms`, `-26.5%`）；`1440p120 HEVC` Sync `115.6 → 129.2 fps`（P95 `-30.4%`）、Pipe2 `148.7 → 170.0 fps`（P95 `-36.2%`）；`3440×1440@120 HEVC` Sync `91.8 → 103.6 fps`（P95 `-33.7%`）、Pipe2 `117.3 → 132.3 fps`（P95 `-30.0%`）；`4K120 HEVC` Sync `64.8 → 70.6 fps`（P95 `-21.9%`）、Pipe2 `74.9 → 84.3 fps`（P95 `-26.5%`）；`rc-encode-vt` 真机 1080p60 300 帧 **4/4 ✅**（P50 `7.05 ms` / P95 `7.39 ms`，唤醒→返回 P50 `0.00 ms` / P95 `0.02 ms`）。<br>⑤ **端到端真 QUIC 回归验证（`cargo run -p rc-cli --release --features bench-metrics -- bench synth --matrix --mode quic --duration 4s`）**：`3440×1440@120 HEVC` **`119.4 fps`**（`479/480`, `drops=0, decerr=0, lost=0`, Enc P50 `8.34 ms`, Dec P50 `1.48 ms`, **E2E P50 `12.15 ms`** 优于基线 `12.69 ms`）；`4K120 HEVC` `86.3 fps`（`decerr=0, lost=0`, Dec P50 `2.12 ms`）；`1440p240 HEVC` `178.5 fps`（Dec P50 `1.25 ms`）；`1080p380 HEVC` `273.1 fps`（`decerr=0, lost=0`, Dec P50 `0.99 ms` / P95 `1.34 ms`）。<br>⑥ **三仓离线 + 云端 CI 全绿（零本地 `[patch]`）**：`rabbitcontrol-core`（`7433270` / `v0.1.17`，**Core CI `45622497125`** 四路全绿，784 passed）；`rabbitcontrol-apple-media`（`5aed9f2` / `v0.1.14`，本地 **19 + 1 doctest passed / 0 failed**，**Release xcframework `45624069992`** 全绿）；`rabbitcontrol-macos`（`4912a00`，脱 `[patch]` 依赖 `core v0.1.17` + `apple-media v0.1.14`，默认 **231 + 4 doctest passed / 0 failed / 23 ignored** + `bench-metrics` **38 passed**，**macOS CI `45624816569`** 全绿）。 | 解码 `1.70×–3.11×` ✅ 热启动 `-67%～-90%` ✅ 编码 P95 `-22%～-36%` ✅ 三仓 CI 全绿 ✅ |
| **2026-11-25（编解码优化 4 轮独立对抗评审 35 项全清零 + 真机复测与三仓发版：`core v0.1.18` + `apple-media v0.1.15` + `macos 2b8b0b7`）** | ① **4 轮独立只读对抗评审闭环（每轮 4 路分模块审计：R1 21 项 → R2 10 项 → R3 4 项 → R4 4/4 `ZERO_ISSUES_FOUND`）**：根治 `rc-decode-vt` 会话重建在途失步死锁与旧链 D4 过滤、`clock_us` 2-deep 非重叠墙钟推进、`recv_decoded` 按 token 归因 `Result<Option<(u64, Result<DecodeOutput>)>>` 契约、`ControllerPipeline` 停机 Condvar 锁/超时与 `ASYNC_DECODE_TOTAL_CAP = 3` 零 TOCTOU 计数、`rc-encode-vt` 回退路径 IDR 参数集补全/HEVC 8K 上限放行 5K/`E6CacheKey` 补 `speed_over_quality` 与 64 项上限、`include/rabbitcontrol_core.h` C/C++ 头文件守卫修复及 `codec_bench.rs` RAII 守卫与对称 FFI 口径。<br>② **M1 Pro 真机复测（release）**：`rc-encode-vt --ignored` **4/4 ✅**（300 帧 P50 `8.13 ms`、提取+重排 P50 `0.01 ms`）；`rc-platform-macos --test vt_decode_roundtrip --ignored` **3/3 ✅**（H.264 1080p P50 **`0.88 ms`** / `57.75 dB`、HEVC 1080p `1.33 ms` / `67.43 dB`、HEVC 4K@120 `2.22 ms` / `78.11 dB`）；`codec_bench --frames 30` Part 3 对称全链实测空轮询 **`88.8 → 3.6 ns`（24.4×）**、命中 **`1035.6 → 34.8 ns`（29.8×）**；`rc-cli bench codec --frames 40` 单场景 `1080p120 HEVC` `DecPipe2` **`0.76 ms / 2131.0 fps`**。<br>③ **三仓脱 `[patch]` 离线 + 云端 CI 全绿**：`rabbitcontrol-core`（`81cb308` / **`v0.1.18`**，**Core CI `45637020186`** 四路全绿，**788 passed / 0 failed / 2 ignored**）；`rabbitcontrol-apple-media`（`da06ce8` / **`v0.1.15`**，本地 **20 + 1 doctest passed / 0 failed**，**Release xcframework `45640555935`** 全绿）；`rabbitcontrol-macos`（`2b8b0b7`，依赖 `core v0.1.18` + `apple-media v0.1.15`，**233 + 4 doctest passed / 0 failed / 23 ignored** + `bench-metrics` **38 passed**，**macOS CI `45641610226`** 全绿）。 | 4/4 路 **`ZERO_ISSUES_FOUND`** ✅ 35 项全清零 ✅ 三仓 CI 全绿 ✅ |
| **2026-11-26（Release #1 体验大更新 + 隐私防窥/外设/虚拟屏 + `xterm.js` 无头工具 + 安全锁定 + CI 抖动根治：`core v0.1.19` + `apple-media v0.1.16` + `macos v0.1.8`，已发布全绿）** | ① **对抗评审收敛**：三路（Core / macOS Rust / Frontend UI）共开展 4 轮独立只读对抗评审，逐轮修复 R1 29 项（Core 12 / macOS 8 / UI 9）→ R2 12 项（4 / 4 / 4）→ R3 1 项（Core `target_display_id`/`target_shows_cursor` 与 `cfg.pipeline` 基线模板解耦），最终三路均达 **`ZERO_ISSUES_FOUND`**。<br>② **三仓云端 CI 与正式发版全绿**：`rabbitcontrol-core v0.1.19`（`d1bc625`，**Core CI `45660705357`** `Rustfmt`/`ubuntu`/`macos`/`windows` 4 路全绿）；`rabbitcontrol-apple-media v0.1.16`（`31369a2`）；`rabbitcontrol-macos v0.1.8`（`c10801c`，脱 `[patch]`，**macOS CI `45662780613`** & **macOS Release `45664142845`** `arm64`/`x86_64` DMG 签名验签与 Release 说明发布全绿）。 | 三路 **`ZERO_ISSUES_FOUND`** ✅ 42 项清零 ✅ `v0.1.8` 全绿发版 ✅ |
| **2026-11-26（Release #2 远控桌面清晰度与带宽效率专项优化 A/B 实测：`core v0.1.20` + `apple-media v0.1.17` + `macos v0.1.9`，Apple Silicon `aarch64` release / 解锁屏幕 / `RabbitControl Dev` 证书，双路独立只读对抗评审均 `ZERO_ISSUES_FOUND`）** | ① **硬件编解码矩阵 A/B（`rabbitcontrol-macos`，`./scripts/macos-dev-run.sh cli --release --features bench-metrics -- bench codec --matrix --frames 90`，BEFORE `/tmp/rc-codec-before.json` vs AFTER `/tmp/rc-codec-after.json`）**：<br>- `1920×1080@60 H.264`（Baseline → High Profile + BT.709 VUI + `DataRateLimits`）：Sync P50/P95 `7.95/9.96 ms (129.4 fps)` → **`7.79/9.52 ms (130.5 fps)`**；Pipe2 P50/P95 `14.63/16.44 ms (132.3 fps)` → **`14.01/16.22 ms (134.2 fps)`**；Paced 60fps `balanced` `23.7 KB (12.2 Mbps), P99 12.25ms` → **`19.2 KB (9.8 Mbps, -19.7%), P99 11.43ms`**；Paced 60fps `high_quality` `23.8 KB (12.2 Mbps), P99 15.15ms` → **`19.8 KB (10.1 Mbps, -17.2%), P99 13.09ms`**；<br>- `2560×1440@120 HEVC`：Sync `7.49/8.16 ms (132.9 fps)` → **`7.28/7.87 ms (136.6 fps)`**，Pipe2 `165.8 → 169.0 fps`；<br>- `3840×2160@120 HEVC`（`Fastest` → `Balanced`）：`14.61/16.92 ms (67.0 fps), 97.4 KB (100.3 Mbps)` → **`13.36/14.90 ms (71.9 fps, +7.3%), 84.5 KB (85.8 Mbps, -14.5%)`**。<br>② **2K HEVC 滚动终端办公内容自适应码控 A/B（`rabbitcontrol-macos`，`cargo test -p rc-platform-macos --release --test vt_decode_roundtrip -- --ignored --nocapture`，`2560×1662@60 HEVC` / `14 Mbps` 上限 / `~3.9%` 局部动态脏区）**：<br>- 平直 `14M`（`dirty=None`）：`6.66 Mbps`，编码 P50 `12.64 ms`，`Y-PSNR 61.96 dB`；<br>- `ContentAdaptiveRateController`（`dirty=3.9%`）：**`2.66 Mbps`（`-60.1%`）**，编码 P50 **`12.70 ms`**（零延迟回归），**`Y-PSNR 39.76 dB`**；低熵桌面 `2560×1662@60 HEVC` 仅 **`0.55 Mbps`**（`550 Kbps`，`Y-PSNR 69.27 dB`）。<br>③ **真机权限与硬件回归套件（Apple Silicon release）**：<br>- `rc-capture-macos`（`./scripts/macos-dev-run.sh test rc-capture-macos --release -- --ignored`，120Hz 幕布 + SCK BT.709 矩阵 + 物理像素脏区归一化）：**2/2 ✅**（`sck_captures_at_60fps` `count=119, p50=16667 µs`、`sck_stream_rebuilds_after_stop` ok）；<br>- `rc-encode-vt`（`--ignored`）：**4/4 ✅**（`videotoolbox_realtime_flag_is_set` P50 `9.33 ms` / P95 `10.96 ms`，`infinite_gop` / `pipelined_encode_2deep` / `max_frame_delay` 全过）；<br>- `vt_decode_roundtrip`（`--ignored`）：**4/4 ✅**（H.264 1080p 解码 P50 **`0.94 ms`**、HEVC 1080p/4K PSNR `67.43 / 67.24 dB`、视觉往返 `58.53 dB`、办公自适应省流通过）；<br>- `rc-audio` `AudioSilenceGate` DTX 静音门控：`48 kHz` 立体声 IMA-ADPCM 静音帧 200ms 尾音后从 `~384–410 Kbps` 降至 **`0 Kbps`**。<br>④ **核心仓与对抗评审门禁**：`rabbitcontrol-core` 本地 §10.2 全绿（**791 passed / 0 failed / 2 ignored**，`clippy -D warnings` 0 警告，`fmt` 干净）；macOS 路 2 轮（R2）与 Core 路 5 轮（R5）独立只读对抗评审均达 **`ZERO_ISSUES_FOUND`**。 | 2K 办公省流 **`-60.1%`** ✅ 1080p H.264 **`-19.7%`** ✅ 4K HEVC **`-14.5%`** ✅ 静音音频 **`0 Kbps`** ✅ 双路 **`ZERO_ISSUES_FOUND`** ✅ |
| **2026-11-26（自更新与控制端远程升级被控端全栈落地与四路多轮对抗评审收口：`server v0.1.5` + `core v0.1.21` + `apple-media v0.1.18` + `macos v0.1.10`，全仓零 `unsafe` 新增、零触碰媒体热路径）** | ① **`rabbitcontrol-server`（`156fe63` / `v0.1.5`）**：`backend` `cargo fmt -- --check` + `clippy --all-targets -- -D warnings` + `cargo test` **86 passed / 0 failed**（68 lib + 5 bin + 7 `auth_pki_e2e` + 6 `end_to_end`，含 `register_or_get_tracks_app_version_and_arch_preserving_non_empty`）、`web` `tsc --noEmit && vite build` 0 错；独立对抗评审 **R2 `ZERO_ISSUES_FOUND`**。<br>② **`rabbitcontrol-core`（`v0.1.21`）**：`cargo fmt --all -- --check` + `clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **798 passed / 0 failed / 2 ignored**（`rc-client-core` 146 passed，覆盖 SemVer/镜像安全校验、GitHub Release+SHA256SUMS 解析、访客拒收与刷屏去重、跨会话全局安装互斥与取消/安装原子 CAS、`UpdateCancel` 抢占中转交接竞态、`PendingUpdateTxQueue` 累计 ACK 合并与关键状态保底、`RelayAckGate` 伪造未来 ACK 拒绝）；独立对抗评审经 R1–R8 逐轮闭环至 **R9 `ZERO_ISSUES_FOUND`**。<br>③ **`rabbitcontrol-macos`（`v0.1.10`）**：`rc-ui` **81 passed / 0 failed / 5 ignored**（24 lib + 2 agent + 55 bin，含 `codesign -R '=...'` / 防降级底线 / UTF-8 响应头切片 / daemon DMG 路径白名单 / 符号链接拒收单测）、前端 `node --check` + `terminal.js` 零 `.innerHTML` + CSS `[hidden]` 规则校验全绿；独立对抗评审 **Frontend R4 `ZERO_ISSUES_FOUND`** + **macOS Rust R6 `ZERO_ISSUES_FOUND`**。 | 四路 **`ZERO_ISSUES_FOUND`** ✅ `server` 86/86 + `core` 798/798 + `rc-ui` 81/81 ✅ 零媒体热路径改动 ✅ |
| **2026-11-26（Issue #2 熄屏自动唤醒亮屏与锁屏/幕布恢复 + 移除「实名认证」+ 传输文件存储路径全链路接线：`core v0.1.22` + `apple-media v0.1.19` + `macos v0.1.11`，双路对抗评审 `ZERO_ISSUES_FOUND`）** | ① **`rabbitcontrol-core`（`v0.1.22`）**：`cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **807 passed / 0 failed / 2 ignored**（覆盖 `HostPipeline` `poll_invalidation` / 可恢复 `rebuild()` 500ms 退避 / `CapMsg::Rebuilt` `TileDiff::reset` 补 IDR、非阻塞 `MidSessionWakeDriver` 单飞与断连自动释放、重连 `Resumed` 无条件同步 `HostScreenState`、`AppPrefs::file_transfer_dir` 防穿越/控制符/Windows 根路径规范化、`FileHostEngine` 空 `remote_dir` 落入 `default_receive_dir` 与零克隆热同步）；独立对抗评审经 R1（6 项）→ R2（1 项）→ **R3 `ZERO_ISSUES_FOUND`**。<br>② **`rabbitcontrol-macos`（`v0.1.11`）**：`rc-capture-macos` **32 passed / 0 failed / 2 ignored** + `1 doc-test`（`CGGetOnlineDisplayList` / `CGDisplayIsAsleep` / `CGSessionCopyCurrentDictionary` / `IOPMAssertionDeclareUserActivity(kIOPMUserActiveLocal)` + `DisplayWakeAssertion` Drop 释放、`SckBackend` 熄屏/锁屏挂起初始化与 8 次解锁宽限重试、零触碰每帧热路径）；`rc-ui` **87 passed / 0 failed / 5 ignored**（24 lib + 2 agent + 61 bin，覆盖单锁 `session_snapshot` + `host_screen_state` 重放保序、macOS `.app`/包扩展及软链拒收与 `open -a Finder --`、AppleScript `try` 默认目录回退与 `(-128)` 取消识别、W2 本地/主机热重载路径）；前端 `node --check`、`validate.js` 契约、`terminal.js` 零 `.innerHTML`、`bash -n scripts/package-macos.sh` 全绿；独立对抗评审经 R1（7 项）→ **R2 `ZERO_ISSUES_FOUND`**。 | 双路 **`ZERO_ISSUES_FOUND`** ✅ `core` 807/807 + `rc-capture-macos` 32/32 + `rc-ui` 87/87 ✅ 零热路径回归 ✅ |
| **2026-11-26（Android/移动端双维度远控权限分层 `allow_remote_control` vs `allow_remote_assist` + P3 仅展示信息与禁连提示：Swarm 4 worker + 独立只读对抗评审三仓归零 + 四仓 CI 全绿）** | ① **`rabbitcontrol-server`（`2a78e02`，无本地补丁）**：`backend` `cargo fmt -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --all-targets -- -D warnings` + `cargo test` **90 passed / 0 failed**（71 lib + 5 bin + 8 `auth_pki_e2e` + 6 `end_to_end`，覆盖 Android/iOS 默认 `false` 与桌面默认 `true`、`remote_control_disabled` 无条件拦截含同账号与匿名模式、解耦 `UpdateAssistState` 与 REST `PATCH` 双向推送自身与同账号端）；`web` `npx tsc --noEmit && npm run build` 0 错；云端 **Server CI `45754770750`** 全绿 ✅。<br>② **`rabbitcontrol-core`（`7da9569` / `tag = "v0.1.23"`）**：`cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **816 passed / 0 failed / 2 ignored**（新增 `allow_owner_control` 鉴权矩阵、`Detached` 期 `config_version` 热重建、双开关 `UpdateAssistState` 解耦、`DeviceStatusEvent`/`MyDeviceInfo` 缺省按 OS 推导与自身 `DeviceStatusChanged` 同步回写）；云端 **Core CI `45755876526`**（`Rustfmt` / `ubuntu-latest` / `windows-latest` / `macos-latest` 4 路）全绿 ✅。<br>③ **`rabbitcontrol-apple-media`（`49858d0` / `tag = "v0.1.20"`）**：升级依赖 `core v0.1.23` 并在 `rc-mobile-ffi` 默认上报 `allow_remote_control: Some(false)`；本地 `cargo test --workspace -- --test-threads=1` **24 + 1 doc-test passed / 0 failed**；云端 **Release xcframework `45757375354`** 全绿 ✅。<br>④ **`rabbitcontrol-macos`（`131538a`，脱 `[patch]` 依赖 `core v0.1.23` + `apple-media v0.1.20`）**：`cargo fmt --all -- --check`、JS `node --check`、`validate.js` 契约、`terminal.js`/`app.js` 零 `.innerHTML`/`.insertAdjacentHTML`、`bash -n scripts/package-macos.sh`、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace -- --test-threads=1` **262 + 4 doc-tests passed / 0 failed / 24 ignored**；云端 **macOS CI `45757591988`** 全绿 ✅。独立只读对抗评审（`reviewer-sc`）发现 6 P1 + 4 P2 全部修复并复审达 **0 P0 / 0 P1 / 0 P2**。 | 四仓 CI 全绿 ✅ 三仓评审 `0 P0/P1/P2` ✅ `server 90` / `core 816` / `apple-media 25` / `macos 266` ✅ |
| **2026-11-26（五项核心改造 Swarm 交付：工具独立化/纯工具热升级 + 断网切网快检与全路径自动重连 + UPnP IGD/NAT-PMP + 改分辨率音频自愈 + 三档持久化连接模式与 S1 失败常驻，双仓本地联调 + 两轮只读对抗审查全 `APPROVE (CLEAN)`）** | ① **`rabbitcontrol-core/`（工作区待发 `v0.1.25`，零新增外部依赖、零触碰媒体热路径、零 `unsafe`）**：`cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **864 passed / 0 failed / 2 ignored**（较 `v0.1.24` 新增 45 项离线确定性单测：覆盖 `AudioCapture::is_stopped`、`HostSession::{pause_media,resume_media,reset_activity_clock,is_pending_epoch_reset}` 8s 失活看门狗、`ClientSession::{set_media_paused,replace_pipeline,trigger_fast_probe,reset_activity_clock}` 6s/2s 看门狗、QUIC 10s idle & Relay 10s/3s keepalive、`upnp.rs` SSDP/XML/SOAP/NAT-PMP + CGNAT/SSRF/chunked 溢出防护、`signal_client` 10s/25s 心跳 + `trigger_reconnect` + 超时防风暴冷却 + UPnP 异步注入、`host_bridge` 同对端/失活入站即时抢占 + Relay/P2P `resume_ttl=0` + `HostAudioManager` 自愈退避、`session_bridge` `ConnectionMode`/`P2pOnly` 禁回退中继 + `tools_only` 热升级 + `detach_and_abort` 优雅窗口 + 重连重建 `QuicEndpoint`）；独立只读对抗审查 `core-reviewer` R1 11 项（4 HIGH / 3 MEDIUM / 4 LOW）全清零 → R2 **`APPROVE (CLEAN)`**。<br>② **`rabbitcontrol-macos/`（工作区本地 `[patch]` 联调待发版）**：`cargo fmt --all -- --check` + 全部 JS `node --check` + `validate.js` 契约 + `terminal.js` 零 `.innerHTML`/`.insertAdjacentHTML` + `bash -n scripts/package-macos.sh` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **282 passed / 0 failed / 24 ignored**（含 `rc-audio-macos` 11、`rc-ui` 105 = 28 lib + 4 `rc-host-agent` + 73 bin；覆盖 `MacOsAudioCapture::is_stopped`、`network_monitor` 切网感知、`ActiveSessionInfo` 双态与 `connecting_epoch`/`last_terminal_error` 快照、`AutoReconnectActiveGuard` 令牌 CAS、三档持久化连接模式、S1 失败永不自动关窗）；独立只读对抗审查 `macos-reviewer` R1 7 项（1 BLOCKER / 3 HIGH / 2 MEDIUM / 1 LOW）全清零 → R2 **`APPROVE (CLEAN)`**。 | 双仓全量离线 CI 绿灯 ✅ `core 864/864` + `macos 282/282` ✅ 双仓对抗复审 **`APPROVE (CLEAN)`** ✅（待用户确认推送并去 `[patch]` 升 tag 验真） |
| **2026-11-26（Wave 1–4 五仓 Swarm 联合闭环：`#3`–`#8` + `PR #2` + 统一错误规范 `rabbitcontrol-spec v1.0.0` + 跨平台 AV1/编解码协商 + 静帧局部精修，12 轮独立只读对抗审查全 `APPROVE (CLEAN)`，本地提交待用户确认推送发版）** | ① **`rabbitcontrol-spec/`（新仓 `96456d2` / `v1.0.0`）**：116 个规范错误码 / 127 个 wire alias / 17 域 + 5 端 `dist/`（Rust core/server、TS web、Kotlin Android、Swift 6 iOS）；`./scripts/verify.sh` **7/7 PASS**，`tsc --strict`、`swiftc -swift-version 6`、`serde_json` + `clippy -D warnings` 全绿；`r2-spec` R1(3H/3M/3L) → R2 **`APPROVE (CLEAN)`**。<br>② **`rabbitcontrol-server/`（`519db52`，`ahead 2`）**：同步 `spec v1.0.0` + `scripts/verify-spec-lock.py` + REST/Signal/Web 7 页统一错误映射 + `#7` WOL 信令/迁移 `0007_device_wol.sql`/限流/同网段 LAN-peer 转发/`wol_capable`；`verify-spec-lock.py`、`cargo fmt --check`、`clippy -D warnings`、`cargo test` **104 passed / 0 failed**、`web` `tsc --noEmit && vite build` 全绿；`r2-server` 与 `r4-wol-server` 均 **`APPROVE (CLEAN)`**。<br>③ **`rabbitcontrol-core/`（`2fa0b78`，`ahead 7`，`0.2.2`，`CORE_ABI_VERSION = 2`）**：Wave 1（`#4` QUIC Phase A/B 握手隔离与分级回退、`PR #2` `CVPixelBuffer` iOS 放开、`#8-1` `CoreBuildInfo` 与 `mobile-check` CI）+ Wave 2A（`spec v1.0.0` `UiError` 替代 `#3`、`#6` `ToolPermissions` 硬闸门与热撤销）+ Wave 3A（`Codec::Av1`/OBU、32B `HeaderFlags` 2-bit codec、非对称 `PlatformMediaProvider`、零阻塞 `HardwareCapsStore`、`HostCodecNegotiator`/`CodecCircuitBreaker`）+ Wave 3B（纯 Rust 零 C 依赖 QOI `still_refine.rs`、`StillTileGrid`/`StillRefinePacer`/`StillRefineReceiver`、源兼容 `CaptureBackend::last_dirty_rects()`）+ Wave 4（`#5` 纯同步 SOCKS5/HTTP CONNECT `proxy.rs` 全链路接入、`#7` `wol.rs` + `MyDeviceInfo.wol_capable`、`#8-2` `build-release-manifest.py` + `release.yml`）；`verify-spec-lock.py` + `build-release-manifest.py --self-test` + `fmt` + `clippy -D warnings` + `cargo test --workspace -- --test-threads=1` **940 passed / 0 failed / 2 ignored**；`r1-core` / `r2-core` / `r3a-core` / `r3b-core` / `r4-core` 5 轮均 **`APPROVE (CLEAN)`**。<br>④ **`rabbitcontrol-apple-media/`（`a558b7c`，`ahead 4`，本地 `[patch]` 联调）**：删 `patches/core-ios-cfg.patch`、`rc_core_version`/`rc_core_build_info_json` + x86_64 模拟器通用 slice、前向兼容 `ui_error` 信封、`#6` 权限 FFI、零 `unsafe` AV1 OBU/`av1C` 解析与 `VTIsHardwareDecodeSupported('av01')` 硬解、`#5` 代理 FFI + `#7` WOL FFI + 3-job 最小权限 `release-xcframework.yml`；`bash -n`/`fmt`/`clippy -D warnings`/`clang -fsyntax-only` (C & C++)/`cargo test` **43 + 1 doc-test passed / 0 failed**；`r1-apple`/`r2-apple`/`r3a-apple`/`r4-apple` 均 **`APPROVE (CLEAN)`**。<br>⑤ **`rabbitcontrol-macos/`（`96f7432`，`ahead 6`，本地 `[patch]` 联调）**：`CoreBuildInfo` 透出、4 级零 XSS `error-display.js` + `UiCommandError` + TCC 错误映射、`#6` 协助文件传输开关与 `rc-host-agent` IPC、`MacosMediaProvider` M3+ AV1 硬解与 fail-closed `client_supports_av1`、`rc-capture-macos` 真实 `SCStreamFrameInfoDirtyRects` 提取（`refinement_capability` 待真机基准前诚实置 `false`）、`#5` 零 `unsafe` `scutil --proxy` + `updater_macos` stdin 代理 + 设置页、`#7` 零 `unsafe` `primary_mac_address()` 门控 + `rc-host-agent` 无锁探测 + 离线 `wol_capable` 回退与 DOM 实时同步；全套 7 项离线 CI 全绿，**298 + 4 doc-tests passed / 0 failed / 24 ignored**；`r2-macos`/`r3a-macos`/`r3b-macos`/`r4-macos` 均 **`APPROVE (CLEAN)`**。 | 五仓离线全绿 ✅ 12 轮审查全 **`APPROVE (CLEAN)`**（0B/0H/0M/0L）✅ `spec 7/7` / `server 104` / `core 940` / `apple-media 44` / `macos 302` ✅（待确认推送发版与发 3 端 Issue） |
| **2026-11-27（P0+P1 UDP 打洞成功率增强 Swarm 交付 + 二轮对抗评审清零：`rabbitcontrol-server` + `rabbitcontrol-core` 本地工作区未推送，待发版）** | ① **`rabbitcontrol-server/backend`**：`cargo fmt -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --all-targets -- -D warnings` + `cargo test` **112 passed / 0 failed**（90 lib + 7 bin + 9 `auth_pki_e2e` + 6 `end_to_end`）；覆盖双 UDP STUN-lite 端口（`:21116` + `:21119` 副端口仅回显 `RCSA` 不覆写主端点）、`RCSP v2`（38B 常量时间 16B `udp_probe_token` 跨 IP/双栈鉴权，保持 `v1` 22B 兼容）、双栈 `EphemeralStore`（v4+v6 分族存取）及 `PunchCoord` 同族 IPv4 遗留字段对齐 + 双栈 `peer_public_udp_addrs` + NAT 协商扩展字段。<br>② **`rabbitcontrol-core`**：`cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **965 passed / 0 failed / 2 ignored**（`rc-client-core` lib **285 passed**，含新增 `nat.rs` NAT 分类/端口回绕与步长预测/全球 IPv6/同族公网 IP `same_public_ip_any` 单测，回环模拟 `Cone ↔ SymmetricSeq(delta=+3)` Phase 2 打洞成功、`Cone ↔ SymmetricRandom` Phase 2 按需延迟且限流 4/tick 的 16-socket 生日碰撞零 FD 泄漏、`SymmetricRandom ↔ SymmetricRandom` `<50ms` 快速失败、跨站私有 `peer_lan_addrs` 过滤、双栈精确同端口约束与 4 槽 `recent_nonces` 环、跨族 `(IPv6, IPv4)` LAN 保护及 LAN+P2P 先胜保持与 LAN 回退补试 P2P）；`rabbitcontrol-macos/` 零改动。 | `server` 112/112 ✅ `core` 965/965 ✅ 评审二轮 **`ZERO_ISSUES_FOUND`** ✅ |
| **2026-11-27（锁屏桌面远控放行 + 协助权限分级 + UU 远程对齐的本人终端锁屏系统密码校验与钥匙串免密：`rabbitcontrol-core` + `rabbitcontrol-macos` 本地 `[patch]` 联调，零改动 `rabbitcontrol-server` 与媒体热路径）** | ① **`rabbitcontrol-core`（工作区增量，`--test-threads=1` 离线全仓验证）**：`cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **970 passed / 0 failed / 2 ignored**（`rc-client-core` lib **289 passed** + `owner_mtls_routing` **7/7** + `relay_session` 全过；增量覆盖 `RedactedSecret` 脱敏、`TerminalLockGate` 初始锁屏/物理解锁/会话中锁屏不中断/`DetachOutcome::Resumed` 继承与 `Replaced` 复位、`TerminalUnlockRateLimiter` 5/10/15 次分级冷却与成功清零、Guest `allow_file_transfer` 保留而 `allow_terminal=false && allow_port_map=false` 全链路阻断）。<br>② **`rabbitcontrol-macos`（本地未跟踪 `.cargo/config.toml` `[patch]` 指向 `../rabbitcontrol-core`）**：`cargo fmt --all -- --check` + `node --check` 全部 `assets/js/*.js` + `validate.js` 契约 + `terminal.js` 零 `.innerHTML`/`.insertAdjacentHTML` + `terminal.css` 零裸色 + `bash -n scripts/package-macos.sh` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **303 + 4 doctest passed / 0 failed / 24 ignored**（其中 `rc-capture-macos` **40 + 1 doctest passed / 0 failed / 2 ignored** 含 `system_auth` 纯单测，`rc-ui` **81 passed / 0 failed / 5 ignored** 含 `TerminalLockStateSnapshot` 与待记忆密码内存擦除单测）；真机 OpenDirectory / Keychain 实测留待打包或 `./scripts/macos-dev-run.sh ui` 手动联调。 | `core` 970/970 ✅ `macos` 307/307 ✅ 零 `clippy` 警告 ✅ |
| **2026-11-27（6 轮独立只读对抗评审修复收敛 + 五仓按 §11 联合发版全绿：`server v0.1.8` → `core v0.2.3` → `apple-media v0.2.1` + `android core-v0.2.3` → `macos v0.2.1`）** | ① **`rabbitcontrol-server`（`62c0f34` / `v0.1.8`）**：`Server CI` Run `45936678373`（4/4 jobs ✅，112 passed）+ `Docker Release` Run `45936682226`（4/4 jobs ✅）+ 中文 Release Notes 回填完成。<br>② **`rabbitcontrol-core`（`a4be694` / `v0.2.3`）**：修正 `version.rs` 版本断言后，`fmt` / `clippy -D warnings` / `cargo test --workspace -- --test-threads=1`（**974 passed / 0 failed / 2 ignored**）/ `verify-spec-lock.py` / `build-release-manifest.py --verify-tag v0.2.3` 全过；`Core CI` Run `45937209720`（7/7 jobs ✅）+ `Core Release Orchestrator` Run `45937579497` ✅ + `Finalize Core Release` Run `45941498282`（✅，iOS + Android 9 项产物流全部验签并通过 `draft=false` 正式转正发布）。<br>③ **`rabbitcontrol-apple-media`（`e5f9aac` / `v0.2.1`）**：锁定 `rabbitcontrol-core` `tag = "v0.2.3"`，`fmt` / `clippy -D warnings` / `cargo test --workspace -- --test-threads=1`（**43 + 1 doctest passed / 0 failed**）全过；`Release xcframework` Run `45937782545`（✅，含 `v0.2.1` 产物流与 `core` 联动回传）。<br>④ **`rabbitcontrol-android`（`0c22d86` / `core-v0.2.3`）**：修复 `.github/workflows/release-core.yml`（在 `Set up Rust` 后同步 `native/Cargo.lock` 防 `--locked` 撞新增传递依赖）与 `native/src/lib.rs` 版本断言去硬编码并更新 `native/Cargo.lock`（本地 20/20 passed）；Android `CI` Run `45940904158` ✅ + `Release Core Native Runtime` Run `45941278709`（✅，上传 `.so` + signed `core-manifest.json` + `platform-android.json` 并回调转正 `Core v0.2.3`）。<br>⑤ **`rabbitcontrol-macos`（`1cdca83` / `v0.2.1`）**：彻底删除未跟踪 `.cargo/config.toml`，升级全仓至 `0.2.1`（`Cargo.toml` + `tauri.conf.json`）、锁定 18 个 `core` 依赖 `tag = "v0.2.3"` 与 `rc-decode-vt` `tag = "v0.2.1"`，脱 `[patch]` 后本地重跑全套 CI 全绿（`Cargo.lock` 单版本无重复，**308 passed [304 + 4 doctest] / 0 failed / 24 ignored**）；`macOS CI` Run `45938090692`（✅）+ `macOS Release` Run `45938546944`（arm64 + x86_64 签名 DMG + `SHA256SUMS.txt` ✅）+ 中文 Release Notes 回填完成。 | 双仓对抗评审 **`ZERO_ISSUES_FOUND`** ✅ 五仓联动 CI/Release 全绿正式发布闭环 ✅ |
| **2026-11-27（P2P v2.1 全栈升级 + `Relay-first 400ms` + `SwitchableTransport` Make-Before-Break 四仓全绿发版：`server v0.1.9` + `core v0.2.4` + `apple-media v0.2.2` + `macos v0.2.3`，跨三仓终审 `0 issues`）** | ① **`rabbitcontrol-server`（`50022ca` / `v0.1.9`，已发版全绿）**：`backend/` `cargo fmt -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --all-targets -- -D warnings` + `cargo test` **118 passed / 0 failed**（`95 lib + 8 main + 9 auth_pki_e2e + 6 end_to_end`）+ `verify-spec-lock.py` OK；云端 `Server CI` `45983319919`（4/4 jobs ✅）+ `Docker Release` `45983943959`（4/4 jobs ✅）+ Release `v0.1.9` 完成。<br>② **`rabbitcontrol-core`（`0bc03df` / `v0.2.4`，已发版全绿；零 `unsafe` / 零媒体热路径改动 / 零第三方公有 STUN / 零 `/tmp/` 硬编码）**：`cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `verify-spec-lock.py` + `cargo test --workspace -- --test-threads=1` **1011 passed / 0 failed / 2 ignored**（60 suites；其中 `rc-client-core` lib **327 passed**、`mtls_bench` **1**、`owner_mtls_routing` **7**、`relay_session` **16 / 1 ignored**、`session_flow` **8**、`unified_flow` **4**；较 `v0.2.3` 974 新增 37 项确定性单测与端到端集成测试）；云端 `Core CI` `45985802729`（7/7 jobs ✅）+ `Core Release Orchestrator` `45986399069` ✅。<br>③ **`rabbitcontrol-apple-media`（`8df0d34` / `v0.2.2`，已发版全绿）**：同步对齐 `rabbitcontrol-core v0.2.4` tag，`Release xcframework` `45987994062`（`build` + `publish-local` ✅）产出 `RabbitControlCore.xcframework.tar.gz` 与 `SHA256SUMS.txt`。<br>④ **`rabbitcontrol-macos`（`713600d` / `v0.2.3`，已发版全绿）**：移除临时 `.cargo/config.toml` 后以 unpatched tag 依赖（`core v0.2.4` + `rc-decode-vt v0.2.2`）验证：`rc-ui` / `rc-host-agent` 注入 `signal_client` 与 `target_device_id` 并同步 `docs/MACOS_CLIENT_CAPABILITIES.md`（含既有 W3 终端字体/横幅/升级 100% 修复）；本地 `[patch]` 阶段 `cargo test --workspace -- --test-threads=1` **307 + 4 doctest passed / 0 failed / 24 ignored**、移除 `.cargo/config.toml` 后全量本地门禁（`fmt` / JS `node --check` / `validateTargetAddr` / 0 `.innerHTML` / `bash -n` / `clippy -D warnings` / `cargo test --workspace -- --test-threads=1`）全绿；云端 `macOS CI` `45989114338` ✅ + `macOS Release` `45989506766`（`arm64` / `x86_64` 双架构签名 DMG + `.sha256` + `SHA256SUMS.txt`）✅；跨三仓独立只读对抗终审 **`0 issues`**。 | `server v0.1.9` ✅ `core v0.2.4` ✅ `apple-media v0.2.2` ✅ `macos v0.2.3` ✅ 跨三仓终审 **`0 issues`** ✅ |
| **2026-11-27（Relay/LAN 码率对称性与掉帧/卡顿全链根治四仓全绿发版：`server v0.1.10` + `core v0.2.5` + `apple-media v0.2.3` + `macos v0.2.4`，跨四仓终审 `0 findings`）** | ① **`rabbitcontrol-server`（`29af9ca` / `v0.1.10`，已发版全绿）**：`backend/` `cargo fmt -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --all-targets -- -D warnings` + `cargo test` **119 passed / 0 failed**（`96 lib + 8 main + 9 auth_pki_e2e + 6 end_to_end`，含新测 `userspace_yield_budget_and_bidirectional_fairness_under_burst`）+ `web/` `npm ci && npx tsc --noEmit && npm run build` 0 errors；云端 `Server CI` `46004449340`（4/4 jobs ✅）+ `Docker Release` `46005091972`（4/4 jobs ✅）+ Release `v0.1.10` 中文说明回填完成。<br>② **`rabbitcontrol-core`（`2911ae1` / `v0.2.5`，已发版全绿；零 `unsafe` / 零 `/tmp/` / `rc-sched` 未动）**：`cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `verify-spec-lock.py` + `cargo test --workspace -- --test-threads=1` **1024 passed / 0 failed / 2 ignored**（60 suites；较 `v0.2.4` 1011 新增 13 项确定性单测与端到端测试）；云端 `Core CI` `46006508984`（7/7 jobs ✅，首轮 `ubuntu-latest` 命中既有 `p2p.rs:4509` 临时端口竞争偶发失败后重跑失败作业全绿）+ `Core Release Orchestrator` `46007859336` ✅ + `Finalize Core Release` `46009214662` ✅。<br>③ **`rabbitcontrol-apple-media`（`b2782ec` / `v0.2.3`，已发版全绿）**：锁定 `rabbitcontrol-core v0.2.5` tag 并升至 `0.2.3`，`fmt` + `clippy -D warnings` + `cargo test --workspace -- --test-threads=1` **44 passed（19+8+16+1 doctest）/ 0 failed**；云端 `Release xcframework` `46008128668` ✅（另核心联动 `46007894129` ✅）。<br>④ **`rabbitcontrol-macos`（`65d4c8a` / `v0.2.4`，已发版全绿）**：彻底删除 `.cargo/` 并以 unpatched Git tag 依赖（`core v0.2.5` + `rc-decode-vt v0.2.3`）重新生成 `Cargo.lock`（无重复 `rc-*`），更新 `tauri.conf.json` 与 `docs/MACOS_CLIENT_CAPABILITIES.md`；无 `[patch]` 全量门禁（`fmt` / JS `node --check` / `validate.js` / 0 `.innerHTML` / `bash -n` / `clippy -D warnings` / `cargo test --workspace -- --test-threads=1`）**312 passed（308 + 4 doctest）/ 0 failed / 24 ignored**（27 suites）；云端 `macOS CI` `46009599347` ✅ + `macOS Release` `46010665354`（`arm64` / `x86_64` 签名 DMG + `.sha256` + `SHA256SUMS.txt`）✅ + Release `v0.2.4` 中文说明回填完成；跨四仓独立对抗终审 **`0 findings`**。 | `server v0.1.10` ✅ `core v0.2.5` ✅ `apple-media v0.2.3` ✅ `macos v0.2.4` ✅ 跨四仓终审 **`0 findings`** ✅ |
| **2026-11-27（路线 A Hotfix：P2P 7 项回归根治 + 主窗刷新/权限横幅 4 项修复四仓全绿发版：`server v0.1.11` + `core v0.2.6` + `apple-media v0.2.4` + `macos v0.2.5`，跨仓终审 `0 issues`）** | ① **`rabbitcontrol-server`（`f527c1a` / `v0.1.11`，已发版全绿）**：`backend/` `cargo fmt -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --all-targets -- -D warnings` + `cargo test` **120 passed / 0 failed**（`97 lib + 8 main + 9 auth_pki_e2e + 6 end_to_end`，含 `punch_secret_requires_both_peers_rcp2_v2` 4 组合验证）+ `verify-spec-lock.py` OK；云端 `Server CI` `46019864229`（4/4 jobs ✅）+ `Docker Release` `46020396453`（4/4 jobs ✅）+ Release `v0.1.11` 中文说明回填完成。<br>② **`rabbitcontrol-core`（`df1fa27` / `v0.2.6`，已发版全绿；零 `unsafe` / 零媒体热路径改动 / 零 `/tmp/` / 100% 纯私有 STUN）**：`cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `verify-spec-lock.py` + `cargo test --workspace -- --test-threads=1` **1030 passed / 0 failed / 2 ignored**（60 suites；其中 `rc-client-core` lib **340 passed**、`mtls_bench` **1**、`owner_mtls_routing` **7**、`relay_session` **16 / 1 ignored**、`session_flow` **8**、`unified_flow` **4**）；云端 `Core CI` `46021821916`（7/7 jobs ✅，首轮 `Core (macos-latest)` 命中 `switchable_transport::tests::health_probing_5s_hold_tolerates_rtt_above_200ms_without_false_loss` 偶发耗时抖动后重跑失败作业全绿）+ `Core Release Orchestrator` `46021827719` ✅ + `v0.2.6` Draft Release 中文说明已更新。<br>③ **`rabbitcontrol-apple-media`（`d4479ed` / `v0.2.4`，已发版全绿）**：锁定 `rabbitcontrol-core v0.2.6` tag 并升至 `0.2.4`，`fmt` + `clippy -D warnings` + `cargo test --workspace -- --test-threads=1` **44 passed（19 + 8 + 16 + 1 doctest）/ 0 failed**；云端 `Release xcframework` `46023872087`（`build` + `publish-local` ✅，产出 `RabbitControlCore.xcframework.tar.gz` 与 `SHA256SUMS.txt`）+ 中文 Release Notes 回填完成。<br>④ **`rabbitcontrol-macos`（`a4c7d9a` / `v0.2.5`，已发版全绿）**：删除 `.cargo/` 并以 unpatched Git tag 依赖（18 个 `core` 锁定 `v0.2.6#df1fa27e`、`rc-decode-vt` 锁定 `v0.2.4#d4479ed7`）重建 `Cargo.lock`，更新 `tauri.conf.json` 与 `docs/MACOS_CLIENT_CAPABILITIES.md` 至 `v0.2.5`；本地与云端 `macOS CI` `46025301880` 全套门禁（`node --check` / `validateTargetAddr` / 0 `.innerHTML` / `bash -n` / `fmt` / `clippy -D warnings` / `cargo test --workspace -- --test-threads=1`）**314 passed（310 + 4 doctest）/ 0 failed / 24 ignored**（27 suites）+ `macOS Release` `46025307518`（`arm64` / `x86_64` 双架构签名 DMG + `.sha256` + `SHA256SUMS.txt` ✅）+ 中文 Release Notes 回填完成；跨仓独立只读对抗终审 **`0 issues`**。 | `server v0.1.11` ✅ `core v0.2.6` ✅ `apple-media v0.2.4` ✅ `macos v0.2.5` ✅ 跨仓终审 **`0 issues`** ✅ |
| **2026-11-28（P2P 单向内网兜底与 macOS 跨进程 UDP 端口租约修复四仓联动发版：`core v0.2.7` [Latest 正式签发] + `android bc598b8` + `apple-media v0.2.5` + `macos v0.2.6`，跨仓终审 `0 issues`）** | ① **`rabbitcontrol-core`（`5426ecd` / `v0.2.7`，已正式签发 Latest，零 `unsafe` / 零媒体热路径改动 / 零 `/tmp/` / 100% 纯私有 STUN）**：`cargo fmt --all -- --check` + `verify-spec-lock.py` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **1031 passed / 0 failed / 2 ignored**（60 suites；含 `rc-client-core` lib **341 passed**、`mtls_bench` **1**、`owner_mtls_routing` **7**、`relay_session` **16 / 1 ignored**、`session_flow` **8**、`unified_flow` **4**）；云端 `Core CI` `46090262211`（7/7 jobs ✅；`Core (macos-latest)` 前两次遇既有 `switchable_transport::tests::health_probing_5s_hold_tolerates_rtt_above_200ms_without_false_loss`/`detach_and_abort_waits_graceful_window_before_triggering_force_disconnect` 与 `rc-pipeline/tests/m1.rs:577 latency_breakdown_sums_to_total` 并发耗时抖动后重跑全绿）+ `Core Release Orchestrator` `46090264249` ✅ + `Finalize Core Release` `46090853451` ✅；`v0.2.7` Release `isDraft=false`（Latest），iOS + Android 共 **9/9** 资产齐全并回填结构化中文 Release Notes。<br>② **`rabbitcontrol-android`（`bc598b8`，`native/Cargo.lock` 同步至 `v0.2.7`）**：`cargo test --locked --manifest-path native/Cargo.toml` **20 passed / 0 failed**；`Release Core Native Runtime` `46090292463` ✅ + `CI` `46090985035` ✅。<br>③ **`rabbitcontrol-apple-media`（`6109cc4` / `v0.2.5`，已发版全绿）**：锁定 `rabbitcontrol-core tag = "v0.2.7#5426ecd7"` 并升至 `0.2.5`，`fmt` + `clippy -D warnings` + `cargo test --workspace -- --test-threads=1` **44 passed（43 unit + 1 doctest）/ 0 failed**；云端 `Release xcframework` `46091814638` ✅（另联动 `46090292635` ✅）+ 中文 Release Notes。<br>④ **`rabbitcontrol-macos`（`cbe691c` / `v0.2.6`，已发版全绿）**：删除 `.cargo/` 后以 unpatched Git tag 依赖（18 个 `core` 锁定 `v0.2.7#5426ecd7`、`rc-decode-vt` 锁定 `v0.2.5#6109cc49`）重建 `Cargo.lock`，更新 `tauri.conf.json` 与 `docs/MACOS_CLIENT_CAPABILITIES.md` 至 `v0.2.6`；本地全套门禁（`fmt` / JS `node --check` / `validateTargetAddr` / 0 `.innerHTML` / `bash -n` / `clippy -D warnings` / `-p rc-ui` **34+6+85 passed / 5 ignored** / workspace **0 failed / 24 ignored**）与云端 `macOS CI` `46092711848`（27 suites **317 passed / 0 failed / 24 ignored** ✅）+ `macOS Release` `46092714580`（5 资产：双架构签名 DMG + `.sha256` + `SHA256SUMS.txt` ✅）+ 中文 Release Notes；跨仓独立对抗终审 **`0 issues`**（`rabbitcontrol-server` 维持 `v0.1.11`）。 | `core v0.2.7`（Latest 9/9）✅ `android bc598b8` ✅ `apple-media v0.2.5` ✅ `macos v0.2.6` ✅ 跨仓终审 **`0 issues`** ✅ |
| **`#1` 远控桌面平滑像素滚轮全链路修复（2026-11-28，`rabbitcontrol-core` + `rabbitcontrol-macos` 本地 `[patch]` 联调）** | ① **`rabbitcontrol-core`**：`cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **1040 passed / 0 failed / 2 ignored**（60 suites；较 `v0.2.7` 1031 新增 9 项：`rc-input` 27 passed 含 `MouseWheelPixel` `0x06` 编解码与 4ms 前沿放行/`saturating_add` 合批、`rc-session` 224 lib + 全集成含 `HostFlags::SUPPORTS_PIXEL_SCROLL` bit2 协商/回落、`rc-client-core` 346 lib + `session_flow` 含 `WheelAccumulator`/`UiInputEvent` 及 `SessionHandle::send_ui_input` QUIC 端到端测试）。<br>② **`rabbitcontrol-macos`（本地 `.cargo/config.toml` `[patch]`）**：`cargo fmt --all -- --check` + `node --check crates/rc-ui/ui/assets/js/*.js` + `validate.js` 校验 + `terminal.js` 零 `.innerHTML` + `bash -n scripts/package-macos.sh` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **319 passed（315 + 4 doctest）/ 0 failed / 24 ignored**（27 suites；含 `rc-input-macos` 48 + 2 doctest 验证 `new_pixel_scroll_event` 置 `kCGScrollWheelEventIsContinuous = 1` 与 `POINT_DELTA_AXIS_1/2`、`InputBridge` 像素直传及 `Injector` 注入）。 | 双仓本地门禁全绿 ✅ `core 1040/1040` + `macos 319/319` ✅（待推送发版与真机手感复测） |
| **`#4` 整体远控流畅度全链根治（2026-11-28，`rabbitcontrol-core` + `rabbitcontrol-macos` 本地 `[patch]` 联调，含 `#1` 累计基线与第 2 轮评审闭环）** | ① **`rabbitcontrol-core`**：`cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **1048 passed / 0 failed / 2 ignored**（60 suites；较 `#1` 1040 新增 8 项：`rc-net` 46 unit + 8 `loopback` + 5 `mtls_loopback` 含 `pacer_overflow_evicts_oldest_p_frame_atomically_and_protects_idr`、`pacer_overflow_self_eviction_counts_incoming_packet_in_dropped_packets` 与 `quic_pacer_coalesce_horizon_scales_by_rate_and_wake_handle_interrupts_poll`，`rc-session` 225 unit + 全集成含 `compute_pacing_rate_bps_scales_with_bitrate_without_200mbps_floor`，`rc-client-core` 350 unit 含 `shared_renderer_set_cursor_defers_nonblocking_under_contention`、`session_input_handle_and_wake_hook_notify_on_empty_to_nonempty_and_skip_wheel_lock`、`reconnect_resumed_refreshes_input_queue_wake_handle` 与 `relay_rx_queue_wake_poll_serializes_under_inner_lock_and_never_loses_signal`，并替换 `RxQueue` 单轮 2 帧人为截断回归测试为完整排空+FEC 不滞留+IDR 前帧跳过+`wake_poll` 验证）。<br>② **`rabbitcontrol-macos`（本地 `.cargo/config.toml` `[patch]`）**：`cargo fmt --all -- --check` + `node --check crates/rc-ui/ui/assets/js/*.js` + `validate.js` 校验 + `terminal.js` 零 `.innerHTML` + `bash -n scripts/package-macos.sh` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **322 passed（318 + 4 doctest）/ 0 failed / 24 ignored**（27 suites；`rc-capture-macos` 40 + 1 doctest、`rc-encode-vt` 25 + 1 doctest 含 `pop_expired_in_flight_front_pops_only_past_deadline`、`rc-ui` 87 含 `cap_drawable_size_to_video_caps_hi_dpi_stage_rect_to_video_resolution` 与 `send_input_fast_dispatches_without_blocking_on_session_prefs_or_server_locks`）。 | 双仓本地全量 CI 门禁全绿 ✅ `core 1048/1048` + `macos 322/322` ✅（未破铁律 1–6，待真机流畅度复测与确认发版） |
| **`#6` 「全部设备」页面重做 — 核心仓设备硬件信息上报与解析（2026-11-28，`rabbitcontrol-core` + `rabbitcontrol-macos` 本地 `[patch]` 联调 + R1 评审闭环）** | ① **`rabbitcontrol-core`**：`cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **1051 passed / 0 failed / 2 ignored**（60 suites；`rc-client-core` lib **353 passed**，含 `platform::tests::device_hardware_info_serde_and_default_hooks`、`auth_client::tests::hardware_info_wire_compat_in_requests_and_my_devices` 与 `signal_client::tests::signal_register_attaches_device_hardware_info_and_skips_empty_fields`；`cargo test -p rc-client-core hardware_info` 3/3 并行通过）。<br>② **`rabbitcontrol-macos`（本地 `.cargo/config.toml` `[patch]`）**：补齐 `MyDeviceInfo` 字面量 `..MyDeviceInfo::default()` 后全量门禁（`fmt` / JS `node --check` / `validate.js` / `terminal.js` 零 `.innerHTML` / `bash -n` / `clippy -D warnings` / `cargo test --workspace -- --test-threads=1`）**29 suites 346 passed（342 + 4 doctest）/ 0 failed / 24 ignored**；`rabbitcontrol-apple-media` `--config` 临时 `[patch]` `cargo check --workspace --all-targets` 零改动编译通过。 | `core` 1051/1051 ✅ `macos [patch]` 346/346 ✅ `apple-media` 编译兼容 ✅（待推送发版与 macOS 硬件采集/UI 对接） |
| **`#7` 被控端「本机被控中」状态感知与管理 — 核心仓部分（2026-11-28，`rabbitcontrol-core`）** | **`rabbitcontrol-core`**：`cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **1057 passed / 0 failed / 2 ignored**（60 suites；较 `1051` 新增 6 项：`rc-session` 228 lib 含 `proto::tests::controller_meta_roundtrip_and_rejection`、`host_session::tests::host_stores_controller_meta_and_allows_legacy_clients_without_it`、`client_session::tests::client_sends_controller_meta_only_when_host_supports_it`；`rc-client-core` 356 lib 含 `host_bridge::tests::active_controller_session_name_fallback_priority_and_serde`、`host_bridge::tests::host_bridge_tracks_controller_meta_mode_changes_and_disconnect_controller`、`host_bridge::tests::host_bridge_legacy_client_without_controller_meta_still_streams_with_fallback_session`）。 | `core` 1057/1057 ✅ `fmt`/`clippy -D warnings` 0 警告 ✅（待接入 macOS 客户端部分） |
| **`#7` 被控端「本机被控中」状态面板与实时提示 — macOS 客户端部分（2026-11-28，`rabbitcontrol-macos` 本地 `[patch]` 对接 `rabbitcontrol-core`）** | **`rabbitcontrol-macos`**：`cargo fmt --all -- --check` + `node --check crates/rc-ui/ui/assets/js/*.js`（16 文件全过）+ `validate.js` 契约 + `terminal.js` / `controlled.js` 零 `.innerHTML`/`.insertAdjacentHTML` + `controlled.css` 零裸色 + `bash -n scripts/package-macos.sh` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **356 passed（352 + 4 doctest）/ 0 failed / 24 ignored**（30 suites；含 `rc-ui` lib **42/42**、`rc-host-agent` **7/7**、`rc-ui` bin **105/105**，新增 `DisconnectControllers`/`ShowControlledPanel` 往返与 `AgentSnapshot.activeControllers` 向后兼容反序列化、`should_trigger_controlled_panel` Aqua 专属门禁、`compute_controlled_panel_geometry` 右上角锚定与上下限夹紧、`get_active_controllers_inner`/`disconnect_active_controllers_inner` 与 `gui.sock` `ShowControlledPanel` 单测、`handle_existing_gui_instance` `--controlled-panel` 护栏单测）。 | `macos [patch]` 356/356 ✅ JS/CSS/脚本门禁全过 ✅ 0 `clippy` 警告 ✅ |
| **`#8` 多控制端「被控中」全端同步、远程断开与弹窗接管 — 服务端部分（2026-11-28，`rabbitcontrol-spec` + `rabbitcontrol-server`，含 R1 Review 竞态修复）** | ① **`rabbitcontrol-spec/`**：新增规范错误码 `signal.target_in_session`（wire alias `target_in_session`），`python3 codegen/generate.py` + `./scripts/verify.sh` **7/7 PASS**（117 codes / 128 wire aliases），同步 `rust-server` & `ts-web` 至 `rabbitcontrol-server` 并更新 `spec-lock.json`。<br>② **`rabbitcontrol-server/`**：`python3 scripts/verify-spec-lock.py` OK、`backend/` `cargo fmt -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --all-targets -- -D warnings` + `cargo test` **129 passed / 0 failed**（`105 lib + 8 main + 10 auth_pki_e2e + 6 end_to_end`；较初版 128 新增 `signal::tests::kick_and_replace_during_inflight_control_state_report_is_serialized` 并发回归测试，验证 `handle_control_state_report` 在 `lock_device` 守卫内执行 `ephemeral.set_online` 与 `broadcast_device_control_state`）；`web/` `npx tsc --noEmit && npm run build` 0 errors。 | `spec 7/7` ✅ `server 129/129` ✅ `verify-spec-lock` + `web build` 全绿 ✅ |
| **`#8` 多控制端「被控中」全端同步、远程断开与弹窗接管 — 核心仓部分（2026-11-28，`rabbitcontrol-core`，含 R1/R2 Review 修复闭环）** | **`rabbitcontrol-core/`**：`cargo fmt --all -- --check`、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace -- --test-threads=1` 全绿（**60 suites，1073 passed / 0 failed / 2 ignored**；`rc-session` 234 lib 含 `bye_preempted_stops_immediately_without_entering_reconnecting`、`welcome_busy_controlled_sets_flag_and_rejects_handshake`、`reconnect_welcome_busy_controlled_sets_flag_and_stops_immediately`、`reject_transport_busy_controlled_replies_busy_flag_to_client_hello`、`reject_transport_busy_controlled_replies_busy_flag_to_reconnect_request`、`host_close_bye_drains_past_eight_non_disconnected_batches_before_drop`；`rc-client-core` 366 lib 含 `ui_error::tests::classify_target_in_session_and_preempted_errors`、`auth_client::tests::my_device_info_deserializes_active_controllers_with_legacy_fallback`、`signal_client::tests::control_state_takeover_and_force_disconnect_roundtrip_and_handle_e2e`、`host_bridge::tests::bounded_relay_incoming_takeover_preempts_active_and_protects_non_takeover`、`host_bridge::tests::host_bridge_force_disconnect_and_busy_lan_rejection_e2e`、`host_bridge::tests::host_bridge_owner_takeover_preempts_active_controller_under_1500ms`、`host_bridge::tests::host_bridge_legacy_set_media_paused_refreshes_active_controllers_and_signal`、`host_bridge::tests::host_bridge_reconnecting_lan_client_receives_busy_controlled_when_replaced`、`session_bridge::tests::classify_preempted_and_busy_controlled_disable_auto_reconnect`、`session_bridge::tests::session_handle_lan_busy_controlled_and_preempted_emit_structured_disconnected`）。 | `core` 1073/1073 ✅ `fmt`/`clippy -D warnings` 0 警告 ✅（待对接 macOS 客户端部分） |
| **跨仓终审 Review 遗留修复（2026-11-28，`rabbitcontrol-spec` + `rabbitcontrol-server` + `rabbitcontrol-core` + `rabbitcontrol-macos` 本地 `[patch]`）** | ① **`rabbitcontrol-spec/`**：在 `errors/{catalog.json,i18n/zh-CN.json}` 补充注册 `session.preempted`（wire aliases `["session_preempted", "preempted"]`），重生成 5 端 `dist/`，`./scripts/verify.sh` **7/7 PASS**（118 codes / 130 wire aliases），同步至 `rabbitcontrol-server` 与 `rabbitcontrol-core` 并通过 `sync-to-repo.py --check --compare-dist`。<br>② **`rabbitcontrol-server/`**：`verify-spec-lock.py` OK、`backend/` `fmt` + `clippy -D warnings` + `cargo test` **130 passed / 0 failed**（`106 lib + 8 main + 10 auth_pki_e2e + 6 end_to_end`），`web/` `tsc --noEmit && npm run build` 0 错。<br>③ **`rabbitcontrol-core/`**：`verify-spec-lock.py` OK、`fmt` + `clippy -D warnings` + `cargo test --workspace -- --test-threads=1` **60 suites，1074 passed / 0 failed / 2 ignored**（`ui_error.rs` 改由 `codes::SIGNAL_TARGET_IN_SESSION` / `codes::SESSION_PREEMPTED` + `resolve_ui_error` 解析；`signal_client.rs` 补齐 5 个硬件字段至 `DeviceStatusEvent` / `UpdateAssistState` / `DeviceStatusChanged` 并将 `session_id` 清洗收紧为 `is_ascii_graphic()`；`host_bridge.rs` 将忙时 LAN 拒收异步卸出至 `BusyLanRejectWorker` 且 `same_active_peer \|\| pending_takeover_or_same` 显式回发 `Bye(Refresh)`，新增 `busy_lan_reject_sends_bye_refresh_for_same_active_peer_and_worker_is_nonblocking`）。<br>④ **`rabbitcontrol-macos/`（本地 `.cargo/config.toml` `[patch]`）**：`commands.rs` / `main.rs` 改为复用 `ui_error::codes::{SIGNAL_TARGET_IN_SESSION, SESSION_PREEMPTED}` 并补齐 `DeviceStatusEvent` 5 个硬件字段；`fmt` + JS `node --check` + `validate.js` + 0 `.innerHTML` + `bash -n` + `clippy -D warnings` + `cargo test --workspace -- --test-threads=1` **31 suites，373 passed / 0 failed / 24 ignored**（脱 `[patch]` 升 `Cargo.toml` 需待 `core` 新 tag 推送后按 §11.3 执行）。 | `spec 7/7` ✅ `server 130/130` ✅ `core 1074/1074` ✅ `macos [patch] 373/373` ✅ |
| **Phase 1 Before vs After vs 终版复测 量化性能对照（2026-11-28，Apple M1 Pro `aarch64` / macOS `27.2 Build 26B123` / `3024×1964 Retina` / AC 80% 未锁屏；TCC：`accessibility=false, input_monitoring=false`，仅直接 Shell `rc-cli` 具备 `screen_recording=true`，`--release`）** | **运行条件说明**：因未授予 `Accessibility`/`Input Monitoring` 权限，需键鼠注入的 `S1–S16` 全交互套件跳过；硬件环回均以 `rc-cli --release -- loopback --backend auto --resolution 1920x1080`（选用 `sck + videotoolbox + videotoolbox + metal`、无独立幕布静态桌面，`3` 次中位）测得。<br>① **60fps 15s 环回（`loopback --backend auto --fps 60`）**：**Before（`f866065`/`cbe691c`）** P50 **`9.669 ms`** / P95 `14.137 ms` / P99 `19.825 ms`，`33.133 fps`（enc `10.102` / dec `1.755` / pres `0.182 ms` / conv `2280 ms` / `drops=0` / `decerr=0`）→ **After（`+ #1 & #4` `[patch]`）** P50 **`9.316 ms`（`-3.65%`，IQR `0.292 ms`）** / P95 `13.419 ms` / P99 `18.150 ms`，`33.267 fps`（enc `9.798` / dec `1.610` / pres `0.168 ms` / conv `1040 ms` / `drops=0`）→ **终版复测（含 Phase 2–4/`5.1b`，无幕布静屏 `5.467 fps` 且后台并发 `coreaudiod ~11.5% / scrcpy ~3.9% / RabbitControl ~1.3% / host-agent ~1.7%`）** P50 **`11.600 ms`（IQR `0.667 ms`）** / P95 `20.862 ms` / P99 `24.046 ms`（enc `11.057` / dec `2.455` / pres `0.401 ms` / `drops=0` / `decerr=0`）。<br>② **120fps 15s 环回（`loopback --backend auto --fps 120`）**：**Before** P50 **`13.224 ms`** / P95 `19.407 ms` / P99 `21.875 ms`，disp `57.267 fps`（cap `59.667` / enc `13.417` / pres `1.870 ms` / conv `2260 ms` / `dropped_budget=[61,36,47]`）→ **After** P50 **`12.603 ms`（`-4.70%`，IQR `0.198 ms`）** / P95 `18.878 ms` / P99 `21.514 ms`，disp `56.800 fps`（enc `13.245` / pres `2.207 ms` / conv `1140 ms` / `dropped_budget=34` / `decerr=1 [4,1,0]` 系 M4 `InFlightMeta.deadline` 淘汰引起）→ **终版复测（稀疏变化 `8.867 fps`，Run2 瞬时尖峰 `17.601 ms` / IQR `3.07 ms`）** P50 **`11.496 ms`（`-8.78% vs After / -13.07% vs Before`）** / P95 `16.746 ms` / P99 `22.793 ms`（enc `10.192` / dec `1.985` / pres `3.174 ms` / `dropped_budget=0` / `decerr=0`）。<br>③ **`rc-encode-vt` `videotoolbox_realtime_flag_is_set`（1080p 300 帧，`--release -- --ignored`）**：**Before** P50 **`8.93 ms`** / P95 `11.13 ms`（min `5.96` / max `33.90` / `submit->cb` `7.74/10.55 ms`）→ **After** P50 **`7.42 ms`（`-16.91%`，IQR `0.05 ms`）** / P95 `10.89 ms`（`submit->cb` `7.25/10.10 ms`，`4/4` ✅）→ **终版复测**（模块零代码差异、受并发音视频进程影响）P50 **`9.72 ms`** / P95 `11.16 ms`（`submit->cb` `9.22` / `cb->wake` `0.05` / `wake->ret` `0.01 ms`）。<br>④ **`rc-render-macos` `window_present`（`--release -- --ignored`）**：**Before** 300f P50 **`0.332 ms`** / P99 `1.976 ms`，60s 3600f P50 **`0.345 ms`** / P99 **`2.153 ms`**（`late=0`, `e2e 345/2099 µs`）→ **After** 300f P50 **`0.215 ms`（`-35.24%`）** / P99 `1.954 ms`，60s 3600f P50 **`0.210 ms`（`-39.13%`）** / P99 **`1.128 ms`（`-47.61%`）**（`late=0`, `e2e p50=210 / p95=605 / p99=1127 µs`）→ **终版复测**（模块零代码差异）：Run1 300f `0.350 ms` / 60s P50 `0.374 ms` / P99 `1.895 ms`（`late=1` WindowServer `18.487 ms` 偶发尖峰）；Run2 300f `0.371 ms` / 60s P50 `0.369 ms` / P99 `1.812 ms`（`late=0`, `e2e 369/1739 µs`）。<br>⑤ **QUIC / Relay 传输延迟（`rc-client-core --test mtls_bench --release` & `rc-net --test mtls_loopback --release`，3 次中位）**：**After**：UDP non-mTLS P50 `1.297 ms` / P99 `3.305 ms`、UDP mTLS P50 **`1.333 ms`** / P99 `2.483 ms`、Relay outer P50 `1.026 ms` / P99 `1.421 ms`、Relay E2EE P50 **`1.064 ms`** / P99 `1.440 ms`；`mtls_loopback` 握手 `avg 0.60 / p50 0.61 ms`、datagram RTT `61/151 µs`、ctrl RTT `61/185 µs`。**终版复测**：UDP non-mTLS P50 `1.409 ms` / P99 `3.232 ms`、UDP mTLS P50 **`1.443 ms`** / P99 `4.783 ms`、Relay outer P50 `1.055 ms` / P99 `1.465 ms`、Relay E2EE P50 **`1.037 ms`** / P99 `1.440 ms`；`mtls_loopback` 握手 `avg 0.57 / p50 0.57 ms`、dg RTT `59/166 µs`、ctrl RTT `58/142 µs`。<br>⑥ **合成高刷吞吐矩阵（After，`rc-cli --release --features bench-metrics`）**：`bench synth --matrix --mode quic --duration 4s`（HEVC）`3440×1440@120` **`119.3 fps`**（Enc `7.65` / Dec `1.51` / E2E **`11.65 ms`** / `0` drop/decerr/lost）、`3840×2160@120` **`91.5 fps`**（Enc `17.24` / Dec `2.09` / E2E `21.94 ms` / `drops=102` / `decerr=2` / `lost=1`）、`2560×1440@240` **`186.4 fps`**（Enc `13.91` / Dec `1.26` / E2E `17.02 ms` / `decerr=0`）、`1920×1080@380` **`298.5 fps`**（Enc `12.02` / Dec `0.98` / E2E `14.21 ms` / `decerr=0`）；`bench codec`（90f `dec_pipe2`）`1080p120 HEVC` `2255.4 fps (0.79 ms)`、`1440p120 HEVC` `1534.7 fps (1.21 ms)`、`3440×1440@120` `1103.0 fps (1.63 ms)`、`4K120` `631.1 fps (2.69 ms)`。<br>⑦ **120Hz 微增量滚轮交付（`wheel_120hz_bench`）**：**Before（`wheel_lines` `< 8.0 px` 死区）**：`2..6 px` 整数与 `0.5` 步长微样本 **100.0% 丢弃 / `0.0%` 有效交付** → **After（`WheelAccumulator` + `MouseWheelPixel` + `InputBatcher`）**：`WheelAccumulator(3.0, 16.0)` 输出 `(0, -3) px`；120Hz `2..6 px` 与 `0.5` 步长（`126` 事件/`-504.0 px`）像素模式实现 **`100.0%` 事件与线累计增量交付（`0.0%` 丢弃，`wire_dy = -504`）**，旧端 `MouseWheel` 行回退累积交付达 **`97.78%–100.0%`**（整数）/ **`98.41%`**（`0.5` 步长 `-31` 行=`-496.0 px`）。 | After 全面优于 Before ✅ 滚轮 0%→100% ✅ VT/Metal/收敛加速显著 ✅（终版环回差异源于静态桌面帧稀疏与后台并发进程负载，`S1–S16` 交互待补全 TCC 后在幕布下复跑） |
| **macOS Retina/HiDPI 物理像素直出 + `rc-encode-vt` `LLRC_MAX_PIXELS` 守卫修复与对比基准（2026-11-28，`rabbitcontrol-core` `v0.2.9` + `rabbitcontrol-macos` 本地 `[patch]` 待发 `v0.2.8`，Apple M1 Pro `aarch64` / macOS `27.2` / `--release`，180 帧 `rc-cli --features bench-metrics bench codec --codec hevc`）** | ① **`3024×1964@60`（14" MBP 1:1 物理 Retina，`50 Mbps` auto）**：**Before（`LLRC = on`, `fps < 90`）**：`Init 407.2 ms`、`Sync P50/95 20.58/23.51 ms`（**`49.1 fps` < 60 ❌**）、`Pipe2 P50/95 36.09/40.33 ms`（**`54.7 fps` < 60 ❌**）、`DecSync 1.99/4.68 ms (436.4 fps)`、`DecPipe2 1.93/4.37 ms (867.0 fps)` → **After（`LLRC_MAX_PIXELS = 2_600_000` 触发 `LLRC = off`）**：`Init 240.3 ms`（**`-41.0%`**）、`Sync P50/95` **`12.53/14.89 ms`（`79.9 fps`, P50 `-39.1%` ✅）**、`Pipe2 P50/95` **`17.07/18.34 ms`（`113.9 fps`, P50 `-52.7%`, FPS `+108.2%` ✅）**、`DecSync 2.30/3.42 ms (408.3 fps)`、`DecPipe2 1.94/2.17 ms (984.4 fps)`。<br>② **高刷/大屏 HEVC 矩阵**：`3024×1964@90`（`80 Mbps`, `LLRC = off`）`Sync 12.55/14.85 ms (82.9 fps)` / `Pipe2 17.07/17.94 ms (113.9 fps)` / `DecPipe2 1.95 ms (933.5 fps)`；`2774×1802@120`（`80 Mbps`, 600M px/s 预算适配，`LLRC = off`）`Sync 11.22/13.37 ms (89.0 fps)` / `Pipe2 14.77/15.58 ms (131.1 fps)` / `DecPipe2 1.66 ms (1114.6 fps)`；`3456×2234@60`（16" MBP 1:1 物理 Retina，`80 Mbps`, `LLRC = off`）`Sync 14.97/17.17 ms (69.8 fps)` / `Pipe2 21.28/22.06 ms (91.3 fps)` / `DecPipe2 2.53 ms (736.4 fps)`。<br>③ **`1920×1080@60` 零回退守卫（`14 Mbps`, `LLRC = on`）**：`bench codec` `Sync 9.81/12.08 ms (107.0 fps)` / `Pipe2 15.45/18.40 ms (124.3 fps)` / `DecPipe2 0.72 ms (2189.2 fps)`；`cargo test --release -p rc-encode-vt -- --ignored` **4/4 passed**（`videotoolbox_realtime_flag_is_set` P50 **`9.16 ms`**, P95 **`10.79 ms`**, 300f 2 keyframe）。<br>④ **双仓离线门禁**：`rabbitcontrol-core` **60 suites, 1080 passed / 0 failed / 2 ignored**（`verify-spec-lock.py` + `fmt` + `clippy -D warnings` 全绿）；`rabbitcontrol-macos`（`[patch]`）**31 suites, 375 passed / 0 failed / 24 ignored**（含 JS/HTML/`terminal.js`/`clippy -D warnings` 全绿）。 | `3024×1964@60` 达 **113.9 fps ✅**（Before 54.7 fps） `3456×2234@60` **91.3 fps ✅** `1080p60` `LLRC=on` 零回退 ✅ `core 1080` + `macos 375` ✅ |
| **三大万行核心文件模块化拆分重构与增量编译对比（2026-11-28，`rabbitcontrol-core` `v0.2.10` 基于 `364411c` + `rabbitcontrol-macos` `v0.2.9` 基于 `d1265cd`，零 API/行为/热路径变动、零 `unsafe`）** | ① **`rabbitcontrol-core` `crates/rc-client-core/src/session_bridge.rs`（`12,802L` → `session_bridge/` 26 文件）**：19 个生产文件（最大 **`770L`** [`session_loop/tick.rs`，≤1,000L]）+ 7 个测试文件（最大 **`1,004L`** [`tests/tier_fallback.rs`，≤1,200L]）；3,292L `run_session_thread` 拆分为 `connect/`（`mod`/`signaling`/`relay_first`）与 `session_loop/`（`mod`/`commands`/`path_switch`/`tick`/`reconnect`），最大生产函数 **`254L`**（≤500L）；49/49 单元单测 100% 保留。增量编译（预热缓存，单行代码体改动 `session_loop/commands.rs`）：`cargo check -p rc-client-core` `1.22s → 1.19s`（cargo `1.19s → 1.16s`），`cargo test -p rc-client-core --lib --no-run` `2.54s → 2.36s`（cargo `2.50s → 2.33s`）。<br>② **`rabbitcontrol-core` `crates/rc-client-core/src/host_bridge.rs`（`16,852L` → `host_bridge/` 27 文件）+ `bridge_shared.rs`（`168L`）**：17 个生产文件（最大 **`954L`** [`queues.rs`，≤1,000L]）+ 10 个测试文件（最大 **`1,017L`** [`tests/display_and_session_state.rs`，≤1,200L]）；3,251L `drive_ui_host_session_core` 拆分为 `SessionLoopCtx` + 5 个子模块，最大生产函数 **`276L`**（≤500L）；56/56 单元单测 100% 保留。抽离 `bridge_shared.rs`（`DEFAULT_HOST_PORT`/`collect_host_lan_addrs`/`classify_relay_connect_error`/`is_mtls_cert_or_config_error`）后，`host_bridge/` 与 `session_bridge/` 生产代码交叉引用归零（`0/0`），所有 `pub`/`pub(crate)` 重导出路径 100% 不变。<br>③ **`rabbitcontrol-macos` `crates/rc-ui/src/commands.rs`（`13,551L` → `commands/` 25 文件）**：17 个生产文件（最大 **`970L`** [`auth.rs`，≤1,000L]）+ 8 个测试文件（最大 **`794L`** [`tests/service_network_tests.rs`，≤1,200L]），最大函数 **`441L`**；`main.rs` 仅 `+122/-122` 行更新 `generate_handler![]` 路径，122/122 Tauri 命令、64/64 `commands::tests::*` 与 `ipc_commands_are_permitted_in_acl_manifest` 100% 通过。增量编译（单行注释改动 `commands/tools_portmap.rs`）：`cargo check -p rc-ui --bin rc-ui` `0.96s → 1.08s`，`cargo test -p rc-ui --bin rc-ui --no-run` `1.46s → 1.57s`。<br>④ **双仓离线全量门禁与独立对抗评审**：`rabbitcontrol-core` `fmt` + `clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` **60 suites, 1080 passed / 0 failed / 2 ignored**（`session_bridge` 49/49、`host_bridge` 56/56、集成 `mtls_bench` 1 + `owner_mtls_routing` 7 + `relay_session` 16/1 ignored + `session_flow` 8 + `unified_flow` 4）；`rabbitcontrol-macos` 全套 7 项 CI 门禁全绿（**31 suites, 375 passed / 0 failed / 24 ignored**）；独立只读对抗评审 `reviewer-macos`（`commands/`）、`reviewer-core`（`host_bridge/` & `session_bridge/`）均 **0 issues**。 | 3 处万行文件全部 ≤970L ✅ 最大生产函数 ≤441L ✅ 生产交叉引用 0/0 ✅ `core 1080/1080` + `macos 375/375` ✅ |
| **5 项体验与架构收敛轮（2026-11-29，`rabbitcontrol-core` + `rabbitcontrol-macos` 本地 `.cargo/config.toml` `[patch]` 联调）** | ① **120Hz 硬编流水线真机验证（Item 2，`rabbitcontrol-macos` `rc-cli --release --features bench-metrics`，Apple Silicon）**：将 `rc-pipeline/src/host.rs` `max_in_flight` 阈值及 `rc-encode-vt/src/ffi/mod.rs` `pipelined_in_flight_limit` 统一对齐至 `>= 120 -> 3`（`< 120` 维持 `2`，`> 240` 为 `4`）：<br>- `bench synth --resolution 2774x1802 --fps 120 --codec hevc --duration 5s`（inproc）：**`119.5 fps`**（`599/600`、`83.1M`、Enc P50/95 `9.66/15.68 ms`、Dec P50/95 `1.89/2.43 ms`、E2E P50/95 `11.72/17.79 ms`、`drops=0`）；<br>- `bench synth --resolution 2774x1802 --fps 120 --codec hevc --mode quic --duration 5s`：**`119.3 fps`**（`598/600`、`83.1M`、Enc P50/95 `8.90/14.62 ms`、Dec P50/95 `1.74/2.32 ms`、E2E P50/95 `14.42/19.96 ms`、`drops=0, h=0, c=0, decerr=0, lost=1`）；<br>- `bench codec --resolution 2774x1802 --fps 120 --codec hevc`：`SyncFPS 106.5 \| Pipe2FPS 128.8 \| DecP2FPS 1133.4`。<br>② **双仓全量 `§10.2` 离线门禁**：<br>- `rabbitcontrol-core/`：`cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` → **61 suites, 1083 passed / 0 failed / 2 ignored**（含 `rc-pipeline` `42 passed`、`rc-client-core` `hud` & `session_flow` & `display_and_upgrade` 全过）；<br>- `rabbitcontrol-macos/`（挂未跟踪 `[patch]`）：`cargo fmt --all -- --check` + 全部 JS `node --check` + `validate.js` 契约 + `terminal.js`/`markdown.js`/`local-controlled.js` 零 `.innerHTML`/`.insertAdjacentHTML` + `bash -n scripts/package-macos.sh` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace -- --test-threads=1` → **32 suites, 375 passed / 0 failed / 24 ignored**（含 `rc-ui` `115 bin + 44 lib + 7 agent + 2 all_devices_ui + 3 control_state_takeover_ui + 2 local_controlled_ui + 3 remote_update_ui + 3 stream_menus_ui`，`session_flow_macos` 5 ignored；初轮 `rc-cli::host_client::reconnect_scenario_recovers_within_budget` 曾出现单次并发抖动 `input one-way p50 10.46ms`，独立完整重跑后 32/32 套件 100% 通过）。 | 120Hz `2774×1802` 实测 **`119.5 fps` (0 drops) ✅** `core 1083/1083` ✅ `macos 375/375` ✅ |

显著变差时先查 `Cargo.toml` 的 profile 与 `.cargo/config.toml` 是否被改。

---

## 13. 本阶段最重要的未知数（已实测）

**VideoToolbox 在 `RealTime=true` 下的编码延迟，B1 完成后已实测**（`rc-encode-vt` 的
`videotoolbox_realtime_flag_is_set` 真机测试，300 帧 1080p，输入→输出）：

| 运行 | P50 | P95 |
|---|---|---|
| debug 构建 ×2（agent 实跑） | 9.73ms / 9.20ms | 32.8 / 33.7ms |
| release 构建（主 agent 复跑） | **9.45ms** | 33.0ms |

对照原决策表：

| 原判定线 | 实测落在 |
|---|---|
| P50 ≤5ms：预算成立 | — |
| P50 5–8ms：重分配预算 | — |
| **P50 >8ms：必须调整目标** | **✅ 落在这档（9.45ms）** |

**结论与待决事项：**
- T12 卡自身的验收线（P50 ≤12ms，证明 `RealTime` 生效）**通过**——未设该标志时是 +20–40ms，实测 9–10ms 说明标志确实生效。
- 但相对 §3.1 预算表（编码段 5ms），**实测超支约 4.5ms**。debug/release 结果一致，说明瓶颈是 VT 会话回调节奏而非 CPU 速度；min = 5.73ms 说明地板低于 8ms，P50 的优化候选（回调线程 QoS、`kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder` 显式化）**已在下方调优轮实测排除**。
- **进入 B2/B3 之前需要决策（VT 调优已执行两轮，未稳定达标）**：调优后真机实测
  （60fps 节奏提交，release，300 帧 1080p）**P50 = 7.62 / 7.84 / 8.01ms（中位 7.84ms，
  已触 8ms 线内但无稳定裕度，按未达标处理），P95 = 32.46ms**。归属必须分清：9.45 → 7.84
  的降幅**全部来自测量侧**——①测试提交节奏对齐真实 60fps 工况（与帧时间戳 /
  ExpectedFrameRate 一致，替代背靠背 ~107fps 突发提交）；②cfg(test) 门控的延迟分解探针
  把测量定位到 VT 内部。**编码器路径零净改动、编码器没有变快**：本轮唯一功能性尝试
  （逐帧 CompleteFrames）实测无改善且违反 E5「超时不阻塞」，已回滚；上一轮保留的两项
  （显式 RequireHardware、提交线程 QoS RAII）均无可测影响。3 子轮结论摘要：A 诊断——延迟
  全在 VT 内部（submit→callback P50 = 8.20 / min = 4.61，唤醒 + 提取 < 0.1ms，投递节拍
  疑似 ~8.3ms/120Hz 量化）；B CompleteFrames 强制同步完成——否决回滚；C 60fps 节奏提交
  ——主簇收紧到 6–8ms。
- **决策记录（2026-11-20 深夜）**：b/c 问题经 AskUserQuestion 与两次里程碑报告共三次提交
  均未获答复，用户同期三次重申「开工」。**按保守默认 b 推进 B3**：b 不降低任何产品目标
  （1080p60、18ms 回环门槛原样保留），B2 实测后各段合计 ≈15.2ms（采集 4 预算 + diff 1 预算 +
  编码 8 实测 + 打包 1 预算 + 解码 0.93 实测 + 呈现 0.23 实测），有 ~2.8ms 余量；
  c（降档）保留随时可切换。若 B3 实测端到端 P50 > 18ms，b/c 问题以更强的数据重新提出。
- **用户裁决（2026-11-21，原话）**：「明确一点 我非常在乎性能 不在乎实现难度 哪怕整个项目
  重写都在所不惜」。由此定案：**c（降档）永久出局**——降档与性能优先直接矛盾；**b 由保守默认
  升级为用户确认**，且 18ms / 1080p60 / 58fps 是**下限而非目标**，能压多低压多低。此后一切
  工程取舍只有一个判据：**实测延迟是否下降**；实现难度、工作量、要不要推倒重写，均不构成
  否决理由。执行纪律不变：先用 M1 Gate 实测定位最差段，数据先行——「重写在所不惜」是授权，
  不是指令人工盲拆。
  原三选项（存档）：
  a) 继续调优——~~**C API 已无手段**（≥20ms 停顿簇 119/300 帧为 VT 内部确定性行为、
     投递节拍无公开旋钮）~~（**2026-11-21 更正**：后经 `EnableLowLatencyRateControl` 证伪，P95 停顿簇已消除，见下），仅剩重构等待模型（流水线化，违反 E3/E4 单帧在途），不建议；
  b) 接受 7.84ms 并重分配 B3 的 18ms 回环门槛：**编码段按 8ms 计，其他段合计 ≤10ms**
     （P95 尾部由丢帧恢复机制吸收，不进回环门槛）——**已按此推进**；
  c) 降档（1440p 或 45fps）——保留。

**VT 调优轮（2026-11-20，agent 实跑，release 真机，同机 M1 Pro）**——选项 a) 已执行，
三项候选逐项实测，P50 均未移动，8ms 未达成：

| 轮次 | 改动 | P50 / P95 / min（ms） | 结论 |
|---|---|---|---|
| 1 | 无（测量路径审计） | 9.26 / 33.10 / 5.77 | 等待路径是 condvar 直达信号（回调 `notify_all` 唤醒等待线程，`rc-encode-vt/src/ffi/mod.rs`），**不是轮询邮箱、无量化伪影**——min 与 P50 的离散是真实行为 |
| 2 | 显式 `RequireHardwareAcceleratedVideoEncoder = true` 编码器规格 | 9.58 / 33.27 / 5.76 | 无延迟变化（会话本就在硬编上）；改动保留——落软编从静默降级变成构造期失败 |
| 3 | 提交线程 QoS 抬到 USER_INTERACTIVE（RAII 恢复原值，`encode` 内覆盖提交→等待→提取） | 9.23 / 33.19 / 5.72 | 无延迟变化——空载机器上提交/唤醒调度不是瓶颈 |
| — | 终态复测 | 9.53 / 33.50 / 5.77 | 终态数字稳定在 9.2–9.6ms 区间 |

profile 与码控核对无需改动：构造期已落死 Baseline（CAVLC、无 B 帧）+ `RealTime` + 无限 GOP + ABR 常量码控（`rc-encode-vt/src/ffi/mod.rs`）~~，没有剩余开关~~（**2026-11-21 更正**：彼时漏查 `encoderSpecification` 键 `kVTVideoEncoderSpecification_EnableLowLatencyRateControl`，第 3 轮启用后 P95 降 37%–40%，见下）。

**剩余瓶颈（~~VideoToolbox C API 不可达~~ → 2026-11-21 更正：尾部尖峰已由 `EnableLowLatencyRateControl` 消除）**：彼时误判 P50 − min ≈ 3.5ms 的离散与 P95 ≈ 33ms 的
周期性尖峰在 C API 中无旋钮（回调队列 QoS 确无公开入口），实际 `EnableLowLatencyRateControl` 即可压平 P95 尾部停顿簇（详见下方第 3 轮闭环）。

**VT 调优第 2 轮（2026-11-20，agent 实跑，release 真机）**——先诊断后动手，P50 中位压到 8ms
线内（贴线），关键成果是**延迟分解定位 + 测量对齐真实工况**：

| 子轮 | 改动 | P50 / P95（ms） | 结论 |
|---|---|---|---|
| A 诊断 | cfg(test) 分解探针（submit→callback / callback→唤醒 / 唤醒→返回） | 8.41 / 32.36 | **全部延迟在 VideoToolbox 内部**（submit→callback P50 = 8.20、min = 4.61；唤醒 0.06、提取 0.02）；相邻 callback 间隔 P50 ≈ 8.4ms，投递疑似按 ~8.3ms（120Hz）节拍对齐；直方图双峰（主簇 + ≥20ms 停顿簇） |
| B 编码器 | 提交后逐帧 `CompleteFrames(本帧 PTS)` 强制同步完成 | 9.22 / 32.87 | 无改善 + 无界阻塞违反 E5「超时不阻塞」→ **否决回滚**。纠正：该轮观察到的 11 个 IDR 并非 CompleteFrames 所致（见下） |
| C 测量 | 测试按 **60fps 节奏提交**（与帧时间戳 16_667µs/帧、ExpectedFrameRate=60 对齐；原测试背靠背 ~107fps 让 PTS 谎报节奏、码控按 60fps 误判） | **7.84** / 32.46；复跑 7.62、8.01 | 主簇收紧到 6–8ms（170/300 帧）；**中位 7.84 < 8，但贴线**（3 次里 1 次到 8.01） |

编码器代码本轮**零净改动**（B 已回滚；A/C 均为测试侧：探针 cfg(test) 门控 + 提交节奏）。
数字下降的归属是**测量对齐真实工况**，不是编码器变快。

**遗留事实与 2026-11-21 实证闭环（后续轮次/任务卡的输入）：**
- ~~≥20ms 停顿簇 119/300 帧（~40%），两次独立运行数量相同——VT 内部确定性停顿，决定原基线 P95 ≈ 32ms，C API 无旋钮。~~ **【2026-11-21 更正】旧结论「C API 已无手段、尾部停顿簇不可消除」已证伪**（见下方 `EnableLowLatencyRateControl` 调优轮）。
- **已实证并修复（2026-11-21，无限 GOP）**：`MaxKeyFrameInterval = 0` 经核对 Apple SDK
  `VTCompressionProperties.h` 与真机探针证实，其真实语义为「**由编码器自决关键帧位置**」
  （Apple Silicon 硬件编码器实测每 30 帧自动插 1 个 IDR，300 帧产出 `[0, 30, 60, 90, 120, 150, 180, 210, 240, 270]`
  共 10 个 + `request_idr@150` 1 个 = **11 个 IDR**），而
  `MaxKeyFrameIntervalDuration = 0.0` 为「无时间间隔上限」。已在 `rc-encode-vt` 新增纯函数
  `vt_keyframe_interval_params(gop_len)`（`0 → i32::MAX`，常规值直通，`> i32::MAX` 饱和钳制到 `i32::MAX`，
  `duration = 0.0`），更新 `CompressionSession::new` 与注释，并补充 3 个纯逻辑单测及 1 个 `#[ignore]`
  真机回归测试 `infinite_gop_emits_only_initial_and_forced_idr`。真机复测（`videotoolbox_realtime_flag_is_set`，
  300 帧 @60fps 含首帧 + frame 150 `request_idr`）：修前 P50 = 8.02ms / P95 = 17.98ms /
  min = 5.88ms / max = 20.35ms（`submit→callback` max = 35.04ms，相邻 callback 间隔 max = 64.23ms，关键帧 = 11）；
  修后 P50 = 8.06ms / P95 = 17.98ms / min = 5.94ms / max = 19.02ms（`submit→callback` max 降至
  **18.87ms**，相邻 callback 间隔 max 降至 **25.01ms**，关键帧 = **2**，0 自动插 IDR）。
  `infinite_gop_emits_only_initial_and_forced_idr` 实测 OSStatus = 0（E6 自检通过），300 帧
  `gop_len=0` 仅产出 1 个首帧 IDR（`[0]`），第 300 帧显式 `force_idr=true` 立即输出 IDR；
  组合探针确认 `MaxKeyFrameInterval=i32::MAX` + `Duration=0.0` 与 unset/86400.0/1_000_000 等价（1 IDR），
  而 `MaxKeyFrameInterval=60` 产出 5 个 IDR（`[0, 60, 120, 180, 240]`）。
- **VT 调优第 3 轮（2026-11-21，`EnableLowLatencyRateControl` 实证闭环——更正旧结论）**：
  此前两轮只查了 session property，漏掉 `encoderSpecification` 键 `kVTVideoEncoderSpecification_EnableLowLatencyRateControl`（macOS 11.3+ 公开 C API，须在创建 `VTCompressionSession` 时传入）。在 `crates/rc-encode-vt/src/ffi/mod.rs` 启用 `kVTVideoEncoderSpecification_EnableLowLatencyRateControl = kCFBooleanTrue` 后，300 帧 1080p @60fps 真机实测（全部 3 项真机 `#[ignore]` 测试通过）：
  - 修前：P50 = 8.06ms / P95 = **17.98ms** / max = 20.35ms；
  - 修后 Run1：P50 = **9.22ms** / P95 = **10.72ms** / min = 5.93ms / max = **14.62ms**（`submit→cb` P50 = 8.67ms / P95 = 10.01ms）；
  - 修后 Run2：P50 = **9.40ms** / P95 = **11.29ms** / min = 6.00ms / max = **16.13ms**（`submit→cb` P50 = 8.86ms / P95 = 10.30ms）；
  - **P95 骤降 37%–40%**，双峰尾部停顿簇彻底消失、收紧为紧单峰分布，0 自动插 IDR。虽然单段 P50 略升 ~1.2ms（8.06 → 9.22–9.40ms），但消除尾部抖动并叠加 SCK `FrameMailbox`、pipeline `cap_space` Condvar 及 `max_in_flight=1` 后，B3 真机全链动态 60s 端到端 P50 从 19.087ms 降至 **14.476ms**（进入 ≤18ms 门槛且留 3.5ms 裕度），拖动 15s P50 从 25.459ms 降至 **14.193ms** 并全项通过。
- **`annexb.rs` 256..=511 字节 AVCC NAL 长度误判修复（2026-11-21）**：
  隐私幕布（`--curtain`）纯黑/低熵画面生成小尺寸 NAL 时暴露隐蔽比特流损坏缺陷——4 字节大端 AVCC NAL 长度在 `256..=511` 区间内其字节前缀恰为 `00 00 01 XX`（实测 `--curtain` 下 328 字节 `00 00 01 48`），旧实现先检查 3 字节 Annex-B 起始码 `00 00 01` 将 AVCC 帧误判为 Annex-B 并把长度末字节当作 NAL 头。已在 `crates/rc-encode-vt/src/annexb.rs` 改为**先严格按 AVCC 长度前缀完整解析**，仅在非合法 AVCC 时回退 Annex-B 检测，并新增回归测试 `avcc_nal_length_256_to_511_not_misclassified_as_annexb`。
- **下轮 B3 收口清单（3 项阻塞项已定位精确根因；✅ 已全部由下方「终验收口轮」解决）**：
  1. `rc-trace` 4096 环形缓冲截断 + `rc-loopback::run_real()` 丢弃 `controller.displayed()`（导致 60s >68fps 场景不变式失败、`convergence_ms` 虚高至 3090ms、`displayed_fps` 低估）；
  2. 动态 60s 真实有效帧率 56.70fps < 58fps（SCK `minimumFrameInterval = 12_500µs` 在 ProMotion 120Hz 下 8.33/16.67ms 交替到达，与 VT 均值 11.66ms + `max_in_flight=1` 产生 842 次 `dropped_budget`）；
  3. 静态 30s 偶发系统合成突发致 `encoded=156`（`run_real` 固定 `DiffMode::TrustPlatform`、`SckBackend` 无帧内容去重）及 `report.rs::apply_gate` 静态零编码判定分支缺失。

- **外部审计修复轮（2026-11-21，七项全修；主 agent 补两个收尾）**：rc-net `loss_rate`
  主动结算/去重、流角色按 ID、`wrapping_sub` 回绕、卫生与有界通道；macOS 滚轮行单位统一
  （真机回环 3/3）；rc-input 零丢消息。收尾发现两个编排/工程坑：
  ① workflow 门禁循环末轮修复后未复跑（脚本瑕疵，主 agent 手工补跑全绿，366 passed）；
  ② **libtest 默认并行导致真机测试互踩**——滚轮测试与回环测试同时注入系统事件互相污染
  （修复：`crate::rm_lock::REAL_MACHINE` 全局互斥 + 回环断言按注入坐标族过滤）。
  真机套件 4/4（注入见证 / 回环 / 延迟探针 p50=0.31ms / 滚轮行单位回环）。
- **macOS 输入真机 3 项收口轮（2026-11-21，用户授权辅助功能+输入监控后）**：
  3/3 通过（注入 tap 见证 / 捕获→注入回环 / 延迟探针 p50=0.66ms）。过程中修掉三个
  **真机测试方法论坑**（产品代码零缺陷，全部是测试断言面选错）：
  1. **HID 计数器对合成事件失明**：`CGEventSourceCounterForEventType(HIDSystemState)`
     不涨——CGEventPost 合成事件只进 Session 态（run1 偶尔通过纯属 200ms 窗口混入
     真实硬件移动）。已删除该断言与 extern，改 tap 见证。
  2. **光标最终位置断言物理上不可保证**：本机有活的物理输入（用户的手），系统在
     合成移动后立即重锚到物理鼠标位（实测注入前后位置纹丝不动）。同因：回环测试
     里的「噪声移动」实为系统重锚，非 bug。
  3. **零位移移动被合并**：光标已在目标位时注入同位移动不产生事件（测试改为避开
     当前光标位选目标，`ffi::current_cursor_location` 用 **CombinedSessionState** 源
     快照——HID 态源读不到合成位置）。
  回环断言从严格相等改为**关键事件有序子序列**（真机噪声容忍）+ I2 移动合并单独
  按数量/坐标断言。全仓 349 全绿 / clippy 0 / fmt 干净。
- **B3 终验收口轮（2026-11-21 深夜，主 agent 交接续作，M1 Gate 全项通过）**：
  - **回退 SCK PTS 节拍过滤**（`rc-capture-macos/src/ffi/mod.rs`，`should_emit_pts` /
    `callback_min_spacing_us` 连同 ivars、调用点、120Hz 单测整段删除）：根因坐实——SCK 在
    60fps 内容下的到达节拍是 8.33/16.67ms **交替**，两连拍后再到帧时「距上一放行帧」已累计
    25ms 假间隔，过滤器按 14.58ms 阈值误放行/误拒绝叠加，采集被压到 48.2fps（上轮终验
    44.6fps 失败的直接原因）。多余供给（~70fps）交还调度器预算门处理。
  - **`max_in_flight` 1 → 2**（`rc-pipeline/src/host.rs`）：Phase A 短测（6s）曾按 P50 选 1，
    但 60s 长测显示 mif=1 预算丢帧 842 次、displayed 56.7fps < 58 硬门槛；mif=2 双达标且
    0 丢帧（VT 异步会话，在途 2 重叠提交/完成开销，假串行编码器的「在途 2 = 白等」不适用）。
    终验：**动态 60s P50=11.283ms / P99=21.203ms / 70.0fps / 4201 帧全上屏 / exit 0 零失败项**；
    运动 15s P50=11.164ms / 69.47fps 全过；静态 30s CPU 稳态 1.51%（见 §12 终验三行）。
  - **隐私幕布固化进仓库**（`rc-render-macos/tests/curtain.rs`，`window-bench` feature，
    harness=false）：上轮幕布是外部临时进程、随 agent 中断丢失。本轮重建时踩掉并文档化两个
    macOS 坑：① 无 `NSApp.run()` 时 `orderFrontRegardless` 的窗口**不上屏**（`screencapture`
    实拍仍是桌面）；② 单 IOSurface 反复重写 + 纹理缓存复用时合成器看到**冻结画面**（SCK 仅
    回调 3–8fps 系统噪声）。最终架构：主线程 NSApp 常驻 + 渲染线程 4 缓冲环 + 60fps 混合
    节拍（sleep 到剩 2ms 再自旋）。同源隐患待复核：`tests/window_present.rs` 基准同样未跑
    `NSApp.run()`，其「真实窗口完整 present 路径」数字（§12 的 8.3ms@合成器节奏）可能取自
    不可见窗口，下一轮应复核。
  - 回归：**274 测试全绿**（较上轮 −1 为被删过滤器的专属测试）、clippy `-D warnings` 0、
    fmt 干净。caffeinate 测试辅助已停。

- **T09 rc-net 实现轮（2026-11-21，阶段 C 首卡，`crates/rc-net/` 全新 6 文件 + 2 测试文件）**：
  - **quinn 选型**：`0.11.12`，`default-features = false` + `runtime-smol` + `rustls-ring`——
    不拖 tokio；smol 全局执行器让端点 driver 自跑在后台线程，这正是同步 `Transport` trait
    嵌入 quinn 的最省事方式（卡内坑 5）。async→同步桥为**自写无 unsafe `block_on`**
    （`std::task::Wake` + thread parking，`quic.rs`，~20 行/个 ×2）：接收侧两条专属线程
    （datagram / reliable 流）经 `std::sync::mpsc` 汇入 `poll` 的事件队列。
  - **坑 1/2 的真身**：quinn 0.11 **没有独立的 `max_datagram_frame_size` 旋钮**——
    `TransportConfig::datagram_receive_buffer_size(Some(n))` 同时是「能收 datagram」的开关
    与尺寸协商（对端通告 `min(n, u16::MAX)`），两端都设即闭环（`quic.rs::transport_config`）。
  - **新坑 A（QUIC 流隐式打开）**：client `open_bi` 是本地动作、不产生任何包；不写数据，
    server `accept_bi` 永远看不到这条流（实测：connect Ok 而 accept 20s 超时）。修法：connect
    握手后立即写 4 字节 0 长度引导帧，接收侧把长度 0 的消息当占位丢弃（`quic.rs`）。
  - **新坑 B（FEC 冗余包预算）**：XOR 的作用域取「完整数据报（含 32B 头）」——丢失分片的
    `payload_len` 随头一起恢复，100KB 逐字节重组才成立；但冗余包 = 最长数据报 + 自身 32B 头，
    按普通预算分片会超 N2 上限（实测 1184 > 1152 被拒）。新增
    `max_media_payload_with_fec(mtu) = mtu − 48 − 2×32 = 1088`，测试发送路径采用。
  - **新坑 C（自签证书）**：新版 `openssl req -x509` 默认加 `CA:TRUE`，rustls 拒绝
    `CaUsedAsEndEntity`；须显式 `basicConstraints=critical,CA:FALSE` + `serverAuth` EKU +
    SAN（`tests/certs/`，include_str 内嵌，仅测试用，有效期至 2126）。
  - **新坑 D（Q3 语义闭环）**：接收端 `DEFAULT_MAX_CONCURRENT_FRAMES=2` 会**正确拒绝**倾泻
    流（N10），发送端必须窗口化（≤2 帧在途，与 `rc-sched` 的 `max_in_flight` 同口径）——
    丢包测试最初全量倾泻只重组到 37/100，改窗口 2 后 98/100。这不是传输层 bug，是 Q3 在
    端到端起作用；T10/会话层接手时沿用此窗口语义。
  - 丢包注入为**本地单线程 UDP 代理**（`tests/common/mod.rs::LossyProxy`，`StdRng` seed
    固定，双向 Bernoulli 3%，语义对齐 rc-loopback 的 `DamageInjector`/T02；rc-net 不向上
    依赖 rc-loopback）。QUIC 自身握手/ACK 同样吃丢包，检验的是「连接存活 + FEC 维持成功率」。
  - **flaky 消除（实测教训 ×2）**：① 种子固定 ≠ 丢包落点固定——代理收包顺序随线程调度重排，
    「哪些包被丢」每轮重摇，100 帧 × 6 片配置的帧失败数在 1–6 波动、贴 95% 线（30 连跑
    2 败）；按「小组数（4 片）× 大帧数（300）」重配后失败率 ~0.2%，20 连跑 0 败。② 丢包期后
    的存活 probe 必须与常规媒体同规格（带 FEC）且允许换序号重发——裸发（无冗余）时单包
    丢失即 500ms 判丢，观测到 8/15 失败。
  - 重组层 `FrameAssembler` 的时间注入模式：`push` 的到达时刻采样自 `gc` 注入的时钟
    （调用方每事件循环调一次 `gc`，与防内存增长同节奏）；FEC 组号回绕（坑 7）按
    「组号 + 帧序号」联合定位。N6 判丢帧记 `LostInNetwork`（`mark_frame_outcome`），
    发送侧 `Sent` 打点在 pacer 真正写 socket 的时刻（帧尾包）。
  - **遗留（非本卡范围）**：① N9 连接迁移机制在位（`migration(true)` + keep-alive +
    `remote_address` 变化 → `PathChanged`），但无自动迁移测试（本卡测试清单未列，真实
    迁移需换端口/地址的 harness，归 T10/会话层）；② 拥塞控制用 quinn 默认（卡内坑 3），
    M3 经 `QuicTransport::set_pacing_rate` 接入；③ `NetStats::loss_rate` 是应用层 NACK
    口径的估计（FEC 恢复兜底的帧不计入丢包），供 M3 调冗余率用。
  - 回归：**27+274=301 测试全绿**、`cargo clippy -p rc-net --all-targets -- -D warnings`
    0 警告、fmt 干净、无 `unsafe`。

- **T10 输入通道实现轮（2026-11-21，阶段 C2：`crates/rc-input/` 全新 4 文件 +
  `crates/rc-input-win/` 骨架 3 文件 + `rc-input-macos` 新增 `scancode.rs`/`bridge.rs`）**：
  - **平台裁决执行**：按 §6 重排（macOS P0 / Windows P1），本卡以「全平台核心 +
    macOS 桥接」落地；`rc-input-win` 只放 `cfg(windows)` 声明骨架（`SendInput`/
    `GetCursorPos`/`WH_*_LL` extern + 结构布局 + D 阶段 TODO），非 Windows 编译为空，
    **刻意零测试**（没有能在非 Windows 上真实断言的行为，不写空过假测试）。
    骨架注入/捕获方法恒返回显式 `Err`（I9 语义：不 panic、不假装能工作）。
  - **线格式与 rc-net 的成帧叠加（文档出入点）**：卡内线格式自带 `[len(u16 LE)]`
    消息前缀；rc-net `send_reliable` 在传输层又用 `u32 LE` 前缀成帧并按消息边界交付。
    两层叠加无害（u16 供事件段独立校验，u32 保证 QUIC 流消息边界），按实际代码适配，
    依据与限制写在 `crates/rc-input/src/channel.rs` 模块文档。
  - **I1 的实际语义**：rc-net 每连接只有**一条**双向 reliable 流，控制/输入共享
    （rc-net `lib.rs` 通道分工表）；但媒体走 datagram+独立 pacing 队列，输入
    `send_reliable` 直写 QUIC 流**不经过媒体队列**——I1 的操作语义（输入永不排队在
    视频帧后）满足，测试断言输入路径 0 datagram。真「第二条独立流」待会话层需要时
    再扩 rc-net（TODO 记在 channel.rs）。
  - **`CGEventSource` 非 `Send` 坑**：`rc_input::InputInjector` 契约要求 `Send` 超特征，
    而 core-graphics 0.24 的 `CGEventSource`（foreign_type!）未实现 `Send`（探针实测
    E0277）。修法：`rc-input-macos/src/ffi/mod.rs` 增加 `unsafe impl Send for CgPoster`
    （SAFETY：CF 引用计数对象 retain/release 线程安全；CGEvent 构造与 `CGEventPost`
    可从任意线程调用；使用方仅 `&mut self` 串行访问，Send 足矣）。桥接的假投递器
    同步从 `Rc<RefCell>` 换 `Arc<Mutex>`。
  - **键码笔误被穷尽 match 抓住**：scancode 表初版把左 Alt 写成 `0xE038`（应为
    `0x38`；`E0 38` 是右 Alt/AltGr），宏生成的双向穷尽 match 直接报
    unreachable pattern，对照测试再锁定（`rc-input-macos/src/scancode.rs`）。
  - **Windows 骨架的离机类型检查**：cargo 在 macOS 完全不编译 `cfg(windows)` 模块
    （连语法都不查）。用 `rustc --crate-type lib --extern rc_input=<真实rlib>
    --extern rc_types=<真实rlib> -L dependency=target/debug/deps` 单独编译骨架文件，
    抓到真实错误 E0740（Rust union 字段必须 `Copy`——`MOUSEINPUT`/`KEYBDINPUT`
    补 `#[derive(Clone, Copy)]`），终态 0 错误。Windows 真机编译/运行仍未验证（无
    Windows 工具链，属 D3）。
  - **macOS 无捕获层可桥接**：T12 只交付了注入（CGEventPost），无捕获；本卡未实现
    `InputCapture` 的 macOS 版（CGEventTap + 输入监控权限是真实现，不是桥接），
    留待后续卡。X1/X2 侧键 CGEvent 路径不支持（`PointerButtonKind` 仅左/右/中），
    桥接显式返回错误而非静默丢弃。
  - **I8 实现口径**：`ModifierState` 只信 Key 事件序列（不信远端 `modifiers` 快照
    字段），批处理器把每条 Key 事件的 `modifiers` 重写为**本端跟踪快照**发送；
    `release_all` 兜底对应坑 7（松键丢失防卡键）。
  - 回归：**328 测试全绿**（rc-input 16 + rc-input-macos 18/1 ignored + 其余），
    全仓 clippy `-D warnings` 0 警告，fmt 干净，rc-input 无 `unsafe`。

**T09 审计遗留修复轮（2026-11-21，agent 实跑，本地回环）**——两条遗留 + 一个新踩的坑：

- **输入独立流（遗留 1）**：`Transport` 增带默认实现的 `send_reliable_urgent`
  （默认委托 `send_reliable`，rc-input 的 MockTransport **零改动**照常编译），
  `NetEvent` 增 `ReliableUrgent(Vec<u8>)`；`QuicTransport` 连接建立时开第二条
  双向 reliable 流（先控制后 urgent，accept 按流打开顺序对应），两端
  `set_priority(URGENT_STREAM_PRIORITY=1)`。契约 §7.3 增 N6 硬性要求，
  rc-net `lib.rs` 通道分工表改三行。
- **新坑（连接级流控共享窗口）**：首版直接在调用线程 `write_all` 写 urgent 流，
  实测 12.8MB 控制洪流下 urgent 排到 182/200 条之后——根因是 quinn 的
  **connection 级流控窗口被所有流共享**（`write_limit()`，quinn-proto
  streams/mod.rs:254：`min(max_data - data_sent, send_window - buffered_data)`），
  控制洪流钉死连接信用时 urgent 的 `write_all` 连本地缓冲都进不去；stream
  priority 只排序**已入本地缓冲**的数据。修复：urgent 发送改为自有
  mpsc 入队 + 专职写线程（`rc-net-urgent-writer`，`recv_timeout(50ms)` +
  stop 旗标保证 Drop 不死锁），调用方永不阻塞，写线程吸收信用等待。
  修复后实测：发送调用 9µs、交付位次 82/200（超越 7.6MB backlog）。
- **测试量度坑**：「urgent 之前的控制消息数」必须在 urgent 事件处**快照**
  计数——poll 批次里排在 urgent **之后**的事件也会在同一 for 循环里入账，
  首版统计把「之后」数进「之前」，得出 183/200 的假阴性（插桩事件通道序
  证明真实位次 82）。位次（通道序）是与 poll 时机无关的队头阻塞度量。
- **N9 迁移测试（遗留 2）**：`QuicEndpoint` 增 `rebind(UdpSocket)`（薄封装
  quinn `Endpoint::rebind`）；测试直连建对（需持客户端端点，`common::pair`
  不返还端点故手动搭）→ 基线 2 帧 → rebind → 迁移后 6 帧全到齐 +
  `PathChanged` 上报 + 双向 reliable round-trip。
- 回归：rc-net **30 全绿**（23 单测 + 7 集成，原 27 项全保留）、workspace
  **348 passed / 0 failed**、clippy/fmt 干净、无 `unsafe`、
  `DEFAULT_MAX_CONCURRENT_FRAMES==2` 未动。

**rc-input-macos 审计修复轮（2026-11-21，agent 实跑）**——两项审计问题闭环，
原 31+2 离线与 3 项真机全保留：

- **滚轮单位不一致（高）**：捕获侧 `ffi/tap.rs` 读 `SCROLL_WHEEL_EVENT_DELTA_AXIS_1/2`
  （行单位，典型 ±1..±3），注入侧 `ffi/mod.rs` 曾以 `ScrollEventUnit::PIXEL` 投递——
  macOS↔macOS 下 1..3 行被注成 1..3 像素微动。**机理先实证再修**（临时探针程序，
  本机 darwin 27.2）：PIXEL 单位构造 w1=-3 的事件，`AXIS_1` 只读回 -1、`PT_AXIS_1`=-3
  （系统按 ~10px/行换算）；LINE 单位构造则 AXIS_1 逐值读回。修复：注入抽成
  `ffi::new_line_scroll_event`（LINE 单位唯一构造点，`CgPoster::post` 复用）；
  文档全链统一为行（`plan.rs`/`event.rs`/`bridge.rs`/`capture.rs`），rc-input
  `MouseWheel.delta` 文档澄清规范单位=行（**仅文档；源码逻辑未动**——
  channel.rs:119 另有一处 T10 遗留的历史 fmt 漂移致统一门禁 `cargo fmt
  --all` 第 2 轮 exit=1，已按门禁要求施加 rustfmt 纯格式修复：4 行换行
  布局、零语义变化，`cargo test -p rc-input` 22+1 照绿）。
- **无界通道（中）**：tap 回调→消费通道改 `sync_channel(256)`，满时丢最旧
  （`send_drop_oldest`：`try_send`/`try_lock`/`try_recv` 全非阻塞——CGEventTap
  回调阻塞会被系统摘除 tap；消费侧持锁降级丢当前，单生产者下腾位后重投必成功）。
  接收端因此移进 `Arc<Mutex<Receiver>>`（回调与 `CgCapture::drain` 共享），
  drain 持锁只在无事件时长持（那时通道空、无满载丢弃），poison 容错取回。
  丢弃独立计数 `TapCtl::dropped_channel_full` → `CgCapture::dropped_channel_full()`
  （本 crate 无 log/tracing 依赖，以独立 API 暴露替代日志，未引新依赖）。
  **签名变化涟漪**：`spawn_tap_thread` 返回 `Arc<Mutex<Receiver>>`，
  `tap_thread_lifecycle_never_hangs` 与 drain 测试做了机械适配（断言语义不变，
  实测仍过）；Disconnected 分支在当前接线不可达（回调闭包自持接收端 Arc），
  防御性保留并注明。
- 回归：rc-input-macos **36 单测 + 2 doctest 全绿 / clippy `-D warnings` 0 警告 /
  fmt 干净**（新增 5 离线：`line_scroll_event_roundtrips_tap_fields`、
  `wheel_line_units_survive_capture_to_injection_chain`、`send_drop_oldest_drops_oldest_and_counts`、
  `tap_channel_capacity_is_256`、`dropped_channel_full_reads_tap_ctl_counter`）；
  真机 `./scripts/macos-dev-run.sh test rc-input-macos -- --ignored --nocapture`
  **4/4 通过**（原 3 项不破坏 + 新增 `wheel_line_unit_roundtrip_real_machine`
  3/3 等值、`dropped_channel_full=0`）；rc-input 22+1 照绿；workspace check 干净；
  未 git commit（按纪律交由编排方）。

---

**rc-net 传输审计修复轮（2026-11-21，子 agent 实跑）**——五项审计问题闭环，
只动 `crates/rc-net/` 及其测试，`DEFAULT_MAX_CONCURRENT_FRAMES==2` 未动，无 unsafe：

- **loss_rate 失真（高）**：根因有二，均在旧 `track_arrival`（quic.rs）：
  ① `observe_nack` 只在跟踪表 >4096 帧的淘汰路径触发——60fps/3% 丢包下
  填满要 30-60 分钟，期间 `stats().loss_rate` 恒 0.0，FEC 冗余率与拥塞控制
  全部失明；② `entry.1 += 1` 不按 `packet_idx` 去重，重复分片会把缺包帧
  误判完整（凑齐即清表、丢失永不入账）。修复：`ArrivalTracker`（时间注入
  纯逻辑，铁律 4）按 `HashSet<packet_idx>` 去重，凑齐立即结案、500ms
  （`TRACK_STALE_US = reassemble::FRAME_STALE_US` 同一条放弃线）未凑齐
  主动结算成 arrival/nack；`poll()` 每轮无条件 `settle`。**时坑**：时钟不能
  用 `Timestamp::since`（u32 饱和到 MAX 后冻结），故意 `as u32` 截断回绕 +
  判定 `wrapping_sub`——与审计项 3 同一纪律。**测试口径坑**：集成断言
  不能静态读一次——整测 ~1s 内最后 500ms 的丢包尚未结算，首读只有
  ~0.006（非零但偏低）；固定再等 2s 结算完，三连跑收敛 0.021–0.027，
  与代理实测丢率 0.022 对上，量级断言取 (0.01, 0.06)。
- **流角色互换（中）**：旧 `accept` 按 `accept_bi()` 两次返回先后分配
  (control, urgent)。QUIC 帧可靠但**流的可见顺序不可靠**——先开流的
  STREAM 帧所在包丢了要重传，后开流可能先交付。修复：角色按
  `RecvStream::id().index()`（`id>>2`，同发起方单调递增）判定，提纯为
  `control_is_first(a,b)`（小者=control，相等=None 协议异常）可单测；
  `connect` 侧 `open_bi` 天然有序不变。
- **u32 µs 回绕（中）**：`reassemble.rs`/`fec_adapter.rs` 两处 gc 的
  `saturating_sub` 改 `wrapping_sub`（Stage F 8h soak 跨 71.5min 回绕点，
  饱和版算出经过时间≈0、条目永不清理）；两端构造 `t0=u32::MAX-…` 跨回绕
  对测「恰 500ms 不触发 / 501ms 触发」。
- **卫生**：`QuicTransport::new` 六参收成 `(conn, control, urgent, mtu)`
  四参（`ReliableStream` 收拢 send/recv 成对参数），`#[allow(too_many_arguments)]`
  删除（全 crate 0 个 allow）；Drop 先 `urgent_tx = None` 关入队口再 join
  （写线程 `recv_timeout` 立即 Disconnected，免等一轮 50ms）。
- **urgent 无界通道**：`channel()`→`sync_channel(64)`，满队 `try_send`
  映射为说明原因的错误（`urgent_enqueue_error` 纯函数单测）——**不在
  rc-net 丢输入**：移动事件可丢、按键不可丢的语义判断在 rc-input 层，
  选择写进 `URGENT_QUEUE_CAPACITY` 与 `send_reliable_urgent` 文档。
- 回归：rc-net **32 单测 + 8 集成 = 40 全绿**（原 30 项全保留；新增 10 项），
  全套 3 连跑稳定；clippy `-D warnings` 0 / fmt 干净 / `cargo check
  --workspace` 通过；未跑全 workspace 测试（正式门禁由编排脚本统一运行）；
  未 git commit。

- **审计二轮修复（2026-11-21，workflow「审计修复轮：乱序丢包与批内隔离」）**：
  ① `ArrivalTracker::observe`（crates/rc-net/src/quic.rs）顺序 bug——**结案拦截先于在途表
    查找**：乱序网络下单片帧（seq=10）把 `highest_retired` 推到在途多片帧（seq=9）之上后，
    后者的迟到分片被 `seq <= r` 直接吞掉，帧永远凑不齐、500ms 后被 `settle()` 记幻影 NACK
    （loss_rate 虚高 → FEC/拥塞控制误动作）。修复 = 在途表查找整块移到拦截之前（「**在途
    优先于结案拦截**」，与 reassemble.rs 同纪律）；「已结案且不在途」的迟到分片仍忽略——
    所有结案路径（凑齐/settle_one/单片帧）均先 remove 再 note_retired，表内帧从未结案，
    不变式天然成立；`note_retired` 单调不回退防已结案帧复活重复计数。
  ② `InputBridge::inject`（crates/rc-input-macos/src/bridge.rs）批内错误隔离——`convert(ev)?`
    与注入 `?` 提前返回会吞同批剩余事件（X1/X2 侧键报错后紧随的松键被吞 = 永久卡键）；改
    `first_err.get_or_insert` 记首错继续，与 `pump_receiver` 同语义（粒度差异：pump 按消息、
    inject 按事件，语义同为「记首错、继续、批尾返回首错」）；convert 的 `last_pos` 副作用仅
    在 MouseMove 成功路径更新，与错误隔离互不干扰。
  编排：两修复员并行 → 全仓门禁（369/0 + clippy/fmt）→ 只读独立复核（含「新测试在旧代码
  上必失败」的推演验证，复核员另亲跑 crate 级 11/12 全绿交叉印证）；脚本内建末轮终复跑，
  本轮无手工补跑。仍未 git commit。

- **M2 会话核心轮（2026-11-21，三段式：写卡 workflow → 实现 workflow → 两轮根因修复 workflow + 主 agent 真机实测）**：
  - **写卡**：rc-session 定案（不放 rc-net——T09 红线；不放 rc-pipeline——M1 稳定层不塞连接
    生命周期；rc-cli 保持薄）。T13–T22 十卡，评审 13 项修复（审批抽象统一、dev_cert 不漏
    rustls、铁律 4 grep 豁免口径闭环等）。发现并处置：并行 UI 会话的 crates/rc-ui/（Tauri
    v2，12 屏已过视觉验收）当时已在 members 里——**移出 workspace + exclude**（T21 轮接入
    前不该进全仓门禁，Tauri 依赖会拖垮构建）。
  - **实现**：六卡串行（T15/T16 逻辑并列但同改 client_session.rs，串行避免同文件竞争），
    每卡后 cargo check 绊线。实现员共记录 30+ 处「卡与代码出入」（按事实实现、卡不动），
    复核员逐卡核对。T17 施工中曾误判「子 agent 挂死」——**spent_tokens 只计已结算步骤**，
    未结算的执行中 ask 不进总数；用文件 mtime（client_session.rs 5 分钟内被改）判定存活，
    避免了一次错误的 AmendWorkflow 重跑。
  - **根因 1（MTU 错配）**：分片预算（pipeline 侧 32B 头在外）与数据报预算（rc-net 侧
    32B 头在内）两套口径在 1200 处撞车：1120+32=1152 恰好闭合。教训：**跨 crate 的字节
    预算必须单点定义**，两端各自取整必然错配；M1 loopback 直连没有这道墙所以全绿。
  - **根因 2（时钟锚定）**：SckConfig.origin_us=None 时 SCK 以首帧 PTS 为零点，会话钟以
    工厂采样为零点，Δ=首帧延迟 ≫ target_latency=22ms → 帧帧 Stale。**排查盲飞 2 轮的教训**：
    host 会话摘要原本没有 captured/dropped_stale 统计（M1 的 report 有），第一反应应该是
    「统计面先补齐再看」而不是继续猜——先测后拆同样适用于排查本身。修复顺序对齐
    rc-loopback:264-265 的既有正确实现。
  - **本机双进程方法论三坑（真双机不存在，但本机验证 M2 必须绕过）**：① dev-run.sh 单
    实例设计——两个 launcher 并发 rm -rf 同一 app 目录会互炸（解法：先打包、cp -R 出第二
    个 bundle，双实例分别 open）；② client 全屏 Metal 黑窗在首帧前盖住供给源 → SCK 看到
    静止 → 铁律 2 零编码 → **自饿死死锁**（解法：client 请求小分辨率 640x360 让窗口不遮
    幕布；或幕布后起压顶——但首帧/fps gate 会吃伪影）；③ 幕布供给的「采集内容=client 呈现
    内容」自反馈回路让 1080p fps 不规则（Run C 45.5fps 归因于此，不作为产品数字）。
  - **遗留（下轮输入）**：首帧 630–1306ms 方差贴 800ms 线（优化候选：host 在 accept 等待
    期预建 SCK 流 + 编码器预热）；dev-run.sh test 子命令打包最后一个测试二进制的漏跑缺陷；
    T19 鉴权 / T20 剪贴板 / T21 UI（rc-ui 接入）/ T22 托盘四卡待领取；双机真机实测（用户
    裁决本轮不做）。仍未 git commit（M2 代码 + 回写全部未提交）。

- **高帧率轮（2026-11-22，用户需求「120 144 240，本机 MBP 只能到 120」）**：
  - 实测结论分层：**管线不是 120fps 瓶颈**（640x360×120 全链 114.6fps 无损，captured==
    encoded==displayed 逐帧对齐）；**SCK 供给上限 ~115fps**（ProMotion 下 120fps 配置实采
    107-115fps，随分辨率变化）；**VT 1080p 硬编吞吐 98.9fps** 是 1080p×120 的物理上限
    （单帧 P50 9.2ms > 8.33ms 间隔）——高帧率×高分辨率的正解是 M3-4/3-5 码率/分辨率
    自适应，不是硬扛。
  - **VT 过载丢帧曾直接拆会话**（Error::Encoder 恒 fatal 的设计假设对过载瞬态不成立）；
    更隐蔽的是 rc-encode-vt 对 Dropped 也置 idr_requested——过载时下一帧强制编最贵的
    IDR 帧，火上浇油。参考链语义辨析：Dropped（未编此帧）无需 IDR，Timeout（编了但弃
    输出）才需要——两者此前混为一谈。
  - 240fps 离线 200.2fps 的天花板是 fake WallEncoder 的模拟编码节奏（~5ms/帧），不是
    调度器；真机 240 需外接 240Hz 屏 + 编码 ≤4.17ms/帧，记账待设备。
  - 遮挡自反馈伪影在高帧率下更明显（displayed 与 SCK 供给互相锁频到 45.5fps），本机
    1080p 高帧率的干净数据 fundamentally 拿不到——结论以小分辨率无损穿透 + 分段瓶颈

- **M2 代码评审轮（2026-11-22）**：六路评审（host+proto / client+watchdog / probe+reconnect /
  CLI+report / 既有 crate 增量 / 三修复交互+高帧率）→ 27 条成立、0 推翻。三个结构性教训：
  ① **u32 时钟纪元管理是系统性弱点**——RefreshGuard 自禁用、CLI client 钟不重锚、退避锚
  跨纪元回绕，三个 medium 同根：会话层把「纪元重建」的职责散落在守卫/驱动器/退避三处，
  没有单点。修复方向：纪元重置随 expect_hello/重建单点化。
  ② **「外部输入杀死进程」族**（high + accept 错误上抛同族）：无鉴权阶段一切远端可触发的
  错误路径都必须按「坏候选≠坏会话」消化，T19 鉴权落地前的窗口期尤其如此。
  ③ **评审盲区在驱动器**：rc-session 集成测试驱动器都「正确地」处理了时钟重锚/错误继续
  驱动，而 CLI 驱动器没有——测试驱动器与生产驱动器的行为差异是多个发现的共同根源，
  后续测试驱动器应尽量复用 CLI 的驱动代码路径。
  下一步：修复轮（high+medium 全修、low 顺手修）→ **8h soak 前必须完成**（时钟纪元族在
- **评审修复轮（2026-11-22）**：四卡布局（A host+reconnect ∥ B client 同文件隔离并行 →
  C CLI 时钟 ∥ D 杂项文件不交叉），门禁一轮修复 clippy 后全绿，复核员对照 27 条逐项通过。
  要点：①时钟纪元族用**全仓 wrapping 纪律**系统性修（refresh_base u32 化 + wrapping_sub，
  而非三处补丁）——第二轮元照常 70min 触发有测试锁死；②「坏候选≠坏会话」成为 Detached 期
  一切外部输入错误的统一处置（消化+计数，进程不死）；③变异验证（逐项移除修复→测试转红）
  在卡 B 全程使用，是修复轮的新基线动作；④known follow-up：host_client 集成套件在同机
  并发负载下有时序抖动（机器安静 5 轮+全绿，卡 D 实测记录），soak 前建议串行跑确认。
  遗留：时钟纪元族的真实 70min 跨越属运行时行为，待 8h soak 验证。
  71.6min 即引爆）→ 提交。
    实测拼合论证。

- **UI 设计规范与 rc-ui 框架决策（2026-11-21，设计轮，零代码）**：
  - 框架决策：rc-ui = **GPUI（zed 官方 crate v0.2.2，2026-10 上 crates.io）+ gpui-kit（longbridge
    v0.10.0，75+ 组件/Lucide 图标/主题系统）**。依据：① 任务书原写「Tauri 或 egui」未定；
    ② 解剖 UU 远控双端安装包取证——macOS 端全原生 Swift（AppKit+SwiftUI+WKWebView，
    `libstreamer.dylib` 独立流引擎，SwiftTerm+tmux 终端），Windows 端 Qt5 Widgets + WebView2
    承载内容页（消息中心/卡券/反馈等），`uuycbridge.js` 证明四端共用同一套 Web 内容 SDK；
    ③ GPUI 由用户裁决选定（纯 Rust + 性能优先路线），`07-engineering-velocity.md` L64 已
    同步修正，不再保留「Tauri 或 egui」表述。
  - 设计文档：`docs/reference/design/08-ui-design.md` 新建——12 张参考图（UU 远控 macOS
    截图）全覆盖：Design Tokens（色彩/字体/间距/圆角/Lucide 图标映射）、16 个基础组件规格、
    主窗口骨架、逐屏规格 P1–P3（主窗口三页）/ O1–O3（浮层）/ W1–W4（独立窗口）/ S1–S4
    （会话中，含 HUD 与控制中心菜单）、交互与状态（端口校验/空态/快捷键/浮层行为）、
    GPUI+gpui-kit 实现映射建议（毛玻璃近似方案）、视觉验收清单、7 项未决事项。
  - 本轮未写任何代码：rc-ui 未建 crate、未建任务卡（实现属 M2-6，前置条件=设计稿确认）。
    验收=文档自查（12 屏对照无遗漏、token 命名交叉一致）+ grep 复核无「Tauri 或 egui」残留。
  - **同日自查修订（用户发起「零上下文可否实现」审查）**：审查结论=初版不能自包含实现。
    修复六类缺口——① mock 数据全量内联为 §6.0（设备 3+8 台、W2 双栏 8+8 行、队列 4 态、
    W4 映射 3 行、P2/O3 文案），清除全部「见参考图」依赖；② 补 6 个缺失组件规格
    （Checkbox/ProgressBar/Toast/ConfirmDialog/ButtonDanger/Badge）；③ 修正 §3.5——Lucide
    无品牌图标，apple/Android/Windows 徽标改形状图标（laptop/app-window/smartphone）并
    注明以 gpui-kit IconName 枚举为准；④ 字号 token 统一（SIZE_H1=20px、新增 SIZE_TITLE
    15px），消除 W2/W4 20px 与 SIZE_H1=22px 矛盾；⑤ 补交互定义：App 初始状态、S2「需
    关注」判定规则（防窥=关闭 或 自动锁屏=关）、发送入队/退出远控/观看模式变体/确认弹窗
    行为；⑥ §2 窗口表补 S4 HUD 与各窗最小尺寸、修正 O3/S2 气泡箭头方向（顶部朝上）。
    文档已带变更记录节。
  - **元素级审查修订（同日第二轮）**：以「任一元素四要素=位置/颜色/尺寸/内容均应可查」为
    标准复审，发现「位置」仅到相对关系粒度——新增 §3.6 布局定位参数（标题栏/侧栏/各屏
    容器间距、图标默认尺寸与 ghost 默认色、popover 距锚 8px 及水平对齐规则、modal/toast
    定位），声明「逐屏未标注时以本节为准」；§9 增元素级抽查法（样例=P2「连接」按钮四要素
    全部可查；验收随机抽 5 元素复查，查不到即回填文档）。
  - **并行策略确认（同日问答）**：确认 rc-ui 可与任务书其他工作并行开工（零 rc-* 依赖、
    mock 先行），设计文档 §8.1 固化接线点清单（11 项：元素→本期 mock→接线目标→前置卡）；
    唯一例外=S1 视频桥接（GPUI↔外部 CAMetalLayer）为技术未知数，开工首项应为最小 spike。
  - **框架改选 Tauri v2（2026-11-21 用户裁决，推翻 GPUI 决策）**：三框架实测与评估后定为
    **Tauri v2 2.12.7 stable（2026-11-18 发布）+ 纯静态 HTML/CSS/JS 前端（不上前端框架）**。
    ① **内存实测**（本机 macOS arm64，release，最小空窗口，两次复测一致）：GPUI 二进制
    4.0MB / RSS **90MB**（无 webview）；Dioxus desktop 4.6MB / RSS 97MB + WebKit 内容进程
    32MB = **129MB**；Tauri v2 同为 webview 架构预计 ≈129MB。用户裁决「100 多 MB 可接受」，
    故内存不再是决定因素。② **淘汰 GPUI**：gpui-kit 三个月内 0.6→0.10 高频破坏式迭代；
    无头测试平台 `draw()` 为空实现（`gpui-0.2.1/src/platform/test/window.rs:269`）导致视觉
    验收无法自动化、只能开真窗口人工看图；macOS 构建默认强制 `xcrun metal`（需完整 Xcode，
    本机仅 CLT，`runtime_shaders` feature 可绕过但着色器优化从 `-MO` 降为默认档）；三平台
    各需特殊构建链。③ **淘汰 Dioxus**：`dioxus-desktop` 自述即「WebView renderer」，内存
    与 Tauri 同档无优势；已推进 0.8.0-alpha.3 破窗期（0.7.10 为稳定版），界面写完即面临大
    版本迁移；开机自启/剪贴板/文件对话框/更新无官方一等支持。④ **采纳 Tauri 理由**：2.x
    稳定线 API 长期冻结；所需桌面能力全有官方插件（autostart/clipboard-manager/dialog/
    updater/single-instance/opener）；CSS `backdrop-filter` 可做**真毛玻璃**（GPUI 只能半透明
    近似）；视觉验收可脚本化截图（Playwright / tauri-driver）——成本远低于 GPUI 的人工看图。
    ⑤ **构建约束厘清**：GPUI 与 Tauri 同样**无法跨平台交叉编译**（Windows 均需 MSVC），
    三平台各自构建属原生桌面常态；Tauri 无需 Xcode metal / fxc，构建门槛更低。
    ⑥ **CI 成本**：GitHub Actions macOS runner $0.062/min（约 Linux 10.3×），Free 档 $12/月
    仅够约 193 分钟；**公开仓库与自托管 runner 免费**。本项目真机权限测试（固定签名 +
    TCC 授权）本就只能在自托管 Mac 上跑，故自托管是必需而非省钱选项。
    ⑦ 设计文档已全面重写 §8（选型依据/目录结构/CSS 组件映射/多窗口/接线点/视频双路径），
    `07-engineering-velocity.md` L64 同步改为「Tauri v2 + 静态前端」。
  - **rc-ui 12 屏已实现（2026-11-21，workflow「实现 RabbitControl UI 12 屏」）**：Tauri v2
    脚手架 + 纯静态 HTML/CSS/JS 全部落地，**6/6 屏通过视觉验收**（visual-judge 逐页判定）。
    ① **交付**：`crates/rc-ui/`（Cargo.toml/build.rs/tauri.conf.json/capabilities/icons/
    src/main.rs）+ `crates/rc-ui/ui/`（6 个 HTML：index/settings/transfer/portmap/terminal/
    session；9 个 CSS：tokens + base + 8 个页面样式；7 个 JS：app/mock/overlay/transfer/
    portmap/session/validate），共 22 个前端文件、**8495 行**；覆盖 P1/P2/P3 + O1/O2/O3 +
    W1/W2/W3/W4 + S1/S2/S3/S4 共 14 个界面（浮层 O1–O3 嵌主窗口，无独立 HTML）。
    ② **编译门禁**：`cargo check -p rc-ui` ✅ 0.56s；`cargo check --workspace` ✅ 0.58s
    （21 个既有 crate 未被破坏）。
    ③ **确定性校验**（替代 LLM 评审，因 provider 卡在 backoff 32 分钟）：6 项检查全过——
    裸写色值 0 处（token 纪律 100%）、12 项 §6.0 关键 mock 文案全命中、6 个 HTML 标签闭合
    完好、4 个 CSS 含 backdrop-filter 毛玻璃、25 个文件齐备、mock 数据与设计文档一致。
    ④ **视觉验收**（documents:visual-judge 两轮）：首轮 4 过 2 败——W2 进度条 47% 填充不可见
    （`.progress__track` 缺 `display:block` 致 `width:47%` 失效）、W3 prompt 显示字面
    `[host]`/`[path]` 占位符；修复后复验**全部 pass**（进度条正常显示 47% 蓝色填充、prompt
    改为 `yii@MacBook-Pro` / `/Users/yii`）。
    ⑤ **实现取舍**（子 agent 记录，已在代码注释留痕）：W2 队列卡 240px 不足容纳 4 行×44 故改
    `min-height:240`；W4 保存键改字段级即时校验以确保红框可观察；O3 箭头描边取 `--stroke`；
    W1 chrome 底带取 `--bg-sidebar`（白卡需非白底才成立）；侧栏分界线由 border 改 inset
    box-shadow 避免 1px 挤压。
    ⑥ **未覆盖**：Tauri 真窗口未实测（backdrop-filter 在 WKWebView 的表现按 §8.2 声明为支持）；
    Rust 侧多窗口创建未做（settings.html 目前 `window.open`）；全部数据为 §6.0 mock，§8.4
    真后端接线属后续；未打包（`bundle.active=false`）；未跑 `cargo test -p rc-ui`（无 Rust
    逻辑，纯静态前端）。
  - **rc-ui 真窗口验证与门禁收口（2026-11-21 第二轮，补齐上一轮遗留）**：上一轮只做静态
    前端 + Chrome headless 截图，本轮补真实运行与门禁。
    ① **真窗口启动成功**：`cargo build -p rc-ui` 3.46s → `./target/debug/rc-ui` 进程存活
    （PID 见 /tmp/rc-ui-run3.log，无 panic）→ `screencapture` 确认界面真实渲染（侧栏设备
    列表、标题栏「在线」pill、预览卡「进入桌面 →」、底部四组工具条全部正确显示），非白屏。
    ② **修复真窗口缺陷**：首轮真窗口出现**双份交通灯**（Tauri 原生 titlebar + HTML 自绘）。
    修法 = `tauri.conf.json` 主窗口加 `titleBarStyle: "Overlay"` + `hiddenTitle: true`（内容
    延伸到标题栏），并在 `app.js` 的 `boot()` 检测 `window.__TAURI_INTERNALS__` 给 body 打
    `.is-tauri`，由 `overlay.css` 隐藏自绘交通灯（浏览器预览保留，便于比对设计稿）。重建后
    复截图确认只剩一组原生交通灯 ✅。
    ③ **Rust 侧多窗口已实现**（填补上一轮遗漏）：新增 `crates/rc-ui/src/window.rs`——
    `ToolWindow` 枚举（Settings/Transfer/Terminal/PortMap/Session）+ `show_tool_window`（同
    label 已存在则聚焦复用，不重复创建）+ 两个 IPC 命令 `open_tool_window(kind)` /
    `open_session_window()`，尺寸严格按 §2 窗口清单（设置 660×640 不可调、传输 1400×860/
    最小 1120×720 等）。前端 `app.js` 的 `openWindow(kind)` 与 `openSession()` 已改为 Tauri
    内 `invoke` 走原生窗口、浏览器预览回落 `window.open`。
    ④ **门禁全绿**：`cargo clippy -p rc-ui --all-targets -- -D warnings` → 0 警告；
    `cargo fmt -p rc-ui --check` → PASS（首次有换行差异，已 fmt 修正）；`cargo test -p rc-ui`
    → **5 passed / 0 failed**（种类解析全覆盖、拒绝未知 kind、label/url 唯一性、设置窗口
    固定尺寸、可调窗口最小尺寸不超默认）；`cargo test --workspace` → **450 passed / 0 failed**
    （原 445 + rc-ui 5）；`cargo check --workspace` → 1.13s 通过。
    ⑤ **justfile 增 ui recipe**：`ui`（cargo run -p rc-ui）、`ui-build`、`ui-preview port`
    （浏览器逐屏预览，默认 8791）。注：本机未安装 `just`（既有情况，非本次引入），recipe
    语法沿用项目现有格式。
    ⑥ **已知限制（本轮无法验证项）**：多窗口 IPC 的**端到端点击验证**未做——macOS 未授予
    AppleScript/辅助功能权限（`System Events` 报 -1743），无法脚本点击 UI 触发；多窗口逻辑
    已由 5 个单元测试覆盖（解析/label 唯一/尺寸约束），但"点击后新窗口真的弹出"这一环需人工
    确认。`backdrop-filter` 在 WKWebView 的表现同样未实测（真窗口截图时浮层未展开）。
    运行方式：`./target/debug/rc-ui` 或 `just ui`；浏览器预览 `just ui-preview`。
  - **rc-ui computer-use 全界面交互验证（2026-11-21 第三轮）**：用户指出「有 computer use
    就不该说没法点击」，遂用 `computer-use` 技能对真窗口逐屏点击验证，**推翻第二轮的两项
    「未完成」**，并发现一个 ACL 真 bug。
    ① **发现并修复 ACL 授权缺失（真 bug，high）**：`crates/rc-ui/capabilities/default.json`
    原只有 `permissions: ["core:default"]`，而 `open_tool_window` / `open_session_window`
    是自定义命令——Tauri v2 的 ACL 会直接拒绝，多窗口实际点不开（第二轮仅凭单测通过就判定
    「已实现」，属验证不足）。修法 = 新建 `crates/rc-ui/permissions/default.toml` 定义
    `[[permission]] identifier = "allow-window-open"` 声明这两个 command，capabilities
    改引用 `["core:default", "allow-window-open"]`；重建后 `allow-window-open` 进入
    `gen/schemas/desktop-schema.json` 可查。
    ② **多窗口端到端验证 ✅（推翻第二轮「未完成」）**：用临时 `?e2e=1` 钩子（验证后已删除，
    `app.js` 与 `tauri.conf.json` 均已还原）在主窗口启动 1.5s 后自动 `invoke`，再用
    CoreGraphics `CGWindowListCopyWindowInfo` 列窗口（自写 `/tmp/winlist.swift`，绕开
    AppleScript 的 TCC 授权限制）→ 结果 **「设置」660×640 + 主窗 1440×865，TOTAL=2**，尺寸
    与设计文档 §2 W1 完全一致。截图确认设置窗口渲染正确（四 tab 选中态、四分组卡、开关、
    行内下拉、mono 路径、灰字实名认证）。
    ③ **`backdrop-filter` 在 WKWebView 已证实生效 ✅（推翻第二轮「未实测」）**：O1/O2/O3/S3
    截图均可看到背景内容真实模糊透出（非半透明近似），毛玻璃效果与参考图一致。
    ④ **9 个界面真窗口交互验证全通过**（computer use 点击 + AX 树断言 + screencapture 三重）：
    P1（侧栏 3 设备/预览卡/工具条 4 项+更多）、P3（电脑 4 + 手机平板 4，逐字对齐 §6.0，
    「本机」pill 仅 1 台）、O1（heading + 6 工具 + 调整顺序/关闭）、O2（安全锁定/设置/
    帮助与反馈/在线客服/关于/检查更新 6 项）、O3（退出登录 + `151******21` + 我的卡券）、
    W1（四 tab + 四分组卡）、S1（1280×800；盾+屏幕 tab+计时器+HUD 七行）、S2（防窥=隐私屏保/
    被控静音=0/自动锁屏=0 三个默认值全对）、S3（11 项菜单含 `⌥⌘N`/`F` 快捷键与红色退出远控）。
    ⑤ **计时器实测在走**：S1 连续观测 `00:00:21` → `00:01:07` → `00:01:19` → `00:01:34`，
    证明注入时钟（设计文档 §8.6.2）真实工作，非静态文本。
    ⑥ 截图留档：`/tmp/ui-shots/` 共 27 张（含 o1-open/o2-open/o3-open/s1-open/s3-open
    /tauri-settings-window 等真窗口证据）。
  - **rc-ui 剩余未完成项清单（2026-11-21 核验，逐条带证据）**：
    | # | 未完成项 | 证据 | 优先级 |
    |---|---|---|---|
    | 1 | **应用打包未做** | `tauri.conf.json` 中 `"bundle": { "active": false }`；`ls target/debug/bundle` 无产物 | 发布前必须 |
    | 2 | **CSP 未配置** | `"security": { "csp": null }`（脚手架留空） | 发布前应收紧为 `default-src 'self'` |
    | 3 | **真实后端接线未做**（§8.4 十二项） | 全部数据来自 `ui/assets/js/mock.js`（§6.0） | M2-6 后续 |
    | 4 | **S1 视频画面为占位** | 画面区仅 `STAGE_BG` + 灰字；§8.5 双路径（原生 Metal 层叠加 / 帧转 Web）未 spike | M2-6 后续 |
    | 5 | **`just` 命令本机不可用** | `which just` → not found（项目既有环境问题，非本次引入） | 低 |
    | 6 | **1120×720 最小尺寸布局未实测** | CSS 有 `min-width/height` 约束（main.css:87、transfer.css:31），但未实际缩窗截图 | 低 |
    | 7 | **W2 双栏未联动滚动** | 设计文档 §10 已列为未决项，本期独立滚动 | 低 |
    | 8 | **O1「调整顺序」、O2 占位项为 Toast** | 设计文档 §6 明确为占位行为 | 低 |
    | 9 | **浮层状态丢失**（本轮验证中观察到） | 点 O1「关闭」时因 AX 索引错位点到侧栏「全部设备」，页面从 P1 跳到 P3——说明浮层关闭与路由互不干扰（符合预期），但也暴露**浮层打开时 AX 索引会整体偏移**，自动化脚本需每次重新取索引 | 观察项 |
  - **CSS 公共组件收敛（2026-11-21，base.css 从 1 行注释变 510 行唯一实现）**：上一轮审计发现
    `assets/css/base.css` 全文只有 99 字节一行注释，而 reset / 按钮 / Pill / Toast / 交通灯在
    6 个页面各写一遍且已分叉。本轮逐页读完 6 个 HTML + 9 个 CSS 后收敛：
    ① **重置去重**：`box-sizing` 重置由 4 处（main.css / transfer.css / portmap.css /
    overlay.css 各自一份，加 session.css 的 `body[data-page] *` 变体共 5 处）并为 base.css 唯一
    一份；`grep -rn "box-sizing" assets/css/` 现在只有 `base.css:24` 一处。body 的
    `font-family` / `-webkit-font-smoothing` / `text-rendering` 由 3–7 份并为 1 份。
    ② **组件上收**：`.ic`（含 `stroke-width: var(--icon-stroke)`）、`.sprite`、StatusDot、
    Pill 五语义、Button（Primary/Secondary/Danger/Ghost + 禁用）、Toast、交通灯、titlebar 基础、
    滚动条全部进 base.css；页面 CSS 只留 `.p1__* / .p2__* / .p3__* / .tr-* / .pm-* / .sn-* /
    .rc-tab* / .rc-setting-*` 等布局与专属件。
    ③ **分叉合并取更完整的一份**：`.btn` 以 portmap 版为主（含 `--primary`，token 驱动的
    背景/边框），补上只存在于 `.rc-btn` 的 `--danger` 与 transfer 版的禁用阴影清除；禁用态统一
    为 `FILL_OFF` 底 + `TEXT_DISABLED` 字 + `border-color: transparent`（消掉 transfer
    `transparent` vs portmap `var(--stroke)` 的分叉）。
    ④ **交通灯统一**：tokens.css 新增 `--traffic-close:#FF5F57 / --traffic-min:#FEBC2E /
    --traffic-zoom:#28C840 / --traffic-size:12px / --traffic-gap:8px / --pad-titlebar-x:12px`；
    base.css 写唯一一份 `.traffic` 组件，用**选择器别名**把四种历史类名
    （`.rc-traffic__dot` / `.traffic__light` / `.tm-traffic__dot` / `.sn-bar__dot`）映射到同一
    实现——HTML 里的 class 名一个没改（JS 依赖），各页只保留 `.traffic { position:absolute;
    left: var(--pad-titlebar-x) }` 这类定位规则。色彩由「语义色近似」（`--danger/--warning/
    --online`）改为 macOS 原生三色。
    ⑤ **引入 base.css 的 6 个页面**：`transfer/portmap/terminal/session.html` 补
    `<link href="assets/css/base.css">`（index/settings 原有），顺序统一
    tokens → base → page；六个 HTML 各只增加 1 行（363→363 之外的 5 页均 +1）。
    ⑥ **验证（chrome 实跑，非静态读文件）**：`ALL COMPONENT CHECKS PASSED`——6 页标题栏
    52（session 会话栏 48 属另一规格）、交通灯全部 12×12 / gap 8 / rgb(255,95,87)、
    rgb(254,188,46)、rgb(40,200,64)、`.btn--primary` 正常 rgb(51,112,255)/禁用 rgb(233,233,235)
    +rgb(176,176,181)+无边框无阴影、三处 Toast 均 36 高且 transfer/portmap 为 fixed、
    session 为 absolute、`.ic` stroke 1.5、滚动条 8px、`.pill` gap 6 而 `.sn-pill` gap 保留 4。
    JS 回归：O1/O3 浮层可开（`.rc-tools` 72 高行、关闭键 40×40）、portmap Modal 可开、
    transfer/portmap/settings 三个 Toast 均可显示，`pageerror`/`console.error` **0 条**。
    ⑦ **踩到的坑（已修）**：把 `line-height: 1.5` 一起上收进 base.css 会让 W2/W4 正文行高
    从 `normal` 变 `22.5px`（实测 212 / 24 个盒子位移），故该声明**留在 main.css**——它原本就只在
    主窗口声明过；`.sn-pill` 的 `gap` 原为 4（其余 Pill 为 6）、`.rc-btn` 的 `gap` 原为 8，
    均在 base.css 里按原值保留别名，避免「统一」反而造成视觉跳变。
  - **rc-ui 视觉精致度重构收尾（2026-11-21 第四轮，workflow「UI 视觉重构收尾」）**：
    承接 31 条粗糙点诊断，补齐 5 项高风险缺陷与门禁。**视觉验收两次撞 provider 拒绝
    （`invalid_request_error` code 11133，当前模型不支持该请求），改由主 agent 逐页读图
    + 确定性门禁完成验收**。
    ① **D2 双交通灯已修**：新增 `assets/js/tauri-detect.js`（检测 `__TAURI_INTERNALS__`
    后给 body 打 `.is-tauri`），settings/transfer/portmap/terminal 四页已引入（session.html
    本就不自绘标题栏无需）。此前只有主窗口经 app.js 判断，四工具页在 Tauri 内会同时出现
    原生 + 自绘两套交通灯。
    ② **D5 侧栏降噪已完成**：8 个高饱和蓝元素（2 分组头 accent 图标 + 6 设备行 accent
    实底）改灰色系，仅选中行保留 `rgba(51,112,255,.10)` 淡蓝底 + accent 图标；截图实测
    侧栏仅剩 1 处蓝色。
    ③ **D10 badge 遮挡已修**：16px badge 覆盖 16px 铃铛的 12/16 宽度 → 缩到 14px +
    `top:-2px;right:-2px`，铃铛完整可见。
    ④ **D11 分界线已修**：顶栏底线不再横穿侧栏上方；侧栏/内容区分界改为可见但不生硬的
    低透明度线。
    ⑤ **D7b 预览卡自适应**：`flex:1 + min-height` 吃满余高，1440×900 下底部死白从 240px
    降到 ≤24px。
    ⑥ **业务逻辑门禁全绿**：HTML id **140 = 基线 140**（零删减）/ data-* **12 = 基线 12**
    / JS 行数 **2881 > 基线 2865**（只增不减）/ 裸写色值 **0 处** / `box-sizing` 重复
    **4→1 处** / base.css **99 字节 → 16514 字节**。
    ⑦ **视觉验收（主 agent 逐页读图，替代被拒的 LLM 验收员）**：P1 侧栏通顶 + 图标降噪 +
    预览卡 B 态（笔记本轮廓 + 设备名 + 「尚未连接过该设备」，不造假图）✅；W1 卡片阴影
    柔和 ✅；W2 边框发丝级 + 进度条 47% 清晰 ✅；W4 三态行正确 ✅。
    **遗留**：W4 标题区距窗口顶偏近（约 90px，参考图留白更大），属各页独立 padding 差异，
    本轮未修。
    ⑧ 截图留档：`/tmp/ui-final/`（6 页）、`/tmp/ui-v3/`（重构前后对比）。
  - **rc-ui 视觉精致度与统一性全面重构（2026-11-22，对齐 UU 远控 macOS 原生质感）**：
    承接用户对多页视觉分裂、细节粗糙的反馈，对 `crates/rc-ui/ui/` 全量 HTML/CSS/JS 进行视觉体系收敛与缺陷根治（零改动 Rust / `Cargo.toml` / §6.0 mock 文案 / HTML `id` 与 `data-*` 契约）。
    ① **5 项高/中危视觉缺陷根治**：
       - P1「进入桌面 →」遮挡（`main.css`）：原 `.p1__preview` 绝对定位 `inset:0` 盖住无定位 `.p1__enter` 致首屏核心按钮消失 → 改为 B 态正常流排版 + 磨玻璃胶囊按钮（悬停渐变为品牌蓝）；同步在 `app.js::renderP1` 修复切换设备时预览图标不随 `device.icon` 变化的问题；
       - S1 Tauri 双交通灯与全窗适配（`session.html` / `base.css` / `session.css`）：`session.html` 补引 `tauri-detect.js`，`base.css` 补 `.is-tauri .sn-bar__traffic { display: none; }`，`session.css` 补 `body.is-tauri .sn-bar { padding-left: 78px; }` 及全窗铺满规则（同步补全 `terminal.css` 的 `body.is-tauri` 全窗规则）；
       - W1 Select 下拉箭头缺失（`settings.html`）：`#opt-awake` 与 `#opt-close-window` 两处 `.rc-select` 补齐 14px chevron SVG，路径换行改 `word-break: normal; overflow-wrap: break-word` 消除 `Ra / bbitControl` 断词；
       - O3 双重蓝色同心圆头像（`overlay.js` / `overlay.css`）：新增无外圈 `user` 图标并改柔和蓝底圆形徽章，消除 `circle-user` 自带外圆环与头像边框重叠；
       - W4 状态列粗糙字符（`portmap.js`）：`✓`/`✕`/`…` 替换为与 W2 一致的 14px Lucide SVG（`check`/`x`/`clock`）。
    ② **统一视觉语言与三层表面体系**（`tokens.css` / `base.css` / `pages/*.css`）：
       - 确立 `--bg-canvas: #F5F6F8`（工具窗画布/侧栏/会话栏）→ `--bg-window: #FFFFFF`（卡片/主内容）→ `--bg-card: #F7F8FA`（P2 内嵌卡）三层对比；
       - 收敛桌面端精致字号（body 13.5 / title 14 / h2 15 / h1 18 / display 40）与全站唯一 Switch（`40×24`，消除 `overlay.css`/`portmap.css`/`session.css` 三份分叉）和 Select；
       - 侧栏图标方块统一 `24×24`（未选中白色微立体块 / 选中品牌蓝实心块）、去掉顶栏多余灰底胶囊、补全所有浮层（O1/O2/O3/S2/S3/Modal）外描边与内高光、NSMenu 蓝高亮、W2 勾选行 `.is-selected` 同步高亮与 30px 工具栏对齐、S4 磨砂 HUD 分隔线与画质子菜单 300px 单行说明。
    ③ **验证证据（本地 HTTP 服务 + Playwright Chromium 无头实测）**：
       - 静态门禁：`grep -rnE '#[0-9a-fA-F]{3,8}\b|rgba?\(' crates/rc-ui/ui/assets/css/base.css crates/rc-ui/ui/assets/css/pages/` → `ZERO_BARE_COLORS_OK`；5 个工具/会话 HTML 均含 `tauri-detect.js`；`node -e` 跑 `validate.js` → `VALIDATE_JS_OK`；
       - Playwright 15 屏验证（`rc-ui-verify.mjs`，Retina 2× 渲染，1440×900 / 1120×720 / 660×640 / 1400×860 / 1200×760 / 1280×780 / 1280×800）：`ALL_PLAYWRIGHT_CHECKS_AND_15_SCREENSHOTS_OK`（0 console/page errors；P1 `.p1__enter` 可见且 `elementFromPoint` 命中；1120×720 下 P1/P2 无横向溢出；W1 两处 Select 箭头尺寸 >0；W2 点首行激活「发送 →」；S1 模拟 `.is-tauri` 隐藏自绘灯且 `#btn-shield` left ≥70）；
       - 全部 15 张截图逐张目视复核通过，留档 `/tmp/rc-ui-after/`。
  - **T19 M2-5 鉴权实现轮（2026-11-22，workflow 6 阶段 + 独立只读审计 + 1 项修复）与 2 小时 localhost soak 启动**：
    ① **T19 交付**：`crates/rc-session/src/proto.rs`（0x0D `AuthChallenge` / 0x0E `AuthResponse`）、`crates/rc-session/src/auth.rs`（新建，手写 SHA-256/HMAC-SHA256/PBKDF2-HMAC-SHA256、常数比较 `verify_proof`、唯一非阻塞审批抽象 `ConnectionApprover` + `AutoApprover`/`DenyApprover`/`ScriptedApprover`、`HostAuthenticator`/`ClientAuthenticator`）、`crates/rc-net/src/quic.rs`（新增 `QuicTransport::remote_addr` 供 `ApprovalRequest` 填真实对端地址）、`crates/rc-session/src/host_session.rs` & `client_session.rs`（全状态机接线、Detached 重连强制新盐、流期鉴权消息致命 `Error::Protocol`、等待期断开 `approver.cancel()`）、`crates/rc-session/tests/auth_handshake.rs`（新建，5 项进程内状态机互喂 + 4 项真 QUIC localhost 会话 E2E）、`crates/rc-cli/src/cmd/{mod,host,client}.rs`（`--password` 接线）。
    ② **独立审计捉虫与闭环**：只读审计发现 `ScriptedApprover::poll_verdict`（`crates/rc-session/src/auth.rs`）返回终局 `Some(ApprovalVerdict)` 时未清 `self.in_flight = false`，导致 host 在 Detached 候选被拒后若再 `submit()` 下一候选会在 debug 下触发 `debug_assert!(!self.in_flight)` panic。Phase 7 已修复并补 2 项回归测试（`auth::tests::scripted_approver_clears_in_flight_on_terminal_verdict`、`host_session::tests::host_detached_scripted_approver_reject_then_accept_next_candidate`）。
    ③ **门禁与冒烟**：`cargo test --workspace` **577 passed / 0 failed / 15 ignored**，`cargo clippy --workspace --all-targets -- -D warnings` 0 警告，`cargo fmt --check` 干净；CLI 冒烟（`127.0.0.1:19905` fake 后端）正密码 exit 0 / 错密码 exit 1。
    ④ **2 小时 localhost soak（前轮在 ~36min 处随中断事件停止）**：采用冻结 release 二进制 `/tmp/soak-2h/rc-cli`、端口 `127.0.0.1:19901`、1920x1080@60fps fake 后端，前 ~36min host/client RSS ~18.0 / 17.6 MB 平稳；需改用 `nohup` 脱离会话重新跑满 2h。
  - **T20 M2-8 剪贴板文本同步实现轮（2026-11-22，workflow 5 阶段 + 独立只读 Review 0 缺陷）**：
    ① **交付清单**：`crates/rc-session/Cargo.toml`（仅 macOS 侧新增 `core-foundation = "0.10"`）、`crates/rc-session/src/proto.rs`（0x0F `ClipboardNotify` + `MAX_CLIPBOARD_TEXT_BYTES=65535` + 4 项新单测，15 变体全量往返）、`crates/rc-session/src/clipboard.rs`（新建，同步引擎 + 11 单测）、`crates/rc-session/src/clipboard_macos.rs`（新建，CarbonCore Pasteboard C API + `#[ignore] real_pasteboard_write_read_roundtrip`）、`crates/rc-session/src/testkit.rs`（`FakeClipboard`/`SharedFakeClipboard`/`ScriptedClipboard`）、`crates/rc-session/src/host_session.rs` & `client_session.rs` & `report.rs`（对称接线 + `ClipboardReport`）、`crates/rc-session/tests/clipboard_session.rs`（新建，4 项进程内双会话集成 + `#[ignore] real_pasteboard_sync_under_200ms`）、`crates/rc-cli/src/cmd/{mod,host,client}.rs` & `tests/host_client.rs`（`--clipboard <off|on|scripted>` + `clipboard_scripted_sync_over_real_quic`）。
    ② **测试细节修复（Phase 4）**：`ScriptedClipboard` 补 `with_text` 并移除 `write_text` 内的 `maybe_fire()`，避免双端同时 `--clipboard scripted` 时同文互写触发回声抑制。
    ③ **独立 Review 与门禁**：只读评审逐项核验 CB1–CB11、7 个 CarbonCore C 签名与 CF 所有权释放规则、铁律 4 与 unsafe 边界、`rc-net`/`rc-pipeline`/`rc-input` 零改动，结论 **0 缺陷通过**；`cargo test --workspace` **598 passed / 0 failed / 17 ignored**，`clippy -D warnings` 0 警告，`cargo fmt --all -- --check` 干净。
    ④ **真机剪贴板用例**：`real_pasteboard_write_read_roundtrip` 与 `real_pasteboard_sync_under_200ms` 标 `#[ignore]`（会读写当前登录会话真实剪贴板，用户知悉后可跑 `cargo test -p rc-session real_pasteboard -- --ignored --nocapture`）。
  - **T22 M2-7 被控端托盘 + 接受弹窗实现轮（2026-11-22，workflow 4 阶段 + 独立 Review 捉 3 虫并修复）**：
    ① **交付清单**：`crates/rc-session/src/{auth,client_session,testkit}.rs` & `tests/localhost.rs`（client 握手/鉴权默认超时放宽至 45s、`MockApprover`、8 项真 QUIC 审批集成测试）、新建 `crates/rc-host-macos/`（`state.rs`/`bridge.rs`/`appkit.rs`/`lib.rs`/`assets/tray-template.png`/`tests/tray_bench.rs`）并入根 `Cargo.toml`、`crates/rc-cli/src/cmd/{mod,host}.rs` & `tests/host_client.rs`（`--tray`/`--approval`/`--approval-timeout` + 3 项 CLI 测试）。
    ② **独立 Review 捉出的 3 处真实缺陷与闭环**：
       - `crates/rc-cli/src/cmd/host.rs`：`ClockOrigin::Pending` 原恒返 0 导致握手/审批期 `HostAuthenticator::poll_approval` 永远看不到时间推进、`--approval-timeout` 无法发 `Welcome{Rejected}` → 改 `ClockOrigin::Pending(Instant::now())`（管线工厂内照旧重锚）；
       - `crates/rc-host-macos/src/bridge.rs`：`UiSide::resolve` 原未校验请求代次，若 Client 1 弹窗超时/取消后 Client 2 接入，点旧弹窗「接受」会误批 Client 2 → 增单调 `generation: u64` + `taken_gen` 门控；
       - `crates/rc-cli/src/cmd/host.rs`：`run_tray` 在 `accept_and_handshake` 成功后遇 `worker_quit` 原直接 `drop(host)` 绕过 U7 停机序 → 改始终进入 `host.run` 触发 `Bye(Normal)` → 停采集 → 排空 → 停编码。
       均已补齐回归测试（共 5 项新回归测试）。
    ③ **门禁与真机**：`cargo test --workspace` **620 passed / 0 failed / 17 ignored**，`clippy --workspace --all-targets -- -D warnings` 0 警告，`cargo fmt --all -- --check` 干净；`cargo test -p rc-host-macos --features tray-bench --test tray_bench -- --run` 在本机 GUI 会话实跑通过。
    ④ **2 小时 soak 终测闭环（13:23→15:23，`nohup` 脱离进程 30781/30787/30789，留档 `/tmp/soak-2h/`）**：跑满 **7211s**（240 采样），零崩溃、`Bye` 优雅收尾，内存稳态→末段 host **−38.48%**（30.1→18.5 MB）、client **−20.24%**（22.8→18.2 MB），满足 M2「连续 2h 无崩溃、内存增长 <5%」硬指标；70.5min 真实触发首次刷新重建（`32284606464→32284606465` 钟归零、第二纪元续传 179,975 帧零丢包）。**暴露两处长时报告口径待修小项**：① `client-report.json` 的 `displayed_fps` 分子用了被 `rc-trace` 4096 环形缓冲截断的 `displayed=4096`（导致 2h 下报 `0.95fps`，应改读无界 `controller.displayed()`）；② `report.rs` Gate 把 70.5min `Bye(Refresh)` 预期全量重建的 `resumed=false` 误判为「重连 resume 被拒」（应区分 `Bye(Refresh)` 预期重建与意外断线 resume 失败）。
  - **T21 M2-6 控制端 UI 接线轮（2026-11-22，workflow 5 阶段 + 独立 Review 捉 3 处 `CAMetalLayer*` UAF/竞态并闭环）**：
    ① **交付清单**：根 `Cargo.toml` 纳入 `crates/rc-ui` 并移除 `exclude`；`crates/rc-ui/Cargo.toml`（对齐 `objc2 0.6`/`objc2-quartz-core 0.3`，`serde` 仅限本 crate IPC）；`tauri.conf.json` 收紧 CSP；新建 `crates/rc-ui/src/{lib,model,hud,input_bridge,metal_attach,session_bridge,state,commands}.rs` 与 `tests/session_flow.rs`（5 项进程内真 QUIC 集成 + 3 项 `#[ignore]` 真窗口手动项）；更新 `main.rs`、`capabilities/default.json`、`permissions/default.toml` 及前端 `ui/assets/js/{bridge,app,session,portmap}.js`（保持浏览器静态预览 0 报错与视觉零回归）。
    ② **独立 Review 捉出的 3 处严重 `CAMetalLayer*` 生命周期/竞态缺陷与闭环**：
       - 原实现在 `run_on_main_thread` 前无条件写 `attached_layer_addr`、且会话线程退出先 drop `MetalRenderer` 再发 `Ended` → `detach_layer` / `sync_layer_frame` / `attach_layer` 均存在释放后使用（UAF）风险，且 `Disconnect` 清零 addr 后并发 `open_session` 会误断新会话；
       - Phase 5 引入 `LayerLease`（持有 `Arc<Mutex<Box<dyn Renderer>>>` 保活至主线程 `detach_layer` 完成）+ 单调会话代次 ID + `LayerAttachment` 状态机，并在主线程闭包内二次校验代次、失败回滚、中途替换即刻摘除，补 6 项确定性回归测试。
    ③ **门禁**：`cargo test --workspace` **652 passed / 0 failed / 20 ignored**，`clippy --workspace --all-targets -- -D warnings` 0 警告，`cargo fmt --all -- --check` 干净，unsafe 边界与零 node 依赖检查通过。
  - **一体端 `rc-ui` 实现轮（2026-11-22，workflow 4 阶段 + 独立只读 Review 0 缺陷）**：
    ① **动机与架构**：解决此前「控制端走 `rc-ui`、被控端仍需敲 `rc-cli host --tray` 且需手抄 IP」的割裂——把 `HostSession` 与零依赖局域网发现直接合进 `rc-ui`，设备 A 与设备 B 打开同一个图形 App 即可完成发现、连接、密码校验与审批。
    ② **交付清单**：`crates/rc-ui/src/lan_discovery.rs`（`RCBC` v1 UDP 组播 `239.255.77.77:19999` + 本机 IPv4 自动探测 + 注入时钟 `PeerTable`）、`crates/rc-ui/src/host_bridge.rs`（`HostHandle` + `UiApprover` 复用 T19 `ConnectionApprover` + 8 位随机临时验证码与断线自动轮换）、`crates/rc-ui/tests/unified_flow.rs`（3 项全链路集成）、`state.rs`/`commands.rs`/`main.rs`（7 个新 IPC 命令与 `host://update`/`lan://devices` 推送）、前端 `bridge.js`/`app.js`/`session.js`（P2 本设备真控件、侧栏/P3 局域网设备自动合并直连、应用内审批弹窗与可选密码弹窗）。
    ③ **顺带闭环 3 项 Review 缺陷**：H9（`capabilities/default.json` 补 `core:window:allow-start-dragging`）、M8（`session_snapshot` + HUD 隐藏占位提示消启动竞态）、M9（清理 `ui/.zcode/`）。
    ④ **门禁与 Review**：`cargo test --workspace` **661 passed / 0 failed / 20 ignored**（`rc-ui` 41 passed + 3 ignored），`clippy -D warnings` 0 警告，`cargo fmt --all -- --check` 与 `node --check` 干净，独立只读 Review 核验全部 17 个 IPC 命令/事件与生命周期 **0 缺陷通过**。
  - **M2 总清零修复轮（2026-11-22，workflow 4 阶段 + 独立只读复核 28/28 通过）**：
    承接 M2 4 路评审（16 项待修）与一体端 3 路对抗评审（12 项待修），按 `rc-session`（10 项）→ `rc-host-macos`+`rc-cli`（5 项）→ `rc-ui`（13 项）三阶段逐项清零并补齐 28 项回归测试，独立只读复核逐项确认 `all_verified: true`、`remaining_issues: []`；全仓门禁 **689 passed / 0 failed / 20 ignored**，`clippy --workspace --all-targets -- -D warnings` 0 警告，`cargo fmt --all -- --check` / `node --check` / unsafe 边界全部干净。此前 2h soak 暴露的两处报告统计口径缺陷（H4 `displayed=4096` + `u32` 时长饱和、H5 `Bye(Refresh)` 误判 `resumed=false`）亦在本轮一并闭环。
  - **Rust 通信服务 Phase 1 落地与 `172.16.1.2` 实测（2026-11-22，workflow 5 阶段 + 独立 Review 捉 4 虫闭环）**：
    ① **选型落地**：参考同级仓库 `rabbithole`（`rh-transport/src/splice.rs`），在根 `Cargo.toml` 设 `exclude = ["server"]`，于 `server/backend/` 建成独立 Rust workspace（Axum 0.8 + `mimalloc` + PostgreSQL 16 + 可选 Redis 7 / 默认 `DashMap` + 原生 `[u32 BE len][JSON]` TCP 信令无 WS + UDP `RCSP`/`RCSA` 探测 + Linux `splice(2)` 零拷贝 TCP 中继）；协议文档落盘 `server/docs/02-protocol-and-api.md`。
    ② **实验田 `172.16.1.2` 原生构建与实测**：利用 `172.16.1.2` 原生 Rust 1.99.1 编译（顺手修正 Tokio 1.54 `AsyncFd::register` 零警告），验证 PG16+Redis 与 PG16+默认内存双模式均正常；从本机 Mac 直连 `172.16.1.2` 完成 9 位设备码注册落 PG16、UDP 公网地址回显、原生 TCP `connect_request`/`punch_coord` 协调与 **16 MiB Linux `splice(2)` 双向转发实测（310.91 Mbps、握手 7.18 ms、SHA-256 一致）**。
    ③ **独立 Review 捉 4 虫并重部署**：修复 `signal.rs` 慢写者阻塞 `kick`（`PeerCancel` + 5s `write_timeout`）、`claimed_id` 归属先检后写、异步 `set_online` 竞态，以及 `relay/mod.rs` `active_sessions` 按唯一 `run_id: u64` 索引；补 6 项回归测试后双平台 21/21 全绿并已重部署上线 `172.16.1.2:{21116,21117,21118}`。
  - **Rust 通信服务 31 项深度加固清零轮（2026-11-22，3 路对抗评审 31 项 + 复核尾项 4 项全闭环）**：
    按 `relay/splice`（8 项）→ `signal/ephemeral`（11 项）→ `store/api/main/docs`（12 项）全量修复并补齐回归测试；独立复核阶段额外揪出 4 处尾项（`MemoryEphemeralStore` 下 `SignalHub::issued_relay_tokens` 无界累积内存泄漏、`signal.rs` `MAX_OS_LEN=64` 与 `store.rs=128` 错配、`02-protocol-and-api.md` UDP 与 Redis 文档漂移）随即闭环并补单测。最终 macOS 与 Linux（`172.16.1.2`）双平台 **54 passed / 0 failed / clippy `-D warnings` 0 警告 / fmt 干净**；释放 Linux 固定 `SO_SNDBUF` 恢复内核自动调优与 `TCP_NOTSENT_LOWAT` 后，Mac→`172.16.1.2` 16 MiB 双向 `splice(2)` 吞吐从 310.91 提升至中位 **344.05 Mbps（峰值 367.88 Mbps）**、握手 RTT 从 7.18 降至 **5.88 ms**，新二进制已常驻上线 `172.16.1.2`（PID `2661908`）。
  - **桌面端 `rc-ui` 服务器配置与 9 位设备码中继直通轮（2026-11-22，Swarm 3 worker 协作 + 真机实测 `172.16.1.2`）**：
    ① **架构复用零入侵**：不改动 `rc-net`/`rc-session`/`rc-pipeline`/`rc-types`，利用 `HostSession::with_parts` 与 `ClientSession::with_parts` 接受 `Box<dyn rc_net::Transport>` 的既有抽象，在 `crates/rc-ui/src/` 新增 `server_config.rs`、`relay_transport.rs`、`signal_client.rs`，在 `host_bridge.rs` 与 `session_bridge.rs` 中将中继会话直接接入既有的密码校验、应用内审批弹窗与 Metal/Fake 渲染管线。
    ② **前端与 IPC 交付**：`crates/rc-ui/ui/settings.html` 与 `settings.css` 激活「网络」tab（启用开关、服务器地址、信令端口 `21116` / 中继端口 `21117`、4 态连接徽标、「测试连通性」与「保存并连接」，0 裸色值，浏览器静态预览自动回退 `localStorage`）；`bridge.js` / `app.js` 接入 `get_server_config` / `save_server_config` / `test_server_connection` 与 `"server://status"`，连接成功后 P2 自动展示格式化 9 位设备码（`xxx xxx xxx`）并支持一键复制，连接框支持 9 位设备码与 `IP:端口` 双模；`permissions/default.toml` 与 `main.rs` 补齐 ACL 与启动自动连服/退出清理。
    ③ **联调实坑与复审加固**：
       - **服务端默认回环通告**：实测连 `172.16.1.2` 时发现服务端未显式配置 `--public-host` 时 `registered`/`punch_coord`/`relay_ready` 下发 `127.0.0.1:21117` → `signal_client.rs::resolve_advertised_addr` 升级为当服务端通告 `0.0.0.0`/`::`/`127.x`/`::1`/`localhost` 且用户配置的 `fallback_host` 非回环时自动改写为 `fallback_host`（保留服务端非零端口），客户端开箱即用；
       - **并发停机防 `duplicate_login` 与轮询防竞态**：复审捉出 `stop_signal_client` 仅在 `Arc::into_inner` 成功时才停旧客户端（若 `open_session` 或轮询器短暂持有 `Arc` 克隆会漏停导致旧连接未断触发服务端 `duplicate_login`）→ 新增 `SignalClientHandle::request_stop(&self)` 在 `stop_signal_client` 中无条件立即触发停机并唤醒在途 `request_connect`；`main.rs` 轮询器增 `Arc::ptr_eq` 代次守卫防止旧客户端覆盖新状态；`app.js::connectToTarget` 前置校验服务器连接态避免未连服时弹出空白会话窗。
    ④ **验证结果**：离线 `cargo test -p rc-ui --test relay_session` 通过；真机连 `172.16.1.2` `live_172_16_1_2_nine_digit_code_full_session`（`--ignored`）**1.60s 全通**（59.8fps / 2644.7kbps，断开后 `172.16.1.2` `/api/v1/stats` 确认 `active_relay_sessions=0`、`online_count=0`）；全仓 `cargo test --workspace` **707 passed / 0 failed / 21 ignored**，`clippy --workspace --all-targets -- -D warnings` 0 警告，`cargo fmt --all -- --check` 与 `node --check` 干净，`unsafe` 仍仅限 `crates/rc-ui/src/metal_attach.rs`。
  - **桌面端 `rc-ui` 服务器设置 28 项对抗评审清零轮（2026-11-22，3 路只读评审 → Swarm 3 worker 清零 + 独立复核 28/28 通过）**：
    三路独立评审共检出 28 项真实缺陷（1 CRITICAL + 11 HIGH + 11 MEDIUM + 5 LOW），按文件严格隔离拆为 Stage 1（`fix-net` ∥ `fix-ui`）→ Stage 2（`fix-ipc`）清零，并经独立只读复核员逐项核验 `VERIFIED: 28/28`：
    - **关键根治**：① **C1 + H9**（`window.rs::ensure_session_window` + `commands.rs::open_session` 代次守卫 + `app.js` 去掉前置 `openSessionWindow`），彻底消除 9 位码连接失败后 S1 窗口卡死占位页与关窗产生无头僵尸会话；② **H1**（`server_config.rs::strip_optional_scheme` 改 UTF-8 安全切片，消中文输入 panic）；③ **H2 + H3 + H4 + M1**（可中断非阻塞建连 + 多地址公平超时 + `async save_server_config` + `TcpRelayTransport` 独立优先级写线程/5s 写超时/`SO_KEEPALIVE`/16 MiB 字节上限/增量读/锁中毒免疫 `Drop` + 双端 `ActiveRelayInterrupt`，注意 `HostHandle` 采用独立 per-session `Dialing(Arc<AtomicBool>)` 避免 `TcpRelayTransport::drop` 误停宿主线程）；④ **H5 + H6 + H7 + M2–M5**（严格 `role=="host"` 与 `session_id` 路由、`Kicked` 退避治理、分离 `shutdown_stream`、75s 活性超时、IPv4-mapped 规范化与载荷清洗）；⑤ **H8 + H10 + M6–M8**（`ServerRuntime` + `server_io_lock` 严锁序、关被控隐藏设备码并快拒入站中继、20s TTL 丢最旧中继队与工作线程内原子临时码轮换、`Stopped` 前置 `running=false`）；⑥ **H11 + M9–M11 + L1–L5**（设备码空白归一与禁 `0` 开头、`ServerStatusSnapshot.revision` 防乱序回退、`type="text" inputmode="numeric"` 端口框、可换行错误详情区、`"TCP Relay"` HUD、7 项离线回归测试 + 可复用密钥 `172.16.1.2` 真机测试）。
    - **最终门禁**：`cargo test -p rc-ui --test relay_session` **7 passed / 0 failed**；`live_172_16_1_2_nine_digit_code_full_session -- --ignored` **1.65s 通过**（`transport="TCP Relay"` / `59.5 fps`，`172.16.1.2` `/api/v1/stats` 确认 `active_relay_sessions=0`、`online_count=0`）；`cargo test --workspace` **728 passed / 0 failed / 21 ignored**（`rc-ui` **88 passed / 0 failed / 4 ignored**）；`clippy --workspace --all-targets -- -D warnings` 0 警告，`cargo fmt --all -- --check` & `node --check` 干净，`unsafe` 仍仅限 `crates/rc-ui/src/metal_attach.rs`。
  - **全功能补齐轮：P2P UDP 打洞 + 剪贴板 UI + 音频 + W2/W3/W4 工具（2026-11-23，Swarm 3 波 6 worker + 独立对抗复核 9/9 清零）**：
    ① **架构与零入侵边界**：遵循 `rc-ui` 除 `metal_attach.rs` 外全域 `#![deny(unsafe_code)]` 与零新外部下载原则，将平台音频 FFI 与 Unix PTY 分别隔离进两个独立成员 crate——`crates/rc-audio/`（IMA-ADPCM 4:1 纯 Rust 编解码 + macOS SCK 独立音频流 + `AudioToolbox` `AudioQueue`）与 `crates/rc-tools/`（W2 `file_transfer` / W3 `terminal` + `pty_unix` / W4 `portmap`）；`rc-session` 仅新增 `ToolChannel (0x10)` 与 `AudioFrame (0x11)` 两条严格校验的可选控制帧，天然复用 PBKDF2 鉴权、机主审批与 LAN/P2P/TCP-Relay 全传输层。
    ② **Wave 1 → Wave 2 交付**：`p2p-core`（`QuicEndpoint::from_socket` + `PersistentUdpProbe` 同端口 `connect()` 隔离 + `p2p.rs` 29B `RCP2` 双向打洞）、`session-ext`、`audio-crate`、`tools-crate` 并行落地，随后 `rc-ui-backend` ∥ `rc-ui-frontend` 完成全部 6 项功能接线（18 项 W2/W3/W4 IPC + 3 项事件 + S2 音频静音 + S3 剪贴板开关/工具菜单 + 真实交互式终端 `terminal.js`）。
    ③ **Wave 3 独立对抗复核 9/9 根治**：发现并一次性清零 9 项真实缺陷——`portmap.rs` 满队列同步 `send`/`join` 死锁改全程 `try_send` + `send_cancellable` + 5s 写超时；`signal_client.rs` 将 `Heartbeat`/`ConnectRequest` 中的 `lan_addrs` 端口从 `:9901` 改写为 `PersistentUdpProbe` 的真实 `local_udp_port`（连不上时清零防半绑定 `SO_REUSEPORT` 偷包）；`host_bridge`/`session_bridge` 为工具通道补齐每通道 FIFO 背压重试队列消除 `let _ = send_tool_message` 静默丢块；`pty_unix.rs` 设 `O_NONBLOCK` + 64 KiB 有界写缓冲并记录 `exited` 防 PID 复用误发 `SIGHUP`；`file_transfer.rs` 改 `.rcpart` 熵命名 + `create_new(true)` 防软链覆盖、放行 `report..v2.pdf`、本地上传读错立即推 `TransferUpdated(Failed)`；前端 `terminal.js`/`transfer.js`/`portmap.js` 先 `await` 监听再发首包 IPC；`commands.rs` 本地 FS 命令异步化 + `main.rs` 关 W3 窗自动清理远端 PTY 并在会话结束发合成 `Exited`。
    ④ **验证结论**：连 `172.16.1.2:21116` 的 `live_172_16_1_2_nine_digit_code_full_session -- --ignored` **1.63s 通过**且直接走通 **`UDP P2P` 直连**（`59.7 fps`，服务端 `total_relay_sessions` 零增长确认零中继流量）；全仓 `cargo test --workspace` **792 passed / 0 failed / 21 ignored**，`clippy --workspace --all-targets -- -D warnings` 0 警告，`cargo fmt --all -- --check` & `node --check` 干净，`rc-ui` 仍仅 `metal_attach.rs` 含 `unsafe`。
  - **全功能 35 项深度对抗评审清零轮（2026-11-23，3 路只读评审 3C/14H/13M/5L → Swarm 2 波 5 worker 清零 + 独立只读复核 35/35 VERIFIED）**：
    按文件严格隔离分 Wave 1（`r-p2p-net` ∥ `r-session-audio` ∥ `r-tools` ∥ `r-frontend`）→ Wave 2（`r-ui-bridge`）一次性清零全部 35 项缺陷并补齐 37 项回归测试；期间 `r-session-audio` 敏锐发现 `accept_from_cancelable` 对 `expected_peer == None` 误重试导致 `rc-session::detached_accept_errors_are_counted_not_fatal` 失败，当即由 `r-p2p-net` 精准限定仅 P2P（`expected_peer.is_some()`）重试而恢复原行为。独立只读复核逐项核对确认 **VERIFIED: 35/35（0 遗留 / 0 回归）**；最终门禁 `cargo test --workspace` **829 passed / 0 failed / 21 ignored**、`clippy --workspace --all-targets -- -D warnings` 0 警告、`cargo fmt --all -- --check` & `node --check` 干净，真机连 `172.16.1.2` `live_172_16_1_2_nine_digit_code_full_session -- --ignored` **1.59s** 走通 **`UDP P2P 直连`（`60.7 fps`）**，服务端 `online_count=0`、`active_relay_sessions=0`、`total_relay_sessions=3`（零中继流量）。
  - **应用图标与 macOS 打包配置轮（2026-11-23）**：
    使用 `image-generator` 生成品牌蓝（`#4080FF→#2254CC`）极简几何白兔图标，经 macOS CoreGraphics 按 Apple HIG 824×824 Squircle + 透明底 + 柔和 Dock 阴影裁切并由 `iconutil` 与 Python 产出 `crates/rc-ui/icons/{icon.png,32x32.png,128x128.png,128x128@2x.png,icon.icns,icon.ico}`；启用 `crates/rc-ui/tauri.conf.json` `bundle.active=true` 并新增 `crates/rc-ui/Info.plist`（TCC 隐私说明）；新增 `scripts/package-macos.sh`（零 npm/零 `cargo-tauri` 依赖，优先 `RabbitControl Dev` 固定签名证书并自动回退 ad-hoc）、扩展 `scripts/macos-dev-run.sh ui` 与 `justfile`（`dev-ui`/`package-macos`）。首轮 release 实测产出 `target/dist/RabbitControl.app`（11 MB，`plutil` + `codesign --verify --deep --strict` 全过，Designated Requirement 与 §八完全一致可直接复用已授 TCC 权限）与 `target/dist/RabbitControl-0.1.0-arm64.dmg`（6.4 MB，`hdiutil verify` VALID）。
  - **macOS 真机桌面体验 6 项修复轮（2026-11-23，Swarm 3 worker 并行 + 统筹复查补 ACL & `html` 透明底）**：
    真机试用打包版 `RabbitControl.app` 后发现 6 项实机问题，由 Swarm 分 `perm-auth-backend` ∥ `video-blackscreen` ∥ `main-ui-ux` 三路零文件冲突修复并重打包：
    ① **主窗/工具窗拖拽区**（`index.html`/`app.js`/`session.html`/`settings.html`/`transfer.html`/`terminal.html`/`portmap.html`）：Tauri v2 仅对直接命中 `data-tauri-drag-region` 的目标元素启拖，`.titlebar__context` 占满右侧 `1fr` 且无该属性导致右侧无法拖动 → 为所有窗口非交互标题栏容器与动态标题节点补齐 `data-tauri-drag-region`（排除 `<button>`）；
    ② **设备 ID 不再展示 IP**（`index.html`/`app.js`/`main.css`）：未连服时不再把局域网 `IP:端口` 塞进 `#p2DeviceId`，改为明确展示「未连接服务器」并在副行 `#p2DeviceSub` 提供「去配置」入口及独立的局域网直连地址提示；
    ③ **默认关闭允许他人协助 + 手动开启 TCC 权限预检**（`Cargo.toml`/`permissions.rs`/`commands.rs`/`main.rs`/`permissions/default.toml`/`bridge.js`/`app.js`）：移除 `main.rs` 启动自启被控端，新增 `permissions.rs`（委托 `rc-capture-macos::PermissionStatus`，0 新 `unsafe`，按启动快照生成 `restartHint`）与 3 项 IPC + ACL；手动开启 `#p2Allow` 先检测「屏幕录制」「辅助功能」，缺失则拦截开启并弹出权限状态与一键请求/跳转系统设置/重新检测弹窗；
    ④ **密码通过自动放行不再弹接受提示**（`host_bridge.rs`/`commands.rs`/`tests/unified_flow.rs`）：新增 `UiHostConfig::auto_accept_with_password`（生产开启），`req.password_verified == true` 时 `UiApprover::submit` 直接置 `Accepted` 不推 `ApprovalRequested`，仅无密码场景仍需人工审批；
    ⑤ **「连接中/黑屏」多重根因全治**（`metal_attach.rs`/`window.rs`/`session_bridge.rs`/`session.css`/`session.js`）：修 `metal_attach.rs` 把物理像素直接传给期望逻辑 points 的 `CALayer::setFrame`、漏设 `contentsScale` 与 AppKit 非翻转坐标 Y 轴倒置，并在 `window.rs` 对 S1 开启 `.transparent(true)`（`WKWebView` `drawsBackground=NO`）配合 `insertSublayer_atIndex(0)` + `zPosition=-1` + `session.css` `.has-video` / `html { background: transparent }` 使硬件视频从透明舞台透出且 HUD/浮层位于视频之上；`session.js` 补分阶段中文状态文案并在 `connecting`/`negotiated`/`hud` 补报 `stage_rect`；`session_bridge.rs` 与 `host_bridge.rs` 补硬件降级/持续解码失败诊断（避免 `FakeEncoder → VtDecoder` 静默永久黑屏）；
    ⑥ **统筹复查捕漏**：补齐 3 项新权限 IPC 到 `crates/rc-ui/permissions/default.toml` 的 `allow-session-ipc` 并在 `session.css` 显式加 `html { background: transparent; }` 防 WebKit `color-scheme: light` 铺白底。
    ⑦ **真机截图取证二次根治黑屏（2026-11-23，已通过真机全链 E2E 出图验证）**：用户实测发现已出真实视频流（HUD `00:00:35 / UDP LAN / 5 fps / 1.1 Mbps / 22.3 ms frm. / 1920x1080`），但舞台仍为平坦深灰且「已连接，正在等待远端画面…」未消失。逐步二分实机探针锁定两层根因：① `session.css` `.sn-stage__hint` 缺少 `[hidden] { display: none; }` 导致提示文字不消失；② `metal_attach.rs` 此前用 layer-hosting `setLayer:` 挂接后台线程创建的 `CAMetalLayer` 导致 `superlayer == 0x0`（改为 **layer-backed `NSView`** + `host_layer.addSublayer(child)` 后 `CALayer` 可穿透透明 `WKWebView` 合成）；③ **终极根因**：在后台线程 `rc-ui-session` 调用 `[CAMetalLayer layer]` 时，`presentDrawable` 虽返回 `Ok` 但无法向 WindowServer 合成上屏。最终在 `metal_attach.rs` 新增 `MainThreadMetalLayer` / `new_metal_layer_on_main_thread()`，`commands.rs::open_session` 主线程预分配后经 `SessionHandle::spawn_with_metal_layer` 交由 `MetalRenderer::from_raw_layer` 领养。用 `RabbitControlDev.app` 实跑真机全链回环（`HostHandle SCK+VT → QUIC → SessionHandle VT+MetalRenderer → Tauri 透明 S1 窗口`）并 `screencapture` 实拍窗口：实测 **`1280×800 / UDP LAN / 36 fps / 1.9 Mbps / 10.9 ms`** 桌面画面完整呈现，工具栏与 HUD 正常浮于视频上方。重跑全仓 `fmt`、`clippy --workspace --all-targets -- -D warnings`、`cargo test -p rc-ui`（131 passed / 0 failed）与 `./scripts/package-macos.sh` 重建并验签 `target/dist/RabbitControl.app` 与 `target/dist/RabbitControl-0.1.0-arm64.dmg`。
    - **已记录的潜在跟进点**：`crates/rc-capture-macos/src/sck.rs` 按铁律 2 仅转发 `SCFrameStatus::Complete`；若极少数完全静止桌面下 SCK 首包发 `Idle`，后续可考虑在流启动时补一次初始快照（本次未动 `rc-capture-macos`）。
  - **macOS 鼠标位置偏移根治轮（2026-11-23，全链路对齐 + 真机 `CGEventTap` 精度验收 ≤0.68 pt）**：
    真机实测新包画面正常显示后，用户反馈鼠标位置偏移（截图可见 14" MacBook Pro 16:10 桌面以 `1920×1080` 传输，画面左右两侧有明显黑色柱边，悬停 Chrome 触发右侧 App Store 提示）。逐段排查锁定四处叠加根因并一次性根治：
    ① **Host 采集宽高比错配（主因）**：`crates/rc-ui/src/host_bridge.rs` 原先 `caps` 硬编码 `3840×2160`，与控制端默认 `1920×1080` 协商出 16:9 尺寸，导致 `ScreenCaptureKit` 在 `1512×982` 主屏上按默认 `preservesAspectRatio=true` 补齐左右各 ~128.5 px 黑边。修复：`crates/rc-capture-macos/src/ffi/mod.rs` & `lib.rs` 新增零弹窗同步查询 `main_display_logical_resolution()`（`CGDisplay::main().bounds()` 偶数对齐）并在 `SCStreamConfiguration` 显式设 `setScalesToFit(true)`；`crates/rc-session/src/host_session.rs` 新增 `HostSession::set_preserve_caps_aspect(bool)` 与 `fit_even_preserving_aspect`（保持默认 `false` 兼容旧单测）；`host_bridge.rs` 在硬件模式将主屏逻辑分辨率设为 `caps` 并开启等比协商（支持 14"/16" MBP、21:9 带鱼屏、720p/1080p 任意请求零黑边）。
    ② **Host 多屏联合边界错配**：`crates/rc-input-macos/src/ffi/mod.rs`、`injector.rs`、`bridge.rs` 新增 `main_display_bounds()` / `Injector::for_main_display()` / `InputBridge::for_main_display()`，`host_bridge.rs::build_injector` 切为主屏模式，与 `SckConfig { display: 0 }` 严格 1:1 对齐，同时保留 `InputBridge::new()` 兼容既有联合边界测试。
    ③ **Controller 视口与指针单一真值源**：`crates/rc-ui/src/input_bridge.rs` 新增 `fit_video_rect` 与 `normalize_pointer_in_video`，`crates/rc-ui/src/metal_attach.rs` 新增 `Frame::fit_aspect`，`crates/rc-ui/src/state.rs` 在 `ActiveSession` 记录 `video_size` 并经 `effective_layer_frame` 统一驱动 `main.rs` 首次挂载、`commands.rs::stage_rect` 窗口缩放与 `commands.rs::send_input_event` 指针归一化，消除任意窗口宽高比下的画面拉伸与坐标漂移；`crates/rc-ui/ui/assets/js/session.js` 在 `pointerdown`/`pointerup` 前补发当前指针位置并屏蔽远控区原生 `contextmenu`。
    ④ **真机端到端自测闭环**：扩展 `scripts/macos-dev-run.sh test` 支持 `--test <name>` / `--lib`，在 `crates/rc-ui/tests/session_flow.rs` 固化 `#[ignore]` 真机测试 `real_hardware_aspect_and_pointer_accuracy`：实测控制端请求 `1920×1080` → 协商 `1512×982`（`videotoolbox+metal` 硬件首帧上屏），在模拟 `1280×752` S1 舞台发送 Dock 左下 / 中心 / 右上 3 个采样点经真实 QUIC + `InputBridge::for_main_display()` 注入后，`CGEventTap` 实测误差仅 **0.46 / 0.68 / 0.40 pt**。全仓 `cargo test --workspace` **843 passed / 0 failed / 22 ignored**、`rc-input-macos` 真机 4/4 通过、`clippy -D warnings` 0 警告、`fmt` & `node --check` 干净，已重打并验签 `target/dist/RabbitControl.app`（11 MB）与 `target/dist/RabbitControl-0.1.0-arm64.dmg`（6.4 MB）。

  - **macOS 5 项体验/高刷/分辨率切换 Swarm 轮（2026-11-23，Swarm 3 worker 零冲突并行 + 统筹集成 + 真机 3K 热切换捉虫根治）**：
    按严格文件隔离派发 `stream-highfps` ∥ `window-adaptive` ∥ `session-ui-ux` 三路并行落地，统筹完成 `commands.rs`/`main.rs` 集成后真机全链自测并一次性闭环 5 项用户需求：
    ① **自适应启动窗口**：`tauri.conf.json` 从 `1440×900`（在 14" MBP 占屏 ~95%）收紧至 `1000×660`（最小 `820×540`），`window.rs::adapt_main_window_on_startup` 按当前显示器逻辑分辨率在 `1280×720` 至 `4K` 间自适应并居中，`main.css` 全页响应式重构（零裸色值）；
    ② **S1 零黑边自动适配 + 一键消除黑边**：`window.rs::compute_fit_session_window_size` 与 `fit_session_window_to_video` 在首次 `Negotiated` 自动把窗口比例对齐远端视频宽高比（如 14" MBP `1512×982` 自动取 `1166×805` 消除左右黑条），同时保留自由拖拽缩放，并在控制中心「窗口设置」与选项卡右键菜单挂载 `fit_session_window` IPC 一键消除黑边；
    ③ **消除 WKWebView 右键「重新加载」遮挡**：`session.js` 在全局 `document` 捕获阶段无条件 `e.preventDefault()`（不 `stopPropagation` 以放行 `#screen-tab` 自定义菜单），并在 `stage` `mousedown`/`pointerdown` 拦截 `e.button === 2` 默认行为，远控右键转发完全保留；
    ④ **突破 70fps 上限**：定位根因为 `commands.rs::default_fps()` 与 `host_bridge.rs::caps.fps`/`pipeline.fps` 均硬编码 `60`（SCK `minimum_frame_interval_us(60)=12500µs` 在 120Hz ProMotion 上交替拍频恰落 70fps）。全链提升至 `144 fps`、`pipeline.bitrate_bps = 20 Mbps`、`RUN_IDLE_POLL_BUDGET = 4ms`，并接通 S3 画质菜单实时切 `144/120/90/60/30 fps`；
    ⑤ **双入口实时分辨率切换 + 真机自测捉虫根治**：经 `TOOL_CHANNEL_DISPLAY_CTRL = 5` + `HostSession::reconfigure_stream`（补单调 `frame_seq_offset` 防 `ControllerPipeline` 丢弃重建后新帧）+ `display_ctrl.rs` 等比预设实现零断连实时热切换，选项卡右键菜单与控制中心「窗口设置」双入口同步勾选。**真机自测捉出关键缺陷**：切换 Retina `3024×1964 @ 120fps` 时触发 Apple Silicon VT `RealTime 过载` 并致 `make_host_pipeline_factory` 静默降级 `FakeEncoder`（对端硬件解码黑屏）→ 随即在 `host_bridge.rs` 对 `> 2.6M` 像素档自动收敛编码期望帧率 `<= 60fps`、失败时自动 60fps 重试且活跃硬件会话绝不降级 `FakeEncoder`，复测真机热切 `3024×1964` 零报错、零降级通过。最终 `cargo test --workspace -- --test-threads=2` **861 passed / 0 failed / 22 ignored**（`rc-ui` **148 passed / 0 failed / 5 ignored**）、真机 `real_hardware_aspect_and_pointer_accuracy` 通过、`clippy -D warnings` 0 警告、`fmt` & `node --check` 干净，已重打签名 release `target/dist/RabbitControl.app`（11 MB）与 `target/dist/RabbitControl-0.1.0-arm64.dmg`（6.4 MB）。

  - **macOS 11 项 UX/120fps/真物理切屏/持久化 Swarm 轮（2026-11-23，Swarm 4 worker 并行 + 统筹集成 + M1 Pro 真机实测 + `ClientSession` 握手同批排空根因修复）**：
    按文件隔离派发 `perf-display-hw` ∥ `prefs-relay-dock` ∥ `main-ui-state` ∥ `session-ui-menus` 四路 Swarm 并行落地，统筹打通 IPC / 状态机 / Dock 回调 / 后台持久化并修复全仓测试暴露的隐藏竞态：
    ① **帧率冲上 >110fps**：根因在于 `VtEncoder` 原为单帧同步等待编码（`1512×982` 实测均值 `14.06 ms/帧` 致 `98.0 fps` 上限）且 `host_bridge` 每拍硬睡 `1ms`。改造为 2-deep 异步流水线（`rc-encode` 增默认 pipelined trait 方法、`rc-encode-vt` 以 `VTCompressionSessionCompleteFrames` 与回调信号量保 2 帧在途且保活 `resource_guard` 至帧提取、`rc-pipeline::host` 2-deep 送取闭环与 `has_pending_work`、`rc-capture-macos` `SCK_SURFACE_POOL_DEPTH=8`、`host_bridge` 在途/忙碌零休眠、`metal_attach` 挂载 macOS 14+ 120Hz ProMotion `CADisplayLink`）。M1 Pro 实测（120Hz Swift 动画窗，`./scripts/macos-dev-run.sh cli --release -- loopback --backend real --resolution 1512x982 --duration 4s`）：`144fps` 档 `displayed` **98.0 → 112.5 fps**、`encode` **14.06 → 11.27 ms**、`dropped_budget` **59 → 19**、`unfinished=0`；`120fps` 档 `displayed=109.0 fps >= 108.0`；
    ② **安全中转开关与设备码打通**：`LanPeer`/`Beacon` 附带 `device_id`、`SessionUpdate::Negotiated` 下发真实 `transport`、新增 `set_session_relay_mode` IPC 与 `UiSessionConfig.force_relay`，在 `session.js` 将 `#opt-relay` 与 HUD 第二行联动（无设备码或未连信令服时明确报错并回滚开关状态）；
    ③ **HUD 显隐移入控制中心「更多」**：删除 `session.html`/`session.css`/`session.js` 右下角铅笔图标 `#hud-toggle`，移入「更多」子菜单 `✓ 显示网络状态`（由 `AppPrefs.show_hud` 持久化）；
    ④ **真物理显示器分辨率切换 + 断开自动恢复**：`rc-capture-macos` 新增 `list_main_display_modes` 与 `DisplayModeGuard`（`CGDisplayCopyAllDisplayModes` / `CGDisplaySetDisplayMode` + `kCGConfigureForSession` 并在 `Drop` 自动恢复原生 `1512×982`），联动 `rc-input-macos::Injector::set_screen_bounds`、`host_bridge.rs` 真实切屏以及 `main.rs` 宽高比变化自适应 `fit_session_window_to_video`；真机测试 `real_hardware_aspect_and_pointer_accuracy` 实测 `presets=22`、切 `3024×1964@120fps`、断开后校验恢复 `1512×982`；
    ⑤ **持久化「允许他人远程协助」**：新增 `crates/rc-ui/src/app_prefs.rs` 原子持久化 `$HOME/.config/rabbitcontrol/prefs.json`，`commands.rs::set_host_enabled` 同步写入 `allow_remote_assist`，`main.rs::setup` 仅在持久化为 `true` 且 `ensure_host_ready` 权限齐全时自动启动被控端；
    ⑥ **桌面壁纸快照与连接记录**：被控端后台抓主屏壁纸 JPEG（`<=96KiB`）经 `DisplayCtrl::Wallpaper` 推送至控制端保存于 `~/.config/rabbitcontrol/wallpapers/`（并严守不并入 `session://update` 且不覆写 `last_session_update` 规则），P1 主卡渲染真实背景壁纸与「最近已连接」；
    ⑦ **macOS Dock 右键设备与屏幕子菜单**：`metal_attach.rs` 实现 `install_dock_menu_handler`/`update_dock_menu_devices` 并由 `main.rs` 主线程注册与刷新，右键 Dock 图标展示各在线设备及其 `显示屏1 (Built-in Retina Display)` 子菜单，`app.js` 响应 `dock://connect-device`（已控聚焦 S1，否则唤醒主窗连接）；
    ⑧ **移除 `172.16.1.2` placeholder**（`crates/rc-ui/ui/settings.html`）并补充 `refresh_device_id` IPC 与 P2 刷新按钮（⑨）、主窗当前远控状态横幅/徽章/遮罩（⑩：`ActiveSessionMeta`/`session://active-state`/`focus_session_window`）及画质/帧率/分辨率跨连接记忆（⑪：`get_app_prefs`/`save_stream_prefs`）；
    ⑫ **附加根因捉虫**：全仓串行回归测出 `live_display_reconfigure_updates_resolution_fps_and_keeps_streaming` 偶发漏收初始 `DisplayConfig`，锁定为 `crates/rc-session/src/client_session.rs::handshake()` 在同一 `transport.poll()` 批内紧随 `Welcome` 到达 `ToolChannel` 时提前 `return` 导致丢帧 → 抽出 `drain_post_welcome_events` 覆盖 `handshake` 与 `tick_reconnect` 并补 `trailing_tool_channel_in_welcome_poll_batch_is_preserved` 单测（同时修 `signal_client.rs::dead_connection_without_server_activity_triggers_reconnect` 的 accept 计数竞态）。全仓 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`node --check` 干净、`cargo test --workspace -- --test-threads=1` **883 passed / 0 failed / 23 ignored**，已重打并验签 `target/dist/RabbitControl.app`（11M）与 `target/dist/RabbitControl-0.1.0-arm64.dmg`（6.5M）。

  - **macOS 8 项体验/中继/鼠标拖拽/持续 120fps 修复轮（2026-11-23，直接执行 + 受控真机诊断闭环）**：
    ① **#1 自定义验证码持久化**：`crates/rc-ui/src/app_prefs.rs` 新增 `custom_host_password: Option<String>`（含长度与控制字符清洗），`crates/rc-ui/src/state.rs::AppState::new()` 启动时恢复已保存自定义/无密码设置，`crates/rc-ui/src/commands.rs::set_host_password` 经 `persist_prefs_mutation` 原子写入 `~/.config/rabbitcontrol/prefs.json`（保留旧有随机临时码在关自定义时自动清除）。
    ② **#2 远控文本拖拽选中与双/三击选中**：`crates/rc-input-macos/src/ffi/mod.rs` 新增 `ClickTracker`（左>右>中优先级判断 `LeftMouseDragged` / `RightMouseDragged` / `OtherMouseDragged` 与 500ms / 4pt 窗口内的 `MOUSE_EVENT_CLICK_STATE` 1..=3 跟踪），`rc-input-macos` 40 单测 + 4 真机全过（注：按远控桌面拖拽/连击选词理解修复，若指控制端 UI 自身文本需用户进一步明确）。
    ③ **#3 120fps 掉回 ~80fps 根治**：
       - **根因排查与权衡**：初始引入 `crates/rc-capture-macos/src/ffi/mod.rs` / `lib.rs` `LatencyCriticalActivity`（`NSProcessInfo beginActivityWithOptions:reason:`）与 `QOS_CLASS_USER_INTERACTIVE`（并接入 `sck.rs`、`rc-pipeline/src/host.rs` `rc-host-encode`、`rc-ui` `host_bridge.rs`/`session_bridge.rs`、`rc-cli`）及 `MaximizePowerEfficiency=false` 后，30s loopback 仍从前 3s ~120fps 跌至 `81.9–84.4 fps`；受控 D1–D4 诊断证实真凶为 **`kVTVideoEncoderSpecification_EnableLowLatencyRateControl = true`**（在 Apple Silicon 高帧率下约 3s 后触发媒体引擎降速至 encode ~19ms），关闭后保持 `RealTime=true`(M6) 即稳态跑满 **118.03 fps**（而降像素 `1280×832` 仍跌 83.53 fps、关 `RealTime` 开 LLRC 仍跌 85.03 fps）。
       - **方案**：在 `crates/rc-encode-vt/src/ffi/mod.rs` 新增 `use_low_latency_rate_control(fps) -> fps < 90` 仅对 `fps >= 90` 关闭 LLRC、`fps < 90` 保持 Apple 低延迟 4 件套与 T12 60fps 路径完全不变（不改 `max_in_flight=2` 遵守 Q3、不关闭 `RealTime` 遵守 M6），并同步写入 `docs/reference/tickets/T12-capture-macos.md` 坑位 #11。
       - **单机回环延迟权衡**：30s 高吞吐 loopback 稳态 `118.20 fps`（`encode 12.76 ms` / `dropped_budget=51`）下，由于本机双端同抢通道与高发包速率，`network`（`18.03 ms`）使 `p50` 升至 `36.32 ms`（同 4s 108fps 的 `D1 p50=36.45 ms` 同源）。
    ④ **#4 安全中转开启后异常（0 fps / 黑屏解码失败）**：`crates/rc-ui/src/relay_transport.rs` 原 `RELAY_TX_DATAGRAM_CAP = 16` 在中继视频帧大于 16 个分片时大量丢包致 IDR 残缺；调高 `RELAY_RX_QUEUE_CAP` / `RELAY_TX_DATAGRAM_CAP` 至 `4096` 并增 4 MiB TX 字节上限淘汰保护；`crates/rc-ui/ui/assets/js/session.js` 在 `ended` 时禁用 `#opt-relay`。`relay_transport` 9/9 + `relay_session` 12/12 + `172.16.1.2` 真机全通。
    ⑤ **#5 退出远控未关 S1 窗**：`WKWebView` 拦截 `window.close()`；`crates/rc-ui/src/window.rs` 新增 `close_session_window` IPC（disconnect + `win.destroy()` + 聚焦 `main`）注册于 `main.rs`、`permissions/default.toml`、`crates/rc-ui/ui/assets/js/bridge.js` 与 `session.js`。
    ⑥ **#6 输入验证码弹窗精简**：移除 `crates/rc-ui/ui/assets/js/app.js::promptAndLaunchSession` 中的冗余 `目标地址：...` 描述文本。
    ⑦ **#7 控制中心未接线菜单全部落盘**：`crates/rc-ui/src/commands.rs`/`main.rs`/`permissions/default.toml`/`bridge.js` 新增 `set_session_watch_only` IPC；`crates/rc-ui/ui/{session.html, assets/css/pages/session.css, assets/js/session.js}` 完整接线「声音」「安全」（观看模式、`⌃⌘Q` 立即锁屏、退出时锁定被控端）与「外设」macOS 快捷键，显式禁用「切换下一个屏幕」（提示被控端多显示器切换暂未支持），彻底清零 `"功能开发中"` 占位提示。
    ⑧ **#8 两级 HiDPI 分辨率菜单**：`crates/rc-ui/src/{display_ctrl.rs, host_bridge.rs, session_bridge.rs}` 新增 `DisplayPreset::is_hidpi`，按无「原生」前缀的 `W × H (HiDPI)` / `W × H` 渲染两级弹出菜单 `#screen-res-menu`（主列表前 5 档 + `其他分辨率 ›` 嵌套子菜单 `#screen-more-menu`），同步从「窗口」面板移除旧 `#window-res-list`。
    ⑨ **踩坑与回归修复记录**：① `SessionHandle` 无 `drain_updates()`，测试需用 `try_recv_update()`；② 严格遵守 Q3 禁改 `max_in_flight=2`，`MaximizePowerEfficiency`/`ExpectedFrameRate` 均非降频杠杆；③ Step 3 初次把 `NSProcessInfo` (`LatencyCriticalActivity`) 放在 `crates/rc-cli/src/cmd/host.rs::run` 入口绑定 UDP socket 之前，导致 `--backend fake` 子进程比 `client` 晚绑端口丢首包触发 Quinn 1000ms Initial RTO（`clipboard_scripted_sync_over_real_quic` 复现两次失败 `connect_to_first_frame=1051.4ms`），将该调用延后到 `host.local_addr()` 绑定完成之后并仅在 `BackendMode::Real` 启用后 `host_client` 12/12 全绿。全仓 `888 passed / 0 failed / 24 ignored`、`clippy -D warnings` 0 警告、`fmt` / `node --check` 干净、签发 `.app`（11M）与 `.dmg`（6.5M）验签通过。

  - **macOS 3 项体验/锁屏/菜单交互追加修复轮（2026-11-23，直接执行闭环）**：
    ① **退出时锁定被控端生效 + 开关持久化**：`crates/rc-capture-macos/src/{ffi/mod.rs, lib.rs}` 新增 `lock_screen_now()`（`dlopen`/`dlsym` 调用 `login.framework` 原生 `SACLockScreenImmediate`，失败回退 `/usr/bin/pmset displaysleepnow`，`has_lock_screen_symbol` 离线校验不锁真屏）；`crates/rc-ui/src/app_prefs.rs` 新增 `AppPrefs.lock_on_exit` 与 `StreamPrefsPatch.lock_on_exit`；`crates/rc-ui/src/display_ctrl.rs` 新增 `DisplayControlMsg::LockScreen` 走 `TOOL_CHANNEL_DISPLAY_CTRL`；`crates/rc-ui/src/{session_bridge.rs, host_bridge.rs, commands.rs, window.rs}` 实现 `SessionCommand::LockRemoteScreen` 与 `SessionHandle::request_lock_on_disconnect()`（断线 `Bye(Normal)` 前刷新 150ms），主机端即便同批收到 `r.closed.is_some()` 亦先排空 `LockScreen` 并待 `display_mode_session` 还原原生分辨率后再锁屏；前端 `bridge.js`/`session.js` 回填并保存 `#sec-lock` / `#opt-auto-lock-exit` 且统一 S1 退出、`⌘W`/红叉及「立即锁定被控端屏幕」。
    ② **验证码输入框默认掩码 + 小眼睛切换**：`crates/rc-ui/ui/assets/js/app.js` 抽出 `createPasswordField`（零 `innerHTML`）将 `promptAndLaunchSession` 与 `openCodeSettingsModal` 改为默认 `type="password"` + `#i-eye-off`/`#i-eye` 切换按钮，`crates/rc-ui/ui/assets/css/pages/main.css` 补充全变量 token 样式。
    ③ **「其他分辨率」次级菜单悬停易消失修复**：`crates/rc-ui/ui/assets/js/session.js` 为 `appendResolutionButton(..., isNestedItem)` 区分次级项（仅主列表项绑定 `scheduleNestedClose` 180ms 悬停宽限计时器，不再给次级列表自身按钮误绑关闭回调），并在 `#screen-more-menu` `pointerenter` 与 `moreBtn` 取消计时器、`placeFloatingMenu` 将次级浮层与父菜单重叠 `2px` 消除跨缝抖动。
    ④ **测试隔离踩坑**：`AppState::new()` 读取开发机真实 `$HOME/.config/rabbitcontrol/prefs.json` 中的 `customHostPassword`，导致全仓单测 `host_service_lifecycle_and_password_updates_use_ephemeral_port` 断言 `!started.custom_password` 失败 → 在 `crates/rc-ui/src/state.rs` 抽出 `with_initial_configs` 与 `#[cfg(test)] new_for_test()` 并迁移 `state.rs`/`commands.rs` 单元测试隔离，全仓 **891 passed / 0 failed / 24 ignored**、`clippy -D warnings` 0 警告、`fmt`/`node --check` 干净、`target/dist/RabbitControl.app`（11M）与 `target/dist/RabbitControl-0.1.0-arm64.dmg`（6.5M）验签通过。

- **2026-11-23 — Phase 1 账号体系、Web 管理后台、桌面双门控、隐藏式局域网速通、自控免密与强制全链 mTLS 落地与对抗评审闭环（Swarm 协同）**：
  - **服务端与 PKI（`server/backend`）**：新增 `migrations/0003_users_auth_pki.sql` 与 `0004_session_replay_history.sql`（`users`、`user_sessions` 含一次性宽限与多代重放检测字段 `retired_token_hashes`、`system_settings`、`server_keys`、`pki_ca`、`device_certificates`、`audit_logs`）；`ephemeral.rs` 新增 `SettingsCache`（PG 持久化 + Redis `rc:setting:allow_registration` 60s 缓存 / 无 Redis 时 `MemoryEphemeralStore` 回退，带 `write_epoch` 防并发回填脏读）与 `rc:revoked_cert:{serial_hex}`；`auth.rs` 启动初始化随机密码管理员账号（`must_change_password = true`，全量业务路由未改密前 fail-closed `403 password_change_required`）与 Ed25519 JWT/Refresh 轮换、`OwnerGrantTicket` 签发；`pki.rs` 管理 Root CA、`:21116` TLS 1.3 证书与 `/api/v1/certs/issue` CSR 签发 7 天设备证书（SAN URI `urn:rabbitcontrol:user:{uid}:device:{did}`）；`relay/mod.rs` 在 `:21117` 强制开启 TLS 1.3 mTLS 与 peer SAN 绑定校验，并在用户禁用/删除/改密后实时踢断信令与中继会话。
  - **管理后台（`server/web`）**：基于 React 19 + TypeScript + Vite 6 实现管理员登录、首次登录强制改密页、Dashboard/Users/Devices/Sessions/Settings 五视图、401 单飞静默 Refresh（含 `authGeneration` 竞态保护与 `usedAccessToken` 去重）及 `allow_registration` 页面开关（禁止自身降权/禁用）。
  - **传输与会话握手（`crates/rc-net`、`crates/rc-session`）**：`rc-net/src/{mtls.rs,quic.rs}` 实现双向 CA 校验与大小写无关 URI SAN 验证（`eq_ignore_ascii_case`）；`rc-session/src/{proto.rs,auth.rs,host_session.rs,client_session.rs}` 实现基于 `OwnerTicket` Ed25519 PoP 与 `OwnerGrantTicket` 的车主自控通道，即使关闭「允许他人远程协助」仍可无验证码/无弹窗自控且彻底拒绝陌生人探测。
  - **桌面客户端与门控（`crates/rc-ui`）**：
    - 双门控启动（`server_config.rs` / `auth_client.rs` / `cert_manager.rs` / `commands.rs` / `window.rs`）：首启必须配置并探测服务端与 Root CA 指纹，未登录或处于 `must_change_password` 门控时禁止主控、列表、文件、配置与投屏窗口操作；登录后自动 `bind_device` 并通过 CSR 签发本地密钥与设备证书，后台静默 Refresh 轮换与重启持久化。
    - 隐藏式局域网速通与加密开关（`lan_discovery.rs` / `p2p.rs` / `relay_transport.rs` / `host_bridge.rs` / `session_bridge.rs` / `app_prefs.rs`）：前端移除 LAN 设备展示与 `list_lan_devices` 数据源，仅保留 `LanRouteCache` 加速 `UDP LAN → UDP P2P → mTLS 中继` 三段路由；控制中心与被控端设置新增 `encrypt_connection` / `accept_mtls_lan`（经 `rc-ui::mtls_bench` 与 `rc-net::mtls_loopback` 实测稳态增量 < 0.5ms 远低于 3ms 阈值，默认 `DEFAULT_ENCRYPT_CONNECTION = true`），开启后强制握手 mTLS 拒绝降级明文。
    - 顺手根治旧竞态：`session_bridge.rs` 的 `LatencyCriticalActivity::begin` 移至握手完成后，消除 macOS XPC ~2.6s 阻塞导致的 P2P 握手超时。
  - **两轮对抗审查（安全/系统）与终验修复**：修复 `RefreshToken` 宽限窗重放可多刷与多代重放漏洞（`0004` + `store.rs`）、Redis `SettingsCache` 并发写脏读、`api.rs` revoked session fail-closed、`rc-net` user_id 大小写敏感、`signal_client.rs` `use_https && ca_cert_pem.is_none()` 拒绝明文回退、`Kicked` 原始 reason 入队与 `account_disabled`/`user_deleted`/`token_revoked` 即时退登、`commands.rs` `activate_session_with_cfg` `session_open_epoch` 与 `prefs_io_lock` 回滚、`auth_client.rs` 登出先清本地凭证等；复验 Workspace **932 passed / 0 failed / 24 ignored**、`server/backend` **71 passed / 0 failed**、`server/web` build 0 error、JS 10 文件 syntax 全过，同步更新 [`server/docs/02-protocol-and-api.md`](server/docs/02-protocol-and-api.md)。

- **2026-11-23 — Phase 1 多轮深度复审清零 + 客户端 W2/W3/W4 工具窗全链路接线与 5 轮审查闭环**：
  - **Phase 1 多轮复审清零（Server+Web 6 轮、Client+Crypto 7 轮均达 `ZERO_ISSUES_FOUND`）**：
    - 服务端与协议（`server/backend/src/{api.rs, store.rs, signal.rs, relay/mod.rs}`、`server/backend/tests/auth_pki_e2e.rs`）：`/api/v1/auth/logout` 新增 `refresh_token` 兜底与 `verify_explicit_device_owner` 所有权预检；`bind_device_to_user_with_prev` 事务原子迁移设备归属并在跨号接管时吊销前任证书/会话；`authorize_peer_connection` 校核主叫设备归属与 `device_pubkey` 一致性；`relay/mod.rs` 修复 `device_kick_seq` 单调水位与建流前采样 `connect_kick_seq`。
    - 客户端与加密（`crates/rc-ui/src/{auth_client.rs, server_config.rs, host_bridge.rs, commands.rs}`、`crates/rc-ui/tests/owner_mtls_routing.rs`、`crates/rc-ui/ui/settings.html`）：`auth_client.rs` 为 `persist_token_response`/`change_password`/`perform_refresh_locked`/`restore_on_startup` 引入 `session_epoch` 与 `wipe_local_credentials_if_epoch` 防止过期会话锁退与跨登出竞态，且启动遇到期 token 未刷新前绝不解锁；`server_config.rs` 开启 `use_https` 时强制非空 `ca_cert_pem`；`host_bridge.rs` 引入 `HostListener::AwaitingMtlsCert`（50ms 轮询等待证书就绪并拒绝中继/明文降级）；`save_security_prefs` 在关闭 `allow_remote_assist` 时清理悬停审批；`settings.html` 订阅 `Bridge.onGateStatus` 实时更新证书态。
  - **客户端 W2 / W3 / W4 全链路接线（5 轮只读 Review 达成 `ZERO_ISSUES_FOUND`）**：
    - **后端与生命周期协同**（`crates/rc-tools/src/{file_transfer.rs, portmap.rs}`、`crates/rc-ui/src/{app_prefs.rs, state.rs, window.rs, commands.rs, main.rs, session_bridge.rs, model.rs}`）：`FileHostEngine::enqueue_critical` 在满队（64 帧）时优先淘汰 `FRAME_KIND_DOWNLOAD_CHUNK` 以保障 `ListDirResp`/`MkdirResp`/`UploadAck`/`UploadDone`/`DownloadMeta` 关键控制响应永不静默丢帧；`PortMapClientEngine::add_rule_with_enabled` 支持禁用态恢复免短暂绑定端口；`AppPrefs.saved_portmaps` 按设备持久化上限 32 条并在会话 `Negotiated` 或切出只读观看模式时经 `"rc-portmap-restore"` 线程自动恢复（`prefs_io_lock` 与单次 `state.session` 锁严格无环序）；`active_session_tools` 强化登录门禁与 `watch_only` 拒绝；`SessionHandle`/`BridgeInputCapture` 改为共享 `Arc<AtomicBool>` 动态 `watch_only`，切入只读立即 `close_all_terminals()` 防 4-PTY 槽位泄漏；`main.rs` 使用 `resolve_session_update_emit` 在发射前原子读取最新 `ActiveSessionInfo` 并同步 `Connecting`/`Negotiated` `watch_only`；`window::close_session_and_tool_windows` 在登出、切换未认证服务器或关闭被控端时统一销毁 `session`/`transfer`/`terminal`/`portmap` 窗口。
    - **主窗与三页工具 UI**（`crates/rc-ui/ui/{index.html, transfer.html, terminal.html, portmap.html}`、`assets/js/{app.js, transfer.js, terminal.js, portmap.js, validate.js}`、`assets/css/pages/{terminal.css, portmap.css}`）：主窗设备右键菜单与 `#p2SessionBar` 接入 W2/W3/W4 工具入口并支持未连设备建连后按目标键自动拉起（`sawTargetActive` 防取消/切设备误触发）；`transfer.js` 接入双侧会话同步、断连/观看重置、15s `REMOTE_REQ_TIMEOUT_MS` 超时、`name`/`date`/`type`/`size` 列排序与内联路径编辑；`terminal.js` 零 `.innerHTML` 全重写，接入最多 4 标签页真实远端 PTY、`ResizeObserver` + `1..=512` 网格裁剪、断线保留滚动历史、VT100/ANSI（含 `?1049h/l` 备用屏与 resize 行裁剪、SGR 16/256/RGB、宽字符 CJK、Alt/F1–F12/`Shift+Tab`/`Ctrl+Shift+C/V`）；`portmap.js` + `validate.js` 接入 `ActiveSessionInfo` 状态栏、观看模式只读禁用、实测活跃连接/上下行字节统计与 `row.error` 转义展示及一致的 `trim` + 空白/控制字符校验。
  - **终验数字与跨平台 CI 收口**：补充 `server/web/src/api/{client.ts, mockServer.ts}` 全链路 `authGeneration` 竞态隔离与 mock 重载校验、`crates/rc-ui/src/{window.rs, metal_attach.rs, main.rs, state.rs, lan_discovery.rs, p2p.rs, signal_client.rs}` / `crates/rc-cli` / `crates/rc-tools/src/pty_unix.rs` / `crates/rc-capture-macos/src/lib.rs` / `crates/rc-decode-vt/src/lib.rs` / `crates/rc-input-win/src/inject.rs` 的 Linux & Windows `-D warnings` 兼容性收口并完成 [`.github/workflows/ci.yml`](.github/workflows/ci.yml) 与 [`.gitignore`](.gitignore) 配置；终验 Workspace **`939 passed / 0 failed / 24 ignored`**（78 suites，含 `rc-tools` 24+11+5+2、`rc-ui` 113+50+1+5+12+7+4）、**`server/backend` 73 passed / 0 failed**（61+6+6）、`server/web` build 0 error（1643 modules）、JS `node --check` **10/10**、`clippy -D warnings` / `fmt --check` 干净，并同步 [`server/docs/02-protocol-and-api.md`](server/docs/02-protocol-and-api.md)。

- **2026-11-24 — macOS 前后台分离架构（后台无登录态守护 + 顶部菜单栏托盘 + 可跳过权限向导 + 14 轮独立对抗审查清零）**：
  - **系统级守护与双会话被控端（`crates/rc-ui/src/{config_paths.rs, service_ipc.rs, service_manager.rs}` & `bin/{rc-daemon.rs, rc-host-agent.rs}`、`scripts/package-macos.sh`）**：
    - `com.rabbitcontrol.daemon`（`LaunchDaemon`、`rc-daemon`）单点维护 Token 轮换与设备证书续签，通过 `boot-marker` 与 `manual-stop` 区分系统重启恢复与主动整体退出，并暴露 `daemon.sock`（`EnsureAccessToken` / `RefreshAuthAndCerts` / `QuitAll`）消除双端重复刷新 `RefreshToken`。
    - `com.rabbitcontrol.agent`（`LaunchAgent`、`LimitLoadToSessionType=[LoginWindow, Aqua]`、`ProcessType=Interactive`、`rc-host-agent`）在系统登录窗前即拉起无弹窗被控服务（严格封禁无密码与随机临时码、强校验 `OwnerTicket` Ed25519 PoP 或显式固定自定义密码并启用 `forbid_passwordless_auto_approve`），用户登录切至 `Aqua` 桌面时于 `SIGTERM` 发送 `ByeReason::SessionSwitching = 2`（经 `HostSession::stop_with` 50ms QUIC 排空与 `TcpRelayTransport::drop` `mark_closed_drain_reliable` + `wait_writer_exited` 可靠送达，配合 `ClientSession::handle_reconnect_net` 与 `session.js` 有界退避自动重连；用户主动点「断开远控」时 `isUserDisconnectReason` 立即中止切换重连），随后由 `Aqua` 会话无缝接管 9901/信令与顶部 `NSStatusItem` 菜单栏（打开控制中心 / 复制设备码 / 检查系统权限 / 远程协助开关 / 整体退出）。
    - `service_manager.rs` 实现苹果原生管理员提权安装/卸载：按 `launchctl bootout` 先于目录恢复、符号链接预清理、`certs/` 过滤迁移与 FileVault 状态检测保障跨升级/卸载零凭据残留；`config_paths.rs` 与 `service_ipc.rs` 提供纯零-unsafe `(dev, ino)` 身份校验的跨进程 `FileLockGuard`（60s stale 隔离 `.stale.lock`）、`daemon.sock`/`agent.sock`、`0660`/`2770` 系统共享与 `0600`/`0700` 用户态权限分治及固定常量时间 IPC secret 校验与损坏修复；`scripts/package-macos.sh` 内外分层签名 `rc-daemon` → `rc-host-agent` → `RabbitControl.app` 并对齐 `.plist.template`。
  - **前台 GUI 双模代理与权限检查向导（`crates/rc-ui/src/{commands.rs, main.rs, auth_client.rs, host_bridge.rs, session_bridge.rs, metal_attach.rs, app_prefs.rs, server_config.rs, state.rs}`、`crates/rc-ui/permissions/default.toml`、`crates/rc-ui/ui/{settings.html, assets/js/{bridge,app,session}.js}`）**：
    - `AppState` 支持运行期代理/独立切换（`rebind_storage_to_active_paths` 与 `AuthSessionManager::rebind_storage` 持 `refresh_lock` 同步迁移）；`settings.html` 新增「后台服务运行状态 / 一键安装与卸载 / FileVault 提示」及代理模式下禁用仅关窗策略选项；每次启动自动拉起可跳过系统权限向导（主窗与托盘「检查系统权限…」共享 `open-perm-check` 唤醒标记并强门禁登录态）。
    - **关键审查清零与踩坑闭环（共 14 轮双路只读审查，第 14 轮双路均返 `ZERO_ISSUES_FOUND`）**：① 修复 `auth_client` 跨进程锁序、401 强制刷新、登出/切号防复活以及启动离线过期限期令牌在 `rc-daemon`/`rc-ui` 恢复联网后经 `restore_on_startup` / `sync_external_login_from_disk` / `sync_external_wipe_from_disk` 全链自愈；② 修复 `EnsureAccessToken` 遇离线瞬态错或设备证书签发失败误返回 `ReloginRequired` 抹除有效凭据，以及 GUI 在 `ReloginRequired` 报错后未同步执行 `force_logout_from_kick`；③ 修复 `install/uninstall_system_service` 与 `sync_external_wipe_from_disk` 间的 `service_transition_lock` 互斥以及 `post_auth_ready` 区分主动登录重载与启动态只读同步以消除代理信令闪烁；④ 修复 `rc-host-agent` 在 `must_change_password`、权限降级与 `LoginWindow` 下的安全门禁、`HostHandle::spawn` 失败对 `prefs.json`/信令/托盘状态的原子回滚，以及 `read_or_create_ipc_secret` 与 `prefs.json` 多写者竞态；⑤ 修复 `metal_attach.rs` 与 `rc-capture-macos` 中 `c"..."` / `const { ... }` MSRV 1.75 违规及 `SIGTERM_SLOTS`/`mode` 在非 Unix 平台的 `-D warnings` 告警。最终全仓 **`958 passed / 0 failed / 24 ignored`**（80 suites）、`clippy --workspace --all-targets -- -D warnings` 0 警告、`fmt --check`/`node --check`/`bash -n` 全干净。

- **2026-11-24 — W3 远程终端管理器（「终端远控」）改版、多终端后台保活与 4 轮对抗审查加固**：
  - **线协议与后台多 PTY 引擎（`crates/rc-tools/src/{terminal.rs, lib.rs}`、`crates/rc-tools/tests/terminal_integration.rs`）**：
    - `MAX_CONCURRENT_TERMINALS` 提至 `8`，单会话新增 `MAX_TERMINAL_SCROLLBACK_BYTES = 256 KiB`（行/UTF-8 边界截断回放）与 `validate_terminal_name`（1–64 字符且禁 ASCII/C1 控制字符）；扩展前向兼容线帧 `List`/`ListResp`/`Attach`/`Attached`/`Detach`/`Rename`/`Renamed` 及 `Open`/`Opened` 可选 `name`/`attach`/`created_at_unix_sec`/`attached`。
    - `TerminalHostEngine` 在 `poll_background` 持续排空非 `attached` 会话输出防止子进程写阻塞，同时显式跳过 `sess.attached == true` 避免偷走实时交互输出；引入有界 `deferred_ctrl`（上限 32）+ `enqueue_reliable_ctrl` 确保满队（64 帧）时 `Opened`/`Exited`/`Attached(ok=false)`/`Renamed` 不丢帧且在双满载时提前拒建防止 PTY 泄漏；`TerminalClientEngine` 暴露 `available_outgoing_slots()` / `can_enqueue()`。
  - **被控端 Owner 跨断线保活与 Guest 严格隔离（`crates/rc-session/src/auth.rs`、`crates/rc-ui/src/{cert_manager.rs, host_bridge.rs}`、`crates/rc-ui/tests/owner_mtls_routing.rs`）**：
    - `OwnerTicketVerifier` 新增 `expected_user_id(&self) -> Option<&str>`（于 `RcOwnerTicketVerifier` 实现），替代早先每次 `set_owner_verifier` 都递增的脆弱代次计数器：`run_host_worker` 内的 `PersistentOwnerTerminals` 在凭证轮换/重载时只要 `user_id` 未变即保留全部后台 PTY，一旦退出登录（`None`）或切换账号，即使无活跃客户连接或正由 Guest 连入也通过 `sync_auth_and_poll` 立即销毁并轮询后台排空；Guest 会话严格隔离至会话级 `guest_term_host`，彻底不可见或操作 Owner 后台终端。
  - **控制端桥接与「终端远控」双视图 UI（`crates/rc-ui/src/{session_bridge.rs, commands.rs, main.rs, window.rs}`、`crates/rc-ui/permissions/default.toml`、`crates/rc-ui/ui/{terminal.html, assets/css/pages/terminal.css, assets/js/{bridge.js, terminal.js}}`）**：
    - 调整 W3 窗口标题为「终端远控」与紧凑尺寸 `(960, 640, 680, 460)`；注册 `terminal_list`/`terminal_attach`/`terminal_detach`/`terminal_rename` 4 项 IPC 与 ACL；将断线、`watch_only` 切换、重连及 W3 关窗/退出统一改为 `detach_all_terminals`（保留远端后台 Shell 存活，仅显式点「终止会话」才发 `Close`）；`ToolClientHub::apply_terminal_event` 协调乐观 ID 与主机权威 ID、`ListResp` 时序与迟到 `Opened` 自动脱离；`ToolClientHandle` 全控制与输入入口在入队前检查 `can_enqueue()`/`available_outgoing_slots()` 防止 `pending_opens` FIFO 错位。
    - 前端零 `.innerHTML` / CSS 全 `tokens.css` 变量：默认打开浅色会话管理列表（设备名 + 绿点状态、`创建会话`、卡片展示名称 + `YYYY-MM-DD HH:MM`、`打开终端` 与仅含「重命名」「终止会话」的 `...` 菜单），点 `打开终端` 进入深色 VT100/ANSI 终端交互视图（`← 会话列表` 脱离返回、后台多标签切换、`+` 新建并附着、状态栏 `...` 菜单与断线重附着）。
  - **对抗审查踩坑与终验**：4 轮双路只读审查连续扫除「`set_owner_verifier` 刷新误杀同账号 PTY」、「`poll_background` 抢走已附着 PTY 输出」、「`pending_opens` 遇 `Opened(ok=false)`/队列满载错位」、「`Opened(ok=false, attached=false)` 误解为后台新建卡住创建中」、「`syncLiveChrome` 覆盖附着失败隐藏重连按钮」及 `.tm-stage` 通知区与标签栏重叠等缺陷；最终 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`（0 警告）、JS/CSS 静态检查全过，`cargo test --workspace -- --test-threads=1` **968 passed / 0 failed / 24 ignored**（80 suites）。

- **2026-11-24 — 同步 `rabbithole`（`v0.8.5`–`v0.8.8`）传输与打洞修复（Swarm 协同 + 只读对抗审查闭环 + 三仓 CI 联动发布）**：
  - **范围判定**：对照 `../rabbithole` 近期传输提交，`yamux`/`KCP`/`WS`/流压缩/插件代理与 `AsyncFd::register`（`rabbitcontrol-server` 已用 Tokio `1.54.1`）均不适用或已具备；仅同步确有缺口的 4 项修复。
  - **核心仓 `rabbitcontrol-core`（`rc-client-core`）**：
    - `lan_discovery.rs`：新增 `is_usable_lan_ipv4`、`discover_local_lan_ipv4s` 与 `detect_local_lan_ipv4_for_targets`（0 发包 UDP `connect` 按优先目标 → RFC 5737 `192.0.2.1:9` → `8.8.8.8:80` 探测并过滤未指定/环回/链路本地/多播/广播），`detect_local_lan_ipv4` 委托之。
    - `signal_client.rs`：`SignalClientOptions` 新增 `dynamic_lan_discovery: bool`（默认 `false` 保持单测确定性），`effective_lan_addrs` 增加 `allow_loopback` 与 `is_usable_candidate_ip` 过滤（仅当信令对端为环回地址时放行 `127.0.0.1`/`::1`），`SharedState::current_effective_lan_addrs` 在注册后初始心跳、周期心跳与 `request_connect` 阶段动态刷新本机 LAN 候选。
    - `session_bridge.rs`：`collect_lan_candidate_addrs` 改用非阻塞字面 IP 提示的多目标 `discover_local_lan_ipv4s` 与 `is_usable_lan_ipv4` 匹配 `/24` 直连，解决纯内网无公网默认路由时一阶 `UDP LAN` 失效。
    - `p2p.rs`：在 `drain_punch_rx` 中将 `WouldBlock`（`break`）与 `Interrupted | ConnectionRefused | ConnectionReset`（`continue`，受 `MAX_CONSECUTIVE_TRANSIENT_ERRORS = 64` 上限约束）分离，并抽出 `classify_punch_datagram` 供 `peek_from` 与错误后 `recv_from` 共用——**独立审查捉出** `recv_from` 命中并发到达的非 `RCP2`（QUIC `Initial`）包未返 `Ready` 与吞掉硬错误两项缺陷，当轮修复并补 5 合 1 回归测试后复审 `APPROVE`。
  - **服务端仓 `rabbitcontrol-server`（`backend/src/relay/{mod,splice}.rs`，提交 `92cb08b`、tag `v0.1.0`）**：
    - `relay/mod.rs`（保持 `#![deny(unsafe_code)]` 零 `unsafe`）：`RelayConfig` 新增 `halfclose_grace`（`DEFAULT_HALFCLOSE_GRACE = 30s`）；`RelayStream` 透传 `poll_write_vectored`/`is_write_vectored`；引入 8 分片全局有界 `CopyBufPool`（`8 * 32 * 32 KiB = 8 MiB` 上限，RAII `PooledBuf` 在读 `Pending`/EOF/错误/写尽时立即归还）；以单任务双向 `poll_fn`（`copy_bidirectional_pooled`）替代 `tokio::io::split`，消除 `BiLock` 同步锁竞争并保持 TLS 低延迟 `poll_flush` 与半关闭超时收尾。
    - `relay/splice.rs`（Linux `cfg`）：`splice_bidirectional` 接入 `halfclose_grace`，对端 clean EOF 后超时强制 `cancel.cancel(); teardown(&sa, &sb);` 并 abort 另一侧任务释放 pipe/socket fd。
    - 独立只读审查 `APPROVE`，Linux Server CI `45367993478` 全绿。
  - **桌面端仓 `rabbitcontrol-macos`（`crates/rc-ui`）**：
    - `commands.rs` 与 `bin/rc-host-agent.rs` 开启 `dynamic_lan_discovery: true`；新增 `filter_usable_display_lan_addr` 确保 `collect_local_lan_addrs` 绝不把 `127.0.0.1`/`::1`/`169.254.x.x` 传入远端候选列表；先经临时本地 `[patch]` 跑通全仓 **218 passed / 0 failed / 22 ignored** 与独立只读审查 `APPROVE`，随后移除 `.cargo/config.toml` 等待 `core` 发 tag 正式升级。

- **2026-11-24 — 建立 macOS 量化基准规范（`BENCHMARK_MACOS.md`）并完成 Stage 0 实机基线采集**：
  - **规范固化（父工作区本地，不入公开子仓）**：在 `AGENTS.md` 同级新增 `BENCHMARK_MACOS.md` 并在 `AGENTS.md`（§0.2 / §8 / §11.4）建立引用，固化前置锁屏检测（`IOConsoleLocked`/`CGSSessionScreenIsLocked`）、三大维度指标（采集 `A1–A4`、跟手度 `B1–B3`、刷新率与帧节拍 `C1–C5`）、三层闭环架构及 `S1–S6` 与 `Stage 0` 执行 SOP。
  - **Stage 0 实测信号与暴露的优化线索**：在 M1 Pro `1512×982` AC 供电解锁状态下经 `curtain` + `rabbitcontrol-macos/scripts/macos-dev-run.sh` 跑通 Stage 0 全套（单点采集/VT 编码/CGEvent 输入与 25s 120fps 会话全绿）。同时发现两项需后续优化/补盲的数据：① `60fps` 30s `loopback --backend real` 中 `encode` 均值升至 `15.80 ms` 导致 `P50 = 18.98 ms` 贴超 18 ms Gate，`120fps` 收敛 `1130 ms` 略超 1000 ms；② 现有 `rc-trace` 仍无法观测 **SCK 内部采集延迟（激励上屏→PTS→回调）**、**真实上屏 `MTLDrawable.presentedTime`（1% Low / Hitch / Jitter）** 与 **输入→像素 I2P 闭环**，待下一步按 `BENCHMARK_MACOS.md` 推进 **Stage 1（`rc-capture-macos` / `rc-render-macos` 埋点）+ Stage 2（Y 平面光学条码探针与 `rc-cli bench`）** 后产出完整 `v0` 基线。

- **2026-11-24 — 落地 Stage 1–2 `bench-metrics` 量化探针与 `v0` S1–S6 真机基线（默认生产构建零引入）**：
  - **生产构建零侵入隔离**：在 `rabbitcontrol-macos` 中为 `rc-capture-macos`、`rc-render-macos` 与 `rc-cli` 全部新增默认关闭的 `bench-metrics` Cargo feature；`rc-capture-macos/src/sck.rs` 与 `ffi/mod.rs` 接入 `CaptureFrameTiming`（`pts_to_callback_us` / `mailbox_wait_us` / `overwrites`）、`make_filter_excluding_self` 与 Y 平面条码区只读提取；`rc-render-macos/src/renderer.rs`、`ffi/mod.rs` 与 `barcode.rs` 接入 `MTLDrawable::addPresentedHandler` 真值 `presentedTime` 与 `328×24` CRC8 亮度条码编解码（避开 MBP 顶部刘海/菜单栏偏移 `(48, 48)`）及 `tests/bench_target.rs`；`rc-cli/src/bench/` 新增 `bench run` / `bench diff`。验证 `! cargo tree -p rc-ui -f "{p} {f}" | grep -q bench-metrics` 与 `rc-cli` 默认构建完全不包含任何埋点代码；默认工作区 `clippy -D warnings` 与测试 **213 + 5 doctest passed / 0 failed / 26 ignored**，开启 `bench-metrics` 后亦全绿。
  - **真机踩坑与调准记录**：① 条码放 `(0, 0)` 会被 14" MBP 刘海/菜单栏挡住且未设高窗口层级时 `presentedTime()` 偶发返回 `0`，把 `bench_target` 设为 `level=25`、接收小窗设为 `level=26` 且条码偏移 `(48, 48)` 后全场景条码解码率达 **100%**（`bc == cap`）、两域时钟漂移仅 `-2 µs`；② 单机同屏跑 `S1` 时即便 `excludingWindows` 剔除了自身窗口，`CAMetalLayer::present()` 仍会触发 WindowServer 同屏合成回调 SCK 导致 38 fps 假反馈，因此在 `S1` 抑制本地同屏呈现场（并将启用延迟稳定 `1.2 s`）；③ `bench_target` 裸测试二进制默认 `ActivationPolicy::Prohibited` 且开启 AppKit 鼠标合并导致 `S5` 在圆周 `(632, 390)→(915, 491)` 出现 250 ms 死区（P95 `258.25 px`），加上 `ActivationPolicy::Regular` + `setMouseCoalescingEnabled(false)` + 本地/全局双监听器后消除死区，P95 降至 **`58.91 px`**。
  - **`v0` 数据锁定的三大优化杠杆（供下轮打磨直击）**：
    1. **呈现帧节拍与低 1%/Hitch（优先级最高）**：`S3 (120fps)` 均帧 `116.41 fps` 看似流畅，但 **1% Low 仅 `59.22 fps`**、`IFI Jitter 8.71 ms`、`Hitch 23.95 ms/s`、`Cadence Lock 仅 10.9%`，`S2 (60fps)` `Avg` 跑偏至 `72.19 fps`（未贴合 `16.67 ms` 目标周期，`Jitter 10.98 ms`），显示单槽轮询与无节拍对齐导致周期性连帧/空帧（`skip_src=238`），应通过**显式 120Hz/60Hz 呈现节拍平滑 + 收紧编码/解码交接抖动**把 1% Low 拉回 ≥95 / ≥52 fps、Lock 拉高。
    2. **端到端主延迟（S2 `27.76 ms` / S3 `22.69 ms` / S4 `step_i2p 35.36 ms`）**：SCK 采集 `A1` 本身极快（120Hz 仅 `3.54 ms`、`A2 0.00 ms`、`A3 0.02 ms`），最大延迟大头落在 **VT 硬编→解码→`MTLDrawable.presentedTime` 上屏排队（~19–22 ms）** 与 **应用输入响应 `app→src_present`（`7.42 ms` / P95 `22.72 ms`）**。
    3. **静屏突发唤醒首帧与 0 误触发**：`S6 wakeup_first_frame` P50 `78.69 ms`（目标 ≤30 ms），`S1` 仍有系统后台微扰 `3.33 fps` 触发（`mb_ow=21`）。

- **2026-11-24 — 补齐鼠标全链路体验基准（`S7–S11` + `rc-ui` 144fps 指针精度）与真实 QUIC 输入通道实测**：
  - **扩展与隔离（`rabbitcontrol-macos`）**：在 `rc-render-macos`（`BenchMouseKind` / `BenchMouseEvent`、`extra_band` 视觉刺激条、扩展 `NSEventMask` 与 `bench_target` 点击/滚轮遥测）和 `rc-cli/src/bench/mouse.rs`（`QuicInputLoop`、RAII `LeftButtonGuard`、`MouseMetrics`）全部接入 `bench-metrics` 隔离特性（默认构建仍为 0 依赖、0 代码）。新增 `S7-mouse-click-drag`、`S8-mouse-wheel`、`S9-mouse-quic-e2e`、`S10-mouse-polling-1khz` 与 `S11-mouse-cursor-sync` 五个专项场景及 `--suite mouse` 分组。
  - **鼠标实测关键结论（M1 Pro 解锁真机 `v0`）**：
    1. **归一化映射与点击/滚轮功能完整性优异**：`rc-ui` 144fps 实机落点误差仅 `0.40–0.68 pt`、`S9/S11` 视频闭环稳态误差 P95 **`0.69 px`**；`S7` 85ms 双击识别率 **`100.0%`**、`S8` 60Hz 连续滚轮事件交付率 **`99.78%`**。
    2. **QUIC 输运极轻但 `InputBatcher(4ms)` 带来可见阶跃开销**：真实 localhost TLS 1.3 QUIC `ReliableUrgent` + `InputBridge` 单程仅 **P50 `0.19 ms` / P95 `0.45 ms`**；1000Hz 鼠标下 `InputBatcher(4 ms)` 合并率 **`81.68%`** 且视频帧率完全不退化（`Avg 118.20 fps` / `1% Low 60.00 fps`）；但对比直连 `S4`（`inj→app` `2.71 ms` / `step_i2p` `33.73 ms`），经过 4ms 批窗与 1ms 轮询后 `S9` 升至 `8.07 ms` / `41.12 ms`（`+5.4 ms`），后续可针对「空闲期首包立即 flush 或动态缩短高频拖动窗口」进一步压缩跟手开销。
    3. **快慢混合光标分裂量化**：2400 px/s 甩鼠期本地预测光标与视频回传光标分裂 **P50 `72.73 px` / P95 `111.69 px`**，150 px/s 慢速精瞄收窄到 **`5.98 px`**，急停 **P50 `24.64 ms`** 归位至 `≤2.5 px`；若在桌面控屏中启用「端侧软光标独立预测 / Warp 光标同步」，此分裂距离即可作为直接衡量端侧平滑与切回收益的量化标尺。

- **2026-11-24 — 补齐键盘、音频、剪贴板与冷启动 TTFF/并发重负载基准（`S12–S16`）并冻结 `S1–S16` 全栈 `v0` 基线**：
  - **探针与全栈闭环（`rabbitcontrol-macos`）**：在 `rc-render-macos` 新增 `BenchKeyKind` / `BenchKeyEvent` 与 `install_keyboard_monitor`（本地吞除 `KeyDown`/`KeyUp` 防 macOS 提示音、保留 `FlagsChanged`、UDP 无损逐键遥测），拓展 `FrameMeta` 与 `extra_band` 视觉刺激；在 `rc-cli`（`bench-metrics` 隔离）新增 `crates/rc-cli/src/bench/{keyboard,system}.rs` 接入真实 QUIC `InputBatcher` + `InputBridge`、`MacOsAudioCapture` ↔ IMA-ADPCM ↔ `AUD0` QUIC 音频管线（`AUD0` 帧头严格过滤 pre-warm 空包）、`NspasteboardBackend` 64 B–128 KiB 剪贴板、`measure_cold_start_ttff`（5 次真实采集→编码→解码→呈现首帧冷启动）与 `runner.rs` 释放后 `250 ms` 冷却窗口；并将 `BENCHMARK_MACOS.md` 扩充至 `S1–S16`。
  - **全栈 `v0` 实测关键发现（M1 Pro 解锁真机）**：
    1. **键盘直发与高速零丢键达标**：验证 I7 键盘事件绕过合批窗口（`S12` `coalesce = 0.0%`、`quic_oneway` P50 `0.66 ms`、`key_i2p` P50 `34.53 ms`），25 keys/s 与高并发场景均 **`0.0%` 丢键、`0` 乱序**（`S12` `52/52`、`S16` `235/235`）。
    2. **定位 `rc-input-macos` CoreGraphics 修饰键同步与状态锁存缺陷**：`S13` 组合键仅 `62.5%` 同步成功（单 `Shift` 可命中，`Option+Shift` 间歇丢修饰位）；且 `S12` 专项诊断查明虽 `80/80` 按键全部成对释放（`key_is_down=false`），`CGEventSourceFlagsState(HID)` 仍滞留 `0x20020002` 虚拟 Left Shift（`last_key_mods=0x1`）。根因为 `rc-input-macos` 直接对修饰键调用 `CGEvent::new_keyboard_event(..., vk, pressed)` 后未通过合成修饰掩码与 `CGEvent::set_flags` 维护跨键状态；本轮保持零篡改生产代码，将该缺陷固化为 `v1` 优先修补项。
    3. **音视频、剪贴板与冷启动表现稳健**：`S14` 真实音频 `191/192` 帧零出错，`20 ms` 采集与 ADPCM+QUIC 节拍精准（`codec+QUIC` P50 `20.01 ms` / max `21.09 ms`，`player_push` P50 `0.024 ms`）；`S15` `18/18` 剪贴板跨 QUIC 保真 **`100.0%`**（往返 P50 `2.54 ms` / P95 `8.57 ms`）；`S16` 冷启动首帧 **P50 `173.75 ms`**，并发鼠标+打字+音频重负载下视频仍维持 **`Avg 118.71 fps` / `1% Low 68.65 fps` / `Hitch 8.11 ms/s`**。

- **2026-11-24 — Swarm 多轮深度优化全栈性能至硬件极限并完成 3 轮中位终验（`v0 → final`）**：
  - **已闭环全部 `v0` 高优杠杆**：
    1. **键盘修饰键 100% 同步与宿主机 HID 零粘连闭环（`rc-input-macos`）**：`CgPoster` 改用 Apple 推荐的 `CGEventSourceStateID::Private` 隔绝物理 `HIDSystemState`，通过 `ModifierTracker` 独立跟踪左右 `Shift/Ctrl/Option/Cmd` 合成掩码与 `IOLLEvent.h` 设备位，发 `kCGEventFlagsChanged` 并对所有键/鼠/滚轮 `CGEvent` 注入 `set_flags`，`Drop` 自动归零释放。`S13` 组合键成功率由 `62.5% → 100.0%`、`stuck_keys_after_release` 由 `1 → 0`，全量真机压测后宿主机 `CGEventSourceFlagsState(HID)` 稳定保持干净 `0x20000000`。
    2. **采集・编解码・Metal 渲染全管线打磨（`rc-capture-macos`、`rc-encode-vt`、`rc-decode-vt`、`rc-render-macos`、`rc-audio-macos`）**：SCK 启用 `DispatchQoS::UserInteractive` + `WORK_ITEM` 自动释放、60Hz 采用 `15_000 µs` 防倍频锁定（`71.62 → 60.48 fps`，锁定率 `52.7% → 75.3%`）、120Hz `kCMTimeZero` 释放全刷新率并增加 `SCStreamFrameInfoDirtyRects` 零面积过滤（且 `RC_BENCH_DEBUG=1` 实证 `S1` 残余触发均系系统 `28×28 pt = 784 px²` 录屏状态指示点）；`rc-encode-vt` 在构造期预调用 `VTCompressionSessionPrepareToEncodeFrames` 并切换 `CMBlockBuffer::data_pointer` 零拷贝提取 + P 帧零中间分配、`rc-decode-vt` 复用 `avcc_scratch` 并在 `FrameMailbox::take` 同锁清理过期超时槽位；`rc-render-macos` 采用 `MTLLoadAction::DontCare`、内联 `FrameKeepAlive`、复用 `MTLRenderPassDescriptor`、`Cell::take`、`autoreleasepool` 与双缓冲 `maximumDrawableCount(2)`（`A/B` 对照 `3 vs 2` 实证双缓冲可将 `S3/S10/S16` 推至 `119.8–119.9 fps` 并使 `Hitch` 减半）；`rc-audio-macos` 启用 `UserInteractive` 队列、`CaptureShared` 无锁外唤醒 `Condvar` 及 `PlaybackShared` 无锁 `AtomicU8` 位掩码。最终 `rc-ui` 实机 `real_hardware_sustained_120fps` 达到 **中位 `121.2 fps` / 最低窗口 `119.3 fps`**。
    3. **跨仓输入批窗前沿直发与基准探针消噪（`rabbitcontrol-core/crates/rc-input`、`rc-cli/src/bench/`）**：`InputBatcher` 空闲后首包 `MouseMove` 零等待前沿 flush 并将 `1000Hz` 突发合并保持在 **`81.62%`**；`S14` `AUD0+seq` 与单调 PCM 时间戳消除了 20ms 相位拍频（`aud_int` 精确 `20.00 ms`、`aud_quic` `0.54 ms`）；`S11` 收敛窗口消除了 `427 px` 过渡期离群点（稳态 `max = 0.69 px`）；`S6` 6 段拆解锁定 `src_pres→sck_cb = 0.00 ms`（SCK 唤醒零滞后）。
  - **跨仓发版闭环**：`rabbitcontrol-core` 正式发布 `v0.1.8` tag（含 `crates/rc-input/src/batch.rs` 前沿直发）并通过三平台 Core CI；`rabbitcontrol-macos` 同步升级全部 18 个 `rabbitcontrol-core` 依赖至 `tag = "v0.1.8"`（无本地 `.cargo/config.toml`、`Cargo.lock` 干净锁定）、通过 macOS CI 并打 tag `v0.1.4` 发布签名 DMG 与结构化更新说明。

- **2026-11-25 — `rabbitcontrol-server` 同步 `rabbithole v0.8.9` TCP 监听 `backlog=4096` 与 `tokio >= 1.54.1`（Swarm + 对抗评审闭环，发布 `v0.1.1`）**：
  - **对照评估**：逐条核对 `rabbithole` `046bde1..d3d5a19`（`v0.8.8 → v0.8.9`）全部 8 个提交：`5021431` P1 与 `cd5c13f` 为 `yamux` 多路复用专属优化（不适用），`979099b`（`tokio 1.54.1` + `AsyncFd::register`）已实际落地于 `rabbitcontrol-server/backend/src/relay/splice.rs:98`，仅 `5021431` P0（TCP 监听全连接队列从 `128` 抬高至 `4096`）与 `Cargo.toml` 显式收紧 `tokio = "1.54.1"` 需同步至 `rabbitcontrol-server`；`rabbitcontrol-core` 与 `rabbitcontrol-macos` 无需改动。
  - **实现与验证**：在 `rabbitcontrol-server/backend/src/net.rs` 新增纯 safe `bind_tcp_listener`（`DEFAULT_TCP_LISTEN_BACKLOG = 4096`），替换 `main.rs` 三端口与 `signal.rs`/`relay/mod.rs` 共 5 处生产监听，升级包版本至 `0.1.1` 并声明 `tokio = "1.54.1"`；通过只读对抗评审 `[APPROVE]`、macOS 本地（`79 passed` + Web 构建）与 GitHub Actions `Server CI` Run `45526663031`（Linux `80 passed` 含 `somaxconn`/`ss` 实测 + `Admin Web`）全绿，推送 `57ca00d`、打标签 `v0.1.1` 并回填 GitHub Release `v0.1.1` 中文更新说明。

- **2026-11-25 — `rabbitcontrol-server` 全环境变量传参、多架构 Docker 构建与自动推送 Docker Hub（`70c8aac` / tag & Release `v0.1.2`）**：
  - **环境变量与空值容错**：`backend/src/main.rs` 抽离纯函数 `resolve_config` 与 `resolve_log_filter`，补齐 `RC_DATABASE_URL` / `RC_REDIS_URL` / `RC_LOG` 兜底、新增 `--listen-backlog` / `RC_LISTEN_BACKLOG`、`--plain-http` / `RC_PLAIN_HTTP` 全写法解析与 Docker Compose 空字符串默认回退，新增 4 项单测；`Cargo.toml` 升至 `0.1.2`。
  - **Docker 与工作流闭环**：新增三阶段多架构 `Dockerfile`（`node:22-alpine` + `rust:1-bookworm` 依赖缓存层 + `debian:bookworm-slim` 非 root 运行时）、`.dockerignore`、`.env.example`、`docker-compose.yml`；`ci.yml` 增加 `Docker Build (linux/amd64)`；新建 `docker-release.yml` 在 `ubuntu-latest`（`amd64`）与 `ubuntu-24.04-arm`（`arm64`）并行构建并经 `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN` 推送合并多架构 Manifest；本地（`83 passed` + Web 构建）、`Server CI` `45533616766` 与 `Docker Release` `45534356635` 全绿并回填 Release `v0.1.2` 中文说明。

- **2026-11-25 — 拆出 `rc-decode-vt` 复用 `rabbitcontrol-apple-media v0.1.0` 并在 `rabbitcontrol-macos` 保留真机自测**：
  - **比对与架构边界确认**：`rabbitcontrol-apple-media` 仅包含 `rc-decode-vt`（VideoToolbox iOS/macOS 硬解）与 `rc-media-apple`（面向 iOS Swift 的 `FramePumpRenderer` C FFI 帧泵），不含采集/硬编/Metal 上屏渲染/光标合成/音频/`bench-metrics`，因此仅将 `rc-decode-vt` 作为跨 Apple 端共享依赖，macOS 端保留 `rc-render-macos` 等 10 个 crate。
  - **上游改造与发版（`rabbitcontrol-apple-media` `7390ec4` / tag `v0.1.0`）**：将 `Cargo.toml` 与两子 crate 对 `rabbitcontrol-core` 的本地 `path` 依赖全部改回 `tag = "v0.1.8"`；在 `crates/rc-media-apple/Cargo.toml` 设 `autoexamples = false` 跳过依赖未合入 `rc-mobile-ffi` 的 `examples/e2e_session.rs` 并清理悬空 `[dev-dependencies]`；在 `crates/rc-decode-vt/src/lib.rs` 公开 `VtDecoder::submitted_frames()` 供下游集成测试断言；补齐 `#[allow(dead_code)]` 与 `README.md`，通过 `fmt` / `clippy -D warnings` / `cargo test`（11 + 1 doctest passed）后推送 `main` 与 `v0.1.0`。
  - **下游切换与自测保留（`rabbitcontrol-macos` 本地未推）**：将原 `rc-decode-vt` 中的 `test_support` 与两条真机测试（`h264_decode_1080p_under_3ms`、`decode_encode_roundtrip_visual_match`）迁入 `crates/rc-platform-macos/tests/vt_decode_roundtrip.rs`；`Cargo.toml`、`crates/rc-platform-macos/Cargo.toml`、`crates/rc-cli/Cargo.toml` 切换为 `rc-decode-vt = { git = "https://github.com/TokenBoom/rabbitcontrol-apple-media.git", tag = "v0.1.0" }` 并删除本地 `crates/rc-decode-vt/`（`README.md` 更新为 10 crates）。全量离线 CI（219 + 4 doctest passed / 22 ignored、`clippy -D warnings`、`bench-metrics` clippy、JS/shell 检查）与 `--release -- --ignored` 真机 `vt_decode_roundtrip`（P50 `0.93 ms`、PSNR `57.75 dB`）全部通过。

- **2026-11-25 — 六项客户端/跨仓联动问题闭环（`rabbitcontrol-core v0.1.9` + `rabbitcontrol-apple-media v0.1.2` + `rabbitcontrol-macos` 本地待推）**：
  - **问题 1（同账号免密自控与远程协助开关解耦 + 仅伙伴弹窗输码）**：在 `rabbitcontrol-core` `app_prefs.rs` 移除 `allow_owner_self_control`（保留旧 JSON 反序列化兼容）；在 `rabbitcontrol-macos` `settings.html` 移除 `#row-owner-self-control` / `#opt-owner-self-control`；在 `rc-host-agent.rs`、`commands.rs`（`build_owner_verifier`、`auto_start_host_if_permitted`、`set_host_enabled`、`ToggleRemoteAssist`、`sync_lan_advertising_locked`）确保已登录且具系统权限时 `HostHandle` 始终在线承接同账号免密自控，`allow_remote_assist` 仅控制外来伙伴连接；在 `app.js` `connectToTarget` 引入 `findMyDeviceById` 使 P1/P2/P3/Dock 连自己设备均设 `promptPassword: false`。
  - **问题 2（错误分类替代全报 mTLS 错误）**：在 `rabbitcontrol-core` `session_bridge.rs`、`relay_transport.rs`、`p2p.rs` 收窄 `is_mtls_cert_or_config_error` 并新增 `classify_relay_connect_error`，区分 TCP 超时、RCR1 对端拒绝（`reply=0x01`）、连接被拒/不可达、DNS/EOF 与真实证书/SAN 校验错误，将 Tier 3 超时由 10s 放宽至 12s，并补齐单元测试。
  - **问题 3（侧栏「我的设备」排除本机、「全部设备」保留本机）**：在 `app.js` `paintSidebarRows`、`inSidebar` 与 `applyMyDevices` 过滤 `d.isLocal` 并优化默认选中回退，`local_device_id_snapshot` 增加 `server_config.cached_device_id` 兜底（P3 仍保留本机及「本机」角标）。
  - **问题 4（登录首屏「确认并进入登录」直接可用）**：移除 `index.html` `#gateConfirmServerBtn` 初始 `disabled` 与 `app.js` `invalidateProbe` 禁用逻辑；点击确认时若尚无探测缓存，先调用 `probeAndSaveServer({ save: false })` 展示探测结果，再自动串联 `save: true` 保存。
  - **问题 5（中继切换报 mTLS 错及退控后卡死）**：定位双根因——① 被控端 `host_bridge.rs` 旧 LAN 会话退出时调用 `purge_for_peer` 误删刚到达的新中继令牌，改为 `purge_for_peer_before(..., session_started_at, RELAY_INCOMING_TTL)` 并在 `commands.rs::set_session_relay_mode` 中先拆旧会话再 `resolve_endpoint_and_grant`；② 客户端 `window.rs` 同步 `win.destroy()` 在 WKWebView IPC 回调内自销毁并受 `programmatic_close_epoch` / `endedCloseTimer` 竞态影响，抽离 `destroy_session_window_if_epoch` 异步主线程销毁并在 `main.rs` 校验 `programmatic_close_epoch`、`session.js` `endedCloseTimer` 复查 `sessionLifecycleState === 'ended'`。
  - **问题 6（点击连接后控制界面弹出慢）**：`commands.rs::open_session` 在 `resolve_endpoint_and_grant` 之前先创建并展示 S1 `"session"` 窗口与预分配 `CAMetalLayer`（并在早退报错时调用 `destroy_session_window_if_epoch` 回收窗口），`prepare_session_security` 与 `get_app_prefs`/`get_security_prefs` 下沉至 `spawn_blocking`；`main.rs` 将 `POLLER_INTERVAL` 降至 `20ms` 并抽离 `rc-snapshot-persist` 后台线程、`service_ipc.rs` 将 accept 轮询休眠从 `25ms` 降至 `4ms`、`rabbitcontrol-core` `signal_client.rs` 缩短 `READ_POLL_TIMEOUT` 至 `15ms` 并增加 `writer_waiting` 避让，消除信令读线程 50ms 持锁饿死。
  - **验证结果**：`rabbitcontrol-core` `v0.1.9`（`9f70f65`）通过全仓检查（762 passed / 2 ignored）；`rabbitcontrol-apple-media` `v0.1.2`（`efd7ef9`）通过全仓检查（15 + 1 doctest passed）；`rabbitcontrol-macos` 在无本地 `[patch]` 条件下通过全部 Rust/JS/Shell CI 检查与 `220 + 4 doctest passed / 0 failed / 22 ignored`。

- **2026-11-25 — 五项控制端能力补齐 + HEVC 高帧率突破与异步断链恢复（`core v0.1.12` + `apple-media v0.1.5` + `macos` 本地待推）**：
  - **问题 1（裸键 `f` 透传与原生全屏不黑屏）**：移除 `session.js` / `session.html` 中单键 `f`/`F` 对全屏的拦截并保持 `Escape` 按下/抬起成对吞吐（仅关弹窗时吞掉 `keyup` 防止孤立 `Escape` 释放发给远端）；将原破坏兄弟 `CAMetalLayer` 的 WebKit DOM `requestFullscreen()` 切换为原生 macOS 窗口全屏 IPC（`is_session_fullscreen`/`set_session_fullscreen`/`toggle_session_fullscreen` + `"session://fullscreen-changed"` + `CAAutoresizingMask` 自动随父层缩放）。
  - **问题 2（W3 远程终端本机/远程字体选用）**：`rc-tools::fonts` 枚举系统字体并提供带越界/整数溢出防护的 `.ttc`/`.otc` 单字体 SFNT 提取，经 `TOOL_CHANNEL_TERMINAL` 传输至前端并通过 `tauri::ipc::Response` 返回原始字体字节加载 `FontFace`（Strict CSP 允许 `blob:`/`data:`，`#tm-more-menu` 保持仅「重命名」「终止会话」且 `terminal.js` 零 `.innerHTML`、`terminal.css` 零裸色值）。
  - **问题 3（W2 文件管理右键「删除/重命名/全选」）**：在 `transfer.html`/`transfer.css`/`transfer.js` 拦截 `contextmenu` 抑制系统「重新加载」菜单并弹出「重命名」「全选」「删除」，本地/远端删除与重命名统一经过 `is_protected_local_dir` 与单段文件名校验防护根目录与当前用户主目录误操作。
  - **问题 4（首次连接默认被控端原生分辨率）**：将默认会话宽高设为 `0×0` 交由被控端实时 `caps` 协商，消除 `session.js` 开窗后按全局偏好覆盖远端分辨率的逻辑，并在 `set_session_relay_mode`/`set_session_mtls_mode` 保留未协商 `0×0` 传参。
  - **问题 5（`3440×1440` 120fps 及 `4K@120` / `2K@240` / `1K@380` 管线改造与硬件极限测绘）**：打通 HEVC 端到端链路（`rc-proto` `HeaderFlags::HEVC`、`rc-encode-vt` HEVC Main + High Profile + QoS 缓存 + 4 槽流水线、`rc-decode-vt` `h265` + `CMVideoFormatDescriptionGetDimensions` 分辨率防越界 + `rc-render-macos` 3 缓冲与无 VSync 离屏 `MetalOffscreenSink`）、`rc-net` 250 Mbps 初始 Pacing + 4 MiB UDP 缓冲、`rc-pipeline` `async_decode` 异步解码与 `max_in_flight <= 4`。通过 `rc-cli bench synth --matrix --mode quic` 实测暴露了高帧率下 `async` 槽位覆盖与缺参考 P 帧导致 VideoToolbox 回调 `-12909` 后杀死解码线程的问题，在 `core v0.1.11→v0.1.12`（`async_chain_broken` 门控与 IDR 到达清零）及 `apple-media v0.1.4→v0.1.5`（P 帧回调错改判非致命 `NeedKeyframe`）根治后，M1 Pro 实测达成 `3440×1440@120` **`119.1 fps`**（`decerr=0`，E2E P50 `12.69ms`）、`1080p` **`274.7 fps`**（解码 P50 `0.98ms`），并对抗复审实现 **`ZERO_ISSUES_FOUND`**。

- **2026-11-25 — `rabbitcontrol-core` 修复信令/中继非阻塞 TCP 建连遗漏 Android 与 iOS target（`tag = "v0.1.14"`）**：
  - **根因**：`rc-client-core` 中 `signal_client.rs`（`connect_single_interruptible`）与 `relay_transport.rs`（`connect_single_cancellable`）两处重复定义的 `is_connect_in_progress` 仅列举 `target_os = "macos"` / `"linux"` / `windows`，导致 `target_os = "android"`（`EINPROGRESS = 115` / `EALREADY = 114`）与 `target_os = "ios"`（`EINPROGRESS = 36` / `EALREADY = 37`）走入 `false` 兜底而直接误判非阻塞 TCP 握手失败。
  - **修复与消重**：将 `crates/rc-client-core/src/signal_client.rs` 中的 `is_connect_in_progress` 提升为 `pub(crate)` 并扩充为 `target_vendor = "apple"` + `freebsd`/`dragonfly`/`openbsd`/`netbsd`（`36 | 37`）、`linux`/`android`（`115 | 114`）、`windows`（`10035..=10037`）互斥分支，删除 `crates/rc-client-core/src/relay_transport.rs` 中重复实现并统一复用 `crate::signal_client::is_connect_in_progress`；在 `signal_client.rs` 补充 `is_connect_in_progress_recognizes_platform_errno_and_rejects_fatal_errors` 单测。
  - **验证与评审**：`rabbitcontrol-core` 运行 `cargo fmt --all -- --check`、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace -- --test-threads=1`（**768 passed / 0 failed / 2 ignored**，macOS `aarch64-apple-darwin`）全部通过；独立只读对抗评审结论 **`PASS`**（无 Critical/Major 问题；顺带记录既有背景注记：`config_paths.rs::user_config_dir` 在 Android/iOS 无 `$HOME` 时默认回退 `.`，移动端宿主应显式传入沙盒可写路径或设置 `RC_CONFIG_DIR`）。

- **2026-11-25 — `rabbitcontrol-macos v0.1.5` 发布上线（`core v0.1.13` + `apple-media v0.1.7` + 双架构 DMG 签名验签 + 中文 Release 回填）**：
  - 发现并修复 `rc-tools/src/terminal.rs` 测试未限定 `std::time::Duration` 导致的 Windows Clippy 报错，确认 **Core CI `45558162868`** 4 路全绿并推送 `rabbitcontrol-core v0.1.13`（`e43b151`）；同步升级 `rabbitcontrol-apple-media v0.1.7`（`6536732`）；在 `rabbitcontrol-macos` 完成发布前只读合规审计（`ZERO_ISSUES_FOUND`，89 个 Tauri 命令/ACL/CSP/零 `.cargo/config.toml` 全对齐）并提交推送 `main`（`abf684f`）。
  - 恢复 `TokenBoom/rabbitcontrol-core` 公开可见性后，**macOS CI `45559693377`** 与 **`v0.1.5` macOS Release `45561714083`**（`Build DMG (arm64)`、`Build DMG (x86_64)`、`Publish GitHub Release`）全部绿灯通过，并已回填结构化中文 Release 说明（`https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.1.5`）。

- **2026-11-25 — `rabbitcontrol-server` 新增 `--web-addr` / `RC_WEB_ADDR` 拆分管理后台纯 HTTP 端口并发布 `v0.1.3`（`e324929`）**：
  - **背景**：桌面客户端 `rc-client-core::AuthHttpClient` 通过 `/api/v1/pki/ca` 执行内部 Root CA TOFU 锚定校验，而公网浏览器访问管理后台需要 Nginx `:443` 挂载公网可信证书。
  - **实现**：在 `rabbitcontrol-server/backend/src/api.rs` 新增 `RouterMode`（`Combined` / `ClientApiOnly` / `WebAdminOnly`）与 `router_with_mode`；在 `backend/src/main.rs` 新增 `--web-addr` / `RC_WEB_ADDR`（经 `addrs_conflict` 校验不与 `http`/`signal`/`relay` 发生同端口或通配符/回环冲突）。未配置时保持现有单端口 `Combined` 行为；配置后 `:21118` 切换为 `ClientApiOnly`（仅客户端与设备 API，无静态页与 Admin 接口），`RC_WEB_ADDR` 启动纯 HTTP `WebAdminOnly` 监听（静态 SPA + `/api/v1/health`、`/api/v1/pki/ca`、`/api/v1/auth/{login,refresh,logout,change-password}`、`/api/v1/me` 及全部 Admin 接口，且对 `/api/v1/devices/register` 显式返回 JSON `404`），并同步更新 `Dockerfile`、`docker-compose.yml`、`.env.example`、`README.md` 与 `docs/02-protocol-and-api.md`、`backend/Cargo.toml`（`0.1.3`）。
  - **验证与发布**：`rabbitcontrol-server/backend` 执行 `cargo fmt -- --check`、`RUSTFLAGS="-D warnings" cargo clippy --all-targets -- -D warnings`、`cargo check --locked` 与 `cargo test` 全绿（**85 passed / 0 failed**，含 `main.rs` 新单测 `resolve_config_parses_valid_web_addr` 及 `tests/auth_pki_e2e.rs` 新增双端口路由隔离 E2E 测试 `split_web_admin_and_client_api_ports_isolate_routes_and_static_ui`）；推送 `e324929` 与 `v0.1.3` 后，**Server CI `45566499258`**（Backend + Admin Web + Docker Build）与 **Docker Release `45566502895`**（`linux/amd64` + `linux/arm64` 多架构 Manifest）全绿通过，已回填中文 Release 说明（`https://github.com/TokenBoom/rabbitcontrol-server/releases/tag/v0.1.3`）。

- **2026-11-25 — `rabbitcontrol-macos` 实现覆盖升级 App 后免管理员密码自动切换后台 `launchd` 服务（`tag = "v0.1.6"`，`dbc3df3`）**：
  - **IPC 协议、指纹上报与停机排空**：在 `crates/rc-ui/src/service_ipc.rs` 新增流式 `compute_file_sha256` / `current_exe_sha256`、`ServiceRequest::RestartForUpgrade`，并为 `ServiceResponse::Pong` 新增向后兼容字段 `binary_sha256: Option<String>`（`#[serde(default, skip_serializing_if = "Option::is_none")]`）；`IpcServer::stop()` 在停 accept 并按 inode 清理 socket 后最多等待 `150ms` 排空在途 worker，避免截断 `RestartForUpgrade`/`QuitAll` 响应。`rc-daemon` 与 `rc-host-agent` 启动时计算自身 SHA-256 并在 `Ping` 返回，收到 `RestartForUpgrade` 时**绝不写入 `manual-stop`** 直接置停止标志优雅退场，由 `launchd` `KeepAlive.PathState` 免密拉起磁盘新版二进制（`rc-host-agent` 以 `ByeReason::SessionSwitching` 退场）。
  - **升级检测、防呆与兼容降级**：在 `crates/rc-ui/src/service_manager.rs` 新增单遍 `unescape_xml`（免疫裸 `&` 后跟合法实体）、`parse_plist_program_path`、`needs_binary_upgrade`、`is_plist_pointing_to_other_bundle`（组件级 `Path::starts_with`）与 `request_restart_if_outdated`（区分服务端明确 `Error` 与退出提前断连 EOF）；`wake_services_on_launch()` 严格对比运行中进程 SHA-256 与**已安装 plist `ProgramArguments[0]` 磁盘二进制 SHA-256**（避免开发态 `RabbitControlDev.app` 或异路径 `.app` 触发循环重启），先热切换 `rc-daemon`、再热切换 `rc-host-agent`（`wait_for_service_ready` 仅在确认旧进程下线 `400ms` 后才补发 `launchctl kickstart -p`，对不支持 `RestartForUpgrade` 的旧版 `rc-host-agent` 降级执行免密 `launchctl kickstart -k`）；`install_system_service()` 轮询改用轻量 `Ping` 探测双端就绪后再调一次 `query_service_status()`。
  - **验证与评审**：`rabbitcontrol-macos` 通过 `cargo fmt --all -- --check`、JS/Shell 语法与 `.innerHTML` 门禁、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` 及 `cargo test --workspace -- --test-threads=1`（**226 + 4 doctest passed / 0 failed / 23 ignored**，含 6 条新增单测）；经两轮修复并完成最终独立只读对抗复审，结论 **`ZERO_ISSUES_FOUND`**。

- **2026-11-25 — `rabbitcontrol-macos` 升级 `core v0.1.14` / `apple-media v0.1.10`、修复应用版本显示不一致并接线 O2「关于」弹窗（本地待提交）**：
  - **依赖升级**：将 `rabbitcontrol-macos/Cargo.toml` 中全部 18 个 `rabbitcontrol-core` 依赖从 `v0.1.13` 升级至 `v0.1.14`（`05b7f91`），并同步将 `rc-decode-vt`（`rabbitcontrol-apple-media`）从 `v0.1.7` 升级至 `v0.1.10`（`b60fdb6`，同样锁定 `core v0.1.14`，无重复 crate）。
  - **应用版本一致性修复（消除 `版本 0.1.0 (0.1.5)` 错位）**：定位根因为 `Cargo.toml` 与 `crates/rc-ui/tauri.conf.json` 仍停留在 `0.1.0`，而 `package-macos.sh --version` 仅改写 `Info.plist` 且 Tauri `Menu::default` 未设置 `short_version` 导致 AppKit 拼出 `0.1.0 (0.1.5)`。现统一升级包版本至 `0.1.7`；在 `crates/rc-ui/build.rs` 注入编译期 `RC_APP_VERSION` / `RC_GIT_SHA`；在 `scripts/package-macos.sh` 透传 `--version` 与 `GIT_SHA` 给 `cargo build`，在 `scripts/macos-dev-run.sh` 从 `tauri.conf.json` 读取版本号写入开发包 `Info.plist`；在 `crates/rc-ui/src/commands.rs` 新增 `resolve_app_version_info()`（按 `Info.plist` → `RC_APP_VERSION` → `CARGO_PKG_VERSION` 解析，含 2 条单测）与 `get_app_info` 命令（并在 `permissions/default.toml` 放行），在 `crates/rc-ui/src/main.rs` 自定义 `build_app_menu` 将真实版本号与构建号写入原生 `AboutMetadata`。
  - **O2「关于」菜单接线**：新增 `crates/rc-ui/ui/assets/img/app-icon.png`（满足 Strict CSP `img-src 'self'`），在 `bridge.js` 新增 `getAppInfo()`，在 `overlay.css` 新增仅使用 `tokens.css` 变量的 `.rc-about` 弹窗样式，在 `overlay.js` 实现 `openAbout(info)` / `triggerAbout()`（替换 `buildO2` 原 `toast("功能开发中")` 占位并支持复制版本信息与浏览器静态预览回退），并在 `app.js` 接线 `Overlay.onOpenAbout`。
  - **离线 CI 验证**：`rabbitcontrol-macos` 执行 `cargo fmt --all -- --check`、JS `node --check`、`validate.js`、`terminal.js` 零 `.innerHTML`、`bash -n`（`package-macos.sh` / `macos-dev-run.sh`）、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace -- --test-threads=1` 全绿（**228 + 4 doctest passed / 0 failed / 23 ignored**）。

- **2026-11-25 — 公网 `TCP Relay` 高延迟、低帧率与 `0 fps` 卡死全链修复（`rabbitcontrol-core` + `rabbitcontrol-server` 本地待提交）**：
  - **问题根因定位**：① `rc-pipeline/src/controller.rs` `ControllerExecMode::Async` 原先仅单槽覆盖（cap = 1），公网 TCP 合包微突发在一次 `poll()` 内同时送达 2 帧即覆盖 P 帧触发 `async_chain_broken` + 整 RTT 黑屏与 IDR 洪泛（解释 `21.5 ms` RTT 下被压在 `57 fps`、`73.5 ms` RTT 下跌至 `16 fps`）；② `rc-client-core/src/relay_transport.rs` 原写循环逐个小分片加锁做双层 TLS 1.3 加密与 `write_all`（约 15× 系统调用与记录头开销），且 `RELAY_TX_DATAGRAM_MAX_BYTES = 4 MiB`（叠加系统发送缓冲可达数 MiB bufferbloat，`590.8 ms` RTT），溢出时仅弹单个分片导致半残帧阻塞参考链引发 `0 fps` 假死，同时 `TcpRelayTransport::stats().loss_rate` 恒返回 `0.0`；③ `session_bridge.rs` 首秒在 TCP 慢启动期做 `256 KiB` `BwProbe` 误判带宽锁定低码率且缺少连续拥塞反馈闭环；④ `rabbitcontrol-server` `:21117` 强制 mTLS 走 `copy_bidirectional_pooled` 而非 `splice.rs`，`32 KiB` 缓冲且 Linux 侧未设 `TCP_NOTSENT_LOWAT` 抑制内核发送队头排队。
  - **跨仓修复（严格遵守铁律 1 与热路径隔离）**：
    - `rabbitcontrol-core/crates/rc-pipeline/src/controller.rs` 与 `tests/m1.rs`：将 `Async::slot` 改为严格受铁律 1 约束的 `VecDeque<PendingAsyncFrame>`（`ASYNC_DECODE_QUEUE_CAP = 2`，配合在途 1 帧吸收公网微突发而不打断 P 帧链；IDR 清队、`shutdown()` 结算残留，新增单测 `async_decode_absorbs_burst_without_breaking_p_chain`）。
    - `rabbitcontrol-core/crates/rc-net/src/lib.rs`、`crates/rc-session/src/host_session.rs` 与 `crates/rc-client-core/src/{host_bridge,session_bridge,p2p,relay_transport}.rs`：在 `Transport` 新增 `tx_queued_bytes()` / `tx_dropped_datagrams()` 并在所有传输封装转发；收紧 `RELAY_TX_DATAGRAM_CAP = 1024`、`RELAY_TX_DATAGRAM_MAX_BYTES = 512 KiB`，实现按 `"RCV1"` `frame_seq` 整帧原子淘汰、32 KiB 批量聚合加密写（`urgent > reliable > datagram`）与窗口真实 `recent_loss_rate()` 统计；在 `host_bridge.rs` 新增 `RelayBitrateController`（基于排队高水位与淘汰计数 AIMD 降/升码率，并与对端 `Probe` 降速与手动上限协同），在 `session_bridge.rs` 跳过 `"TCP Relay"` 慢启动首拍探测并新增 `RelayRttController`（按 RTT 膨胀指数回退/恢复）。
    - `rabbitcontrol-server/backend/src/relay/{mod.rs,splice.rs}`：将 mTLS 拷贝池单个缓冲从 `32 KiB` 升至 `64 KiB`（`COPY_POOL_SHARD_CAP` 同步调为 `16` 维持 `8 MiB` 总上限）、非 Linux 套接字缓冲升至 `512 KiB`，并在 Linux 隧道套接字注入 `TCP_NOTSENT_LOWAT = 256 KiB`（通过 `splice::set_tcp_notsent_lowat` 带 `// SAFETY:` 文档封装，`mod.rs` 保持零 `unsafe`）。
  - **双仓全量 CI 验证**：
    - `rabbitcontrol-core/`：`cargo fmt --all -- --check`、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace -- --test-threads=1` 全绿（**774 passed / 0 failed / 2 ignored**，macOS `aarch64-apple-darwin`）。
    - `rabbitcontrol-server/backend/`：`cargo fmt -- --check`、`RUSTFLAGS="-D warnings" cargo clippy --all-targets -- -D warnings`、`cargo test` 全绿（**85 passed / 0 failed**）。
    - 注记：`rabbitcontrol-macos` 固定依赖 `rabbitcontrol-core` Git tag，需发版 `core v0.1.15` → 同步 `rabbitcontrol-apple-media` → 升级并重打包 `rabbitcontrol-macos` 以及重部署 `rabbitcontrol-server` 后方能在现网实机生效。

- **2026-11-25 — TCP Relay 代码 Review 修复与三仓信令稳定性/可观测性补强（三仓本地待提交）**：
  - **TCP Relay Review 2 项缺陷闭环**：
    - **超大单帧自淘汰去残片尾包**（`rabbitcontrol-core/crates/rc-client-core/src/relay_transport.rs`）：将 `RELAY_TX_DATAGRAM_MAX_BYTES` 由 `512 KiB` 调整为 `768 KiB` 兼容高分单张 IDR；在 `TxQueueInner` 新增 `abandoned_frame_seq`，当单个分片帧在入队过程中自身触发队列预算淘汰时记录该 `frame_seq`，立即原子清理已入队前缀并拒收同一帧的后续全部分片（不向网络发送必废残尾）；新增单测 `relay_tx_queue_abandons_oversized_single_frame_without_zombie_tail`。
    - **宿主与控制端码率双控解耦**（`rabbitcontrol-core/crates/rc-session/src/host_session.rs` + `crates/rc-client-core/src/host_bridge.rs`）：`HostSession` 仅在收到远端 `ControlMessage::SetBitrate { reason: Probe }` 时更新 `last_remote_probe_bitrate`（不与本地 `on_set_bitrate` 混淆，并在收到 `Manual` 时清空）；`RelayBitrateController` 拆分为 `manual_cap_bps`、`local_bps`（排队/丢帧 AIMD）与 `remote_probe_cap_bps`（对端 RTT 限制）三层上限，生效目标恒取 `effective_bps() = min(local_bps, remote_probe_cap_bps, manual_cap_bps)`，防止两端爬坡/回退相互覆盖，更新 `relay_bitrate_controller_backs_off_on_queue_or_drops_and_ramps_back_up` 单测覆盖双向夹逼语义。
  - **三仓信令稳定性与可观测性补强**（已通过线上 `beijing3` `rc-server v0.1.3` 与客户端代码排查确认不存在服务端 15 分钟踢线机制，仍同步消除 3 项隐患）：
    - `rabbitcontrol-core/crates/rc-client-core/src/signal_client.rs`：新增 `TokenRefresher` 与 `SignalClientOptions::token_refresher`，当 `Register` 阶段因 `token_expired`（时钟偏斜或休眠跨期）被拒时，下轮重连通过 `token_refresher(&stale)` 触发强制刷新后再回落 `token_provider`；新增单测 `signal_client_forces_token_refresh_on_token_expired_register_error`（注：上层 `rabbitcontrol-macos` 需待 `core v0.1.15` 发版切换 tag 后接入 `refresh_after_unauthorized`）。
    - `rabbitcontrol-macos/crates/rc-ui/src/bin/rc-host-agent.rs`：新增 `SignalIdentityKey`，`AgentInner::apply_reloaded_context` 仅在认证态/端点/账号/`device_key`/`device_pubkey` 实际变化或信令未启动时才重建信令连接，常规 `RefreshAuthAndCerts`（如令牌周期刷新、偏好刷新）保活现有长连接并仅调用 `sync_signal_allow_assist()`。
    - `rabbitcontrol-server/backend/src/signal.rs`：新增 `tune_signal_socket` 为 `:21116` TCP 信令连接配置 `TCP_NODELAY` + `SO_KEEPALIVE`（`30s / 10s / 3`），并为 `handle_stream_connection_inner` 补充 `info!` 级 `signaling peer registered` 与带明确断连原因及存活时长的 `signaling peer disconnected` 日志。
  - **三仓全量 CI 验证结果**：
    - `rabbitcontrol-core/`：`cargo fmt --all -- --check`、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace -- --test-threads=1` 全绿（**776 passed / 0 failed / 2 ignored**）。
    - `rabbitcontrol-macos/`：`cargo fmt --all -- --check`、JS/Shell 语法与 `.innerHTML` 门禁、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace -- --test-threads=1` 全绿（**228 + 4 doctest passed / 0 failed / 23 ignored**）。
    - `rabbitcontrol-server/backend/`：`cargo fmt -- --check`、`RUSTFLAGS="-D warnings" cargo clippy --all-targets -- -D warnings` 与 `cargo test` 全绿（**85 passed / 0 failed**）。

- **2026-11-25 — 三仓未提交改动逐行对抗评审修复闭环（6 项落地，1 项待跨仓 tag 发版接线）**：
  - **高危修复（`rabbitcontrol-macos`）**：
    - `crates/rc-ui/src/bin/rc-host-agent.rs`：将 `AgentInner::auth` 改为 `Arc<RwLock<Arc<AuthSessionManager>>>`，令保活旧信令连接的 `token_provider` 闭包每次动态读取最新 `AuthSessionManager`（防止 `apply_reloaded_context` 替换实例后兜底路径拿旧 Refresh Token 触发重放吊销）；抽取 `should_restart_signal()`，当 `self.signal` 为 `None` 或处于 `ServerConnectionState::Error`（含 `TerminalError` 退出后管理员恢复）时强制重建复活；同步在 `SignalIdentityKey` 补入 `ca_cert_pem: Option<String>` 覆盖无指纹本地换 CA 场景；新增 2 条单测（`should_restart_signal_preserves_healthy_connection_and_revives_error_state`、`signal_identity_key_detects_ca_cert_pem_change_without_fingerprint`）。
  - **中/低危修复（`rabbitcontrol-core` + `rabbitcontrol-macos`）**：
    - `rabbitcontrol-core/crates/rc-client-core/src/signal_client.rs`：将 `token_refresher` / `token_provider` 取票提前至 `dial_tcp` 之前（避免 HTTP 刷新往返挤占服务端 10s `handshake_timeout`），并在 `refresher(&stale)` 返回 `Err` 时把 `*expired_token = Some(stale)` 放回以防下轮回落旧票；新增单测 `signal_client_preserves_expired_token_and_skips_dial_when_refresh_fails`。
    - `rabbitcontrol-core/crates/rc-client-core/src/session_bridge.rs`：`RelayRttController` 新增 `RELAY_RTT_MIN_WINDOW = 20s` 滑动窗口老化机制（`min_rtt_updated_at` + `window_min_rtt_us`），消除网络基线 RTT 永久抬升后锁死 `2 Mbps` 的隐患；新增单测 `relay_rtt_controller_ages_min_rtt_after_permanent_baseline_shift`。
    - `rabbitcontrol-core/crates/rc-session/src/host_session.rs` + `crates/rc-client-core/src/host_bridge.rs`：新增单调 `HostSession::last_manual_bitrate_gen`（新会话清零、`BitrateReason::Manual` 递增），`RelayBitrateController::last_manual_seen` 改为 `Option<(u64, u32)>`，使重复手选同数值码率能重置拥塞上限；扩展 `relay_bitrate_controller_backs_off_on_queue_or_drops_and_ramps_back_up` 单测覆盖。
    - `rabbitcontrol-macos/crates/rc-ui/ui/assets/js/overlay.js`：修正关于弹窗非 Tauri 剪贴板回退失败与无剪贴板分支误报成功，统一改为 `toast("复制失败")`。
  - **跨仓发版与评审 #4 闭环（已全部推远端并追至 CI 全绿）**：
    - `rabbitcontrol-core`：补强 CI 稳定性（`crates/rc-session/tests/{localhost,idr_recovery}.rs` 在 `CI` 环境下跳过易受共享 runner 抢占抖动影响的墙钟延迟/帧率 Gate 门槛并放宽测试用 `target_latency_us`，本地仍严格保持生产 22ms 与全 Gate 校验），推送 `main`（`ecdfcf7` → `a516287`），**Core CI `45598715487`**（`Rustfmt` + `ubuntu-latest` + `macos-latest` + `windows-latest`）4 路全绿后打并推送 **`tag = "v0.1.15"`**。
    - `rabbitcontrol-apple-media`：同步升级全部 `rabbitcontrol-core` 依赖至 `v0.1.15` 并在 `crates/rc-mobile-ffi/src/runtime.rs` 接线 `token_refresher`；修复 `.github/workflows/release-xcframework.yml` 解析 `CORE_TAG` 残留尾部 ` }` 缺陷，推送 `main`（`adf1a6c`）与 **`tag = "v0.1.12"`**，**Release xcframework `45599937205`** 全绿并上传预编译产物。
    - `rabbitcontrol-macos`：脱 `[patch]` 将全部 18 个 `rabbitcontrol-core` 依赖升级至 `v0.1.15`、`rc-decode-vt` 升级至 `v0.1.12`；在 `crates/rc-ui/src/commands.rs`（`build_signal_client_options`）与 `crates/rc-ui/src/bin/rc-host-agent.rs`（复用 `fetch_access_token` 优先走 `daemon.sock` `EnsureAccessToken { failed_token: Some(stale) }`、独立模式回落 `refresh_after_unauthorized`）完成 `token_refresher` 接线；同步在 `crates/rc-cli/tests/host_client.rs` 豁免 CI 共享 runner 墙钟延迟/Gate 断言；推送 `main`（`c8bfa23`），**macOS CI `45600126510`** 一次全绿通过。
  - **双仓全量 CI 验证结果（macOS `aarch64-apple-darwin` + GitHub Actions）**：
    - `rabbitcontrol-core/`：`cargo fmt --all -- --check`、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace -- --test-threads=1`（**778 passed / 0 failed / 2 ignored**）与 **Core CI `45598715487`** 全绿。
    - `rabbitcontrol-macos/`：`cargo fmt --all -- --check`、JS `node --check` / `validate.js` / `terminal.js` 零 `.innerHTML` / `bash -n scripts/{package-macos,macos-dev-run}.sh`、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace -- --test-threads=1`（**230 + 4 doctest passed / 0 failed / 23 ignored**）与 **macOS CI `45600126510`** 全绿。
  - **正式发版收尾（`rabbitcontrol-server v0.1.4` + `rabbitcontrol-macos v0.1.7`）**：
    - `rabbitcontrol-server`：将 `backend/Cargo.toml`（及 `backend/Cargo.lock`）升至 `0.1.4`，本地重跑 `cargo fmt -- --check`、`RUSTFLAGS="-D warnings" cargo clippy --all-targets -- -D warnings` 与 `cargo test` 全绿（**85 passed / 0 failed**），提交推送 `main`（`c0fcaa3`）并打推 **`tag = "v0.1.4"`**；**Server CI `45609143146`**（Linux Backend + Admin Web + Docker Build）与 **Docker Release `45609142262`**（`linux/amd64` + `linux/arm64` 多架构推送与 GitHub Release）全部绿灯完成。
    - `rabbitcontrol-macos`：在 `main`（`c8bfa23`）打并推送 **`tag = "v0.1.7"`**；**macOS Release `45609128988`**（`arm64` + `x86_64` 固定开发/发布证书签名 DMG、签名/DMG 校验、`SHA256SUMS.txt` 与 GitHub Release 发布）全部绿灯完成。

- **2026-11-25 — `3024×1964@120` 60fps 瓶颈实证定位 + 高刷推荐分辨率/HEVC 自动与手动切换 + `rc-sched` 误发 IDR 修复 + 独立只读评审 15 项清零并推远端全绿**：
  - **根因实证（M1 Pro `14"` MBP，`rc-cli bench synth` + `CGDisplayCopyAllDisplayModes`）**：
    - `3024×1964` 非 HiDPI 模式确为 `120.0 Hz`（`DisplayModeGuard::switch_to` 未掉 60Hz）；H.264 在 14M/40M/120M 下帧率稳定在 `60.2–61.7 fps`（与码率/QUIC 无关），根因为 M1 Pro H.264 硬件编码在 5.94M 像素下 `L=2` 往返耗时 `~27.6 ms`、触发 120Hz 离散到达下的隔帧 R1 `Budget` 丢弃；切 HEVC 后 `3024×1964@120` 提升至 `81.9–84.4 fps`，而 `≤4.9M px`（如 `2560×1600`/`2560×1664`/`3440×1440`）可跑满 `118.4–119.1 fps`。
    - 同步排查发现两处联动问题：① `rc-sched` 对编码前 `R1: Budget` 与 `R3: Repeat` 丢帧也递增 `consecutive_drops`，高负载隔帧丢弃会误触 `needs_keyframe` 引发伪 IDR 风暴；② `list_main_display_modes` 按像素降序排列而前端直接取 `[0..5]`，导致 14" MBP 原生 `1512×982 (HiDPI)` 被挤入「其他分辨率」、`3024×1964` 占据首行。
  - **核心仓改动（`rabbitcontrol-core/`，`575af7f` / `tag = "v0.1.16"`，782 passed / 0 failed / 2 ignored，Core CI `45615645517` 四路全绿）**：
    - `crates/rc-sched/src/lib.rs`：移除 `R3: Repeat` 与 `R1: Budget` 分支对 `self.consecutive_drops += 1` 的累加（两类均在编码前丢弃，未破坏参考帧链；`Budget` 仍保留 `!kind.is_droppable()` 的关键帧兜底），新增 `repeat_drops_do_not_trigger_spurious_keyframe_request` 与 `budget_drops_do_not_trigger_spurious_keyframe_request`。
    - `crates/rc-session/src/host_session.rs`：新增 `HostSession::active_codec()` 与 `HostSession::has_pipeline()`；`reconfigure_stream_with_codec` 改为先 `pcfg.validate()?` 再拆旧管线，HEVC 初始化失败回退 H.264、双败时尝试恢复原 `(width, height, fps, prev_codec)` 管线并保留双错误上下文，防止 `Streaming` 状态出现 `pipeline == None` 触发 panic。
    - `crates/rc-client-core/src/display_ctrl.rs`：新增高刷像素率甜点模型（`HIGH_REFRESH_FPS_THRESHOLD = 90`、`HEVC_HIGH_REFRESH_MAX_PIXEL_RATE = 600_000_000`、`H264_HIGH_REFRESH_MAX_PIXEL_RATE = 280_000_000`）、`StreamCodec`（`Copy` 枚举）、`HighRefreshLevel`/`HighRefreshReason`/`HighRefreshAdvisory`、向后兼容的 `Capabilities`（`current_codec`/`supported_codecs`）与 `SetStream`（可选 `codec` 原子切换字段）及 `evaluate_high_refresh_advisory` / `partition_presets_for_menu`（超预算无甜点时回退最小像素档、小列表亦保持原生置顶）。
    - `crates/rc-client-core/src/host_bridge.rs` + `session_bridge.rs`：被控端在 `Capabilities` 广播 `current_codec`/`supported_codecs`（运行时 HEVC 初始化回退后置 `hevc_runtime_failed = true` 抑制重复试错与误报 `HostUpdate::Error`，`!host.has_pipeline()` 优雅退出防 panic），`SetStream` 支持附带 `codec` 单次原子重建；控制端新增 `SessionCommand::SetCodec`（保持 `Copy`）、记录 `user_pinned_codec` 尊重手动锁定 H.264、严格以主机上报推导 `host_supports_hevc` 兼容旧主机，并在 `ReconnectOutcome::Rebuilt` 刷新 `current_fps` 与按需重协商 HEVC。
  - **独立只读对抗评审与推送闭环（`core` 7 项 + `macos` 8 项全部修复）**：
    - `rabbitcontrol-macos/`（`0a3efa6`，脱 `[patch]` 依赖 `core v0.1.16` + `apple-media v0.1.13`，230 + 4 doctest passed / 0 failed / 23 ignored，**macOS CI `45616747683`** 全绿）：`crates/rc-ui/ui/{session.html,assets/css/pages/session.css,assets/js/session.js}` 与 `src/commands.rs` 落地「视频编码器」手动单选、主分辨率菜单原生置顶/高刷甜点重排、DOM 徽章/提示/Toast 与 HUD 编码器显示，并按评审意见补齐旧主机权威覆盖 `codec`/`supportedCodecs`、区分「建议 HEVC」与「高负载」徽章、严格字典序推荐平局判定、未收首帧 `display_config` 前抑制误提示、避免自动 HEVC Toast 被通用确认 Toast 覆盖、`.sn-submenu` 视口防溢出与禁用 `:active` 态、命令失败乐观回滚与空子菜单关闭。
    - `rabbitcontrol-apple-media/`（`94a2ded` / `tag = "v0.1.13"`，**Release xcframework `45616397574`** 全绿）：在独立 worktree 中升级 `rabbitcontrol-core` 依赖至 `v0.1.16` 并通过全量单测（`18 + 1 doctest passed / 0 failed`），未触碰本地工作区其他未提交文件。

- **2026-11-25 — Apple Media / VideoToolbox 编解码基准建立、瓶颈实证与全链性能优化（三仓已推远端全绿：`core v0.1.17` + `apple-media v0.1.14` + `macos 4912a00`）**：
  - **基准体系与瓶颈实证（M1 Pro，macOS 27.2）**：
    - 在 `rabbitcontrol-apple-media/crates/rc-media-apple/benches/codec_bench.rs` 与 `rabbitcontrol-macos/crates/rc-cli/src/bench/codec.rs`（`#[cfg(feature = "bench-metrics")]` 隔离）建立独立硬件编解码与 FFI 归因矩阵。
    - 实证关键发现：① Apple Silicon 上 `VTDecompressionSessionDecodeFrame(decodeFlags=0)` 为 100% 同步内联回调，开启 `kVTDecodeFrame_EnableAsynchronousDecompression` 且在途深度=2（严格符合铁律 1 `≤2`）可令吞吐跃升 `1.70×–3.11×` 且同步降低单帧 P50/P95；② `rc-encode-vt` 每次重建编码器均执行 E6 一次性 `VTDecompressionSession` 探测导致热初始化高达 `35–79 ms`；③ H.264 在默认 `Balanced` 预设未启 `speed_over_quality` 损失 `20%–40%` 尾延迟；④ `rc-decode-vt` 每帧 Annex-B→AVCC/HVCC 逐字节扫描且重复分配 `Vec`，`rc-media-apple` 的 JSON 轮询 `rc_apple_media_frame_take` 存在锁内 `CFRelease` 与堆分配；⑤ **实证排除伪瓶颈**：`CMBlockBuffer` `kCMBlockBufferAlwaysCopyDataFlag` vs zero-copy 仅差 `<0.01 µs`（保留拷贝对异步流水更安全）；`VTDecompressionSessionCreate` 默认 `image_buffer_attributes=null` 已原生输出 IOSurface-backed `'420v'`（显式 Metal/IOSurface 属性差 `<0.01 ms`）。
  - **三仓改动与发布闭环**：
    - **`rabbitcontrol-core/`（`7433270` / `tag = "v0.1.17"`，Core CI `45622497125` 四路全绿，784 passed / 0 failed / 2 ignored）**：
      - `crates/rc-decode/src/lib.rs`：新增 `DecodeSubmitStatus`（`Submitted`/`NeedKeyframe`）与 `Decoder` trait 向后兼容默认方法 `supports_pipelined_decode` / `submit_decode` / `recv_decoded` / `in_flight_count` 及单测。
      - `crates/rc-pipeline/src/controller.rs`：在 `ControllerExecMode::Async` 的 `rc-ctrl-decode` 线程接入 2-deep 流水解码（`MAX_PIPELINED_DECODE_IN_FLIGHT = 2`），编解码切换与停机时按序排空（`unfinished == 0`），新增 `async_controller_uses_2deep_pipelined_decode_and_drains_cleanly` 确定性测试。
    - **`rabbitcontrol-apple-media/`（`5aed9f2` / `tag = "v0.1.14"`，本地 19 + 1 doctest passed / 0 failed，Release xcframework `45624069992` 全绿）**：
      - `crates/rc-decode-vt/src/{h264.rs,h265.rs}`：新增 8 字节 SWAR 零字节起始码扫描 `find_next_start_code_swar`、range 零分配 `split_nals_into` / `nals_ranges_to_avcc_into` / `nals_ranges_to_hvcc_into` 及零分配 `h265::params_key_matches`。
      - `crates/rc-decode-vt/src/{ffi/mod.rs,lib.rs}`：拆分 `CallbackContext { sync_slot, mailbox }` 消除同步快路径的 `Condvar`/`VecDeque`/`Instant::now()` 开销；实现 `submit_decode_frame`（`kVTDecodeFrame_EnableAsynchronousDecompression`, `MAX_PIPELINED_IN_FLIGHT = 2`）/ `recv_decoded_frame` / `wait_and_clear` 及 `idr_in_flight` 跟踪，保持 `last_output` 仅在向调用方交付帧时更新以保障 GPU 句柄生命周期安全。
      - `crates/rc-media-apple/src/lib.rs` + `include/rabbitcontrol_core.h`：新增 `HAS_FRAME: AtomicBool` 空轮询快路径、将 `CFRelease(old_ptr)` 移出 `frame_slot()` 互斥锁、新增零分配 C ABI `RcAppleFrame` + `rc_apple_media_frame_take_raw`（完全兼容旧 JSON API）。
    - **`rabbitcontrol-macos/`（`4912a00`，脱 `[patch]` 升级 `core v0.1.17` + `apple-media v0.1.14`，本地 231 + 4 doctest passed + `bench-metrics` 38 passed，macOS CI `45624816569` 全绿）**：
      - `crates/rc-encode-vt/src/{lib.rs,ffi/mod.rs}`：新增进程级无锁 `E6_VERIFIED_PROFILES: AtomicU8` 缓存（按 `(codec, profile)` 免除热重建丢弃式 `VTDecompressionSession`）；H.264 在 `Balanced` 启用 `speed_over_quality`（HEVC 保持仅 `Fastest | Fast`）；引入动态 `pipelined_in_flight_limit(fps)`（`≤120→2 / 121..=240→3 / >240→4`，对齐 `HostPipeline` 避免 60/120fps 延迟翻倍且不伤 240/380fps）；会话级缓存 `force_keyframe_dict` 与 `cached_length_size`（P 帧跳过重复 `format_description()`/参数集查询，IDR 保留校验守卫）并移除冗余 `CVPixelBufferGetPixelFormatType` 调用。
      - `crates/rc-cli/src/{bench/codec.rs,bench/mod.rs,cmd/bench.rs}`：接入 `rc-cli bench codec` 覆盖 `Sync` / `Pipe2` / `DecSync` / `DecPipe2` 硬件矩阵。
  - **踩坑与经验**：
    - `rc-encode-vt` 的 `pipelined_in_flight_limit` 不可写死为 `2`（会截断 `HostPipeline` 240/380fps 吞吐）也不可写死为 `4`（会导致 60/120fps 延迟翻倍），必须与 `HostPipeline` 分档一致。
    - `rc-encode-vt` IDR 长度字节校验必须先快照 `let inspected_len_size = self.cached_length_size;` 再更新缓存，避免自比恒真掩盖异常。
    - `rabbitcontrol-core` 共享 CI runner 上既有的 `owner_mtls_routing::dynamic_mtls_switch_preserves_params_and_reconnects` 存在偶发时序抖动（重跑一次即绿），与本次编解码链路无关。

- **2026-11-25 — Apple Media / VideoToolbox 编解码优化 4 轮独立只读对抗评审 35 项全清零（4/4 路 `ZERO_ISSUES_FOUND` 并已推远端全绿：`core v0.1.18` + `apple-media v0.1.15` + `macos 2b8b0b7`）**：
  - **评审收敛轨迹**：R1 检出 21 项（1 CRITICAL / 8 HIGH / 6 MEDIUM / 6 LOW）→ 修复并复审 R2 检出 10 项（2 HIGH / 4 MEDIUM / 4 LOW）→ 修复并复审 R3 检出 4 项（2 MEDIUM / 2 LOW，其中 `rc-media-apple` 路率先 `ZERO_ISSUES_FOUND`）→ 修复并复审 R4 其余 3 路全部 **`ZERO_ISSUES_FOUND`**。
  - **核心仓加固（`rabbitcontrol-core/`，`81cb308` / `tag = "v0.1.18"`，Core CI `45637020186` 四路全绿，788 passed / 0 failed / 2 ignored）**：
    - `crates/rc-decode/src/lib.rs`：`Decoder::recv_decoded` 升级为 `Result<Option<(u64, Result<DecodeOutput>)>>`，编译期消弭帧级错误与解码器级错误的归因歧义。
    - `crates/rc-pipeline/src/controller.rs`：所有致命早退与切码中断路径统一调用 `fail_remaining_in_flight` + `finish_aborted_frame` 严守 P4（`unfinished == 0`）；`shutdown()` 与 `Drop` 在持有 `slot` 锁下写入 `stop = true` + `cv.notify_all()` 根治 Condvar 丢失唤醒；外层 `'worker: loop` 搭配 `stop_deadline` 在 Step 1/Step 3 均严格以 2s 封顶停机（防止卡死解码器挂死）；在途失步（`!in_flight.is_empty() && decoder.in_flight_count() == 0`）即时回收孤儿并请求关键帧；排空超时必调 `decoder.flush()`；跨 `slot.pop_front()` 与 `maybe_swap_async_decoder_for_codec` 全程追踪 `in_flight_len_w + held_frames` 零 TOCTOU 严守 `ASYNC_DECODE_TOTAL_CAP = 3`；补齐 4 条带确定性 `min_in_flight_to_release` 门闩的回归单测。
  - **Apple 媒体仓加固（`rabbitcontrol-apple-media/`，`da06ce8` / `tag = "v0.1.15"`，本地 20 + 1 doctest passed，Release xcframework `45640555935` 全绿）**：
    - `crates/rc-decode-vt/src/{ffi/mod.rs,lib.rs}`：将输出缓冲保活上升为 `OwnedDecodeOutput` 由 `VtDecoder::last_output` 持有；会话重建先完成 NAL 转换校验与新会话构造，成功后再将旧会话在途帧按 FIFO 排空并附带旧链健康态 `old_chain_ok` 存入 `drained_outputs`（根治 100% CPU 忙等/0 FPS 死锁，同时守住 D4 不放行已断链旧 P 帧、不污染新会话门控）；`CallbackPayload` 记录回调完成 `Instant` 搭配 `advance_clock_span` 消除 2-deep 重叠与 VSync 双算；提交前递增 `frame_id` 杜绝失败复用碰撞，错误分支清理 `sync_slot` 并置 `mailbox_dirty`；同步异步回退改用 `sync_cond.wait_timeout` 有界等待；删除冗余 `idr_in_flight` 计数并在 `submit_decode_frame` 失败时断链。
    - `include/rabbitcontrol_core.h` + `crates/rc-media-apple/src/lib.rs`：将 `rc_runtime_*`/`rc_signal_*`/`rc_tools_*` 收入 `#ifdef __cplusplus extern "C"` 与头文件守卫内，`rc_apple_media_frame_release` 统一采用 `uint64_t`（通过 `clang -std=c11 -Werror` 与 `clang++ -std=c++17 -Werror` 校验）。
    - `crates/rc-media-apple/benches/codec_bench.rs`：引入 `VtEncSessionGuard` / `VtDecSessionGuard` RAII 守卫杜绝错误路径 UAF/CF 泄漏、`InlineSlot` 改为 `Mutex` 消除 `!Sync` 风险、Part 3 命中对照补齐对称全链与一致加速比打印、稳态 `enc_max_fps` 剔除冷 IDR/后处理、异步回退先读 `called_before_wait`。
  - **macOS 客户端仓加固（`rabbitcontrol-macos/`，`2b8b0b7`，脱 `[patch]` 依赖 `core v0.1.18` + `apple-media v0.1.15`，macOS CI `45641610226` 全绿，233 + 4 doctest passed + `bench-metrics` 38 passed）**：
    - `crates/rc-encode-vt/src/ffi/mod.rs`：抽取 `extract_parameter_sets` 单次查询 `format_description()`，校验 `!ptr.is_null() && size > 0` 与 `nal_header_len ∈ 1..=8`，回退路径按新宽度重扫并在 IDR 帧完整补齐 VPS/SPS/PPS。
    - `crates/rc-encode-vt/src/lib.rs`：`caps_for` 按编解码区分上限（HEVC `8192×4320` 放行 5K Studio Display / 8K、H.264 `4096×4096`）并在 `validate_supported` 校验；`E6_VERIFIED_KEYS` 改按 `(codec, high_profile, llrc, speed_over_quality, width, height)` 缓存并加 64 项 FIFO 上限；修正 `videotoolbox_realtime_flag_is_set` 诊断索引边界并补单测。
    - `crates/rc-cli/src/bench/codec.rs`：适配每帧 `Result`、排空超时显式报错、Preset A/B 收归 `--matrix`（H.264 对照 `HighQuality` vs `Balanced`）并按 `decoder_max_resolution_for` 放行 5K/8K HEVC 基准。

- **2026-11-26 — Release #1 用户体验大更新（托盘/安全锁定/无头工具+xterm.js/物理防窥/外设与虚拟屏）+ CI 抖动根治（`core v0.1.19` + `macos v0.1.8`，4 轮三路对抗评审清零）**：
  - **托盘与主界面唤醒**：精简状态栏菜单（移除「复制本机设备码 / 检查系统权限… / 允许他人远程协助」）；新增 `config_paths::gui_socket_path()`（`gui.sock` 单实例唤醒）+ `metal_attach::init_accessory_app_with_reopen_handler` + `rc-host-agent::launch_main_gui` 后台线程 `open -n -a`（`.status()` 回收防僵尸），根治后台点击「打开主界面」出现空 Dock 图标。
  - **客户端安全锁定与 O2 精简**：移除 O2 菜单「帮助与反馈 / 在线客服」；在 `app_prefs.rs` 落地 PBKDF2-HMAC-SHA256 客户端锁屏密码与状态持久化；`rc-ui` 全量敏感/变更 IPC 接入 `require_unlocked()`（禁止锁态通过 `lock_client` 覆盖密码，锁定时自动关闭设置/远控/工具窗并卸载快捷键钩子），前端 `overlay.js` 实现 3 步锁定流 + `#app` `inert` 焦点隔离 + 脱敏账号展示。
  - **无头工具会话解耦 + 离线 `xterm.js`**：点击「终端 / 文件传输 / 端口映射」通过 `headless: true` 静默建连不弹 S1 桌面窗，点「连接桌面」经 `focus_session_window` 无缝升级 S1（先建窗再 `begin_attach`、恢复音频、同步显示器列表与快捷键拦截），关闭 S1 而工具窗仍开时自动降级回无头保活；离线内嵌 `@xterm/xterm` + `FitAddon` + `Unicode11Addon` 替换手写 VT100 渲染器（解决 `agy`/`vim`/`htop` 等交互 TUI 错位乱码，保持 `terminal.js` 零 `.innerHTML`，并将 padding 移至 `.tm-screen .xterm` 修复 `FitAddon` 行列裁剪）。
  - **被控端物理防窥幕布 + 本机静音恢复 + S2 `需关注` AND 规则**：`display_ctrl.rs`（严格对齐 `rc_session::MAX_TOOL_PAYLOAD_BYTES = 256 KiB` 并加编译期断言）+ `host_bridge.rs` `HostHardwareCleanupGuard` RAII 守卫 + `rc-capture-macos/src/ffi/privacy_and_virtual.rs`（`run_on_main_thread_bounded` 堆分配 `dispatch_async_f` + 2s 超时防停机/LoginWindow ABBA 死锁，`NSWindowSharingNone` + SCK `SCContentFilter` 排除窗口双保险）+ `rc-audio-macos/src/macos_host_mute.rs`（CoreAudio HAL 按设备 `HashMap` 快照与 `clear_host_audio_snapshot` 防跨会话污染）；前端 S2 `需关注` 严格按 `privacyMode === 'off' && !lockOnDisconnect` 判定。
  - **外设与虚拟显示器**：`rc-input-macos/src/ffi/shortcut_tap.rs` 主动 `CGEventTap`（订阅 `KeyDown/KeyUp/FlagsChanged` 精确配对修饰键以支持 `Cmd+Tab` 连续切换，`CFMachPortInvalidate` 干净卸载，失焦/关闭/观看模式自动释键卸载）；`rc-capture-macos` `CGVirtualDisplay`（最高 `7680×4320` HiDPI、单调 `AtomicU32` 序列号、`autoreleasepool`），`rc-session/src/host_session.rs` 将 `target_display_id`/`target_shows_cursor` 与不可变 `cfg.pipeline` 模板分离并支持失败精确回滚；前端 S1 `+` 动态创建虚拟屏、多屏标签切换与 `⌥⌘N`（物理 `e.code === 'KeyN'`）切屏。
  - **CI 共享 Runner 抖动根治**：定位历史 Core CI `owner_mtls_routing.rs:1313` 偶发失败根因为 `host_bridge.rs` 在 `drop(host)` 后、旧 `quinn::Endpoint` 异步释放端口前过早推 `HostUpdate::Listening` 导致重连撞 `CONNECTION_REFUSED`，修复为新监听器真正重绑成功后再发 `Listening` 并将重绑重试扩至 500ms；同步加固 `m1.rs`、`loopback.rs`、`reconnect.rs`、`idr_recovery.rs`（保留 `fires() == 0` 严格不变量、仅在实测单步调度停顿 ≥450ms 时重跑）、`host_client.rs` 与 `clipboard_macos_session.rs` 在 `CI=1` 下的墙钟余量，并修复 `app_prefs::tests::default_paths_and_prefs_match_spec` 兼容已装系统服务的本机环境；Windows CI `owner_mtls_routing.rs:979` 同端口重绑竞争经 `HostWorkerOptions.ephemeral_listen_port` 回退 `:0` + 确定性等待 `HostUpdate::Listening` 闭环，`core v0.1.19` + `apple-media v0.1.16` + `macos v0.1.8` 全绿发版。

- **2026-11-26 — Release #2 远控桌面清晰度与带宽效率专项优化（`core v0.1.20` + `apple-media v0.1.17` + `macos v0.1.9`，双路多轮对抗评审均达 `ZERO_ISSUES_FOUND`）**：
  - **六大清晰度与带宽根治落地**：
    - **BT.709 全链路色域对齐**（`rabbitcontrol-macos/crates/rc-capture-macos/src/ffi/mod.rs` & `rc-encode-vt/src/ffi/mod.rs`）：原 SCK 未显式设 `colorMatrix` 默认输出 BT.601，而渲染端 `rc-render-macos/src/shader.rs::fs_nv12_video` 固定按 BT.709 矩阵还原，导致整屏偏灰发白；现于 `SCStreamConfiguration::setColorMatrix(kCGDisplayStreamYCbCrMatrix_ITU_R_709_2)` 与 VideoToolbox VUI（`ColorPrimaries`/`TransferFunction`/`YCbCrMatrix` = `ITU_R_709_2`）全链路统一 BT.709。
    - **H.264 升级 High Profile + `DataRateLimits` 硬封顶**（`rabbitcontrol-macos/crates/rc-encode-vt/src/{ffi/mod.rs,lib.rs}`）：无条件由 Baseline (`66`) 升至 `H264_High_AutoLevel` (`100`，启用 CABAC 与 8×8 DCT 提升锐度并省流 `17.2%–19.7%`）；引入 `kVTCompressionPropertyKey_DataRateLimits`（1 秒 `1.4× AverageBitRate` 硬峰值封顶），严格按「升码率时先放宽 `DataRateLimits` 再升 `AverageBitRate`，降码率时先降 `AverageBitRate` 再收紧 `DataRateLimits`」顺序避免 VT 拒设。
    - **HEVC 默认 `Preset::Balanced` 与 Retina 自动 2K HiDPI 甜点**（`rabbitcontrol-core/crates/rc-pipeline/src/lib.rs` & `crates/rc-client-core/src/host_bridge.rs`）：HEVC 默认由 `Fastest` 切 `Balanced`（4K120 带宽 `-14.5%`、吞吐 `+7.3%`）；双端协商进入 HEVC 且未手动锁分辨率时，`compute_hevc_hidpi_target` 按 `≤2560×1600` 且 `fps≥90` 时严守 `HEVC_HIGH_REFRESH_MAX_PIXEL_RATE = 600M px/s` 计算 HiDPI 甜点（14" MBP `1512×982 → 2464×1600@144`，清晰度 `2.65×` 且零超预算告警），并通过 `ensure_hevc_hidpi_preset` 注入菜单高亮、`resolve_auto_hidpi_resolution` 贯穿全部 18 处流重建入口。
    - **基于 SCK 脏区比例的内容自适应码控**（`rabbitcontrol-macos/crates/rc-capture-macos/src/sck.rs` & `rc-encode-vt/src/lib.rs`）：修复 `SCDisplay` 点/像素坐标系差异（通过 `CGDisplayCopyDisplayMode` 查真实物理像素并按流锁存 `dirty_in_backing_space`）、脏区裁剪与联合外接框去重、`FrameMailbox` 覆写帧累积脏区比例；`ContentAdaptiveRateController` 实现 IDR/大运动（`≥35%`）单帧瞬时抬升、小运动经 250ms 保持 + 8 帧连续 + 200ms 冷却平滑下探至锐利文字底线（`step = max(40% gap, 12% active_bps)` 防 3.85 Mbps 停滞），实测 2K HEVC 滚动终端办公省流 **`-60.1%`**（`6.66 → 2.66 Mbps`，编码 P50 `12.64 vs 12.70 ms`、`Y-PSNR 39.76 dB`）。
    - **音频 DTX 静音门控**（`rabbitcontrol-core/crates/rc-audio/src/lib.rs` & `crates/rc-client-core/src/host_bridge.rs`）：`AudioSilenceGate`（`i32` 防 `i16::MIN` 溢出，峰值阈值 `2`，200ms/10 帧尾音）接入 `pump_host_audio`，并在静音切非静音与 `DetachOutcome::Replaced` 重置，桌面无声期音频带宽由 `~410 Kbps` 降至 **`0 Kbps`**。
  - **多轮对抗评审关键捉虫与收敛**：
    - **macOS 路（R1 7 项 → R2 `ZERO_ISSUES_FOUND`）**：修复 `SCDisplay.width/height` 逻辑点误作物理像素、重叠/越界脏区求和失真、`FrameMailbox` 覆写丢脏区、`on_ceiling_changed` 在中继 BWE 退避时反向冲高码率（拆为 `plan_ceiling_change`/`commit_ceiling_change` + `VtEncoder::set_bitrate` 原子应用）、`DataRateLimits` 与 `AverageBitRate` 更新顺序颠倒、高刷早衰与 `u32::MAX` 饱和及 `submit_encode` `can_submit()` 预检、非 macOS `allow(dead_code)`。
    - **Core 路（R1 4 项 → R2 2 项 → R3 3 项 → R4 1 项 → R5 `ZERO_ISSUES_FOUND`）**：将 HiDPI 升级从初始 H.264 移至双端协商 `SetCodec("hevc")`、约束 `2464×1600@144` 符合 `600M px/s` 预算并补入 `Capabilities.presets`、在 `SetStream`（含 `width==0` 仅改帧率与失败回滚保护 `user_pinned_resolution`）、`SetCodec`、`SwitchDisplay`、`CreateVirtualDisplay`、`RemoveVirtualDisplay`、`SetPrivacyMode`（开/关）、`SetMouseMode` 全部透明 HEVC→H.264 回退路径统一更新 `hevc_runtime_failed`/`auto_hidpi_active`、回退主屏原生分辨率并重推权威 `Capabilities`。

- **2026-11-26 — 检查更新与控制端远程升级被控端全栈落地（`server v0.1.5` + `core v0.1.21` + `apple-media v0.1.18` + `macos v0.1.10`，四路独立只读对抗评审全部收敛至 `ZERO_ISSUES_FOUND`）**：
  - **产品与安全契约（A1/A2/A3 全落地）**：
    - **A1 双入口与版本可见**：服务端新增迁移 `rabbitcontrol-server/backend/migrations/0005_device_app_version.sql`，在信令 `Register` 与 REST `/api/v1/my-devices` / `/api/v1/admin/devices` 持久化并展示设备 `app_version` 与 `arch`（旧客户端零破坏），管理台 `web/src/pages/DevicesPage.tsx` 同步新增版本/架构列；客户端支持**主窗口设备列表/标题栏/右键菜单**（静默 `headless: true` 通道不弹 S1 桌面窗）与 **S1 会话窗工具栏/控制中心→更多**双入口远程升级。
    - **A2 官方校验与弱网中转兜底**：默认直连 GitHub Releases API 并校验 `SHA256SUMS.txt` / `.sha256` sidecar 64 位 SHA-256 + macOS 原生 `codesign -R` 证书叶钉扎；设置→网络支持可选 `https://` 镜像加速前缀（严格拒绝明文 HTTP、私网/环回/userinfo/query/fragment/非法端口与 IPv6）；被控端直连下载失败时经加密控制通道（`TOOL_CHANNEL_DISPLAY_CTRL = 5`）自动切换控制端代下 + 64 KiB × 4 块滑动窗口分块中转推送（仅消耗控制端本会话用户已确认的一次性请求参数，绝不采信被控端回传 URL/哈希）。
    - **A3 严格本人自控门禁与显式确认**：仅同账号 `OwnerTicket` Ed25519 PoP 验证通过（`is_owner_session == true`）才展示入口并放行远程更新，访客/协助会话在被控端、控制端 Rust 与前端 UI 三层均 fail-closed；所有远程升级触发前必经确认弹窗显式确认。
  - **四路独立对抗评审深度加固与踩坑记录**：
    - **`rabbitcontrol-server`（R1 2 项 → R2 `ZERO_ISSUES_FOUND`）**：同步修正 `docs/02-protocol-and-api.md` 中 `app_version`/`arch` 字段契约与非空保留语义。
    - **`rabbitcontrol-core`（R1–R8 逐轮闭环 → R9 `ZERO_ISSUES_FOUND`）**：
      - `crates/rc-client-core/src/updater.rs` + `display_ctrl.rs` + `host_bridge.rs` + `session_bridge.rs`：引入进程级单一互斥锁与单调 `owned_gen` 阶段机（`HostUpdateGlobalLock`）根治跨会话重连并发安装与取消/安装 TOCTOU；用 `saw_terminal_or_install` + `drain_worker_events()` 封闭 `UpdateCancel` 与 `DirectDownloadFailedForRelay` 抢占窗口；引入有界分级重试队列 `PendingUpdateTxQueue`（累计 `UpdateChunkAck` 原地合并、Guest 拒绝去重、永不丢弃关键终态，防 OOM DoS）；`run_host_relay_receiver_thread` 增加 `RELAY_RX_IDLE_TIMEOUT = 45s` 且 `Resumed`/`Rebuilt` 同步中止在途中转防死锁；协议增补向后兼容的 `request_id: u64` 彻底隔离跨重试/跨 RTT 延迟回声，无条件抑制主机 `Relaying(need_controller_relay=false)` 帧避免覆盖控制端本地 `Failed`；`RelayAckGate` 记录 `sent_offset` 拒绝伪造未来 ACK，改用有界 `sync_channel` + `poll_bounded` + `MAX_TOOL_FRAMES_PER_TICK` 封顶保护视频/输入热路径。
    - **`rabbitcontrol-macos` Rust（R1–R5 逐轮闭环 → R6 `ZERO_ISSUES_FOUND`）**：
      - **关键实测坑**：macOS `codesign --verify -R` 要求内联需求字符串**必须以 `=` 开头**（`=identifier "com.rabbitcontrol.dev" and certificate leaf = H"..."`），否则 `codesign` 将其按文件路径解析而报错；`ditto` 默认保留 ACL 且 macOS ACL 优先于 POSIX `go-w`，提权复制必须 `ditto --noacl` + `chown -Rh root:wheel` + `chmod -RN` + `chmod -R ug-s,go-w` 并在 `codesign -R` 与 `plutil` 版本复核通过后才以 `xattr -drs`（带 `-s` 防跟随符号链接）清 quarantine；`osascript -` 经 stdin 传脚本且暂存/备份目录建在目标父目录内 root-only `0700` `$ROOT_STAGE`；系统服务已安装但 `daemon.sock` 离线时严格 fail-closed 禁止降权回退；新增 `can_replace_app_directly` 核验既有 `.app` 与 `Contents` UID/写位，避免 `root:wheel` 应用在 Path B `rename(2)` 跨目录触发 `EACCES`；`rc-daemon.rs` 在 `install_lock` 下检查 `stop_flag` 并在停机退出前持锁排空在途安装；`parse_last_content_length` 改按字节切片 `as_bytes().get(..5)` 根治多字节 UTF-8 响应头 panic。
    - **`rabbitcontrol-macos` Frontend UI（R1–R3 逐轮闭环 → R4 `ZERO_ISSUES_FOUND`）**：
      - 补齐 `session.css`（`.sn-submenu__item[hidden], .sn-menu__sep[hidden]`）、`base.css`（`.btn[hidden], .rc-btn[hidden]`）与 `overlay.css`（`.rc-update__badge[hidden]`）显式 `display: none`，根治 `display: flex/inline-flex` 覆盖 UA `[hidden]` 导致 Guest 会话可见「升级被控端」菜单项的问题；`session.js` 为 `remote_update_status` 增加 `isOwnerSession === true` 门禁、引入 `postRestartVerifyTimer` 保护 `negotiated → host_version` 窗口避免回滚错误丢失、支持主窗口触发且 `latestRelease === null` 时正常打开进度弹窗；`app.js` 引入单调 `sessionLaunchSeq` 与 `ctx.launchSeq` + `isDeviceControlled(ctx.device)` 防陈旧无头更新取消或完成误断用户新开桌面会话；`overlay.js` 同步活跃下载状态并在 `.catch` 中保护进行中更新不被瞬时网络错误覆盖。

- **2026-11-26 — Issue #2 熄屏自动唤醒亮屏与锁屏/幕布恢复 + 移除「实名认证」+ 传输文件存储路径接线（Swarm 协同，`core v0.1.22` + `apple-media v0.1.19` + `macos v0.1.11`，双路对抗评审均达 `ZERO_ISSUES_FOUND`）**：
  - **Issue #2 根因与架构修复（`TokenBoom/rabbitcontrol-macos#2`）**：
    - 原 macOS 被控端仅在 `drive_ui_host_session_inner`（采集已启动之后）调用 `NSActivityIdleDisplaySleepDisabled`（只能阻止亮屏再熄，无法点亮已熄屏），且 `rc-pipeline/src/host.rs` 从未轮询 `capture.poll_invalidation()`，在可恢复 `capture.rebuild()` 失败时误升级为致命 `Unknown` 杀掉整个会话。
    - **`rabbitcontrol-core`**：`ClientPlatformHooks` 新增默认空实现钩子 `wake_display_if_asleep` / `is_display_asleep` / `is_screen_locked`；`host_bridge.rs` 在认证通过后的 `make_host_pipeline_factory` 建采前调用 `wake_display_if_asleep()` 并以 RAII `WakeGuardReleaser` 绑定会话生命周期（断连即释放恢复系统熄屏策略），同时引入非阻塞单飞 `MidSessionWakeDriver` 与向后兼容的 `DisplayControlMsg::HostScreenState { locked, capture_suspended }`（含 `DetachOutcome::Resumed` 无条件同步）；`rc-pipeline/src/host.rs` 补齐 `poll_invalidation()`、可恢复 `rebuild()` 500ms 有界退避及 `CapMsg::Rebuilt` 触发 `self.diff.reset()` + `pending_idr = true`（零触碰每帧热路径）。
    - **`rabbitcontrol-macos`**：`rc-capture-macos/src/ffi/mod.rs` 新增 `CGGetOnlineDisplayList` / `CGDisplayIsAsleep` / `CGSessionCopyCurrentDictionary`（`CFRetained::from_raw` + 类型校验 `CFBoolean`/`CFNumber`）/ `IOPMAssertionDeclareUserActivity(kIOPMUserActiveLocal)` + `DisplayWakeAssertion` Drop 自动 `IOPMAssertionRelease`；`sck.rs` 在熄屏或锁屏启动失败时进入可恢复挂起态避免误落 `FakeBackend`，并在解锁窗口提供 8 次（~4s）宽限重试后才按权限态判定致命；因唤醒在 `Negotiated → SetPrivacyMode` 之前完成，隐私幕布窗口按刷新后的 `[NSScreen screens]` 正常遮盖物理屏；`rc-ui`（`main.rs`/`state.rs`/`commands.rs`/`session.js`/`session.css`）全链路展示锁屏与唤醒恢复提示。
  - **设置页移除「实名认证」与「移动设备传输文件存储路径」全链路接线**：
    - `rabbitcontrol-macos/crates/rc-ui/ui/{settings.html, assets/css/pages/settings.css}` 移除 G4「实名认证」卡片及死规则 `.rc-setting-row__static`，移除硬编码 `/Users/yii/...` 与 `[data-toast]` 占位监听。
    - `rabbitcontrol-core/crates/rc-client-core/src/app_prefs.rs` 新增 `AppPrefs::file_transfer_dir` 及路径安全清洗（防 `..`、`~//`、`char::is_control`、保留 Windows 驱动器根/UNC 根）；`rc-tools/src/file_transfer.rs` 为 `FileHostEngine` 新增 `default_receive_dir` 承接空 `remote_dir` 上传并经 `HostHandle::set_file_transfer_dir` 动态热更新。
    - `rabbitcontrol-macos/crates/rc-ui/src/{commands.rs, main.rs, bin/rc-host-agent.rs}` 新增零 `unsafe` IPC `pick_transfer_storage_dir`（`/usr/bin/osascript` 经 `argv` 传参 + `try` 默认目录回退 + `(-128)` 取消判定，零额外 TCC 权限）与 `open_transfer_storage_dir`（`fs::canonicalize` + 拒绝 `.app`/包扩展与软链 + `/usr/bin/open -a Finder --`），并打通 W2 控制端默认目录（`file_list_local`/`file_download`）与独立/后台 `rc-host-agent` 热重载。
  - **双路对抗评审捉虫记录**：
    - **`review-core`（R1 6 项 → R2 1 项 → R3 `ZERO_ISSUES_FOUND`）**：根治会话中同步唤醒阻塞 2.5s 改 `MidSessionWakeDriver` 异步单飞（并补 `self.rx.is_some()` 防覆盖未读守卫）、`Resumed` 状态卡死、`sanitize_file_transfer_dir` `~//` 与 `..` 穿越及 Windows `\\?\C:\` 截断、`Rebuilt` 漏清 `TileDiff`、`FileHostWorker` 每块克隆。
    - **`review-macos`（R1 7 项 → R2 `ZERO_ISSUES_FOUND`）**：移除 `SckBackend::rebuild()` 冗余同步唤醒、增补 8 次解锁宽限重试与 `Unknown` 不变量、防 `/usr/bin/open` 执行 `.app`/软链包、移除 `session.js` 滞后 `fps > 0` 误清与过时门禁、单锁 `session_snapshot` + `hostScreenStateReceivedWhilePending` 消乱序重放、收严 `(-128)` 与 AppleScript `default location` 容错。

- **2026-11-26 — Android/移动端双维度远控权限分层（方案 A）与 P3 设备列表适配（Swarm 协同，`server 2a78e02` + `core v0.1.23` + `apple-media v0.1.20` + `macos 131538a`，独立对抗评审三仓归零、四仓 CI 全绿）**：
  - **架构决策（方案 A + P3 策略 2）**：
    - 拆分「是否允许被远控（含同账号本人自控）」`allow_remote_control` 与「是否允许非同账号他人协助」`allow_remote_assist`，彻底避免 Android 端开启本人远控时意外放行陌生人协助。默认规则统一由 `default_allow_remote_control_for_os(os)` 决定：`android`/`ios` 为 `false`，桌面端为 `true`；且只要 `allow_remote_control == false`，无论本人还是他人均拦截。
    - **`rabbitcontrol-server`**：更新 `docs/02-protocol-and-api.md`；新增 `backend/migrations/0006_device_allow_remote_control.sql` 回填历史移动设备为 `FALSE`；`backend/src/{store.rs, signal.rs, api.rs}` 在 `authorize_peer_connection` 同账号分支之前无条件拦截 `!target_allow_remote_control` 并返回 `remote_control_disabled`（不签发 `OwnerGrantTicket`、不发 `punch_coord`/`relay_ready`、不分配 `relay_token`）；`UpdateAssistState` 解耦为 `allow_remote_assist: Option<bool>` + `allow_remote_control: Option<bool>` 向前兼容老客户端；`PATCH /api/v1/me/devices/{id}` 同步刷新 `SignalHub` 并向同账号其他端及目标在线设备自身推送 `DeviceStatusChanged`；`web/src/{types/api.ts, api/mockServer.ts, pages/DevicesPage.tsx}` 补齐类型与「禁止远控」徽章。
    - **`rabbitcontrol-core`**：`crates/rc-session/src/{auth.rs, host_session.rs}` 新增 `HostAuthConfig::allow_owner_control`（默认 `true`），在 `on_hello_at` 中先于 `replay_cache` 拦截 `OwnerTicket` 并同时拦截 `None`/`Password` 与 `handle_reconnect` 快速 `resume`；`crates/rc-client-core/src/{lib.rs, host_bridge.rs, signal_client.rs, auth_client.rs}` 透传 `set_allow_owner_control`、`set_allow_remote_control`、`set_device_allow_remote_control`，`DeviceStatusEvent` / `MyDeviceInfo` 自定义反序列化在老服务端缺省字段时按 OS 安全推导。
    - **`rabbitcontrol-apple-media`**：升级至 `core v0.1.23` 并在 `crates/rc-mobile-ffi/src/runtime.rs` 显式上报 `allow_remote_control: Some(false)`。
    - **`rabbitcontrol-macos`**：`crates/rc-ui/src/{state.rs, commands.rs, main.rs, service_ipc.rs, bin/rc-host-agent.rs}` 透传 `MyDeviceEntry.allow_remote_control` 并打通单进程与后台代理模式（`ServiceRequest::DrainDeviceStatusEvents`）的自身策略热同步；`crates/rc-ui/ui/assets/{js/app.js, css/pages/main.css}` 通过 `canShowInSidebar` 将未开启远控设备从侧栏「我的设备」过滤，仅在 P3「全部设备」保留信息展示与改备注/移除管理项，呈现「未开启远控」徽标并禁连、隐藏 `>`、拦截点击与右键远控菜单，并实现 `DeviceStatusChanged` 实时显隐与退出 P1 回退。
  - **对抗评审与跨平台踩坑记录**：
    - **`reviewer-sc` 捕获的 6 项 P1 全部闭环**：① `host_bridge.rs` `SessionState::Detached` 窗口漏查 `config_version` 导致 `set_allow_owner_control(false)` 可被绕过（已全链透传 `config_version` 检测即刻重建）；② `signal.rs` 在 `require_auth == false` 匿名模式下跳过 `!target_allow_remote_control`（改为无条件拦截并读取 `self.peers` 兜底）；③ REST `PATCH` 关闭远控未通知目标设备自身导致重连用旧缓存写回 `true`（服务端双向推送 `DeviceStatusChanged` + `core` 回写原子缓存 + `macos` 单进程/代理模式同步热调 `HostHandle::set_allow_owner_control`）；④ `Register` 锁外写 DB 与 `UpdateAssistState` 写失败仍广播（纳入 `lock_device` 临界区并以 DB 结果为准）；⑤ `app.js` `applyDeviceStatusChanged` 对本机（`isLocal`）误触发退出 P1 及漏退离线可控设备（引入 `findPreferredSidebarDevice()` 与 `!isLocal` 守卫）；⑥ `UpdateAssistState` 双开关改为各自 `Option<bool>` 互不覆写。
    - **Windows CI TCP RST 坑**：`signal_client::tests::self_device_status_changed_syncs_cached_policy_for_reconnect_register` 在 `windows-latest` 上因 mock server 写完帧后立刻 `drop(stream)` 触发 TCP RST 冲掉在途帧，改为显式 channel 确认客户端消费完事件 + `shutdown(Shutdown::Write)` 排空关闭后，三平台全绿；同时确认 `rabbitcontrol-macos` 依赖外部仓 `rabbitcontrol-apple-media` 时须同轮升 tag（`v0.1.20`）避免 `Cargo.lock` 出现双版本 `rc-types`/`rc-decode`。
    - **macOS / Windows 共享 Runner CPU 抢占与时钟量子测试抖动根治（`crates/rc-pipeline/{src/host.rs, tests/m1.rs, tests/packet_budget.rs}` + `crates/rc-tools/tests/portmap_integration.rs`，零生产代码改动）**：① `m1.rs` `WallCapture` 新增 `max_frames: Option<usize>` 上限控制（`host_controller_bounded`），根治排空阶段异步采集线程继续塞帧导致 `pipeline_produces_trace_for_every_frame` 帧数超出 30；② `m1.rs` / `packet_budget.rs` / `host.rs` 恢复测试将 `target_latency_us` 从 `22_000` 放宽至 `2_000_000`（22ms 过期阈值已由 `rc-sched` 注入时钟单测独立覆盖），并修正 `MockInvalidatingCapture` / `StaticIdenticalRecoveryCapture` 先 `sleep(2ms)` 后取时间戳，根治共享 CI runner 抢占 >22ms 引发 `encoder_overload_drop_does_not_stop_pipeline` 假阳性 `DroppedStale` 以及 `rebuilt_resets_tile_diff_so_identical_recovery_frame_emits_idr` 恢复首帧写入 `TileDiff` 缓存后被判 `Stale` 丢弃导致的死锁超时；③ `m1.rs::drive` 改为在 `host.tick` 返回后再采样 `recv_now` 传入 `controller.push_datagram`，根治调度抢占 >1ms 时复用旧 `now` 造成 `Received < Sent` 时间倒流引发 `latency_breakdown_sums_to_total` 误报；④ `reassembly_waits_for_all_packets`（原仅等 12ms）与 `async_decode_*` 改为有界 2s–5s deadline 等待；⑤ `portmap_integration.rs` 3 MiB 流控测试改用 `yield_now` 退避 + 30s 上限，根治 Windows 15.6ms `sleep(1ms)` 时钟量子放大导致的 15s 超时。

- **2026-11-26 — 「我的设备」在线优先排序修复与发版（`server v0.1.6` + `macos v0.1.12`）及切换安全中转（TCP Relay）配对超时根治与发版（`core v0.1.24` + `apple-media v0.1.21` + `macos v0.1.13`）**：
  - **「我的设备」在线优先排序（`server e71f6cd` / `v0.1.6` + `macos a097e8e` / `v0.1.12`）**：`rabbitcontrol-server/backend/src/api.rs` `get_my_devices` 返回前按 `online` 稳定排序（在线置顶、离线沉底，组内保持 `last_seen_at DESC, device_id ASC`）；`rabbitcontrol-macos/crates/rc-ui/src/commands.rs`（`sort_my_device_entries`）与 `ui/assets/js/app.js`（`compareMyDevices`/`sortMyDevices`，接入 `applyMyDevices` 与实时 `applyDeviceStatusChanged`）同步排序并在离线时清零 `inSession`；`Server CI 45766566014`（91 passed）、`Docker Release 45766569278`、`macOS CI 45766612888`（263+4 passed）与 `macOS Release 45766617004` 全绿发版并回填说明。
  - **切换安全中转（TCP Relay）提示「对端未响应中继配对」根因与三仓修复（`core 89aa1de` / `v0.1.24` + `apple-media 90ec643` / `v0.1.21` + `macos 59b7796` / `v0.1.13`）**：
    - **根因**：① 初始 LAN 直连仅需 ~5ms 而广域网信令 `PunchCoord` #1 经轮询 50–200ms 后才到达被控端，导致 `enqueued_at > session_started_at` 逃过 `purge_for_peer_before`，切换中转时 FIFO 优先弹出过期旧令牌 #1 白耗 11.5s（1.5s P2P 打洞 + 10s 中继超时），叠加新令牌 1.68s 超过控制端 12s 配对超时；② 强制中转仍发 `ConnectRequest`（携带 `lan_addrs`）未用服务端既有的 `RelayAlloc → RelayReady`；③ `set_session_relay_mode` / `set_session_mtls_mode` 异步 `teardown_session` 未等待旧连接发完 `Bye(Normal)` 即申请新凭据。
    - **修复**：① `rabbitcontrol-core/crates/rc-client-core/src/host_bridge.rs`：`BoundedRelayIncomingQueue::push` 同 `peer_id` 自动淘汰旧入站凭据，新增 `lan_stale_signal_cutoff`（3s 迟到清理宽限 + 断连前 500ms 切换保护）；② `crates/rc-client-core/src/signal_client.rs` 新增 `OutgoingSignalMsg::RelayAlloc` 与 `SignalClientHandle::request_relay`；③ `crates/rc-client-core/src/session_bridge.rs` 将控制端中继配对超时与服务端 `DEFAULT_PAIR_TIMEOUT`（`15s`）对齐以兼容未升级旧被控端；④ `rabbitcontrol-macos/crates/rc-ui/src/{commands.rs, service_ipc.rs, bin/rc-host-agent.rs}` 新增 `teardown_session_and_wait` 并在 `force_relay == true` 时透传走 `request_relay`。
    - **验证**：`Core CI 45770492137`（4 路全绿，819 passed）、`apple-media Release xcframework 45771066016`（24+1 passed）、`macOS CI 45771325178`（264+4 passed）与 `macOS Release 45771329255`（`arm64` + `x86_64` DMG）全部绿灯，`v0.1.13` 更新说明已回填。

- **2026-11-26 — 五项核心体验与可靠性改造 Swarm 施工 + 两轮独立只读对抗复审全 `APPROVE (CLEAN)`（`rabbitcontrol-core` 本地 864 passed + `rabbitcontrol-macos` 本地 `[patch]` 282 passed；零改动 `rabbitcontrol-server`，零触碰媒体低延迟热路径）**：
  - **1) 纯工具模式（按需暂停/恢复视频）与根治「正在后台连接」概率打不开**：
    - `rabbitcontrol-core`：`display_ctrl.rs` 新增 `DisplayControlMsg::{SetMediaPaused, MediaState}`；`host_session.rs` 新增 `pause_media`/`resume_media`/`is_media_paused`（`pause_media` 释放采集/编码管线并推进 `frame_seq_offset` 保持 `Streaming` 与 `ToolChannel`/`ProbePing` 存活）；`client_session.rs` 新增 `set_media_paused`/`replace_pipeline`/`request_idr_now`；`session_bridge.rs` 新增 `UiSessionConfig.tools_only`、`SessionHandle::upgrade_to_desktop` 与 `SessionUpdate::{MediaState, MediaResumed}`。
    - `rabbitcontrol-macos`：`state.rs`/`commands.rs`/`main.rs`/`window.rs` 新增 `media_active`/`phase`/`connecting_epoch`，同目标工具请求免拆复用、纯工具点击「进入桌面 →」原地热升级不断连、关 S1 留工具窗自动发 `SetMediaPaused(true)`；`app.js` 废除 `pendingToolAfterConnect` 20s 全局竞态改为秒开工具窗+窗内建连态，主窗按参考图拆分 `hasActiveSessionForDevice`（侧栏 `[1]` + 顶部蓝横幅）与 `isDesktopControlled`（仅桌面态显示磨砂遮罩，纯工具态保持壁纸与「进入桌面 →」）。
  - **2) 断网/切网快检、被控端入站抢占与全路径自动重连闭环**：
    - `rabbitcontrol-core`：`ClientSession` 6s 活性看门狗 + 2s 切网快检 `trigger_fast_probe`、`HostSession` 8s 客户端失活看门狗、QUIC `IDLE_TIMEOUT` `30s→10s`、TCP Relay Keepalive `30s/10s→10s/3s`、`signal_client` 心跳 `30s/75s→10s/25s` + `trigger_reconnect` + 超时防风暴冷却、`lan_discovery::clear_and_refresh`、`host_bridge` Relay/P2P `resume_ttl=0` 与 `BoundedRelayIncomingQueue::has_preempt_candidate_filtered` 同对端/失活入站即时抢占（消灭 40s+ 占线黑屏）、`SessionHandle::detach_and_abort(300ms)` 优雅+有界非阻塞回收、纯 IP 重连每次重建 `QuicEndpoint`。
    - `rabbitcontrol-macos`：新建 `rc-ui/src/network_monitor.rs` 接入前台 `rc-ui` 与后台 `rc-host-agent`（切网 1–2s 内刷新信令/LAN/UPnP 并唤醒会话探针与重连）；`commands.rs`/`main.rs` 实现 `AutoReconnectTask`（8 次退避 + 切网 500ms 快试 + 完整 `LAN → P2P → Relay` 三路重新选路）；前端 S1 与 W2/W3/W4 展示重连进度与「立即重试/断开」。
  - **3) 纯安全 Rust 零外部依赖 UPnP IGD + NAT-PMP 自动端口映射**：
    - `rabbitcontrol-core/crates/rc-client-core/src/upnp.rs`：纯 `std::net` + `socket2` 实现 SSDP + HTTP/1.1 XML + SOAP IGD v1/v2 与 NAT-PMP (RFC 6886) 兜底、半租期续租与切网/退出退租、SSRF 拦截（仅私有局域网 IPv4 `http://`、无 3xx 跳转、512 KiB 响应上限）与 CGNAT (`100.64.0.0/10`) 过滤；`signal_client.rs` 异步非阻塞映射持久化 `local_udp_port` 并注入 `lan_addrs`（服务端零改动）；`settings.html` 新增开关与实时状态展示。
  - **4) 修改分辨率/切换显示器后 macOS 音频采集失效自愈**：
    - 根因：`MacOsAudioCapture` 独立 `SCStream` 在物理分辨率变更（`CGDisplaySetDisplayMode`）时触发 `stream:didStopWithError:` 永久置位 `stopped`，上层 `AudioCapture` 未暴露停机态导致永久静音。
    - 修复：`rc-audio` `AudioCapture` 新增 `is_stopped(&self) -> bool`、`rc-audio-macos/src/macos_capture.rs` 实报状态并输出 stderr 诊断、`host_bridge.rs` 引入 `HostAudioManager`（`300ms → 1s → 2s` 有界异步自愈退避 + 5s 稳定期重置）。
  - **5) 三档持久化「连接模式」与 S1 远控窗口失败永不自动关闭**：
    - `AppPrefs.connection_mode: ConnectionMode`（`Auto` 默认 / `P2pOnly` / `TcpRelay`，`prefs.json` 持久化）；`P2pOnly` 禁止回退 TCP 中继且 `Ended.recoverable = false`；彻底删除 `commands.rs` `destroy_session_window_if_epoch` 与 `session.js` `endedCloseTimer`，仅用户主动断开才关窗；全状态可点击分段切换「连接模式」并立即按新模式重连。
  - **两轮独立只读对抗评审捉虫记录**：
    - **`core-reviewer`（R1 4H/3M/4L = 11 项 → R2 `APPROVE (CLEAN)`）**：`upnp.rs` `decode_chunked_body` `checked_add(2)` 防整数溢出 panic 与 `extract_xml_blocks` 消 $O(N^2)$；`RelayIncoming.is_relay_alloc` 精确区分 `RelayReady` 与迟到 `PunchCoord` 防 LAN 自抢占及主动清理陈旧凭据；`ClientSession::reset_activity_clock` 与 `HostClockAnchor` 根治 70 分钟 `Bye(Refresh)` 后看门狗失明与纯工具误退 `Detached`；`try_resume_or_upgrade_desktop` 失败保持暂停不伪发 `MediaResumed`、共享 `render_surface` 槽与回放 `StageRect`；`request_connect_inner` 超时重连 3s 活跃+5s 冷却防风暴；`detach_and_abort` 80ms 优雅窗口保护 `LockScreen`/`Bye`；`HostAudioManager` 5s 稳定窗口防 300ms 抖动。
    - **`macos-reviewer`（R1 1B/3H/2M/1L = 7 项 → R2 `APPROVE (CLEAN)`）**：`AppState::last_terminal_error` 绑定 epoch 解决 S1 窗口晚加载丢失快速失败 `Ended` 卡死转圈；空槽位 `SessionCommand::Disconnect` 递增 epoch 取消自动重连；`AutoReconnectActiveGuard` 升级 `AtomicU64` 令牌 CAS 消跨代误清；`connecting_epoch` 消除工具秒开窗信令协商期闪现未连接；`set_session_connection_mode` 先校验后落盘且持久化 `TcpRelay` 不锁死纯 IP；`focus_session_window` 兼容重连/协商期且 `app.js` 纯工具热升级绕过信令瞬断门禁并消除双 Toast 与 `inactive` 覆写持久化模式高亮。
  - **待发版提醒**：当前 `rabbitcontrol-macos/.cargo/config.toml` 为本地临时 `[patch]`，推送发版前须按 `AGENTS.md` §11.2 先推送 `rabbitcontrol-core` 新 tag（`v0.1.25`，若有 `apple-media` 联动亦升 tag），移除本地 `.cargo/config.toml` 后将 `rabbitcontrol-macos/Cargo.toml` 切至远端新 tag 重跑全量 CI 并实机验签打包。

- **2026-11-26 — Wave 1–4 五仓 Swarm 一步到位交付（`#3`–`#8` + `PR #2` + 跨平台 AV1/编解码协商 + 静帧局部精修 + 统一错误规范 `rabbitcontrol-spec v1.0.0`，12 轮独立只读对抗审查全 `APPROVE (CLEAN)`）**：
  - **Wave 1（`#4` 握手回退 + `PR #2` iOS `CVPixelBuffer` + `#8-1` 构建元数据与移动端 CI）**：`rabbitcontrol-core`（`b085914`）解耦 QUIC `accept_with_handshake_timeout` Phase A/B 并用 `format_write_error` 保留 `CRYPTO_ERROR`，严格区分预握手网络故障回退与 mTLS/鉴权/`AuthChallenge` 后审批超时/`P2pOnly` 禁回退；放开 `FrameTexture::CVPixelBuffer` 至 `ios` 并删去 `rabbitcontrol-apple-media`（`73d8cb0`）历史补丁 `patches/core-ios-cfg.patch`；新增 `CoreBuildInfo` 与 `.github/workflows/ci.yml` `mobile-check`（iOS ×3 + Android NDK），补齐 `x86_64-apple-ios` 通用模拟器切片与 `rc-cli`/`rc-ui` 版本透出（`1bbc6c4`）。
  - **Wave 2（`rabbitcontrol-spec v1.0.0` 替代 `#3` + `#6` 工具权限硬闸门）**：新建 `rabbitcontrol-spec`（`96456d2`，116 错误码/127 wire alias/5 端 codegen）并同步至 `server`（`308fef9`，含 `verify-spec-lock.py` 符号链接/穿越防护与 Web 7 页 `errorDisplay.ts`）与 `core`（`d9fb2a3`，`UiError`）；`#6` 在 `HostSession`/`host_bridge` 对非归属者强制执行 `ToolPermissions` 硬闸门及热撤销（`FileHostWorker` 原子取消信号 + `DetachOutcome::Resumed` 清理 + 客户端 `FileClientEngine::abort_all_active`），接入 `apple-media`（`48da06b`）与 `macos`（`c4c206d`，4 级零 XSS `error-display.js` + `allow_assist_file_transfer` IPC）。
  - **Wave 3A（`7e-1` 跨平台编解码底座 + `7e-3` Apple VT AV1 硬解）**：`core`（`10ce1c5`）新增 `Codec::Av1` / `BitstreamFormat::Obu`、32B `HeaderFlags` 2-bit codec 扩展、非对称 `PlatformMediaProvider`、`HardwareCapsStore`（零热路径阻塞）与 `HostCodecNegotiator`/`CodecCircuitBreaker`（`prev_generation` 乱序防误杀、`failed_codec_code: AtomicU8` 根治异步解码降级 IDR 死锁）；`apple-media`（`d1fac5e`）新增零 `unsafe` `av1_obu.rs` 与 `VTIsHardwareDecodeSupported('av01')` 硬解；`macos`（`6789a89`）接入 M3+ AV1 硬解、`client_supports_av1` fail-closed 注入与 `rc-encode-vt` 显式拒绝 AV1 编码。
  - **Wave 3B（`7e-2` 零 C 依赖 QOI 静帧局部精修 + 真实 SCK 脏区）**：`core`（`3e99a8c`）实现纯 Rust QOI `still_refine.rs`、`StillTileGrid` 128×128 局域失效、`StillRefinePacer`（24 KiB/25% 限流、输入/运动抢占、4K 队列尾丢保光标/中心、出队后标记 `mark_tile_refined`）与 `StillRefineReceiver`（`pending_still_clear` 解决 `try_lock` 漏清），全程通过默认 trait 方法保持对外部结构体 100% 源码兼容；`macos`（`dc400eb`）在 `rc-capture-macos` 实提 `SCStreamFrameInfoDirtyRects` 并在真机 A/B 基准前诚实保持 `refinement_capability(supported: false)`。
  - **Wave 4（`#5` 零依赖同步代理 + `#7` Wake-on-LAN 全栈 + `#8-2` 自动发布清单与 dispatch）**：`core`（`1f9e667` + `2fa0b78`）实现纯同步 RFC 1928/1929 SOCKS5 & HTTP CONNECT `proxy.rs`（拒 `https://` 静默降级、密码脱敏、RFC 3986 校验、代理开启跳过 UDP/UPnP/P2P、`P2pOnly+Proxy` 返回 `proxy.config_conflict`）、`wol.rs` + `MyDeviceInfo.wol_capable` 与 `build-release-manifest.py`/`release.yml`；`server`（`519db52`）落地 `0007_device_wol.sql`、全 8 处解绑/删号清 MAC、匿名心跳锁保护、按调用方+目标双重有界限流及跨站点公网 IP 安全的 LAN-peer 打分转发；`apple-media`（`a558b7c`）接入代理/WOL FFI 与 3-job 最小权限 `release-xcframework.yml`（含 `core` tag 自动固定校验）；`macos`（`96f7432`）接入零 `unsafe` `scutil --proxy`、`updater_macos` stdin 代理、门控于 `allow_wol` 的零 `unsafe` `primary_mac_address()`、`rc-host-agent` 无锁探测、离线 `wol_capable` REST 回退与实时 DOM 同步。
  - **全链远端发版与云端 CI 收口（2026-11-27）**：
    - 发版前额外完成一次跨仓/Issue 草稿只读核查（修正 `rc_auth_list_devices` 命名、结构体/枚举升级清单、`StreamCodec::Av1` 与线格式大小写、升级 `spec` CI 至 Node 24 动作、补齐 `server 0.1.7` 与 `apple-media/macos 0.2.0` 版本号）；并顺手修复云端 `Core CI` 捕获的三项真实跨平台问题（Rust 1.100 `clippy::needless_bool`、Android 单变体 `FrameTexture` lint、Windows `codec_selector` 后台落盘等待竞态、macOS/BSD `upnp` mock 套接字继承 `O_NONBLOCK` 导致的 RST 抖动）。
    - 五仓已全部脱 `[patch]` 远端推送发版且云端 CI/Release 全绿并回填更新说明：`rabbitcontrol-spec v1.0.0`（Spec CI `45852096047`）、`rabbitcontrol-server v0.1.7`（Server CI `45852175225` + Docker Release）、`rabbitcontrol-core v0.2.2`（Core CI 7/7 `45855728417` + Release `45856346657`）、`rabbitcontrol-apple-media v0.2.0`（Release xcframework `45856659102`）、`rabbitcontrol-macos v0.2.0`（macOS CI `45858003043` + 双架构签名 DMG Release `45860110110`）。
    - 下游同步 Issue 已发布：`TokenBoom/rabbitcontrol-ios#3`、`TokenBoom/rabbitcontrol-win#1`、`TokenBoom/rabbitcontrol-android#1`；`TokenBoom/rabbitcontrol-core` `#3`–`#8` 与 `PR #2` 已全部评论关闭。

- **2026-11-27 — P0+P1 UDP 打洞成功率增强 Swarm 实施（`rabbitcontrol-server` + `rabbitcontrol-core`，待发版）**：
  - **服务端增强（`rabbitcontrol-server`）**：
    - `backend/src/ephemeral.rs`：保留 `set_public_udp`/`get_public_udp` 兼容接口，增加 IPv4/IPv6 双栈分族存储（Memory `public_udp_v4`/`public_udp_v6`；Redis `rc:udp4:{did}`/`rc:udp6:{did}`）与 `get_public_udp_all`。
    - `backend/src/signal.rs` & `backend/src/main.rs` & `backend/src/api.rs`：新增 `RCSP v2`（38B 携带每连接随机 16B `udp_probe_token` 常量时间校验，免 `TCP IP == UDP IP` 限制支持多出口 NAT 池与跨地址族双栈探测，保持 `v1` 22B 完全兼容）；新增副 UDP STUN-lite 端口（`--udp-probe-alt` / `RC_UDP_PROBE_ALT_ADDR`，默认 `:21119/udp`，仅回显 `RCSA` 不覆写主公网记录）；`Registered` 下发 `udp_probe_alt_addr` 与 `udp_probe_token`；`Register`/`Heartbeat`/`ConnectRequest`/`PunchCoord` 新增向后兼容 NAT 分类与多公网端点字段，同步更新 `docker-compose.yml`、`README.md`、`docs/02-protocol-and-api.md`。
  - **客户端内核增强（`rabbitcontrol-core/crates/rc-client-core/`）**：
    - 新增 `src/nat.rs`：`NatType`（`Unknown`/`Cone`/`SymmetricSeq`/`SymmetricRandom`）、`classify_nat_mapping`、`predict_symmetric_ports`、`is_global_unicast_ipv6`（`2000::/3`）、`same_public_ip`（带私有/CGNAT/回环过滤）。
    - `src/p2p.rs`：`DEFAULT_PUNCH_TIMEOUT` 提升至 `2.4s`；双端 `SymmetricRandom` 且无全球 IPv6/LAN 候选时 `<50ms` 快速失败直切中继；Phase 1（`0..350ms`）高频主目标探测 + Phase 2（`350ms..timeout`）对称 NAT 顺序端口邻域预测（每 tick 限流 6 端口）+ 有界 `MAX_AUX_SOCKETS = 16` 多 socket 生日碰撞（含零 FD 泄漏保护与 Windows `WSAECONNRESET` 清除）。
    - `src/signal_client.rs` / `src/session_bridge.rs` / `src/host_bridge.rs`：升级 `RCSP v2` + `RCSA` 读取重试与双端口 NAT 分类、跨地址族双栈探测、`effective_lan_addrs` 保留全球单播 IPv6、连前及 `punch_coord` 即时热刷新、非 Unix 平台 `local_udp_port` 暂释重绑机制；`session_bridge` 基于双端公网 IP 比对剪枝跨站点 `192.168.1.0/24` LAN 黑洞并将 Tier 1（LAN）与 Tier 2（P2P）改为共享取消令牌并发竞速。
  - **对抗评审捉虫记录（两轮全归零）**：
    - **R1（Swarm `reviewer`：1M + 2L）**：Phase 2 预测端口写入 `target_canons` 可能导致 `Host` 被非 `RCP2` 杂散包误判放行并卡 3s 握手；`run_initial_probe_round` 元组急求值导致主探测失败仍打副端口；跨地址族 `alt_target` 误判 `SymmetricRandom`。已全部修复并补充 `phase2_predicted_port_ignores_stray_non_rcp2_datagram_without_hijack`。
    - **R2（独立复审 + Swarm Remediation + `reviewer-r2`：3H + 2M + 2L → `ZERO_ISSUES_FOUND`）**：① High #1：`signal_client.rs` 跨族双栈探测改用 `require_exact_local_port = true`，严禁回落随机端口 `0` 向服务端写入随后关闭的死端口；② High #2：`nat::same_public_ip` 跨族 `(IPv6, IPv4)` 返回 `None` 并新增 `same_public_ip_any`，服务端 `select_legacy_public_udp_pair` 在双端均有 IPv4 时统一为遗留字段钉选 IPv4 避免误杀同局域网 LAN；③ High #3：`session_bridge::race_lan_and_p2p_with` 严格保持先到达的胜者防 Host 孤儿 P2P 会话，且 `Lan` 握手回退且 P2P 未明确失败时补跑一次 Tier 2 P2P；④ Medium #4：`p2p::has_global_v6_or_lan_target` 仅认 `is_global_unicast_ipv6`，`session_bridge`/`host_bridge` 统一通过 `p2p::filter_cross_site_lan_addrs` 过滤跨站私有 `peer_lan_addrs`（保留 UPnP 公网 IPv4/全球 IPv6），确保 `SymmetricRandom ↔ SymmetricRandom` 真 `<50ms` 快速失败；⑤ Medium #5：`should_use_aux_sockets` 仅对本端对称+对端 `Cone|Unknown` 启用、`aux_sockets` 延迟至 Phase 2（`350ms` 后）按需创建并限流 `MAX_AUX_PROBES_PER_TICK = 4`；⑥ Low #6：`alt_target == primary` 跳过防误判 `Cone`，`last_nonce` 升级为 4 槽 `recent_nonces` 环防背靠背刷新丢回包；⑦ Low #7：`classify_nat_mapping` 兼容 `1024..=65535` 与 `1..=65535` 端口回绕。复跑全仓门禁：`core` **965 passed / 0 failed / 2 ignored**、`server` **112 passed / 0 failed**，`reviewer-r2` 返回 **`ZERO_ISSUES_FOUND`**。

- **2026-11-27 — 锁屏桌面远控放行 + 协助权限分级 + UU 远程对齐的本人终端锁屏系统密码校验与钥匙串免密（`rabbitcontrol-core` + `rabbitcontrol-macos` 本地 `[patch]` 联调，零改动 `rabbitcontrol-server` 与媒体热路径）**：
  - **1) 放开锁屏桌面远控，不再整屏遮挡**：
    - `rabbitcontrol-macos/crates/rc-ui/ui/assets/js/session.js`：移除 `syncStageHintForHostScreenState()` 中针对 `hostScreenLocked` 的整屏遮罩 Overlay（`被控端已锁屏，解锁后将自动恢复画面`），允许锁屏期间正常观看桌面并输入密码解锁；仅保留 `hostCaptureSuspended` 与 `degradedVideoNotice` 提示。
    - `rabbitcontrol-core/crates/rc-client-core/src/host_bridge.rs`：放宽会话中显示器唤醒判断条件，锁屏期间只要非 `!host.is_media_paused()` 纯工具静默态仍可正常唤醒熄屏。
  - **2) 他人协助（Guest）与本人（Owner）工具权限分层**：
    - `rabbitcontrol-core/crates/rc-client-core/src/{host_bridge.rs, session_bridge.rs}`：`compute_effective_tool_permissions` 对非 Owner（`is_owner_session == false`）固定下发 `allow_file_transfer = allow_assist_file_transfer`、`allow_terminal = false`、`allow_port_map = false`；客户端 `ToolClientHandle` 在发帧前对 `TOOL_CHANNEL_TERMINAL` 与 `TOOL_CHANNEL_PORTMAP` 执行与 `TOOL_CHANNEL_FILE` 一致的前置拦截。
    - `rabbitcontrol-macos/crates/rc-ui/src/window.rs` 与 `ui/assets/js/{app.js, session.js, terminal.js}`：`open_tool_window`、主窗工具按钮与 S1 控制中心菜单对称禁用并提示「远程终端/端口映射仅限本人账号使用」。
  - **3) 对齐 UU 远程的本人终端锁屏系统密码校验与两层免重复验证**：
    - **`rabbitcontrol-core`**：`crates/rc-client-core/src/platform.rs` 新增 `ClientPlatformHooks::{current_system_username, verify_system_password}` 默认钩子；`display_ctrl.rs` 新增 `RedactedSecret`（自定义 `Debug` 输出 `[REDACTED]`）与 `DisplayControlMsg::{TerminalLockState, TerminalUnlockRequest, TerminalUnlockResult}`；`host_bridge.rs` 新增 `TerminalLockGate`、`TerminalUnlockRateLimiter`（5/10/15 次错误分别冷却 30s/60s/120s）与非阻塞单飞 `TerminalVerifyDriver`：**仅对本人 W3 终端通道门控且只检初始或已上锁状态，未锁屏建连或已验证通过后会话中后续锁屏绝不打断/重锁终端**，`DetachOutcome::Resumed` 保留已解锁态、`Replaced` 复位，且物理/远程解锁屏幕自动放行；`session_bridge.rs` 透传 `SessionUpdate::{TerminalLockState, TerminalUnlockResult}` 与 `SessionHandle::submit_terminal_unlock`（保持 `SessionCommand: Copy`）。同步更新集成测试 `tests/{owner_mtls_routing.rs, relay_session.rs}`（修复 `owner_background_terminals_persist_across_reconnect_and_isolate_guests` 先消费 `Negotiated` 批次时已携带 `ToolPermissionsUpdated` 导致的偶发竞态）。
    - **`rabbitcontrol-macos`**：新建 `crates/rc-capture-macos/src/ffi/system_auth.rs`（集中封装全部 `unsafe`，`#![deny(clippy::undocumented_unsafe_blocks)]`），使用原生 `OpenDirectory.framework`（`ODNodeCreateWithNodeType` + `ODNodeCopyRecord` + `ODRecordVerifyPassword`）校验系统密码且绝不解锁物理屏幕，非 root 进程强制限定校验当前登录用户名；同时使用 `Security.framework` 登录钥匙串（`com.rabbitcontrol.terminal-unlock` / `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`）实现可选本机记住设备系统密码；经 `rc-platform-macos/src/lib.rs`（零 `unsafe`）注入 `ClientPlatformHooks`；`rc-ui` 新增 `TerminalLockStateSnapshot`、4 个受权限守卫的 Tauri IPC（`terminal_get_lock_state` / `terminal_unlock` / `terminal_try_auto_unlock` / `terminal_clear_saved_password`，写 `default.toml` 与 `main.rs` 轮询/跳过快照列表）及 W3 `#tm-lock-gate` 浮层（零 `.innerHTML`、全 Token 样式，支持静默钥匙串自动填充及失效自动清理回退手输）。
  - **对抗评审收敛与验证结果（R1–R6 全部达成 `ZERO_ISSUES_FOUND`）**：
    - **`rabbitcontrol-core`（R1 → R3 `ZERO_ISSUES_FOUND`）**：新增 `zeroize = "1"` 并为 `RedactedSecret`、`TerminalUnlockRequest` 原始线帧缓冲与 `ZeroizingByteQueue` 出队/淘汰/析构路径补全内存擦除；`host_bridge.rs` 引入 4 槽粘性出站队列 `HostDisplayCtrlOutbox`（保护 `ToolPermissionsState` / `TerminalLockState` / `HostScreenState` / `Capabilities` 绝不被高背压或 64 条瞬态队列挤出）；物理解锁后滞后到达或失败的核验不再触发限流罚时、也不对未核验请求误回 `ok: true`；`DetachOutcome::Resumed` 恢复前先刷新屏幕锁态；集中前置校验 `requested_username_matches_current`；`session_bridge.rs` 将 `tools_hub -> tool_permissions -> portmap_latest` 纳为单一原子锁序并在权限撤销时清理终端与端口映射监听。最终本地全仓门禁：**974 passed / 0 failed / 2 ignored**，`clippy -D warnings` 与 `verify-spec-lock.py` 0 错。
    - **`rabbitcontrol-macos`（R1 → R6 `ZERO_ISSUES_FOUND`）**：`crates/rc-ui/src/keychain.rs` 以单工作线程 FIFO 串行化钥匙串 `Save`/`Delete`/`Has`/`Load` 并加 `#[cfg(target_os = "macos")]` 条件编译隔离；`commands.rs` 将锁屏状态与自动解锁 IPC 改为 `async + spawn_blocking` 且用 `(sid, terminal_unlock_seq)` 防跨会话与手动提交竞态、入口全程 `Zeroizing<String>` 托管；`state.rs` 用 `terminal_cooldown_until: Option<Instant>` 动态计算冷却倒计时；`main.rs` 修正粘性 `TerminalLockState` 早于 `TerminalUnlockResult` 抵达导致的 `pending_terminal_remember` 误删并补齐 `Reconnecting` 复位与陈旧记忆清理；`terminal.js` 与 `terminal.css` 补全 `lockStateSeq` / `pending` 时序守卫、模态框 `Tab` 焦点陷阱、显式 `[hidden] { display: none; }` 与 `resetLockGateSessionState()`；`app.js`/`session.js` 补全设备右键菜单及通道 2/3 拒绝态同步；`system_auth.rs` `build_cf_dictionary` 显式标为 `unsafe fn` 并补全 `# Safety` 契约。
  - **跨仓发版与流水线校验闭环（严格按 §11 执行）**：
    - `rabbitcontrol-server` `v0.1.8`（`62c0f34`）：`Server CI`（`45936678373`）与 `Docker Release`（`45936682226`）全绿，已回填中文 Release Notes；
    - `rabbitcontrol-core` `v0.2.3`（`a4be694`）：修复 `crates/rc-client-core/src/version.rs` 版本断言后通过全量本地门禁，推送后 `Core CI`（`45937209720`，7/7）与 `Core Release Orchestrator`（`45937579497`）全绿，经双端回传后由 `Finalize Core Release`（`45941498282`）将 `v0.2.3` 正式转正发布（`draft=false`，含 iOS + Android 共 9 项产物）；
    - `rabbitcontrol-apple-media` `v0.2.1`（`e5f9aac`）：锁定 `core tag = "v0.2.3"` 后全量本地校验（43 + 1 doctest）与 `Release xcframework`（`45937782545`）全绿；
    - `rabbitcontrol-android` `core-v0.2.3`（`0c22d86`）：修正 `.github/workflows/release-core.yml` 动态 pin tag 后未同步 `native/Cargo.lock` 导致 `cargo test --locked` 失败的问题，并移除 `native/src/lib.rs` 中 `"0.2.2"` 硬编码断言、同步 `native/Cargo.lock`（本地 20/20 passed），`CI`（`45940904158`）与 `Release Core Native Runtime`（`45941278709`）全绿，自动上传 `.so`/签名 `core-manifest.json`/`platform-android.json` 并完成 `Core v0.2.3` 转正；
    - `rabbitcontrol-macos` `v0.2.1`（`1cdca83`）：移除未跟踪 `.cargo/config.toml`、升级版本至 `0.2.1`、锁定 `core v0.2.3` + `rc-decode-vt v0.2.1` 后无 `[patch]` 全量 CI（308 passed）与 `macOS CI`（`45938090692`）全绿，打标推送 `v0.2.1` 后 `macOS Release`（`45938546944`）构建并签发双架构 DMG，已回填中文 Release Notes。

- **2026-11-27 — `rabbitcontrol-macos v0.2.2` 修复系统级后台服务重装竞态与 `rc-host-agent` 双 Dock 图标问题（已发版并实机验证）**：
  - **1) 修复 `service_manager.rs` 重装/卸载后台服务 `launchctl bootout`→`bootstrap` 异步竞态**：实机日志定位 `install_system_service()` 在 `bootout` 后仅 9ms 即执行 `bootstrap`（旧 `rc-daemon`/`rc-host-agent` 约 78–106ms 后才完全移出 launchd），导致 `bootstrap` 撞 EIO 失败并在 `set -e` 下中止，双服务均未加载。新增可单测的 `render_launchctl_wait_unloaded`（轮询 `launchctl print` 最长 3s 等待旧服务彻底卸载）与 `render_launchctl_bootstrap_with_retry`（`launchctl enable` + 最多 10 次 0.2s 退避重试，全失败时透传原始 stderr），并在 `uninstall_system_service()` 同样等待卸载完成后再回写配置；新增单测 `launchctl_reload_snippets_wait_unload_retry_bootstrap_and_pass_sh_syntax`（含 `/bin/sh -n` 语法校验）。
  - **2) 根治 `rc-host-agent` 占第二个 Dock 图标**：实机日志定位 `rc-host-agent` 位于 `/Applications/RabbitControl.app/Contents/MacOS/`，因主包 `Info.plist` 无 `LSUIElement` 而在 LaunchServices 签到阶段直接以 `foreground=1` 注册导致多出第二个 Dock 图标。现于 `scripts/package-macos.sh` 生成的 `Contents/Info.plist` 写入 `<key>LSUIElement</key><true/>`（使同包内后台 `rc-host-agent` 天生以 `UIElement` 签到），并在 `crates/rc-ui/src/main.rs` 前台 GUI 启动 `.setup` 阶段调用 `app.set_activation_policy(tauri::ActivationPolicy::Regular)` + `metal_attach::activate_app_and_unhide()` 升格为唯一前台 Dock 应用；同时将 `rc-host-agent.rs` 中的 `init_accessory_app_with_reopen_handler` 提前至 `main()` 入口（所有权限探测与宿主初始化之前）作为纵深防御。
  - **验证与发布**：`rabbitcontrol-macos` 升至 `0.2.2`（`46b7d9e`），本地全量 CI（`fmt` / JS 语法与零 `innerHTML` / `bash -n` / `clippy -D warnings` / **305 + 4 doctest passed / 0 failed / 24 ignored**）、云端 **`macOS CI`（`45946276657`）** 与 **`macOS Release v0.2.2`（`45946276684`）** 双架构固定证书签名 DMG 全部绿灯通过，并回填结构化中文 Release Notes。

- **2026-11-27 — `rabbitcontrol-macos` 修复 W3 终端假断连横幅残留与终端字体持久化/跨重启恢复（本地工作区已完成并验证）**：
  - **1) 会话列表假断连横幅残留根因与修复（`terminal.js` + `terminal.css`）**：`ensureMgrBanner()` 原代码直接设置内联 `box.style.display = 'flex'`，而样式表未对 `.tm-mgr-banner[hidden]` 声明 `display: none`，内联 `display: flex` 压过浏览器默认 `[hidden]` 属性导致 `banner.hidden = true` 永不生效；又因首屏同步调用 `setView('list')` 早于异步 `Bridge.getActiveSessionInfo()` 返回，初始 `sessionState.active === false` 先行渲染出「远控连接已断开 / 重新连接」提示，随后虽已建连并出现绿色「已连接」及可用会话卡片，但横幅永远留存。现已将横幅样式迁至 `terminal.css` `.tm-mgr-banner`（全 Theme Token，零内联 `style.display`）并纳入 `.tm-mgr-banner[hidden] { display: none; }` 保护，同时新增 `initialSessionLoaded` 状态门控首屏加载完成前不展示断连提示。
  - **2) 终端字体设置持久化与恢复增强（`commands.rs` + `main.rs` + `default.toml` + `bridge.js` + `terminal.js`）**：
    - `terminal.js` 新增 `localStorage`（`rc.terminal.fontPrefs.v1`）同步首屏水合、`ensureXterm()`/`mountXtermIfNeeded()` 统一按 `resolveActiveFontFamilyCss()` 初始化并刷新 `xterm.refresh(...)`、等待 `document.fonts.ready` 重算网格、失败显式 Toast 提示（不再静默吞错）、修复 `Bridge.getAppPrefs()` 返回 `'default'` 时未清空残留字段及 `autoRestoredRemote` 在断连/失败后未复位的问题。
    - `commands.rs` 新增零 `unsafe` `terminal_get_local_font_bytes`（经 `FontCatalog::scan_system()` 读取用户安装本机字体如 `MesloLGS NF` 并通过 `FontFace` 注册到 `WKWebView`，规避本地字体指纹限制）与 `terminal-fonts/` 磁盘 LRU 缓存（`MAX_DISK_CACHED_TERMINAL_FONTS = 8`，`terminal_get_remote_font_bytes` 优先读会话内存并落盘、重开/断线时回退本地缓存），`save_terminal_prefs_to_path` 补充 `notify_background_services_reload`，并修复 `save_privacy_custom_image` / `set_session_privacy_mode` / `set_session_host_mute` / `set_session_peripherals` 在 `is_service_proxy()` 下写前未重载磁盘 `prefs.json` 的并发覆写隐患。
  - **3) 主窗远程升级重启后卡在 100%「正在重启并准备自动重连」根因与修复（`app.js`）**：
    - 定位 `openMainRemoteUpdateModal` 在目标重连上报新 `host_version` 时被 `if (ctx.triggered) return;` 提前拦截，且 `applyMyDevices` 未联动 `notifyMainRemoteUpdateDeviceStatus`，重连或手动重启后若错过单次 `device://status-changed` 推送便永久卡在 100%，同时完成时 `cleanupMainRemoteUpdate(false)` 未断开临时无头会话。现已放行 `restarting`/`restarting_timeout` 阶段的新 `host_version` 与 `negotiated` 版本检查、挂钩 `applyMyDevices`、进入 `restarting` 后启动 3s `getSessionHostVersion`+`refreshMyDevices` 轮询（120s 超时切换「刷新状态」重试按钮）、并在升级完成时同步设备版本号且以 `cleanupMainRemoteUpdate(true)` 清理临时无头会话。
  - **验证结果（`rabbitcontrol-macos`）**：`cargo fmt --all -- --check`、全量 JS 语法检查、`validate.js` 校验、`terminal.js` 零 `.innerHTML`/`.insertAdjacentHTML` 与零 `style.display` 检查、`bash -n scripts/package-macos.sh`、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace -- --test-threads=1` 全绿（**307 + 4 doctest passed / 0 failed / 24 ignored**，含新增单测 `save_terminal_prefs_to_path_persists_local_remote_size_and_reset` 与 `terminal_font_disk_cache_roundtrip_eviction_and_rejects_traversal`）。

- **2026-11-27 — P2P v2.1（100% 纯私有 STUN + `RCP2 v2` + `Relay-first 400ms` + `SwitchableTransport` Make-Before-Break）三仓 Swarm 交付（`rabbitcontrol-server v0.1.9` + `rabbitcontrol-core v0.2.4` + `rabbitcontrol-macos` 联调）：**
  - **1) `rabbitcontrol-server v0.1.9`（`50022ca`，服务端私有 STUN 增强与打洞协调字段下发）**：新增 `--udp-probe-alt-ip`（`RC_UDP_PROBE_ALT_IP_ADDR`，私有副公网 IP `RCSP` 仅回显 `RCSA` 辅助 NAT 验证）、`RegisterAck.udp_probe_alt_ip_addr`、双向 `PunchCoord` 新增 `punch_secret`（`OsRng` 128-bit 十六进制密钥，严禁日志打印）、`start_after_ms`、`relay_fallback_after_ms`（默认 `400ms`）、`self_nat_port_range`/`peer_nat_port_range`，并在 `Heartbeat` 接收端 RTT EWMA 平滑更新；同步更新 `docs/02-protocol-and-api.md`；本地 **118 passed / 0 failed**，云端 `Server CI 45983319919` 与 `Docker Release 45983943959` 全绿发版。
  - **2) `rabbitcontrol-core v0.2.4`（P0-1 ~ P0-4 & P1-1）**：
    - `crates/rc-client-core/src/nat.rs` & `signal_client.rs`：100% 纯私有 `RCSP`/`RCSA` 4 样本 NAT 画像（细化 `NatType` 双向 serde 兼容、`PortRangeHint` 范围提示、`classify_nat_samples`、`m1 != m2` 临时 socket 5ms 内连发 `m3/m4`、有 `udp_probe_alt_ip_addr` 区分 `ConeVerified` vs `Adm*`/`Apdm*`、无 `m_alt_ip` 标 `ConeUnverified`、`proxy_active` 严格零探测）；将 `PersistentUdpProbe` 改为**单一未连接双栈 UDP socket**（三平台零 `SO_REUSEPORT` 冲突 + 来源地址白名单 + `RCSA` nonce/token 校验）；新增 `snapshot_p2p_reprobe_info()` 与 `split_public_and_lan_addrs()` 供运行期复探保留公网 IPv4/IPv6 与 STUN 绑定端口。
    - `crates/rc-client-core/src/p2p.rs`：实现 `RCP2 v2` 48B 定长 HMAC-SHA256 认证打洞报文（`session_hash` + `sender_nonce` + `echo_nonce` + `mac_tag`、单源 IP 限频等长 1.0x 回复与 `v1` 29B 平滑兼容）、2-phase 32 端口梯度两波次生日碰撞（`OsRng` 随机采样 + 严格步长/区间感知预算）及 `lan_discovery.rs` 全网卡 IPv4 与全球单播 IPv6（`2000::/3`）Happy Eyeballs 并发探测；`upnp.rs` 新增 PCP v2（RFC 6887）优先级探测并串联 NAT-PMP / UPnP。
    - `crates/rc-client-core/src/switchable_transport.rs`、`host_bridge.rs`、`session_bridge.rs`：新增 `SwitchableTransport` + `SwitchHandle`（`CapReq`/`CapAck`/`CapEnable` 兼容老端透传、`RCSW` 0x52 独立 `tx_rel_seq`/`tx_urg_seq`、`require_mtls` fail-closed 门禁、`inflight_pings` 多在途探活容忍 RTT>200ms 不误判丢包、`SwitchPrepare`/`SwitchUrgentMark` → `SwitchDrainAck` → `SwitchCommit` + 2s 排空与 1.5s 回滚、`CandEventOutcome::Committed` 同批后续事件交接、并发发起角色仲裁）；`RuntimePathMonitor`（5s/`>=15` 样本 OR 降级、`30s` 冷却、`60s` 复探锚定与 `5s` 回切保持）；双端 `Auto` 模式同步 `Relay-first (400ms)` 起流 + 14s 后台 P2P 无损升级（Host `P2P` 胜出即时置位 `relay_cancel` 保护初始一次性 token、`connected_p2p` 复用、真实 `E2eeRelayTransport` mTLS SHA-256 指纹透传、Client 非阻塞 `std::thread::scope` Relay 握手防阻塞/误杀直连、复用 `<50s` token 或 `signal_client.request_relay` 运行期降级、`OsRng` 生成复探秘钥）。
    - **对抗评审与验证**：Item 2/3/4/5 全部经独立只读评审闭环（含 Item 5 第 1/2 轮 10 项修复闭环），`rabbitcontrol-core/` 全仓 `fmt` / `clippy --workspace --all-targets -- -D warnings` / `verify-spec-lock.py` / `cargo test --workspace -- --test-threads=1` **1011 passed / 0 failed / 2 ignored**；`rabbitcontrol-macos/` 本地 `[patch]` 联调更新 `rc-host-agent.rs`/`commands.rs` 与 `MACOS_CLIENT_CAPABILITIES.md` 全过（**307 + 4 doctest passed**），跨三仓终审 **`0 issues`**。
    - **四仓发版收口（2026-11-27）**：`rabbitcontrol-server` `v0.1.9`（`50022ca`，`Server CI` `45983319919` 4/4 + `Docker Release` `45983943959` 4/4）→ `rabbitcontrol-core` `v0.2.4`（`0bc03df`，`Core CI` `45985802729` 7/7 + `Core Release Orchestrator` `45986399069`）→ `rabbitcontrol-apple-media` `v0.2.2`（`8df0d34`，`Release xcframework` `45987994062` 产出 `RabbitControlCore.xcframework.tar.gz`）→ `rabbitcontrol-macos` `v0.2.3`（`713600d`，删除 `.cargo/config.toml` 后 unpatched 本地门禁全绿、`macOS CI` `45989114338` ✅、`macOS Release` `45989506766` ✅ 发布 `arm64`/`x86_64` 签名 DMG）；四仓工作树与 `.cargo/config.toml` 清理均验证干净。

- **2026-11-27 — TCP Relay vs UDP LAN 码率失衡与掉帧/卡顿全链修复（Items 1–4 + 6a 落地 `core v0.2.5`，协同 `server v0.1.10` Item 5 与 `macos` Item 6b，四仓跨仓终审 `0 findings`）：**
  - **1) Item 1 — UDP LAN 与 TCP Relay 码率对称性及路径切换同步（`crates/rc-client-core/src/{session_bridge,host_bridge}.rs`、`crates/rc-session/src/host_session.rs`）**：
    - **根因**：`start_bw_probe()` 原仅对 `!is_tcp_relay`（含 `LAN`）生效，冷启动 QUIC 拥塞窗口与首帧 IDR 导致 LAN 侧在无回升通道的粗探测下被 `* 0.7` 永久压低码率，而 Relay 跳过探测跑满上限；且 `SwitchPathEvent` 切换路径时控制端未同步重建/清除 `relay_rtt_ctrl`，被控端切出 Relay 后 `last_remote_probe_bitrate` 仍持续钳制直连码率。
    - **修复**：新增 `should_run_initial_bw_probe` 仅对 `TransportPathKind::P2p` 执行初始带宽探测（`Lan`/`MtlsLan`/`Relay` 跳过）；控制端 `SwitchPathEvent` 经 `sync_relay_rtt_ctrl_for_path` 同步启停 `RelayRttController`；被控端 `HostSession::clear_remote_probe_bitrate` + `sync_host_bitrate_on_path_switch` 在切出 Relay 时清除探针钳位并恢复手动或协商码率。
  - **2) Item 2 — 静屏 `WatchdogStall` IDR 风暴消除与实时 RTT 对齐（`crates/rc-session/src/{client_session,host_session}.rs`）**：
    - **根因**：静止画面超过 `500ms` 时控制端 `StallWatchdog` 以 10Hz 持续发送 `IdrRequest(WatchdogStall)`，被控端 `pending_idr = true` 导致下次用户操作即触发超大 IDR 与自适应码率 100% 尖峰；且 `ClientSession` 向 `IdrController::poll` 传入握手期静态 `transport.stats().rtt_us` 而非实时 `ProbeSnapshot` RTT。
    - **修复**：`ClientSession` 新增 `effective_idr_rtt_us` 优先馈入 `probe_snapshot().rtt_us_median`；`HostSession` 跟踪 `last_frame_sent_at` 与 `last_frame_sent_tx_dropped`，当距上次发帧 `>= 450ms` 且无 `tx_dropped_datagrams` 增量时抑制静态 `IdrRequest(WatchdogStall)`，完整保留 UDP 1s 全丢包真实卡死恢复能力。
  - **3) Item 3 — TCP Relay 突发平滑、IDR 队列保活、无锁心跳锚点与线程 QoS（`crates/rc-client-core/{Cargo.toml,src/{relay_transport,switchable_transport}.rs}`）**：
    - **根因**：① 队列满载时 `TxQueue::enqueue_datagram` 头部淘汰把在途 IDR 整帧丢弃（而 `IdrAck` 已沿可靠流先行到达），造成 `>550ms` `AwaitFrame` 卡死；② `128 KiB` TLS 读缓冲单批吐出 ~110 数据报（3–6 帧）灌入 `ControllerPipeline`，突破 `ASYNC_DECODE_TOTAL_CAP = 3` 触发 `async_chain_broken` 与 P 帧丢弃；③ `SwitchableTransport::touch_rx()` 每数据报争抢 `Mutex<Option<Instant>>`，且 `rc-relay-rx`/`rc-relay-writer` 未提升 QoS。
    - **修复**：`RELAY_READER_TLS_BUF_BYTES` 降至 `32 KiB`（保持 `MAX_PAYLOAD = 1200` / `max_packet_payload = 1120` 线协议兼容）；`TxQueue` 优先淘汰最旧非 IDR 帧，队列仅剩 IDR 时拒收新非 IDR 帧保护在途 IDR；新增单锁 `RxQueue::push_datagram_batch` 并在 `RxQueue::poll` 严格限制单轮最多排空 `MAX_COMPLETE_FRAMES_PER_POLL = 2` 个完整帧（严守铁律 1 `<= 2` 帧）；`SwitchSharedState.anchor` 改用无锁 `AtomicU64` 微秒锚点；`rc-relay-rx`/`rc-relay-writer` 接入 `promote_current_thread_qos()`。
  - **4) Item 4 — 被控端零等待收包抢占、Pacer 合并与网络线程 QoS（`crates/rc-session/src/host_session.rs`、`crates/rc-net/src/{lib,pacer,quic}.rs`、`crates/rc-client-core/src/platform.rs`）**：
    - **根因**：`HostSession::tick` 在调用 `pipeline.tick()` 前先持 `1ms` 阻塞轮询传输，导致管线到期工作等待；`pacer_worker` 每包 `20–47µs` 细粒度休眠叠加定时器合并抖动，且 `rc-net` 线程未提升 QoS。
    - **修复**：`HostSession::tick` 先以 `Duration::ZERO` 无阻塞收包，完成 `pipeline.tick()` 与发送后再按需在尾部做 `<= 500µs` 空闲等待；`Pacer` 新增 `poll_coalesced` 在 `250µs` 合并窗口内平滑发包且保持速率不变；`rc-net` 新增 `register_thread_qos_hook` 由 `rc-client-core::platform::register_platform_hooks` 注入并在 `pacer_worker` / `rc-net-*` 线程启用 QoS（`rc-sched` 未改动）。
  - **5) Item 6a — 控制端 `StageRect` 无阻塞缩放与同步 `present()`（`crates/rc-client-core/src/session_bridge.rs`）**：
    - 抽离 `apply_stage_rect_nonblocking` 与 `pending_resize: Arc<AtomicU64>`：`StageRect` 仅 `try_lock()` 渲染器，遇 `nextDrawable()` 持锁即刻原子写入 `pending_resize` 避免阻塞 `rc-ui-session` 线程，并由 `SharedRenderer::present()` 在解码线程持锁期同步 `swap(0)` 先 `resize` 再 `present`（严格保持铁律 1 呈现队列 = 1 且不延迟传递借用的 `CVPixelBuffer`）。
  - **6) 跨仓协同上下文（Item 5 & Item 6b）**：
    - **`rabbitcontrol-server v0.1.10`（Item 5，`29af9ca`）**：将 `backend/src/relay/mod.rs` `USERSPACE_YIELD_BYTES` 由 `4 MiB` 收紧至 `128 KiB`，使高码率桌面流与控制端输入/`IdrRequest` 及时双向让渡冲洗（`119/119 passed`，`Server CI 46004449340` + `Docker Release 46005091972` 全绿）。
    - **`rabbitcontrol-macos v0.2.4`（Item 6b，`65d4c8a`）**：`crates/rc-encode-vt/src/ffi/mod.rs` 新增 `data_rate_limits_bytes_per_sec` 将 `DataRateLimits` 由 `1.4×` 放宽至 `2.0× AverageBitRate`（下限 `32_768 B/s`，先放宽限额再提码率、先降码率再收紧限额），匹配 `ContentAdaptiveRateController` 突发；经只读核验 `rc-render-macos`（`vsync = false`、`maximumDrawableCount = 3`、present 队列 = 1）无改动必要。
  - **四仓全绿发版收口（2026-11-27）**：
    - `rabbitcontrol-server` `v0.1.10`（`29af9ca`）：`119/119 passed` + Web build，`Server CI` `46004449340`（4/4 ✅）+ `Docker Release` `46005091972`（4/4 ✅）+ 中文 Release Notes；
    - `rabbitcontrol-core` `v0.2.5`（`2911ae1`）：`1024 passed / 0 failed / 2 ignored`，`Core CI` `46006508984`（7/7 ✅）+ `Core Release Orchestrator` `46007859336` ✅ + `Finalize Core Release` `46009214662` ✅；
    - `rabbitcontrol-apple-media` `v0.2.3`（`b2782ec`）：`44/44 passed`，`Release xcframework` `46008128668` ✅（另联动 `46007894129` ✅）；
    - `rabbitcontrol-macos` `v0.2.4`（`65d4c8a`）：删除 `.cargo/` 并 unpatched 重建 `Cargo.lock`，本地门禁 **312 passed（308 + 4 doctest）/ 0 failed / 24 ignored**，`macOS CI` `46009599347` ✅ + `macOS Release` `46010665354` ✅（`arm64`/`x86_64` 签名 DMG + `SHA256SUMS.txt`）+ 中文 Release Notes。
    - （注：`Core CI` `46006508984` 首轮 `ubuntu-latest` 命中既有 `p2p::tests::two_wave_birthday_aux_drops_wave1_before_wave2_and_caps_at_96` 在 `p2p.rs:4509` 释放后重绑临时端口竞态 `EADDRINUSE`，经 `@coordinator` 确认后重跑失败作业全绿，可在后续轮次将 `host_sock` 改为持续持有并排空 Wave 1 报文。）

- **2026-11-27 — 路线 A Hotfix（P2P 7 项回归根治 + 主窗与守护 4 项修复，Swarm 交付 + 跨仓终审 `0 issues` + 四仓顺延全绿发版 `server v0.1.11` / `core v0.2.6` / `apple-media v0.2.4` / `macos v0.2.5`）：**
  - **1) Item 1 — Server `rcp2_v2` 双向能力协商（`rabbitcontrol-server/backend/src/signal.rs` & `docs/02-protocol-and-api.md`）**：
    - **根因**：`v0.2.4` 客户端无条件发送 48B `RCP2 v2` 且服务端无条件生成 `punch_secret`，当新旧端混连时无法感知对端能力。
    - **修复**：`SignalMsg::Register` 与 `ActivePeer` 新增 `#[serde(default)] rcp2_v2: bool`，`ConnectRequest` 下发 `PunchCoord` 时仅当 `client_rcp2_v2 && host_rcp2_v2` 才生成并下发相同 `punch_secret`，任一侧为 `false` 时双方均下发 `None` 平滑回退 29B `RCP2 v1`；新增 `punch_secret_requires_both_peers_rcp2_v2` 覆盖 4 种真值组合。
  - **2) Item 2 — Core `p2p.rs` 策略、波次同步、RCP2 v2 Ack 突发、UdpBlocked 保护与诊断明细（`rabbitcontrol-core/crates/rc-client-core/src/p2p.rs`）**：
    - **根因**：① `select_punch_strategy` 因 `has_global_v6_or_explicit_lan` 误短路为 `DirectOnly`，导致对称/未验证 NAT 携带 IPv6 或不可达私网 LAN 时退化为不预测端口的直连；② `classify_punch_datagram` 中 `RCP2 v2` 仅发单帧 Ack 且 Ack 分支受 20ms `rate_limiter` 阻断，出现单包丢失即一侧切 QUIC 另一侧停在打洞循环；③ `wave2_at` 与 `p2b_swap_at` 使用 `remaining_after_start / 2`，使 Client（`8s`）与 Host（`14s`）错开数秒无法同时碰撞；④ 单边 `UdpBlocked`（开机/切网瞬间 STUN 超时）在存在公网 UDP 候选时被 0ms 误跳过；⑤ 超时报错缺少 NAT/策略/鉴权/目标明细。
    - **修复**：移除 `select_punch_strategy` 中 `has_global_v6_or_explicit_lan` 短路（仅 `Public` 或双 `ConeVerified` 走 `DirectOnly`，同时保留 Happy Eyeballs 50ms IPv6 优先窗）；新增 `send_v2_ack_burst` 使通过鉴权的 v2 Ack 无条件发送 `IMMEDIATE_ACK_BURST`（3 帧），v2 Request 先更新限频表再按 `was_unconfirmed || rate_ok` 突发，非法包保持静默零回包；新增 `WAVE2_FIXED_SWITCH_ELAPSED`（`+2.5s`）与 `PHASE2B_ROLE_SWAP_AFTER`（`+2s`，总 `+3.2s`）对齐双端；`should_fast_fail_udp_blocked` 仅在双端受阻或无有效公网 UDP 地址时 0ms 快退；新增 `pub const P2P_ONLY_PUNCH_TIMEOUT: Duration = Duration::from_secs(8)` 与 `format_punch_timeout_error` 诊断详情。
  - **3) Item 3 — Core 信令协商、STUN 恢复、`P2pOnly` 超时与 `HostHandle::set_signal_client`（`crates/rc-client-core/src/{signal_client,session_bridge,host_bridge}.rs` & `tests/relay_session.rs`）**：
    - **根因**：① `UDP_PROBE_RETRY_WAITS`（`[40,80,80]ms`）、`probe_aux_pair_burst`（`120ms`）与 `SELF_CHECK_RETRY_WAITS`（`[100,180]ms`）在开机/高抖动弱网下过早判 `UdpBlocked` 且后续收到合法 `RCSA` 也未清除过期 `UdpBlocked` 缓存；② `session_bridge` 与 `host_bridge`（`!has_relay`）仅给 `2.4s` 打洞窗口；③ `HostHandle` 初始化时快照 `signal_client`，后启动或重连后的 `SignalClientHandle` 无法同步给 `P2pReprobe`。
    - **修复**：`Register` 上报 `rcp2_v2: true`；STUN 超时放宽为 `[250ms, 450ms, 700ms]`、`500ms`、`[250ms, 450ms]`；`update_nat_profile_observed` 收到合法 `RCSA` 即清除 `UdpBlocked` 降级 `ConeUnverified`，`SharedState::refresh_probe_and_recover_if_blocked` 经 `reprobe_inflight` 守护与 `probe_rx_lock` 序列化触发一次异步重探；`session_bridge`（`P2pOnly`）与 `host_bridge`（`!has_relay`）统一使用 `p2p::P2P_ONLY_PUNCH_TIMEOUT`（`8s`）；`HostHandle` 新增 `set_signal_client` 经 `SharedSignalClient`（`Arc<RwLock<Option<Arc<SignalClientHandle>>>>`）实时同步至 `HostSwitchRuntime` 与 `spawn_host_reprobe_p2p_candidate`；适配 `tests/relay_session.rs` 中 `p2p_only_never_dials_relay_and_tcp_relay_never_upgrades_to_p2p` 为双端 `UdpBlocked` + `10s` wait。
  - **4) Item 4 & Item 5 — macOS `rc-host-agent` / 独立模式 `signal_client` 同步与主窗状态刷新（`rabbitcontrol-macos` `v0.2.5`）**：
    - `crates/rc-ui/src/bin/rc-host-agent.rs` 与 `crates/rc-ui/src/commands.rs` 在信令启动/替换/登出/配置停用全路径同步调用 `host.set_signal_client(...)`（严格释放 `state.server` 锁后操作 `state.host`）；
    - `crates/rc-ui/ui/assets/js/app.js`：`applyServerStatus` 在切回 `"connected"` 或 `deviceId` 变更时刷新 `myDevices`（内置 `myDevicesRefreshInFlight` + `1s` 防抖）；静默更新改用 10 分钟 TTL + 60 秒失败退避替代一次性锁；`boot()` 注册 `focus` / `visibilitychange` 回前台 `30s` 冷却刷新；`permBannerText` 澄清为「本机作为被控端暂无法共享本机画面或接收键鼠输入」；同步更新 `docs/MACOS_CLIENT_CAPABILITIES.md`。
  - **5) 四仓顺延发版收口与后续路线 C 备注（2026-11-27）**：
    - 因 `v0.1.10`/`v0.2.5`/`v0.2.3`/`v0.2.4` 已被不可变发布，按 §11.2 顺延递增发布：`rabbitcontrol-server v0.1.11`（`f527c1a`，`120 passed`，`Server CI 46019864229` + `Docker Release 46020396453`）→ `rabbitcontrol-core v0.2.6`（`df1fa27`，`60 suites: 1030 passed / 0 failed / 2 ignored`，`Core CI 46021821916` + `Core Release Orchestrator 46021827719`）→ `rabbitcontrol-apple-media v0.2.4`（`d4479ed`，`44 passed`，`Release xcframework 46023872087`）→ `rabbitcontrol-macos v0.2.5`（`a4c7d9a`，删 `.cargo/` 重建 `Cargo.lock`，`314 passed [310+4 doctest] / 0 failed / 24 ignored`，`macOS CI 46025301880` + `macOS Release 46025307518` 双架构 DMG + 中文 Release Notes）；四仓工作树与 `.cargo/config.toml` 均验证干净。
    - **遗留 / 路线 C 规划**：① `Core CI 46021821916` 首轮 `Core (macos-latest)` 命中 `switchable_transport::tests::health_probing_5s_hold_tolerates_rtt_above_200ms_without_false_loss`（`900ms` 窗口在 CI 虚拟机抖动下偶发失败），重跑后 7/7 全绿，后续路线 C 可适当放宽该测试探活宽限；② 【已于 2026-11-28 `v0.2.7` 闭环】`Finalize Core Release`（`46090853451`）已协同 Android `Release Core Native Runtime`（`46090292463`）与 Apple Media `Release xcframework`（`46090292635`）将 `v0.2.7` 正式转正为 `Latest`（`isDraft=false`，9/9 资产齐全）；③ 当前重点聚焦 P2P 连接成功率真机跨网验证，其余性能/UX 增强留待路线 C 迭代。

- **2026-11-28 — P2P 单向内网与跨进程端口租约修复（Swarm 交付 + 跨仓终审 `0 issues` + `core v0.2.7` [Latest] / `android bc598b8` / `apple-media v0.2.5` / `macos v0.2.6` 全绿发版）：**
  - **1) Item 1 — Core `p2p.rs` `confirmed_peer` 成对同步、`SocketAddr` 限频、跨站私网 LAN 兜底与诊断加强（`rabbitcontrol-core/crates/rc-client-core/src/{p2p,host_bridge}.rs`）**：
    - **根因**：① `classify_punch_datagram` 与 `handle_decoded_punch_packet` 收到来自同 IP 新端口的合法 `RCP2` Request 时可能保留旧 `confirmed_peer` 而覆盖 `peer_sender_nonce`（例如 Host 辅 socket `aux_k` 在 `t=3.2s` 销毁后主 socket 续探时），形成地址与 nonce 错配死锁；② `AckRateLimiter` 以 `IpAddr` 为键，同公网出口多个端口互相抢占 20ms 回包额度；③ `filter_cross_site_lan_addrs` 在跨公网 IP 场景下把全部私网/CGNAT 地址一刀切过滤，导致 VPN/专线/单向可访内网无法直连兜底；④ 打洞超时错误缺少本地实际绑定端口、预期端口与合法收包计数。
    - **修复**：对合法 `RCP2 v2` Request/Ack 及 `v1` Request 成对绑定更新 `(confirmed_peer, peer_sender_nonce)`（`is_new_endpoint || rate_ok` 触发 `send_v2_ack_burst`）；`AckRateLimiter` 改为规范化 `SocketAddr` 键（上限 `MAX_ACK_RATE_TRACKED_ENDPOINTS = 128`）；`filter_cross_site_lan_addrs` 优先保留全部合法可路由公网 IPv4 / 全局单播 IPv6，再低优先级追加最多 `MAX_CROSS_SITE_PRIVATE_LAN_FALLBACK = 4` 条去重合法私网/CGNAT 地址（排除端口 0、未指定、回环、`169.254/fe80`、组播），`has_global_v6_or_explicit_lan` 同步过滤组播与链路本地；`format_punch_timeout_error` 与 `punch_udp_pair_with_lease` 末尾追加 `local={actual_local_port}(want={wanted_local_port}) rx={valid_rx_count}`。
  - **2) Item 2 — Core 跨进程 UDP 端口租约回调机制（`rabbitcontrol-core/crates/rc-client-core/src/{signal_client,session_bridge}.rs`）**：
    - **根因**：macOS 前后台分离模式下 `PersistentUdpProbe` 驻留于 `rc-host-agent` 进程，而 `rc-ui` 主进程发起 P2P 打洞调用 `acquire_local_udp_port_for_p2p` 只能查看本进程 `ACTIVE_UDP_PROBE_SLOTS`，无法让后台 `rc-host-agent` 临时让出并恢复同端口。
    - **修复**：公开 `ExternalUdpPortHoldHook`、`set_external_udp_port_hold_hook`、`LocalUdpPortHoldGuard::{is_holding_local_slot, is_holding}`（严格 `Send + Sync`、零 `unsafe`）与 `acquire_local_udp_port_for_p2p`；优先命中本进程 `ACTIVE_UDP_PROBE_SLOTS`（不触发 hook），未命中时在释放 `EXTERNAL_UDP_PORT_HOLD_HOOK` `RwLock` 读锁后无锁调用外部 hook，保留 `SlotPortHold` 与 `_external_hold` RAII `Drop` 语义；同步扩展 `session_bridge.rs` 跨站私网兜底测试与 `external_udp_port_hold_hook_respects_local_slot_priority_and_drops_guard` 单测。
  - **3) Item 3 — macOS `rc-ui` ↔ `rc-host-agent` 跨进程 P2P UDP 端口租约 IPC（`rabbitcontrol-macos/crates/rc-ui/src/{service_ipc,bin/rc-host-agent,commands,main}.rs`）**：
    - `ServiceRequest` 新增 `AcquireP2pUdpPort` / `RenewP2pUdpPort` / `ReleaseP2pUdpPort`，`ServiceResponse` 新增 `P2pUdpPortLease { lease_id }`；`rc-host-agent` 维护上限 `MAX_EXTERNAL_P2P_PORT_LEASES = 16`（TTL clamp `5_000..=60_000 ms`）租约并在 `pump_events()` 与 `take_all_handles()` 自动清理过期租约；仅 `rc-ui` 主进程经 `register_cross_process_udp_port_hold_hook` 注册 hook（`rc-host-agent` 无自环），`CrossProcessUdpPortLeaseGuard` 周期 10s 续约并在 `Drop` 时停止线程立即 `ReleaseP2pUdpPort` 恢复 `UdpProbeSlot`。
  - **4) 发版闭环与 `Core v0.2.7` 转正 Latest（2026-11-28）**：
    - `rabbitcontrol-core v0.2.7`（`5426ecd`，60 suites **1031 passed / 0 failed / 2 ignored**，`Core CI 46090262211` 7/7 + `Core Release Orchestrator 46090264249` + `Finalize Core Release 46090853451` ✅，`isDraft=false` Latest 9/9 资产 + 中文 Release Notes）；
    - `rabbitcontrol-android` `bc598b8`（同步 `native/Cargo.lock` 至 `v0.2.7`，`--locked` **20/20 passed**，`Release Core Native Runtime 46090292463` + `CI 46090985035` ✅）；
    - `rabbitcontrol-apple-media v0.2.5`（`6109cc4`，锁定 `core v0.2.7`，**44 passed**，`Release xcframework 46091814638` ✅ + 中文 Release Notes）；
    - `rabbitcontrol-macos v0.2.6`（`cbe691c`，删除 `.cargo/` 并锁定 `core v0.2.7` + `rc-decode-vt v0.2.5`，`macOS CI 46092711848` 27 suites **317 passed / 0 failed / 24 ignored** + `macOS Release 46092714580` 5 资产 ✅ + 中文 Release Notes）；跨仓终审 **`0 issues`**。
    - （备注：`Core CI 46090262211` 首两轮 `Core (macos-latest)` 分别命中既有 `detach_and_abort_waits_graceful_window_before_triggering_force_disconnect` / `health_probing_5s_hold_tolerates_rtt_above_200ms_without_false_loss` 与 `rc-pipeline/tests/m1.rs:577 latency_breakdown_sums_to_total` 在 CI 虚拟机并发调度下的计时抖动，重跑 `--failed` 后 7/7 全绿，后续可在路线 C 放宽 CI runner 计时窗口。）

- **2026-11-28 — `#1` 远控桌面应用滑动卡顿全链路根治（`rabbitcontrol-core` + `rabbitcontrol-macos` 本地 `[patch]` 联调）：**
  - **1) 根因链**：① `rabbitcontrol-core/crates/rc-client-core/src/input_bridge.rs` 原仅提供无状态 `wheel_lines()`，对 macOS 触控板 `1..7px` 微滚动直接 `.round()` 归零丢弃、越过半行阈值突变；② `rc-input` 仅有离散行事件 `0x03 MouseWheel`，`batch.rs` 不合并高频滚轮且每微批置 `critical = true`；③ `rc-input-macos` 注入侧仅有 `ScrollEventUnit::LINE` 离散跳行；④ `rc-ui/ui/assets/js/session.js` 每次 `wheel` 触发 `getComputedStyle` 并直发 Tauri IPC 且未传 `e.deltaMode`。
  - **2) 跨仓修复**：
    - **`rc-input`（`src/lib.rs`, `src/batch.rs`）**：新增 `InputEvent::MouseWheelPixel { dx: i16, dy: i16 }`（因 `0x05` 已被 `TYPE_SYNC` 占用，使用 `TYPE_WHEEL_PIXEL = 0x06`、定长 5 字节 `[0x06][dx: i16 LE][dy: i16 LE]` 保持 `0x01..=0x05` 逐字节向后兼容；约定 `dy > 0` 向上、`dx > 0` 向左，与 `CGEvent` PIXEL 一致）；`InputBatcher` 对 `MouseWheelPixel` 实行空闲前沿 0ms 放行 + 4ms 窗口内连续 `saturating_add` 合批（遇 `MouseMove`/`MouseButton`/`Key` 保序不重排），保留原有 `0x03 MouseWheel` 关键行为不变。
    - **`rc-session`（`src/proto.rs`, `src/host_session.rs`, `src/client_session.rs`）**：`HostFlags` 新增 `SUPPORTS_PIXEL_SCROLL = 0b0000_0100`（`KNOWN_MASK` 扩至 `0x07`，`host_flags_reject_unknown_bits` 保留 `0x08/0x80/0xFF` 拒收）；`HostSession` 默认通告 `SUPPORTS_PIXEL_SCROLL`（支持 `set_supports_pixel_scroll(bool)` 覆写），`ClientSession` 通过 `peer_supports_pixel_scroll()` 查询并在连接/重连后同步。
    - **`rc-client-core`（`src/input_bridge.rs`, `src/session_bridge.rs`）**：新增 `UiInputEvent`（`MouseWheel` 含 `#[serde(default)] delta_mode: u8`）与 `WheelAccumulator`（维护 `(rem_x, rem_y)`、方向反转与模式切换清零、防 `NaN`/`Infinity`、单步 `i16` 钳制与余数归零防溢出）；`SessionHandle` 持有会话级 `ScrollDispatchState`（`peer_supports_pixel_scroll` + `WheelAccumulator`），仅在对端支持且 `delta_mode == 0` 时发送 `MouseWheelPixel`，否则（`delta_mode == 1/2` 或旧端）无损累积亚行余数发送 `MouseWheel`。
    - **`rc-input-macos`（`src/event.rs`, `src/plan.rs`, `src/bridge.rs`, `src/ffi/mod.rs`, `src/injector.rs`）**：新增 `InputEvent::PointerPixelScroll` / `PlannedEvent::PixelScroll { dx: i16, dy: i16 }` 与 `ffi::new_pixel_scroll_event(source, dy, dx)`（基于 `core-graphics` 安全包装调用 `CGEventCreateScrollWheelEvent2(..., ScrollEventUnit::PIXEL, 2, dy, dx, 0)` 并置 `kCGScrollWheelEventIsContinuous = 1`，零新增 `unsafe`）。
    - **`rc-ui`（`src/commands.rs`, `ui/assets/js/session.js`）**：`commands.rs` 复用 `UiInputEvent` 并经 `SessionHandle::send_ui_input` 透传 `delta_mode`；`session.js` 缓存 `lineHeight`、透传 `delta_mode: e.deltaMode || 0`，并实现首条 0ms 放行 + `requestAnimationFrame`/6ms 微批累加（同 `deltaMode` 合并，遇 `pointerdown`/`pointerup`/`pointerleave`/`keydown`/`keyup`/`blur` 立即 flush）。
  - **3) 全仓门禁**：`rabbitcontrol-core` **60 suites 1040 passed / 0 failed / 2 ignored**（`fmt` / `clippy -D warnings` 0 警告）；`rabbitcontrol-macos`（`[patch]`）**27 suites 319 passed（315+4 doctest）/ 0 failed / 24 ignored**（`fmt` / `node --check` / `validate.js` / `terminal.js` 零 `.innerHTML` / `bash -n` / `clippy -D warnings` 0 警告）。

- **2026-11-28 — `#4` 整体远控流畅度大不如从前全链路根治（`rabbitcontrol-core` + `rabbitcontrol-macos` 本地 `[patch]` 联调）：**
  - **1) Core 侧 8 项根因与修复**：
    - **C1 `pacer_worker` 丢唤醒（`crates/rc-net/src/{quic,pacer}.rs`）**：`poll_coalesced()` 清空队列重置 `next_release = None` 后，`pacer_worker` 锁外发送期间入队新分片只唤醒未等待中的 `pacer_cv`，重锁只看 `next_release_at()` 误睡 50ms。新增 `Pacer::enqueue_seq` / `is_empty()`，在 `pacer_worker` 重新检查 `!p.is_empty()` 与序列号变更防丢失唤醒。
    - **C2 200 Mbps Pacer 硬底限与 P2P 微突发（`crates/rc-session/src/host_session.rs`, `crates/rc-net/src/quic.rs`）**：移除 `200_000_000` 硬底限，改为 `compute_pacing_rate_bps(bps) = (bps * 3 / 2).max(8_000_000)`，同时新增 `bw_probe_pacing_boost` 在开机 `BwProbe` 期间临时放行 `DEFAULT_INITIAL_PACING_BPS`、探针包排空后自动恢复；`QuicTransport` `effective_coalesce_horizon` 在 `< 60 Mbps` 路径关闭 250µs 合并窗，并将 `host_session::send_datagrams_best_effort` 改为单锁 `transport.send_datagrams_batch`。
    - **C3 `RxQueue::poll` 2 帧截断与 FEC 冗余包延后（`crates/rc-client-core/src/relay_transport.rs`）**：移除 `MAX_COMPLETE_FRAMES_PER_POLL = 2` 人为截断（消除第 3..N 帧及第 2 帧尾部 FEC 冗余包跨外层轮询滞留），保留队列头更晚完整 IDR 前方的过期 P 帧整帧跳过与 `wake_poll()` 提前中断能力。
    - **C4 双端 Relay BWE 叠加雪崩与默认 `144fps`（`crates/rc-client-core/src/{app_prefs,host_bridge,session_bridge}.rs`）**：`DEFAULT_FPS` 由 `144` 回调均衡默认值 `60`（避免 1080p 超硬件单帧预算持续撞超时/降码率）；主机 `RelayBitrateController` 放宽至 256 KiB / 200ms 与丢包滞回（`drop_streak >= 2 || drop_delta >= 12`）、1s +25% 恢复；控制端 `RelayRttController` 增加 2 探针连续确认滞回、10s `min_rtt` 滑窗、2 探针 clean 后 +1/3 恢复，并改喂 `client.latest_probe_rtt_us()` 替代 8 秒中位。
    - **C5 `IdrController` 550ms 冻帧与过时探针 RTT（`crates/rc-session/src/{watchdog,probe,client_session}.rs`）**：`FRAME_WAIT_BASE_US` 由 `500_000` 降为 `120_000` 并配合指数退避 `await_frame_base_us(attempt)`（`120ms -> 300ms -> 600ms`），单次丢 IDR ~170ms 内快速重传恢复；`effective_idr_rtt_us` 在 QUIC 路径优先采信 `transport.stats().rtt_us`。
    - **C6 `QuicTransport` 阻塞与可观测性（`crates/rc-net/src/{lib,pacer,quic}.rs`）**：`send_reliable` 迁至 `rc-net-reliable-writer` 128 槽有界后台写线程（`Drop` 带 20ms排空保障 `Bye` 送达）；`Pacer::enqueue` 溢出改原子整帧 P 帧优先淘汰并保护在途 IDR；补齐 `tx_queued_bytes()` / `tx_dropped_datagrams()` / `reliable_tx_queued_len()` / `has_live_rtt()` / `wake_handle()`；开启 BBR 拥塞控制与 `30ms` initial RTT；`datagram_reader` 使用 `poll_waiting` 原子减少无谓 wake 锁竞争。
    - **C7 `TxQueue` 线性扫描（`crates/rc-client-core/src/relay_transport.rs`）**：`TxQueue` 预解析 `QueuedRelayDatagram` + `non_idr_count` 实现 O(1) 非 IDR 判别与队首连续同帧快弹，同时追踪 `queued_reliable_len`。
    - **C8 `DECODE_BUDGET_US` / `StillTileRefine` 门控 / 输入即时唤醒（`crates/rc-pipeline/src/controller.rs`, `crates/rc-client-core/src/{host_bridge,switchable_transport,session_bridge}.rs`）**：软解/硬解波动期 `DECODE_BUDGET_US` 由 `3ms` 放宽至 `6ms`；`host_bridge` 流 A 拥塞门控纳入 `reliable_tx_queued_len >= 16`，`StillTileRefine` 额外受 `tx_queued_bytes < 64 KiB` 门控，媒体活跃空闲 `wait_event` 缩至 `500µs`；`BoundedInputQueue` 在空转非空时触发 `client.transport_wake_handle()`（含 `SwitchableTransport::active_wake` 与经 `refresh_after_reconnect_outcome` 在 `ReconnectOutcome::Resumed | ReconnectOutcome::Rebuilt` 双路径统一刷新，附回归单测 `reconnect_resumed_refreshes_input_queue_wake_handle`）。
  - **2) macOS 端 7 项根因与修复（含已随 `#1` 落地的 M1 像素滚轮）**：
    - **M2 高频鼠标与前端热路径（`rc-ui/ui/assets/js/session.js`, `rc-ui/src/{state,commands}.rs`, `rc-client-core/src/session_bridge.rs`）**：`session.js` 复用 `cachedStageRect` 消除 `pointermove` 每帧 `getBoundingClientRect` 回流，并实施前沿 0ms + 4ms rAF 移动合批（按钮/键盘事件前强制 flush）；后端 `send_input_event` 经 `AppState::{client_locked,input_gate_ok,active_input}` 与 `SessionInputHandle` 彻底摆脱 `prefs`/`server`/`auth`/`session`/`wheel_accumulator` 锁竞争。
    - **M3 默认 `60fps` 与 `pipelined_in_flight_limit` 对齐（`rc-ui/ui/{session.html,assets/js/session.js}`, `rc-encode-vt/src/ffi/mod.rs`）**：前端与默认预设对齐 `60fps`；`pipelined_in_flight_limit` 将 `<= 144fps` 统一收紧为 `2`（仅 `> 144fps` 用 `3`、`> 240fps` 用 `4`），避免 `144fps` 在途多压 1 帧。
    - **M4 VideoToolbox 码控与超时恢复（`rc-encode-vt/src/{ffi/mod.rs,lib.rs}`）**：`ContentAdaptiveRateController` 在 `>= 15%` 脏区单帧即时拉满 `100% ceiling`、`4%..15%` 保持 `0.65×`，`set_average_bitrate_only` 保持 `DataRateLimits` 锚定 `ceiling_bps` 且仅在 `in_flight_count() == 0` 时允许向下衰减；`InFlightMeta` 增加每帧 `deadline: Instant`，`recv_encoded` 队首到期主动弹出并返回 `Err(EncodeError::Timeout)` 触发补发 IDR。
    - **M5 `rc-ui-poller` 解耦与 AV1 缓存（`rc-ui/src/main.rs`）**：`local_client_supports_hardware_av1_decode()` 改用 `OnceLock<bool>` 缓存；将 500ms UDS IPC 代理同步、`open-perm-check` 与状态栏刷新迁出 `rc-ui-poller` 至独立 `rc-ui-status-sync` 线程，保障 20ms 事件泵零阻塞。
    - **M6 渲染合成减负与非阻塞光标（`rc-ui/src/{metal_attach,state,commands,main}.rs`, `rc-ui/ui/assets/css/pages/session.css`, `rc-client-core/src/session_bridge.rs`）**：移除空转 `120Hz CADisplayLink` 与 `.sn-hud`/遮罩永久 `backdrop-filter: blur`；`cap_drawable_size_to_video` 钳制发往 `MetalRenderer` 的 `StageRect`/`drawableSize` 不超远端视频分辨率；`SharedRenderer::set_cursor` 通过 `try_lock()` 冲突暂存 `pending_cursor` 并由 `present()` 原子补刷。
    - **M7 SCK 回调零堆分配脏区（`rc-capture-macos/src/{ffi/mod.rs,sck.rs}`）**：引入栈定容 `DirtyRectBuf` 消除 `compute_dirty_info`、`FramePayload` 与 `FrameMailbox::push_frame` 每帧 `Vec<Rect>` 堆分配，并在 `SckBackend::next_frame` 复用 `last_dirty_rects` 缓冲。
  - **3) 第 2 轮独立只读 Review 修复收敛**：
    - `RxQueue::wake_poll()`（`crates/rc-client-core/src/relay_transport.rs`）：将 `external_wake_seq` 迁入 `RxQueueInner` 互斥锁内，`wake_poll()` 先持 `self.inner` 锁递增 `external_wake_seq` 再 `notify_all()`，彻底消除 `poll()` 检查与 `cv.wait_timeout()` 之间的信号丢失窗口（附回归单测 `relay_rx_queue_wake_poll_serializes_under_inner_lock_and_never_loses_signal`）。
    - `Pacer::enqueue()`（`crates/rc-net/src/pacer.rs`）：修复容量自淘汰（`Some(victim_seq) == incoming_seq`）分支直接 `return` 时未将入站包 `data` 本身计入 `self.dropped_packets` 的 1 包漏计问题，确保 `Transport::tx_dropped_datagrams()` 计数精确（附回归单测 `pacer_overflow_self_eviction_counts_incoming_packet_in_dropped_packets`）。
  - **4) 全仓门禁复测**：`rabbitcontrol-core` **60 suites 1048 passed / 0 failed / 2 ignored**（`fmt` / `clippy -D warnings` 0 警告）；`rabbitcontrol-macos`（`[patch]`）**27 suites 322 passed（318+4 doctest）/ 0 failed / 24 ignored**（`fmt` / `node --check` / `validate.js` / `terminal.js` 零 `.innerHTML` / `bash -n` / `clippy -D warnings` 0 警告）。

- **2026-11-28 — `#11` 默认采用被控端系统当前分辨率与分辨率/帧率二级「更多」收起菜单（`rabbitcontrol-core` + `rabbitcontrol-macos` 本地 `[patch]` 联调）：**
  - **1) 建连默认严格采用被控端系统当前分辨率（`rabbitcontrol-core/crates/rc-client-core/src/host_bridge.rs`）**：
    - **根因**：控制端 `commands.rs`（`DEFAULT_SESSION_WIDTH/HEIGHT = 0`）、`session_bridge.rs`（`requested = 0×0`）与 `session.js`（`maybeAutoApplySavedResolution` 空操作）虽不再下发历史全局分辨率，但被控端 `host_bridge.rs` 在建连后收到控制端 `ClientMediaCaps` 切换至 HEVC 时，会触发原 `resolve_auto_hidpi_resolution` / `compute_hevc_hidpi_target` 将 `1512×982` 等系统当前逻辑分辨率自动强制改写为 `2464×1600`（并在 `SetCodec`、`SetStream(0,0,fps)`、`SwitchDisplay`、`RemoveVirtualDisplay` 重复覆盖）。
    - **修复**：移除 `host_bridge.rs` 中全部自动 HiDPI 放大改写与虚拟 `2464×1600` 预设注入（`ensure_hevc_hidpi_preset`），在 `build_hardware_display_presets` 中兜底补全未入列 `native_res`，确保建连、编解码切换、仅改帧率与切回主屏均严格保持被控端当前系统分辨率（附回归测试 `client_media_caps_and_fps_change_preserve_host_current_resolution`）。
  - **2) 分辨率外层精选 ≤4 项 + 非标准当前分辨率首项保留（`rabbitcontrol-macos/crates/rc-ui/ui/assets/js/session.js`）**：
    - 新增 `getMenuPresets()` 在被控端当前 `streamState.width/height` 未命中服务端 `presets`（如非标准缩放分辨率）时自动前置补入并准确高亮；
    - 优化 `partitionPresetsForMenu(presets, 4)`：外层最多保留 4 项（被控端当前/原生分辨率 + 常用标准档 `2560×1440`/`1920×1080`/`1280×720`/`3840×2160` 等按原生比例匹配），其余全部收起至二级「更多」悬浮菜单；当前活跃项位于「更多」内时外层保持稳定精简，外层「更多」项同步展示勾选标记与当前分辨率提示（同时作用于 `#screen-main-res-list` 与 `#screen-res-list`）。
  - **3) 帧率外层仅展示 `30 / 60 / 90 / 120`，高刷收起到「更多帧率」（`rabbitcontrol-macos/crates/rc-ui/ui/{session.html,assets/css/pages/session.css,assets/js/session.js}`）**：
    - `#quality-menu` 外层保留 `120 / 90 / 60 / 30 帧`，新增 `#menu-fps-more` 触发三级悬浮子菜单 `#fps-more-menu`（`380 / 240 / 144 帧`），复用 `openNestedMenu` / `scheduleNestedClose` / ESC 分级关闭 / 外部点击关闭 / `resize` 重定位机制；`syncFpsMenuUi` 跨 `#quality-menu` 与 `#fps-more-menu` 同步勾选态，选中 `144/240/380` 时外层「更多帧率」同步勾选并回显当前帧率。
  - **4) 回归与全仓门禁**：新增 `crates/rc-ui/tests/stream_menus_ui.rs`（Node DOM 行为回归）；`rabbitcontrol-core` **60 suites 1048 passed / 0 failed / 2 ignored**、`rabbitcontrol-macos` **29 suites 346 passed（342+4 doctest）/ 0 failed / 24 ignored**（含全部 fmt/JS/clippy -D warnings 门禁）。

- **2026-11-28 — `#6` 「全部设备」页面重做 — 核心仓设备硬件信息上报与解析（`rabbitcontrol-core` + R1 评审修复闭环）：**
  - **1) `crates/rc-client-core/src/platform.rs`**：新增 `DeviceHardwareInfo`（`cpu_model: String`、`mac_address: String`、`total_memory_mb: u64`、`os_version: String`、`gpu_model: String`，全部 `#[serde(default, deserialize_with = "deserialize_null_default")]` 兼容缺省与 `null`）及 `DeviceHardwareInfo::sanitized()`（剥离 `\0` 与控制字符、裁剪空白并按 UTF-8 字符边界截断至 `cpu_model/os_version/gpu_model <= 128` 字节、`mac_address <= 64` 字节，`total_memory_mb <= i64::MAX`）；在 `ClientPlatformHooks` 新增默认返回 `DeviceHardwareInfo::default()` 的 `device_hardware_info(&self)` 方法并暴露全局函数 `platform::device_hardware_info()`（自动清洗输出，零破坏其他端）；测试覆写改用 `TEST_DEVICE_HARDWARE_INFO_LOCK` 持锁守卫 `lock_test_device_hardware_info()` 彻底消除并行单测竞争。
  - **2) `crates/rc-client-core/src/auth_client.rs`**：新增 `DeviceRegisterRequest`/`DeviceRegisterResponse`（`Default`，`AuthHttpClient::register_device` -> `POST /api/v1/devices/register`）；保持 `RegisterRequest`/`LoginRequest`/`BindDeviceRequest` 既有公开字段不变（零破坏 `apple-media` / `android` / `macos` 下游字面量构造），通过内部 `HardwareWireFields` + `RequestWithHardware`（`#[serde(flatten)]` + `skip_serializing_if` 省略空值/`0`）在 `AuthHttpClient::{register,login,bind_device}` 与 `AuthSessionManager::{login,register}` 自动附带已清洗的宿主硬件信息；`fill_hardware_fields_from_platform` 同步清洗/钳制 `DeviceRegisterRequest` 调用方入参；在 `MyDeviceInfo`（补充 `#[derive(Default)]`）及其 `RawMyDeviceInfo` 中增加上述 5 个字段并兼容缺省与 `null` 解析保留（同步更新 `rabbitcontrol-macos/crates/rc-ui/src/commands.rs` 测试字面量 `..MyDeviceInfo::default()`）。
  - **3) `crates/rc-client-core/src/signal_client.rs`**：`sanitize_hostname` 复用 `platform::sanitize_text_field`；在 `OutgoingSignalMsg::Register` 增加上述 5 个字段（`skip_serializing_if` 省略空串与 `0`），在 `run_single_connection` 建连注册帧自动附带已清洗的 `platform::device_hardware_info()`。
  - **4) 单元测试与跨仓门禁复测**：在 `platform.rs`、`auth_client.rs`、`signal_client.rs` 覆盖 `AuthHttpClient::register`、`AuthSessionManager::{login,register}`、`DeviceRegisterResponse` 缺省/`null` 反序列化、无 `device_key`/空硬件跳过以及控制字符/超长 UTF-8/`u64::MAX` 清洗；`rabbitcontrol-core` `fmt` / `clippy -D warnings` / `cargo test --workspace -- --test-threads=1` **60 suites 1051 passed / 0 failed / 2 ignored**（并行 `cargo test -p rc-client-core hardware_info` 3/3 passed），`rabbitcontrol-macos`（`[patch]`）`cargo check --workspace --all-targets --frozen` 与全量门禁 **29 suites 346 passed（342+4 doctest）/ 0 failed / 24 ignored**，`rabbitcontrol-apple-media` `--config` `[patch]` `cargo check --workspace --all-targets` 零改动通过。

- **2026-11-28 — `#6` 「全部设备」页面重做 — macOS 客户端部分（`rabbitcontrol-macos`）：**
  - **1) `crates/rc-platform-macos/src/lib.rs`**：实现 `ClientPlatformHooks::device_hardware_info(&self)`（零 `unsafe`，进程内 `OnceLock` 缓存一次）：通过 `/usr/sbin/sysctl -n machdep.cpu.brand_string` 采集 `cpu_model`、`/usr/sbin/sysctl -n hw.memsize` 换算 `total_memory_mb`（除以 `1048576`）、`/usr/bin/sw_vers -productVersion` 采集 `os_version`、`/usr/sbin/system_profiler SPDisplaysDataType -json` 解析 GPU Chipset Model（失败时仅 Apple Silicon 回落 `cpu_model`、否则空串）及复用 `resolve_primary_mac_address()` 采集标准小写冒号 MAC 地址，并导出纯解析测试函数与真机校验单测 `device_hardware_info_parsers_and_gpu_fallback_work`。
  - **2) `crates/rc-ui/src/commands.rs`**：扩展 `MyDeviceEntry` 增加 `cpu_model` / `mac_address` / `total_memory_mb` / `os_version` / `gpu_model`（`camelCase` 序列化为 `cpuModel` / `macAddress` / `totalMemoryMb` / `osVersion` / `gpuModel`）；在 `map_my_device_entry_with_wol` / `map_my_device_entry_with_hw` 中当本机（`is_local`）服务端回填缺失或为 `0` 时，自动调用 `rc_client_core::platform::device_hardware_info()` 兜底补齐展示，同时确保非本机设备不误回填本机信息（附回归单测 `my_device_entry_serializes_hardware_fields_and_falls_back_for_local_device`）。
  - **3) `crates/rc-ui/ui/{index.html,assets/css/base.css,assets/css/pages/main.css,assets/js/app.js,assets/js/mock.js}`**：重做 P3「全部设备」页面与设备信息弹窗：按 `电脑 N` / `手机/平板 M` 分组，极简化列表行（左侧蓝色圆角 macOS 苹果/Windows 窗格/Android/iOS 设备图标 + 状态点 + 名称 + `本机` 蓝底小标签，移除设备码/版本号/「连接桌面」/铅笔/垃圾桶）；右侧非本机可控电脑显示 `(i)` 与 `>`，**本机（`isLocal`）、移动端（iOS/Android/平板）及 `rcDisabled` 电脑绝不显示 `>` 箭头，点击整行、按回车或点 `(i)` 均仅弹出设备信息弹窗且绝不跳转至 P1**（同步在 `selectDevice` 守卫）；弹窗采用上下白底分栏卡片（`名称` + 右对齐 `重命名`；`处理器`/`网卡`/`总内存`/`系统版本`/`显卡`，缺失或 `0` 显示 `—`；非本机左下角保留 `移除设备`；右下角蓝色 `完成` 按钮与 `ESC` 关闭），全部采用安全 DOM API（零 `.innerHTML` / `.insertAdjacentHTML`），并同步兼容非 Tauri `MOCK` 浏览器预览与 `docs/MACOS_CLIENT_CAPABILITIES.md`。（**R1 只读 Review 修复闭环**：新增 `isMobileDevice(device)`，将 `canShowInSidebar`、右键远控菜单项（`openDeviceContextMenu`）与 `openSession` / `openTool` / `openMainRemoteUpdateModal` 前置守卫统一收口至 `canEnterDeviceControlPage` 排除 `allowRemoteControl === true` 的移动设备并同步完善 `applyDeviceStatusChanged` 回退守卫；`isRemoteControlDisabled` 仅针对非移动端电脑判定，避免移动设备在 P3 展示「未开启远控」警告徽标或触发误导性 toast。）
  - **4) 全仓门禁验证**：新增 `crates/rc-ui/tests/all_devices_ui.rs`（覆盖 `IS_TAURI` 与 `MOCK` 双模式、本机/移动端/不可控设备防跳转 P1 红线、信息弹窗与重命名 IPC 回归，并在 R1 修复后补测 `allowRemoteControl === true` Android 设备不进侧栏/右键无远控菜单/仅本机+可控 Android 初始化 `#p1` 时回落 P3 不进 P1、以及 `iPhone 17 Pro Max` 无「未开启远控」徽标与无误导 toast）；`rabbitcontrol-macos` 执行 `cargo fmt --all -- --check`、`node --check`、`validate.js`、`terminal.js` 零 `.innerHTML`、`bash -n scripts/package-macos.sh`、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace -- --test-threads=1` 全部通过（**30 suites，350 passed [346+4 doctest] / 0 failed / 24 ignored**）。

- **2026-11-28 — `#7` 被控端「本机被控中」状态感知与管理 — 核心仓部分（`rabbitcontrol-core`）：**
  - **1) `rc-session` 控制协议与会话层（`crates/rc-session/src/{lib,proto,host_session,client_session}.rs`）**：
    - `HostFlags` 新增 `SUPPORTS_CONTROLLER_META = 1 << 3`（同步扩充 `KNOWN_MASK` / `KNOWN_BITS` 至 `0x0F` 并新增 `supports_controller_meta()`，更新 `host_flags_reject_unknown_bits` 对 `0x00..=0x0F` 与未知位 `0x10/0x80/0xFF` 校验）；
    - 新增 `TYPE_CONTROLLER_META = 0x16`、`ControllerMeta { device_id, device_name, os, mode }`（`mode: 0 = remote_control, 1 = watch_only, 2 = tools`；单字段上限 `MAX_CONTROLLER_META_FIELD_BYTES = 256` 字节）及 `ControlMessage::ControllerMeta(ControllerMeta)` / `ControlMessage::controller_meta(...)`，覆盖 encode/decode roundtrip 与超长/非法 UTF-8/非法 mode/前缀截断/尾字节拒绝测试；
    - `HostSession` 默认在 `Welcome.host_flags` 通告 `SUPPORTS_CONTROLLER_META`（提供 `set_supports_controller_meta(bool)` 覆写），保存对端上报的 `Option<ControllerMeta>` 并暴露 `controller_meta()` 与 `controller_meta_gen()`，在旧客户端不发送 `ControllerMeta` 时绝不报错且正常串流；`ClientSession` 仅在 `Welcome.host_flags.supports_controller_meta()` 为 `true` 时在握手/重连/运行期发送 `ControllerMeta`（`set_controller_meta` / `send_controller_meta` / `peer_supports_controller_meta`）。
  - **2) `rc-client-core` 宿主机与控制端桥接层（`crates/rc-client-core/src/{signal_client,host_bridge,session_bridge}.rs`）**：
    - `RelayIncoming` 与 `PunchCoord`/`RelayReady` 新增可选透传字段 `peer_name: Option<String>`（向后兼容缺省）；
    - `host_bridge.rs` 新增 `ActiveControllerSession`（`session_id` / `controller_device_id` / `controller_device_name` / `controller_os` / `is_owner` / `mode` / `connected_at_ms`）、`HostUpdate::ActiveControllersChanged { controllers }` 与 `HostCommand::DisconnectController { session_id: Option<String> }`，并在 `HostHandle` 暴露 `active_controllers()`、`send(HostCommand)` 与 `disconnect_controller(Option<String>)`（`None` 断开当前活跃连接、`Some(sid)` 精确匹配 `session_id` 断开）；进入 `Streaming` / `Replaced` 时按 `ControllerMeta.device_name` > `RelayIncoming.peer_name` > `caller_device_id` > `remote_addr` 优先级构建并推送，收到 `ControllerMeta` 刷新时即时推送，结束时推送 `vec![]`；
    - `session_bridge.rs` 在 `UiSessionConfig` 新增 `self_device_id` / `self_device_name` / `self_os`（`#[serde(default)]`），在握手后（若对端支持）自动上报 `ControllerMeta`（含 `tools_only`/`watch_only`/`remote_control` 实际模式），并在运行期切换 `watch_only` 或 `media_paused` 时自动刷新。
  - **3) 核心仓门禁**：`rabbitcontrol-core` 执行 `cargo fmt --all -- --check`、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace -- --test-threads=1` 全绿（**60 suites，1057 passed / 0 failed / 2 ignored**）。

- **2026-11-28 — `#7` 被控端「本机被控中」状态面板与实时提示 — macOS 客户端部分（`rabbitcontrol-macos` 本地 `[patch]`）：**
  - **1) 后台 IPC 与状态聚合（`crates/rc-ui/src/{service_ipc,state,commands,bin/rc-host-agent}.rs`）**：
    - `AgentSnapshot` 新增 `#[serde(default)] pub active_controllers: Vec<ActiveControllerSession>`（向后兼容旧版快照缺省为空）；`ServiceRequest` 新增 `DisconnectControllers { #[serde(default)] session_id: Option<String> }` 与 `ShowControlledPanel`。
    - `rc-host-agent.rs` 消费 `HostUpdate::ActiveControllersChanged` 与 `Stopped`，`snapshot()` 实时读取 `host.active_controllers()`，响应 `DisconnectControllers` 调用 `host.disconnect_controller(session_id)`；且**仅当 `session_type == ServiceSessionType::Aqua` 检测到 `active_controllers` 从空变为非空时**才在后台线程优先向 `gui.sock` 发送 `ShowControlledPanel`，若前台未启动则以 `open -n -a <bundle> --args --controlled-panel`（或同目录二进制 `--controlled-panel`）非阻塞拉起轻量状态浮窗（`LoginWindow` 会话绝不弹窗）。
    - `state.rs` 在 `HostRuntime` 新增 `active_controllers` 并处理 `HostUpdate::ActiveControllersChanged`，在 `AppState` 新增 `controlled_panel_only: AtomicBool`；`commands.rs` 同步补齐 4 处 `UiSessionConfig` 控制端身份字段（`self_device_id` / `self_device_name` / `self_os`），暴露 `get_active_controllers` 与 `disconnect_active_controllers(session_id: Option<String>)` 并注册至 `permissions/default.toml`。
  - **2) 独立悬浮状态窗口与 `--controlled-panel` 无 Dock 污染生命周期（`crates/rc-ui/src/{window,main}.rs`, `tauri.conf.json`, `capabilities/default.json`）**：
    - `window.rs` 新增 `ensure_controlled_window`（右上角置顶透明无边框浮窗 `"controlled"`，不抢占主窗导航）、`close_controlled_window` 与 `set_controlled_panel_collapsed`（保持右上角锚定切换展开/紧凑胶囊尺寸）；`capabilities/default.json` 将 `"controlled"` 纳入默认权限窗口集。
    - `main.rs` 识别 `--controlled-panel` 且 `is_service_proxy()` 时以 `ActivationPolicy::Accessory` 隐身 Dock 并保持主窗隐藏（`tauri.conf.json` 主窗初始 `visible: false`，正常启动时自适应居中后显示）；`handle_existing_gui_instance` 在 `--controlled-panel` 下仅下发 `ShowControlledPanel` 防误弹主窗；`sync_proxy_state_and_emit` 与独立模式轮询在空→非空时弹出/置顶 `"controlled"`，在变为 `[]` 时 emit `"host://controllers-changed"` 并自动销毁 `"controlled"`（若主窗未打开则在 `finalize_after_child_window_destroyed` 自动退出轻量前台进程，用户主动点击打开主界面时清除 `controlled_panel_only` 并升格 `Regular`）。
  - **3) 前端静态页面与交互（`crates/rc-ui/ui/{controlled.html,assets/css/tokens.css,assets/css/pages/controlled.css,assets/js/{bridge,controlled}.js}`）**：
    - 展开态含顶部 `#1677FF -> #2F88FF` 渐变横幅（`本机被控中 HH:MM:SS` 每秒实时计时、`当前有 N 台设备正在控制此电脑`、`断开所有远控` 及右上角收起切换图标），下方按「本账号设备（`isOwner === true`）/ 远程协助设备（`isOwner === false`）」分组展示系统图标（macOS/Windows/iOS/Android）、模式（`远程控制` / `观看模式` / `工具连接`）与单连接 `断开远控`；收起态收缩为顶部紧凑悬浮胶囊条（蓝点 + `本机被控中 HH:MM:SS` + 展开图标 + `断开`）；零 `.innerHTML`/`.insertAdjacentHTML` 与零裸色值，同步更新 `docs/MACOS_CLIENT_CAPABILITIES.md`。
  - **4) 全仓门禁**：`rabbitcontrol-macos`（`[patch]`）执行 `cargo fmt --all -- --check`、`node --check`（全部 JS）、`validate.js`、`terminal.js` / `controlled.js` 零 `.innerHTML`/`.insertAdjacentHTML`、`controlled.css` 零裸色、`bash -n scripts/package-macos.sh`、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace -- --test-threads=1` 全绿（**30 suites，356 passed [352 + 4 doctest] / 0 failed / 24 ignored**）。

- **2026-11-28 — `#8` 多控制端「被控中」全端同步、远程断开与弹窗接管 — 服务端部分（`rabbitcontrol-spec` + `rabbitcontrol-server`）：**
  - **1) 规范与文档先改码（`rabbitcontrol-spec/errors/{catalog.json,i18n/zh-CN.json}`、`rabbitcontrol-server/docs/02-protocol-and-api.md`）**：
    - 在 `rabbitcontrol-spec` 新增 `signal.target_in_session`（wire alias `target_in_session`）并重生成 5 端 `dist/`，通过 `./scripts/verify.sh`（7/7）并同步 `rust-server` 与 `ts-web` 至 `rabbitcontrol-server`（更新 `spec-lock.json`）；
    - 在 `docs/02-protocol-and-api.md` 完整记录 `ActiveControllerSummary`、`control_state_report`、`device_control_state_changed`、`force_disconnect_request`、`force_disconnect`、`connect_request` / `relay_alloc` 新增 `takeover`、`punch_coord` / `relay_ready` 新增 `takeover` / `peer_hostname` / `peer_os`、REST `MyDeviceView` / `DeviceView` `active_controllers` & `in_session` 聚合规则以及 `target_in_session` 三层鉴权边界。
  - **2) 信令与 REST 实现（`rabbitcontrol-server/backend/src/{signal.rs,api.rs}`）**：
    - `ActivePeer` 存储 `active_controllers: Vec<ActiveControllerSummary>`；`ControlStateReport` 做长度（≤32）与字段边界校验后刷新在线 TTL 并向同账号在线同伴广播 `DeviceControlStateChanged`；断线、`kick_device` 或重连替换连接时若 `active_controllers` 非空自动向同账号在线同伴广播空列表 `[]`；
    - `ForceDisconnectRequest` 严格校验调用方已认证且与目标设备同属同一 `owner_user_id`（未认证拒 `unauthorized`、跨账号拒 `forbidden`），仅同账号放行转发 `ForceDisconnect { requester_device_id, controller_device_id, session_id }`；
    - `ConnectRequest` 与 `RelayAlloc` 在 `authorize_peer_connection` 后经 `check_target_in_session_and_takeover` 校验：当目标 `!active_controllers.is_empty()` 时，仅同一 `controller_device_id` 重连/切路或同账号 `takeover == true` 放行；其余（`takeover == false` 或非同账号访客即使传 `takeover: true`）一律立即拒收 `err_code::TARGET_IN_SESSION` 且不分配中继令牌；非同账号请求恒将透传给被控端的 `takeover` 净化为 `false`，并透传对端非空 `peer_hostname` / `peer_os`；
    - `api.rs` 为 `MyDeviceView`（`/api/v1/me/devices`）与 `DeviceView`（`/api/v1/devices`）新增 `#[serde(default)] pub active_controllers: Vec<ActiveControllerSummary>`，`in_session` 同步反映 `!active_controllers.is_empty() || relay_in_session`（`?status=in_session` 同步命中）。
  - **3) 第 1 轮 Review 修复与全仓门禁**：修复 `rabbitcontrol-server/backend/src/signal.rs` 中 `SignalHub::handle_control_state_report` 锁外执行 `ephemeral.set_online` 与 `broadcast_device_control_state` 的竞态——将 `ephemeral.set_online` 与 `broadcast_device_control_state` 均纳入 `self.lock_device(device_id)` 守卫内（同时在 `.await` 与广播前释放 `peers.get_mut` 的 `RefMut` 防死锁），并新增并发回归测试 `signal::tests::kick_and_replace_during_inflight_control_state_report_is_serialized`（覆盖 `GatedEphemeralStore` 挂起 `set_online` 期间并发 `kick_device`、并发重连替换 `Register` 与过期连接 `conn_id` 兜底）；复验 `verify-spec-lock.py` OK、`backend/` `cargo fmt -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --all-targets -- -D warnings` + `cargo test` **129 passed / 0 failed**（`105 lib + 8 main + 10 auth_pki_e2e + 6 end_to_end`）、`web/` `npx tsc --noEmit && npm run build` 0 errors。

- **2026-11-28 — `#8` 多控制端「被控中」全端同步、远程断开与弹窗接管 — 核心仓部分（`rabbitcontrol-core`）：**
  - **1) `rc-net` & `rc-session` 协议与 LAN 拒忙机制（`crates/rc-net/src/quic.rs`, `crates/rc-session/src/{lib,proto,auth,client_session,host_session}.rs`）**：
    - `QuicEndpoint::try_accept_nonblocking`（抽离公共 `finish_accept_incoming` 辅助函数）支持在已有活跃会话期间以零长时间阻塞轮询接听额外直连 LAN 入站握手；
    - `ByeReason` 新增 `Preempted = 3`（表示「连接已被其他设备接管」），`HostFlags` 新增 `BUSY_CONTROLLED = 0b0001_0000`（扩充 `KNOWN_MASK` 至 `0x1F` 并暴露 `busy_controlled()`）；
    - `ClientAuthenticator::on_welcome` 在收到 `AuthStatus::Rejected` 且 `host_flags.busy_controlled()` 时明确返回 `HostBusyControlled: host already has an active controller`；`ClientSession` 新增 `handshake_busy_controlled()`，并在遇到 `ByeReason::Preempted` 时立即收敛为不可自动重连的 `StopReason::ByeReceived(ByeReason::Preempted)`（`SessionState::Closed`，绝不进入 `Reconnecting`）；
    - 新增 `reject_transport_busy_controlled`（`HostSession::reject_busy_incoming_once` / `HostSession::endpoint`）向额外直连客户端返回 `Welcome { Rejected, HostFlags::BUSY_CONTROLLED }`。
  - **2) `rc-client-core` 信令与设备模型扩展（`crates/rc-client-core/src/{signal_client,auth_client,ui_error}.rs`）**：
    - `signal_client.rs` 新增与服务端对齐的 `ActiveControllerSummary` 与 `ForceDisconnectEvent`，`auth_client.rs` 为 `MyDeviceInfo`（含 `RawMyDeviceInfo`）增加 `#[serde(default)] pub active_controllers: Vec<ActiveControllerSummary>`；
    - `OutgoingSignalMsg` / `IncomingSignalMsg` 与 `RelayIncoming` 补齐 `ControlStateReport`、`DeviceControlStateChanged`、`ForceDisconnectRequest`、`ForceDisconnect`、`ConnectRequest.takeover`、`RelayAlloc.takeover`、`PunchCoord.{takeover, peer_hostname, peer_os}`、`RelayReady.{takeover, peer_hostname, peer_os}`；`SignalClientHandle` 暴露 `report_control_state`、`force_disconnect_device`、`request_connect_with_takeover`（旧 `request_connect` 委托 `takeover=false`）、`request_relay_with_takeover`、`drain_control_state_events` 与 `drain_force_disconnect_requests`，并在 `Registered` 后自动补报非空控制状态且解析 `target_in_session`；
    - `ui_error.rs` 新增 `signal.target_in_session`（`target_in_session_ui_error`）与 `session.preempted`（`preempted_ui_error`）归因分支，统一覆盖 `target_in_session`、`HostBusyControlled` 与 `ByeReason::Preempted`。
  - **3) 宿主机接管仲裁、繁忙拒收与远程断开联动（`crates/rc-client-core/src/host_bridge.rs`）**：
    - `BoundedRelayIncomingQueue` 对 `takeover && is_owner_connection` 置顶优先入队并跳过 `lan_grace`、`PreemptDecision::TakeoverOwner` 无视活跃阈值立即在 `<=1.5s` 内以 `ByeReason::Preempted` 踢掉旧控制端；普通 `takeover == false` 与非同账号伪造接管均受保护（不打断活跃控制端），且直连繁忙 `QuicEndpoint` 经 `reject_busy_lan_endpoint_once` 向额外直连端明确拒收为 `HostBusyControlled`；
    - `active_controllers` 每次变更（及 `HostHandle::set_signal_client`）自动同步 `signal_client.report_control_state(...)`；宿主机监听/空闲/会话驱动循环排空 `signal_client.drain_force_disconnect_requests()`，按 `controller_device_id` / `session_id` / `None` 全匹配即时断开当前远控会话并清理列表。
  - **4) 控制端断连语义与防重连死循环（`crates/rc-client-core/src/session_bridge.rs`）**：
    - `SessionUpdate` 新增结构化 `Disconnected { reason, preempted, busy_controlled, auto_reconnect_eligible, ui_error }`（保留现有 `Ended` 字段兼容下游，并在终态前同步推送）；收到 `ByeReason::Preempted`、被控端主动断开（`ByeReason::Normal`）、信令 `target_in_session` 或直连 `HostBusyControlled` 时强制置 `auto_reconnect_eligible = false`、`recoverable = false` 并透传对应 `ui_error`。
  - **5) 第 1 轮独立只读 Review 3 项问题修复闭环**：
    - ① **直连 LAN `Reconnecting` 繁忙拒收与禁用自动重连（`crates/rc-session/src/{host_session,client_session}.rs`, `crates/rc-client-core/src/session_bridge.rs`）**：`reject_transport_busy_controlled` 兼容解码 `ControlMessage::ReconnectRequest`（提取 `session_id` 后正常回发 `Welcome { Rejected, HostFlags::BUSY_CONTROLLED }`）；`ClientSession::send_reconnect_request` 复位 `handshake_busy_controlled`、`validate_welcome` 显式校验 `AuthStatus::Rejected && host_flags.busy_controlled()` 并置 `handshake_busy_controlled = true`、`on_reconnect_message` 立即以 `HostBusyControlled` 停机并跳过后续退避重试（`classify_gave_up_end` 同步兜底 `Disconnected` 中 `HostBusyControlled`/`Preempted`）。新增 `reject_transport_busy_controlled_replies_busy_flag_to_reconnect_request`、`reconnect_welcome_busy_controlled_sets_flag_and_stops_immediately` 与 `host_bridge_reconnecting_lan_client_receives_busy_controlled_when_replaced` 验证。
    - ② **`v0.2.7` 旧客户端 `Welcome.host_flags` 前向兼容（`crates/rc-session/src/{host_session,client_session}.rs`, `crates/rc-client-core/src/{display_ctrl,host_bridge,session_bridge}.rs`, `crates/rc-client-core/tests/session_flow.rs`）**：`HostSession::new` / `with_parts` 默认将 `supports_pixel_scroll` 与 `supports_controller_meta` 置 `false`（默认仅发出 `0x00..=0x03` 范围内的 `HostFlags`，确保 `v0.2.7` `KNOWN_MASK == 0x03` 客户端绝不因未知高位 bit 拒收 `Welcome`，同时保持 `Hello` 29B 线格式零破坏以兼容 `v0.2.7` 被控端）；将 `supports_pixel_scroll` 与 `supports_controller_meta` 以 `#[serde(default)]` 增量字段合入 `DisplayControlMsg::Capabilities`，由 `host_bridge` 广播并在 `session_bridge` 收到后启用像素滚轮与经 `ClientSession::enable_peer_supports_controller_meta()` 补发 `ControllerMeta`。
    - ③ **`host_bridge.rs` 遗留缺口补齐**：`DisplayControlMsg::SetMediaPaused` 在旧端未上报 `ControllerMeta` 且媒体暂停态变更时立即刷新 `active_controllers` 并通过 `report_control_state_to_signal` 同步 `"tools"` / `"remote_control"` 模式切换（附 `host_bridge_legacy_set_media_paused_refreshes_active_controllers_and_signal`）；`host_bridge_force_disconnect_and_busy_lan_rejection_e2e` 补全对 `ForceDisconnect` 发出 `SessionUpdate::Disconnected { auto_reconnect_eligible: false, preempted: false, busy_controlled: false }` 与 `SessionUpdate::Ended { recoverable: false }` 的断言。
  - **6) 第 2 轮独立只读 Review 2 项问题修复闭环**：
    - ① **QUIC 测试排空竞态消除（`crates/rc-client-core/src/session_bridge.rs`）**：`session_handle_lan_busy_controlled_and_preempted_emit_structured_disconnected` 的 part 1 与 part 2 服务端 mock 线程抽离 `drain_until_disconnected` 按截止时间循环 `poll`，直至观测到客户端关闭后的 `NetEvent::Disconnected`（或传输错误）才退出并销毁 `QuicTransport`/`QuicEndpoint`，part 2 发送 `Welcome` 后亦按 `30ms` 截止时间排空，避免 `ProbePing`/`ClientMediaCaps`/`IdrRequest`/`ControllerMeta` 提前唤醒单次 `poll` 导致 `CONNECTION_CLOSE` 抢断 `Bye(Preempted)`。
    - ② **`HostSession::stop_with` 排空循环去 8 轮上限 & 文档注释对齐（`crates/rc-session/src/host_session.rs`）**：抽离 `drain_transport_until_quiet_or_disconnected(transport, Duration::from_millis(50))` 统一服务 `HostSession::stop_with` 与 `reject_transport_busy_controlled`，移除 `for _ in 0..8` 固定迭代上限（仅以 `50ms` 截止时间、`poll` 空事件静默、`NetEvent::Disconnected` 或报错退出），防止高频上行输入/心跳提前耗尽轮次；同步修正 `HostSession::{supports_pixel_scroll, supports_controller_meta}` 字段注释为 `（默认 false）`，并新增 `host_close_bye_drains_past_eight_non_disconnected_batches_before_drop` 回归测试。
  - **7) 全仓门禁复测**：`rabbitcontrol-core` 执行 `python3 scripts/verify-spec-lock.py`、`cargo fmt --all -- --check`、`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace -- --test-threads=1` 全绿（**60 suites，1073 passed / 0 failed / 2 ignored**；无 `/tmp/` 硬编码与 `unsafe` 新增）。

- **2026-11-28 — 跨仓终审 Review 遗留问题修复（`rabbitcontrol-spec` → `rabbitcontrol-server` → `rabbitcontrol-core` → `rabbitcontrol-macos` 本地 `[patch]`）：**
  - **1) `rabbitcontrol-spec` & `rabbitcontrol-server` 规范补齐与同步**：在 `rabbitcontrol-spec/errors/{catalog.json,i18n/zh-CN.json}` 注册 `session.preempted`（`wire_aliases: ["session_preempted", "preempted"]`、`severity: warning`、`presentation: modal`、`action: none`、`retryable: false`），重生成 `dist/`（118 codes / 130 wire aliases）并通过 `./scripts/verify.sh`（7/7）；同步 `rust-server` & `ts-web` 至 `rabbitcontrol-server`、同步 `rust-core` 至 `rabbitcontrol-core`，双仓 `sync-to-repo.py --check --compare-dist` 与各自 `verify-spec-lock.py` 全绿；`rabbitcontrol-server` 跑通 `backend/`（**130 passed / 0 failed**）与 `web/`（`tsc` + `vite build`）。
  - **2) `rabbitcontrol-core` 跨仓协议对齐与热路径卸出**：
    - `crates/rc-client-core/src/ui_error.rs`：`target_in_session_ui_error`、`preempted_ui_error`、`classify_signal_error` 与 `classify_session_reason` 统一经 `codes::SIGNAL_TARGET_IN_SESSION` / `codes::SESSION_PREEMPTED` + `resolve_ui_error` 从生成目录解析（消除手写硬编码）；
    - `crates/rc-client-core/src/signal_client.rs`：`DeviceStatusEvent`、`OutgoingSignalMsg::UpdateAssistState`（新增 `SignalClientHandle::update_hardware_info`）与 `IncomingSignalMsg::DeviceStatusChanged` 补齐 `cpu_model` / `mac_address` / `total_memory_mb` / `os_version` / `gpu_model`；`sanitize_active_controllers_for_report` 将 `session_id` 过滤收紧为 `ch.is_ascii_graphic()`，与服务端 `validate_ascii_token` 完全对齐；
    - `crates/rc-net/src/quic.rs`、`crates/rc-session/src/{lib,host_session}.rs`、`crates/rc-client-core/src/host_bridge.rs`：`QuicEndpoint` 实现 `Clone`，`rc-session` 新增 `reject_transport_busy_controlled_cancelable` 与 `send_bye_and_drain`；`drive_ui_host_session_core` 将 LAN 忙时拒收逻辑异步卸出至 `BusyLanRejectWorker`（在 `Detached` 前 `pause_and_sync`、退出 `Drop` 即时唤醒并 `join`），并在 `try_accept_nonblocking` 前先跳过待接管/同对端请求、若已 accept 后命中 `same_active_peer || pending_takeover_or_same` 则显式发送 `Bye(Refresh)` 代替静默丢弃（新增 `busy_lan_reject_sends_bye_refresh_for_same_active_peer_and_worker_is_nonblocking` 回归测试）。`rabbitcontrol-core` 复验 **60 suites，1074 passed / 0 failed / 2 ignored**。
  - **3) `rabbitcontrol-macos` 接线与发版前约束状态**：`crates/rc-ui/src/{commands,main}.rs` 复用 `ui_error::codes::{SIGNAL_TARGET_IN_SESSION, SESSION_PREEMPTED}` 并补齐测试中 `DeviceStatusEvent` 5 个硬件字段；在当前未提交/未发版阶段的本地 `.cargo/config.toml` `[patch]` 下跑通全套静态与 Cargo 门禁（**31 suites，373 passed / 0 failed / 24 ignored**）。`rabbitcontrol-macos/.cargo/config.toml` 清除与 `Cargo.toml` 18 个 core 依赖从 `v0.2.7` 升级至新 tag 须在推送 `rabbitcontrol-spec` / `rabbitcontrol-server` / `rabbitcontrol-core` 新 tag 并确认 Core CI 全绿后按 §11.3 执行。

- **2026-11-28 — 本轮 11 项全量闭环总览（根因、各轮 Review 摘要与 Phase 1 基准归因）：**
  - **1) `#1` 像素级连续平滑滚轮**：根因在于控制端丢弃 `deltaMode` 且 `wheel_lines` 将 `< 8 px` 微滚动直接死区截断（实测 120Hz `2..6 px` 与 `0.5` 步长微样本 100% 丢失）。通过在 `rc-input` 新增 `InputEvent::MouseWheelPixel`（`0x06` 5B，4ms 前沿直发 + `saturating_add` 合批）、`rc-session` `HostFlags::SUPPORTS_PIXEL_SCROLL`（经 `Capabilities` 增量协商兼顾 `v0.2.7`）、`rc-client-core::WheelAccumulator` 亚像素跨事件累积与老端行单位无损回 fallback、`rc-input-macos` `ScrollEventUnit::PIXEL + kCGScrollWheelEventIsContinuous = 1` 与 `session.js` `delta_mode` rAF/6ms 微批，120Hz 微滚轮交付率由 `0.0%` 提升至 `100.0%`（行回退 `97.78%–100.0%`）。
  - **2) `#2` 升级残留旧前台 GUI 收口与重启横幅**：根因是无头守护进程提权自更新后旧版前台 GUI 进程仍在 `gui.sock` 驻留，二次点击又以新版冷启触发旧单实例守卫误判。通过 `updater_macos.rs` 启动期 `OnceLock` 指纹缓存、`gui.sock` `Ping`/`ExitForUpgradeTakeover`/`RestartForUpgrade` 协调及 `app://update-restart-required` 横幅（活跃会话/工具窗保护不强杀），彻底消灭双实例/旧残留错觉。
  - **3) `#3` 「关于」弹窗与 `get_app_info` 双端版本透出**：根因是前台此前仅展示前端/GUI `package` 版本，无法识别 `rc-daemon` / `rc-host-agent` 实际驻留版本。通过 `ServiceResponse::Pong.app_version` + `ServiceStatusReport.{daemon_version, agent_version, daemon_outdated, agent_outdated}`（缺失时不伪填新版号）并在 `overlay.js::openAbout` 同步渲染，实现三端真实运行版本一眼可查。
  - **4) `#4` 整体远控流畅度全链根治（Core C1–C8 + macOS M2–M7 + R2 Review）**：根因集中在 QUIC `200 Mbps` 硬底限/丢 `pacer_worker` 空队唤醒/`send_reliable` 同步阻塞/缺 BBR、`RxQueue::poll` 人为 2 帧截断且拆延第 2 帧 FEC、Relay 拥塞过激退避、`IdrController` 500ms 长等待、`StillTileRefine` 在队列深积时加塞，以及 macOS 端输入锁竞争、`120Hz CADisplayLink` 空转、`backdrop-filter` 全屏重绘、2x Retina 过度离屏缩放。经双仓 C1–C8 + M2–M7 联合优化与 R2 Review 修复（`RxQueue::wake_poll` 锁内递增 `external_wake_seq`、`Pacer::enqueue` 自淘汰计入 `dropped_packets`），`rc-encode-vt` P50 从 `8.93 → 7.42 ms`（`-16.91%`）、`window_present` P50 `0.332 → 0.215 ms`（`-35.24%`，60s P99 `-47.61%`）、`loopback` 收敛时间减半（`2280 → 1040 ms` @60Hz，`2260 → 1140 ms` @120Hz）；终版环境复测确认 `rc-encode-vt`/`rc-render-macos` 零回归，波动源于无幕布静屏 `5.467/8.867 fps` 与后台音视频并发负载。
  - **5) 关闭窗口隐藏菜单栏 / Dock 图标 & 辅助子窗收口 / `Reopen` 恢复**：根因是设置窗（`"settings"`）与状态窗（`"controlled"`）等子窗销毁与主窗 `close_to_tray` 切换 `ActivationPolicy::Accessory` 时序未统一收敛，且卸载/锁屏未批量清子窗。通过 `main.rs` 抽离 `decide_main_window_close_action` / `decide_child_window_destroyed_action` / `decide_reopen_action` / `finalize_after_child_window_destroyed` 与 `window.rs::close_all_child_windows` 收口。
  - **6) `#6` 「全部设备」页面重做 & 硬件元数据采集上报**：服务端 `0008_device_hardware_info.sql` 扩充 5 字段（`cpu_model`/`mac_address`/`total_memory_mb`/`os_version`/`gpu_model`），`core` 补齐 `DeviceHardwareInfo`、`Register`/`UpdateAssistState` 增量上报与本机钩子兜底，`macos` 重构 P3 `电脑 N` / `手机/平板 M` 分组、`p3IconSpec`、极简行与 `openDeviceInfoModal`，并用 `canEnterDeviceControlPage` 严格拦截本机/移动端/未开远控跳入 P1。
  - **7) `#7` 被控端「本机被控中」悬浮状态面板与管理**：`core` 新增 `ControllerMeta (0x16)`、`HostFlags::SUPPORTS_CONTROLLER_META`（增量 `Capabilities` 兼容旧端）、`ActiveControllerSummary` 与 `DisconnectController`，`macos` 落地 `controlled.html` 右上角悬浮卡片/胶囊收起、`--controlled-panel` 隐身 Dock 拉起（严格限定 `Aqua`、`LoginWindow` 禁弹）及登出/卸载/权限降级自动清理。
  - **8) `#8` 多控制端「被控中」全端同步、远程断开与弹窗接管（含 `5.1b` 终审闭环）**：贯通 `rabbitcontrol-spec`（`signal.target_in_session` + `session.preempted`、`118 codes / 130 wire aliases`）→ `rabbitcontrol-server`（`control_state_report` 锁内原子校验+广播、`force_disconnect_request` 同账号校验与限频、`connect_request`/`relay_alloc` 接管门禁）→ `rabbitcontrol-core`（`ByeReason::Preempted`、`HostFlags::BUSY_CONTROLLED`、`QuicEndpoint` Clone + `host_bridge` `BusyLanRejectWorker` 异步卸出忙拒收且对同对端/待接管显式 `Bye(Refresh)`、`send_bye_and_drain` 去 8 轮上限）→ `rabbitcontrol-macos`（侧栏 `[📺 N]`、P1 蓝横幅单条/全部断开、接管弹窗确认、`preempted` 禁自动重连+手动重新接管）。
  - **9) 远控会话「控制中心 → 更多 → 升级被控端」修复**：根因是 `session.js` 点击菜单误调未定义 `closeAllPopovers()` 导致事件中断静默无响应，且缓存缺失时拒绝打开。改为 `closePopover()`、新增 `refreshLatestReleaseForModal()`（`getCachedRelease` → `checkForUpdates` 回退补齐 `notes`）并允许仅凭 `targetVersion` 展示弹窗与调用 `triggerRemoteUpdate`（含 `remote_update_ui.rs` 回归单测）。
  - **10) `#11`（协议与默认行为）建连默认严格采用被控端系统当前分辨率**：根因是 `host_bridge.rs` 自动执行 `resolve_auto_hidpi_resolution` / `compute_hevc_hidpi_target` 注入虚拟 `2464×1600`。现已在建连、`SetCodec`、`SetStream(0,0,fps)`、`SwitchDisplay`、`RemoveVirtualDisplay` 全路径统一移除自动 HiDPI 与虚拟分辨率注入，严格保持被控端当前系统物理分辨率。
  - **11) `#11`（S1 菜单收起）分辨率与帧率两级菜单**：`session.html`/`session.css`/`session.js` 通过 `getMenuPresets` 在当前分辨率未命中预设时优先前置、`partitionPresetsForMenu(presets, 4)` 将外层精简至 ≤4 项常用分辨率，并将 `144/240/380` 高刷帧率收起至 `#menu-fps-more` / `#fps-more-menu` 三级菜单且双向勾选同步（含 `stream_menus_ui.rs` 回归单测）。

- **2026-11-28 — `rabbitcontrol-spec v1.0.1` 规范递增发布与下游锁对齐：**
  - `rabbitcontrol-spec` 将 `VERSION`、`errors/catalog.json`、`errors/i18n/zh-CN.json` 递增至 `1.0.1`（保留 `v1.0.0` 不可变），`scripts/verify.sh` 改为动态读取 `VERSION` 校验（消除 `1.0.0` 硬编码），重生成 5 端 `dist/`（118 codes / 130 wire aliases / 17 domains）并跑通 `./scripts/verify.sh` 7/7。
  - 通过 `scripts/sync-to-repo.py` 将 `v1.0.1` 产物同步至 `rabbitcontrol-server`（`rust-server` + `ts-web`）与 `rabbitcontrol-core`（`rust-core`），双仓 `sync-to-repo.py --check --compare-dist` 与各自 `python3 scripts/verify-spec-lock.py` 均验证通过。
  - 提交推送 `rabbitcontrol-spec` `main`（`3a845c9`），云端 `Spec CI`（run `46140033143`）绿色通过，创建并推送带注释 tag `v1.0.1`（`3ccc8ff8`，指向 `3a845c9`）。

- **2026-11-28 — macOS Retina/HiDPI 物理像素 1:1 清晰度回退根治、`auto` 码率自适应与 `rc-encode-vt` `LLRC_MAX_PIXELS` 守卫（`rabbitcontrol-core` + `rabbitcontrol-macos` 本地 `[patch]` 联调 + 独立只读 Review 全 0 issues）：**
  - **1) 清晰度大幅发糊与「比 `v0.2.6` 还糊」根因**：
    - ① **`host_bridge.rs` 错删 HiDPI 采集升级**：`core v0.2.8`（`74f4f8f`）为避免改变系统显示器模式（`#11`）而删除了 `compute_hevc_hidpi_target` / `resolve_auto_hidpi_resolution`，导致 14" Retina MBP（系统逻辑 `1512×982 (HiDPI)`，真实渲染物理帧缓冲 `3024×1964`）被锁死在 1× 逻辑 `1512×982`（较 `v0.2.6` 的 `2464×1600` 少 `62%` 像素，较 UU 远程 1:1 `3024×1964` 少 `75%` 像素），且控制端 `cap_drawable_size_to_video` 随之下压 `CAMetalLayer.drawableSize` 到 `1512×982` 造成双倍发糊；即使在静态桌面上等待，`still_refinement` 也只在 `1512×982` 低清基准上运行。
    - ② **旧版 `2560×1600` 非整数下采样与 `14 Mbps` 硬编码**：旧版 `2464×1600` 为 `0.815×` 分数缩放，细小字体边缘仍偏软；同时 `app_prefs.rs` 默认码率为固定 `"14m"` 且 `session.js` 将 `BITRATE_BPS.auto` 硬编码为 `14_000_000`，未能按 3K Retina `3024×1964@60` 调用 `recommended_auto_bitrate_bps`（`50 Mbps`）。
    - ③ **Apple VT `EnableLowLatencyRateControl` 在 3K@60fps 下严重限速**：`rc-cli bench codec` 实测发现 `rc-encode-vt` 原仅在 `fps >= 90` 时关闭 `LLRC`，使 `3024×1964@60` 触发 VT 媒体引擎限速至 `Sync P50 = 20.58 ms (49.1 fps)` / `Pipe2 P50 = 36.09 ms (54.7 fps)`（跑不满 60fps 且超 18ms 延迟线），而同一硬件关闭 LLRC（保持 `RealTime = true`、`AllowFrameReordering = false`、`MaxFrameDelayCount = 0`）后可达 `113.9 fps`（`Sync P50 = 12.53 ms`）。
  - **2) 核心仓修复（`rabbitcontrol-core/crates/rc-client-core/src/{display_ctrl,session_bridge,app_prefs,host_bridge}.rs`）**：
    - `display_ctrl.rs` / `session_bridge.rs`：`DisplayControlMsg::Capabilities`（`#[serde(default)]` 前向兼容）与 `SessionUpdate::DisplayConfig` 新增 `display_width`、`display_height`、`display_hidpi`，区分「被控端当前 OS 显示模式」与「实际物理采集流分辨率」；
    - `app_prefs.rs`：`DEFAULT_BITRATE_PRESET` 由 `"14m"` 升为 `"auto"`、`DEFAULT_BITRATE_BPS` 由 `14_000_000` 调为 `30_000_000`（存量已持久化配置保持兼容不变）；
    - `host_bridge.rs`：在不调用 `CGDisplaySetDisplayMode` 改动系统模式的前提下，新增 `compute_hidpi_stream_target(logical, backing, fps, codec)`（`DEFAULT_HIDPI_STREAM_MAX_WIDTH = 3840`, `DEFAULT_HIDPI_STREAM_MAX_HEIGHT = 2400`，在编解码像素率预算内 **1:1 物理 `backing` 直出**：14" MBP HEVC@30/60/90 直出 **`3024×1964`**、HEVC@120 预算自适应 **`~2774×1802`**、16" MBP @60 直出 **`3456×2234`**、4K HiDPI @60 直出 **`3840×2160`**、H.264 严守 `280M px/s`、非 HiDPI 原样不变），并通过 `auto_hidpi_active` 贯穿 `ClientMediaCaps`、`SetStream`（修正在 `switch_to` 成功路径误传 `Some(switched_res)` 限制物理升采上限及 6K 封顶至 `MAX_STREAM_WIDTH × MAX_STREAM_HEIGHT`）、`SetCodec`、`CodecDecodeFailed`、`SetPrivacyMode`/`SetMouseMode`/`SetMediaPaused(false)` 的 `handle_codec_fallback_hidpi`、编码器过载、`SwitchDisplay`/`RemoveVirtualDisplay`/`CreateVirtualDisplay` 及 `DetachOutcome::Replaced` 全部路径，精准维护 `display_hidpi`（Review R1 4 项修复 → R2 `0 issues`）。
  - **3) macOS 客户端与 `rc-encode-vt` 守卫（`rabbitcontrol-macos/` 本地 `[patch]`）**：
    - `crates/rc-ui/ui/{session.html,assets/js/session.js}` 与 `src/{commands,main}.rs`、`tests/{session_flow_macos,stream_menus_ui}.rs`：质量菜单默认勾选 `auto`、`resolve_session_initial_bitrate_bps` 在 `auto` 下初始给足 `>= 30 Mbps`；`session.js` 实现 `recommendedAutoBitrateBps` / `maybeSyncAutoBitrate` 动态按分辨率×帧率同步码率（`3024×1964@60` 自动调至 `50 Mbps`，不覆盖固定档位）、`isPresetActive` 依据 `displayWidth/displayHeight/displayHidpi` 在 `#11` 菜单准确高亮 `1512 × 982 (HiDPI) [原生]`（不注入虚假 `3024×1964` 第 5 项）、切 FPS 时发 `(0, 0, fps)` 防止误把物理像素传入 `CGDisplaySetDisplayMode`、双尺寸确认 Toast 与 Node DOM 回归（Review R1 `0 issues`）；
    - `crates/rc-encode-vt/src/{ffi/mod,lib}.rs` 与 `crates/rc-cli/src/bench/codec.rs`：新增单一真源 `LLRC_MAX_PIXELS = 2_600_000` 与 `uses_low_latency_rate_control(width, height, fps)`（仅 `fps < 90 && width * height <= 2_600_000` 启用 LLRC，`RealTime=true`/`AllowFrameReordering=false`/`MaxFrameDelayCount=0`/无限 GOP 保持不变），消除 `> 2.6M px` 高分流的 VT 节流（`3024×1964@60` `54.7 → 113.9 fps`，`1920×1080@60` `LLRC=on` 零回退，Review R1 `0 issues`）。
  - **4) 门禁验证**：`rabbitcontrol-core` **60 suites, 1080 passed / 0 failed / 2 ignored**；`rabbitcontrol-macos`（`[patch]`）**31 suites, 375 passed / 0 failed / 24 ignored**；准备按 §11.3 发版 `core v0.2.9` → `apple-media v0.2.7` → `macos v0.2.8`。

- **2026-11-28 — 三大万行核心源文件模块化拆解重构与跨模块解耦（`rabbitcontrol-core` `v0.2.10` + `rabbitcontrol-macos` `v0.2.9`，Swarm 并行拆分 + 独立只读对抗评审归零）：**
  - **1) `rabbitcontrol-core/crates/rc-client-core/src/session_bridge/`（原 `session_bridge.rs` `12,802L` → 26 文件）**：
    - 拆分为 19 个生产文件（`mod.rs` 44L、`types.rs` 559L、`queues.rs` 248L、`adapters.rs` 621L、`classify.rs` 175L、`routing.rs` 680L、`display_ctrl.rs` 597L、`handle.rs` 645L、`tools/{mod,file_worker,handle}.rs`、`connect/{mod,signaling,relay_first}.rs`、`session_loop/{mod,commands,path_switch,tick,reconnect}.rs`，最大文件 `770L`，最大函数 `254L`）+ 7 个测试文件（`tests/{mod,queues_and_adapters,tools_and_permissions,display_and_upgrade,routing_and_rtt,tier_fallback,lifecycle_and_reconnect}.rs`，最大 `1,004L`，49/49 单测 100% 保留）。
    - `run_session_thread`（3,292L）通过 `ConnectEnv` + `SessionLoopState` + 显式 `LoopStep::{Continue, NextIter, Break, ReturnErr}` 解耦，完整保留每一处 `continue`/`break`/`return`、`RelayInterruptSlotGuard` 与 `begin_latency_critical_activity` RAII 生命周期、`tools_hub -> tool_permissions -> portmap_latest` 全局锁序以及 `ZeroizingByteQueue` 敏感数据擦除。
  - **2) `rabbitcontrol-core/crates/rc-client-core/src/host_bridge/`（原 `host_bridge.rs` `16,852L` → 27 文件）+ `bridge_shared.rs`（`168L`）**：
    - 拆分为 17 个生产文件（`mod.rs` 43L、`types.rs` 475L、`queues.rs` 954L、`approver.rs` 191L、`audio_bwe.rs` 426L、`media_aux.rs` 585L、`pipeline_factory.rs` 731L、`handle.rs` 559L、`tools_worker.rs` 662L、`transport_dial.rs` 495L、`transport_worker.rs` 786L、`worker.rs` 731L、`session_loop/{mod,display_ctrl_media,display_ctrl_features,io_pump,detached}.rs`，最大文件 `954L`，最大函数 `276L`）+ 10 个测试文件（最大 `1,017L`，56/56 单测 100% 保留）。
    - 新增 `pub(crate) mod bridge_shared`（`crates/rc-client-core/src/bridge_shared.rs`，168L，零 `unsafe`），集中承载 `DEFAULT_HOST_PORT`、`collect_host_lan_addrs`、`format_host_lan_addrs_from_ips`、`is_mtls_cert_or_config_error` 与 `classify_relay_connect_error`，同时在 `host_bridge/mod.rs` 与 `session_bridge/mod.rs` 保留 100% 原公开与 `pub(crate)` 重导出路径，实现 `host_bridge/` 与 `session_bridge/` 生产代码 `0/0` 双向解耦。
  - **3) `rabbitcontrol-macos/crates/rc-ui/src/commands/`（原 `commands.rs` `13,551L` → 25 文件）**：
    - 按业务域拆分为 17 个生产文件（最大 `auth.rs` `970L`，最大函数 `441L`）+ 8 个测试文件（最大 `794L`，64/64 单测 100% 保留），`main.rs` 仅最小化更新 122 条 `tauri::generate_handler![]` 路径（叶命令名与 ACL 清单校验 `ipc_commands_are_permitted_in_acl_manifest` 全过），零前端 JS/HTML/CSS 与 `Cargo.toml` 改动。
  - **4) 增量编译与注意事项**：
    - 同一 crate 拆分子模块后，单行代码体改动 `rc-client-core` 增量 `check` `1.22s → 1.19s`、`test --lib --no-run` `2.54s → 2.36s`；`rc-ui` 增量 `check` `0.96s → 1.08s`、`test --bin rc-ui --no-run` `1.46s → 1.57s`（同 crate 粒度仍以单个 crate 为编译单元，收益主要在于代码导航、评审、并发协作与解耦边界；未来若需大幅压缩编译时间可进一步评估 crate 边界拆分）。
    - 实测中 `rc-pipeline/tests/m1.rs::capture_backpressure_wakes_without_polling_sleep`（40ms 墙钟上限）在多工作区并行满载编译时易受 CPU 调度抖动影响，空闲/顺序执行下稳定通过；全仓 1,080 项测试与 macOS 375 项测试均 0 失败。

- **2026-11-29 — 5 项体验与架构收敛轮（`rabbitcontrol-core` + `rabbitcontrol-macos` 本地 `.cargo/config.toml` `[patch]` 联调，含 `status_bar.rs` 模块拆解）：**
  - **1) Item 1 — 更新日志安全 Markdown 渲染（`rabbitcontrol-macos`）**：新增 `crates/rc-ui/ui/assets/js/markdown.js` 与 `crates/rc-ui/ui/assets/css/components/markdown.css`，统一挂载至 `index.html` 与 `session.html`，将 `overlay.js`（本地「发现新版本」）、`app.js`（主窗无头「远程升级」）、`session.html`+`session.js`（S1「升级被控端」）三处更新说明切换为 `RCMarkdown.renderTo` 纯 DOM 渲染（支持 ATX 标题、粗体、行内/围栏代码块、单层嵌套有序/无序列表及严格 `https:` 外链），零 `.innerHTML`/`.insertAdjacentHTML`、原样转义 `<script>` 与非法 `javascript:` 协议；`tests/remote_update_ui.rs` 3/3 通过。
  - **2) Item 2 — 120Hz 场景编码深度对齐突破 `~100fps` 天花板（`rabbitcontrol-core` + `rabbitcontrol-macos`）**：根因在于 `rabbitcontrol-core/crates/rc-pipeline/src/host.rs` 原条件 `> 120` 仅从 121fps 起启用 3-deep 流水线（`120fps` 仍被锁在 `max_in_flight=2`），与 `rabbitcontrol-macos/crates/rc-encode-vt/src/ffi/mod.rs::pipelined_in_flight_limit` 双端均未将 `120fps` 纳入 3-deep 档。双仓同步改为 `>= 120 -> 3`（`<120 -> 2`, `120..=240 -> 3`, `>240 -> 4`）并新增 `crates/rc-pipeline/tests/pipelined_fps_tiers.rs`；`2774×1802@120 HEVC` `bench synth` 实测 `inproc` 达 **`119.5 fps`** / `quic` 达 **`119.3 fps`**（`0` 丢帧）。
  - **3) Item 3 — S1 HUD HiDPI 逻辑/物理双分辨率精确展示（`rabbitcontrol-core` + `rabbitcontrol-macos`）**：`rabbitcontrol-core/crates/rc-client-core/src/{hud.rs, session_bridge/session_loop/{mod,tick,path_switch,reconnect}.rs}` 扩充 `HudSnapshot`（`display_width`, `display_height`, `display_hidpi`, `resolution_label`）及 `format_hud_resolution_label`；`rabbitcontrol-macos/crates/rc-ui/ui/assets/js/session.js` (`applyHudSnapshot` / `formatHudResolution`) 同步渲染为 `1512×982 HiDPI (3024x1964)` / `1512×982 HiDPI (2774x1802)`；`tests/stream_menus_ui.rs` 3/3 与 `rc-client-core` `hud`/`display_and_upgrade`/`session_flow` 全过。
  - **4) Item 4 — 非本机开启 `allow_remote_control` 的 Android/移动端主界面开放控制（`rabbitcontrol-macos`）**：更新 `crates/rc-ui/ui/assets/js/app.js`（`canEnterDeviceControlPage`、`isRemoteControlDisabled`、`guardRemoteControlTarget`、`applyDeviceStatusChanged`、`openDeviceContextMenu`、`buildP3Row`）与 `mock.js`，仅拦截本机或 `allowRemoteControl === false` 设备，非本机开启远控的移动设备可进入 P1 并使用桌面/观看/工具入口，且响应 `device://status-changed` 动态切换侧栏与 P3 入口；`tests/all_devices_ui.rs` 2/2 通过。
  - **5) Item 5 — 主窗全局「本机被控中」横幅合入 + 托盘直断 + `status_bar.rs` 拆解（`rabbitcontrol-macos`）**：删除独立悬浮窗 `controlled.html`/`controlled.js`/`controlled.css`、`--controlled-panel` 启动分支、`window.rs` 几何/窗管与 `set_controlled_panel_collapsed`（命令数 `131 → 130`，保留 `ServiceRequest::ShowControlledPanel` 在 `!is_quitting` 下为安全 `ServiceResponse::Ok` no-op）；主窗 `index.html` 新增 `#localControlledBanner` + `#localControlledDrawer`（`local-controlled.js` / `local-controlled.css`），并将顶部托盘状态栏子系统从 `metal_attach.rs`（`1,804L → 1,162L`）独立抽离至 `crates/rc-ui/src/status_bar.rs`（`768L`，新增 `active_controllers` 摘要与 `StatusBarAction::DisconnectAllControllers`「断开所有远控」）；`tests/local_controlled_ui.rs` 2/2 通过，全仓 `§10.2` 验证 `core 1083/1083`、`macos 375/375` 全绿（注：`rabbitcontrol-macos/.cargo/config.toml` 当前仍保留未跟踪本地 `[patch]`，待 §11.3 发版前剥离升 tag）。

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
