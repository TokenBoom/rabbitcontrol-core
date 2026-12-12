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
| 当前状态 | **另：`rabbitcontrol-win v0.2.17`（2026-12-11，0 行改 core）已发版——Windows 锁屏/UAC/管理员窗口/Ctrl+Alt+Del 远控与鼠标落点修复，Windows CI 全绿，详参 §13。** **四仓全绿正式发版（`rabbitcontrol-core v0.2.78` `b62169c` + `rabbitcontrol-apple-media v0.2.71` `a8b89e9` + `rabbitcontrol-android-media 0.2.78` `18a4570` + `rabbitcontrol-macos v0.2.67` `e01140a`，双平台预编译归档与 macOS 双架构签名公证 DMG 均已正式发布）**：① 本轮 `core v0.2.78` 联合发版正式打包签名发布了 `android-media` 全部 `#8`/`#7`/`#2`/`#9` 改动（含 Phase 2 NDK `AMediaCodec_createInputSurface` 零拷贝硬编下沉、HEVC 硬解防 IDR 风暴与零槽泄漏、ULA/IPv6 双栈归一化与调试日志 ABI v2 JNI，`librabbitcontrol_android-arm64-v8a.so` SHA-256 `1e0a1141...9da5b0e`，已同步评论 `android#55`/`#56`）；② `apple-media v0.2.71` 与 `macos v0.2.67`（`macOS Release #48694252472` 双架构签名公证 DMG）无补丁同步升级锁定 `core v0.2.78`，完整继承 `macos#11`–`#15` 与 S1–S16 真机基准（1080p120 H.264 QUIC **`119.9fps` / E2E `7.89/10.91ms`**、2026×1316@120 HEVC QUIC **`119.7fps` / E2E `7.09/7.87ms`** 零丢帧）；③ 各仓本地门禁（`fmt`/`clippy -D warnings`/`nextest`/`doc-tests`）与全部云端 CI/Release 100% 全绿。详参 §12–§13。 |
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

> 2026-11-20 ~ 2026-11-28 历史实测明细归档于 [docs/archive/TASK-LOG-2026-11.md](docs/archive/TASK-LOG-2026-11.md)；2026-11-30 ~ 2026-12-08 的实测行归档于 [docs/archive/TASK-LOG-2026-12.md](docs/archive/TASK-LOG-2026-12.md)。下表仅保留 2026-12-09 起的近期基线。下表仅保留当前权威有效基线，每行保持精简。

| 指标 / 场景（所属仓库与配置） | 实测结果 | 门槛 / 结论 |
|---|---|---|
| **`rabbitcontrol-android-media` 全量开放 Issue 清零闭环（`#8` `b7323e1` / `#7` `b427510` / `#2` `784601e` / `#1` / `#9` `82c9ca2`，`0.2.77` 锁 `core v0.2.77`，`2026-12-10`）** | **1) 三门禁对抗评审全闭环**：`#9`（Phase 2 NDK `AMediaCodec_createInputSurface` 硬编下沉）经 Gate ① 2 轮（清零 5 Blocker）+ Items 1–4 逐项 Gate ② 六维审（含 `aarch64-linux-android` 符号/死码/所有权检查）+ Gate ③ Fresh 全量终审收敛 **`CLEAN (0 P0 / 0 P1)`**；<br>**2) 本地全量离线门禁（`rabbitcontrol-android-media` `82c9ca2`）**：`cargo fmt --all -- --check` 绿 + `bash -n scripts/build-core-manifest.sh` 绿 + `RUSTFLAGS="-D warnings" cargo clippy --all-targets --locked -- -D warnings` 零警告 + `cargo nextest run --locked --no-fail-fast` **`89 passed, 0 failed`**（较 `784601e` 净增 `+14` 项，含双顺序析构、跨代 ABA、早期故障防丢、单调水位线折叠、VFR 码率控制与中段 HEVC→H.264 降级探测）+ 单进程 `cargo test --locked --lib` **`89 passed, 0 failed`** + `cargo test --doc --locked` **`0 failed`**；<br>**3) 云端 CI（`CI #48582669510`，59s 全绿）**：覆盖 `ubuntu-latest` 全量 Rust 门禁 + `cargo ndk -t arm64-v8a --platform 29 --release` 真机 NDK 链接 + `llvm-readelf` **16 KB ELF 页对齐**校验通过 | `android-media` 0 open issues、三门禁 0 缺陷、89/89 全绿、NDK `arm64-v8a` 16 KB 对齐一次过绿，下游适配登记 `android#55`/`#56` ✅ |
| **`#51` 静态审查全量收口后 macOS 真机基准验证（`rabbitcontrol-macos v0.2.65` `f520617` 锁 `core v0.2.77` `788c1ef` + `apple-media v0.2.70` `a3c2993`，Apple M1 Pro macOS 27.2.1，`1512×982`，AC Power，全 3 项 TCC，`2026-12-10`）** | **1) 生产构建零埋点确认**：`cargo tree -p rc-ui` / `rc-cli` 均无 `bench-metrics`；<br>**2) 合成高熵 QUIC 热路径（`./target/release/rc-cli bench synth --mode quic`，5s，`16 Mbps`，`rtt=0ms`）**：<br>- `1920×1080@120 H.264`：**`119.9 fps`**（`600/600`）、Enc `6.22/6.61 ms`、Dec `1.15/2.09 ms`、**E2E P50/95 = `7.89 / 10.91 ms`**（较历史 `8.11 / 14.38 ms` P95 **−24%**）、`MaxFreeze 12.36 ms`、`drops=0, lost=0`；<br>- `2026×1316@120 HEVC`：**`119.7 fps`**（`600/600`）、Enc `5.44/5.83 ms`、Dec `1.09/1.33 ms`、**E2E P50/95 = `7.09 / 7.87 ms`**（较历史 `7.33–7.41 / 13.54–13.56 ms` P95 **−42%**）、`MaxFreeze 10.73 ms`、`drops=0, lost=0`；<br>**3) S1–S16 全量光学条码硬件基准（`./scripts/macos-dev-run.sh cli --release --features bench-metrics -- bench run --suite all --runs 1 --report /tmp/rc-bench-v0.2.77.json`）**：<br>- `S1-static-idle`：`pres=0`（`0.0 fps, hitch=0.0 ms/s`）；`S2-motion-60`：**`59.1 fps`**、`hitch=6.4 ms/s`、`A1=3.37 / A2=0.00 / A3=0.03 / A4=2.34 ms`、`e2e_presented P50/95 = 23.76 / 28.10 ms`、`sustained_drop=0.0%`；`S3-motion-120`：**`e2e_presented P50/95/99 = 15.98 / 21.50 / 22.85 ms`**、`A4=1.55/8.10 ms`、`sustained_drop=3.6%`（单机同屏双窗 `avg=105.8fps / 1%Low=53.3fps / hitch=66.0ms/s`）；<br>- 鼠标/键鼠与 QUIC：`S4` `step_i2p P50=24.77 ms`；`S5` `126.1 fps` / `drag_equiv_lag P50=26.42 ms`；`S6` `wakeup_ramp P50=140.45 ms`（≤200ms）；`S7` 双击 **`100.0%`**、`click_i2p P50=30.06 ms`；`S8` `wheel_i2p P50=25.19 ms`（≤26ms）、**`delivered=100.0%`**；`S9` **`quic_input_oneway P50/99=0.19/0.38 ms`**、`step_i2p P50=24.66 ms`、**`pointer_accuracy_err P50/95=0.32/0.69 px`**、`131.3 fps / hitch=7.3 ms/s`；`S10` 1kHz 合并率 **`81.8%`**、`131.5 fps / 1%Low=82.0 fps / hitch=2.6 ms/s`；`S11` **`cursor_split_slow P50=3.66 px`**、**`cursor_settle P50=14.35 ms`**、`0.28/0.69 px`；`S12` **`key_i2p 26.15 ms / key_up 27.09 ms`**、`52/52` 零丢键零乱序零粘键；`S13` 组合键修饰准确 **`100.0%`（16/16）**、零粘键；<br>- 音频/剪贴板/混合高压：`S14` 音频 `192 cap / 185 play`、**`push_errors=0`**、`codec_quic P50=0.99 ms`；`S15` 剪贴板 18 组 **`100.0%` 保真**、`detect P50=0.52 ms`、**`roundtrip P50=1.68 ms`**；`S16` **TTFF P50=`150.21 ms`**（≤250ms）、并发高压 `235/235` 零丢键、`131.1 fps / hitch=10.0 ms/s` | 合成 QUIC 零丢帧且 P95 较历史降 24%–42%；S1–S16 核心跟手/精度/零丢键/音频/剪贴板/TTFF 全部优于历史基线并达标（注：本次 `rabbitcontrol-macos` 工作区含未提交本地改动且 `runs=1`；S3 单机双窗 1% Low/Hitch 维持已知单机同屏伪影水平） ✅ |
| **健壮性清单与安全加固全量落地（`rabbitcontrol-core v0.2.74`，闭环 `#46` / `#17` / `#19` / `#28` 遗留项，`2026-12-09`）** | **1) 逐批 + 全仓独立只读对抗评审**：Batch A1+A3、A2、A4、B1+B2、C1+C2、C3+C4、D-a（D1/D3/D4）、D2、D5 及全仓 77 文件跨批终审全部获 **`APPROVED (0 defects)`**（零锁竞争/死锁/重试风暴/阻塞/乱序、零媒体热路径改动、零新增 `unsafe`、全部修改生产文件 `<= 1,228` 行、零内联 `#[test]`）；<br>**2) `rabbitcontrol-core v0.2.74` 本地全量离线门禁**：`cargo fmt --all -- --check` 绿 + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` 零警告 + `cargo nextest run --workspace --no-fail-fast` **`1,846 passed, 0 failed, 2 skipped`**（较 `v0.2.73` 净增 `+24` 项确定性外置回归测试）+ `cargo test --doc --workspace` 18/18 crate 绿 + `RUSTFLAGS="-D warnings" cargo check -p rc-session --features dev-cert` 绿 | 全 15 项逐批与全仓跨批终审 `0 defects`，`1,846 passed` 全绿 ✅ |
|---|---|---|
|---|---|---|
|---|---|---|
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
| **带宽/延迟/FPS/画质联合修复 A/B**（`core v0.2.12` + `macos v0.2.11`，M1 Pro 真机 QUIC+Pacer，3-run 中位） | `typing30_1080p60_hevc_14M`：**17.09→0.60 Mbps (−96.5%)**，E2E **86.18/119.29→9.32/10.68ms (−89%)**，丢帧 **44→0**；`motion_2040x1324_120_hevc_14M`：1% Low **70.1→79.0 (+13%)**，Enc P95 **20.56→12.34ms (−40%)**，E2E **−39%**；120fps HiDPI 默认（`2774×1802 30M`→`2040×1324 14M`）：**31.1→14.0M (−55%)**，`bench codec` Sync **106.1→185.2fps (+74.5%)**；`light15` Y-PSNR p10/p50 **52.7/55.3 dB**（+4.8 dB P10） | A/B 全面达标 & 评审 0 issues ✅ |
| **UDP P2P `34.8 Mbps`/`41 fps`/`52.3 ms` 修复与 16M 合成 QUIC 基准**（`core`+`macos` 本地 `[patch]`，`rc-cli --features bench-metrics` release，`2026×1316@120 HEVC 16M` 5s） | **119.6 fps**（`599/600`），实测 **15.3 Mbps**，Enc P50/P95 **5.36 / 11.69 ms**，Dec P50/P95 **1.17 / 1.29 ms**，E2E P50/P95 **7.33 / 13.56 ms**（`drops=0, h=0, c=0, decerr=0, lost=0`） | fps≥115 / ≤17M / E2E P50<12ms / 0 丢帧 ✅ |
| **大文件全面模块化拆分 + A/B 性能优化复核**（`core` + `macos` `[patch]`，release `--features bench-metrics`，3-run 中位） | **Before**：`codec` 5.20/5.69ms (`189.9fps`)；`inproc` 119.5fps E2E **6.72/13.42ms**；`quic` 119.5fps E2E **7.41/14.17ms**；`mTLS` 66/67µs。<br>**Final（全拆分 + 保留 Opt A，回退 Opt B）**：`codec` **5.16/5.35ms (`194.3fps`)**；`inproc` **119.6fps** E2E **6.61/12.95ms**；`quic` **119.5fps** E2E **7.41/13.54ms**（P95 −0.63ms，Opt A `7.34ms`）；`mTLS` **69/67µs**；零丢帧 (`drops=0, lost=0`) | 全红线零退化，P95/编解码稳中有进，双仓 `>1,200L` 生产文件 **0 个** ✅ |
| **评审 P0/P1/P2 修复后复核**（`core` + `macos` `[patch]`，`rc-cli --features bench-metrics` release 1080p@120 H.264 QUIC 3-run & `rc-net` `mtls_loopback`） | `quic`（3-run 中位）：**119.5 fps**（`599/600`），**13.5 Mbps**，Enc **6.14/12.35ms**、Dec **1.22/2.18ms**、E2E **8.11/14.38ms**（`drops=0, h=0, c=0, decerr=0, lost=0`）；`mtls_loopback`：handshake **0.68ms**，steady-state datagram/control RTT P50 **72µs / 63µs** | E2E P50≤12ms / ≥115fps / 0 丢帧 ✅ |

显著变差时先查 `Cargo.toml` 的 profile 与 `.cargo/config.toml` 是否被改。

| **闭环 `TokenBoom/rabbitcontrol-core` 剩余 5 项实质性 Issue 发版基线（`#16` `#22` `#27` `#45` `#52` + 含 `#49`，`rabbitcontrol-core v0.2.75`，`2026-12-09`）** | **1) 方案双路红队评审 + 7 批逐批独立只读对抗评审 + 全量 155 文件终审**：Batch 1（`#16`）、Batch 2（`#22`）、Batch 3（`#27`）、Batch 4A（`#45` #1–#2）、Batch 4B（`#45` #3–#9）、Batch 4C（`#45` #10 HTTPS）、Batch 5（`#52`）及全量终审全部 **`APPROVED (0 defects)`**；零新增 `unsafe`，`rc-sched` 与媒体低延迟热路径零改动，全仓生产 `.rs` 文件 `#[cfg(test)] <= 14` 行且内联 `#[test]` 为 `0`，`tests_*.rs` 为 `0`，生产引用 `rc_session::testkit` 为 `0`；<br>**2) `rabbitcontrol-core v0.2.75` 本地全量门禁**：`cargo fmt --all -- --check` + `python3 scripts/verify-spec-lock.py`（`TokenBoom/rabbitcontrol-spec v1.0.2`）+ `python3 scripts/build-release-manifest.py --repo-root . --verify-tag v0.2.75` + `RUSTFLAGS="-D warnings" cargo check -p rc-session --features dev-cert` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`（0 警告）+ `cargo nextest run --workspace --no-fail-fast` **`1,866 passed, 0 failed, 2 skipped`（33.765s，较 `v0.2.74`+`#49` 净增 18 项回归测试）** + `cargo test --doc --workspace`（18/18 crate 绿） | 逐批 + 全量终审 0 缺陷，锁竞争/死锁/风暴/阻塞/乱序全清零，`#16 #22 #27 #45 #52` 全闭环 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-core#54`（跨平台 CapsLock `0x3A` 协议语义对齐与可选锁定态同步，`rabbitcontrol-core v0.2.76`，`2026-12-09`）** | **1) 方案双路红队评审（2 轮拦修 13 项阻塞 + 5 项非阻塞）+ 逐批独立只读对抗评审（Batch A1/A2、Batch A3 3 轮）+ 全量终审（2 轮补齐 `Detached` 非 `Streaming` 拦截）**：全部 **`APPROVED (0 defects)`**；`InputEvent` / `HostFlags` / `SessionCommand` / `SessionUpdate` 零破坏，零新增 `unsafe`，媒体低延迟热路径零改动；<br>**2) `rabbitcontrol-core v0.2.76` 本地全量门禁**：`cargo fmt --all -- --check` + `python3 scripts/verify-spec-lock.py`（`v1.0.2`）+ `python3 scripts/build-release-manifest.py --repo-root . --verify-tag v0.2.76` + `RUSTFLAGS="-D warnings" cargo check -p rc-session --features dev-cert` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`（0 代码警告）+ `cargo nextest run --workspace --no-fail-fast` **`1,873 passed, 0 failed, 2 skipped`（33.041s，较 `v0.2.75` 净增 7 项回归测试）** + `cargo test --doc --workspace`（18/18 crate 绿） | 零锁竞争/死锁/风暴/阻塞/乱序/跨线程硬件写竞争，全下游零破坏性编译兼容 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-apple-media#6/#7/#8/#9/#10` 与四仓联合正式发版（`core v0.2.77` `788c1ef` / `apple-media v0.2.70` `a3c2993` / `android-media 0.2.77` `5a534b6` / `macos v0.2.65` `f520617`，`2026-12-10`）** | **1) `rabbitcontrol-apple-media` 5 项 Issue 逐项落地与并发/乱序/ABI Review**：`#6`（`7ff673f` 新增 push/PR CI + `rust-cache` + `concurrency` 并对称升级 `android-media` `fc7f3e1`）、`#8`（`1a33dee` `git rm -r build/` 清理 143 MiB 过期产物 + `.gitignore` + CI 产物防回流门禁）、`#7`（`b356752` 外拆 `proxy.rs`/`net_iface.rs` 8 个内联测试与 `decoder.rs` 17 行钩子 + CI §13.1/§13.2 门禁）、`#9`（`19d1512` `net_iface.rs` 接纳 ULA `fc00::/7`、跳过 `IN6_IFF_CLAT46` 并按稳定地址优先排序）、`#10`（`eae8ed7` 叶子锁 `DEBUG_LOG_DIR_EXPLICIT` 消除 TOCTOU，新增 `rc_debug_log_set_dir` C ABI 与 `rc_runtime_init` `logs_dir` 4 档向后兼容回落，保护老版 iOS `RC_CONFIG_DIR` 不发生路径分叉）；<br>**2) 四仓无补丁本地全量门禁与云端 CI/Release**：<br>- **`rabbitcontrol-core v0.2.77` (`788c1ef`)**：`fmt` + `verify-spec-lock.py` (`v1.0.2`) + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings` + `nextest` **`1,873 passed, 0 failed, 2 skipped`（33.58s）** + 18 crate `doc-tests`；`Core CI #48460678891`（7/7，3m3s）+ `Orchestrator #48461147277`（15s）+ `Finalize #48462276669` 全绿发布（`isDraft=false`，9 份资产齐全，`RabbitControlCore.xcframework.tar.gz` SHA-256 `58b25f41...cce130b`，已回填中文说明）；<br>- **`rabbitcontrol-apple-media v0.2.70` (`a3c2993`)**：无补丁锁 `core v0.2.77`，`fmt`/`bash -n`/`RUSTFLAGS="-D warnings" clippy --workspace --all-targets --locked -- -D warnings`/`nextest` **`105 passed, 0 failed`** + `1 doc-test`；云端 `Apple Media CI #48462456411`（2m43s）+ `Release xcframework #48461187798`（core dispatch 8m12s）& `#48462468335`（`v0.2.70` 缓存命中仅 **1m20s**）全绿发布并回填中文说明；<br>- **`rabbitcontrol-android-media 0.2.77` (`5a534b6`)**：无补丁锁 `core v0.2.77`，`fmt`/`bash -n`/`clippy --all-targets --locked -D warnings`/`nextest` **`60 passed, 0 failed`** + `doc-tests`；云端 `Release Android Native Runtime #48461187837`（4m46s）& `CI #48461949162`（2m46s，含 NDK `arm64-v8a` 16 KB 对齐）双绿；<br>- **`rabbitcontrol-macos v0.2.65` (`f520617`)**：无补丁锁 `core v0.2.77` + `apple-media v0.2.70`，同步 `tauri.conf.json` 与 `docs/MACOS_CLIENT_CAPABILITIES.md`；本地 `fmt`/JS `node --check`/`validate.js`/零 `.innerHTML`/`bash -n`/`RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings` + `nextest` **`711 passed, 0 failed, 35 skipped`** + **`4 doc-tests`**；云端 `macOS CI #48462909328` 与 `macOS Release #48462989688`（`arm64` 9m23s + `x86_64` 9m36s + `Publish` 8s）全绿发布 5 份双架构签名公证 DMG 并回填中文说明；已更新下游 `TokenBoom/rabbitcontrol-ios#29` 锁定 `v0.2.77` 与精确 SHA-256 | 四仓无补丁 CI/Release 100% 全绿，`apple-media#6–#10` 全闭环，`ios#29` 已对齐精确版本号与 SHA-256 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-macos#11`（`rc-host-agent` 快速用户切换并发双实例互斥交接、`9901` 自动重试恢复、事件驱动 `poll(2)` IPC 与 DAG 锁架构重构，`rabbitcontrol-macos` `main` `e3baebb`，`2026-12-10`）** | **1) 方案二轮对抗审查 + Items 1–4 逐项审查 + 全量 21 文件 3 轮只读红队终审**：全部 **`APPROVED — 100% CLEAN`**（零锁竞争、零死锁、零风暴、零阻塞、零乱序、媒体低延迟热路径零改动、`rc-ui` 零 `unsafe`、全部修改/新增生产文件 `<= 907` 行且 `#[cfg(test)] <= 14` 行）；<br>**2) `rabbitcontrol-macos` (`e3baebb`) 无补丁本地全量门禁与云端 CI**：`cargo fmt --all -- --check` + 全量 JS `node --check` / `validate.js` / `terminal.js` 零 `.innerHTML` + `bash -n scripts/package-macos.sh` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`（0 警告）+ `cargo nextest run --workspace --no-fail-fast` **`723 passed, 0 failed, 35 skipped`（13.13s，较 `v0.2.65` 净增 `+12` 项确定性并发/锁交接/自愈/停机回归测试）** + `cargo test --doc --workspace` **`4 passed, 0 failed`**；云端 `macOS CI #48472574552` 绿（13s）；同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md` | 逐项 + 3 轮终审 0 缺陷，本地 `723 passed + 4 doc-tests` 与云端 `macOS CI #48472574552` 全绿，`macos#11` 闭环 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-macos#12`（W2 文件传输：`ConflictPolicy` 冲突确认弹窗、`session_poller` 进度合并、`rAF` 增量队列、零强制布局、防抖刷新、勾选保留与 FIFO `mkdirTimers`，`rabbitcontrol-macos` `main` `f4583e5`，`2026-12-10`）** | **1) 方案二轮对抗审查（拦修 3 Blocker + 5 High + 5 Medium）+ Items 1–3 逐项六维评审（拦修 11 项）+ 全量 Diff 2 轮红队终审（拦修 `tool.forbidden` 跨端优先竞态）**：全部 **`APPROVED — 100% CLEAN`**（零锁竞争、零死锁、零风暴、零阻塞、零乱序、媒体热路径零改动、`rc-ui` 零 `unsafe`、零 `.innerHTML`、所有生产文件 `<= 1,177` 行）；<br>**2) `rabbitcontrol-macos` (`f4583e5`) 无补丁本地全量门禁与云端 CI**：`cargo fmt --all -- --check` + 全量 JS `node --check` / 零 `.innerHTML` + `bash -n` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`（0 警告）+ `cargo nextest run --workspace --no-fail-fast` **`727 passed, 0 failed, 35 skipped`（12.71s，较 `#11` 净增 `+4` 项 Rust/Node 回归测试含 `file_transfer_w2_ui.rs`）** + `cargo test --doc --workspace` **`4 passed, 0 failed`**；云端 `macOS CI #48479688386` 绿（17s）；同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md` | 逐项 + 全量终审 0 缺陷，本地 `727 passed + 4 doc-tests` 与云端 `macOS CI #48479688386` 全绿，`macos#12` 闭环 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-macos#13`（会话/窗口：清除真实会话 Mock 分辨率预设、拆分 `ScaleFactorChanged` 跨 DPI 同步、`session://fullscreen-changed` 每窗口去重与主线程零内联 `LayerLease` 析构，`rabbitcontrol-macos` `main` `3ab2465`，`2026-12-10`）** | **1) 方案二轮对抗审查（拦修 4 High + 2 Medium）+ Items 1–3 逐项六维评审（拦修 8 项）+ 全量 Diff 红队终审一次通过**：全部 **`APPROVED — 100% CLEAN`**（零锁竞争、零死锁、零风暴、零阻塞、零乱序、媒体热路径零改动、`rc-ui` 零 `unsafe`、零 `.innerHTML`、所有生产文件 `<= 1,196` 行）；<br>**2) `rabbitcontrol-macos` (`3ab2465`) 无补丁本地全量门禁与云端 CI**：`cargo fmt --all -- --check` + 全量 JS `node --check` / 零 `.innerHTML` + `bash -n` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`（0 警告）+ `cargo nextest run --workspace --no-fail-fast` **`732 passed, 0 failed, 35 skipped`（13.18s，较 `#12` 净增 `+5` 项 Rust/Node 回归测试含 `session_window_issue13_ui.rs`）** + `cargo test --doc --workspace` **`4 passed, 0 failed`**；云端 `macOS CI #48484352936` 绿；同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md` | 逐项 + 全量终审 0 缺陷，本地 `732 passed + 4 doc-tests` 与云端 `macOS CI #48484352936` 全绿，`macos#13` 闭环 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-macos#14`（被控端自定义验证码 `8..=64` 前后端强校验、4 处写路径拦截、3 处历史加载 fail-closed 与前端弹窗安全交互，`rabbitcontrol-macos` `main` `847400d`，`2026-12-10`）** | **1) 方案二轮对抗审查 + Items 1–2 逐项六维评审（Item 2 拦修过期快照 `pendingApproval=null` 误关抢占审批弹窗与不可字符串化异常卡死弹窗 2 项）+ 全量 Diff 终审一次通过**：全部 **`APPROVED — 100% CLEAN`**（零锁竞争、零死锁、零风暴、零阻塞、零乱序、媒体热路径零改动、`rc-ui` 零 `unsafe` + `#![deny(missing_docs)]`、零 `.innerHTML`、所有生产文件 `<= 1,062` 行）；<br>**2) `rabbitcontrol-macos` (`847400d`) 无补丁本地全量门禁与云端 CI**：`cargo fmt --all -- --check` + 全量 JS `node --check` / 零 `.innerHTML` + `bash -n` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`（0 警告）+ `cargo nextest run --workspace --no-fail-fast` **`740 passed, 0 failed, 35 skipped`（13.71s，较 `#13` 净增 `+8` 项 Rust/Node 回归测试含 `host_password_tests.rs` 与 `host_password_issue14_ui.rs`）** + `cargo test --doc --workspace` **`4 passed, 0 failed`**；云端 `macOS CI #48488456366` 绿；同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md` | 逐项 + 全量终审 0 缺陷，本地 `740 passed + 4 doc-tests` 与云端 `macOS CI #48488456366` 全绿，`macos#14` 闭环 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-macos#15`（全量 21 项审计总账：3 项已修复核实 + 17 项全面落地加固 + C1 拆至 `core#56`，`rabbitcontrol-macos` `main` `2412421`，`2026-12-10`）** | **1) 方案两轮红队评审 + Items 1–4 逐项六维评审 + 全量 52 文件 Diff 终审一次通过**：Item 1（A1–A6，拦修 `macos_host_mute` 订阅后默认设备 TOCTOU）、Item 2（A8–A10，拦修 `step==0` 空转与奇偶 MBP Retina 分辨率 `.to_even()` 对齐）、Item 3（B1–B5，拦修取消在途并发竞态与镜像 HTTP 200 HTML 回退）、Item 4（C2/C4/C5，拦修缺失 Root CA 指纹 fail-open、`tlsLeafFingerprintSha256` 混用、慢探测放弃卡死按钮与后台 `gate://status` 覆盖端口 3 项）及 Gate ③ 全量 Diff 终审全部 **`APPROVED — 100% CLEAN`**（零锁竞争/死锁/风暴/阻塞/乱序，媒体低延迟热路径零改动，`rc-ui` 零 `unsafe` + `#![deny(missing_docs)]`，零 `.innerHTML`，所有生产文件 `<= 1,198` 行，32 处原始 `acquire_file_lock` 全部清零）；<br>**2) `rabbitcontrol-macos` (`2412421`) 无补丁本地全量门禁与云端 CI**：`cargo fmt --all -- --check` + 全量 JS `node --check` / 零 `.innerHTML` / 零内联 `<script>` + `bash -n scripts/*.sh` + 全仓生产文件 `<= 1,200` 行与零内联 `#[test]` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`（0 警告）+ `cargo nextest run --workspace --no-fail-fast` **`762 passed, 0 failed, 35 skipped`（13.86s，较 `#14` 净增 `+22` 项确定性 Rust/Node 回归测试）** + `cargo test --doc --workspace` **`4 passed, 0 failed`**；云端 `macOS CI #48499974679` 绿；同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md` 并创建 `TokenBoom/rabbitcontrol-core#56` 跟踪 C1 跨平台加密存储 | 逐项 + 全量终审 0 缺陷，本地 `762 passed + 4 doc-tests` 与云端 `macOS CI #48499974679` 全绿，`macos#15` 闭环 ✅ |
| **`rabbitcontrol-macos v0.2.66` 正式发版（`6d055f0`，锁定 `core v0.2.77` + `apple-media v0.2.70`，集成闭环 `macos#11`–`#15`，`2026-12-10`）** | **1) 跨提交累计发版评审**：Fresh 独立评审员审计 `v0.2.65..HEAD` 全部 5 笔提交（99 文件、`+12,419 / -2,199`）跨提交交互、DAG 锁序、依赖/打包与六维并发安全，一次通过 **`RELEASE REVIEW APPROVED — READY FOR v0.2.66`**；<br>**2) 无补丁本地全量门禁与云端 CI/Release**：`Cargo.toml` / `tauri.conf.json` / `Cargo.lock` / `MACOS_CLIENT_CAPABILITIES.md` 同步升至 `0.2.66`，本地 `fmt` + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings`（0 警告）+ `nextest` **`762 passed, 0 failed, 35 skipped`（13.47s）** + **`4 doc-tests`** 全绿；云端 `macOS CI #48501491230` 绿；打标 `v0.2.66` 触发 `macOS Release #48501606821`（`Build DMG (x86_64)` 9m5s + `Build DMG (arm64)` 10m16s + `Publish GitHub Release` 10s）全绿发布 5 份双架构签名公证资产（`isDraft=false`，`publishedAt: 2026-12-10T08:17:38Z`，已回填中文 Release Notes） | 累计终审 0 缺陷，无补丁本地门禁 + 云端 CI & 双架构公证 Release 全绿发布 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-android-media#8`（`init_runtime` 接入 `core v0.2.74` `debug_log::set_debug_log_dir_override`、冷启动失败零污染与 ABI v2 增量调试日志 JNI，`rabbitcontrol-android-media` `main` `b7323e1`，`2026-12-10`）** | **1) 方案三轮红队评审（拦修 6 Blocker + 跨模块单测锁序）+ Items 1–2 逐项六维评审（Item 1 拦修 `INIT_LOCK` 并发冷启动与重入入参校验一致性）+ Gate ③ Fresh 全量 Diff 终审**：全部 **`APPROVED — 100% CLEAN`**（零锁竞争/死锁/风暴/阻塞/乱序，媒体低延迟热路径零改动，零新增 `unsafe`，全量新增 4 处 JNI 均经 `ffi_guard` 双层 `catch_unwind`，`CORE_ABI_VERSION = 2` 不变，零内联 `#[test]`，单文件 `<= 1,065` 行）；<br>**2) `rabbitcontrol-android-media` (`b7323e1`) 无补丁本地全量门禁与云端 CI**：`cargo fmt --all -- --check` + `bash -n scripts/build-core-manifest.sh` + `RUSTFLAGS="-D warnings" cargo clippy --all-targets --locked -- -D warnings`（0 警告）+ `cargo nextest run --locked --no-fail-fast` **`65 passed, 0 failed`（1.62s，净增 `+5` 项独立回归单测）** + 单进程 `cargo test --locked` **`65 passed, 0 failed`** + `cargo test --doc --locked`；云端 `CI #48508949378`（含 NDK `arm64-v8a` release `.so` 构建与 16 KB ELF 页对齐校验）全绿 | 逐项 + 全量终审 0 缺陷，本地 `65 passed` 与云端 `CI #48508949378` 全绿，`android-media#8` 闭环 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-android-media#7`（Android ULA/IPv6 网卡快照透传、LAN 外部节点双栈/zone 归一化、被控端 `[::]:9901` 双栈监听与 `displayAddr` 格式化，`rabbitcontrol-android-media` `main` `b427510`，`2026-12-10`）** | **1) 方案两轮红队评审（拦修 4 Blocker）+ Items 1–3 逐项六维评审（Item 2 拦修 `%zone` 含 `:`/`/` 与 Path B `+` 号端口、Item 3 拦修 `TempDirGuard` 与 `default_host_listen_addr` 回归断言）+ Gate ③ Fresh 全量 Diff 终审**：全部 **`APPROVED — 100% CLEAN`**（零锁竞争/死锁/风暴/阻塞/乱序，媒体热路径零改动，零新增 `unsafe`，`CORE_ABI_VERSION = 2` 不变，零新增内联 `#[test]`，单文件 `<= 1,054` 行）；<br>**2) `rabbitcontrol-android-media` (`b427510`) 无补丁本地全量门禁与云端 CI**：`cargo fmt --all -- --check` + `bash -n scripts/build-core-manifest.sh` + `RUSTFLAGS="-D warnings" cargo clippy --all-targets --locked -- -D warnings`（0 警告）+ `cargo nextest run --locked --no-fail-fast` **`68 passed, 0 failed`（1.64s，净增 `+3` 项独立 IPv6/ULA 回归单测 `src/runtime/ipv6_tests.rs`）** + 单进程 `cargo test --locked` **`68 passed, 0 failed`** + `cargo test --doc --locked`；云端 `CI #48513387203`（含 NDK `arm64-v8a` release `.so` 构建与 16 KB ELF 页对齐校验）全绿 | 逐项 + 全量终审 0 缺陷，本地 `68 passed` 与云端 `CI #48513387203` 全绿，`android-media#7` 闭环 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-android-media#2`（Android NDK `AMediaCodec` 高分 HEVC 硬解输入出队预算加固、负值错误即时重建、零输入槽泄漏 + `max-input-size` 自愈、`CodecOutputDrainer` Condvar 丢唤醒死锁修复与同钟诊断观测，`rabbitcontrol-android-media` `main` `784601e`，`2026-12-10`）** | **1) 方案两轮红队评审（拦修 5 Blocker：移除 0-byte `queueInputBuffer` 风险、补齐 `flush_codec_internal` 防空指针解引用、`THROTTLE_UNSET = u64::MAX` 消哨兵碰撞、拆 `decoder_ops.rs` 控行数与无全局锁单测）+ Items 1–3 逐项六维评审（Item 2 拦修 Android `private_interfaces` / `unused_imports` 与 `CodecOutputDrainer::stop_and_join` Condvar 丢唤醒死锁、Item 3 补齐 15 字段 ABI v2 JSON 契约校验）+ Gate ③ Fresh 全量 Diff 终审**：全部 **`APPROVED — 100% CLEAN`**（零锁竞争/死锁/风暴/泄漏，P 帧 `12ms < 16.67ms` 不撑爆 60fps 异步队列，关闭调试日志热路径零分配，`CORE_ABI_VERSION = 2` 不变，单文件 `<= 999` 行）；<br>**2) `rabbitcontrol-android-media` (`784601e`) 无补丁本地全量门禁与云端真实 NDK CI**：`cargo fmt --all -- --check` + `bash -n scripts/build-core-manifest.sh` + `RUSTFLAGS="-D warnings" cargo clippy --all-targets --locked -- -D warnings`（0 警告）+ `cargo nextest run --locked --no-fail-fast` **`75 passed, 0 failed`（1.65s，净增 `+7` 项跨平台确定性回归单测）** + 单进程 `cargo test --locked` **`75 passed, 0 failed`** + `cargo test --doc --locked`；云端 `CI #48517684449`（含 Android NDK `28.2.13676358` `arm64-v8a` release `.so` 一次编译通过 + 16 KB ELF 页对齐校验）全绿 | 逐项 + 全量终审 0 缺陷，本地 `75 passed` 与云端真实 NDK `CI #48517684449` 全绿，`android-media#2` 闭环 ✅ |
| **四仓无补丁联合正式发版（`core v0.2.78` `b62169c` / `apple-media v0.2.71` `a8b89e9` / `android-media 0.2.78` `18a4570` / `macos v0.2.67` `e01140a`，`2026-12-11`）** | **1) `rabbitcontrol-core v0.2.78` (`b62169c`)**：本地 `fmt` + `verify-spec-lock.py` (`v1.0.2`) + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings`（0 代码警告）+ `nextest`（0 failed）+ 18 crate `doc-tests` 全绿；云端 `Core CI #48692358083`（7/7，3m21s）+ `Core Release Orchestrator #48692852108`（13s）+ `Finalize Core Release #48693357439/#48693810608` 全绿正式发布（`isDraft=false`，9 份资产齐全，含打包 `android-media #8/#7/#2/#9` 的 `librabbitcontrol_android-arm64-v8a.so` 9,268,544 B `sha256:1e0a1141...9da5b0e` 与 `RabbitControlCore.xcframework.tar.gz` `sha256:c9856af5...cc8a08e`，已回填中文 Release Notes）；<br>**2) `rabbitcontrol-apple-media v0.2.71` (`a8b89e9`)**：无补丁锁 `core v0.2.78`，本地 `fmt` + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets --locked -- -D warnings` + `nextest --locked` + `1 doc-test` 全绿；云端 `Release xcframework #48692886882`（core dispatch 6m34s + 17s）、`Apple Media CI #48693161254`（3m44s）与 `Release xcframework #48693729862`（`v0.2.71` 1m54s + 22s）全绿发布并回填中文说明；<br>**3) `rabbitcontrol-android-media 0.2.78` (`18a4570`)**：无补丁锁 `core v0.2.78`（仅保留 16 KB ELF 页对齐 `.cargo/config.toml`），本地 `fmt` + `bash -n` + `clippy --all-targets --locked -D warnings` + `nextest --locked` + `doc-tests --locked` 全绿；云端 `Release Android Native Runtime #48692888106`（core dispatch 3m18s + 10s，NDK `arm64-v8a` + 16 KB ELF 对齐 + 零私钥扫描 + ECDSA P-256 签名清单）& `CI #48693166508`（2m51s）双绿；已向 `TokenBoom/rabbitcontrol-android#55` & `#56` 同步评论 `v0.2.78` Release 链接与精确 SHA-256；<br>**4) `rabbitcontrol-macos v0.2.67` (`e01140a`)**：无补丁锁 `core v0.2.78` + `apple-media v0.2.71`，同步 `tauri.conf.json` 与 `docs/MACOS_CLIENT_CAPABILITIES.md`；本地 `fmt`/JS `node --check`/`validate.js`/零 `.innerHTML`/`bash -n`/`RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings` + `nextest`（0 failed）+ **`4 doc-tests`** 全绿；云端 `macOS CI #48694171106`（16s）与 `macOS Release #48694252472`（`arm64` 4m37s + `x86_64` 5m13s + `Publish` 8s）全绿发布 5 份双架构签名公证 DMG（`isDraft=false`，已回填中文 Release Notes） | 四仓无补丁本地门禁与云端 CI/Release 100% 全绿，`android-media #8/#7/#2/#9` 正式落入 `core v0.2.78` 签名产物并同步通知 `android#55/#56` ✅ |

---

## 13. 过程记录（近期）

> 2026-11-20 ~ 2026-11-28 完整历史过程记录与排错日志已无损归档至 [docs/archive/TASK-LOG-2026-11.md](docs/archive/TASK-LOG-2026-11.md)。
> 2026-11-28 ~ 2026-12-08 过程记录已无损归档至 [docs/archive/TASK-LOG-2026-12.md](docs/archive/TASK-LOG-2026-12.md)。

### 已归档里程碑速览（2026-11-20 ~ 2026-11-28）
- **Phase A–C / T01–T12 / M1 Gate**：完成基础协议与 `rc-sched`（`max_in_flight=2`）、macOS SCK `FrameMailbox` + VT 编解码 + Metal 零拷贝呈现，真实 1080p60 60s 环回达 P50 11.28ms / 70fps 全项通过。
- **M2 / T13–T22（会话、鉴权、输入、剪贴板、托盘与 Tauri UI）**：落地 `rc-session`、`rc-net` urgent 输入独立流与 NAT rebind、`rc-host-macos`、PBKDF2 鉴权与审批、剪贴板同步、`rc-ui` 一体端及 2h soak 0 崩溃闭环。
- **全功能与 ECC PKI/mTLS（M3–M9）**：补齐 `rc-audio`、W2 文件传输 / W3 多 PTY 终端（Owner/Guest 隔离）/ W4 端口转发、P2P v2.1 + `Relay-first 400ms` + Make-Before-Break，以及全链 ECDSA P-256 PKI、Ed25519 PoP 自控与 `:21117` 强制 mTLS。
- **多仓解耦与统一错误规范**：拆分 `TokenBoom` 独立仓库（`rabbitcontrol-spec v1.0.1` / `core` / `apple-media` / `macos` / `server` / `android`），通过 4 个 IoC 注册口保持 `core` 零平台依赖。
- **流畅度与多端协作专项（2026-11-28）**：根治 120Hz 微增量像素滚轮（`0% → 100%` 交付）、整体流畅度、`#6` 硬件上报、`#7/#8` 多控制端「被控中」全端同步与弹窗接管、`#11` 原生分辨率保护。

### 近期记录（2026-11-28 ~ 2026-11-29）

- **2026-12-09 — 健壮性清单与安全加固（`rabbitcontrol-core v0.2.74`，闭环 `#46`、`#17`、`#19` 及 `#28` 遗留项）**：
  - **1) Batch A（停机、时钟与背压）**：统一 `SessionLoopState`（`ReturnErr` 收口至 `shutdown(false)` 跳过断连锁屏）与 `ClientSession::tick`（`post_poll_tick` 错误走 `stop_with`）；`ReconnectPhase::AwaitingVerdict` 增 10s 应用层超时及旧时钟回拨重锚；拆立三域无饱和时钟（`clock32` 自然回绕媒体钟 + `SessionClock64` 控制面单调钟 + `probe_clock64` 无饱和跨端探测钟），彻底根治 71.58 分钟 `u32::MAX` 饱和停表与重连/探活/HUD 失灵；`relay_transport::RxQueue::push_reliable` 改 15s `wait_timeout` + `guard.closed` 即刻返回，超时先入队 `RELAY_RX_STALLED_REASON` 再调 `shutdown_handle.shutdown()` 双向拆链。
  - **2) Batch B（除零与零生产 spawn panic）**：`RuntimePathMonitor` 夹紧 `min_samples.max(1)` 并保护空样本；`rc-net` `QuicTransport` 改 `try_spawn_named` + `shutdown_quic_workers` 7 步防死锁回滚；`rc-client-core` 新增 RAII `CancelBridgeGuard` 替换 4 处裸 `thread::spawn`，6 处生产 `scope.spawn` 改 `Builder::spawn_scoped`（显式 `drop(tx)` 防止 `dual_track` 悬挂），`HostHandle` 线程派生返回 `Err`。
  - **3) Batch C（`#19` 加固、有界采样、更新中转与口令快照）**：`rc-session::generate_session_id()` 用 `OsRng` 生成高熵非零 `u64`；`ConnectionApprover::requires_user_approval()` fail-closed 默认 `true`（仅 `AutoApprover` 覆写 `false`）；`HostSession` 校验规范化 `last_peer_ip`（`(Some, None)` fail-closed）并在同候选第 2 次失败 `ReconnectRequest` 时踢出候选；`input_one_way_samples` 4096 环形覆写；`HostUpdateWorker` `awaiting_relay` 增 300s 超时与统一字段清理，`ControllerUpdateRelay` 在未启用兜底/非法镜像早退时排队发 `UpdateChunkAbort` + 本地 `Failed`（未武装仍静默）；`PasswordState` / `AuthRuntimeState` 锁内维护 `version` 并同锁更新外部 `AtomicU64`，读写原子配对零撕裂。
  - **4) Batch D（终端/信令/抖动/探测与 `#17` §2/§4）**：`TerminalClientEngine` 单一 FIFO 保因果序 + 独立 64 帧控制配额 + 队尾同 `term_id` `Resize` 合并；`signal_client` 按 `session_id` / `wol_*` / 建连类 wire 码（含 `peer_not_found`/`peer_busy`/`relay_capacity_exceeded`/`relay_token_error`）+ 最小 `enqueued_seq` 精确路由，非踢线瞬断且剩余预算 `>=3s` 时经 `status_cv` + `connected_epoch` 等待重连单次重发（遇停机/`auth.*`/`account.*`/`device.*`/`pki.cert_revoked` 即刻退出）；`Backoff::delay_before_with_jitter` 提供 ±20% `u128` 安全夹紧抖动；`HardwareCapsStore` 20s 租约 + `generation` 围栏 + 2 次超时仅内存降级；`debug_log::set_debug_log_dir_override`、`lan_discovery` 平台 mDNS 失败降级内置后端、`BoundedInputQueue` 键鼠抬起释放保护（+64 弹性上限）与 `HostHandle::spawn_cancelable`（25×100ms 9901 绑定重试）。
  - **5) 下游三仓联动与评审闭环**：
    - `rabbitcontrol-android-media`（`1d037fd` + `8d15941`，`0.2.74`，60 unit tests + doc-tests 绿）：`[profile.release]` 改 `panic = "unwind"`，新增 `src/ffi_guard.rs` 对全部 44 个 `pub extern "system"` JNI 入口实施双层 `catch_unwind`（提取/日志/Drop 全入内层保护、`writeln!` 替 `eprintln!`、256 字符截断与敏感词脱敏、固定 `UiError.detail`、先查 `exception_check()`、非空 JSON 查询入口安全降级 `"{}"`/`"[]"`），`src/runtime/session.rs` 切换 `SessionHandle::try_spawn_with_surface`；独立复审 2 轮收敛至 `APPROVED (0 defects)`；在 `core v0.2.74` 发版前合入 `main`，确保随 `v0.2.74` 产出的 `librabbitcontrol_android-arm64-v8a.so` 首次即携带 `ffi_guard` + `panic = "unwind"`。
    - `rabbitcontrol-apple-media`（`233424e`，`v0.2.67`）：锁 `core v0.2.74`，`fmt` / `clippy -D warnings` / `nextest` / `doc-tests` 全绿，`Release xcframework`（`#48225992132` 与 `#48226141154`）均绿并正式发布 `v0.2.67`（`isDraft=false`）。
    - `rabbitcontrol-macos`（`1470fc6` + `9c08a0e` + `19a4ede`，`v0.2.64`）：锁 `core v0.2.74` + `apple-media v0.2.67`（零菱形依赖）；`activate_session_with_cfg` 在变更 `slot` 前通过 `try_spawn_with_surface` 原子启动并清理 `connecting_epoch`；6 处生产裸 `std::thread::spawn` 全改命名 `Builder::spawn` + 安全回退/上抛；`rc-cli` 接入 `rc_session::generate_session_id()`、三域无饱和时钟、`backoff_jitter_seed` 与 `allow_passwordless_resume = !approver.requires_user_approval()`；同步 `tauri.conf.json` 版本与 `docs/MACOS_CLIENT_CAPABILITIES.md` 并拆出 `preallocate_metal_layer_for_session` 至 `session_teardown.rs` 满足 1200 行门禁；独立复审 `APPROVED (0 defects)`，本地 `fmt` / JS / `clippy -D warnings` / `nextest` / `doc-tests` 全绿。
  - **6) 全仓评审、云端 CI/Release 与 Issue 闭环**：10 轮 `core` + 2 轮 `android-media` + 1 轮 `macos`（共 13 轮独立只读对抗评审）全部收敛至 `0 defects`；云端流水线全绿：`Core CI #48224542159`、`Core Release Orchestrator #48225950701`、`Finalize Core Release #48226460429/#48226817724`（`v0.2.74` Release `isDraft=false`，9 份资产齐备）、`apple-media #48225992132/#48226141154`（`v0.2.67` Release `isDraft=false`）、`android-media CI #48225928165/#48226159388` & `Release #48225994480`、`macOS CI #48227445245`；已关闭 `TokenBoom/rabbitcontrol-core#46`、`#17`、`#19` 并在 `#28` 补充收尾记录。

- **2026-12-09 — 闭环 `TokenBoom/rabbitcontrol-core#49`（死代码清理、文档对齐与防御校验 6 项，合入 `core main`，暂不单独打 tag）**：
  - **1) `rc-sched`（`crates/rc-sched/src/{lib,tests}.rs`、`crates/rc-pipeline/src/host/mod.rs`、`crates/rc-loopback/src/fake.rs`、`docs/reference/impl/20-crate-contracts.md`）**：移除永不累加的 `consecutive_drops`、恒为 `false` 的 `Scheduler::take_keyframe_request()`、`SchedulerConfig.idr_request_threshold` 与 `SchedulerStats.keyframe_requests`（同步清理 `HostPipeline` 与 `fake.rs` 死调用，保留 `ControllerPipeline::take_keyframe_request` 与全部调度决策逻辑 100% 不变），全面对齐 R1/R5/Decision::Drop 及契约文档，并补齐 `Budget` 分支丢弃 IDR `needs_keyframe == true` 单测。（注：后续 `rabbitcontrol-win` 升级至下一 `core` tag 时同步删去 `rc-cli/src/cmd/loopback.rs:181` 的 `stats.keyframe_requests` 打印。）
  - **2) `rc-client-core/src/codec_selector/mod.rs`**：删除私有只写不读字段 `HostCodecNegotiator.last_plan` 及其 3 处冗余 `CodecPlan::clone()`。
  - **3) `rc-client-core/src/auth_client/tls_wire.rs` + `tests/http_and_wire.rs`**：`resolve_cert_expiry_unix_sec` 入口无条件复用 `Identity::certs_from_pem(&issued.cert_pem)` 校验非空且无空 DER 块（非法返回 `AuthClientError::Tls`，杜绝损坏响应覆写本地合法设备证书），移除无用 `BufReader` 导入，新增 7 类非法 PEM + 3 条合法过期路径单测。
  - **4) `rc-loopback/src/lib.rs`**：删除 `:477-481` 死变量 `displayed_full` 及错位注释，保留报告统计口径不变。
  - **5) `rc-types/src/{pixel,pixel_tests}.rs`**：`PixelFormat::min_buffer_size` `Nv12`/`I420` 改为 `w*h + 2*ceil(w/2)*ceil(h/2)`（全程 `saturating_*` 零溢出，偶数宽高与原 `w*h*3/2` 等价，奇数宽高匹配真实 4:2:0 平面字节数），修复 `:28` 悬空 `[PixelFormat::plane_dims]` 文档链接，新增奇数/零维/`u32::MAX` 单测。
  - **6) `rc-render/src/{cursor,cursor_tests}.rs`**：`CursorShape::validate` 改为 `checked_mul` 防止 32/64 位尺寸乘法溢出/回绕，新增 `u32::MAX × u32::MAX` 溢出拒绝单测。
  - **7) 评审与验收**：6 项逐项独立评审 + 1 轮全量终审均 `APPROVED (0 defects)`；本地 `fmt` + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings` + `nextest`（**`1,848 passed, 0 failed, 2 skipped`**）+ `doc-tests` 18/18 + `dev-cert` 全绿。

- **2026-12-09 — 闭环 `TokenBoom/rabbitcontrol-core` 剩余 5 项实质性 Issue（`#16` `#22` `#27` `#45` `#52`，发版 `v0.2.75`，`#54` CapsLock 延后）**：
  - **1) Batch 1（`#16` 文件传输安全与体验闭环）**：`rc-tools` 新增 `ConflictPolicy`（默认 `Fail`，支持 `Fail`/`Overwrite`/`AutoRename`，向后兼容 serde wire 格式）；落盘前关闭临时文件句柄并用原子 `fs::hard_link`（及不支持硬链文件系统安全回退）防止覆写竞态；UTF-8 安全 255 字节 `NAME_MAX` 自动重命名；错误/取消立即清理 `.rcpart`；`FileClientEngine` 上传/下载统一纯时间门控 `<= 10 Hz` 进度回报（终态立即上报）且 `FileClientWorker` 在 `poll_outgoing` 后即刻排空 `local_events`；独立评审 `APPROVED (0 defects)`。
  - **2) Batch 2（`#22` 局域网防伪造与 `fatal_mtls` 防 DoS）**：`MdnsPeerCache` 增源 IP 归属校验（IPv4/IPv6 防跨族/跨源伪造、阻断跨族 `fe80::` 投毒、仅授权 Goodbye 可淘汰、容量上限）与 `PeerTable` 遗留多播冲突拦截；`dial_lan_direct_quic` 通过 `is_local_mtls_config = matches!(e, rc_types::Error::InvalidConfig(_))` 区分本地 mTLS 配置错误与不可信局域网对端证书/SAN 错配，局域网伪造被拒时不毒化 `fatal_mtls` 以保留回退权威 P2P/Relay 能力，而直连权威 P2P/TCP-P2P/Relay 证书错配仍严格 fail-closed；同步对齐 `owner_mtls_routing.rs` 集成测试；独立评审 2 轮收敛 `APPROVED (0 defects)`。
  - **3) Batch 3（`#27` P2P 严格鉴权与移除 UDP P2P v1）**：彻底移除 UDP P2P v1 无鉴权回退，强制 32-hex `punch_secret` 校验（先于冷却/建 socket/延迟）与 RCP2 v2；`p2p/rx.rs` 将 Host 非 RCP2 分包交接严格收窄至 `from_confirmed`；独立评审 `APPROVED (0 defects)`。
  - **4) Batch 4A–4C（`#45` 全套 10 项安全加固）**：
    - **4A（#1 Zeroize + #2 脱敏 `Debug`）**：`rc-session` 引入 `zeroize = "1"`，覆盖全量密钥/口令/Token DTO 与运行时持有者（`AuthSessionManager`/`CertManager`/`RcOwnerTicketSigner`/`ClientSession`/`HostSession`/`ClientAuthenticator`/`HostAuthenticator`/`PunchAuthMode`/`ArbitrationShared`/`PasswordState`/`AuthRuntimeState`/`SharedState`）的 `Zeroize`/`Zeroizing`/`Drop` 清零；全量敏感类型实现脱敏 `Debug`（含 `try_lock()` 防嵌套日志死锁，`DisplayControlMsg` 用 `RedactedSecret`）；独立评审 2 轮 `APPROVED (0 defects)`。
    - **4B（#3–#9 加固）**：控制端（`commands.rs`）与被控端（`host_worker.rs`）双端 `is_newer_version` 防降级 + 可注入 `UpdatePackageVerifier` IoC 与基于 `ring` 的 `verify_file_sha256_and_ecdsa_p256`（在唯一安装出口 `host_relay.rs` `install_verified_update` 前强制校验）；`StillTileRefine` QOI RLE 内存放大守卫与 `StillRefineReceiver` 网格上限 fail-closed；`OwnerTicket` / `AuthSessionManager` 时钟回拨 `u64::MAX` fail-closed（拒绝持久化永不过期凭据）；`HostAuthenticator` 改为只读预查 `OwnerReplayCache::contains`、PoP 验签通过后再原子 `insert_if_new`；`proxy::is_loopback_target` 防遗留八/十六进制 IPv4、IPv4-compatible IPv6、`%zone` 与尾根点绕过；`ui_error::sanitize_untrusted_text` 剥离 ANSI CSI/OSC 与 Unicode BiDi 控制符并按字符边界截断；独立评审 3 轮 `APPROVED (0 defects)`。
    - **4C（#10 全路径强制 HTTPS / TLS 1.3）**：`ServerConfig` 强制 `deserialize_forced_true`、`load_from_path`/`save_to_path` 归一化 `use_https = true`、`is_configured()` 要求 `use_https && ca_cert_pem`、`api_base_url()` 恒 `https://`；`AuthHttpClient`、`signal_client`（移除 `SignalReader/Writer::Plain`，静态 TLS 校验前置至 `token_refresher`/`token_provider` 与 DNS 之前并返回 `TerminalError` 防刷新令牌耗损与重试风暴）及 `tcp_p2p/probe.rs`（移除死明文分支，建 socket 前校验 `tls_config.is_some()`）全面禁止明文 HTTP；15+ 测试套件全面迁移至临时 ECDSA P-256 TLS 1.3 并补全零 TCP 拨号/零令牌拉取负向断言；独立评审 2 轮 `APPROVED (0 defects)`。
  - **5) Batch 5（`#52` `testkit` 解耦、命名与 `#[cfg(test)]` 收口）**：`rc-input` 新增 `NoopInjector` 与 `batch_is_key`（保留 `rc-session::testkit` 重导出与 `fake` 模块兼容下游），生产代码零引用 `testkit`；4 个 `tests_*.rs` 统一更名为 `*_tests.rs`；全仓 20 个生产文件 `#[cfg(test)]` 钩子收敛至 `<= 14` 行（含属性与 `mod tests;`）且 `0` 内联 `#[test]`；独立评审 2 轮 `APPROVED (0 defects)`。
  - **6) 全量终审与本地门禁**：155 文件全量终审 2 轮收敛 `APPROVED (0 defects)`（收口 `platform.rs` 至 14 行），`fmt` / `verify-spec-lock` (`v1.0.2`) / `verify-tag v0.2.75` / `dev-cert` / `clippy -D warnings`（0 警告）/ `nextest`（**`1,866 passed, 0 failed, 2 skipped`**）/ `doc-tests`（18/18）全绿。

- **2026-12-09 — 闭环 `TokenBoom/rabbitcontrol-core#54`（跨平台 CapsLock `0x3A` 协议语义对齐与可选锁定态同步，发版 `v0.2.76`）**：
  - **1) Batch A1/A2（`rc-input` & `rc-session`）**：`rc-input` 导出 `KEY_SCANCODE_CAPS_LOCK = 0x003A`（明确跨平台边沿触发脉冲语义：`pressed = true` + `pressed = false`，被控端仅在 `pressed == true` 翻转）、`KeyboardLockState`（低 3 位 `to_u8/from_u8` 不触碰高位）及 `InputInjector::sync_lock_state` 默认方法；`rc-session` 新增 `HostSession::sync_lock_state`（强校验 `SessionState::Streaming && !is_watch_only()`）；独立评审 `APPROVED (0 defects)`。
  - **2) Batch A3（`rc-client-core`）**：
    - `DisplayControlMsg` 新增向后兼容 JSON 变体 `SetLockState` / `HostLockState`（旧端 `decode_display_ctrl` 静默忽略，零改动 `InputEvent`/`HostFlags`/`SessionCommand`/`SessionUpdate`）；
    - 控制端新增无锁 `LockStateSyncShared`（`pending_lock_state_sync` 每键 2-bit 按字段 CAS 合并 + 瞬时失败下层回填 + `watch_only` 并发非复活守卫，`host_lock_state_bits` 只读无回声缓存并在 `Reconnecting`/`Rebuilt`/`Closed`/线程退出时清零）及 `BoundedInputQueue::wake_transport()`，在 `SessionLoopState::tick_streaming()` 中**先于 `client.tick()`（泵 Stream B）**优先冲刷 `SetLockState`，不经过共享 `display_ctrl_tx`/`pending_display_tx`（杜绝挤占与 Stream B 抢跑双翻）；
    - 被控端新增 `HostDisplayCtrlOutbox::sticky_lock_state` 独立覆盖槽、`WindowSilentInputRouter::sync_lock_state(..., apply_hardware: bool)` 默认方法与 `HostWindowModeState::sync_lock_state`；`display_ctrl_features.rs` 强校验 `!watch_only && host.state() == SessionState::Streaming`，桌面注入器返回 `Ok(Some(lock))` 时单窗路由器仅以 `apply_hardware = false` 同步内存缓存，彻底消除跨线程异步写硬件竞态；独立评审（3 轮）+ 全量终审（2 轮）均 `APPROVED (0 defects)`。
  - **3) 本地全量门禁**：`fmt` / `verify-spec-lock` (`v1.0.2`) / `verify-tag v0.2.76` / `dev-cert` / `clippy --workspace --all-targets -- -D warnings`（0 警告）/ `nextest`（**`1,873 passed, 0 failed, 2 skipped`**）/ `doc-tests`（18/18）全绿。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-apple-media#6/#7/#8/#9/#10` 与四仓联合发版（`core v0.2.77` / `apple-media v0.2.70` / `android-media 0.2.77` / `macos v0.2.65`）**：
  - **1) `apple-media` CI/工程治理闭环（`#6/#7/#8`）**：新增 `.github/workflows/ci.yml`（`ubuntu-latest` 静态/manifest/产物/§13 门禁 + `macos-latest` `clippy`/`nextest`/`doc-test`/iOS 双目标 `cargo check`/`RCMetalRenderer.m` 校验）、在 `release-xcframework.yml` 补齐 `concurrency` 与 `Swatinem/rust-cache@v2`（发版构建由 8m12s 降至 1m20s），并对称升级 `android-media` 工作流；常规 `git rm -r build/` 移除 143 MiB 过期产物（遵守 Tag 不可变红线不洗历史）；外拆 `proxy.rs`/`net_iface.rs` 8 个内联测试（避开内联 `mod apple` 下 `#[path]` 路径解析陷阱）与 `decoder.rs` 17 行测试钩子至 `decoder_test_hooks.rs`。
  - **2) `apple-media#9`（IPv6 ULA 与 Darwin `IN6_IFF_*` 优选，`19d1512`）**：`crates/rc-media-apple/src/net_iface.rs` 接纳 ULA（`fc00::/7`），通过 `SIOCGIFAFLAG_IN6` 跳过 `TENTATIVE | DUPLICATED | DETACHED | DEPRECATED | CLAT46`（根治 iOS 蜂窝 464XLAT 保留地址污染首选 IPv6），并按 `稳定 (0) < TEMPORARY (1) < OPTIMISTIC / ioctl 失败 (2)` 稳定排序与去重；同步修正 `net_iface_tests.rs` 断言并补齐无全局锁竞态单测。
  - **3) `apple-media#10`（线程安全调试日志目录注入，`eae8ed7`）**：实查 `rabbitcontrol-ios` 发现 `RuntimeService` 传入 `data_dir=<AppSupport>/runtime` 而 `DebugLogStore` 读写 `<AppSupport>/rc-core/logs`（且 `rc_debug_log_set_enabled(true)` 早于 `rc_runtime_init` 调用、`hardware-caps-cache.json` 仍读 `RC_CONFIG_DIR`）；因此新增独立 C ABI `rc_debug_log_set_dir`（`RC_HAS_DEBUG_LOG_SET_DIR = 1`）+ 叶子锁 `DEBUG_LOG_DIR_EXPLICIT` 消除并发 TOCTOU，并在 `rc_runtime_init` 支持可选 `logs_dir` 与 4 档向后兼容策略（`显式 logs_dir > 宿主已调 rc_debug_log_set_dir > 存量 RC_CONFIG_DIR > 默认 data_dir/logs`），确保老版 iOS App 升包零路径分叉。
  - **4) 四仓联合发版与下游对齐**：按 §11.3 顺序完成 `core v0.2.77`（`788c1ef`，`isDraft=false`）→ `apple-media v0.2.70`（`a3c2993`）& `android-media 0.2.77`（`5a534b6`）→ `macos v0.2.65`（`f520617`，双架构签名公证 DMG）全绿发版与中文 Release Notes 回填，并更新 `TokenBoom/rabbitcontrol-ios#29` 指向 `v0.2.77` / `apple-media v0.2.70` 及精确 SHA-256。

- **2026-12-10 — `#51` 静态审查全量收口后 macOS 真机基准验证（`core v0.2.77` `788c1ef` + `macos v0.2.65` `f520617`）**：
  - 针对 `TokenBoom/rabbitcontrol-core#51` 全部 33 条子 Issue（`#18`–`#50`）及关联 Issue（`#9`/`#16`/`#17`/`#52`/`#53`/`#54`）均已闭环关闭，在解锁亮屏 + AC Power + 全 3 项 TCC（`RabbitControlDev.app` `com.rabbitcontrol.localdev`）环境下完成生产隔离校验（`rc-ui`/`rc-cli` 默认构建零 `bench-metrics`）、`rc-cli bench run --suite all --runs 1`（S1–S16 全套，报告 `/tmp/rc-bench-v0.2.77.json`）与 `rc-cli bench synth --mode quic`（1080p120 H.264 & 2026×1316@120 HEVC）实测。
  - 关键验证结果：合成 QUIC 零丢帧，1080p120 H.264 E2E P50/95 达 `7.89/10.91 ms`（历史 `8.11/14.38 ms`），2026×1316@120 HEVC E2E P50/95 达 `7.09/7.87 ms`（历史 `7.33/13.56 ms`）；S8 滚轮（`25.19 ms / 100%`）、S9 QUIC 输入（`0.19 ms / 24.66 ms`）、S11 光标收敛（`14.35 ms / 3.66 px`）、S12 键盘（`26.15 ms / 0% drop`）、S13 组合键（`100%`）、S14 音频（`0.99 ms / 0 err`）、S15 剪贴板（`1.68 ms / 100%`）与 S16 TTFF（`150.21 ms / 235/235 0% drop`）全面优于历史基线，确认 `#41`–`#44`/`#47`/`#48` 性能优化零退化。
  - 注：当前 `rabbitcontrol-macos` 本地工作区存在 `rc-platform-macos`/`rc-ui`/`scripts/package-macos.sh` 未提交改动；`TASK.md` 本次回写仅落盘本地尚未提交推送。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-macos#11`（`rc-host-agent` 快速用户切换双实例抢占、`9901` 绑定失败不重试与 6 项连锁隐患根治，`rabbitcontrol-macos` `main` `e3baebb`）**：
  - **1) 根因与连锁问题**：macOS 快速用户切换至 LoginWindow 时 `gui/U`（`euid == U`）的 `rc-host-agent` 仍存活而 LoginWindow 拉起 `euid == 0` 的第二授权实例，双实例同时争抢 `agent.sock`、UDP `9901` 与信令连接（触发 `replaced_by_new_connection` 风暴）；同时旧 `rc-host-agent` 调用阻塞版 `HostHandle::spawn` 且 `9901` 绑定失败置 `None` 后永不重试、`IpcServer` 以 `4ms`（`250Hz`）忙轮询接收连接、`agent` 单大锁覆盖磁盘/子进程/阻塞 `spawn`/`stop`、且停机顺序未先断新连接与排空后台线程。
  - **2) 4 项分层修复（均在 `rabbitcontrol-macos` 单仓闭环，锁定 `core v0.2.77`）**：
    - **Item 1（事件驱动 `IpcServer`）**：`crates/rc-platform-macos/src/unix_cred.rs` 新增安全封装 `PollAcceptEvent` / `poll_two_fds_readable`（macOS `libc::poll`，唤醒 fd 优先于 listener fd，妥善处理 `EINTR`/`POLLERR`/`POLLNVAL`/`POLLHUP`）；`crates/rc-ui/src/service_ipc/{mod,transport}.rs` 拆分为 590/678 行并用 `UnixStream::pair()` 唤醒管道 + `poll(2)` 替代 `4ms` 轮询（空闲唤醒 `250Hz → 0.2Hz`，响应与停机唤醒 `< 0.1ms`）。
    - **Item 2（Agent 启动护栏与 `ThrottleInterval = 10`）**：`crates/rc-ui/src/service_manager/daemon_guard.rs` 新增 `validate_agent_launch_guard`；`plist.rs` 与 `scripts/package-macos.sh` 为 Daemon/Agent plist 与模板显式补充 `ThrottleInterval = 10`（保持 `is_plist_security_outdated` 零误报）。
    - **Item 3（`agent.lock` 三态互斥交接）**：`crates/rc-ui/src/bin/rc-host-agent/instance_lock.rs` 实现 `AgentUserAuth`（支持旧 plist 经 `resolve_service_owner_uid()` 回退）、永不 `unlink` 的 `O_NOFOLLOW | O_NONBLOCK` `flock` `agent.lock`（前 `5s` 每 `100ms` 快速交接、后续 `1s` 分片可取消待机、`EACCES` `5s` 有界瞬态宽限 + 兼容探测无锁旧版 `agent.sock`），并在启动期接入可取消 `should_run_at_startup` 与 `15s` 致命错误冷却防重启风暴。
    - **Item 4（DAG 锁重构、9901 自动重试与 9 步有序停机）**：新增 `host_lifecycle.rs`（`AgentCoordinator` 2 层 DAG：`{config_io_lock, host_spawn_lock, quit_notify_handle} -> agent` 叶子锁；`ipc_server` 置于外部零 `Arc` 循环引用）与 `event_pump.rs`（从 `agent_state.rs` 外拆使单文件降至 860 行、`#[cfg(test)]` 14 行）；先完成 `< 1ms` `start_lan`/`start_signal` 与 `IpcServer::bind_exclusive`（确保不触发 `rc-ui` `2.25s` 建连超时降级单进程），再异步执行 `HostHandle::spawn_cancelable`（内含 `25×100ms` 9901 重试）并按 `state_epoch` 回写漂移字段；绑定失败/`HostUpdate::Stopped`/降级权限态下每 `5s` 节流自动重试恢复；`reject_mtls` 惰性构建；后台 `5s` `Condvar` `SocketWatchdogHandle` 巡检 `agent.sock` `(dev, ino)` 完整性；9 步有序停机最后释放 `agent.lock`。
  - **3) 对抗评审拦截与修复**：方案 2 轮 + 逐项评审 + 3 轮全量终审共拦截并根治：AppKit 主线程持锁执行 `wipe_local_credentials` 改为 `spawn_revoked_wipe_async` 异步擦除并经 `revoked_wipe_pending` + `last_offline_disk_check` 根除与 `rc-agent-offline-auth` 的 Tick-2 竞态；移出锁内 `caffeinate`/`scutil` 子进程与 4 处同步 `stop()`/`stop_all()`（改由 `rc-agent-retire` 卸载）；补齐 `SetRemoteAssist(true)` 并发登出二次校验与 `assist_toggle_seq` 防乱序回滚。最终 `FINAL REVIEW APPROVED — 100% CLEAN`，本地 `fmt`/JS/`bash -n`/`clippy -D warnings`/`nextest` **`723 passed, 0 failed, 35 skipped`** + **`4 doc-tests`** 与云端 `macOS CI #48472574552` 全绿，已同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md`。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-macos#12`（W2 文件传输 `ConflictPolicy` 冲突确认弹窗、`rAF` 增量队列修补、零强制布局、防抖刷新、勾选保留与 FIFO `mkdirTimers`，`rabbitcontrol-macos` `main` `f4583e5`）**：
  - **1) 核查与分层实施（锁定 `core v0.2.77`，单仓闭环）**：确认 8 项中上传进度事件（`core v0.2.77`）与 `tools_portmap.rs` 异步阻塞池（`053d375`）已修，其余 6 项按 3 个 Item 落地：
    - **Item 1（Rust 后端）**：`tools_file.rs` `file_upload`/`file_download` 接入可选 `conflict_policy: Option<ConflictPolicy>`；`error.rs` 锚定 `file.already_exists` 前缀透出可读冲突文案且保证 `!allow_file_transfer` 与 `tool.forbidden` 严格优先；`session_poller.rs` 新增 `coalesce_file_events` 合并同 tick 同 ID 冗余 `Active` 进度并严格保序终态与非传输事件。
    - **Item 2（前端性能与状态）**：移除 `transfer-render.js` `middleTruncate`/`truncateAll` 强制布局（同步清理 `transfer.js` 预览残留引用），改用纯 CSS 省略号；实现按 ID `rAF` 增量修补队列（活跃进度零 DOM 重建、`[data-cancel]` 节点稳态、`AutoRename` 终态文件名/路径及跨会话同 ID 方向同步）；新增 `schedulePaneRefresh`（`150ms` 防抖 + `pane.targetDir` 在途导航保护）、同目录 `selectedKeys`/`scrollTop` 保留与 FIFO + basename 匹配 `mkdirTimers`。
    - **Item 3（冲突弹窗状态机）**：`bridge.js`（1,175 行）接线可选 `conflictPolicy`；新增 `transfer-conflict.js`、`#tr-conflict-backdrop` 弹窗与 `file_transfer_w2_ui.rs` 集成测试，覆盖同步下载冲突与早于 Promise 返回的异步上传冲突（`earlyTerminalById` + `conflictSessionEpoch`）、`applyAll` 同批批量策略、串行先 `fileRemoveTransfer` 再重试、捕获阶段 `Escape` 隔离与 `tool.forbidden` 优先拦截。
  - **2) 验证闭环**：方案 2 轮 + 逐项六维评审 + 全量 Diff 2 轮终审均 `APPROVED — 100% CLEAN`；本地 `fmt`/JS/`bash -n`/`clippy -D warnings`/`nextest` **`727 passed, 0 failed, 35 skipped`** + **`4 doc-tests`** 与云端 `macOS CI #48479688386` 全绿，已同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md`。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-macos#13`（会话/窗口三类修复与附带项收口，`rabbitcontrol-macos` `main` `3ab2465`）**：
  - **1) 核查与分层实施（锁定 `core v0.2.77`，单仓闭环）**：确认跨设备 headless 升级劫持（1-to-N `session-{sid}`）与最小化工具窗恢复（`window/mod.rs` `unminimize()`）已修，其余 4 项按 3 个 Item 闭环：
    - **Item 1（主线程零内联 `LayerLease` 析构）**：`layer_attach.rs` 新增跨平台常驻后台释放线程 `"rc-lease-dropper"`（macOS 每次释放包裹安全 `objc2::rc::autoreleasepool`）与 `MainThreadLeaseGuard`（构造于 `run_on_main_thread` 之前），全量收口 `layer_attach.rs`（含非 macOS 分支）、`session_dispatch.rs`（`NeedsMainThreadDetach` / `stage_rect`）、`session_poller.rs`、`session_teardown.rs`（`teardown_session` 移出 `ActiveSession` / `and_wait` / `blocking` / `parallel_blocking`）与 `main.rs` 全部主线程 `drop(lease)` 点。
    - **Item 2（独立 `ScaleFactorChanged` 跨 DPI 同步 + `fullscreen-changed` 每窗口去重）**：`AppState` 新增叶子锁 `session_window_fullscreen`（`Destroyed` 时清理）；`main.rs` 拆分 `Resized` 与 `ScaleFactorChanged`，后者实时读取 `win.scale_factor()`（对齐 `backingScaleFactor`）调 `handle_session_scale_factor_changed` 即时同步 `drawableSize`/`contentsScale` 并派发 `session://scale-factor-changed` 触发 `session-input.js` 防抖合批 `__rcScheduleStageRectSync()`。
    - **Item 3（真实会话清除 Mock 预设与协商前门禁）**：`session-state.js`/`session-lifecycle.js`/`session-resolution.js` 三处 `DEFAULT_MOCK_PRESETS` 全部限制于 `!IS_TAURI`；`isResolutionControlReady()` 联合校验 `realSessionActive && sessionLifecycleState === 'active' && (seenNegotiated || hasDisplayConfig || width*height > 0)`（兼容晚开 `Hud` 窗口），在 `connecting`/`session_switching`/`reconnecting`/`ended`/`switchConnectionMode`/`triggerStageReconnectNow` 全路径展示禁用占位并关闭「更多」二级菜单；后端 `forward_session_command_inner` 增 `SetStreamParams` 结构校验（拒绝 `(0,0,0)` 与半残维度，放行纯切帧率 `(0,0,fps)`）。
  - **2) 验证闭环**：方案 2 轮 + Items 1–3 逐项评审 + 全量 Diff 终审一次 `APPROVED — 100% CLEAN`；本地 `fmt`/JS/`bash -n`/`clippy -D warnings`/`nextest` **`732 passed, 0 failed, 35 skipped`** + **`4 doc-tests`** 与云端 `macOS CI #48484352936` 全绿，已同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md`。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-macos#14`（被控端自定义验证码强度校验、历史弱口令 fail-closed 与前端弹窗安全交互，`rabbitcontrol-macos` `main` `847400d`）**：
  - **1) 现状核实与分层实施（锁定 `core v0.2.77`，单仓闭环）**：核实 `core v0.2.77` `rc-session/src/auth/rate_limit.rs`（`AuthRateLimiter`）已在全传输链路落地暴力破解指数退避（`<5` 次免锁、第 5–10+ 次 `2s..60s`、1024 槽位防刷表、PBKDF2 10k 次双门控、`OwnerTicket` 豁免），`auto_accept_with_password = true` 属有意识产品设计；按 2 个 Item 根治弱口令漏洞与弹窗交互缺陷：
    - **Item 1（Rust 后端全路径收口）**：新建 `crates/rc-ui/src/host_password.rs`（与外置 `host_password_tests.rs`，全项 `///` 满足 `#![deny(missing_docs)]`），定义 `MIN_CUSTOM_HOST_PASSWORD_LEN = 8`、`MAX_CUSTOM_HOST_PASSWORD_LEN = 64`、4 态 `LoadedHostPassword`、`validate_custom_host_password`（控制字符 → 空白 → 可打印 ASCII → `8..=64`，显式空串/None 表示无密码、纯空格拒绝、日志与报错零明文回显）与 `sanitize_loaded_custom_host_password`；全量接入全部 4 处写路径（`set_host_password_inner`、`persist_custom_host_password_to_path`、`AgentCoordinator::handle_set_password`、`UiSecurityPrefsPatch::apply_to`）及全部 3 处历史加载路径（`AppState::with_initial_configs_and_paths`、`rebind_storage_to_active_paths` 卸载回迁时重建 8 位临时码、`resolve_host_password_mode` 含 `LoginWindow` fail-closed）。
    - **Item 2（前端弹窗校验与抢占安全）**：`app-state.js` `showModal` 新增可选 `canDismiss` 钩子；`app-p2-host.js` 新增与 Rust 100% 同序 `validateCustomHostPassword`，`openCodeSettingsModal` 挂载独立外层 `bodyWrap` + `<p class="rc-modal__error rc-modal__error--spaced" role="alert">`（不偏移 `.rc-modal__input-eye`）、移除 `input.value.trim()` 防止纯空格误转无密码、提交期 `canDismiss: () => !submitting` 拦截 `Escape`/遮罩并禁用按钮、修复 `handleCancel` 双重 `onCancel`；Item 2 对抗评审拦修两项隐蔽缺陷——`applyHostStatus` 新增 `preserveActiveApproval: !wasOpen` 杜绝过期快照（`pendingApproval: null`）误关抢占中的 `openApprovalModal`，以及 `.catch` 先 `setSubmitting(false)` + `extractModalErrorMessage` `try/catch` 兜底防止不可字符串化异常卡死弹窗；新增 `tests/host_password_issue14_ui.rs` 覆盖全场景。
  - **2) 验证闭环**：方案 2 轮 + Items 1–2 逐项六维评审 + 全量 Diff 终审一次 `APPROVED — 100% CLEAN`；本地 `fmt`/JS/`bash -n`/`clippy -D warnings`/`nextest` **`740 passed, 0 failed, 35 skipped`** + **`4 doc-tests`** 与云端 `macOS CI #48488456366` 全绿，已同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md`。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-macos#15`（可靠性、更新器与凭据安全 21 项全量清账，`rabbitcontrol-macos` `main` `2412421` + `TokenBoom/rabbitcontrol-core#56`）**：
  - **1) 全量 21 项审计核实与分层实施（3 项已修复核实：A7 `rc-ui` `server_io_lock` / A11 `status_bar.rs` 主线程派发 / C3 `core` `ConnectGrant` 脱敏；17 项分 4 批落地；C1 跨平台加密存储因 macOS `rc-daemon`/`LoginWindow` 约束透明分拆至 `TokenBoom/rabbitcontrol-core#56`）**：
    - **Item 1（A1–A6 核心可靠性）**：新增 `rc-ui/src/file_lock.rs`（`acquire_file_lock_or_err`）全量迁移 32 处无锁降级写盘点；`rc-clipboard-macos` 修复写失败清 `last_written` / 刷 `raw_last_count` / 禁明文日志与 `<= 1 MiB` 原子回滚；`commands/devices_security.rs` 改 `renew_device_cert_atomic` 移除 `clear_device_cert()` 先删后签并保持 `rc-daemon` 令牌轮换与登出/切号复检；`rc-platform-macos/src/mdns_macos.rs` 用 `Mutex<Option<Arc<WorkerHandle>>>` + `AliveDropGuard` 替换 `OnceLock<Option<...>>` 实现自愈重建；`rc-audio-macos/src/macos_host_mute.rs` 新增 CoreAudio 默认输出切换属性监听 + 非阻塞 self-pipe 跟随线程 + `MUTE_OP_LOCK` 订阅后复检闭环热插拔静音与全设备恢复。
    - **Item 2（A8–A10 显示控制面，零热路径触碰）**：外拆纯安全 `rc-capture-macos/src/ffi/display_power_helpers.rs`，统一壁纸重编阈值 `MAX_WALLPAPER_JPEG_BYTES = 60 KiB`、替换 120ms 盲等为 `wait_for_logical_resolution_with`（`200ms`/`10ms` `.to_even()` 对齐）并移除误导性 `pmset displaysleepnow` 锁屏回退。
    - **Item 3（B1–B5 更新器全链）**：`session-remote-update.js` 严格等待 `cancelRemoteUpdate()` Promise 并加 `cancelInFlight`/`remoteUpdateOpGen` 防竞态；`app-remote-update.js` 先调用 `complete()` 再置 `stage` 并丢弃 `succeeded` 后迟到事件；`service_ipc` + `rc-daemon` + `install_and_verify.rs` 补齐 `WouldBlock`/`TimedOut` 显式超时前缀与 `GetInstallUpdateStatus` 60s 状态对账；`StageDirGuard.keep_dir()` 与 `osascript` `KEEP_STAGE=1` 仅在替换与回滚双重失败时保留 `.bak`；`fetch_latest_release_with` 镜像优先并在 JSON 解析失败/HTML 时回退直连 GitHub。
    - **Item 4（C2/C4/C5 凭据与安全加固）**：抽离 `commands/session_types.rs` 并为全部 13 个含密 Rust 类型实现手写脱敏 `fmt::Debug`；前后端（`commands/auth.rs` + `app-gate.js`）实现严格 fail-closed 两步显式 TOFU Root CA 指纹确认（拒绝空/缺失/仅叶子指纹、慢探测编辑立即恢复按钮、`save: true` 禁用输入防丢提交、`applyGateStatus` 不覆盖在编端口与离页清空探测）；`sanitize_app_prefs_for_ui` 同步剥离 `proxy.password`、`custom_host_password`、`client_lock_salt_hex`、`client_lock_hash_hex`。
  - **2) 验证闭环**：方案 2 轮 + Items 1–4 逐项六维评审 + Gate ③ 52 文件全量 Diff 终审一次 `APPROVED — 100% CLEAN`；本地 `fmt`/JS/`bash -n`/CI 护栏/`clippy -D warnings`/`nextest` **`762 passed, 0 failed, 35 skipped`** + **`4 doc-tests`** 与云端 `macOS CI #48499974679` 全绿，已同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md` 并关闭 `macos#15`；同时更新 `macos#8` 进度评论（Checkbox 1 已随 `core v0.2.77` 完成，仅余真机第二本地账号手工验证）。

- **2026-12-10 — `rabbitcontrol-macos v0.2.66` 正式发版（`6d055f0`，`macOS CI #48501491230` / `macOS Release #48501606821`）**：
  - 对 `v0.2.65..HEAD` 累计 5 笔提交（`#11`–`#15`）执行 Fresh 跨提交整合与发版就绪度终审，一次获 `RELEASE REVIEW APPROVED — READY FOR v0.2.66`；升版 `0.2.66` 并通过本地无补丁全仓门禁（`clippy -D warnings` 0 警告 + `762 passed, 35 skipped` + `4 doc-tests`）与 `macOS CI #48501491230` 后打标推送 `v0.2.66`；`macOS Release #48501606821` 三 job 全绿发布 5 份双架构签名公证 DMG 资产（`isDraft=false`），已回填结构化中文 Release Notes。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-android-media#8`（`init_runtime` 接入 `core v0.2.74` `debug_log::set_debug_log_dir_override` 与 ABI v2 增量调试日志 JNI，`rabbitcontrol-android-media` `main` `b7323e1`）**：
  - **1) 根因与方案落地**：`src/runtime/mod.rs` 引入叶子锁 `DEBUG_LOG_DIR_EXPLICIT` 与生命周期串行锁 `INIT_LOCK`，抽离可测冷启动构造器 `build_android_runtime`（先执行 `CertManager::load_or_init`，成功后才更新 `CODEC_CANDIDATES` / `RC_CONFIG_DIR` / `set_debug_log_dir_override(Some(files_dir.join("logs")))` 再启动 `LanDiscoveryHandle`，杜绝冷启动失败污染目录状态与双线程并发冷启动竞态），同时保真非 UTF-8 路径并拦截空/空白/含 `\0` 路径；`src/lib.rs` 增量暴露 4 个 `ffi_guard` 双层捕获 ABI v2 JNI（`Core_setDebugLogEnabled` / `Core_isDebugLogEnabled` / `Core_debugLogDir` / `Core_setDebugLogDir`）；新增独立测试 `src/runtime/debug_log_tests.rs`（4 项含异步落盘排空验证）与 `src/lib_tests.rs` 1 项，并共享 `GLOBAL_TEST_LOCK` 保障 `cargo test` 单进程并发安全。
  - **2) 门禁与 CI**：方案 3 轮 + Items 1–2 逐项六维评审 + Gate ③ 终审全绿；本地 `fmt` / `bash -n` / `clippy -D warnings` / `nextest`（**`65 passed, 0 failed`**）/ 单进程 `cargo test --locked`（**`65 passed, 0 failed`**）/ `doc-tests` 与云端 `CI #48508949378`（NDK `arm64-v8a` release `.so` + 16 KB ELF 页对齐）全绿，已附证据链关闭 `android-media#8`。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-android-media#7`（Android ULA/IPv6 网卡快照透传、LAN 外部节点归一化与被控端双栈监听/展示格式化，`rabbitcontrol-android-media` `main` `b427510`）**：
  - **1) 根因与方案落地**：`src/platform_android.rs` 新增 `merge_optional_ula_ipv6s_into_json` 无损兼容合并 `"ulaIpv6s"`/`"ula_ipv6s"` 至 `"globalIpv6s"`（保留非法 schema 报错），并由 `core` 自动分流 GUA（`2000::/3`）与 ULA（`fc00::/7`）；`src/runtime/mod.rs` 新增严格 `parse_ipv6_with_optional_zone` + `normalize_external_lan_addr` + `parse_optional_lan_port` 规范化 `[ipv6%zone]:port`、Java 前导 `/`、IPv4-mapped 解包及带 `port`/同节点推断端口的裸/方括号 IPv6（严拒方括号 IPv4、IPv4 `%zone`、畸形 zone、显式 `:0` 与符号端口），并将 `ensure_signal_started` 切换至 `collect_signal_lan_addrs`（`detect_local_interface_ips_for_targets` 输出 IPv4 → GUA → ULA 双栈候选）；`src/runtime/host.rs` 默认监听切换至 `default_host_listen_addr()`（`[::]:9901`）并在 `start_host` 增量返回双栈格式化 `"displayAddr"`；新增独立测试文件 `src/runtime/ipv6_tests.rs`（3 项全场景回归，零新增内联 `#[test]`）。
  - **2) 门禁与 CI**：方案 2 轮 + Items 1–3 逐项六维评审 + Gate ③ 终审全绿；本地 `fmt` / `bash -n` / `clippy -D warnings` / `nextest`（**`68 passed, 0 failed`**）/ 单进程 `cargo test --locked`（**`68 passed, 0 failed`**）/ `doc-tests` 与云端 `CI #48513387203`（NDK `arm64-v8a` release `.so` + 16 KB ELF 页对齐）全绿，已附证据链关闭 `android-media#7`。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-android-media#2`（Android NDK `AMediaCodec` 高分 HEVC 硬解防 IDR 风暴、零输入槽泄漏、Drainer 死锁修复与同钟诊断观测，`rabbitcontrol-android-media` `main` `784601e`）**：
  - **1) 根因与方案落地**：新增跨平台可测 `src/ndk_media/input_policy.rs`（283 行）与 Android NDK 专属 `src/ndk_media/decoder_ops.rs`（354 行），同时将 `src/ndk_media/mod.rs` 精简至 999 行：① P 帧输入出队采用 `12ms` 有界切片（`[1.5, 3.5, 3.5, 3.5]ms < 16.67ms @ 60fps`）吸收 6–11ms 高分 HEVC 硬件瞬时忙而不撕裂参考链且不压爆 `core` `cap=2` 队列，IDR 采用 `20ms` + 至多一次安全 `flush_codec_internal()` + `6ms` 恢复重试；② 严格区分 `AMEDIACODEC_INFO_TRY_AGAIN_LATER (-1)` 与负值错误（`< -1` 立即中止并 `release_codec()`）；③ 彻底堵死 `buf_ptr.is_null() || cap < data.len()` 永久泄漏 `in_idx` 问题（零 0-byte `queueInputBuffer`，按 256 KiB 向上对齐至 4 MiB 单调递增 `min_input_buffer_bytes`，IDR 非致命内联 `configure_with_csd`、P 帧即时 `release_codec()`、超限 `flush_codec_internal()`）；④ 修复 `src/ndk_media/stream.rs::CodecOutputDrainer::stop_and_join()` 未锁 `wake.0` 的 Condvar 丢唤醒死锁；⑤ `MediaDiagnostics` 增量暴露 7 项无锁原子计数/峰值（保留全部 8 项既有 `camelCase` 字段），并在 `is_debug_log_enabled()` 开启时输出 500ms 冷却 `[EVT CLIENT] ndk_decode ...` 对齐事件（关闭态零分配）。
  - **2) 门禁与 CI**：方案 2 轮 + Items 1–3 逐项六维评审 + Gate ③ 终审全绿；本地 `fmt` / `bash -n` / `clippy -D warnings` / `nextest`（**`75 passed, 0 failed`**）/ 单进程 `cargo test --locked`（**`75 passed, 0 failed`**）/ `doc-tests` 与云端 `CI #48517684449`（真实 Android NDK `arm64-v8a` release `.so` 构建 + 16 KB ELF 页对齐）全绿，已附证据链关闭 `android-media#2`。

- **2026-12-10 — 独立核验闭环 `TokenBoom/rabbitcontrol-android-media#1`（拆分 Phase 2 至 `android-media#9`）**：
  - 在 `HEAD`（`784601e`）对 `src/host_android.rs`、`src/host_android_tests.rs`、`src/platform_android.rs` 与 `src/lib.rs` 执行独立只读验收与 6 维缺陷审计，确认原定三项验收标准（`3fe8bf4` GOP 原子队 + `350ms` `RequestIdr` 冷却去重 + `is_pre_encoded_passthrough()`；`87c3eb3` HEVC 硬编协商 + `CodecMismatchSentinel` 回退 + PTS 透传 JNI + `setHostWallpaperJpeg` / `capture_wallpaper_jpeg`）100% 生效且零 P0/P1 缺陷（关联 `android#9/#10/#11` 亦全部关闭）；将需跨仓重写 Kotlin `HostScreenEncoder` 的远期 Phase 2（NDK `AMediaCodec_createInputSurface` 下沉）拆分为独立增强 Issue `TokenBoom/rabbitcontrol-android-media#9` 并附完整证据链关闭 `#1`。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-android-media#9`（Phase 2 NDK `AMediaCodec_createInputSurface` 零拷贝硬编下沉至 Rust + 透传中段 HEVC→H.264 降级加固，`rabbitcontrol-android-media` `main` `82c9ca2`）**：
  - **1) 架构与四阶段落地**：新增模块化子系统 `src/host_encoder/`（`mod.rs` / `config.rs` / `surface.rs` / `ndk.rs` / `tests.rs`）并扩展 `src/ndk_media/mod.rs::sys`（API 26+/29+ `AMediaCodec_createEncoderByType` / `AMediaCodec_createInputSurface` / `AMediaCodec_setParameters` / `AMediaCodec_getOutputBuffer` / `ANativeWindow_toSurface` / `android_get_device_api_level` / `clock_gettime`）、`src/ffi_guard.rs`（`catch_unwind_jobject`）、`src/host_android.rs`、`src/platform_android.rs` 与 `src/lib.rs`：① `config.rs` 1:1 落地 5 级去重 SoC 降级梯队（API 30/31 门控 `low-latency` / `video-qp-*`）、严格硬件 HEVC 筛选（上限 2 候选、永不回退软件 HEVC/通用 MIME）、VFR 闭环码率控制（`HostBitrateController`）、VPS 感知 Annex-B CSD 补齐与 `CLOCK_MONOTONIC` PTS 夹紧；② `surface.rs` 实现叶锁 `NATIVE_HOST_SURFACE` 移交槽、`AcquiredWindow` RAII（`ANativeWindow_toSurface` 与 `ANativeWindow_release` 严守锁外）、无锁 `NdkEncoderControl`（含 `failed: AtomicBool` 消除 `create_encoder`→`create_capture` 早期故障丢信号窗口）与 350ms `IdrThrottleState`；③ `ndk.rs` 实现单线程独占 `OwnedMediaCodec` RAII + `rc-host-ndk-enc` 8ms 定时出队线程（零每帧 JNI `ByteArray` 拷贝、零 `pollHostEvents()` 码率/IDR 轮询往返、严格先 `AMediaCodec_stop`/`delete` 后 `ANativeWindow_release`），HEVC 故障返回非致命 `Error::Timeout(16ms)` 15 拍熔断回退 H.264、H.264 故障返回致命 `Error::Encoder` 避免永久黑屏与 CPU 空转；④ `host_android.rs` 新增单调水位线 `AttachSurface` / `DetachSurface` 折叠、跨代 ABA 帧隔离及透传模式活跃会话中段 OEM HEVC→H.264 1 次节流 `RequestIdr` 探测与宽限回退；⑤ `platform_android.rs` 与 `lib.rs` 增量导出 3 个默认关闭（100% 兼容旧 APK）的 ABI v2 JNI（`Core.setNativeHostEncoderEnabled` / `Core.acquireHostInputSurface` / `Core.hostEncoderDiagnostics`），极端 ROM H.264 NDK 全败自动回退 Kotlin 透传防退化为彩条假帧。
  - **2) 三门禁、全量验证、CI 与下游适配**：Gate ① 2 轮（清零 5 Blocker）+ Items 1–4 逐项 Gate ②（含清零 `log_host_event` 签名与 `ANativeWindow_toSurface` 等跨目标问题）+ Gate ③ 2 轮收敛 **`CLEAN (0 P0 / 0 P1)`**；本地 `fmt` / `bash -n` / `clippy -D warnings` / `nextest`（**`89 passed, 0 failed`**）/ 单进程 `cargo test --locked --lib`（**`89 passed, 0 failed`**）/ `doc-tests` 全绿；云端 `CI #48582669510`（59s，真实 `cargo ndk -t arm64-v8a --platform 29 --release` + 16 KB ELF 页对齐）一次全绿；已附完整证据链关闭 `TokenBoom/rabbitcontrol-android-media#9` 并向 `TokenBoom/rabbitcontrol-android` 提交专项 Kotlin 适配 Issue `#56`（联动既有 `#55`）。

- **2026-12-11 — 四仓无补丁联合正式发版（`core v0.2.78` `b62169c` / `apple-media v0.2.71` `a8b89e9` / `android-media 0.2.78` `18a4570` / `macos v0.2.67` `e01140a`）**：
  - 按 §11.3 严格串行完成 `rabbitcontrol-core v0.2.78`（`Core CI #48692358083` → `Orchestrator #48692852108` → `apple-media #48692886882` & `android-media #48692888106` → `Finalize #48693357439/#48693810608`，`isDraft=false`，9 份双平台产物齐全，正式发布含 `android-media #8/#7/#2/#9` 的 `librabbitcontrol_android-arm64-v8a.so` 与签名清单）→ 对称升级 `apple-media v0.2.71`（`CI #48693161254` & `Release #48693729862`）与 `android-media 0.2.78`（`CI #48693166508`）→ `rabbitcontrol-macos v0.2.67` 脱补丁锁定 `core v0.2.78` + `apple-media v0.2.71`（`macOS CI #48694171106` & `macOS Release #48694252472` 双架构签名公证 DMG）；三仓 GitHub Release 均已回填结构化中文更新说明，并向 `TokenBoom/rabbitcontrol-android#55` / `#56` 同步评论 `v0.2.78` 链接与精确 SHA-256。
- **2026-12-11 — `rabbitcontrol-win v0.2.17` 正式发版（Windows 锁屏 / UAC 安全桌面 / 管理员窗口 / Ctrl+Alt+Del 远控 + 鼠标落点修复，`rabbitcontrol-win` `main` `7a1a3f6`，**0 行改 `rabbitcontrol-core`**，`2026-12-11`）**
  - **1) 架构**：被控主进程与 `rc-host-agent` 保持普通用户；新增 Session N `LocalSystem` 极简 `rc-daemon desktop-helper`（仅采集+输入，不调 `register_all()`，单句柄四重鉴权，白名单仅 `rabbitcontrol-win.exe`/`rc-host-agent.exe`），Session 0 `rc-daemon` 事件驱动监管并唯一执行 `SendSAS`（`SoftwareSASGeneration = existing | 1`，2s 限流）；画面经 D3D11 `SHARED|SHARED_NTHANDLE` 3 槽只读 NT 纹理零拷贝直通既有 oneVPL/NVENC/AMF，跨 GPU 降级匿名 `FILE_MAP_READ` 共享内存。
  - **2) 流程**：方案 v7 + M1–M5 共 5 个里程碑，每个里程碑独立只读对抗评审至 `VERDICT: PASS`（0 P0/P1/P2）后才推进（M5 第一轮拦修 4 P1 + 2 P2：剪贴板连接时锁屏解锁重放旧板、便携模式提权窗口无本地 SendInput 兜底、`Drop` 排空队列阻塞、窗口模式重复 `SetScreenBounds` 破坏合并）；全仓终审 `PASS`（抽查式）。
  - **3) CI（`windows-latest`，`TokenBoom/rabbitcontrol-win`）**：`fmt` + `clippy --workspace --all-targets -D warnings` + `cargo test --workspace -- --test-threads=1` + `Build Setup & ZIP` 全绿（途中修 `private_interfaces`、`useless_vec`、NPFS `BrokenPipe` 测试竞态、`GetMonitorInfoW` 指针来源）。
  - **4) 真机（`tUXSwrcZU7v2eL5q`，Intel UHD 2560×1440@165Hz + RTX 3080 Ti，经 `termark` 部署 CI 产物，**未在 Windows 编译**）**：覆盖安装 `v0.2.16` 后 `RabbitControlDaemon` 自启，`rc-daemon`(S0, SYSTEM) + `desktop-helper`(S1, SYSTEM) + `rc-host-agent`(S1, 普通用户)；`SoftwareSASGeneration=1`；普通 PowerShell 连 `\\.\pipe\rabbitcontrol-desktop-s1` 被拒（T1/T8 通过）。锁屏/UAC/SAS 交互项（T2–T7）需人工，未在本轮由代理验证。
  - **5) 鼠标错位根因**：`rc-input-win` 注入器默认 `0,0,1920×1080`，core 仅在切屏/切分辨率时下发真实边界，首连主屏时 2560×1440 只能到 75%（右下角够不到，已由用户现象验证）；修复为 `display_probe.rs` 按 `EnumDisplaySettingsW` 探测主屏物理边界（隐式、1s 节流），core 显式下发后以 core 为准，并同步 `desktop-helper` 客户端。
  - **6) 遗留**：冷重启登录前（Winlogon）与 WoL 见 `rabbitcontrol-win#39`；全仓终审为抽查式，IPC 线协议/NT 句柄生命周期以各里程碑评审为准。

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
| 历史实测基线与过程日志（2026-11-28 ~ 2026-12-08） | [`archive/TASK-LOG-2026-12.md`](docs/archive/TASK-LOG-2026-12.md) |
