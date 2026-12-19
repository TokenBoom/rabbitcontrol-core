//! RabbitControl 跨平台无头自动化引擎、本地监看服务与 CLI 核心库。
//!
//! 职责边界：
//! - 100% 纯跨平台安全 Rust（`#![deny(unsafe_code)]`、`#![deny(missing_docs)]`），零 OS/GUI 依赖；
//! - 所有平台能力（帧读回、系统凭据库、守护 IPC 代理、系统浏览器拉起、单实例锁与本地 IPC）
//!   均通过 [`hooks::CtlPlatformHooks`] 与 [`ipc::LocalIpcTransport`] 控制反转注入；
//! - 与现有桌面端热路径完全隔离，仅通过 `SessionHandle::try_spawn_with_overrides` 挂载可选旁路。

#![deny(unsafe_code)]
#![deny(missing_docs)]

pub mod arbiter;
pub mod cli;
pub mod clipboard;
pub mod daemon;
pub mod error;
pub mod frame_sink;
pub mod hooks;
pub mod input_engine;
pub mod ipc;
pub mod observation;
pub mod pool;
pub mod skill;
pub mod viewer;

pub use arbiter::{ControlArbiter, ControlState};
pub use cli::run_cli;
pub use clipboard::{AgentClipboardSlot, ClipboardPullResult, MemoryAgentClipboardBackend};
pub use daemon::{DaemonRuntime, DEFAULT_DAEMON_IDLE_TIMEOUT};
pub use error::{CtlError, CtlErrorCode};
pub use frame_sink::{BgraImage, HeadlessFrameSink, ScreenshotCapture, MAX_PNG_BYTES};
pub use hooks::{
    ConnectGrantRequest, CtlPlatformHooks, DeviceSummary, ResolvedConnectTarget, StubPlatformHooks,
};
pub use input_engine::{
    validate_batch_steps, ActionStep, HeldInputLeaseTracker, IdempotencyCache, KeyMap,
    HELD_INPUT_LEASE, MAX_BATCH_STEPS,
};
pub use ipc::{
    constant_time_eq, generate_hex_token_32, load_or_create_ipc_secret, read_bounded_line,
    DaemonRequest, IpcEnvelope, IpcResponse, LocalIpcTransport, LoopbackTcpIpc,
};
pub use observation::{
    ObservationRecord, ObservationStore, MAX_OBSERVATIONS_PER_SESSION, OBSERVATION_TTL_MS,
};
pub use pool::{
    ConnectOptions, DeviceBook, DeviceBookEntry, MultiSessionPool, SessionStatusSnapshot,
    SessionSummary, MAX_CONCURRENT_SESSIONS,
};
pub use skill::{default_skill_dir, install_skill, BUILTIN_SKILL_MD};
pub use viewer::LocalViewerServer;
