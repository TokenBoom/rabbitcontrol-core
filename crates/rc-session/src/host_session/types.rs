//! 被控端会话配置、回调工厂与运行摘要类型定义。

use std::net::SocketAddr;
use std::time::Duration;

use rc_net::quic::DEFAULT_MTU;
use rc_pipeline::{HostPipeline, PipelineConfig};
use rc_types::Result;

use crate::auth::{AutoApprover, ConnectionApprover, HostAuthConfig};
use crate::proto::{SessionParams, ToolPermissions};
use crate::StopReason;

/// 被控端会话配置。
pub struct HostSessionConfig {
    /// 监听地址（`0.0.0.0:9901` / `127.0.0.1:0` 均可）。
    pub listen_addr: SocketAddr,
    /// 路径 MTU 预算，默认 `rc_net::quic::DEFAULT_MTU`。
    pub mtu: usize,
    /// host 能力上界：Welcome 裁定时把 client 请求逐字段 min 夹紧到此。
    pub caps: SessionParams,
    /// 管线配置模板；resolution/fps/bitrate 在握手后以裁定值覆盖。
    pub pipeline: PipelineConfig,
    /// accept 后等 Hello 的上限，默认 5s。
    pub handshake_timeout: Duration,
    /// 输入注入器（真机 = rc-input-macos 的 CGEvent 桥；测试 = 记录型替身）。
    pub injector: Box<dyn rc_input::InputInjector>,
    /// 假采集节流：假后端必须 true（坑 4），真采集 false。
    pub pace_capture: bool,
    /// T19：host 侧鉴权配置（默认无密码 / `DEFAULT_AUTH_ITERATIONS` /
    /// `DEFAULT_AUTH_TIMEOUT_US`）。
    pub auth: HostAuthConfig,
    /// T19：连接审批人（全项目唯一审批挂点，默认 [`AutoApprover`]；
    /// T22 托盘弹窗从此处注入）。
    pub approver: Box<dyn ConnectionApprover>,
    /// 被控端工具复用通道按操作类型权限位（默认全允许保持兼容）。
    pub tool_permissions: ToolPermissions,
}

impl HostSessionConfig {
    /// 以监听地址、能力上界与注入器构造（其余字段取默认值）。
    pub fn new(
        listen_addr: SocketAddr,
        caps: SessionParams,
        injector: Box<dyn rc_input::InputInjector>,
    ) -> Self {
        Self {
            listen_addr,
            mtu: DEFAULT_MTU,
            caps,
            pipeline: PipelineConfig::default(),
            handshake_timeout: Duration::from_secs(5),
            injector,
            pace_capture: false,
            auth: HostAuthConfig::default(),
            approver: Box::new(AutoApprover),
            tool_permissions: ToolPermissions::all_allowed(),
        }
    }
}

/// T18：带裁定参数的管线工厂类型（CLI 组合根注入；[`super::HostSession::set_pipeline_factory_for`]）。
pub type PipelineFactoryFor = Box<dyn FnMut(&PipelineConfig) -> Result<HostPipeline> + Send>;

/// Detached 期一拍驱动的迁移结果（[`super::HostSession::tick_detached`] 返回值，
/// 测试断言点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetachOutcome {
    /// 窗口内继续等待（本拍 accept 无连接 / 首条消息未到）。
    Waiting,
    /// 窗口过期，旧管线已按停机红线拆除（stop_capture → tick 排空 →
    /// shutdown）；后续拍继续 accept 等全新会话。
    TornDown,
    /// 收到 ReconnectRequest 且命中：管线复用（FrameSeq 延续），回到
    /// Streaming。
    Resumed,
    /// 收到全新 Hello：旧管线拆除、新会话建立（FrameSeq / 时钟归零，
    /// 管线代数 +1）。
    Replaced,
}

/// 一拍的摘要（[`super::HostSession::tick`] 返回值）。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HostTickReport {
    /// 本拍发出的媒体数据报数。
    pub datagrams_sent: usize,
    /// 本拍注入的输入事件数。
    pub events_injected: usize,
    /// 本拍处理的控制消息数（含 S8 忽略路径）。
    pub control_msgs_handled: usize,
    /// 本拍有任何事件/产出；run 在 !busy 时挂起等待（坑 2）。
    pub busy: bool,
    /// 本拍内进入 Closed 的原因（停机序列已完成）。
    pub closed: Option<StopReason>,
}

/// 会话运行摘要（[`super::HostSession::close`]/[`super::HostSession::run`] 返回值）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRunSummary {
    /// 结束原因。
    pub stop_reason: StopReason,
    /// 全程发出的媒体数据报数（发送成功计；**不含**带宽探测块）。
    pub datagrams_sent: usize,
    /// 全程发出的带宽探测数据报数（BwProbe 块）。
    pub probe_datagrams_sent: usize,
    /// 全程注入的输入事件数。
    pub events_injected: u64,
    /// 调度器授权编码数（== 有结局帧数，S6 断言）。
    pub frames_encoded: u64,
    /// 停机后 trace 未结帧数（扣除「已发出、判定权在对端」的帧），必须为 0（S5/S6 断言）。
    pub unfinished_traces: u64,
    /// 调度器看到的帧总数（进 `on_captured` 即计）。
    pub captured: u64,
    /// 因超期丢弃数。
    pub dropped_stale: u64,
    /// 因重复帧丢弃数（铁律 2：静止屏零编码属正常）。
    pub dropped_repeat: u64,
    /// 因在途预算满丢弃数（铁律 1：编码器吞吐跟不上时出现）。
    pub dropped_budget: u64,
    /// T20：剪贴板同步报告段（嵌入 host 报告 `session.clipboard`）。
    pub clipboard: crate::report::ClipboardReport,
}
