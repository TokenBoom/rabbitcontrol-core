mod auth_and_approval;
mod capabilities_and_busy;
mod clock_wrap;
mod handshake_and_streaming;
mod media_and_watchdog;
mod passthrough_pacer_drop;
mod pending_stream_bounds;
mod reconnect_and_resume;
mod watchdog_suppress_cancel;

pub(super) use super::handshake::clamp_params_with_aspect;
pub(super) use super::*;
pub(super) use crate::proto::{
    self, AuthStatus, ByeReason, Hello, HostFlags, Welcome, PROTOCOL_VERSION,
};
pub(super) use crate::reconnect::ReconnectRequest;
pub(super) use crate::testkit::MockTransport;
pub(super) use rc_capture::{DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent};
pub(super) use rc_encode::{EncoderConfig, FakeEncoder};
pub(super) use rc_input::{encode_events, InputEvent, InputInjector, MouseButton};
pub(super) use rc_net::NetEvent;
pub(super) use rc_trace::Mark;
pub(super) use std::sync::atomic::{AtomicU64, Ordering};
pub(super) use std::sync::Mutex;
pub(super) use std::time::Instant;

/// 假采集的帧间隔（30fps → 33334µs；FakeBackend 向上取整）。
pub(super) const FRAME_INTERVAL_US: u32 = 1_000_000u32.div_ceil(30);

/// 记录型注入器：事件经 Arc 共享给测试断言（会话把它 Box 走了）。
pub(super) struct RecordingInjector {
    events: std::sync::Arc<Mutex<Vec<InputEvent>>>,
}

impl RecordingInjector {
    pub(super) fn new() -> (Self, std::sync::Arc<Mutex<Vec<InputEvent>>>) {
        let events = std::sync::Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                events: events.clone(),
            },
            events,
        )
    }
}

impl InputInjector for RecordingInjector {
    fn inject(&mut self, events: &[InputEvent]) -> Result<()> {
        self.events
            .lock()
            .expect("injector lock")
            .extend_from_slice(events);
        Ok(())
    }
    fn set_screen_size(&mut self, _w: u32, _h: u32) {}
}

/// host 能力上界（64×64@30、1Mbps——小分辨率测试瞬时）。
pub(super) fn caps() -> SessionParams {
    SessionParams {
        width: 64,
        height: 64,
        fps: 30,
        bitrate_bps: 1_000_000,
    }
}

/// 管线模板（与 caps 对齐的 64×64@30）。
pub(super) fn pcfg() -> PipelineConfig {
    PipelineConfig {
        resolution: rc_types::Resolution::new(64, 64),
        fps: 30,
        bitrate_bps: 1_000_000,
        prefer_hardware: false,
        target_latency_us: 22_000,
        trace_capacity: 1024,
        diff: rc_pipeline::DiffMode::TrustPlatform,
        clock_origin_us: None,
        // 模板取默认预算；真 QUIC 路径由 expect_hello 按 N2 覆盖为 1120。
        max_packet_payload: rc_proto::MAX_PAYLOAD,
        ..PipelineConfig::default()
    }
}

pub(super) fn host_cfg(injector: Box<dyn InputInjector>) -> HostSessionConfig {
    HostSessionConfig {
        listen_addr: "127.0.0.1:9901".parse().unwrap(),
        mtu: DEFAULT_MTU,
        caps: caps(),
        pipeline: pcfg(),
        handshake_timeout: Duration::from_millis(500),
        injector,
        pace_capture: true, // 假后端必须节流（坑 4）
        auth: HostAuthConfig::default(),
        approver: Box::new(AutoApprover),
        tool_permissions: ToolPermissions::all_allowed(),
    }
}

pub(super) fn fake_capture(content: FakeContent) -> Box<dyn CaptureBackend> {
    Box::new(
        FakeBackend::new(FakeBackendConfig {
            display: DisplayInfo {
                id: rc_types::DisplayId(0),
                resolution: rc_types::Resolution::new(64, 64),
                scale: 1.0,
                hdr: false,
            },
            fps: 30,
            content,
            dirty_rect: None,
        })
        .expect("fake capture"),
    )
}

pub(super) fn fake_encoder() -> Box<dyn Encoder> {
    Box::new(
        FakeEncoder::with_tuning(
            EncoderConfig {
                resolution: rc_types::Resolution::new(64, 64),
                fps: 30,
                bitrate_bps: 1_000_000,
                ..EncoderConfig::default()
            },
            500,
            128,
        )
        .expect("fake encoder"),
    )
}

/// 恒 0 会话钟：调度器 now=0 恒小于帧 deadline，帧不会被误判超期。
pub(super) fn zero_clock() -> SessionClock {
    Arc::new(|| 0)
}

/// 一条合法 Hello（可指定请求参数与鉴权方式）。
pub(super) fn hello_msg(requested: SessionParams, auth: proto::AuthMethod) -> ControlMessage {
    ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 4242,
        requested,
        auth_method: auth,
        auth_payload: vec![],
    })
}

/// 预置 Hello 并完成握手的会话（返回会话与传输句柄）。
pub(super) fn handshaken(
    injector: Box<dyn InputInjector>,
    requested: SessionParams,
) -> (HostSession, MockTransport) {
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(requested, proto::AuthMethod::None));
    let handle = mock.clone();
    let mut host = HostSession::with_parts(
        host_cfg(injector),
        Box::new(mock),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    host.handshake().expect("handshake");
    (host, handle)
}

/// 可变注入钟（铁律 4：仍由测试注入，不读墙钟）——发现 4/5 的双纪元
/// 与双轮断线场景需要测试推进会话钟。槽存 u64，闭包内饱和到 u32 域。
pub(super) fn mutable_clock() -> (Arc<Mutex<u64>>, SessionClock) {
    let slot = Arc::new(Mutex::new(0u64));
    let clock: SessionClock = {
        let slot = Arc::clone(&slot);
        Arc::new(move || u32::try_from(*slot.lock().expect("clock lock")).unwrap_or(u32::MAX))
    };
    (slot, clock)
}

/// 指定注入钟的握手会话（发现 4/5 用；其余与 [`handshaken`] 同）。
pub(super) fn handshaken_at(
    injector: Box<dyn InputInjector>,
    clock: SessionClock,
) -> (HostSession, MockTransport) {
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let handle = mock.clone();
    let mut host = HostSession::with_parts(
        host_cfg(injector),
        Box::new(mock),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        clock,
    )
    .expect("with_parts");
    host.handshake().expect("handshake");
    (host, handle)
}

/// 驱动会话直到新数据报产出（或超轮数 panic）。返回产出前后的总量。
pub(super) fn drive_until_datagram(
    host: &mut HostSession,
    handle: &MockTransport,
    max_rounds: usize,
) {
    let prev = handle.datagrams_sent().len();
    for _ in 0..max_rounds {
        host.tick(Duration::from_millis(0)).expect("tick");
        if handle.datagrams_sent().len() > prev {
            return;
        }
        host.pipeline().wait_event(Duration::from_millis(2));
    }
    panic!("drive_until_datagram：{max_rounds} 轮内没有新数据报（管线饿死）");
}

/// 「已发出但无结局」的帧数（与 stop_with 第 ⑤ 步同一判据）。
pub(super) fn count_sent_unresolved(p: &HostPipeline) -> u64 {
    p.trace()
        .frames()
        .iter()
        .filter(|f| f.outcome().is_none() && f.at(Mark::Sent).is_some())
        .count() as u64
}

// ─────────────────────────────────────────────────────────────
// T17：断线重连（Detached / 保持窗口 / 裁定 / 饱和守卫 / PathChanged）
// ─────────────────────────────────────────────────────────────

/// 脚本化管线工厂：每次建一个全假后端的新 HostPipeline（Replaced /
/// 刷新路径的确定性重建；时钟由 expect_hello 统一 set_clock）。
pub(super) fn scripted_pipeline_factory() -> Box<dyn FnMut() -> Result<HostPipeline> + Send> {
    Box::new(|| {
        HostPipeline::with_backends_paced(
            pcfg(),
            fake_capture(FakeContent::Dynamic),
            fake_encoder(),
            true, // 假后端必须节流（坑 4）
        )
    })
}

/// 一个已发出的媒体数据报的最大帧序号（无数据报时 None）。
pub(super) fn max_sent_seq(handle: &MockTransport) -> Option<u64> {
    handle
        .datagrams_sent()
        .iter()
        .filter_map(|d| rc_pipeline::host::datagram_header(d).ok())
        .map(|h| h.frame_seq.0)
        .max()
}

/// 测试辅助：忽略测试里的第二会话状态读取（避免 unused 警告的直读）。
pub(super) fn host2_state(host: &HostSession) -> SessionState {
    host.state()
}
