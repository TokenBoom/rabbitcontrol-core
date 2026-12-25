mod auth_and_observations;
mod error_handling_and_input_ack;
mod handshake_and_reconnect;
mod watchdog_and_capabilities;
mod watchdog_p0_regressions;

pub(super) use super::*;
pub(super) use crate::proto::{HostFlags, PROTOCOL_VERSION};
pub(super) use crate::testkit::MockTransport;
pub(super) use rc_decode::{FakeDecoder, FakeDecoderConfig};
pub(super) use rc_input::{InputEvent, MouseButton};
pub(super) use rc_net::NetEvent;
pub(super) use rc_proto::{split_frame, MAX_PAYLOAD};
pub(super) use rc_render::{FakeRenderer, FakeRendererConfig};
pub(super) use rc_types::Timestamp;
pub(super) use rc_types::{FrameKind, FrameSeq};

/// 请求参数（host caps 对齐 64×64@30、1Mbps）。
pub(super) fn req() -> SessionParams {
    SessionParams {
        width: 64,
        height: 64,
        fps: 30,
        bitrate_bps: 1_000_000,
    }
}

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
        // 控制端不分片（split_frame 只在被控端），模板默认值即可。
        max_packet_payload: rc_proto::MAX_PAYLOAD,
        ..PipelineConfig::default()
    }
}

/// 脚本型输入捕获：按队列一次性吐事件。
pub(super) struct ScriptedCapture {
    pub(super) scripted: Vec<InputEvent>,
}

impl rc_input::InputCapture for ScriptedCapture {
    fn next_events(&mut self, _timeout: Duration) -> Result<Vec<InputEvent>> {
        Ok(std::mem::take(&mut self.scripted))
    }
}

pub(super) fn cfg(scripted: Vec<InputEvent>) -> ClientSessionConfig {
    ClientSessionConfig {
        peer_addr: "127.0.0.1:9901".parse().unwrap(),
        mtu: DEFAULT_MTU,
        requested: req(),
        session_id: 7,
        pipeline: pcfg(),
        connect_timeout: Duration::from_secs(1),
        handshake_timeout: Duration::from_millis(500),
        capture: Box::new(ScriptedCapture { scripted }),
        input_window: rc_input::DEFAULT_WINDOW,
        auth: ClientAuthConfig::default(),
    }
}

pub(super) fn zero_clock() -> SessionClock {
    Arc::new(|| 0)
}

pub(super) fn fake_decoder(drop_first_n: u32) -> Box<dyn Decoder> {
    Box::new(
        FakeDecoder::new(FakeDecoderConfig {
            resolution: rc_types::Resolution::new(64, 64),
            drop_first_n,
            ..FakeDecoderConfig::default()
        })
        .expect("fake decoder"),
    )
}

pub(super) fn fake_renderer() -> Box<dyn Renderer> {
    Box::new(
        FakeRenderer::new(FakeRendererConfig {
            size: (64, 64),
            ..FakeRendererConfig::default()
        })
        .expect("fake renderer"),
    )
}

/// 一条合法 Welcome（可定制 granted/session_id/auth）。
pub(super) fn welcome_msg(
    session_id: u64,
    granted: SessionParams,
    auth: proto::AuthStatus,
) -> ControlMessage {
    ControlMessage::Welcome(proto::Welcome {
        session_id,
        granted,
        auth_status: auth,
        host_flags: HostFlags(0),
    })
}

/// 预置 Welcome 并完成握手的会话（返回会话与传输句柄）。
pub(super) fn handshaken(scripted: Vec<InputEvent>) -> (ClientSession, MockTransport) {
    handshaken_with(welcome_msg(7, req(), proto::AuthStatus::Ok), scripted)
}

pub(super) fn handshaken_with(
    welcome: ControlMessage,
    scripted: Vec<InputEvent>,
) -> (ClientSession, MockTransport) {
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome);
    let mut handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg(scripted),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts");
    client.handshake().expect("handshake");
    let _ = &mut handle;
    (client, handle)
}

/// 手工造一个媒体数据报（单包帧；rc-proto 的 split_frame）。
pub(super) fn media_datagram(seq: u64, kind: FrameKind, ts: u32) -> Vec<u8> {
    let payload = vec![7u8; 64];
    split_frame(
        FrameSeq(seq),
        kind,
        Timestamp(ts),
        Timestamp(ts + 500),
        0,
        &payload,
        MAX_PAYLOAD,
    )
    .remove(0)
}

// ─────────────────────────────────────────────────────────────
// T17：断线重连（Reconnecting / 指数退避 / 强制 IDR / 刷新重建）
// ─────────────────────────────────────────────────────────────

/// 指定 host_flags 的合法 Welcome 线编码（重连裁定断言用）。
pub(super) fn welcome_with_flags(session_id: u64, flags: u8) -> ControlMessage {
    ControlMessage::Welcome(proto::Welcome {
        session_id,
        granted: req(),
        auth_status: proto::AuthStatus::Ok,
        host_flags: proto::HostFlags(flags),
    })
}

/// 脚本化管线工厂：每次建一个全假后端的新 ControllerPipeline
///（Rebuilt 路径的确定性重建；时钟由会话统一 set_clock）。
pub(super) fn controller_factory() -> Box<dyn FnMut() -> Result<ControllerPipeline> + Send> {
    Box::new(|| {
        let p = ControllerPipeline::with_backends(pcfg(), fake_decoder(0), fake_renderer())?;
        Ok(p)
    })
}

/// 计数 connect 工厂：前 `fail_first_n` 次返回 Err（模拟对端不可达）；
/// 之后每次返回一个预置 `preload` 消息的 MockTransport（句柄留存供
/// 断言）。返回 (工厂, 创建的 transport 句柄表, 调用计数)。
pub(super) fn scripted_connect_factory(
    fail_first_n: u32,
    preload: Vec<ControlMessage>,
) -> (
    ConnectFactory,
    std::sync::Arc<std::sync::Mutex<Vec<MockTransport>>>,
    std::sync::Arc<std::sync::atomic::AtomicU32>,
) {
    use std::sync::atomic::{AtomicU32, Ordering};
    let calls = std::sync::Arc::new(AtomicU32::new(0));
    let handles: std::sync::Arc<std::sync::Mutex<Vec<MockTransport>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let calls2 = std::sync::Arc::clone(&calls);
    let handles2 = std::sync::Arc::clone(&handles);
    let f = Box::new(move || {
        let n = calls2.fetch_add(1, Ordering::SeqCst) + 1;
        if n <= fail_first_n {
            return Err(Error::Network(format!(
                "attempt {n}: unreachable (scripted)"
            )));
        }
        let mut mock = MockTransport::new();
        for m in &preload {
            mock.deliver_reliable(m);
        }
        handles2.lock().expect("factory handles").push(mock.clone());
        Ok(Box::new(mock) as Box<dyn Transport>)
    });
    (f, handles, calls)
}

/// 以指定捕获器构造 cfg（其余与 [`cfg`] 一致）。
pub(super) fn cfg_with_capture(capture: Box<dyn rc_input::InputCapture>) -> ClientSessionConfig {
    ClientSessionConfig {
        capture,
        ..cfg(Vec::new())
    }
}

/// 可变注入钟（µs，u32 会话钟口径；修复卡 B-2 测试用）。
pub(super) fn mutable_clock() -> (SessionClock, std::sync::Arc<std::sync::Mutex<u32>>) {
    let v = std::sync::Arc::new(std::sync::Mutex::new(0u32));
    let v2 = std::sync::Arc::clone(&v);
    (Arc::new(move || *v2.lock().expect("clock")), v)
}

/// 以自定义钟 + 捕获器完成握手（修复卡 B-2 测试底座）。
pub(super) fn handshaken_with_clock(
    clock: SessionClock,
    capture: Box<dyn rc_input::InputCapture>,
) -> (ClientSession, MockTransport) {
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg_with_capture(capture),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        clock,
    )
    .expect("with_parts");
    client.handshake().expect("handshake");
    (client, handle)
}
