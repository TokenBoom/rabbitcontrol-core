//! `HostSession::read_clipboard_text_now` 全状态边界与安全回归测试。

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rc_capture::{DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent};
use rc_encode::{EncoderConfig, FakeEncoder};
use rc_input::{InputEvent, InputInjector};
use rc_net::{NetEvent, NetStats, Transport};
use rc_session::clipboard::ClipboardBackend;
use rc_session::proto::{
    AuthMethod, ControlMessage, ControllerMeta, Hello, SessionParams, CONTROLLER_MODE_WATCH_ONLY,
    MAX_CLIPBOARD_TEXT_BYTES, PROTOCOL_VERSION,
};
use rc_session::testkit::SharedFakeClipboard;
use rc_session::{HostSession, HostSessionConfig, SessionClock};
use rc_types::{DisplayId, Error, Resolution, Result};

struct DummyInjector;
impl InputInjector for DummyInjector {
    fn inject(&mut self, _events: &[InputEvent]) -> Result<()> {
        Ok(())
    }
    fn set_screen_size(&mut self, _w: u32, _h: u32) {}
}

struct StubTransport {
    incoming: VecDeque<NetEvent>,
}

impl StubTransport {
    fn with_hello(watch_only: bool) -> Self {
        let mut buf = Vec::new();
        let hello = Hello {
            version: PROTOCOL_VERSION,
            session_id: 99,
            requested: SessionParams {
                width: 320,
                height: 180,
                fps: 30,
                bitrate_bps: 1_000_000,
            },
            auth_method: AuthMethod::None,
            auth_payload: Vec::new(),
        };
        ControlMessage::Hello(hello).encode(&mut buf);
        let mut incoming = VecDeque::from([NetEvent::Reliable(buf)]);
        if watch_only {
            let mut meta_buf = Vec::new();
            ControlMessage::ControllerMeta(ControllerMeta {
                device_id: "ctl-1".to_string(),
                device_name: "ctl".to_string(),
                os: "macos".to_string(),
                mode: CONTROLLER_MODE_WATCH_ONLY,
            })
            .encode(&mut meta_buf);
            incoming.push_back(NetEvent::Reliable(meta_buf));
        }
        Self { incoming }
    }
}

impl Transport for StubTransport {
    fn send_datagram(&mut self, _data: &[u8]) -> Result<()> {
        Ok(())
    }
    fn send_reliable(&mut self, _data: &[u8]) -> Result<()> {
        Ok(())
    }
    fn poll(&mut self, _timeout: Duration) -> Result<Vec<NetEvent>> {
        Ok(self.incoming.pop_front().into_iter().collect())
    }
    fn stats(&self) -> NetStats {
        NetStats::default()
    }
}

struct FailingClipboard;
impl ClipboardBackend for FailingClipboard {
    fn change_count(&mut self) -> Result<u64> {
        Ok(1)
    }
    fn read_text(&mut self) -> Result<Option<String>> {
        Err(Error::InvalidConfig(
            "simulated clipboard read error".into(),
        ))
    }
    fn write_text(&mut self, _text: &str) -> Result<()> {
        Ok(())
    }
}

fn make_host(watch_only: bool) -> HostSession {
    let clock_val = Arc::new(Mutex::new(1_000u32));
    let clock: SessionClock = Arc::new(move || *clock_val.lock().unwrap());
    let caps = SessionParams {
        width: 320,
        height: 180,
        fps: 30,
        bitrate_bps: 1_000_000,
    };
    let cfg = HostSessionConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        caps,
        Box::new(DummyInjector),
    );
    let capture = FakeBackend::new(FakeBackendConfig {
        display: DisplayInfo {
            id: DisplayId(0),
            resolution: Resolution::new(320, 180),
            scale: 1.0,
            hdr: false,
        },
        fps: 30,
        content: FakeContent::Static,
        dirty_rect: None,
    })
    .unwrap();
    let encoder = FakeEncoder::new(EncoderConfig {
        resolution: Resolution::new(320, 180),
        fps: 30,
        bitrate_bps: 1_000_000,
        codec: rc_encode::Codec::H264,
        ..EncoderConfig::default()
    })
    .unwrap();
    HostSession::with_parts(
        cfg,
        Box::new(StubTransport::with_hello(watch_only)),
        Box::new(capture),
        Box::new(encoder),
        clock,
    )
    .expect("host with_parts")
}

#[test]
fn read_clipboard_text_now_enforces_state_watch_only_size_and_error_boundaries() {
    // 1) Non-Streaming state must return (false, None) even with clipboard enabled.
    let mut host = make_host(false);
    let cb = SharedFakeClipboard::new();
    cb.simulate_local_copy(Some("pre-connect"));
    host.enable_clipboard(Box::new(cb.clone()));
    assert_eq!(host.read_clipboard_text_now().unwrap(), (false, None));

    // 2) Streaming + text returns (true, Some(text)).
    host.handshake().expect("handshake");
    assert_eq!(
        host.read_clipboard_text_now().unwrap(),
        (true, Some("pre-connect".to_string()))
    );

    // 3) Empty / non-text clipboard returns (true, None).
    cb.simulate_local_copy(None);
    assert_eq!(host.read_clipboard_text_now().unwrap(), (true, None));

    // 4) Oversize (> MAX_CLIPBOARD_TEXT_BYTES) rejected cleanly without truncation.
    let big = "x".repeat(MAX_CLIPBOARD_TEXT_BYTES + 1);
    cb.simulate_local_copy(Some(&big));
    assert_eq!(host.read_clipboard_text_now().unwrap(), (false, None));

    // 5) Disabled clipboard returns (false, None).
    let mut host_no_cb = make_host(false);
    host_no_cb.handshake().expect("handshake no cb");
    assert_eq!(host_no_cb.read_clipboard_text_now().unwrap(), (false, None));

    // 6) watch_only session blocks clipboard read.
    let mut host_wo = make_host(true);
    let cb_wo = SharedFakeClipboard::new();
    cb_wo.simulate_local_copy(Some("secret"));
    host_wo.enable_clipboard(Box::new(cb_wo));
    host_wo.handshake().expect("handshake wo");
    let tick_report = host_wo
        .tick(Duration::from_millis(1))
        .expect("tick wo meta");
    assert_eq!(tick_report.control_msgs_handled, 1);
    assert_eq!(host_wo.read_clipboard_text_now().unwrap(), (false, None));

    // 7) Backend error returns (false, None) without tearing down session.
    let mut host_err = make_host(false);
    host_err.enable_clipboard(Box::new(FailingClipboard));
    host_err.handshake().expect("handshake err");
    assert_eq!(host_err.read_clipboard_text_now().unwrap(), (false, None));
}
