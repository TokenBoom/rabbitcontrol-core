use std::collections::HashSet;

use super::*;

thread_local! {
    static TEST_ENABLED_OVERRIDE: std::cell::Cell<Option<bool>> =
        const { std::cell::Cell::new(None) };
    static TEST_LOG_DIR_OVERRIDE: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn test_enabled_override() -> Option<bool> {
    TEST_ENABLED_OVERRIDE.with(std::cell::Cell::get)
}

pub(super) fn test_log_dir_override() -> Option<PathBuf> {
    TEST_LOG_DIR_OVERRIDE.with(|slot| slot.borrow().clone())
}

struct ScopedTestLogEnv {
    dir: PathBuf,
    prev_enabled_override: Option<bool>,
    prev_dir_override: Option<PathBuf>,
}

impl ScopedTestLogEnv {
    fn new(tag: &str, enabled: bool) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "rc-debug-log-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let prev_dir_override =
            TEST_LOG_DIR_OVERRIDE.with(|slot| slot.borrow_mut().replace(dir.clone()));
        let prev_enabled_override = TEST_ENABLED_OVERRIDE.with(|slot| slot.replace(Some(enabled)));
        Self {
            dir,
            prev_enabled_override,
            prev_dir_override,
        }
    }
}

impl Drop for ScopedTestLogEnv {
    fn drop(&mut self) {
        TEST_ENABLED_OVERRIDE.with(|slot| slot.set(self.prev_enabled_override));
        TEST_LOG_DIR_OVERRIDE.with(|slot| *slot.borrow_mut() = self.prev_dir_override.take());
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn wait_for_file_contains(path: &Path, needle: &str, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(content) = fs::read_to_string(path) {
            if content.contains(needle) {
                return content;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    fs::read_to_string(path).unwrap_or_default()
}

#[test]
fn format_unix_duration_matches_iso_utc() {
    // 2026-12-01T07:16:25.123Z
    let secs = 1_796_109_385u64;
    let formatted = format_unix_duration(Duration::new(secs, 123_000_000));
    assert!(
        formatted.starts_with("2026-12-01T07:16:25.123Z ms="),
        "{formatted}"
    );
}

#[test]
fn write_line_rotates_at_max_bytes() {
    let dir = std::env::temp_dir().join(format!(
        "rc-debug-log-test-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let path = dir.join("debug-host.log");
    write_line_with_rotation(&path, "first-line-1234567890", 16);
    write_line_with_rotation(&path, "second-line", 16);
    let cur = fs::read_to_string(&path).unwrap();
    let bak = fs::read_to_string(dir.join("debug-host.log.1")).unwrap();
    assert_eq!(cur.trim(), "second-line");
    assert_eq!(bak.trim(), "first-line-1234567890");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn host_tracker_computes_exact_deltas_and_handles_reset() {
    let env = ScopedTestLogEnv::new("host-tracker", false);
    let mut tracker = HostDebugTracker::new();
    let t0 = Instant::now();
    let mut s0 = HostDebugSample {
        pipe: HostPipelineDiagSnapshot::default(),
        tx: TransportTxDiag::default(),
        idr_req_rx: 0,
        idr_req_rx_by_reason: [0; 3],
        idr_req_fwd: 0,
        idr_req_fwd_by_reason: [0; 3],
        idr_req_suppressed: 0,
        bitrate_bps: 30_000_000,
        fec_active: false,
        fec_smoothed_loss: 0.0,
        width: 2816,
        height: 1824,
        fps_cfg: 120,
        path_label: "UDP LAN",
    };
    assert!(tracker.record_sample(t0, s0).is_none());

    s0.pipe.capture.callbacks_total = 120;
    s0.pipe.capture.delivered_frames = 115;
    s0.pipe.capture.mailbox_overwrites = 5;
    s0.pipe.cap_mailbox_overwrites = 2;
    s0.pipe.tx_backpressure_drops = 10;
    s0.pipe.sched_raw.encoded = 103;
    s0.pipe.enc_done_ok = 103;
    s0.pipe.enc_frame_bytes_max_window = 204_800;
    s0.tx.pacer_dropped_frames = 1;
    s0.tx.pacer_dropped_packets = 28;
    s0.tx.quic_backpressure_waits = 7;
    s0.idr_req_rx = 5;
    s0.idr_req_rx_by_reason = [1, 3, 1];
    s0.idr_req_fwd = 3;
    s0.idr_req_fwd_by_reason = [1, 1, 1];
    s0.idr_req_suppressed = 2;
    tracker.observe_tx_queued_bytes(98_304);

    let line = tracker
        .record_sample(t0 + Duration::from_secs(1), s0)
        .expect("second sample emits 1S line");
    assert!(line.contains("sck_cb=120"), "{line}");
    assert!(line.contains("sck_ovw=5"), "{line}");
    assert!(line.contains("cap_ovw=2"), "{line}");
    assert!(line.contains("tx_bp=10"), "{line}");
    assert!(line.contains("enc_in=103"), "{line}");
    assert!(line.contains("enc_max_kb=200.0"), "{line}");
    assert!(
        line.contains("idr_rx=5/3(d=1/1,w=3/1,r=1/1,sup=2)"),
        "{line}"
    );
    assert!(line.contains("pacer_df=1 pacer_dp=28"), "{line}");
    assert!(line.contains("pq_max_kb=96.0"), "{line}");
    assert!(line.contains("q_bp=7"), "{line}");
    // Drain async writer so the enqueued line never leaks into subsequent tests' temp dirs.
    let _ = wait_for_file_contains(
        &env.dir.join(HOST_DEBUG_LOG_FILE),
        "[1S HOST]",
        Duration::from_secs(2),
    );
}

#[test]
fn client_tracker_separates_partial_nacks_from_wire_holes() {
    let env = ScopedTestLogEnv::new("client-tracker", false);
    let mut tracker = ClientDebugTracker::new();
    let t0 = Instant::now();
    let mut s = ClientDebugSample {
        pipe: ControllerDiagSnapshot::default(),
        rx: TransportRxDiag::default(),
        idr_req_sent: 0,
        idr_req_by_reason: [0; 3],
        idr_retries: 0,
        watchdog_fires: 0,
        watchdog_fires_by_cause: [0; 4],
        hud_fps: 120.0,
        hud_bitrate_kbps: 15_000,
        hud_loss_rate: 0.0,
        rtt_ms: 5.2,
        frm_p50_ms: 14.3,
        bwe_target_bps: 30_000_000,
        path_label: "UDP LAN",
        width: 2816,
        height: 1824,
        fps_cfg: 120,
    };
    assert!(tracker.record_sample(t0, s).is_none());

    s.rx.arrivals = 2000;
    s.rx.nacks_partial = 3;
    s.rx.nacks_wire_hole = 40;
    s.rx.wire_holes_settled = 2;
    s.pipe.chain_broken_us = 185_000;
    s.pipe.chain_broken_dropped_p = 18;
    s.pipe.displayed = 84;
    s.pipe.render.presented_drawables = 80;
    s.pipe.render.superseded_frames = 4;
    s.idr_req_sent = 4;
    s.idr_req_by_reason = [1, 2, 1];
    s.idr_retries = 1;
    s.watchdog_fires = 2;
    s.watchdog_fires_by_cause = [1, 1, 0, 0];

    let line = tracker
        .record_sample(t0 + Duration::from_secs(1), s)
        .expect("second sample emits 1S line");
    assert!(line.contains("nk_part=3 nk_hole=40(2f)"), "{line}");
    assert!(line.contains("broken_ms=185 broken_p=18"), "{line}");
    assert!(line.contains("disp=84 m_pres=80 m_sup=4"), "{line}");
    assert!(line.contains("idr_req=4(d=1,w=2,r=1,ret=1,wd=2)"), "{line}");
    assert!(
        line.ends_with("bwe=30000k wd_src=2s:1,inp:1,idr:0,unh:0"),
        "{line}"
    );

    // reset() 后首拍重新锚定基线，下一拍差值正确归零/仅计增量。
    tracker.reset();
    assert!(tracker
        .record_sample(t0 + Duration::from_secs(2), s)
        .is_none());
    s.watchdog_fires = 5;
    s.watchdog_fires_by_cause = [1, 1, 1, 2];
    let line2 = tracker
        .record_sample(t0 + Duration::from_secs(3), s)
        .expect("post-reset sample");
    assert!(
        line2.ends_with("bwe=30000k wd_src=2s:0,inp:0,idr:1,unh:2"),
        "{line2}"
    );
    // Drain async writer so the enqueued line never leaks into subsequent tests' temp dirs.
    let _ = wait_for_file_contains(
        &env.dir.join(CLIENT_DEBUG_LOG_FILE),
        "[1S CLIENT]",
        Duration::from_secs(2),
    );
}

#[test]
fn log_p2p_event_creates_no_files_when_disabled() {
    let env = ScopedTestLogEnv::new("p2p-disabled", false);
    assert!(!is_debug_log_enabled());

    log_p2p_event(
        DebugLogRole::Client,
        "sid-disabled-1",
        "punch_start",
        "cause=ok",
    );
    log_p2p_event(
        DebugLogRole::Host,
        "sid-disabled-2",
        "punch_done",
        "cause=no_rx_blackhole",
    );
    std::thread::sleep(Duration::from_millis(40));

    assert!(
        !env.dir.exists(),
        "disabled log_p2p_event must not create log directory or files"
    );
}

#[test]
fn log_p2p_event_sanitizes_newlines_and_formats_client_and_host_lines() {
    let env = ScopedTestLogEnv::new("p2p-enabled", true);
    assert!(is_debug_log_enabled());

    log_p2p_event(
        DebugLogRole::Client,
        "sid\r\n123",
        "tcp\npunch",
        "cause=tcp_punch_timeout\rnote=line1\nline2",
    );
    log_p2p_event(
        DebugLogRole::Host,
        "sid-host\r456",
        "udp_rx\r\ncheck",
        "cause=one_way_rx_only\nextra=ok",
    );

    let client_path = env.dir.join(CLIENT_DEBUG_LOG_FILE);
    let host_path = env.dir.join(HOST_DEBUG_LOG_FILE);

    let client_content =
        wait_for_file_contains(&client_path, "[P2P CLIENT]", Duration::from_secs(2));
    let host_content = wait_for_file_contains(&host_path, "[P2P HOST]", Duration::from_secs(2));

    let client_lines: Vec<&str> = client_content.lines().collect();
    assert_eq!(
        client_lines.len(),
        1,
        "multiline input must be collapsed into a single client log line: {client_content:?}"
    );
    assert!(
        client_lines[0].contains(
            "[P2P CLIENT] sid=sid 123 stage=tcp punch cause=tcp_punch_timeout note=line1 line2"
        ),
        "unexpected client P2P line: {}",
        client_lines[0]
    );

    let host_p2p_lines: Vec<&str> = host_content
        .lines()
        .filter(|l| l.contains("[P2P HOST]"))
        .collect();
    assert_eq!(
        host_p2p_lines.len(),
        1,
        "multiline input must be collapsed into a single host log line: {host_content:?}"
    );
    assert!(
        host_p2p_lines[0].contains(
            "[P2P HOST] sid=sid-host 456 stage=udp_rx check cause=one_way_rx_only extra=ok"
        ),
        "unexpected host P2P line: {}",
        host_p2p_lines[0]
    );
}

#[test]
fn secret_fingerprint_hex4_is_deterministic_and_redacts_secret() {
    assert_eq!(secret_fingerprint_hex4(""), "-");
    assert_eq!(secret_fingerprint_hex4("   \t\n  "), "-");

    let secret = "SECRET-TOKEN-XYZ-!@#";
    let fp1 = secret_fingerprint_hex4(secret);
    let fp2 = secret_fingerprint_hex4(secret);
    assert_eq!(fp1, fp2);
    assert_eq!(fp1.len(), 4);
    assert!(
        fp1.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')),
        "fingerprint must be 4 lowercase hex chars, got {fp1:?}"
    );
    assert!(!secret.contains(&fp1));
    assert!(!fp1.contains("SECRET"));
    assert_ne!(fp1, secret_fingerprint_hex4("DIFFERENT-SECRET-TOKEN-UVW"));
}

#[test]
fn p2p_fail_cause_as_str_values_are_unique_and_non_empty() {
    let all = [
        P2pFailCause::Ok,
        P2pFailCause::ProxyBypass,
        P2pFailCause::NoCandidates,
        P2pFailCause::PortLeaseMismatch,
        P2pFailCause::UdpBlockedSelf,
        P2pFailCause::UdpBlockedPeer,
        P2pFailCause::TunHijackSuspected,
        P2pFailCause::NoRxBlackhole,
        P2pFailCause::OneWayRxOnly,
        P2pFailCause::AuthOrSessionMismatch,
        P2pFailCause::PeerStaleOrOffline,
        P2pFailCause::QuicHandshakeTimeout,
        P2pFailCause::MtlsVerifyFailed,
        P2pFailCause::TcpProbeFailed,
        P2pFailCause::TcpPeerUnsupported,
        P2pFailCause::TcpPunchTimeout,
        P2pFailCause::TcpRcptFailed,
        P2pFailCause::CancelledByWinner,
        P2pFailCause::CancelledByTakeover,
        P2pFailCause::CancelledByUser,
    ];
    let mut seen = HashSet::new();
    for cause in all {
        let s = cause.as_str();
        assert!(!s.is_empty());
        assert!(
            s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "cause label must be snake_case: {s:?}"
        );
        assert!(seen.insert(s), "duplicate P2pFailCause::as_str(): {s:?}");
    }
    assert_eq!(seen.len(), 20);
    assert_eq!(P2pFailCause::Ok.as_str(), "ok");
    assert_eq!(P2pFailCause::TcpRcptFailed.as_str(), "tcp_rcpt_failed");
    assert_eq!(P2pFailCause::CancelledByUser.as_str(), "cancelled_by_user");
}

#[cfg(unix)]
#[test]
fn write_line_enforces_0600_0700_and_refuses_symlinks() {
    use std::os::unix::fs::PermissionsExt;

    let base = std::env::temp_dir().join(format!(
        "rc-debug-log-sec-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let log_dir = base.join("logs");
    let log_path = log_dir.join("debug-host.log");

    write_line_with_rotation(&log_path, "safe-entry", 1024);
    let dir_mode = fs::symlink_metadata(&log_dir).unwrap().permissions().mode() & 0o7777;
    let file_mode = fs::symlink_metadata(&log_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(file_mode, 0o600);

    // 将日志路径替换为指向外部受害文件的符号链接，必须拒绝追加写入。
    let victim = base.join("victim.txt");
    fs::write(&victim, b"untouched").unwrap();
    let sym_log = log_dir.join("debug-symlink.log");
    std::os::unix::fs::symlink(&victim, &sym_log).unwrap();
    write_line_with_rotation(&sym_log, "injected-line", 1024);
    assert_eq!(
        fs::read_to_string(&victim).unwrap(),
        "untouched",
        "debug_log 必须拒绝跟随符号链接写入外部文件"
    );

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn open_flags_use_platform_libc_nofollow_and_nonblock() {
    assert_ne!(libc::O_NOFOLLOW, 0);
    assert_ne!(libc::O_NONBLOCK, 0);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    assert_eq!(
        libc::O_NOFOLLOW & libc::O_DIRECT,
        0,
        "O_NOFOLLOW 绝不能与 O_DIRECT 重叠（防止 linux/aarch64 常量错位回归）"
    );
}

#[cfg(unix)]
#[test]
fn open_debug_log_and_write_line_on_fifo_return_immediately_without_blocking() {
    let base = std::env::temp_dir().join(format!(
        "rc-debug-log-fifo-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    fs::create_dir_all(&base).unwrap();
    let fifo_path = base.join("debug.fifo");

    let status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("mkfifo should be available on unix");
    assert!(status.success(), "mkfifo failed: {status}");

    let start = Instant::now();
    let open_res = open_debug_log_options(&fifo_path).open(&fifo_path);
    assert!(
        open_res.is_err(),
        "带 O_NONBLOCK 打开无读者的 FIFO 必须立即失败，实际: {open_res:?}"
    );
    write_line_with_rotation(&fifo_path, "should-not-block", 1024);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "对 FIFO 打开或写日志不得阻塞，耗时 {:?}",
        start.elapsed()
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn debug_log_dir_override_respects_priority_and_normalizes_empty_path() {
    struct ResetGuard;
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            set_debug_log_dir_override(None);
        }
    }
    let _guard = ResetGuard;

    let default_dir = config_paths::logs_dir();
    set_debug_log_dir_override(None);
    assert_eq!(debug_log_dir(), default_dir);

    // 空路径归一化为 None
    set_debug_log_dir_override(Some(PathBuf::new()));
    assert_eq!(debug_log_dir(), default_dir);

    // 显式目录覆盖生效
    let custom = std::env::temp_dir().join("rc-custom-mobile-logs");
    set_debug_log_dir_override(Some(custom.clone()));
    assert_eq!(debug_log_dir(), custom);

    // #[cfg(test)] 线程局部覆盖优先级高于进程覆盖
    let scoped = ScopedTestLogEnv::new("priority-check", false);
    assert_eq!(debug_log_dir(), scoped.dir);
    drop(scoped);
    assert_eq!(debug_log_dir(), custom);
}
