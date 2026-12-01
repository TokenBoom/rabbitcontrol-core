use super::*;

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
    let mut tracker = HostDebugTracker::new();
    let t0 = Instant::now();
    let mut s0 = HostDebugSample {
        pipe: HostPipelineDiagSnapshot::default(),
        tx: TransportTxDiag::default(),
        idr_req_rx: 0,
        idr_req_fwd: 0,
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
    assert!(line.contains("pacer_df=1 pacer_dp=28"), "{line}");
    assert!(line.contains("pq_max_kb=96.0"), "{line}");
    assert!(line.contains("q_bp=7"), "{line}");
}

#[test]
fn client_tracker_separates_partial_nacks_from_wire_holes() {
    let mut tracker = ClientDebugTracker::new();
    let t0 = Instant::now();
    let mut s = ClientDebugSample {
        pipe: ControllerDiagSnapshot::default(),
        rx: TransportRxDiag::default(),
        idr_req_sent: 0,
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

    let line = tracker
        .record_sample(t0 + Duration::from_secs(1), s)
        .expect("second sample emits 1S line");
    assert!(line.contains("nk_part=3 nk_hole=40(2f)"), "{line}");
    assert!(line.contains("broken_ms=185 broken_p=18"), "{line}");
    assert!(line.contains("disp=84 m_pres=80 m_sup=4"), "{line}");
}
