use super::*;

fn base_sample() -> HudSample {
    HudSample {
        at_us: 0,
        displayed: 0,
        bytes_recv: 0,
        rtt_us: Some(4_500),
        loss_rate: 0.0125,
        e2e_p50_ms: Some(12.3),
        width: 1920,
        height: 1080,
    }
}

#[test]
fn hud_derive_computes_deltas() {
    let s0 = base_sample();
    // 首样本（无 prev）：fps / bitrate 必须为 0
    let first = HudSnapshot::derive(None, &s0);
    assert_eq!(first.fps, 0.0);
    assert_eq!(first.bitrate_kbps, 0.0);
    assert_eq!(first.transport, "UDP LAN");
    assert_eq!(first.resolution, "1920x1080");
    assert_eq!(first.rtt_ms, Some(4.5));
    assert_eq!(first.frame_ms, Some(12.3));
    assert!((first.loss_pct - 1.25).abs() < 1e-6);

    // 1 秒后：Δdisplayed=60 -> fps=60.0；Δbytes=125000 -> bitrate_kbps=1000.0
    let s1 = HudSample {
        at_us: 1_000_000,
        displayed: 60,
        bytes_recv: 125_000,
        ..s0.clone()
    };
    let snap = HudSnapshot::derive(Some(&s0), &s1);
    assert!((snap.fps - 60.0).abs() < 1e-9);
    assert!((snap.bitrate_kbps - 1000.0).abs() < 1e-9);

    // Δt == 0 不产生 NaN，归零
    let same_t = HudSnapshot::derive(Some(&s1), &s1);
    assert_eq!(same_t.fps, 0.0);
    assert_eq!(same_t.bitrate_kbps, 0.0);
    assert!(!same_t.fps.is_nan());
    assert!(!same_t.bitrate_kbps.is_nan());
}

#[test]
fn hud_elapsed_formats_hms() {
    let mut s = base_sample();
    s.at_us = 0;
    assert_eq!(HudSnapshot::derive(None, &s).elapsed, "00:00:00");

    s.at_us = 11_999_999;
    assert_eq!(HudSnapshot::derive(None, &s).elapsed, "00:00:11");

    s.at_us = 3_661_000_000; // 1h 1m 1s
    assert_eq!(HudSnapshot::derive(None, &s).elapsed, "01:01:01");

    // 71 分钟（4260s）不越界
    s.at_us = 4_260_000_000;
    assert_eq!(HudSnapshot::derive(None, &s).elapsed, "01:11:00");
}

#[test]
fn hud_zero_division_is_safe() {
    let bad = HudSample {
        at_us: 500_000,
        displayed: 10,
        bytes_recv: 1000,
        rtt_us: None,
        loss_rate: f32::NAN,
        e2e_p50_ms: Some(f64::NAN),
        width: 1280,
        height: 720,
    };
    let prev_later = HudSample {
        at_us: 1_000_000,
        ..bad.clone()
    };
    // 逆序时间戳（cur.at_us < prev.at_us）与 NaN 输入均不得产出 NaN
    let snap = HudSnapshot::derive(Some(&prev_later), &bad);
    assert_eq!(snap.fps, 0.0);
    assert_eq!(snap.bitrate_kbps, 0.0);
    assert_eq!(snap.rtt_ms, None);
    assert_eq!(snap.frame_ms, None);
    assert_eq!(snap.loss_pct, 0.0);

    let inf_sample = HudSample {
        loss_rate: f32::INFINITY,
        e2e_p50_ms: Some(f64::INFINITY),
        ..bad
    };
    let snap_inf = HudSnapshot::derive(None, &inf_sample);
    assert_eq!(snap_inf.loss_pct, 0.0);
    assert_eq!(snap_inf.frame_ms, None);
    assert!(!snap_inf.fps.is_nan());
    assert!(!snap_inf.bitrate_kbps.is_nan());
}

#[test]
fn hud_derive_with_transport_preserves_custom_label() {
    let s0 = base_sample();
    let s1 = HudSample {
        at_us: 500_000,
        displayed: 30,
        bytes_recv: 62_500,
        ..s0.clone()
    };
    let snap = HudSnapshot::derive_with_transport(Some(&s0), &s1, "TCP Relay");
    assert_eq!(snap.transport, "TCP Relay");
    assert!((snap.fps - 60.0).abs() < 1e-9);
    assert!((snap.bitrate_kbps - 1000.0).abs() < 1e-9);
    assert_eq!(snap.rtt_ms, Some(4.5));
}

#[test]
fn hud_resolution_label_formats_hidpi_dual_res_and_concise_fallbacks() {
    let mut s = base_sample();
    s.width = 2774;
    s.height = 1802;

    // 1) HiDPI 且逻辑尺寸与流分辨率不同：同时展示逻辑模式与物理流像素，保留 resolution 原值
    let hidpi = HudSnapshot::derive(None, &s).with_display_mode(2774, 1802, 1512, 982, true);
    assert_eq!(hidpi.resolution, "2774x1802");
    assert_eq!(hidpi.display_width, 1512);
    assert_eq!(hidpi.display_height, 982);
    assert!(hidpi.display_hidpi);
    assert_eq!(hidpi.resolution_label, "1512×982 HiDPI (2774x1802)");

    // 2) 非 HiDPI 或逻辑/流尺寸一致：保持简洁单分辨率，不重复拼接
    let non_hidpi = HudSnapshot::derive(None, &s).with_display_mode(1920, 1200, 1920, 1200, false);
    assert_eq!(non_hidpi.resolution_label, "1920x1200");

    let same_hidpi = HudSnapshot::derive(None, &s).with_display_mode(1512, 982, 1512, 982, true);
    assert_eq!(same_hidpi.resolution_label, "1512x982");

    // 3) 旧端未上报 display_width/display_height（0 值回退）：不带 HiDPI 标记
    let legacy = HudSnapshot::derive(None, &s).with_display_mode(2774, 1802, 0, 0, true);
    assert_eq!(legacy.display_width, 0);
    assert_eq!(legacy.display_height, 0);
    assert!(!legacy.display_hidpi);
    assert_eq!(legacy.resolution_label, "2774x1802");
}
