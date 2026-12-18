use rc_encode::Codec;
use rc_pipeline::HostComputeBweSnapshot;

use super::super::compute_bwe::{
    compute_step_down_resolution, pick_next_fps_tier, ComputeBweController,
    ComputeBweStreamContext, ComputeCeilingKey, ComputeCeilingMemory, HostResolutionPolicy,
    ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS, ADAPTIVE_REASON_ENCODE_OVERLOAD_RES,
    COMPUTE_BWE_COOLDOWN_MS, COMPUTE_BWE_WARMUP_MS, COMPUTE_CEILING_MAX_ENTRIES,
    COMPUTE_CEILING_TTL_MS, SAFE_FPS_LADDER,
};

fn hidpi_ctx(w: u32, h: u32, fps: u32, policy: HostResolutionPolicy) -> ComputeBweStreamContext {
    ComputeBweStreamContext {
        cur_width: w,
        cur_height: h,
        cur_fps: fps,
        native_logical_width: 1512,
        native_logical_height: 982,
        is_hidpi: true,
        policy,
    }
}

fn add_overload_window(snap: &mut HostComputeBweSnapshot, active: u64, budget_drop: u64, ok: u64) {
    snap.sched_captured += active;
    snap.sched_dropped_budget += budget_drop;
    snap.enc_done_ok += ok;
}

#[test]
fn compute_bwe_1s_window_2s_warmup_3s_streak_and_45s_cooldown() {
    let mut ctrl = ComputeBweController::new();
    let mut snap = HostComputeBweSnapshot::default();
    let ctx_120 = hidpi_ctx(3024, 1964, 120, HostResolutionPolicy::NativeExact);

    // t=0: 首次基线，自动进入 2,000ms 预热期。
    assert!(ctrl.poll(1, snap, 0, ctx_120).is_none());
    assert!(ctrl.is_in_warmup(0));
    assert!(ctrl.is_in_warmup(1_999));
    assert!(!ctrl.is_in_warmup(COMPUTE_BWE_WARMUP_MS));

    // t=500ms (< 1s 窗口): 忽略。
    add_overload_window(&mut snap, 60, 20, 40);
    assert!(ctrl.poll(1, snap, 500, ctx_120).is_none());
    assert_eq!(ctrl.overload_streak(), 0);

    // t=1,000ms 与 t=2,000ms：仍落入 2s 预热期（含跨边界窗口 [1000, 2000]），严禁累加连击。
    add_overload_window(&mut snap, 60, 20, 40);
    assert!(ctrl.poll(1, snap, 1_000, ctx_120).is_none());
    assert_eq!(ctrl.overload_streak(), 0);

    add_overload_window(&mut snap, 120, 40, 80);
    assert!(ctrl.poll(1, snap, 2_000, ctx_120).is_none());
    assert_eq!(ctrl.overload_streak(), 0);

    // t=3,000 / 4,000 / 5,000ms：预热结束后连续 3 个 1s 过载窗口触发一次降帧（120 -> 60）。
    add_overload_window(&mut snap, 120, 40, 80);
    assert!(ctrl.poll(1, snap, 3_000, ctx_120).is_none());
    assert_eq!(ctrl.overload_streak(), 1);

    add_overload_window(&mut snap, 120, 40, 80);
    assert!(ctrl.poll(1, snap, 4_000, ctx_120).is_none());
    assert_eq!(ctrl.overload_streak(), 2);

    add_overload_window(&mut snap, 120, 40, 80);
    let step1 = ctrl
        .poll(1, snap, 5_000, ctx_120)
        .expect("3rd consecutive overload window must trigger FPS step-down");
    assert_eq!(step1.target_width, 3024);
    assert_eq!(step1.target_height, 1964);
    assert_eq!(step1.target_fps, 60);
    assert_eq!(step1.reason, ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS);
    assert_eq!(step1.observed_enc_fps, 80);
    assert!(ctrl.is_in_cooldown(5_000));
    assert!(ctrl.is_in_cooldown(5_000 + COMPUTE_BWE_COOLDOWN_MS - 1));
    assert!(!ctrl.is_in_cooldown(5_000 + COMPUTE_BWE_COOLDOWN_MS));

    // 45s 冷却期内（至 50,000ms）持续过载绝不再次触发降档。
    let ctx_60 = hidpi_ctx(3024, 1964, 60, HostResolutionPolicy::NativeExact);
    for t in (6_000..=50_000).step_by(1_000) {
        add_overload_window(&mut snap, 60, 20, 40);
        assert!(
            ctrl.poll(1, snap, t, ctx_60).is_none(),
            "cooldown window at t={t} must not trigger step-down"
        );
    }
    assert_eq!(ctrl.overload_streak(), 0);

    // 冷却期结束后连续 3 个 1s 窗口过载（60fps -> 降分辨率，16px 对齐且 >= 1512×982）。
    for t in [51_000, 52_000] {
        add_overload_window(&mut snap, 60, 20, 40);
        assert!(ctrl.poll(1, snap, t, ctx_60).is_none());
    }
    add_overload_window(&mut snap, 60, 20, 40);
    let step2 = ctrl
        .poll(1, snap, 53_000, ctx_60)
        .expect("post-cooldown overload at 60fps must step down resolution");
    assert_eq!(step2.reason, ADAPTIVE_REASON_ENCODE_OVERLOAD_RES);
    assert_eq!(step2.target_fps, 60);
    assert!(step2.target_width < 3024 && step2.target_width >= 1512);
    assert!(step2.target_height < 1964 && step2.target_height >= 982);
    assert_eq!(step2.target_width % 16, 0);
    assert_eq!(step2.target_height % 16, 0);

    // 已触底（30fps + 逻辑下限 1512×982）：不产出重建指令，但仍进入 45s 冷却防风暴。
    let ctx_bottom = hidpi_ctx(1512, 982, 30, HostResolutionPolicy::NativeExact);
    ctrl.reset_for_stream_change(100_000, true);
    assert!(ctrl.poll(2, snap, 102_000, ctx_bottom).is_none());
    for t in [103_000, 104_000, 105_000] {
        add_overload_window(&mut snap, 30, 12, 18);
        assert!(ctrl.poll(2, snap, t, ctx_bottom).is_none());
    }
    assert!(
        ctrl.is_in_cooldown(105_000),
        "bottom-out must still arm 45s cooldown to prevent storms"
    );
}

#[test]
fn compute_bwe_baseline_none_suspend_wake_and_clock_regression() {
    let mut ctrl = ComputeBweController::new();
    let ctx = hidpi_ctx(3024, 1964, 120, HostResolutionPolicy::NativeExact);
    let mut snap = HostComputeBweSnapshot {
        is_capture_suspended: true,
        ..HostComputeBweSnapshot::default()
    };

    // 先在挂起态建立一次基线（记录 last_capture_suspended = true），随后调用 reset_for_stream_change
    // 清空 baseline 并预设较早的 warmup_until_ms；之后在 t=15_000 以 is_capture_suspended=false 恢复：
    // 即使 baseline == None，也必须因 resumed_from_suspend 强制重装 2,000ms 预热期！
    assert!(ctrl.poll(1, snap, 0, ctx).is_none());
    ctrl.reset_for_stream_change(10_000, true);
    snap.is_capture_suspended = false;
    assert!(ctrl.poll(1, snap, 15_000, ctx).is_none());
    assert!(
        ctrl.is_in_warmup(16_999),
        "suspend wake with baseline == None must arm 2s warmup from wake time"
    );
    assert!(!ctrl.is_in_warmup(17_000));

    // 预热窗口 [15_000, 17_000] 期间不得累计连击。
    add_overload_window(&mut snap, 120, 40, 80);
    assert!(ctrl.poll(1, snap, 16_000, ctx).is_none());
    add_overload_window(&mut snap, 120, 40, 80);
    assert!(ctrl.poll(1, snap, 17_000, ctx).is_none());
    assert_eq!(ctrl.overload_streak(), 0);

    // 预热结束后累计 1 次连击，随后注入时钟回拨（now_ms < prev.at_ms）：必须重锚基线并清零连击。
    add_overload_window(&mut snap, 120, 40, 80);
    assert!(ctrl.poll(1, snap, 18_000, ctx).is_none());
    assert_eq!(ctrl.overload_streak(), 1);

    add_overload_window(&mut snap, 120, 40, 80);
    assert!(ctrl.poll(1, snap, 17_500, ctx).is_none());
    assert_eq!(
        ctrl.overload_streak(),
        0,
        "clock regression must re-anchor baseline and reset overload_streak"
    );
}

#[test]
fn compute_bwe_gates_exclude_tx_backpressure_static_screen_stale_and_verify_signal_b() {
    let mut ctrl = ComputeBweController::new();
    let ctx = hidpi_ctx(3024, 1964, 120, HostResolutionPolicy::NativeExact);
    let mut snap = HostComputeBweSnapshot::default();

    // 跳过预热。
    assert!(ctrl.poll(1, snap, 0, ctx).is_none());
    assert!(ctrl.poll(1, snap, 2_000, ctx).is_none());

    // 先累计 2 次有效过载连击。
    for t in [3_000, 4_000] {
        add_overload_window(&mut snap, 120, 40, 80);
        assert!(ctrl.poll(1, snap, t, ctx).is_none());
    }
    assert_eq!(ctrl.overload_streak(), 2);

    // 1) 门禁 3：d_tx_bp > 0（弱网背压）必须跳过并清零连击，绝不触发算力降档。
    add_overload_window(&mut snap, 120, 40, 80);
    snap.tx_backpressure_drops += 1;
    assert!(ctrl.poll(1, snap, 5_000, ctx).is_none());
    assert_eq!(ctrl.overload_streak(), 0);

    // 2) 门禁 4：静屏 / 低帧率源（重复帧占多数，活性帧 < min_active）清零连击。
    snap.sched_captured += 120;
    snap.sched_dropped_repeat += 115;
    snap.sched_dropped_budget += 5;
    assert!(ctrl.poll(1, snap, 6_000, ctx).is_none());
    assert_eq!(ctrl.overload_streak(), 0);

    // 3) 仅 sched_dropped_stale 增高不得触发任何过载信号。
    snap.sched_captured += 120;
    snap.sched_dropped_stale += 60;
    snap.enc_done_ok += 110;
    assert!(ctrl.poll(1, snap, 7_000, ctx).is_none());
    assert_eq!(ctrl.overload_streak(), 0);

    // 4) Signal B：4 帧过载丢帧低于 >= 5 门槛不触发；连续 3 窗口 >= 5 且 >= 10% 触发降档。
    snap.sched_captured += 100;
    snap.enc_done_ok += 30;
    snap.enc_done_dropped_overload += 4;
    assert!(ctrl.poll(1, snap, 8_000, ctx).is_none());
    assert_eq!(ctrl.overload_streak(), 0);

    for t in [9_000, 10_000] {
        snap.sched_captured += 100;
        snap.enc_done_ok += 45;
        snap.enc_done_dropped_overload += 5;
        assert!(ctrl.poll(1, snap, t, ctx).is_none());
    }
    snap.sched_captured += 100;
    snap.enc_done_ok += 45;
    snap.enc_done_dropped_overload += 5;
    let step = ctrl
        .poll(1, snap, 11_000, ctx)
        .expect("Signal B (>=5 and >=10% overload drops for 3s) must step down");
    assert_eq!(step.target_fps, 60);
    assert_eq!(step.reason, ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS);
}

#[test]
fn compute_bwe_safe_fps_ladder_skips_90fps_and_respects_policy_ordering() {
    assert!(!SAFE_FPS_LADDER.contains(&90));
    assert_eq!(SAFE_FPS_LADDER, &[380, 240, 144, 120, 60, 30]);

    // 240fps 观测到 95fps 编码能力时一步直降至 60fps，跳过 144/120/90 避免多次重建闪烁。
    assert_eq!(pick_next_fps_tier(240, 95.0, 60), Some(60));
    assert_eq!(pick_next_fps_tier(240, 125.0, 60), Some(120));
    assert_eq!(pick_next_fps_tier(120, 85.0, 60), Some(60));
    assert_eq!(pick_next_fps_tier(60, 40.0, 30), Some(30));

    // AutoSmooth：先按 16px 对齐降分辨率，分辨率触底后再降帧率。
    let mut ctrl = ComputeBweController::new();
    let mut snap = HostComputeBweSnapshot::default();
    let smooth_ctx = hidpi_ctx(3024, 1964, 120, HostResolutionPolicy::AutoSmooth);
    assert!(ctrl.poll(1, snap, 0, smooth_ctx).is_none());
    assert!(ctrl.poll(1, snap, 2_000, smooth_ctx).is_none());
    for t in [3_000, 4_000] {
        add_overload_window(&mut snap, 120, 40, 80);
        assert!(ctrl.poll(1, snap, t, smooth_ctx).is_none());
    }
    add_overload_window(&mut snap, 120, 40, 80);
    let step = ctrl
        .poll(1, snap, 5_000, smooth_ctx)
        .expect("AutoSmooth must step down resolution first");
    assert_eq!(step.reason, ADAPTIVE_REASON_ENCODE_OVERLOAD_RES);
    assert_eq!(step.target_fps, 120);
    assert!(step.target_width < 3024 && step.target_height < 1964);
}

#[test]
fn compute_bwe_resolution_floor_preserves_portrait_ultrawide_and_odd_floors() {
    // 1) 9:16 竖屏（1080×1920，非 HiDPI 640×360 下限）：严禁拉伸为 640×360，有效下限应为 640×1138。
    let portrait = compute_step_down_resolution(1080, 1920, 640, 360, 60, 30.0)
        .expect("portrait display should step down");
    assert!(portrait.0 >= 640 && portrait.1 >= 1138);
    let orig_ratio = 1080.0_f64 / 1920.0;
    let out_ratio = f64::from(portrait.0) / f64::from(portrait.1);
    assert!(
        (orig_ratio - out_ratio).abs() < 0.03,
        "portrait aspect ratio distorted: {portrait:?}"
    );
    // 再向下一步逼近有效下限时应稳定收敛至 640×1138（绝非 640×360）。
    let portrait_floor = compute_step_down_resolution(720, 1280, 640, 360, 60, 30.0)
        .expect("portrait near floor should clamp to aspect-preserving floor");
    assert_eq!(portrait_floor, (640, 1138));
    assert!(compute_step_down_resolution(640, 1138, 640, 360, 60, 30.0).is_none());

    // 2) 21:9 超宽屏（3440×1440，非 HiDPI 640×360 下限）：有效下限应为 860×360（保 21:9）。
    let uw_floor = compute_step_down_resolution(1024, 428, 640, 360, 60, 30.0)
        .expect("ultrawide near floor should clamp to aspect-preserving floor");
    assert_eq!(uw_floor.1, 360);
    assert!(
        uw_floor.0 >= 850,
        "ultrawide floor must preserve 21:9 aspect ratio, got {uw_floor:?}"
    );

    // 3) 奇数下限（1513×983）不应因最终偶数对齐截断而误返 None。
    let odd_floor = compute_step_down_resolution(1600, 1040, 1513, 983, 60, 30.0)
        .expect("odd floor must round up to even without spuriously returning None");
    assert_eq!(odd_floor.0 % 2, 0);
    assert_eq!(odd_floor.1 % 2, 0);
    assert!(odd_floor.0 >= 1514 && odd_floor.1 >= 984);
}

#[test]
fn compute_ceiling_memory_ttl_32_eviction_and_clear() {
    let mut mem = ComputeCeilingMemory::new();
    let k0 = ComputeCeilingKey {
        backing_w: 3840,
        backing_h: 2160,
        display_max_hz: 120,
        codec: Codec::Hevc,
    };
    mem.record(k0, 3840, 2160, 60, 1_000);
    assert_eq!(mem.get(&k0, 1_000).map(|e| e.max_fps), Some(60));
    assert_eq!(
        mem.get(&k0, 1_000 + COMPUTE_CEILING_TTL_MS - 1)
            .map(|e| e.max_fps),
        Some(60)
    );
    // 超过 30 分钟 TTL 自动失效清除。
    assert!(mem.get(&k0, 1_000 + COMPUTE_CEILING_TTL_MS).is_none());
    assert!(mem.is_empty());

    // 填满 32 条上限后写入第 33 条，必须淘汰最旧条目并保持容量 <= 32。
    for i in 0..(COMPUTE_CEILING_MAX_ENTRIES as u32 + 1) {
        let key = ComputeCeilingKey {
            backing_w: 1920 + i * 16,
            backing_h: 1080,
            display_max_hz: 120,
            codec: Codec::Hevc,
        };
        mem.record(key, 1920, 1080, 60, u64::from(i) * 100);
    }
    assert_eq!(mem.len(), COMPUTE_CEILING_MAX_ENTRIES);
    let evicted = ComputeCeilingKey {
        backing_w: 1920,
        backing_h: 1080,
        display_max_hz: 120,
        codec: Codec::Hevc,
    };
    let newest = ComputeCeilingKey {
        backing_w: 1920 + (COMPUTE_CEILING_MAX_ENTRIES as u32) * 16,
        backing_h: 1080,
        display_max_hz: 120,
        codec: Codec::Hevc,
    };
    assert!(mem.get(&evicted, 5_000).is_none());
    assert!(mem.get(&newest, 5_000).is_some());
    assert!(mem.clear_key(&newest));
    assert!(mem.get(&newest, 5_000).is_none());
}

#[test]
fn t2_healthy_3024x1964_120fps_ten_windows_never_false_downgrades() {
    let mut ctrl = ComputeBweController::new();
    let mut snap = HostComputeBweSnapshot::default();
    let ctx = hidpi_ctx(3024, 1964, 120, HostResolutionPolicy::NativeExact);

    // 跳过 2s 预热期（t=0, 1000, 2000）。
    assert!(ctrl.poll(1, snap, 0, ctx).is_none());
    for t in [1_000, 2_000] {
        snap.sched_captured += 120;
        snap.enc_done_ok += 120;
        assert!(ctrl.poll(1, snap, t, ctx).is_none());
    }

    // 连续 10 个 1s 健康窗口：0 背压丢帧（sched_dropped_budget/cap_mailbox_overwrites/sck_overwritten = 0）、
    // 0 EncoderDroppedFrame；即便伴随高 sched_dropped_stale 或模拟 28ms 编码管线时延，也绝不误降档。
    for step in 1..=10u64 {
        let t = 2_000 + step * 1_000;
        snap.sched_captured += 120;
        // 交替覆盖纯健康（0 stale）与模拟 28ms 管线在途时延导致的大量 stale 丢弃场景。
        snap.sched_dropped_stale += if step % 2 == 0 { 30 } else { 0 };
        snap.enc_done_ok += if step % 2 == 0 { 90 } else { 120 };
        assert_eq!(snap.sched_dropped_budget, 0);
        assert_eq!(snap.cap_mailbox_overwrites, 0);
        assert_eq!(snap.sck_overwritten, 0);
        assert_eq!(snap.enc_done_dropped_overload, 0);

        assert!(
            ctrl.poll(1, snap, t, ctx).is_none(),
            "healthy 3024x1964@120 window #{step} at t={t}ms must never false-downgrade"
        );
        assert_eq!(
            ctrl.overload_streak(),
            0,
            "healthy window #{step} must keep overload_streak == 0"
        );
        assert!(
            !ctrl.is_in_cooldown(t),
            "healthy window #{step} must never enter cooldown"
        );
    }
}

#[test]
fn t3_transient_1s_and_2s_overload_spikes_reset_streak_and_never_downgrade() {
    let mut ctrl = ComputeBweController::new();
    let mut snap = HostComputeBweSnapshot::default();
    let ctx = hidpi_ctx(3024, 1964, 120, HostResolutionPolicy::NativeExact);

    assert!(ctrl.poll(1, snap, 0, ctx).is_none());
    assert!(ctrl.poll(1, snap, 2_000, ctx).is_none());

    let mut t = 2_000u64;

    // 1) 1s 瞬态 Signal A 尖峰后接 1s 正常窗口 -> 连击归零，不触发降档。
    t += 1_000;
    add_overload_window(&mut snap, 120, 40, 80);
    assert!(ctrl.poll(1, snap, t, ctx).is_none());
    assert_eq!(ctrl.overload_streak(), 1);

    t += 1_000;
    snap.sched_captured += 120;
    snap.enc_done_ok += 120;
    assert!(ctrl.poll(1, snap, t, ctx).is_none());
    assert_eq!(ctrl.overload_streak(), 0);
    assert!(!ctrl.is_in_cooldown(t));

    // 2) 2s 瞬态 Signal A 尖峰后接 1s 正常窗口 -> 连击归零，不触发降档。
    for expected_streak in [1u32, 2] {
        t += 1_000;
        add_overload_window(&mut snap, 120, 40, 80);
        assert!(ctrl.poll(1, snap, t, ctx).is_none());
        assert_eq!(ctrl.overload_streak(), expected_streak);
    }
    t += 1_000;
    snap.sched_captured += 120;
    snap.enc_done_ok += 120;
    assert!(ctrl.poll(1, snap, t, ctx).is_none());
    assert_eq!(ctrl.overload_streak(), 0);
    assert!(!ctrl.is_in_cooldown(t));

    // 3) 2s 瞬态 Signal B 尖峰后接 1s 正常窗口 -> 连击归零，不触发降档。
    for expected_streak in [1u32, 2] {
        t += 1_000;
        snap.sched_captured += 120;
        snap.enc_done_ok += 50;
        snap.enc_done_dropped_overload += 8;
        assert!(ctrl.poll(1, snap, t, ctx).is_none());
        assert_eq!(ctrl.overload_streak(), expected_streak);
    }
    t += 1_000;
    snap.sched_captured += 120;
    snap.enc_done_ok += 120;
    assert!(ctrl.poll(1, snap, t, ctx).is_none());
    assert_eq!(ctrl.overload_streak(), 0);
    assert!(!ctrl.is_in_cooldown(t));

    // 4) 重复 3 轮「2s 尖峰 + 1s 恢复」绝不累计跨轮连击或触发降档。
    for round in 0..3 {
        for expected_streak in [1u32, 2] {
            t += 1_000;
            add_overload_window(&mut snap, 120, 45, 75);
            assert!(
                ctrl.poll(1, snap, t, ctx).is_none(),
                "transient spike round={round} streak={expected_streak} must not downgrade"
            );
            assert_eq!(ctrl.overload_streak(), expected_streak);
        }
        t += 1_000;
        snap.sched_captured += 120;
        snap.enc_done_ok += 120;
        assert!(ctrl.poll(1, snap, t, ctx).is_none());
        assert_eq!(ctrl.overload_streak(), 0);
        assert!(!ctrl.is_in_cooldown(t));
    }
}

#[test]
fn t4_static_screen_and_low_fps_video_on_120hz_never_false_trigger() {
    let mut ctrl = ComputeBweController::new();
    let mut snap = HostComputeBweSnapshot::default();
    let ctx = hidpi_ctx(3024, 1964, 120, HostResolutionPolicy::NativeExact);

    assert!(ctrl.poll(1, snap, 0, ctx).is_none());
    assert!(ctrl.poll(1, snap, 2_000, ctx).is_none());
    let mut t = 2_000u64;

    // 预注入 2 次过载连击，验证静屏门禁立即清零历史连击。
    for _ in 0..2 {
        t += 1_000;
        add_overload_window(&mut snap, 120, 40, 80);
        assert!(ctrl.poll(1, snap, t, ctx).is_none());
    }
    assert_eq!(ctrl.overload_streak(), 2);

    // 1) 完全静屏（sched_dropped_repeat == 100% 采集帧）连续 10 个 1s 窗口绝不误触发。
    for w in 1..=10 {
        t += 1_000;
        snap.sched_captured += 120;
        snap.sched_dropped_repeat += 120;
        assert!(
            ctrl.poll(1, snap, t, ctx).is_none(),
            "static screen window #{w} must never trigger compute downgrade"
        );
        assert_eq!(ctrl.overload_streak(), 0);
        assert!(!ctrl.is_in_cooldown(t));
    }

    // 2) 120Hz 屏幕播放 24fps 视频（d_source_active = 24 < min_active = 60）连续 10 个 1s 窗口绝不误触发。
    for w in 1..=10 {
        t += 1_000;
        snap.sched_captured += 120;
        snap.sched_dropped_repeat += 96;
        snap.sched_dropped_budget += 10;
        snap.enc_done_dropped_overload += 6;
        snap.enc_done_ok += 8;
        assert!(
            ctrl.poll(1, snap, t, ctx).is_none(),
            "24fps video on 120Hz window #{w} must never false-trigger"
        );
        assert_eq!(ctrl.overload_streak(), 0);
        assert!(!ctrl.is_in_cooldown(t));
    }

    // 3) 120Hz 屏幕播放 30fps 视频（d_source_active = 30 < min_active = 60）连续 10 个 1s 窗口绝不误触发。
    for w in 1..=10 {
        t += 1_000;
        snap.sched_captured += 120;
        snap.sched_dropped_repeat += 90;
        snap.sched_dropped_budget += 12;
        snap.enc_done_dropped_overload += 8;
        snap.enc_done_ok += 10;
        assert!(
            ctrl.poll(1, snap, t, ctx).is_none(),
            "30fps video on 120Hz window #{w} must never false-trigger"
        );
        assert_eq!(ctrl.overload_streak(), 0);
        assert!(!ctrl.is_in_cooldown(t));
    }
}

#[test]
fn t5_network_tx_backpressure_five_windows_never_triggers_compute_downgrade() {
    let mut ctrl = ComputeBweController::new();
    let mut snap = HostComputeBweSnapshot::default();
    let ctx = hidpi_ctx(3024, 1964, 120, HostResolutionPolicy::NativeExact);

    assert!(ctrl.poll(1, snap, 0, ctx).is_none());
    assert!(ctrl.poll(1, snap, 2_000, ctx).is_none());
    let mut t = 2_000u64;

    // 即使之前已有 2 次过载连击，进入弱网背压窗口也必须立即清零连击且绝不降算力。
    for _ in 0..2 {
        t += 1_000;
        add_overload_window(&mut snap, 120, 40, 80);
        assert!(ctrl.poll(1, snap, t, ctx).is_none());
    }
    assert_eq!(ctrl.overload_streak(), 2);

    // 连续 5 个 1s 弱网背压窗口（>50% 发包背压丢弃，且伴随采集/预算/过载丢帧）：绝不触发算力降档。
    for w in 1..=5 {
        t += 1_000;
        snap.sched_captured += 120;
        snap.sched_dropped_budget += 45;
        snap.cap_mailbox_overwrites += 15;
        snap.sck_overwritten += 10;
        snap.enc_done_dropped_overload += 12;
        snap.enc_done_ok += 30;
        snap.tx_backpressure_drops += 65;

        assert!(
            ctrl.poll(1, snap, t, ctx).is_none(),
            "tx backpressure window #{w} must never trigger compute downgrade"
        );
        assert_eq!(
            ctrl.overload_streak(),
            0,
            "tx backpressure window #{w} must reset overload_streak to 0"
        );
        assert!(!ctrl.is_in_cooldown(t));
    }
}

#[test]
fn t6_native_exact_session_loop_step_down_cooldown_res_scale_240_jump_and_auto_smooth() {
    use super::mock::*;
    use super::*;

    // 1) 端到端 SessionLoopCtx + 虚拟时钟（零 sleep）：
    //    NativeExact 3024×1964@120 HEVC -> 3s 过载触发 120->60（跳过 90fps）+ 45s 冷却 ->
    //    冷却后持续过载触发 16px 对齐降分辨率，并下发携带 adaptive_reason 与 requested_* 的 Capabilities。
    let ceiling_key = ComputeCeilingKey {
        backing_w: 3024,
        backing_h: 1964,
        display_max_hz: 120,
        codec: Codec::Hevc,
    };
    let _ceiling_guard = CeilingCleanupGuard::new([ceiling_key]);

    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (mut host, _in_tx, out_rx) =
        build_hidpi_channel_host(Arc::clone(&clock), 1512, 982, 120, 120, fail_hevc);
    let mut deps = TestSessionLoopDeps::new(clock);
    let platform_mock = TestHostPlatformMock::new(
        Resolution::new(1512, 982),
        Resolution::new(3024, 1964),
        Vec::new(),
    );
    let mut ctx = deps.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(1512, 982),
            max_res: Resolution::new(3024, 1964),
            auto_hidpi: true,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock),
        },
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 控制端上报 HEVC 解码能力 -> 升级为 3024×1964@120 HEVC（1:1 物理像素）。
    let hevc_caps_msg = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
        decode_caps: rc_pipeline::default_codec_capabilities(true),
        refinement_caps: None,
        pref: crate::codec_selector::CodecSelectionPref::OfficeClear,
        supports_ext_codec_flags: true,
        supports_window_mode: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        codec_choice_v1: Default::default(),
        supports_clock_wrap: false,
        initial_mouse_mode: None,
    })
    .expect("encode ClientMediaCaps");
    ctx.dispatch_display_ctrl_msg(hevc_caps_msg);
    let init_hevc_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        init_hevc_msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_width: 3024,
                current_height: 1964,
                current_fps: 120,
                current_codec: Some(c),
                adaptive_reason: None,
                ..
            } if c == "hevc"
        )),
        "initial HEVC negotiation must reach 3024x1964@120: {init_hevc_msgs:?}"
    );

    // 显式以虚拟时钟 t=0 建立基线，经过 2s 预热期后注入连续 3 个 1s 过载窗口。
    ctx.compute_bwe.reset_for_stream_change(0, true);
    let gen1 = ctx.host.pipeline_generation();
    let mut snap = HostComputeBweSnapshot::default();
    ctx.poll_compute_bwe_with_sample(gen1, snap, 0);
    ctx.poll_compute_bwe_with_sample(gen1, snap, 2_000);
    for t in [3_000, 4_000] {
        add_overload_window(&mut snap, 120, 40, 80);
        ctx.poll_compute_bwe_with_sample(gen1, snap, t);
        assert!(flush_and_drain_display_ctrl(&mut ctx, &out_rx).is_empty());
    }
    add_overload_window(&mut snap, 120, 40, 80);
    ctx.poll_compute_bwe_with_sample(gen1, snap, 5_000);
    let step1_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        step1_msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_width: 3024,
                current_height: 1964,
                current_fps: 60,
                current_codec: Some(c),
                adaptive_reason: Some(r),
                requested_width: Some(3024),
                requested_height: Some(1964),
                requested_fps: Some(120),
                ..
            } if c == "hevc" && r == ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS
        )),
        "Step 1 must drop 120->60 (skipping 90fps) and emit Capabilities with encode_overload_fps: {step1_msgs:?}"
    );
    assert_eq!(
        ctx.host.negotiated().map(|n| (n.width, n.height, n.fps)),
        Some((3024, 1964, 60))
    );

    // 45s 冷却期（t=6_000..=50_000）：使用新管线代次持续过载，严禁再次降档。
    let gen2 = ctx.host.pipeline_generation();
    assert!(
        gen2 > gen1,
        "reconfigure_stream must advance pipeline_generation"
    );
    let mut snap2 = HostComputeBweSnapshot::default();
    for t in (6_000..=50_000).step_by(1_000) {
        add_overload_window(&mut snap2, 60, 20, 40);
        ctx.poll_compute_bwe_with_sample(gen2, snap2, t);
        assert!(
            flush_and_drain_display_ctrl(&mut ctx, &out_rx).is_empty(),
            "cooldown window at t={t}ms must not emit another step-down"
        );
    }
    assert_eq!(
        ctx.host.negotiated().map(|n| (n.width, n.height, n.fps)),
        Some((3024, 1964, 60))
    );

    // 45s 冷却结束后，60fps 持续 3s 过载 -> 按 16px 对齐等比降分辨率（>= 1512×982），
    // 下发 adaptive_reason="encode_overload_res" 并保留原始 requested_width/height/fps (3024×1964@120)。
    for t in [51_000, 52_000] {
        add_overload_window(&mut snap2, 60, 20, 40);
        ctx.poll_compute_bwe_with_sample(gen2, snap2, t);
        assert!(flush_and_drain_display_ctrl(&mut ctx, &out_rx).is_empty());
    }
    add_overload_window(&mut snap2, 60, 20, 40);
    ctx.poll_compute_bwe_with_sample(gen2, snap2, 53_000);
    let step2_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    let step2_caps = step2_msgs
        .iter()
        .find_map(|m| match m {
            DisplayControlMsg::Capabilities {
                current_width,
                current_height,
                current_fps,
                current_codec,
                adaptive_reason,
                requested_width,
                requested_height,
                requested_fps,
                ..
            } => Some((
                *current_width,
                *current_height,
                *current_fps,
                current_codec.clone(),
                adaptive_reason.clone(),
                *requested_width,
                *requested_height,
                *requested_fps,
            )),
            _ => None,
        })
        .expect("Step 2 must emit Capabilities after post-cooldown 60fps overload");
    assert_eq!(step2_caps.2, 60);
    assert_eq!(step2_caps.3.as_deref(), Some("hevc"));
    assert_eq!(
        step2_caps.4.as_deref(),
        Some(ADAPTIVE_REASON_ENCODE_OVERLOAD_RES)
    );
    assert_eq!(
        (step2_caps.5, step2_caps.6, step2_caps.7),
        (Some(3024), Some(1964), Some(120))
    );
    assert!(step2_caps.0 < 3024 && step2_caps.0 >= 1512);
    assert!(step2_caps.1 < 1964 && step2_caps.1 >= 982);
    assert_eq!(step2_caps.0 % 16, 0, "step-down width must be 16px-aligned");
    assert_eq!(
        step2_caps.1 % 16,
        0,
        "step-down height must be 16px-aligned"
    );

    // 2) 240fps 场景 3s observed_enc_fps == 95 -> 一步直降 60fps（跳过 144/120/90）。
    let mut ctrl_240 = ComputeBweController::new();
    let ctx_240 = hidpi_ctx(3024, 1964, 240, HostResolutionPolicy::NativeExact);
    let mut snap_240 = HostComputeBweSnapshot::default();
    assert!(ctrl_240.poll(1, snap_240, 0, ctx_240).is_none());
    assert!(ctrl_240.poll(1, snap_240, 2_000, ctx_240).is_none());
    for t in [3_000, 4_000] {
        add_overload_window(&mut snap_240, 240, 145, 95);
        assert!(ctrl_240.poll(1, snap_240, t, ctx_240).is_none());
    }
    add_overload_window(&mut snap_240, 240, 145, 95);
    let jump = ctrl_240
        .poll(1, snap_240, 5_000, ctx_240)
        .expect("240fps with 95fps observed encode rate must jump directly to 60fps");
    assert_eq!(jump.target_fps, 60);
    assert_eq!(jump.observed_enc_fps, 95);
    assert_eq!(jump.target_width, 3024);
    assert_eq!(jump.target_height, 1964);
    assert_eq!(jump.reason, ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS);

    // 3) AutoSmooth 模式先按 16px 对齐降分辨率，分辨率触底后再降帧率（120 -> 60）。
    let mut ctrl_smooth = ComputeBweController::new();
    let mut snap_smooth = HostComputeBweSnapshot::default();
    let ctx_smooth_hi = hidpi_ctx(3024, 1964, 120, HostResolutionPolicy::AutoSmooth);
    assert!(ctrl_smooth.poll(1, snap_smooth, 0, ctx_smooth_hi).is_none());
    assert!(ctrl_smooth
        .poll(1, snap_smooth, 2_000, ctx_smooth_hi)
        .is_none());
    for t in [3_000, 4_000] {
        add_overload_window(&mut snap_smooth, 120, 40, 80);
        assert!(ctrl_smooth.poll(1, snap_smooth, t, ctx_smooth_hi).is_none());
    }
    add_overload_window(&mut snap_smooth, 120, 40, 80);
    let smooth_res = ctrl_smooth
        .poll(1, snap_smooth, 5_000, ctx_smooth_hi)
        .expect("AutoSmooth must step down resolution before FPS");
    assert_eq!(smooth_res.reason, ADAPTIVE_REASON_ENCODE_OVERLOAD_RES);
    assert_eq!(smooth_res.target_fps, 120);
    assert_eq!(smooth_res.target_width % 16, 0);
    assert_eq!(smooth_res.target_height % 16, 0);
    assert!(smooth_res.target_width < 3024 && smooth_res.target_width >= 1512);

    // 分辨率到达逻辑下限 1512×982 后，AutoSmooth 才沿安全梯队降帧 120 -> 60。
    let ctx_smooth_floor = hidpi_ctx(1512, 982, 120, HostResolutionPolicy::AutoSmooth);
    ctrl_smooth.reset_for_stream_change(10_000, true);
    assert!(ctrl_smooth
        .poll(2, snap_smooth, 10_000, ctx_smooth_floor)
        .is_none());
    assert!(ctrl_smooth
        .poll(2, snap_smooth, 12_000, ctx_smooth_floor)
        .is_none());
    for t in [13_000, 14_000] {
        add_overload_window(&mut snap_smooth, 120, 40, 80);
        assert!(ctrl_smooth
            .poll(2, snap_smooth, t, ctx_smooth_floor)
            .is_none());
    }
    add_overload_window(&mut snap_smooth, 120, 40, 80);
    let smooth_fps = ctrl_smooth
        .poll(2, snap_smooth, 15_000, ctx_smooth_floor)
        .expect("AutoSmooth at resolution floor must step down FPS 120->60");
    assert_eq!(smooth_fps.reason, ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS);
    assert_eq!(smooth_fps.target_width, 1512);
    assert_eq!(smooth_fps.target_height, 982);
    assert_eq!(smooth_fps.target_fps, 60);
}

#[test]
fn t7_twenty_encoder_dropped_frames_do_not_trip_h264_breaker_and_signal_b_preserves_hevc() {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU32, AtomicUsize};
    use std::sync::Condvar;

    use rc_capture::{CaptureBackend, CapturedFrame, DisplayInfo, FrameTexture};
    use rc_encode::{BitstreamFormat, EncodedFrame, Encoder, EncoderCaps};
    use rc_pipeline::HostPipeline;
    use rc_types::{CaptureSeq, CpuFrame, DisplayId, Error, FrameKind, PixelFormat, Timestamp};

    use super::mock::*;
    use super::*;

    struct CondvarCapture {
        state: Arc<(Mutex<VecDeque<CapturedFrame>>, Condvar)>,
        resolution: Resolution,
    }

    impl CaptureBackend for CondvarCapture {
        fn next_frame(&mut self, timeout: Duration) -> rc_types::Result<Option<CapturedFrame>> {
            let (lock, cv) = &*self.state;
            let mut guard = lock.lock().expect("capture lock");
            if let Some(frame) = guard.pop_front() {
                return Ok(Some(frame));
            }
            let (mut guard, _) = cv.wait_timeout(guard, timeout).expect("capture cv");
            Ok(guard.pop_front())
        }

        fn poll_invalidation(&mut self) -> Option<rc_capture::InvalidationReason> {
            None
        }

        fn rebuild(&mut self) -> rc_types::Result<()> {
            Ok(())
        }

        fn display_info(&self) -> DisplayInfo {
            DisplayInfo {
                id: DisplayId(0),
                resolution: self.resolution,
                scale: 1.0,
                hdr: false,
            }
        }
    }

    struct DroppingHevcEncoder {
        remaining_drops: u32,
    }

    impl Encoder for DroppingHevcEncoder {
        fn encode(
            &mut self,
            frame: &CapturedFrame,
            force_idr: bool,
            _deadline: Timestamp,
        ) -> rc_types::Result<EncodedFrame> {
            if self.remaining_drops > 0 {
                self.remaining_drops -= 1;
                return Err(Error::EncoderDroppedFrame {
                    msg: "simulated HEVC real-time overload drop".into(),
                });
            }
            Ok(EncodedFrame {
                data: vec![0, 0, 0, 1, 0x26, 0x01, 0xAB, 0xCD],
                kind: if force_idr {
                    FrameKind::Idr
                } else {
                    FrameKind::P
                },
                is_keyframe: force_idr,
                encode_done_ts: Timestamp(frame.timestamp.0.saturating_add(500)),
            })
        }

        fn capabilities(&self) -> EncoderCaps {
            EncoderCaps {
                codec: Codec::Hevc,
                hardware: true,
                max_resolution: Resolution::new(5120, 2880),
                bitstream_format: BitstreamFormat::AnnexB,
                profiles: &[1],
            }
        }

        fn set_bitrate(&mut self, _bps: u32) -> rc_types::Result<()> {
            Ok(())
        }

        fn request_idr(&mut self) {}

        fn flush(&mut self) -> rc_types::Result<Vec<EncodedFrame>> {
            Ok(Vec::new())
        }
    }

    let ceiling_key = ComputeCeilingKey {
        backing_w: 3024,
        backing_h: 1964,
        display_max_hz: 120,
        codec: Codec::Hevc,
    };
    let _ceiling_guard = CeilingCleanupGuard::new([ceiling_key]);

    let virtual_us = Arc::new(AtomicU32::new(10_000));
    let clock_us = Arc::clone(&virtual_us);
    let clock: SessionClock = Arc::new(move || clock_us.load(Ordering::Acquire));
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (mut host, _in_tx, out_rx) =
        build_hidpi_channel_host(Arc::clone(&clock), 1512, 982, 120, 120, fail_hevc);

    let cap_state = Arc::new((Mutex::new(VecDeque::<CapturedFrame>::new()), Condvar::new()));
    let cap_state_for_factory = Arc::clone(&cap_state);
    let hevc_builds = Arc::new(AtomicUsize::new(0));
    let hevc_builds_for_factory = Arc::clone(&hevc_builds);
    host.set_pipeline_factory_for(Box::new(move |pcfg| {
        if pcfg.codec == Codec::Hevc && hevc_builds_for_factory.fetch_add(1, Ordering::AcqRel) == 0
        {
            let cap = CondvarCapture {
                state: Arc::clone(&cap_state_for_factory),
                resolution: pcfg.resolution,
            };
            let enc = DroppingHevcEncoder {
                remaining_drops: 20,
            };
            return HostPipeline::with_backends_paced(
                pcfg.clone(),
                Box::new(cap),
                Box::new(enc),
                false,
            );
        }
        let (p, _) = fake_stack_anchored(pcfg, None)?;
        Ok(p)
    }));

    let mut deps = TestSessionLoopDeps::new(Arc::clone(&clock));
    let platform_mock = TestHostPlatformMock::new(
        Resolution::new(1512, 982),
        Resolution::new(3024, 1964),
        Vec::new(),
    );
    let mut ctx = deps.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(1512, 982),
            max_res: Resolution::new(3024, 1964),
            auto_hidpi: true,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: Some(platform_mock),
        },
    );
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

    // 切入 HEVC 3024×1964@120（安装 DroppingHevcEncoder）。
    let hevc_caps_msg = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
        decode_caps: rc_pipeline::default_codec_capabilities(true),
        refinement_caps: None,
        pref: crate::codec_selector::CodecSelectionPref::OfficeClear,
        supports_ext_codec_flags: true,
        supports_window_mode: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        codec_choice_v1: Default::default(),
        supports_clock_wrap: false,
        initial_mouse_mode: None,
    })
    .expect("encode ClientMediaCaps");
    ctx.dispatch_display_ctrl_msg(hevc_caps_msg);
    let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert_eq!(ctx.host.active_codec(), Codec::Hevc);
    assert_eq!(
        ctx.host.negotiated().map(|n| (n.width, n.height, n.fps)),
        Some((3024, 1964, 120))
    );

    // 1) 经真实 HostPipeline 连续投递 20 帧并触发 20 次 Error::EncoderDroppedFrame：
    //    绝不触发旧 15 帧 H.264 熔断器（consecutive_encode_overloads == 0），HEVC 保持完好。
    for i in 1..=20u64 {
        let ts = 10_000 + (i as u32) * 8_000;
        virtual_us.store(ts + 1_000, Ordering::Release);
        {
            let (lock, cv) = &*cap_state;
            lock.lock().expect("cap lock").push_back(CapturedFrame {
                texture: FrameTexture::Cpu(CpuFrame {
                    width: 64,
                    height: 64,
                    stride: 64 * 4,
                    format: PixelFormat::Bgra8,
                    data: vec![0u8; 64 * 64 * 4],
                }),
                timestamp: Timestamp(ts),
                dirty: None,
                seq: CaptureSeq(i),
                is_repeat: false,
                resource_guard: None,
            });
            cv.notify_all();
        }
        let mut observed = false;
        for _ in 0..500 {
            let _ = ctx.host.tick(Duration::ZERO).expect("host tick");
            if ctx
                .host
                .compute_bwe_snapshot()
                .is_some_and(|(_, s)| s.enc_done_dropped_overload == i)
            {
                observed = true;
                break;
            }
            ctx.host.pipeline().wait_event(Duration::from_millis(20));
        }
        assert!(observed, "expected enc_done_dropped_overload == {i}");
        assert_eq!(
            ctx.host.consecutive_encode_overloads(),
            0,
            "EncoderDroppedFrame #{i} must NOT increment consecutive_encode_overloads"
        );
    }

    let (gen, live_snap) = ctx.host.compute_bwe_snapshot().expect("live snapshot");
    assert_eq!(live_snap.enc_done_dropped_overload, 20);
    assert_eq!(ctx.host.consecutive_encode_overloads(), 0);
    ctx.check_encode_overload_fallback();
    assert_eq!(
        ctx.host.active_codec(),
        Codec::Hevc,
        "20 consecutive EncoderDroppedFrame must NOT trip the 15-frame H.264 breaker"
    );
    assert!(!ctx.hevc_runtime_failed);

    // 2) 将 Signal B（连续 3 个 1s 窗口 >= 5 且 >= 10%，且 Signal A 为 0）喂入 Compute-BWE：
    //    温和降帧（120 -> 60）且全程保留 HEVC（绝不熔断降级至 H.264）。
    ctx.compute_bwe.reset_for_stream_change(0, true);
    let mut bwe_snap = live_snap;
    ctx.poll_compute_bwe_with_sample(gen, bwe_snap, 0);
    ctx.poll_compute_bwe_with_sample(gen, bwe_snap, 2_000);
    for t in [3_000, 4_000] {
        bwe_snap.sched_captured += 120;
        bwe_snap.enc_done_ok += 53;
        bwe_snap.enc_done_dropped_overload += 7; // 7 / 60 = 11.67% (>= 5 且 >= 10%)，Signal A = 0
        ctx.poll_compute_bwe_with_sample(gen, bwe_snap, t);
        assert!(flush_and_drain_display_ctrl(&mut ctx, &out_rx).is_empty());
    }
    bwe_snap.sched_captured += 120;
    bwe_snap.enc_done_ok += 53;
    bwe_snap.enc_done_dropped_overload += 7;
    ctx.poll_compute_bwe_with_sample(gen, bwe_snap, 5_000);

    let msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_width: 3024,
                current_height: 1964,
                current_fps: 60,
                current_codec: Some(c),
                adaptive_reason: Some(r),
                requested_fps: Some(120),
                ..
            } if c == "hevc" && r == ADAPTIVE_REASON_ENCODE_OVERLOAD_FPS
        )),
        "Signal B over 3s must gently step down 120->60 while preserving HEVC: {msgs:?}"
    );
    assert_eq!(ctx.host.active_codec(), Codec::Hevc);
    assert!(!ctx.hevc_runtime_failed);
}
