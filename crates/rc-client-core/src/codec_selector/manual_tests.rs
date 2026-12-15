use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use rc_encode::Codec;
use rc_pipeline::{
    classify_backend_acceleration, ChromaSubsampling, CodecAccelerationEvidence, CodecCapability,
    CodecDirection, CodecEvidence, CodecEvidenceSnapshot, CodecRestrictionReason,
    CodecSupportState, LatencyTier, RefinementCapability,
};

use super::*;
use crate::codec_selector::{
    load_hardware_caps_cache, save_hardware_caps_cache, CodecCircuitBreaker,
    HardwareCapsCacheEntry, HardwareCapsCacheKey, HardwareCapsStore, ResolutionTier,
};

fn hw_cap(codec: Codec) -> CodecCapability {
    CodecCapability {
        codec,
        hardware: true,
        max_width: 3840,
        max_height: 2160,
        max_pixel_rate: 500_000_000,
        screen_content_tools: false,
        chroma: ChromaSubsampling::Yuv420,
        latency_tier: LatencyTier::UltraLow,
    }
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    pred()
}

fn unique_test_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir =
        std::env::temp_dir().join(format!("rc-hw-cache-{tag}-{}-{nanos}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[test]
fn t01_manual_decision_separates_role_performance_and_protocol() {
    let host_ev = vec![
        CodecEvidence::supported(
            CodecDirection::Encode,
            Codec::Hevc,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        )
        .with_reason(CodecRestrictionReason::LowPerformance),
        CodecEvidence::supported(
            CodecDirection::Encode,
            Codec::H264,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
        CodecEvidence::unsupported(
            CodecDirection::Encode,
            Codec::Av1,
            CodecRestrictionReason::NoImplementation,
            1,
        ),
    ];
    let client_ev = vec![
        CodecEvidence::supported(
            CodecDirection::Decode,
            Codec::Av1,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
        CodecEvidence::supported(
            CodecDirection::Decode,
            Codec::Hevc,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
        CodecEvidence::supported(
            CodecDirection::Decode,
            Codec::H264,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
    ];
    let host_legacy = vec![hw_cap(Codec::H264)];
    let client_legacy = vec![hw_cap(Codec::Av1), hw_cap(Codec::Hevc), hw_cap(Codec::H264)];
    let mut breaker = CodecCircuitBreaker::new();
    breaker.trip(Codec::Hevc, ResolutionTier::Fhd1080, "old transient error");

    let ctx = ManualCodecContext {
        host_encode_evidence: &host_ev,
        client_decode_evidence: &client_ev,
        host_legacy_encode_caps: &host_legacy,
        client_legacy_decode_caps: &client_legacy,
        supports_ext_codec_flags: true,
        peer_v1_active: true,
        physical_width: 1920,
        physical_height: 1080,
        breaker: &breaker,
    };

    // HEVC: 低性能 + 历史熔断，但双端均有硬件候选 → 自动不推荐，手动允许重试
    let hevc = evaluate_manual_codec(&ctx, Codec::Hevc);
    assert!(hevc.allowed);
    assert!(!hevc.recommended);
    assert!(hevc.can_retry);
    assert_eq!(hevc.reason, CodecRestrictionReason::RuntimeFailed);

    // AV1: 控制端支持硬解但被控端确认无编码实现 → 禁止手动并明确报 NoImplementation
    let av1 = evaluate_manual_codec(&ctx, Codec::Av1);
    assert!(!av1.allowed);
    assert_eq!(av1.reason, CodecRestrictionReason::NoImplementation);

    // H.264: 正常可用且推荐
    let h264 = evaluate_manual_codec(&ctx, Codec::H264);
    assert!(h264.allowed);
    assert!(h264.recommended);
    assert_eq!(h264.reason, CodecRestrictionReason::None);

    // 固定三项顺序：AV1, HEVC, H264
    let all = evaluate_all_manual_codecs(&ctx);
    assert_eq!(
        [all[0].codec, all[1].codec, all[2].codec],
        [Codec::Av1, Codec::Hevc, Codec::H264]
    );

    // 旧端兼容：控制端旧能力表缺少 HEVC 时应报告 PeerLegacy
    let legacy_ctx = ManualCodecContext {
        peer_v1_active: false,
        host_legacy_encode_caps: &[hw_cap(Codec::Hevc), hw_cap(Codec::H264)],
        client_legacy_decode_caps: &[hw_cap(Codec::H264)],
        ..ctx
    };
    let legacy_hevc = evaluate_manual_codec(&legacy_ctx, Codec::Hevc);
    assert!(!legacy_hevc.allowed);
    assert_eq!(legacy_hevc.reason, CodecRestrictionReason::PeerLegacy);
}

#[test]
fn t01_manual_decision_respects_protocol_and_confirmed_resolution_ceiling() {
    let mut host_av1 = CodecEvidence::supported(
        CodecDirection::Encode,
        Codec::Av1,
        CodecAccelerationEvidence::VerifiedHardware,
        1,
    )
    .with_confirmed_max_dims(3840, 2160);
    let mut client_av1 = CodecEvidence::supported(
        CodecDirection::Decode,
        Codec::Av1,
        CodecAccelerationEvidence::VerifiedHardware,
        1,
    )
    .with_confirmed_max_dims(4096, 2160);
    // 即使对端反序列化出 Some(0)，也不得抹掉另一端的合法硬上限
    client_av1.max_width = Some(0);
    host_av1.max_height = Some(2160);

    let host_ev = vec![
        host_av1,
        CodecEvidence::supported(
            CodecDirection::Encode,
            Codec::H264,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
    ];
    let client_ev = vec![
        client_av1,
        CodecEvidence::supported(
            CodecDirection::Decode,
            Codec::H264,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
    ];
    let breaker = CodecCircuitBreaker::new();

    let no_ext = ManualCodecContext {
        host_encode_evidence: &host_ev,
        client_decode_evidence: &client_ev,
        host_legacy_encode_caps: &[],
        client_legacy_decode_caps: &[],
        supports_ext_codec_flags: false,
        peer_v1_active: true,
        physical_width: 1920,
        physical_height: 1080,
        breaker: &breaker,
    };
    let av1 = evaluate_manual_codec(&no_ext, Codec::Av1);
    assert!(!av1.allowed);
    assert_eq!(av1.reason, CodecRestrictionReason::ProtocolUnsupported);

    let over_res = ManualCodecContext {
        supports_ext_codec_flags: true,
        physical_width: 5120,
        physical_height: 2880,
        ..no_ext
    };
    let av1_over = evaluate_manual_codec(&over_res, Codec::Av1);
    assert!(!av1_over.allowed);
    assert_eq!(av1_over.reason, CodecRestrictionReason::ResolutionExceeded);
    assert_eq!(
        confirmed_manual_max_dimensions(&host_ev, &client_ev, Codec::Av1),
        Some((3840, 2160))
    );

    let ok_ctx = ManualCodecContext {
        supports_ext_codec_flags: true,
        physical_width: 3840,
        physical_height: 2160,
        ..no_ext
    };
    let ladder = build_manual_candidate_ladder(&ok_ctx, Codec::Av1, Some(Codec::H264), &[]);
    assert_eq!(ladder, vec![Codec::Av1, Codec::H264]);
    let ladder_excl =
        build_manual_candidate_ladder(&ok_ctx, Codec::Av1, Some(Codec::H264), &[Codec::Av1]);
    assert_eq!(ladder_excl, vec![Codec::H264]);
}

#[test]
fn t02_backend_acceleration_never_mislabels_software_or_unverified_frameworks() {
    for sw_label in [
        "sw",
        "mediafoundation-sw",
        "fake",
        "c2.android.hevc.decoder",
        "OMX.google.h264.decoder",
        "openh264",
        "x265",
        "dav1d",
    ] {
        assert_eq!(
            classify_backend_acceleration(sw_label, None),
            CodecAccelerationEvidence::Software,
            "label={sw_label}"
        );
    }
    for unverified in ["mediafoundation", "videotoolbox", "d3d11", "metal"] {
        assert_eq!(
            classify_backend_acceleration(unverified, None),
            CodecAccelerationEvidence::Unverified,
            "label={unverified}"
        );
    }
    for hw in ["nvenc", "nvdec", "onevpl", "amf", "vaapi", "vt-hw"] {
        assert_eq!(
            classify_backend_acceleration(hw, None),
            CodecAccelerationEvidence::VerifiedHardware,
            "label={hw}"
        );
    }
    assert_eq!(
        classify_backend_acceleration("videotoolbox", Some(true)),
        CodecAccelerationEvidence::VerifiedHardware
    );
    assert_eq!(
        classify_backend_acceleration("videotoolbox", Some(false)),
        CodecAccelerationEvidence::Software
    );
}

#[test]
fn t10_forced_reprobe_bypasses_permanent_fallback_and_updates_evidence_revision() {
    let dir = unique_test_dir("forced");
    let path = dir.join("caps.json");
    let key = HardwareCapsCacheKey {
        os: "test".into(),
        arch: "test".into(),
        gpu_id: "gpu-1".into(),
        driver_version: "drv-1".into(),
        core_version: "0.2.81".into(),
    };
    let store = HardwareCapsStore::new_from_disk_with_lease_timeout(
        path.clone(),
        key.clone(),
        Duration::from_millis(60),
    );

    // 连续两次超时进入 permanently_fallback
    let b1 = Arc::new(Barrier::new(2));
    let b1_w = Arc::clone(&b1);
    assert!(store.trigger_background_probe(move || {
        b1_w.wait();
        (vec![], vec![], RefinementCapability::default())
    }));
    std::thread::sleep(Duration::from_millis(80));
    let b2 = Arc::new(Barrier::new(2));
    let b2_w = Arc::clone(&b2);
    assert!(store.trigger_background_probe(move || {
        b2_w.wait();
        (vec![], vec![], RefinementCapability::default())
    }));
    std::thread::sleep(Duration::from_millis(80));
    assert!(!store.trigger_background_probe(|| (vec![], vec![], RefinementCapability::default())));
    assert!(store.is_probe_permanently_fallback());

    // 释放过期线程，验证过期结果被丢弃
    b1.wait();
    b2.wait();
    assert!(wait_until(Duration::from_secs(2), || !store.is_probe_in_flight()));
    assert!(store.cached_snapshot().is_none());

    // 在同一个已熔断的 store 上直接调用 force == true：必须突破 permanently_fallback 并写回结果
    let key_v2 = HardwareCapsCacheKey {
        driver_version: "drv-2".into(),
        ..key.clone()
    };
    let k1 = key_v2.clone();
    assert!(store.trigger_background_probe_with_evidence(
        true,
        move || k1,
        move || {
            let ev = CodecEvidenceSnapshot {
                encode: vec![CodecEvidence::supported(
                    CodecDirection::Encode,
                    Codec::Hevc,
                    CodecAccelerationEvidence::VerifiedHardware,
                    1,
                )
                .with_reason(CodecRestrictionReason::LowPerformance)],
                decode: vec![],
                revision: 1,
            };
            (
                vec![hw_cap(Codec::H264)],
                vec![],
                ev,
                RefinementCapability::default(),
            )
        },
    ));
    assert!(wait_until(Duration::from_secs(2), || {
        !store.is_probe_in_flight() && store.revision() >= 1
    }));
    assert!(!store.is_probe_permanently_fallback());
    let rev1 = store.revision();
    let snap = store.cached_snapshot().expect("forced reprobe entry");
    assert_eq!(snap.key.driver_version, "drv-2");

    // 仅改变 encode_evidence（legacy caps 相同）也必须递增 revision
    let k2 = key_v2.clone();
    assert!(store.trigger_background_probe_with_evidence(
        true,
        move || k2,
        move || {
            let ev = CodecEvidenceSnapshot {
                encode: vec![CodecEvidence::supported(
                    CodecDirection::Encode,
                    Codec::Hevc,
                    CodecAccelerationEvidence::VerifiedHardware,
                    2,
                )],
                decode: vec![],
                revision: 2,
            };
            (
                vec![hw_cap(Codec::H264)],
                vec![],
                ev,
                RefinementCapability::default(),
            )
        },
    ));
    assert!(wait_until(Duration::from_secs(2), || {
        !store.is_probe_in_flight() && store.revision() > rev1
    }));

    // 单方向依据缺失时仅回退缺失方向，不污染已有方向
    let partial = HardwareCapsCacheEntry::new_with_evidence(
        key_v2.clone(),
        vec![],
        vec![hw_cap(Codec::H264)],
        vec![],
        vec![CodecEvidence::supported(
            CodecDirection::Decode,
            Codec::H264,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        )],
        RefinementCapability::default(),
    );
    let partial_ev = partial.evidence_snapshot(5);
    assert_eq!(
        partial_ev.encode_for(Codec::H264).unwrap().support,
        CodecSupportState::Unsupported
    );
    assert_eq!(
        partial_ev.decode_for(Codec::H264).unwrap().acceleration,
        CodecAccelerationEvidence::VerifiedHardware
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn t10_reload_from_disk_invalidates_inflight_stale_probe_and_prevents_overwrite() {
    let dir = unique_test_dir("reload-race");
    let path = dir.join("caps.json");
    let key_old = HardwareCapsCacheKey {
        os: "test".into(),
        arch: "test".into(),
        gpu_id: "gpu-1".into(),
        driver_version: "drv-old".into(),
        core_version: "0.2.81".into(),
    };
    let key_new = HardwareCapsCacheKey {
        driver_version: "drv-new".into(),
        ..key_old.clone()
    };
    let store = HardwareCapsStore::new_from_disk_with_lease_timeout(
        path.clone(),
        key_old.clone(),
        Duration::from_secs(5),
    );

    // 启动一轮慢探测（使用旧驱动指纹）
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let entered_w = Arc::clone(&entered);
    let release_w = Arc::clone(&release);
    assert!(store.trigger_background_probe(move || {
        entered_w.wait();
        release_w.wait();
        (
            vec![hw_cap(Codec::H264)],
            vec![hw_cap(Codec::H264)],
            RefinementCapability::default(),
        )
    }));
    entered.wait();

    // 另一进程完成新驱动重检并落盘 → 本进程执行 reload_from_disk
    let new_entry = HardwareCapsCacheEntry::new(
        key_new.clone(),
        vec![hw_cap(Codec::Hevc), hw_cap(Codec::H264)],
        vec![hw_cap(Codec::Hevc), hw_cap(Codec::H264)],
        RefinementCapability::default(),
    );
    save_hardware_caps_cache(&path, &new_entry).expect("save new entry");
    assert!(store.reload_from_disk(key_new.clone()));
    let rev_after_reload = store.revision();

    // 放行旧探测：绝不得覆盖内存或磁盘上的 drv-new 缓存
    release.wait();
    std::thread::sleep(Duration::from_millis(50));
    let snap = store.cached_snapshot().expect("new snapshot intact");
    assert_eq!(snap.key.driver_version, "drv-new");
    assert_eq!(store.revision(), rev_after_reload);
    let disk_entry = load_hardware_caps_cache(&path, &key_new).expect("disk drv-new intact");
    assert_eq!(disk_entry.key.driver_version, "drv-new");

    // 再次切换驱动导致磁盘未命中时必须清空旧缓存并推进 revision
    let key_v3 = HardwareCapsCacheKey {
        driver_version: "drv-v3".into(),
        ..key_old
    };
    assert!(!store.reload_from_disk(key_v3));
    assert!(store.cached_snapshot().is_none());
    assert!(store.revision() > rev_after_reload);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn t10_self_timeout_and_panicking_probes_trip_breaker_without_storm() {
    let dir = unique_test_dir("storm-guard");
    let path_timeout = dir.join("timeout.json");
    let key = HardwareCapsCacheKey {
        os: "test".into(),
        arch: "test".into(),
        gpu_id: "gpu-1".into(),
        driver_version: "drv-1".into(),
        core_version: "0.2.81".into(),
    };

    // 1. 连续 2 次自超时（无人抢占租约）也必须触发 permanently_fallback，禁止无限重探风暴
    let store_t = HardwareCapsStore::new_from_disk_with_lease_timeout(
        path_timeout,
        key.clone(),
        Duration::from_millis(20),
    );
    for _ in 0..2 {
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        assert!(store_t.trigger_background_probe(move || {
            std::thread::sleep(Duration::from_millis(45));
            let _ = done_tx.send(());
            (vec![], vec![], RefinementCapability::default())
        }));
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker completed");
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(wait_until(Duration::from_secs(2), || {
        store_t.is_probe_permanently_fallback()
    }));
    assert!(!store_t.trigger_background_probe(|| (
        vec![],
        vec![],
        RefinementCapability::default()
    )));

    // 2. 连续 2 次探测线程 panic 也必须触发 permanently_fallback，禁止无限起线程风暴
    let store_p = HardwareCapsStore::new_from_disk_with_lease_timeout(
        dir.join("panic.json"),
        key,
        Duration::from_secs(5),
    );
    for _ in 0..2 {
        assert!(store_p.trigger_background_probe(|| -> (
            Vec<CodecCapability>,
            Vec<CodecCapability>,
            RefinementCapability
        ) {
            panic!("simulated driver panic");
        }));
        assert!(wait_until(Duration::from_secs(2), || !store_p.is_probe_in_flight()));
    }
    assert!(store_p.is_probe_permanently_fallback());
    assert!(!store_p.trigger_background_probe(|| (
        vec![],
        vec![],
        RefinementCapability::default()
    )));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn strict_hw_gate_rejects_software_unknown_and_orders_ladder_av1_hevc_h264() {
    let host_ev = vec![
        // AV1: 被控端仅软编，控制端硬解 -> 严禁选中
        CodecEvidence::supported(
            CodecDirection::Encode,
            Codec::Av1,
            CodecAccelerationEvidence::Software,
            1,
        ),
        // HEVC: 双端硬编+硬解（即使旧端带 LowPerformance 标签，也不再产出 LowPerformance 提示）
        CodecEvidence::supported(
            CodecDirection::Encode,
            Codec::Hevc,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        )
        .with_reason(CodecRestrictionReason::LowPerformance),
        // H.264: 被控端硬编，控制端软解 -> 严禁选中
        CodecEvidence::supported(
            CodecDirection::Encode,
            Codec::H264,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
    ];
    let client_ev = vec![
        CodecEvidence::supported(
            CodecDirection::Decode,
            Codec::Av1,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
        CodecEvidence::supported(
            CodecDirection::Decode,
            Codec::Hevc,
            CodecAccelerationEvidence::DeclaredHardware,
            1,
        ),
        CodecEvidence::supported(
            CodecDirection::Decode,
            Codec::H264,
            CodecAccelerationEvidence::Software,
            1,
        ),
    ];
    let breaker = CodecCircuitBreaker::new();
    let ctx = ManualCodecContext {
        host_encode_evidence: &host_ev,
        client_decode_evidence: &client_ev,
        host_legacy_encode_caps: &[],
        client_legacy_decode_caps: &[],
        supports_ext_codec_flags: true,
        peer_v1_active: true,
        physical_width: 1920,
        physical_height: 1080,
        breaker: &breaker,
    };

    let av1 = evaluate_manual_codec(&ctx, Codec::Av1);
    assert!(!av1.allowed, "被控端仅软编时必须禁止选中");
    assert_eq!(av1.reason, CodecRestrictionReason::NoImplementation);

    let hevc = evaluate_manual_codec(&ctx, Codec::Hevc);
    assert!(hevc.allowed, "双端硬编+硬解必须允许选中");
    assert!(hevc.recommended);
    assert_eq!(
        hevc.reason,
        CodecRestrictionReason::None,
        "移除性能测试后不得再输出 LowPerformance"
    );

    let h264 = evaluate_manual_codec(&ctx, Codec::H264);
    assert!(!h264.allowed, "控制端仅软解时必须禁止选中");
    assert_eq!(h264.reason, CodecRestrictionReason::NoImplementation);

    // 三项全双端硬件时，build_manual_candidate_ladder 的回退顺序必须严格遵循 AV1 > HEVC > H.264
    let all_hw_enc = vec![
        CodecEvidence::supported(
            CodecDirection::Encode,
            Codec::Av1,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
        CodecEvidence::supported(
            CodecDirection::Encode,
            Codec::Hevc,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
        CodecEvidence::supported(
            CodecDirection::Encode,
            Codec::H264,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
    ];
    let all_hw_dec = vec![
        CodecEvidence::supported(
            CodecDirection::Decode,
            Codec::Av1,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
        CodecEvidence::supported(
            CodecDirection::Decode,
            Codec::Hevc,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
        CodecEvidence::supported(
            CodecDirection::Decode,
            Codec::H264,
            CodecAccelerationEvidence::VerifiedHardware,
            1,
        ),
    ];
    let all_hw_ctx = ManualCodecContext {
        host_encode_evidence: &all_hw_enc,
        client_decode_evidence: &all_hw_dec,
        ..ctx
    };
    let ladder = build_manual_candidate_ladder(&all_hw_ctx, Codec::Hevc, None, &[]);
    assert_eq!(ladder, vec![Codec::Hevc, Codec::Av1, Codec::H264]);
}
