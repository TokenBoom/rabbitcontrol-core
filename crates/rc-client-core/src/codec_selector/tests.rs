use std::fs;
use std::thread;

use super::*;
use std::time::{Duration, Instant};

fn cap(
    codec: Codec,
    hardware: bool,
    max_w: u32,
    max_h: u32,
    max_px_rate: u64,
    scc: bool,
    latency: LatencyTier,
) -> CodecCapability {
    CodecCapability {
        codec,
        hardware,
        max_width: max_w,
        max_height: max_h,
        max_pixel_rate: max_px_rate,
        screen_content_tools: scc,
        chroma: ChromaSubsampling::Yuv420,
        latency_tier: latency,
    }
}

/// Windows Host（NVENC AV1 SCC + HEVC + H264）与 macOS M3+ Client（AV1 硬解 + HEVC + H264）非对称能力组合。
fn win_host_caps() -> Vec<CodecCapability> {
    vec![
        cap(
            Codec::Av1,
            true,
            7680,
            4320,
            400_000_000,
            true,
            LatencyTier::Low,
        ),
        cap(
            Codec::Hevc,
            true,
            7680,
            4320,
            650_000_000,
            false,
            LatencyTier::UltraLow,
        ),
        cap(
            Codec::H264,
            true,
            4096,
            2304,
            280_000_000,
            false,
            LatencyTier::UltraLow,
        ),
    ]
}

fn macos_m3_client_decode_caps() -> Vec<CodecCapability> {
    vec![
        cap(
            Codec::Av1,
            true,
            7680,
            4320,
            420_000_000,
            false,
            LatencyTier::Low,
        ),
        cap(
            Codec::Hevc,
            true,
            5120,
            2880,
            600_000_000,
            false,
            LatencyTier::UltraLow,
        ),
        cap(
            Codec::H264,
            true,
            4096,
            2304,
            280_000_000,
            false,
            LatencyTier::UltraLow,
        ),
    ]
}

#[test]
fn asymmetric_m3_plus_selects_hevc_for_120fps_and_av1_for_60fps_office() {
    let host = win_host_caps();
    let client = macos_m3_client_decode_caps();
    let breaker = CodecCircuitBreaker::new();

    // 1) 2560x1600@120fps（491.5M px/s）：超过 AV1 400M 预算但落入 HEVC 600M 甜点 -> 选 HEVC
    // 1) 2560x1600@120fps 高刷 + 双方均支持 AV1/HEVC/H264 硬编硬解 -> 严格按 AV1 > HEVC > H.264 选 AV1
    let high_refresh = select_codec_plan(
        &host,
        &client,
        StreamTarget {
            width: 2560,
            height: 1600,
            fps: 120,
        },
        NetworkHint {
            is_lan: true,
            estimated_bitrate_bps: 30_000_000,
            ..NetworkHint::default()
        },
        CodecSelectionPref::Auto,
        &breaker,
    );
    assert_eq!(high_refresh.codec, Codec::Av1);
    assert_eq!(high_refresh.reason, CodecSelectReason::AutoBalanced);
    assert_eq!(high_refresh.fallback_ladder, vec![Codec::Hevc, Codec::H264]);

    // 2) 2560x1440@60fps 办公文字清晰模式 -> 同样选 AV1 且保留推荐静帧细化（画质模式与编解码顺序解耦）
    let office = select_codec_plan(
        &host,
        &client,
        StreamTarget {
            width: 2560,
            height: 1440,
            fps: 60,
        },
        NetworkHint {
            is_lan: false,
            estimated_bitrate_bps: 14_000_000,
            ..NetworkHint::default()
        },
        CodecSelectionPref::OfficeClear,
        &breaker,
    );
    assert_eq!(office.codec, Codec::Av1);
    assert_eq!(office.reason, CodecSelectReason::AutoBalanced);
    assert!(office.refinement_recommended);
    assert_eq!(office.fallback_ladder, vec![Codec::Hevc, Codec::H264]);
}

#[test]
fn relay_and_weak_network_prefer_av1_scc_over_hevc_and_h264() {
    let host = win_host_caps();
    let client = macos_m3_client_decode_caps();
    let breaker = CodecCircuitBreaker::new();
    let target = StreamTarget {
        width: 1920,
        height: 1080,
        fps: 60,
    };

    // 中继链路（即便码率较高也按受限链路优先 AV1 SCC）
    let relay_plan = select_codec_plan(
        &host,
        &client,
        target,
        NetworkHint {
            is_relay: true,
            estimated_bitrate_bps: 10_000_000,
            ..NetworkHint::default()
        },
        CodecSelectionPref::Auto,
        &breaker,
    );
    assert_eq!(relay_plan.codec, Codec::Av1);
    assert_eq!(relay_plan.reason, CodecSelectReason::AutoBalanced);
    assert_eq!(relay_plan.fallback_ladder, vec![Codec::Hevc, Codec::H264]);

    // 弱网（< 8 Mbps）且不含 AV1 时优先 HEVC > H264
    let host_no_av1: Vec<_> = host.into_iter().filter(|c| c.codec != Codec::Av1).collect();
    let weak_plan = select_codec_plan(
        &host_no_av1,
        &client,
        target,
        NetworkHint {
            is_relay: false,
            estimated_bitrate_bps: 4_000_000,
            ..NetworkHint::default()
        },
        CodecSelectionPref::Auto,
        &breaker,
    );
    assert_eq!(weak_plan.codec, Codec::Hevc);
    assert_eq!(weak_plan.fallback_ladder, vec![Codec::H264]);
}

#[test]
fn resolution_5k_excludes_h264_exceeding_max_dimensions() {
    let host = win_host_caps();
    let client = macos_m3_client_decode_caps();
    let breaker = CodecCircuitBreaker::new();
    let plan_5k = select_codec_plan(
        &host,
        &client,
        StreamTarget {
            width: 5120,
            height: 2880,
            fps: 60,
        },
        NetworkHint {
            is_lan: true,
            estimated_bitrate_bps: 50_000_000,
            ..NetworkHint::default()
        },
        CodecSelectionPref::Auto,
        &breaker,
    );
    assert_ne!(plan_5k.codec, Codec::H264);
    assert!(
        !plan_5k.fallback_ladder.contains(&Codec::H264),
        "5K 超出 H.264 4096×2304 上限，必须从候选与梯队中自动排除"
    );
    assert_eq!(plan_5k.codec, Codec::Av1);
    assert_eq!(plan_5k.fallback_ladder, vec![Codec::Hevc]);
}

#[test]
fn hardware_preference_excludes_software_codecs_when_hardware_intersection_exists() {
    let host = vec![
        cap(
            Codec::Av1,
            false,
            7680,
            4320,
            600_000_000,
            true,
            LatencyTier::Normal,
        ),
        cap(
            Codec::Hevc,
            true,
            5120,
            2880,
            600_000_000,
            false,
            LatencyTier::UltraLow,
        ),
    ];
    let client = vec![
        cap(
            Codec::Av1,
            true,
            7680,
            4320,
            600_000_000,
            false,
            LatencyTier::Low,
        ),
        cap(
            Codec::Hevc,
            true,
            5120,
            2880,
            600_000_000,
            false,
            LatencyTier::UltraLow,
        ),
    ];
    let plan = select_codec_plan(
        &host,
        &client,
        StreamTarget {
            width: 1920,
            height: 1080,
            fps: 60,
        },
        NetworkHint {
            is_relay: true,
            estimated_bitrate_bps: 4_000_000,
            ..NetworkHint::default()
        },
        CodecSelectionPref::OfficeClear,
        &CodecCircuitBreaker::new(),
    );
    assert_eq!(
        plan.codec,
        Codec::Hevc,
        "Host AV1 为软编而双端 HEVC 为硬加，硬加优先必须剔除软编 AV1"
    );
    assert!(!plan.fallback_ladder.contains(&Codec::Av1));
}

#[test]
fn circuit_breaker_degrades_without_oscillation_and_resets_only_explicitly() {
    let host = win_host_caps();
    let client = macos_m3_client_decode_caps();
    let target = StreamTarget {
        width: 1920,
        height: 1080,
        fps: 60,
    };
    let tier = target.resolution_tier();
    let net = NetworkHint {
        is_relay: true,
        estimated_bitrate_bps: 4_000_000,
        ..NetworkHint::default()
    };
    let mut breaker = CodecCircuitBreaker::new();

    // 初始选中 AV1
    let p0 = select_codec_plan(
        &host,
        &client,
        target,
        net,
        CodecSelectionPref::OfficeClear,
        &breaker,
    );
    assert_eq!(p0.codec, Codec::Av1);

    // AV1 熔断 -> 降级 HEVC，重复调用绝不回升 AV1
    assert!(breaker.trip(Codec::Av1, tier, "vt av1 decode error"));
    assert!(!breaker.trip(Codec::Av1, tier, "duplicate"));
    let p1 = select_codec_plan(
        &host,
        &client,
        target,
        net,
        CodecSelectionPref::OfficeClear,
        &breaker,
    );
    assert_eq!(p1.codec, Codec::Hevc);
    assert_eq!(p1.reason, CodecSelectReason::CircuitBreakerFallback);
    assert_eq!(
        breaker.next_fallback(Codec::Av1, tier, &p0.fallback_ladder),
        Some(Codec::Hevc)
    );

    // HEVC 再熔断 -> 降级 H264
    breaker.trip(Codec::Hevc, tier, "hevc overload");
    let p2 = select_codec_plan(
        &host,
        &client,
        target,
        net,
        CodecSelectionPref::OfficeClear,
        &breaker,
    );
    assert_eq!(p2.codec, Codec::H264);
    assert_eq!(p2.reason, CodecSelectReason::CircuitBreakerFallback);

    // 显式手动切换或切分辨率重置后才恢复 AV1
    breaker.reset_on_manual_or_res_change();
    assert_eq!(breaker.tripped_count(), 0);
    let p3 = select_codec_plan(
        &host,
        &client,
        target,
        net,
        CodecSelectionPref::OfficeClear,
        &breaker,
    );
    assert_eq!(p3.codec, Codec::Av1);
}

#[test]
fn hardware_caps_cache_atomic_roundtrip_and_nonblocking_background_probe() {
    let tmp_dir =
        std::env::temp_dir().join(format!("rc-hw-caps-cache-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    let cache_path = tmp_dir.join("hardware-caps-cache.json");

    let key = HardwareCapsCacheKey {
        os: "macos".to_string(),
        arch: "arm64".to_string(),
        gpu_id: "apple-m3-pro".to_string(),
        driver_version: "15.2".to_string(),
        core_version: "0.2.0".to_string(),
    };
    let entry = HardwareCapsCacheEntry::new(
        key.clone(),
        win_host_caps(),
        macos_m3_client_decode_caps(),
        RefinementCapability {
            supported: true,
            true_rgb_capture: true,
            formats: vec!["webp_lossless".to_string()],
        },
    );
    save_hardware_caps_cache(&cache_path, &entry).expect("save cache");
    let loaded = load_hardware_caps_cache(&cache_path, &key).expect("load matching cache");
    assert_eq!(loaded, entry);

    // 驱动版本或 Core 版本变更时缓存自动失效
    let changed_key = HardwareCapsCacheKey {
        driver_version: "15.3".to_string(),
        ..key.clone()
    };
    assert!(load_hardware_caps_cache(&cache_path, &changed_key).is_none());
    let upgraded_core_key = HardwareCapsCacheKey {
        core_version: "0.2.1".to_string(),
        ..key.clone()
    };
    assert!(load_hardware_caps_cache(&cache_path, &upgraded_core_key).is_none());

    // 超大文件（> 256 KiB）必须拒绝加载
    let oversized_path = tmp_dir.join("oversized.json");
    fs::write(
        &oversized_path,
        vec![b' '; (MAX_HARDWARE_CAPS_CACHE_BYTES + 1) as usize],
    )
    .expect("write oversized");
    assert!(load_hardware_caps_cache(&oversized_path, &key).is_none());

    // 后台探测 panic 后 RAII 守卫必须复位 probe_in_flight，防止永久锁死
    let panic_store =
        HardwareCapsStore::new_from_disk(tmp_dir.join("panic-cache.json"), changed_key.clone());
    assert!(panic_store.trigger_background_probe(|| -> (
        Vec<CodecCapability>,
        Vec<CodecCapability>,
        RefinementCapability
    ) {
        panic!("simulated probe crash");
    }));
    let panic_dl = Instant::now() + Duration::from_secs(2);
    while panic_store.is_probe_in_flight() && Instant::now() < panic_dl {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        !panic_store.is_probe_in_flight(),
        "probe_fn panic 后 probe_in_flight 必须通过 Drop 守卫归 false"
    );

    // 非阻塞后台探测包装：先命中 None，后台完成后立即可读并落盘
    let store = HardwareCapsStore::new_from_disk(cache_path.clone(), changed_key.clone());
    assert!(store.cached_snapshot().is_none());
    assert!(store.trigger_background_probe(move || {
        (
            win_host_caps(),
            macos_m3_client_decode_caps(),
            RefinementCapability::default(),
        )
    }));
    let deadline = Instant::now() + Duration::from_secs(5);
    while (store.cached_snapshot().is_none() || store.is_probe_in_flight())
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        !store.is_probe_in_flight(),
        "background probe should finish disk flush within deadline"
    );
    let fresh = store
        .cached_snapshot()
        .expect("background probe populates cache");
    assert_eq!(fresh.key, changed_key);
    assert_eq!(
        load_hardware_caps_cache(&cache_path, &changed_key).as_ref(),
        Some(&fresh)
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn host_codec_negotiator_gates_av1_on_ext_flags_and_filters_stale_decode_failed_generation() {
    let mut neg = HostCodecNegotiator::new(win_host_caps());
    let target = StreamTarget {
        width: 1920,
        height: 1080,
        fps: 60,
    };
    let net = NetworkHint {
        is_relay: true,
        estimated_bitrate_bps: 4_000_000,
        ..NetworkHint::default()
    };

    // 1) supports_ext_codec_flags = false 时严禁启用 AV1（即使控制端声明了 AV1 解码能力）
    let legacy_plan = neg.on_client_media_caps(
        macos_m3_client_decode_caps(),
        None,
        CodecSelectionPref::OfficeClear,
        false,
        target,
        net,
    );
    assert_eq!(legacy_plan.codec, Codec::Hevc);
    assert!(!neg.is_codec_selectable(Codec::Av1, target.resolution_tier()));

    // 2) supports_ext_codec_flags = true 后可选中 AV1（模拟 host 从 H264 gen=1 切到 AV1 gen=2）
    let ext_plan = neg.on_client_media_caps(
        macos_m3_client_decode_caps(),
        None,
        CodecSelectionPref::OfficeClear,
        true,
        target,
        net,
    );
    assert_eq!(ext_plan.codec, Codec::Av1);
    let gen_av1 = neg.bump_generation();
    assert_eq!(gen_av1, 2);
    assert_eq!(neg.prev_generation(), Some(1));

    // 3) 跨通道竞态回归：UDP AV1 帧先于 Stream A Capabilities(gen=2) 抵达控制端，
    //    控制端携旧 gen=1 (= prev_generation) 上报 CodecDecodeFailed(av1) -> 必须立即触发熔断降级至 HEVC！
    let fb_hevc_from_race = neg
        .on_codec_decode_failed(
            Codec::Av1,
            1,
            "udp av1 beat stream A capabilities",
            Codec::Av1,
            target,
            net,
        )
        .expect("prev_generation matching active_codec must trigger fallback without black screen");
    assert_eq!(fb_hevc_from_race.codec, Codec::Hevc);
    let gen_hevc = neg.bump_generation();
    assert_eq!(gen_hevc, 3);
    assert_eq!(neg.prev_generation(), Some(2));

    // 4) 迟到/错配回声拦截：此时 active_codec 已切为 HEVC，晚到的 AV1(gen=2) 或远古 HEVC(gen=1) 必须被忽略！
    assert!(neg
        .on_codec_decode_failed(Codec::Av1, 2, "late av1 echo", Codec::Hevc, target, net)
        .is_none());
    assert!(neg
        .on_codec_decode_failed(
            Codec::Hevc,
            1,
            "ancient gen < prev_gen",
            Codec::Hevc,
            target,
            net,
        )
        .is_none());
    assert!(!neg
        .breaker()
        .is_tripped(Codec::Hevc, target.resolution_tier()));

    // 5) 匹配 generation=3 的 CodecDecodeFailed(hevc) 熔断 HEVC 并顺延至 H.264
    let fb_h264 = neg
        .on_codec_decode_failed(
            Codec::Hevc,
            gen_hevc,
            "vt hevc failed",
            Codec::Hevc,
            target,
            net,
        )
        .expect("matching generation must trigger h264 fallback");
    assert_eq!(fb_h264.codec, Codec::H264);
}

#[test]
fn select_codec_plan_edge_cases_sw_after_hw_trip_8k_area_fallback_and_legacy_no_upgrade() {
    // 1) 所有硬加均已熔断时，保留未熔断的软编/软解候选而不提前误删
    let host = vec![
        cap(
            Codec::Av1,
            true,
            7680,
            4320,
            400_000_000,
            true,
            LatencyTier::Low,
        ),
        cap(
            Codec::Hevc,
            false,
            5120,
            2880,
            300_000_000,
            false,
            LatencyTier::Normal,
        ),
    ];
    let client = vec![
        cap(
            Codec::Av1,
            true,
            7680,
            4320,
            400_000_000,
            false,
            LatencyTier::Low,
        ),
        cap(
            Codec::Hevc,
            false,
            5120,
            2880,
            300_000_000,
            false,
            LatencyTier::Normal,
        ),
    ];
    let target = StreamTarget {
        width: 1920,
        height: 1080,
        fps: 60,
    };
    let mut breaker = CodecCircuitBreaker::new();
    breaker.trip(Codec::Av1, target.resolution_tier(), "hw av1 failed");
    let plan = select_codec_plan(
        &host,
        &client,
        target,
        NetworkHint::default(),
        CodecSelectionPref::Auto,
        &breaker,
    );
    assert_eq!(
        plan.codec,
        Codec::H264,
        "全部双端硬编/硬解候选熔断后必须统一兜底到 H.264 软编/软解，绝不选软件 HEVC"
    );
    assert_eq!(plan.reason, CodecSelectReason::CircuitBreakerFallback);

    // 2) 全部候选超过分辨率上限（例如 10K）时，兜底严格按最大分辨率容积降序，不被 H.264 UltraLow 反超
    let host_all = win_host_caps();
    let client_all = macos_m3_client_decode_caps();
    let ultra_plan = select_codec_plan(
        &host_all,
        &client_all,
        StreamTarget {
            width: 10240,
            height: 4320,
            fps: 60,
        },
        NetworkHint {
            is_lan: true,
            estimated_bitrate_bps: 50_000_000,
            ..NetworkHint::default()
        },
        CodecSelectionPref::UltraLowLatency,
        &CodecCircuitBreaker::new(),
    );
    assert_eq!(
        ultra_plan.codec,
        Codec::Av1,
        "全员超分辨率上限时 AV1(7680×4320) 容积大于 HEVC(5120×2880) 与 H264(4096×2304)，绝不能被普通打分覆盖"
    );

    // 3) 60fps 常规 WAN（非高刷、非受限、非 LAN）使用 AutoBalanced 而非 HighRefreshSweetSpot
    let wan_60 = select_codec_plan(
        &host_all,
        &client_all,
        target,
        NetworkHint {
            is_lan: false,
            is_relay: false,
            estimated_bitrate_bps: 14_000_000,
            rtt_us: 20_000,
        },
        CodecSelectionPref::Auto,
        &CodecCircuitBreaker::new(),
    );
    assert_eq!(wan_60.reason, CodecSelectReason::AutoBalanced);

    // 4) 旧端不发 ClientMediaCaps 时，H.264 失败绝不反向“升”到未确认的 HEVC
    let mut legacy_neg = HostCodecNegotiator::new(host_all);
    let h264_fb = legacy_neg
        .on_codec_decode_failed(
            Codec::H264,
            1,
            "h264 error on legacy peer",
            Codec::H264,
            target,
            NetworkHint::default(),
        )
        .expect("matching gen on legacy peer");
    assert_eq!(h264_fb.codec, Codec::H264);

    // 5) set_manual_pref 同步更新偏好并重置熔断
    legacy_neg.set_manual_pref(Codec::Hevc);
    assert_eq!(legacy_neg.breaker().tripped_count(), 0);
}

#[test]
fn negotiate_codec_max_pixel_rate_prefers_best_hw_entry_over_sw_fallback() {
    let host_caps = vec![
        cap(
            Codec::Hevc,
            true,
            3840,
            2160,
            750_000_000,
            true,
            LatencyTier::Low,
        ),
        cap(
            Codec::Hevc,
            false,
            1920,
            1080,
            200_000_000,
            false,
            LatencyTier::Normal,
        ),
    ];
    let client_caps = vec![
        cap(
            Codec::Hevc,
            true,
            3840,
            2160,
            600_000_000,
            true,
            LatencyTier::Low,
        ),
        cap(
            Codec::Hevc,
            false,
            1920,
            1080,
            150_000_000,
            false,
            LatencyTier::Normal,
        ),
    ];
    assert_eq!(
        negotiate_codec_max_pixel_rate(&host_caps, &client_caps, Codec::Hevc),
        Some(600_000_000)
    );
}

#[test]
fn codec_selection_pref_wire_serde_preserved_and_negotiator_has_no_storm() {
    // 1) 既有协议 wire serde（tag="mode", content="codec"）100% 保持不变
    assert_eq!(
        serde_json::to_value(CodecSelectionPref::Auto).unwrap(),
        serde_json::json!({ "mode": "auto" })
    );
    assert_eq!(
        serde_json::to_value(CodecSelectionPref::OfficeClear).unwrap(),
        serde_json::json!({ "mode": "office_clear" })
    );
    assert_eq!(
        serde_json::to_value(CodecSelectionPref::UltraLowLatency).unwrap(),
        serde_json::json!({ "mode": "ultra_low_latency" })
    );
    assert_eq!(
        serde_json::to_value(CodecSelectionPref::Manual(Codec::Hevc)).unwrap(),
        serde_json::json!({ "mode": "manual", "codec": "hevc" })
    );

    // 2) HostCodecNegotiator 连续收到 SetCodecPref 更新（及熔断态下重复下发）保持确定性无循环风暴
    let mut neg = HostCodecNegotiator::new(win_host_caps());
    let target = StreamTarget {
        width: 1920,
        height: 1080,
        fps: 60,
    };
    let net = NetworkHint {
        is_lan: true,
        is_relay: false,
        estimated_bitrate_bps: 30_000_000,
        ..NetworkHint::default()
    };

    let p_office_1 = neg.on_client_media_caps(
        macos_m3_client_decode_caps(),
        None,
        CodecSelectionPref::OfficeClear,
        true,
        target,
        net,
    );
    assert_eq!(p_office_1.codec, Codec::Av1);
    assert!(p_office_1.refinement_recommended);

    // 重复收到相同 OfficeClear 偏好：结果完全幂等，不改变 codec_generation
    let gen_before = neg.codec_generation();
    let p_office_2 = neg.on_client_media_caps(
        macos_m3_client_decode_caps(),
        None,
        CodecSelectionPref::OfficeClear,
        true,
        target,
        net,
    );
    assert_eq!(p_office_1.codec, p_office_2.codec);
    assert_eq!(neg.codec_generation(), gen_before);

    // 切换到 UltraLowLatency：仅关闭静帧细化，编解码顺序仍严格保持 AV1 > HEVC > H.264
    let p_ull = neg.on_client_media_caps(
        macos_m3_client_decode_caps(),
        None,
        CodecSelectionPref::UltraLowLatency,
        true,
        target,
        net,
    );
    assert!(!p_ull.refinement_recommended);
    assert_eq!(p_ull.codec, Codec::Av1);

    // AV1 熔断后再次切回 OfficeClear：尊重熔断器回退到 HEVC，绝不重新选回已失败的 AV1 形成振荡风暴
    let _ = neg.on_encode_failure(Codec::Av1, "av1 failed", Codec::Hevc, target, net);
    let p_office_after_trip = neg.on_client_media_caps(
        macos_m3_client_decode_caps(),
        None,
        CodecSelectionPref::OfficeClear,
        true,
        target,
        net,
    );
    assert_ne!(
        p_office_after_trip.codec,
        Codec::Av1,
        "tripped AV1 must NOT be re-selected on OfficeClear pref update"
    );
}

#[test]
fn unregistered_platform_provider_short_circuits_default_hw_caps_read_and_write() {
    // 单元测试进程未注册真实 PlatformMediaProvider：既不得启动后台探测写盘，也不得读取宿主机共享缓存
    assert!(
        !rc_pipeline::has_platform_provider(),
        "rc-client-core unit test process must not have a registered hardware provider"
    );
    assert!(
        !trigger_default_hardware_caps_probe(),
        "unregistered process must not spawn background probe or pollute shared disk cache"
    );
    let sw_expected = rc_pipeline::default_software_codec_capabilities();
    assert_eq!(cached_or_platform_encode_caps(true), sw_expected);
    assert_eq!(cached_or_platform_decode_caps(true), sw_expected);
    assert_eq!(
        cached_or_platform_refinement_caps(true),
        RefinementCapability::default()
    );
}

#[test]
fn sweep_stale_tmp_files_removes_old_orphans_and_preserves_fresh_future_and_symlinks() {
    use std::fs;
    use std::time::{Duration, SystemTime};

    let dir = std::env::temp_dir().join(format!(
        "rc-hw-caps-sweep-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");

    let cache_path = dir.join("custom-caps-cache.json");
    let stale_tmp = dir.join("custom-caps-cache.tmp.12345.deadbeef");
    let unrelated_tmp = dir.join("other-file.tmp.12345.deadbeef");
    let target_file = dir.join("do-not-delete-target.txt");
    fs::write(&cache_path, b"{}").expect("write cache");
    fs::write(&stale_tmp, b"orphan").expect("write stale tmp");
    fs::write(&unrelated_tmp, b"other").expect("write unrelated");
    fs::write(&target_file, b"keep").expect("write target");

    #[cfg(unix)]
    let symlink_tmp = dir.join("custom-caps-cache.tmp.99999.symlink");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target_file, &symlink_tmp).expect("create symlink");

    // 1) 活跃窗口（age = 60s < 300s）：不得误删任何 .tmp.* 文件
    let now_fresh = SystemTime::now() + Duration::from_secs(60);
    sweep_stale_tmp_files_at(&cache_path, Duration::from_secs(300), now_fresh);
    assert!(stale_tmp.exists(), "fresh tmp (<5min) must be preserved");

    // 2) 时钟倒拨 / 未来 mtime（now < modified，duration_since 返回 Err）：按 fail-closed 跳过
    if let Some(now_past) = SystemTime::now().checked_sub(Duration::from_secs(600)) {
        sweep_stale_tmp_files_at(&cache_path, Duration::from_secs(300), now_past);
        assert!(
            stale_tmp.exists(),
            "clock skew / future mtime must fail-closed and preserve tmp"
        );
    }

    // 3) 超过 5 分钟（age >= 300s）：仅删除匹配 <file_stem>.tmp.* 的常规孤儿文件，
    //    保留主缓存文件、其他前缀文件与 symlink（及其指向目标）。
    let now_stale = SystemTime::now() + Duration::from_secs(600);
    sweep_stale_tmp_files_at(&cache_path, Duration::from_secs(300), now_stale);
    assert!(
        !stale_tmp.exists(),
        "stale orphan matching <file_stem>.tmp.* must be removed"
    );
    assert!(cache_path.exists(), "main cache file must be preserved");
    assert!(
        unrelated_tmp.exists(),
        "unrelated .tmp.* prefix must be preserved"
    );
    assert!(target_file.exists(), "symlink target must never be deleted");
    #[cfg(unix)]
    assert!(
        fs::symlink_metadata(&symlink_tmp).is_ok(),
        "symlink matching .tmp.* must not be deleted or followed"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// #46 #13 回归：后台探测卡死超过租约后可被回收重试；连续超时 2 次后切入仅内存降级态（绝不污染磁盘缓存），
/// 且过期旧探测线程事后苏醒的结果因 generation 不匹配被丢弃。
#[test]
fn hardware_caps_probe_lease_reclaims_hung_probe_and_falls_back_in_memory_only() {
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, SystemTime};

    let dir = std::env::temp_dir().join(format!(
        "rc-hw-caps-lease-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let cache_path = dir.join("caps-lease.json");
    let key = HardwareCapsCacheKey::current_default();
    let store = HardwareCapsStore::new_from_disk_with_lease_timeout(
        cache_path.clone(),
        key.clone(),
        Duration::from_millis(25),
    );

    // 阻塞信号：用于挂起第 1/2 次探测线程，随后释放验证过期结果被丢弃
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let g1 = Arc::clone(&gate);
    assert!(store.trigger_background_probe(move || {
        let (lock, cv) = &*g1;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = cv.wait(released).unwrap();
        }
        (
            macos_m3_client_decode_caps(),
            macos_m3_client_decode_caps(),
            RefinementCapability::default(),
        )
    }));
    assert!(store.is_probe_in_flight());
    // 租约内重复触发被幂等拒绝
    assert!(!store.trigger_background_probe(|| (vec![], vec![], RefinementCapability::default())));

    // 等待第 1 次探测超过 25ms 租约 -> 租约回收，允许第 2 次探测启动
    std::thread::sleep(Duration::from_millis(40));
    assert!(!store.is_probe_in_flight());

    let g2 = Arc::clone(&gate);
    assert!(store.trigger_background_probe(move || {
        let (lock, cv) = &*g2;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = cv.wait(released).unwrap();
        }
        (
            macos_m3_client_decode_caps(),
            macos_m3_client_decode_caps(),
            RefinementCapability::default(),
        )
    }));

    // 等待第 2 次探测也超过租约 -> 再次触发记录第 2 次超时，切入仅内存降级态并拒绝继续派发线程
    std::thread::sleep(Duration::from_millis(40));
    assert!(!store.trigger_background_probe(|| (vec![], vec![], RefinementCapability::default())));
    assert!(store.is_probe_permanently_fallback());
    assert!(
        !cache_path.exists(),
        "#46 #13：连续超时降级绝不得将降级假数据写入磁盘缓存"
    );

    // 释放两个被挂起的旧探测线程：过期 generation / permanently_fallback 必须丢弃其结果，不写内存也不写盘
    {
        let (lock, cv) = &*gate;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
    std::thread::sleep(Duration::from_millis(30));
    assert!(store.cached_snapshot().is_none());
    assert!(!cache_path.exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn platform_provider_role_separated_hevc_defaults_and_selectable_hardware_gate() {
    use rc_pipeline::PlatformMediaProvider;

    struct AsymmetricEncodeOnlyHevcProvider;
    impl PlatformMediaProvider for AsymmetricEncodeOnlyHevcProvider {
        fn supports_hevc(&self) -> bool {
            false
        }
        fn supports_hevc_encode(&self) -> bool {
            true
        }
        fn supports_hevc_decode(&self) -> bool {
            false
        }
    }

    struct LegacySymmetricProvider(bool);
    impl PlatformMediaProvider for LegacySymmetricProvider {
        fn supports_hevc(&self) -> bool {
            self.0
        }
    }

    let asym = AsymmetricEncodeOnlyHevcProvider;
    assert!(!asym.supports_hevc());
    assert!(asym.supports_hevc_encode());
    assert!(!asym.supports_hevc_decode());
    assert!(caps_have_hardware_hevc(&asym.encode_capabilities()));
    assert!(!caps_have_hardware_hevc(&asym.decode_capabilities()));

    let legacy_yes = LegacySymmetricProvider(true);
    assert!(legacy_yes.supports_hevc_encode());
    assert!(legacy_yes.supports_hevc_decode());
    assert!(caps_have_hardware_hevc(&legacy_yes.encode_capabilities()));
    assert!(caps_have_hardware_hevc(&legacy_yes.decode_capabilities()));

    let legacy_no = LegacySymmetricProvider(false);
    assert!(!legacy_no.supports_hevc_encode());
    assert!(!legacy_no.supports_hevc_decode());
    assert!(!caps_have_hardware_hevc(&legacy_no.encode_capabilities()));

    // 软件 HEVC/AV1 编码档不得通过 caps_have_hardware_hevc 或 is_codec_selectable
    let sw_hevc_only = vec![
        CodecCapability {
            codec: Codec::Hevc,
            hardware: false,
            max_width: 1920,
            max_height: 1080,
            max_pixel_rate: 62_000_000,
            screen_content_tools: false,
            chroma: ChromaSubsampling::Yuv420,
            latency_tier: LatencyTier::Normal,
        },
        CodecCapability {
            codec: Codec::Av1,
            hardware: false,
            max_width: 1920,
            max_height: 1080,
            max_pixel_rate: 62_000_000,
            screen_content_tools: false,
            chroma: ChromaSubsampling::Yuv420,
            latency_tier: LatencyTier::Normal,
        },
        CodecCapability {
            codec: Codec::H264,
            hardware: false,
            max_width: 1920,
            max_height: 1080,
            max_pixel_rate: 62_000_000,
            screen_content_tools: false,
            chroma: ChromaSubsampling::Yuv420,
            latency_tier: LatencyTier::Normal,
        },
    ];
    assert!(!caps_have_hardware_hevc(&sw_hevc_only));
    let mut neg = HostCodecNegotiator::new(sw_hevc_only);
    let _ = neg.on_client_media_caps(
        macos_m3_client_decode_caps(),
        None,
        CodecSelectionPref::Auto,
        true,
        StreamTarget {
            width: 1920,
            height: 1080,
            fps: 60,
        },
        NetworkHint::default(),
    );
    assert!(!neg.is_codec_selectable(Codec::Hevc, ResolutionTier::Fhd1080));
    assert!(!neg.is_codec_selectable(Codec::Av1, ResolutionTier::Fhd1080));
    assert!(neg.is_codec_selectable(Codec::H264, ResolutionTier::Fhd1080));
}

#[test]
fn hardware_caps_store_revision_and_negotiator_live_update() {
    let dir = std::env::temp_dir().join(format!(
        "rc-hw-caps-rev-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let cache_path = dir.join("caps.json");
    let key = HardwareCapsCacheKey::current_default();

    // 1) 磁盘无缓存时修订号从 0 起步；后台探测完成后单调递增至 1
    let store = HardwareCapsStore::new_from_disk(cache_path.clone(), key.clone());
    assert_eq!(store.revision(), 0);
    assert!(store.trigger_background_probe(|| {
        (
            win_host_caps(),
            macos_m3_client_decode_caps(),
            RefinementCapability {
                supported: true,
                true_rgb_capture: true,
                formats: vec!["qoi".into()],
            },
        )
    }));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while store.revision() == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(store.revision(), 1);
    assert!(store.cached_snapshot().is_some());

    // 2) 新进程从已有磁盘缓存加载时修订号初始为 1
    let deadline_disk = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while store.is_probe_in_flight() && std::time::Instant::now() < deadline_disk {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let reloaded = HardwareCapsStore::new_from_disk(cache_path, key);
    assert_eq!(reloaded.revision(), 1);

    // 2.5) 重复写入相同能力表时修订号不得无意义自增（防空转风暴）
    assert!(reloaded.trigger_background_probe(|| {
        (
            win_host_caps(),
            macos_m3_client_decode_caps(),
            RefinementCapability {
                supported: true,
                true_rgb_capture: true,
                formats: vec!["qoi".into()],
            },
        )
    }));
    let deadline_same = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while reloaded.is_probe_in_flight() && std::time::Instant::now() < deadline_same {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(
        reloaded.revision(),
        1,
        "identical probe output must not bump revision"
    );

    // 3) HostCodecNegotiator::update_host_encode_caps 幂等且保留既有熔断器与手动偏好
    let h264_only = rc_pipeline::default_codec_capabilities(false);
    let mut neg = HostCodecNegotiator::new(h264_only.clone());
    assert!(!neg.update_host_encode_caps(h264_only));
    let target = StreamTarget {
        width: 2560,
        height: 1440,
        fps: 120,
    };
    let net = NetworkHint {
        is_lan: true,
        is_relay: false,
        estimated_bitrate_bps: 30_000_000,
        ..NetworkHint::default()
    };
    let p_before = neg.on_client_media_caps(
        macos_m3_client_decode_caps(),
        None,
        CodecSelectionPref::Auto,
        true,
        target,
        net,
    );
    assert_eq!(p_before.codec, Codec::H264);
    assert!(neg.has_client_media_caps());
    assert!(!neg.is_manual_pref());

    // 探测补回 HEVC 硬件编码能力后，recompute_plan 自动升级至 HEVC
    assert!(neg.update_host_encode_caps(rc_pipeline::default_codec_capabilities(true)));
    assert!(!neg.update_host_encode_caps(rc_pipeline::default_codec_capabilities(true)));
    let p_after = neg.recompute_plan(target, net);
    assert_eq!(p_after.codec, Codec::Hevc);

    // 熔断 HEVC 后再次更新能力表，不得清除熔断状态
    let _ = neg.on_encode_failure(Codec::Hevc, "hevc failed", Codec::H264, target, net);
    assert!(neg.update_host_encode_caps(win_host_caps()));
    assert!(!neg.is_codec_selectable(Codec::Hevc, target.resolution_tier()));

    let _ = std::fs::remove_dir_all(&dir);
}
