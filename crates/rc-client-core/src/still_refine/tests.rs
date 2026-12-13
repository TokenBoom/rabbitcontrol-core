use super::codec::{QOI_END_MARKER, QOI_MAGIC};
use super::*;
use crate::codec_selector::CodecSelectionPref;
use crate::display_ctrl::{base64_encode, DisplayControlMsg};
use rc_pipeline::RefinementCapability;
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_types::{CpuFrame, PixelFormat, Rect};

fn make_solid_pixels(w: u32, h: u32, p: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity((w * h * 4) as usize);
    for _ in 0..(w * h) {
        out.extend_from_slice(&p);
    }
    out
}

fn make_gradient_pixels(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            out.push(((x * 7 + y * 3) & 0xFF) as u8);
            out.push(((x * 3 + y * 11) & 0xFF) as u8);
            out.push(((x ^ y) & 0xFF) as u8);
            out.push(if (x + y) % 13 == 0 { 180 } else { 255 });
        }
    }
    out
}

fn make_text_edge_pixels(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            // 模拟深色 IDE 背景 + 锐利亮色字体笔画 + 亚像素抗锯齿边缘
            let is_glyph = (x % 9 == 2 && y % 14 >= 2 && y % 14 <= 11)
                || (y % 14 == 6 && x % 9 >= 2 && x % 9 <= 6);
            let is_aa = !is_glyph && ((x + 1) % 9 == 2 && y % 14 >= 2 && y % 14 <= 11);
            let px = if is_glyph {
                [0xF2, 0xEC, 0xE8, 0xFF]
            } else if is_aa {
                [0x6A, 0x74, 0x82, 0xFF]
            } else {
                [0x24, 0x1E, 0x1B, 0xFF]
            };
            out.extend_from_slice(&px);
        }
    }
    out
}

/// 单测 1a：QOI BGRA/RGBA 100% 无损像素往返（纯色、渐变、文字边缘、奇偶尺寸）。
#[test]
fn qoi_lossless_roundtrip_bgra_and_rgba_various_patterns_and_dims() {
    let cases: Vec<(&str, u32, u32, Vec<u8>)> = vec![
        ("solid_1x1", 1, 1, make_solid_pixels(1, 1, [0, 0, 0, 255])),
        (
            "solid_128x128",
            128,
            128,
            make_solid_pixels(128, 128, [30, 40, 50, 255]),
        ),
        (
            "solid_transparent_black",
            17,
            19,
            make_solid_pixels(17, 19, [0, 0, 0, 0]),
        ),
        ("gradient_odd_63x37", 63, 37, make_gradient_pixels(63, 37)),
        (
            "gradient_even_128x128",
            128,
            128,
            make_gradient_pixels(128, 128),
        ),
        (
            "text_edges_128x128",
            128,
            128,
            make_text_edge_pixels(128, 128),
        ),
        (
            "text_edges_odd_105x87",
            105,
            87,
            make_text_edge_pixels(105, 87),
        ),
    ];

    for (label, w, h, raw) in cases {
        let enc_bgra = encode_qoi_bgra(&raw, w, h).expect(label);
        let dec_bgra = decode_qoi_bgra(&enc_bgra).expect(label);
        assert_eq!(dec_bgra.width, w, "{label}");
        assert_eq!(dec_bgra.height, h, "{label}");
        assert_eq!(dec_bgra.format, PixelFormat::Bgra8, "{label}");
        assert_eq!(dec_bgra.pixels, raw, "{label} BGRA lossless mismatch");

        let enc_rgba = encode_qoi_rgba(&raw, w, h).expect(label);
        let dec_rgba = decode_qoi_rgba(&enc_rgba).expect(label);
        assert_eq!(dec_rgba.format, PixelFormat::Rgba8, "{label}");
        assert_eq!(dec_rgba.pixels, raw, "{label} RGBA lossless mismatch");

        // 跨格式解码验证：BGRA 编码再解回 RGBA 应恰好交换 R 与 B 通道。
        let cross = decode_qoi_rgba(&enc_bgra).expect(label);
        for (src, dst) in raw
            .as_chunks::<4>()
            .0
            .iter()
            .zip(cross.pixels.as_chunks::<4>().0)
        {
            assert_eq!(
                [dst[0], dst[1], dst[2], dst[3]],
                [src[2], src[1], src[0], src[3]]
            );
        }
    }

    // 文字边缘 128×128 Tile 应具备明显压缩率（远低于原始 64 KiB 与 24 KiB 上限）。
    let text_tile = make_text_edge_pixels(128, 128);
    let compressed = encode_qoi_bgra(&text_tile, 128, 128).expect("encode text tile");
    assert!(
        compressed.len() < MAX_STILL_TILE_PAYLOAD_BYTES,
        "128x128 text tile should compress well under 24 KiB, got {} bytes",
        compressed.len()
    );
}

/// 单测 1b：QOI 解码器对恶意超大宽高 OOM、截断、错误魔数、非法 RUN 溢出 100% 返回 Err 零 panic。
#[test]
fn qoi_decoder_rejects_malicious_truncated_and_oom_headers_without_panic() {
    // 1) 超大宽高（u32::MAX × u32::MAX）防乘法溢出与 OOM
    let mut oom_u32_max = Vec::new();
    oom_u32_max.extend_from_slice(&QOI_MAGIC);
    oom_u32_max.extend_from_slice(&u32::MAX.to_be_bytes());
    oom_u32_max.extend_from_slice(&u32::MAX.to_be_bytes());
    oom_u32_max.extend_from_slice(&[4, 0]);
    oom_u32_max.extend_from_slice(&QOI_END_MARKER);
    assert_eq!(
        decode_qoi_bgra(&oom_u32_max),
        Err(StillRefineError::DimensionsTooLarge)
    );

    // 2) 超过 MAX_QOI_DIM 的尺寸拒绝
    let mut oom_large = Vec::new();
    oom_large.extend_from_slice(&QOI_MAGIC);
    oom_large.extend_from_slice(&(MAX_QOI_DIM + 1).to_be_bytes());
    oom_large.extend_from_slice(&64u32.to_be_bytes());
    oom_large.extend_from_slice(&[4, 0]);
    oom_large.extend_from_slice(&QOI_END_MARKER);
    assert_eq!(
        decode_qoi_bgra(&oom_large),
        Err(StillRefineError::DimensionsTooLarge)
    );

    // 3) 单边合法但总像素超过 MAX_QOI_PIXELS（2048×2048 = 4M > 1M）拒绝
    let mut oom_pixels = Vec::new();
    oom_pixels.extend_from_slice(&QOI_MAGIC);
    oom_pixels.extend_from_slice(&2048u32.to_be_bytes());
    oom_pixels.extend_from_slice(&2048u32.to_be_bytes());
    oom_pixels.extend_from_slice(&[4, 0]);
    oom_pixels.extend_from_slice(&QOI_END_MARKER);
    assert_eq!(
        decode_qoi_bgra(&oom_pixels),
        Err(StillRefineError::DimensionsTooLarge)
    );

    // 4) 0 宽/0 高、非法魔数、非法通道数、非法色彩空间、缺失结束标记
    let mut zero_dim = oom_u32_max.clone();
    zero_dim[4..8].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        decode_qoi_bgra(&zero_dim),
        Err(StillRefineError::InvalidDimensions)
    );

    let mut bad_magic = oom_u32_max.clone();
    bad_magic[0..4].copy_from_slice(b"nope");
    assert_eq!(
        decode_qoi_bgra(&bad_magic),
        Err(StillRefineError::InvalidMagic)
    );

    let valid = encode_qoi_bgra(&make_gradient_pixels(16, 16), 16, 16).unwrap();
    // 截断所有前缀长度：全部必须返回 Err 绝不 panic
    for cut in 0..valid.len() {
        assert!(
            decode_qoi_bgra(&valid[..cut]).is_err(),
            "truncated length {cut} must fail"
        );
    }

    // RUN 越界溢出：声明 2×2=4 像素但写入 run=62
    let mut run_overflow = Vec::new();
    run_overflow.extend_from_slice(&QOI_MAGIC);
    run_overflow.extend_from_slice(&2u32.to_be_bytes());
    run_overflow.extend_from_slice(&2u32.to_be_bytes());
    run_overflow.extend_from_slice(&[4, 0]);
    run_overflow.push(0xC0 | 61);
    run_overflow.extend_from_slice(&QOI_END_MARKER);
    assert_eq!(
        decode_qoi_bgra(&run_overflow),
        Err(StillRefineError::CorruptStream)
    );

    // 多余尾字节拒绝
    let mut trailing = valid.clone();
    let insert_at = trailing.len() - QOI_END_MARKER.len();
    trailing.insert(insert_at, 0x00);
    assert_eq!(
        decode_qoi_bgra(&trailing),
        Err(StillRefineError::CorruptStream)
    );

    // 预算超限时 encode_tile_with_subdivision 自动切分为子块并全部 <= 预算
    let mut noisy = Vec::with_capacity(128 * 128 * 4);
    let mut state: u32 = 0x1234_5678;
    for _ in 0..(128 * 128) {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        noisy.extend_from_slice(&state.to_le_bytes());
    }
    let frame = CpuFrame {
        width: 128,
        height: 128,
        format: PixelFormat::Bgra8,
        stride: 128 * 4,
        data: noisy,
    };
    let subtiles = encode_tile_with_subdivision(&frame, Rect::new(0, 0, 128, 128), 1, 7, 24 * 1024)
        .expect("subdivide noisy tile");
    assert!(
        subtiles.len() > 1,
        "high-entropy 128x128 tile should subdivide under 24 KiB cap"
    );
    for st in &subtiles {
        assert!(st.encoded_bytes.len() <= 24 * 1024);
        let dec = decode_qoi_bgra(&st.encoded_bytes).expect("decode subtile");
        assert_eq!((dec.width, dec.height), (st.rect.width, st.rect.height));
    }
}

/// 单测 2：`StillTileGrid` 局部脏区失效（模拟终端 500ms 闪烁光标只失效 1 个 Tile，
/// 周围 95% 静止代码区 Tile 稳定保持无损态且不被打断；并验证光标优先排序与流重置）。
#[test]
fn still_tile_grid_blinking_cursor_only_invalidates_intersecting_tile() {
    let cfg = StillRefineConfig::default();
    let mut grid = StillTileGrid::new(1, 1920, 1080);
    assert_eq!(grid.grid_dims(), (15, 9));
    assert_eq!(grid.tile_count(), 135);
    // 边缘 Tile 精确对齐到 1920×1080（最后一行高度 = 1080 - 8*128 = 56）。
    assert_eq!(
        grid.tile_at(14, 8).unwrap().rect,
        Rect::new(14 * 128, 8 * 128, 128, 56)
    );

    // t = 0ms：全屏首帧到达 -> 全部 135 个 Tile 标脏。
    grid.on_dynamic_frame(0, 1, &[]);
    assert_eq!(grid.dirty_tile_count(), 135);
    assert!(grid.collect_ready_tiles(450, None, &cfg).is_empty());

    // t = 500ms：全部 135 个 Tile 满足静止阈值，按距光标 (200, 200) 最近优先排序。
    let ready = grid.collect_ready_tiles(500, Some((200, 200)), &cfg);
    assert_eq!(ready.len(), 135);
    assert_eq!(
        (ready[0].col, ready[0].row),
        (1, 1),
        "tile containing cursor (200,200) must be prioritized first"
    );
    for t in &ready {
        assert!(grid.mark_tile_refined(t.col, t.row, t.stream_epoch, t.base_frame_seq));
    }
    assert_eq!(grid.refined_tile_count(), 135);
    assert_eq!(grid.dirty_tile_count(), 0);

    // 模拟终端 600ms 周期闪烁光标：仅落在 Tile (1, 1) 内部 (140, 140, 8, 18)。
    let cursor_rect = Rect::new(140, 140, 8, 18);
    for blink in 1..=5u64 {
        let blink_ms = blink * 600;
        let seq = 1 + blink;
        grid.on_dynamic_frame(blink_ms, seq, &[cursor_rect]);

        // 仅 Tile (1, 1) 被标脏，其余 134/135 (>99%) 静止代码区 Tile 保持已增强态！
        assert_eq!(grid.dirty_tile_count(), 1);
        assert_eq!(grid.refined_tile_count(), 134);
        assert!(grid.tile_at(1, 1).unwrap().dirty);
        assert!(!grid.tile_at(0, 0).unwrap().dirty);
        assert_eq!(grid.tile_at(0, 0).unwrap().refined_base_seq, Some(1));

        // 500ms 后仅收集到这 1 个光标 Tile。
        assert!(grid
            .collect_ready_tiles(blink_ms + 499, Some((144, 149)), &cfg)
            .is_empty());
        let ready_after = grid.collect_ready_tiles(blink_ms + 500, Some((144, 149)), &cfg);
        assert_eq!(ready_after.len(), 1);
        assert_eq!((ready_after[0].col, ready_after[0].row), (1, 1));
        assert_eq!(ready_after[0].base_frame_seq, seq);
        assert!(grid.mark_tile_refined(1, 1, 1, seq));
        assert_eq!(grid.refined_tile_count(), 135);
    }

    // 切分辨率/切屏触发流重置：递增 stream_epoch 并重建网格。
    grid.on_stream_reset(2, 1512, 982);
    assert_eq!(grid.stream_epoch(), 2);
    assert_eq!(grid.grid_dims(), (12, 8));
    assert_eq!(
        grid.tile_at(11, 7).unwrap().rect,
        Rect::new(11 * 128, 7 * 128, 104, 86)
    );
    assert_eq!(grid.refined_tile_count(), 0);
}

/// 单测 3：`StillRefinePacer` 令牌桶限速、弱网/极速模式暂停、输入事件毫秒级抢占清空。
#[test]
fn still_refine_pacer_enforces_rate_weak_net_gating_and_input_preemption() {
    let cfg = StillRefineConfig::default();
    let mut pacer = StillRefinePacer::new(cfg.clone());
    // 8 Mbps -> 1 MB/s，15% 默认份额 = 150_000 B/s（即 100ms 产生 15_000 B 令牌）。
    pacer.update_network(8_000_000, 0.0);
    assert_eq!(pacer.effective_rate_bytes_per_sec(), 150_000);
    // 高带宽（100 Mbps）仍受 384 KiB/s 硬上限约束，消除 16 Mbps Stream-A 尖峰。
    pacer.update_network(100_000_000, 0.0);
    assert_eq!(
        pacer.effective_rate_bytes_per_sec(),
        HARD_MAX_PACING_BYTES_PER_SEC
    );
    pacer.update_network(8_000_000, 0.0);

    let make_tile = |size: usize| EncodedStillTile {
        stream_epoch: 1,
        base_frame_seq: 10,
        rect: Rect::new(0, 0, 128, 128),
        format: PixelFormat::Bgra8,
        encoded_bytes: vec![0x55; size],
    };

    // 超过 24 KiB 硬上限的单 Tile 必须被拒绝入队。
    assert!(!pacer.enqueue(make_tile(MAX_STILL_TILE_PAYLOAD_BYTES + 1)));

    // 入队 3 片 10_000 B Tile。
    for _ in 0..3 {
        assert!(pacer.enqueue(make_tile(10_000)));
    }
    assert_eq!(pacer.pending_len(), 3);

    // t=1000ms 锚定初始时钟，令牌为 0，不能突发发射。
    assert!(pacer.poll_send(1000).is_none());
    // t=1040ms 仅积累 6_000 B < 10_000 B，继续等待。
    assert!(pacer.poll_send(1040).is_none());
    // t=1067ms 累计 10_050 B，恰好放出第 1 片，剩余 50 B 不放出第 2 片。
    assert!(pacer.poll_send(1067).is_some());
    assert!(pacer.poll_send(1067).is_none());
    assert_eq!(pacer.pending_len(), 2);

    // 收到用户输入事件：毫秒级立即清空待发队列、递增 cancel_generation 并清零令牌。
    let prev_gen = pacer.cancel_generation();
    pacer.on_input_event();
    assert_eq!(pacer.pending_len(), 0);
    assert_eq!(pacer.cancel_generation(), prev_gen + 1);
    assert_eq!(pacer.available_tokens(), 0);

    // 弱网门控 1：丢包 >= 1% 自动暂停。
    pacer.update_network(10_000_000, 0.01);
    assert_eq!(
        pacer.pause_reason(),
        Some(StillRefinePauseReason::HighPacketLoss)
    );
    assert!(!pacer.enqueue(make_tile(4_000)));

    // 弱网门控 2：带宽 < 2 Mbps 自动暂停。
    pacer.update_network(1_999_999, 0.0);
    assert_eq!(
        pacer.pause_reason(),
        Some(StillRefinePauseReason::LowBandwidth)
    );
    assert!(!pacer.enqueue(make_tile(4_000)));

    // 模式门控 3：「极速低延迟」模式自动暂停。
    pacer.update_network(20_000_000, 0.0);
    pacer.set_codec_pref(CodecSelectionPref::UltraLowLatency);
    assert_eq!(
        pacer.pause_reason(),
        Some(StillRefinePauseReason::UltraLowLatencyMode)
    );
    assert!(!pacer.enqueue(make_tile(4_000)));

    // 恢复自动模式后重新放行。
    pacer.set_codec_pref(CodecSelectionPref::Auto);
    assert!(pacer.can_send());
    assert!(pacer.enqueue(make_tile(4_000)));
}

/// 单测 4：`StillRefineReceiver` 拦截过期 `stream_epoch` 与已被新动态帧覆盖的迟到补丁。
#[test]
fn still_refine_receiver_blocks_stale_epoch_and_superseded_dynamic_frames() {
    let mut receiver = StillRefineReceiver::new(2, 1920, 1080);
    let mut renderer = FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer");

    let pixels = make_text_edge_pixels(128, 128);
    let qoi = encode_qoi_bgra(&pixels, 128, 128).expect("qoi encode");
    let b64 = base64_encode(&qoi);

    // 1) 过期 stream_epoch=1 被严格拦截并计入 drop_stale_count。
    let stale_epoch_msg = DisplayControlMsg::StillTileRefine {
        stream_epoch: 1,
        base_frame_seq: 10,
        x: 0,
        y: 0,
        width: 128,
        height: 128,
        format: "bgra8".to_string(),
        codec: "qoi".to_string(),
        data_base64: b64.clone(),
    };
    assert_eq!(
        receiver.decode_and_apply_msg(&stale_epoch_msg, Some(&mut renderer)),
        Err(StillPatchRejectReason::EpochMismatch)
    );
    assert_eq!(renderer.still_tiles_applied().len(), 0);
    assert_eq!(receiver.metrics().drop_stale_count, 1);

    // 2) 动态帧 10 到达，随后合法补丁 (epoch=2, base_frame_seq=10) 顺利应用。
    receiver.on_dynamic_frame(10, &[Rect::new(0, 0, 128, 128)]);
    let valid_msg = DisplayControlMsg::StillTileRefine {
        stream_epoch: 2,
        base_frame_seq: 10,
        x: 0,
        y: 0,
        width: 128,
        height: 128,
        format: "bgra8".to_string(),
        codec: "qoi".to_string(),
        data_base64: b64.clone(),
    };
    let applied = receiver
        .decode_and_apply_msg(&valid_msg, Some(&mut renderer))
        .expect("valid tile should apply");
    assert_eq!(applied.pixels, pixels);
    assert_eq!(renderer.still_tiles_applied().len(), 1);
    assert_eq!(receiver.metrics().applied_count, 1);
    assert_eq!(receiver.metrics().avg_tile_bytes, qoi.len() as u64);

    // 3) 动态帧 11 仅更新 Tile (0,0)：迟到的 base_frame_seq=10 补丁针对 (0,0) 被拦截，
    //    而未相交的 Tile (256, 256) 在 base_frame_seq=10 仍可正常应用！
    receiver.on_dynamic_frame(11, &[Rect::new(10, 10, 20, 20)]);
    assert_eq!(
        receiver.decode_and_apply_msg(&valid_msg, Some(&mut renderer)),
        Err(StillPatchRejectReason::SupersededByDynamicFrame)
    );
    assert_eq!(receiver.metrics().drop_stale_count, 2);

    let untouched_tile_msg = DisplayControlMsg::StillTileRefine {
        stream_epoch: 2,
        base_frame_seq: 10,
        x: 256,
        y: 256,
        width: 128,
        height: 128,
        format: "bgra8".to_string(),
        codec: "qoi".to_string(),
        data_base64: b64,
    };
    receiver
        .decode_and_apply_msg(&untouched_tile_msg, Some(&mut renderer))
        .expect("untouched static tile should still apply");
    assert_eq!(receiver.metrics().applied_count, 2);
    assert_eq!(renderer.still_tiles_applied().len(), 2);
}

/// 端到端控制器测试：`HostStillRefineController` 双端能力协商、运行期开关、静止补帧与输入抢占。
#[test]
fn host_still_refine_controller_end_to_end_lifecycle() {
    let mut ctrl = HostStillRefineController::new(1, 256, 128, true);
    // 协商前对端未声明支持，不得发送。
    assert!(!ctrl.is_active());

    // 对端上报支持静帧细化且为自动模式 -> 激活。
    ctrl.on_client_media_caps(
        Some(&RefinementCapability {
            supported: true,
            true_rgb_capture: true,
            formats: vec!["qoi".to_string()],
        }),
        CodecSelectionPref::Auto,
    );
    ctrl.update_network(14_000_000, 0.0);
    assert!(ctrl.is_active());

    let frame = CpuFrame {
        width: 256,
        height: 128,
        format: PixelFormat::Bgra8,
        stride: 256 * 4,
        data: make_text_edge_pixels(256, 128),
    };
    ctrl.on_dynamic_frame(0, 5, &[]);
    assert_eq!(
        ctrl.collect_and_enqueue_from_frame(250, Some((10, 10)), &frame),
        0
    );
    let enqueued = ctrl.collect_and_enqueue_from_frame(500, Some((10, 10)), &frame);
    assert_eq!(enqueued, 2);

    // 先锚定时间再推进 100ms，按限速放出消息并被 Receiver 无损应用。
    assert!(ctrl.poll_next_display_ctrl_msg(500).is_none());
    let msg = ctrl
        .poll_next_display_ctrl_msg(600)
        .expect("should emit first paced StillTileRefine");
    let mut receiver = StillRefineReceiver::new(1, 256, 128);
    receiver.on_dynamic_frame(5, &[]);
    receiver
        .decode_and_apply_msg(&msg, None)
        .expect("receiver should accept host tile");
    assert_eq!(receiver.metrics().applied_count, 1);

    // 关闭运行期开关后立即清空剩余队列并停发。
    ctrl.on_still_refine_config(false);
    assert!(!ctrl.is_active());
    assert_eq!(ctrl.pacer().pending_len(), 0);
    assert!(ctrl.poll_next_display_ctrl_msg(800).is_none());
}

/// 对抗评审 High #3 回归 1：入队后仅发出部分 Tile 即被输入事件抢占，未发出的 Tile 绝不提前标为 refined，
/// 恢复静止后必须能够自动补全全部剩余未发 Tile（不留永久模糊区域）。
#[test]
fn host_still_refine_preemption_retains_unsent_tiles_dirty_for_next_still_window() {
    let mut ctrl = HostStillRefineController::new(1, 512, 128, true);
    ctrl.on_client_media_caps(
        Some(&RefinementCapability {
            supported: true,
            true_rgb_capture: true,
            formats: vec!["qoi".to_string()],
        }),
        CodecSelectionPref::Auto,
    );
    ctrl.update_network(14_000_000, 0.0);

    let frame = CpuFrame {
        width: 512,
        height: 128,
        format: PixelFormat::Bgra8,
        stride: 512 * 4,
        data: make_text_edge_pixels(512, 128),
    };
    // 4 个 128×128 Tile 全部标脏。
    ctrl.on_dynamic_frame(0, 1, &[]);
    let enqueued = ctrl.collect_and_enqueue_from_frame(500, Some((10, 10)), &frame);
    assert_eq!(enqueued, 4);
    // 入队但尚未实际出队发送前，grid 中 4 个 Tile 必须仍保持 dirty（不提前标 refined）。
    assert_eq!(ctrl.grid().refined_tile_count(), 0);
    assert_eq!(ctrl.grid().dirty_tile_count(), 4);

    // 仅发出第 1 片后立刻发生用户输入抢占！
    assert!(ctrl.poll_next_display_ctrl_msg(500).is_none());
    let first_msg = ctrl
        .poll_next_display_ctrl_msg(600)
        .expect("should emit tile 0");
    assert!(matches!(
        first_msg,
        DisplayControlMsg::StillTileRefine { x: 0, y: 0, .. }
    ));
    assert_eq!(ctrl.grid().refined_tile_count(), 1);
    assert_eq!(ctrl.grid().dirty_tile_count(), 3);

    ctrl.on_input_event();
    assert_eq!(ctrl.pacer().pending_len(), 0);
    // 未发出的 3 片必须仍处于 dirty，而不是永久丢失。
    assert_eq!(ctrl.grid().refined_tile_count(), 1);
    assert_eq!(ctrl.grid().dirty_tile_count(), 3);

    // 再次静止收集时自动补齐剩余 3 片。
    let reenqueued = ctrl.collect_and_enqueue_from_frame(1100, Some((10, 10)), &frame);
    assert_eq!(reenqueued, 3);
    let mut sent = 0usize;
    let mut t = 1100u64;
    assert!(ctrl.poll_next_display_ctrl_msg(t).is_none());
    while ctrl.pacer().pending_len() > 0 {
        t += 100;
        while ctrl.poll_next_display_ctrl_msg(t).is_some() {
            sent += 1;
        }
    }
    assert_eq!(sent, 3);
    assert_eq!(ctrl.grid().refined_tile_count(), 4);
    assert_eq!(ctrl.grid().dirty_tile_count(), 0);
}

/// 对抗评审 High #3 回归 2：4K（3840×2160 = 510 Tile > MAX_PENDING_STILL_TILES=256）场景下，
/// 队满时必须拒绝尾部低优先级 Tile 并早停编码，严格保留队首光标/屏幕中心最高优先级 Tile，
/// 并在首轮发完后于下一轮补全剩余 Tile。
#[test]
fn host_still_refine_4k_queue_cap_preserves_cursor_priority_and_finishes_second_pass() {
    let mut ctrl = HostStillRefineController::new(1, 3840, 2160, true);
    ctrl.on_client_media_caps(
        Some(&RefinementCapability {
            supported: true,
            true_rgb_capture: true,
            formats: vec!["qoi".to_string()],
        }),
        CodecSelectionPref::Auto,
    );
    ctrl.update_network(100_000_000, 0.0);

    let frame = CpuFrame {
        width: 3840,
        height: 2160,
        format: PixelFormat::Bgra8,
        stride: 3840 * 4,
        // 纯色 4K 帧（每个 128×128 Tile 仅 ~290 字节，1:1 入队）用于确定性验证 510 > 256 队列语义。
        data: make_solid_pixels(3840, 2160, [0x20, 0x24, 0x28, 0xFF]),
    };
    assert_eq!(ctrl.grid().tile_count(), 30 * 17);
    ctrl.on_dynamic_frame(0, 1, &[]);

    // 光标位于 (1920, 1080) -> Tile (15, 8) 必须排在队首首位！
    let cursor = (1920 + 64, 1080 + 64);
    let first_batch = ctrl.collect_and_enqueue_from_frame(500, Some(cursor), &frame);
    assert_eq!(first_batch, MAX_PENDING_STILL_TILES);
    assert_eq!(ctrl.pacer().pending_len(), MAX_PENDING_STILL_TILES);

    // 验证队首真正出队的是光标所在的 Tile (15, 8) 而非被 pop_front 顶掉！
    assert!(ctrl.poll_next_display_ctrl_msg(500).is_none());
    let head = ctrl
        .poll_next_display_ctrl_msg(600)
        .expect("first tile must be cursor tile");
    assert!(
        matches!(
            head,
            DisplayControlMsg::StillTileRefine { x, y, .. }
            if x == 15 * 128 && y == 8 * 128
        ),
        "队首光标高优 Tile 不得被队满淘汰，实际出队: {head:?}"
    );

    // 排空首轮全部 256 片。
    let mut total_sent = 1usize;
    let mut t = 600u64;
    while ctrl.pacer().pending_len() > 0 {
        t += 100;
        while ctrl.poll_next_display_ctrl_msg(t).is_some() {
            total_sent += 1;
        }
    }
    assert_eq!(total_sent, MAX_PENDING_STILL_TILES);
    assert_eq!(ctrl.grid().refined_tile_count(), MAX_PENDING_STILL_TILES);

    // 第二轮自动补全剩余 510 - 256 = 254 片。
    let second_batch = ctrl.collect_and_enqueue_from_frame(t, Some(cursor), &frame);
    assert_eq!(second_batch, 510 - MAX_PENDING_STILL_TILES);
    while ctrl.pacer().pending_len() > 0 {
        t += 100;
        while ctrl.poll_next_display_ctrl_msg(t).is_some() {
            total_sent += 1;
        }
    }
    assert_eq!(total_sent, 510);
    assert_eq!(ctrl.grid().refined_tile_count(), 510);
    assert_eq!(ctrl.grid().dirty_tile_count(), 0);
}

/// 对抗评审 Low #6 & #7：验证 QOI 解码 `QOI_OP_RUN` 刷新 index 与官方 `qoi.h` 对齐，
/// 以及 `decode_msg_without_commit` 对畸形头尺寸不匹配的零放大前置拒绝。
#[test]
fn qoi_run_updates_index_like_reference_and_receiver_rejects_header_mismatch_zero_alloc() {
    // 构造 3×1 图像：像素 0 = (0,0,0,255) 用 QOI_OP_RUN(1) 编码，
    // 像素 1 = (1,2,3,255) 用 QOI_OP_RGB 编码，
    // 像素 2 = QOI_OP_INDEX(53)（(0*3+0*5+0*7+255*11) % 64 = 2805 % 64 = 53）引用像素 0。
    let mut stream = Vec::new();
    stream.extend_from_slice(&QOI_MAGIC);
    stream.extend_from_slice(&3u32.to_be_bytes());
    stream.extend_from_slice(&1u32.to_be_bytes());
    stream.extend_from_slice(&[4, 0]);
    stream.push(0xC0); // QOI_OP_RUN len=1 -> (0,0,0,255), 同步写入 index[53]
    stream.extend_from_slice(&[0xFE, 1, 2, 3]); // QOI_OP_RGB -> (1,2,3,255)
    stream.push(53); // QOI_OP_INDEX(53) -> 必须命中 (0,0,0,255) 而非全零 (0,0,0,0)
    stream.extend_from_slice(&QOI_END_MARKER);

    let dec = decode_qoi_rgba(&stream).expect("decode reference RUN+INDEX stream");
    assert_eq!(dec.pixels, vec![0, 0, 0, 255, 1, 2, 3, 255, 0, 0, 0, 255]);

    // 构造 30B 畸形 QOI（头声明 1024×1024）但消息头声明 1×1：必须在解码分配前即拒绝。
    let mut forged = Vec::new();
    forged.extend_from_slice(&QOI_MAGIC);
    forged.extend_from_slice(&1024u32.to_be_bytes());
    forged.extend_from_slice(&1024u32.to_be_bytes());
    forged.extend_from_slice(&[4, 0]);
    forged.extend_from_slice(&[0xC0 | 61; 8]);
    forged.extend_from_slice(&QOI_END_MARKER);

    let mut receiver = StillRefineReceiver::new(1, 1920, 1080);
    let msg = DisplayControlMsg::StillTileRefine {
        stream_epoch: 1,
        base_frame_seq: 0,
        x: 0,
        y: 0,
        width: 1,
        height: 1,
        format: "bgra8".to_string(),
        codec: "qoi".to_string(),
        data_base64: base64_encode(&forged),
    };
    assert_eq!(
        receiver.decode_msg_without_commit(&msg),
        Err(StillPatchRejectReason::DecodeFailed)
    );
    assert_eq!(receiver.metrics().drop_stale_count, 1);
}

#[test]
fn host_still_refine_should_collect_snapshot_zero_overhead_and_input_dwell_gate() {
    let mut ctrl = HostStillRefineController::new(1, 256, 128, true);
    assert!(!ctrl.should_collect_snapshot(1000));

    ctrl.on_client_media_caps(
        Some(&RefinementCapability {
            supported: true,
            true_rgb_capture: true,
            formats: vec!["qoi".to_string()],
        }),
        CodecSelectionPref::Auto,
    );
    ctrl.update_network(14_000_000, 0.0);
    // 无脏区前不触发采集。
    assert!(!ctrl.should_collect_snapshot(1000));

    // 动态帧持续运动期：未满 500ms 静止窗口前必须返回 false。
    ctrl.on_dynamic_frame(100, 1, &[]);
    assert!(!ctrl.should_collect_snapshot(599));
    // 输入抢占在 400ms 重置静止计时：即使距动态帧已过 500ms（t=600），仍不得在输入冷却期内采集。
    ctrl.on_input_event_at(400);
    assert!(!ctrl.should_collect_snapshot(600));
    assert!(!ctrl.should_collect_snapshot(899));
    assert!(ctrl.should_collect_snapshot(900));

    // 尺寸不匹配帧安全返回 0，不污染网格。
    let bad_frame = CpuFrame {
        width: 128,
        height: 128,
        format: PixelFormat::Bgra8,
        stride: 128 * 4,
        data: make_text_edge_pixels(128, 128),
    };
    assert_eq!(
        ctrl.collect_and_enqueue_from_frame(900, None, &bad_frame),
        0
    );
    assert!(ctrl.should_collect_snapshot(900));

    // 正常采集入队后（pending_len > 0），出队期间不再重复触发快照采集。
    let frame = CpuFrame {
        width: 256,
        height: 128,
        format: PixelFormat::Bgra8,
        stride: 256 * 4,
        data: make_text_edge_pixels(256, 128),
    };
    assert_eq!(ctrl.collect_and_enqueue_from_frame(900, None, &frame), 2);
    assert!(!ctrl.should_collect_snapshot(900));

    // 排空后全部 Tile 已细化，稳态下持续返回 false（零开销）。
    assert!(ctrl.poll_next_display_ctrl_msg(900).is_none());
    let mut t = 1000u64;
    while ctrl.pacer().pending_len() > 0 {
        let _ = ctrl.poll_next_display_ctrl_msg(t);
        t += 100;
    }
    assert_eq!(ctrl.grid().refined_tile_count(), 2);
    assert!(!ctrl.should_collect_snapshot(t));

    // 关闭开关时直接返回 false。
    ctrl.on_dynamic_frame(t, 2, &[]);
    ctrl.on_still_refine_config(false);
    assert!(!ctrl.should_collect_snapshot(t + 1000));
}

#[test]
fn host_still_refine_incremental_slice_reuses_snapshot_and_invalidates_on_preemption() {
    use std::time::Duration;

    // 1024x512 = 8x4 = 32 tiles，单拍上限 6 tile，验证单次抓帧跨多批无损完成并释放缓存。
    let mut ctrl = HostStillRefineController::new(1, 1024, 512, true);
    ctrl.on_client_media_caps(
        Some(&RefinementCapability {
            supported: true,
            true_rgb_capture: true,
            formats: vec!["qoi".to_string()],
        }),
        CodecSelectionPref::Auto,
    );
    ctrl.update_network(100_000_000, 0.0);
    ctrl.on_dynamic_frame(0, 1, &[]);

    let frame = CpuFrame {
        width: 1024,
        height: 512,
        format: PixelFormat::Bgra8,
        stride: 1024 * 4,
        data: make_solid_pixels(1024, 512, [0x11, 0x22, 0x33, 0xFF]),
    };

    let mut fetch_calls = 0usize;
    let first = ctrl
        .enqueue_next_slice_with(500, None, 6, Duration::from_secs(1), || {
            fetch_calls += 1;
            Some(frame.clone())
        })
        .expect("must enqueue first 6-tile slice");
    assert_eq!(first, 6);
    assert_eq!(fetch_calls, 1);
    assert_eq!(ctrl.pacer().pending_len(), 6);
    assert!(
        ctrl.has_cached_snapshot(),
        "partial slice must retain cached snapshot for remaining tiles"
    );

    // pending_len > 0 时再次调度必须跳过抓帧/编码，等待令牌桶排空。
    assert_eq!(
        ctrl.enqueue_next_slice_with(500, None, 6, Duration::from_secs(1), || {
            fetch_calls += 1;
            Some(frame.clone())
        }),
        None
    );

    // 排空后全部 32 个 tile 分批编码完成且仅抓帧 1 次，完成后立即释放 cached_snapshot。
    let mut t = 600u64;
    let mut sent = 0usize;
    loop {
        while ctrl.poll_next_display_ctrl_msg(t).is_some() {
            sent += 1;
        }
        if ctrl.grid().dirty_tile_count() == 0 {
            break;
        }
        t += 100;
        let _ = ctrl.enqueue_next_slice_with(t, None, 6, Duration::from_secs(1), || {
            fetch_calls += 1;
            Some(frame.clone())
        });
    }
    assert_eq!(sent, 32);
    assert_eq!(
        fetch_calls, 1,
        "entire still window must capture snapshot once"
    );
    assert!(
        !ctrl.has_cached_snapshot(),
        "completed still pass must release cached snapshot RAM immediately"
    );

    // 抢占边界：部分编码持缓存期间触发 on_dynamic_frame / on_input_event / on_stream_reset / disable，缓存必须立刻清零。
    ctrl.on_dynamic_frame(t, 2, &[]);
    let _ = ctrl.enqueue_next_slice_with(t + 500, None, 6, Duration::from_secs(1), || {
        Some(frame.clone())
    });
    assert!(ctrl.has_cached_snapshot());
    ctrl.on_input_event_at(t + 510);
    assert!(!ctrl.has_cached_snapshot());

    let _ = ctrl.enqueue_next_slice_with(t + 1100, None, 6, Duration::from_secs(1), || {
        Some(frame.clone())
    });
    assert!(ctrl.has_cached_snapshot());
    ctrl.on_dynamic_frame(t + 1110, 3, &[]);
    assert!(!ctrl.has_cached_snapshot());

    let _ = ctrl.enqueue_next_slice_with(t + 1700, None, 6, Duration::from_secs(1), || {
        Some(frame.clone())
    });
    assert!(ctrl.has_cached_snapshot());
    ctrl.on_still_refine_config(false);
    assert!(!ctrl.has_cached_snapshot());

    ctrl.on_still_refine_config(true);
    let _ = ctrl.enqueue_next_slice_with(t + 2300, None, 6, Duration::from_secs(1), || {
        Some(frame.clone())
    });
    assert!(ctrl.has_cached_snapshot());
    ctrl.on_stream_reset(1024, 512);
    assert!(!ctrl.has_cached_snapshot());
}

#[test]
fn host_still_refine_global_motion_quiet_gate_blocks_high_fps_partial_dirty_while_allowing_cursor_blink(
) {
    use std::time::Duration;

    let mut ctrl = HostStillRefineController::new(1, 512, 512, true);
    ctrl.on_client_media_caps(
        Some(&RefinementCapability {
            supported: true,
            true_rgb_capture: true,
            formats: vec!["qoi".to_string()],
        }),
        CodecSelectionPref::OfficeClear,
    );
    ctrl.update_network(100_000_000, 0.0);
    ctrl.on_still_refine_config(true);
    let frame = CpuFrame {
        width: 512,
        height: 512,
        format: PixelFormat::Bgra8,
        stride: 512 * 4,
        data: make_solid_pixels(512, 512, [40, 80, 120, 255]),
    };

    // 1) 首帧全屏入站，随后模拟 120fps 局部动画（例如窗口化 TestUFO 仅刷中间条带 128..256）：
    //    持续 2 秒（240 帧，每帧间隔 8ms）期间，即使外围 Tile 早已超过 500ms 静止阈值，
    //    全局动态帧静默保护窗（250ms）必须确保零快照抓取，杜绝同步读回把 120fps 拖垮至 60fps。
    ctrl.on_dynamic_frame(0, 1, &[]);
    let ufo_strip = [Rect::new(0, 128, 512, 128)];
    let mut fetch_calls = 0usize;
    for i in 1..=240u64 {
        let t = i * 8;
        ctrl.on_dynamic_frame(t, i + 1, &ufo_strip);
        assert!(
            !ctrl.should_collect_snapshot(t),
            "120fps partial-motion frame at t={t}ms must not trigger still snapshot"
        );
        let res = ctrl.enqueue_next_slice_with(t, None, 6, Duration::from_millis(5), || {
            fetch_calls += 1;
            Some(frame.clone())
        });
        assert_eq!(res, None);
    }
    assert_eq!(
        fetch_calls, 0,
        "high-fps partial motion must incur zero snapshot_still_frame calls"
    );

    // 2) 动画停止后进入慢速终端光标闪烁场景（600ms 闪烁一次 16×32 局部脏区）：
    //    在距最近动态帧 >= 250ms 的间隙窗口内，周围已满 500ms 静止的静态 Tile 仍可平滑补帧。
    let blink_t = 2_400u64;
    ctrl.on_dynamic_frame(blink_t, 242, &[Rect::new(0, 0, 16, 32)]);
    assert!(!ctrl.should_collect_snapshot(blink_t + 249));
    assert!(ctrl.should_collect_snapshot(blink_t + 250));
    let enq = ctrl.enqueue_next_slice_with(blink_t + 250, None, 6, Duration::from_secs(1), || {
        fetch_calls += 1;
        Some(frame.clone())
    });
    assert!(enq.unwrap_or(0) > 0);
    assert_eq!(fetch_calls, 1);
}

#[test]
fn still_refine_pacer_enforces_tight_rate_and_single_tile_burst_cap() {
    let mut pacer = StillRefinePacer::new(StillRefineConfig::default());
    pacer.update_network(100_000_000, 0.0);
    assert!(
        pacer.effective_rate_bytes_per_sec() <= 192 * 1024,
        "max rate must stay <= 192 KiB/s (~2.1 Mbps wire), got {}",
        pacer.effective_rate_bytes_per_sec()
    );
    let tile = |x: u32| EncodedStillTile {
        stream_epoch: 1,
        base_frame_seq: 1,
        rect: Rect::new(x * 128, 0, 128, 128),
        format: PixelFormat::Bgra8,
        encoded_bytes: vec![0xAB; MAX_STILL_TILE_PAYLOAD_BYTES],
    };
    assert!(pacer.enqueue(tile(0)));
    assert!(pacer.enqueue(tile(1)));
    // 先初始化时钟再经过 10 秒充分充能：单毫秒内最多发出 1 片满载 Tile，禁止连发多片突发。
    assert!(pacer.poll_send(0).is_none());
    assert!(pacer.poll_send(10_000).is_some());
    assert!(
        pacer.poll_send(10_000).is_none(),
        "single-tile burst cap must reject back-to-back tile in the same millisecond"
    );
    // 丢包 >= 1.0%（STILL_REFINE_MAX_LOSS_RATE）时立即停发。
    pacer.update_network(100_000_000, 0.015);
    assert!(!pacer.can_send());
}

#[test]
fn still_refine_blocks_oversized_grid_tile_and_qoi_allocation_amplification() {
    // 1) 超大画布重建必须 fail-closed 归零
    let r_huge = StillRefineReceiver::new(1, 20_000, 1080);
    assert_eq!(r_huge.dimensions(), (0, 0));

    // 2) 超出单 Tile 尺寸的补丁矩形必须被 precheck 拒绝（OutOfBounds）
    let mut r = StillRefineReceiver::new(1, 1920, 1080);
    let oversized_msg = DisplayControlMsg::StillTileRefine {
        stream_epoch: 1,
        base_frame_seq: 1,
        x: 0,
        y: 0,
        width: 256,
        height: 256,
        codec: "qoi".to_string(),
        format: "bgra8".to_string(),
        data_base64: "AAAA".to_string(),
    };
    assert_eq!(
        r.decode_msg_without_commit(&oversized_msg),
        Err(StillPatchRejectReason::OutOfBounds)
    );

    // 3) 23 字节微载荷声称 1024x1024（1M 像素，需 >= 16913B）必须在分配前以 Truncated 拒绝，且超大尺寸仍返回 DimensionsTooLarge
    let mut tiny_bomb = Vec::new();
    tiny_bomb.extend_from_slice(b"qoif");
    tiny_bomb.extend_from_slice(&1024u32.to_be_bytes());
    tiny_bomb.extend_from_slice(&1024u32.to_be_bytes());
    tiny_bomb.push(4);
    tiny_bomb.push(0);
    tiny_bomb.push(0xFE); // 1 byte body
    tiny_bomb.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(
        decode_qoi(&tiny_bomb, PixelFormat::Bgra8),
        Err(StillRefineError::Truncated)
    );

    let mut huge_dim = Vec::new();
    huge_dim.extend_from_slice(b"qoif");
    huge_dim.extend_from_slice(&4096u32.to_be_bytes());
    huge_dim.extend_from_slice(&4096u32.to_be_bytes());
    huge_dim.push(4);
    huge_dim.push(0);
    huge_dim.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(
        decode_qoi(&huge_dim, PixelFormat::Bgra8),
        Err(StillRefineError::DimensionsTooLarge)
    );
}

#[path = "p0_2_snapshot_base.rs"]
mod p0_2_snapshot_base;

#[path = "desktop_state_tests.rs"]
mod desktop_state_tests;
