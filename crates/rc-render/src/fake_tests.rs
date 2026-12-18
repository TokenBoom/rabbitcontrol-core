use super::*;
use crate::cursor::CursorShape;
use rc_capture::FrameTexture;
use rc_types::{CpuFrame, PixelFormat};

/// 构造 w×h 的解码帧（CPU 兜底纹理，decode_done_ts = 1000）。
fn decoded_frame(w: u32, h: u32) -> DecodedFrame {
    let stride = w * 4;
    DecodedFrame {
        texture: FrameTexture::Cpu(CpuFrame {
            width: w,
            height: h,
            format: PixelFormat::Bgra8,
            stride,
            data: vec![0; stride as usize * h as usize],
        }),
        decode_done_ts: Timestamp(1_000),
        width: w,
        height: h,
    }
}

/// 任务卡 T05（D8）：呈现时间戳在 present 调用返回后打。
#[test]
fn fake_renderer_present_timestamp_after_call() {
    let cost = 2_000u32;
    let mut r = FakeRenderer::new(FakeRendererConfig {
        size: (64, 64),
        present_cost_us: cost,
        ..FakeRendererConfig::default()
    })
    .expect("配置合法");

    // 第一次呈现：入口时钟是 0，返回值必须是 0 + cost——打点发生在
    // 调用返回后、包含本次呈现耗时；若在入口打点会得到 0。
    let first = r.present(decoded_frame(64, 64)).expect("假渲染器不失败");
    assert_eq!(
        first,
        Timestamp(cost),
        "呈现时间戳必须包含本次呈现耗时（调用返回后打点，D8）"
    );
    assert_eq!(r.present_ts_history(), &[Timestamp(cost)][..]);
    assert_eq!(r.last_present_ts(), Some(Timestamp(cost)));

    // 第二次：在第一次完成时刻的基础上再推进 cost。
    let second = r.present(decoded_frame(64, 64)).expect("假渲染器不失败");
    assert_eq!(second, Timestamp(cost * 2));
    assert_eq!(
        r.present_ts_history(),
        &[Timestamp(cost), Timestamp(cost * 2)][..]
    );
    assert_eq!(r.present_count(), 2);
    assert_eq!(r.last_frame_size(), Some((64, 64)), "应记录最近一帧的尺寸");
}

/// 任务卡 T05（D7 形状缓存）：同 id 不重传、换 id 才重传。
#[test]
fn fake_renderer_caches_cursor_shape_by_id() {
    let mut r = FakeRenderer::new(FakeRendererConfig::default()).expect("配置合法");
    assert_eq!(r.cursor_shape_id(), None, "初始无形状");
    assert_eq!(r.cursor_shape_uploads(), 0);

    let arrow = CursorShape::new(7, 8, 8, (0, 0), vec![0; 8 * 8 * 4]).expect("合法形状");
    r.set_cursor_shape(&arrow);
    assert_eq!(r.cursor_shape_id(), Some(7));
    assert_eq!(r.cursor_shape_uploads(), 1, "首次设置算一次上传");

    // 同 id 重复设置（低频形状刷新的常见情况）：形状缓存命中，不重传。
    r.set_cursor_shape(&arrow);
    assert_eq!(r.cursor_shape_uploads(), 1, "同 id 必须命中缓存");

    // 换 id（系统换光标样式）：重传一次。
    let beam = CursorShape::new(8, 8, 8, (0, 0), vec![0; 8 * 8 * 4]).expect("合法形状");
    r.set_cursor_shape(&beam);
    assert_eq!(r.cursor_shape_id(), Some(8));
    assert_eq!(r.cursor_shape_uploads(), 2, "新 id 才重传");

    // 换回旧 id：对缓存而言仍是新一次上传（单槽缓存，不保留历史）。
    r.set_cursor_shape(&arrow);
    assert_eq!(r.cursor_shape_uploads(), 3);

    // 通过 Renderer trait 调用 set_cursor_shape 与 set_cursor_compositing。
    fn set_via_trait<R: Renderer>(r: &mut R, shape: &CursorShape, on: bool) -> Result<()> {
        r.set_cursor_shape(shape)?;
        r.set_cursor_compositing(on);
        Ok(())
    }
    assert!(r.cursor_compositing_enabled());
    set_via_trait(&mut r, &beam, false).expect("trait set_cursor_shape 必须成功");
    assert_eq!(r.cursor_shape_id(), Some(8));
    assert_eq!(r.cursor_shape_uploads(), 4);
    assert!(!r.cursor_compositing_enabled());
}

/// 任务卡 T05：resize 生效；非法尺寸被拒绝且不改变当前状态。
#[test]
fn renderer_resize_updates_size() {
    let mut r = FakeRenderer::new(FakeRendererConfig::default()).expect("配置合法");
    assert_eq!(r.size(), (1920, 1080), "初始尺寸应等于配置尺寸");

    // 经 trait 本身 resize（泛型间接调用，验证契约而非固有方法）。
    fn resize_via_trait<R: Renderer>(r: &mut R, size: (u32, u32)) -> Result<()> {
        r.resize(size)
    }
    resize_via_trait(&mut r, (800, 600)).expect("合法尺寸必须成功");
    assert_eq!(r.size(), (800, 600), "resize 后尺寸必须更新");

    // 非法尺寸：拒绝，且当前尺寸保持不变。
    let err = resize_via_trait(&mut r, (0, 600)).expect_err("零宽必须被拒绝");
    assert!(
        matches!(err, Error::InvalidConfig(ref msg) if msg.contains("size")),
        "应返回指明 size 的 InvalidConfig，实际 {err:?}"
    );
    assert_eq!(r.size(), (800, 600), "失败的 resize 不得改变尺寸");

    // D2 / D7 的状态部分：vsync 默认关、可切换；光标状态可缓存更新。
    assert!(!r.vsync(), "默认必须关闭 vsync（D2）");
    r.set_vsync(true);
    assert!(r.vsync());
    r.set_cursor((10, 20), false);
    assert_eq!(
        r.cursor(),
        CursorState {
            pos: (10, 20),
            visible: false
        }
    );
    r.set_cursor((30, 40), true);
    assert_eq!(
        r.cursor(),
        CursorState {
            pos: (30, 40),
            visible: true
        },
        "光标状态应被覆盖更新（缓存语义）"
    );
}

#[test]
fn fake_renderer_tracks_still_tile_apply_invalidate_and_clear() {
    let mut r = FakeRenderer::new(FakeRendererConfig::default()).expect("配置合法");
    let tile_a = StillTilePatch {
        stream_epoch: 1,
        base_frame_seq: 10,
        rect: Rect::new(0, 0, 4, 4),
        format: PixelFormat::Bgra8,
        pixels: vec![0xAA; 4 * 4 * 4],
    };
    let tile_b = StillTilePatch {
        stream_epoch: 1,
        base_frame_seq: 10,
        rect: Rect::new(128, 128, 4, 4),
        format: PixelFormat::Rgba8,
        pixels: vec![0xBB; 4 * 4 * 4],
    };

    r.apply_still_tile(&tile_a).expect("tile_a 合法");
    r.apply_still_tile(&tile_b).expect("tile_b 合法");
    assert_eq!(r.still_tiles_applied().len(), 2);
    assert_eq!(r.active_still_tiles().len(), 2);

    // 仅失效与 (0,0,4,4) 相交的脏区，tile_b 必须保持活跃。
    let dirty = Rect::new(2, 2, 8, 8);
    r.invalidate_still_tiles(&[dirty]);
    assert_eq!(r.still_tiles_invalidated(), &[dirty]);
    assert_eq!(r.active_still_tiles().len(), 1);
    assert_eq!(r.active_still_tiles()[0].rect, tile_b.rect);

    // clear_still_tiles 清空全部活跃叠加层。
    r.clear_still_tiles();
    assert!(r.active_still_tiles().is_empty());
    assert_eq!(r.still_tiles_cleared_count(), 1);

    // 非法像素字节数必须被拒绝。
    let bad_tile = StillTilePatch {
        pixels: vec![0; 12],
        ..tile_a
    };
    assert!(r.apply_still_tile(&bad_tile).is_err());
}

#[test]
fn fake_renderer_wraps_clock_and_bounds_history() {
    let mut r = FakeRenderer::new(FakeRendererConfig {
        clock_start_us: u32::MAX - 500,
        present_cost_us: 1_000,
        ..FakeRendererConfig::default()
    })
    .expect("配置合法");
    let frame = DecodedFrame {
        texture: FrameTexture::Cpu(CpuFrame {
            width: 4,
            height: 4,
            format: PixelFormat::Bgra8,
            stride: 16,
            data: vec![0; 64],
        }),
        decode_done_ts: Timestamp(0),
        width: 4,
        height: 4,
    };
    let ts = r.present(frame.clone()).expect("首帧上屏成功");
    assert_eq!(
        ts,
        Timestamp(499),
        "时钟应按模 2^32 回绕而非饱和在 u32::MAX"
    );
    for _ in 0..5000 {
        r.present(frame.clone()).expect("长会话连续上屏成功");
    }
    assert!(
        r.present_ts_history().len() <= 4096,
        "历史记录必须有界，实际 {}",
        r.present_ts_history().len()
    );
}
