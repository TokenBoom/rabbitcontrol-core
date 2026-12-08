use super::*;
use rc_types::{PixelFormat, Resolution};

fn frame(w: u32, h: u32) -> CpuFrame {
    CpuFrame {
        width: w,
        height: h,
        format: PixelFormat::Bgra8,
        stride: w * 4,
        data: vec![0; (w * h * 4) as usize],
    }
}

fn set_px(f: &mut CpuFrame, x: u32, y: u32, val: u8) {
    let off = (y * f.stride + x * 4) as usize;
    f.data[off..off + 4].fill(val);
}

fn reference_hash_tile(
    frame: &CpuFrame,
    stride: usize,
    bpp: usize,
    x0: usize,
    y0: usize,
    ts: usize,
) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

    let mut h = FNV_OFFSET;
    let height = frame.height as usize;
    let width = frame.width as usize;
    let data = &frame.data;

    for y in y0..(y0 + ts).min(height) {
        let row_start = y * stride;
        let x_end = (x0 + ts).min(width);
        for x in x0..x_end {
            let off = row_start + x * bpp;
            for c in 0..bpp {
                if let Some(&byte) = data.get(off + c) {
                    h ^= byte as u64;
                    h = h.wrapping_mul(FNV_PRIME);
                }
            }
        }
    }
    h
}

#[test]
fn first_frame_is_fully_dirty() {
    let mut d = TileDiff::with_defaults();
    let f = frame(64, 64);
    let r = d.update(&f);
    assert!(!r.is_repeat);
    assert_eq!(r.dirty, Rect::new(0, 0, 64, 64));
}

#[test]
fn identical_frame_is_repeat() {
    let mut d = TileDiff::with_defaults();
    let f = frame(64, 64);
    d.update(&f);
    let r = d.update(&f);
    assert!(r.is_repeat, "identical frame must be detected as repeat");
    assert!(r.dirty.is_empty());
    assert!(!r.needs_encode());
}

#[test]
fn single_pixel_change_detected() {
    let mut d = TileDiff::with_defaults();
    let f1 = frame(64, 64);
    d.update(&f1);

    let mut f2 = f1.clone();
    set_px(&mut f2, 20, 20, 255);
    let r = d.update(&f2);
    assert!(!r.is_repeat);
    assert!(!r.dirty.is_empty(), "single pixel change must be detected");
    assert!(r.needs_encode());
}

/// 关键用例：脏区必须精确到 tile，不能整帧
#[test]
fn dirty_region_is_localized() {
    let mut d = TileDiff::new(16);
    let f1 = frame(256, 256);
    d.update(&f1);

    let mut f2 = f1.clone();
    // 只改 (32..48, 32..48) 这个 tile
    set_px(&mut f2, 40, 40, 200);
    let r = d.update(&f2);

    assert_eq!(r.dirty, Rect::new(32, 32, 16, 16));
    assert!(r.dirty_ratio(256, 256) < 0.01);
}

#[test]
fn two_separate_changes_merge_into_bounding_box() {
    let mut d = TileDiff::new(16);
    let f1 = frame(256, 256);
    d.update(&f1);

    let mut f2 = f1.clone();
    set_px(&mut f2, 20, 20, 100); // tile (1,1)
    set_px(&mut f2, 100, 100, 100); // tile (6,6)
    let r = d.update(&f2);

    // 包围盒应覆盖两者
    assert!(r.dirty.x <= 16);
    assert!(r.dirty.right() >= 112);
}

#[test]
fn resolution_change_triggers_full_frame() {
    let mut d = TileDiff::with_defaults();
    d.update(&frame(64, 64));
    let r = d.update(&frame(128, 128));
    assert!(!r.is_repeat);
    assert_eq!(r.dirty, Rect::new(0, 0, 128, 128));
}

#[test]
fn reset_clears_state() {
    let mut d = TileDiff::with_defaults();
    let f = frame(64, 64);
    d.update(&f);
    d.reset();
    let r = d.update(&f);
    // 重置后首帧应整帧脏
    assert_eq!(r.dirty, Rect::new(0, 0, 64, 64));
}

/// 非 4 字节对齐宽度也必须工作（GPU stride 常有 padding）
#[test]
fn padded_stride_handled() {
    let mut d = TileDiff::new(16);
    let mut f = CpuFrame {
        width: 100,
        height: 100,
        format: PixelFormat::Bgra8,
        stride: 512, // 128 px * 4，比 width*4 大
        data: vec![0; 512 * 100],
    };
    d.update(&f);
    let off = (50 * 512 + 50 * 4) as usize;
    f.data[off..off + 4].fill(255);
    let r = d.update(&f);
    assert!(!r.is_repeat);
}

#[test]
fn merge_rects_empty_input() {
    assert!(merge_rects(&[], (1920, 1080)).is_empty());
}

#[test]
fn merge_rects_clips_out_of_bounds() {
    let r = Rect::new(1900, 1070, 100, 100);
    let m = merge_rects(&[r], (1920, 1080));
    assert_eq!(m, Rect::new(1900, 1070, 20, 10));
}

#[test]
fn merge_rects_ignores_fully_clipped() {
    let r = Rect::new(5000, 5000, 10, 10);
    assert!(merge_rects(&[r], (1920, 1080)).is_empty());
}

/// 奇数尺寸不得 panic（div_ceil 正确性）
#[test]
fn odd_dimensions_do_not_panic() {
    let mut d = TileDiff::new(16);
    let f = frame(15, 17);
    let r = d.update(&f);
    assert_eq!(r.dirty, Rect::new(0, 0, 15, 17));
}

#[test]
fn resolution_helper_is_used() {
    // 保证测试里用的 Resolution 与 crate 一致
    assert!(Resolution::new(64, 64).is_even());
}

#[test]
fn hash_tile_row_slice_matches_reference_on_valid_padded_and_truncated_frames() {
    // 1) 常规与带 padding stride 的非整除尺寸帧：逐 tile 校验哈希 100% 逐位一致。
    let mut padded = CpuFrame {
        width: 37,
        height: 29,
        format: PixelFormat::Bgra8,
        stride: 192, // 48 * 4 > 37 * 4
        data: (0usize..(192 * 29))
            .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) & 0xFF) as u8)
            .collect(),
    };
    let bpp = padded.format.bytes_per_pixel();
    for ty in 0..3 {
        for tx in 0..3 {
            let got = hash_tile(&padded, padded.stride as usize, bpp, tx * 16, ty * 16, 16);
            let want =
                reference_hash_tile(&padded, padded.stride as usize, bpp, tx * 16, ty * 16, 16);
            assert_eq!(got, want, "padded tile ({tx},{ty}) hash mismatch");
        }
    }

    // 2) 行内截断与完全越界缓冲：零 panic 且与原逐字节 `data.get` 逐位一致。
    for trunc_len in [0usize, 1, 7, 192 * 10 + 13, 192 * 20 + 63, 192 * 28 + 3] {
        padded.data.truncate(trunc_len.min(padded.data.len()));
        for ty in 0..3 {
            for tx in 0..3 {
                let got = hash_tile(&padded, padded.stride as usize, bpp, tx * 16, ty * 16, 16);
                let want =
                    reference_hash_tile(&padded, padded.stride as usize, bpp, tx * 16, ty * 16, 16);
                assert_eq!(
                    got, want,
                    "truncated({trunc_len}) tile ({tx},{ty}) hash mismatch"
                );
            }
        }
    }
}
