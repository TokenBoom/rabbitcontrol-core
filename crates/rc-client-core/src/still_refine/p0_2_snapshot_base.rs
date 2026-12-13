use std::collections::BTreeMap;
use std::time::Duration;

use crate::codec_selector::CodecSelectionPref;
use crate::display_ctrl::DisplayControlMsg;
use rc_pipeline::RefinementCapability;
use rc_types::{CpuFrame, PixelFormat, Rect};

use super::super::{
    HostStillRefineController, StillPatchRejectReason as Reject, StillRefineReceiver,
    DEFAULT_STILL_DELAY_MS, MAX_STILL_TILES_PER_ROUND,
};

fn tile_pixels(tag: u8) -> Vec<u8> {
    let base = [
        tag.wrapping_mul(37).wrapping_add(11),
        tag.wrapping_mul(53).wrapping_add(29),
        tag.wrapping_mul(71).wrapping_add(47),
        0xFF,
    ];
    let accent = [
        base[0].wrapping_add(0x40),
        base[1].wrapping_add(0x20),
        base[2].wrapping_add(0x60),
        0xFF,
    ];
    let mut out = Vec::with_capacity(128 * 128 * 4);
    for y in 0..128u32 {
        for x in 0..128u32 {
            let mark = ((8..40).contains(&x) && (8..40).contains(&y))
                || (y % 16 == 4 && (16..112).contains(&x));
            out.extend_from_slice(if mark { &accent } else { &base });
        }
    }
    out
}

fn build_frame(tags: &[u8]) -> CpuFrame {
    let width = (tags.len() as u32) * 128;
    let stride = width * 4;
    let mut data = vec![0u8; (stride * 128) as usize];
    for (col, &tag) in tags.iter().enumerate() {
        let tile = tile_pixels(tag);
        let x_off = col * 128 * 4;
        for y in 0..128usize {
            let (src, dst) = (y * 128 * 4, y * (stride as usize) + x_off);
            data[dst..dst + 128 * 4].copy_from_slice(&tile[src..src + 128 * 4]);
        }
    }
    CpuFrame {
        width,
        height: 128,
        format: PixelFormat::Bgra8,
        stride,
        data,
    }
}

struct Rig {
    ctrl: HostStillRefineController,
    rx: StillRefineReceiver,
    fetches: usize,
}

impl Rig {
    fn new(epoch: u64, cols: u32) -> Self {
        let width = cols * 128;
        let mut ctrl = HostStillRefineController::new(epoch, width, 128, true);
        ctrl.on_client_media_caps(
            Some(&RefinementCapability {
                supported: true,
                true_rgb_capture: true,
                formats: vec!["qoi".to_string()],
            }),
            CodecSelectionPref::Auto,
        );
        ctrl.update_network(100_000_000, 0.0);
        Self {
            ctrl,
            rx: StillRefineReceiver::new(epoch, width, 128),
            fetches: 0,
        }
    }

    fn dynamic(&mut self, now_ms: u64, seq: u64, dirty_cols: &[u32]) {
        let rects: Vec<Rect> = dirty_cols
            .iter()
            .map(|&c| Rect::new(c * 128, 0, 128, 128))
            .collect();
        self.ctrl.on_dynamic_frame(now_ms, seq, &rects);
        // 接收端真实路由始终以空脏区按全屏推进动态帧序号。
        self.rx.on_dynamic_frame(seq, &[]);
    }

    fn slice(&mut self, now_ms: u64, max_tiles: usize, frame: &CpuFrame) -> Option<usize> {
        let fetches = &mut self.fetches;
        self.ctrl.enqueue_next_slice_with(
            now_ms,
            Some((64, 64)),
            max_tiles,
            Duration::from_secs(1),
            || {
                *fetches += 1;
                Some(frame.clone())
            },
        )
    }

    fn drain(&mut self, start_ms: u64) -> (Vec<DisplayControlMsg>, u64) {
        let (mut t, mut out) = (start_ms, Vec::new());
        for step in 0..65 {
            if step > 0 {
                t += 100;
            }
            while let Some(msg) = self.ctrl.poll_next_display_ctrl_msg(t) {
                out.push(msg);
            }
            if self.ctrl.pacer().pending_len() == 0 {
                break;
            }
        }
        assert_eq!(self.ctrl.pacer().pending_len(), 0);
        (out, t)
    }

    fn drain_and_verify(
        &mut self,
        start_ms: u64,
        epoch: u64,
        base_seq: u64,
        expected: &[(u32, u8)],
    ) -> (Vec<DisplayControlMsg>, u64) {
        let (msgs, t_end) = self.drain(start_ms);
        assert_eq!(msgs.len(), expected.len());
        let drops_before = self.rx.metrics().drop_stale_count;
        let mut by_x = BTreeMap::new();
        for msg in &msgs {
            let patch = self
                .rx
                .decode_and_apply_msg(msg, None)
                .unwrap_or_else(|r| panic!("receiver rejected still tile ({r:?})"));
            assert_eq!(
                (patch.stream_epoch, patch.base_frame_seq),
                (epoch, base_seq)
            );
            assert_eq!(
                (patch.rect.y, patch.rect.width, patch.rect.height),
                (0, 128, 128)
            );
            assert!(by_x.insert(patch.rect.x, patch.pixels).is_none());
        }
        assert_eq!(self.rx.metrics().drop_stale_count, drops_before);
        assert_eq!(by_x.len(), expected.len());
        for &(col, tag) in expected {
            assert_eq!(by_x.get(&(col * 128)), Some(&tile_pixels(tag)));
        }
        (msgs, t_end)
    }

    fn settle(&mut self, now_ms: u64, seq: u64, tags: &[u8]) -> u64 {
        let frame = build_frame(tags);
        self.dynamic(now_ms, seq, &[]);
        let t_collect = now_ms + DEFAULT_STILL_DELAY_MS;
        let enq = self
            .ctrl
            .collect_and_enqueue_from_frame(t_collect, None, &frame);
        assert_eq!(enq, tags.len());
        let expected: Vec<(u32, u8)> = tags
            .iter()
            .enumerate()
            .map(|(i, &t)| (i as u32, t))
            .collect();
        let epoch = self.ctrl.stream_epoch();
        let (_, t_end) = self.drain_and_verify(t_collect, epoch, seq, &expected);
        self.assert_grid(0, tags.len());
        t_end
    }

    fn assert_grid(&self, dirty: usize, refined: usize) {
        assert_eq!(self.ctrl.grid().dirty_tile_count(), dirty);
        assert_eq!(self.ctrl.grid().refined_tile_count(), refined);
    }

    fn assert_reject(&mut self, msg: &DisplayControlMsg, expected: Reject) {
        let before = self.rx.metrics().drop_stale_count;
        assert_eq!(self.rx.decode_and_apply_msg(msg, None), Err(expected));
        assert_eq!(self.rx.metrics().drop_stale_count, before + 1);
    }

    fn reject_hdr(&mut self, msg: &DisplayControlMsg, ep: u64, seq: u64, expected: Reject) {
        let mut forged = msg.clone();
        match &mut forged {
            DisplayControlMsg::StillTileRefine {
                stream_epoch,
                base_frame_seq,
                ..
            } => {
                *stream_epoch = ep;
                *base_frame_seq = seq;
            }
            other => panic!("expected StillTileRefine, got {other:?}"),
        }
        self.assert_reject(&forged, expected);
    }
}

/// P0-2 (1)：非相交 Tile A(seq=2) → B(seq=4) 连续更新，主机在最后动态后重抓最新快照，
/// 未送出的 A/B 均携带 `base_frame_seq=4` 通过接收端解码且像素正确，干净块 C 不多发且旧 base 被拒。
#[test]
fn disjoint_tile_a_seq2_then_tile_b_seq4_rebases_snapshot_and_skips_clean_tile() {
    let mut rig = Rig::new(1, 3);
    let t0 = rig.settle(0, 1, &[1, 2, 3]);
    let (t1, t2) = (t0 + 100, t0 + 200);
    rig.dynamic(t1, 2, &[0]);
    rig.dynamic(t2, 4, &[1]);

    let snap = build_frame(&[11, 22, 3]);
    let t_collect = t2 + DEFAULT_STILL_DELAY_MS;
    assert_eq!(
        rig.slice(t_collect, MAX_STILL_TILES_PER_ROUND, &snap),
        Some(2)
    );
    assert_eq!(rig.fetches, 1);
    assert!(!rig.ctrl.has_cached_snapshot());

    let (msgs, _) = rig.drain_and_verify(t_collect, 1, 4, &[(0, 11), (1, 22)]);
    rig.assert_grid(0, 3);
    rig.reject_hdr(&msgs[0], 1, 2, Reject::SupersededByDynamicFrame);
}

/// P0-2 (2)：A(seq=2) → B(seq=7) → A(seq=11) 含跳号更新，未发 B 与最新 A 均携 `seq=11` 解码，
/// A 为最新 `seq=11` 像素，干净块 C 不多发且旧 base=7 被拦截。
#[test]
fn a_then_b_then_a_with_skipped_seqs_rebases_older_b_and_delivers_latest_a() {
    let mut rig = Rig::new(1, 3);
    let t0 = rig.settle(0, 1, &[1, 2, 3]);
    let (t1, t2, t3) = (t0 + 100, t0 + 150, t0 + 200);
    rig.dynamic(t1, 2, &[0]);
    rig.dynamic(t2, 7, &[1]);
    rig.dynamic(t3, 11, &[0]);

    let t_collect = t3 + DEFAULT_STILL_DELAY_MS;
    assert!(rig.ctrl.should_collect_snapshot(t_collect));
    let snap = build_frame(&[31, 27, 3]);
    assert_eq!(
        rig.ctrl
            .collect_and_enqueue_from_frame(t_collect, None, &snap),
        2
    );

    let (msgs, _) = rig.drain_and_verify(t_collect, 1, 11, &[(0, 31), (1, 27)]);
    rig.assert_grid(0, 3);
    rig.reject_hdr(&msgs[0], 1, 7, Reject::SupersededByDynamicFrame);
}

/// P0-2 (3)：途中部分入队并持快照缓存时遇新动态帧，立即清队列与缓存并重抓最新快照，
/// 禁止旧缓存/旧包重新贴号，全部未送出脏块携最后动态帧号 `seq=6` 无损解码，干净块 C 不多发。
#[test]
fn partial_enqueue_cleared_by_next_dynamic_refetches_snapshot_and_forbids_restamp() {
    let mut rig = Rig::new(1, 4);
    let t0 = rig.settle(0, 1, &[1, 2, 3, 4]);
    let t1 = t0 + 100;
    rig.dynamic(t1, 2, &[0, 1]);

    let snap_v2 = build_frame(&[11, 21, 3, 4]);
    let t_slice = t1 + DEFAULT_STILL_DELAY_MS;
    assert_eq!(rig.slice(t_slice, 1, &snap_v2), Some(1));
    assert_eq!(rig.fetches, 1);
    assert_eq!(rig.ctrl.pacer().pending_len(), 1);
    assert!(rig.ctrl.has_cached_snapshot());

    let t2 = t_slice + 20;
    rig.dynamic(t2, 4, &[0]);
    assert!(!rig.ctrl.has_cached_snapshot());
    assert_eq!(rig.ctrl.pacer().pending_len(), 0);
    assert!(rig.ctrl.poll_next_display_ctrl_msg(t2).is_none());
    assert!(rig.ctrl.poll_next_display_ctrl_msg(t2 + 100).is_none());

    let t3 = t2 + 120;
    rig.dynamic(t3, 6, &[2]);
    rig.assert_grid(3, 1);

    let snap_v6 = build_frame(&[41, 21, 63, 4]);
    let t_after = t3 + DEFAULT_STILL_DELAY_MS;
    assert_eq!(
        rig.slice(t_after, MAX_STILL_TILES_PER_ROUND, &snap_v6),
        Some(3)
    );
    assert_eq!(rig.fetches, 2);
    assert!(!rig.ctrl.has_cached_snapshot());

    let _ = rig.drain_and_verify(t_after, 1, 6, &[(0, 41), (1, 21), (2, 63)]);
    rig.assert_grid(0, 4);
}

/// P0-2 (4)：流重置递增 epoch 清空旧队列/缓存、严拒旧 epoch 包、不串用旧 epoch 帧号，
/// 并在新 epoch 内对 A(seq=2)/B(seq=4) 统一以最后动态帧号 `seq=4` 解码且拒绝旧 base/旧 epoch。
#[test]
fn stream_reset_epoch_rejects_old_epoch_and_rebases_new_epoch_from_fresh_snapshot() {
    let mut rig = Rig::new(1, 3);
    let t0 = rig.settle(0, 1, &[1, 2, 3]);

    let snap_e1 = build_frame(&[10, 12, 3]);
    let t_e1_a = t0 + 100;
    rig.dynamic(t_e1_a, 10, &[0, 1]);
    let t_e1_slice = t_e1_a + DEFAULT_STILL_DELAY_MS;
    assert_eq!(rig.slice(t_e1_slice, 1, &snap_e1), Some(1));
    assert!(rig.ctrl.poll_next_display_ctrl_msg(t_e1_slice).is_none());
    let old_epoch_msg = rig
        .ctrl
        .poll_next_display_ctrl_msg(t_e1_slice + 100)
        .expect("epoch 1 message should emit");

    let t_e1_b = t_e1_slice + 200;
    rig.dynamic(t_e1_b, 12, &[0, 1]);
    let t_pre_reset = t_e1_b + DEFAULT_STILL_DELAY_MS;
    assert_eq!(rig.slice(t_pre_reset, 1, &snap_e1), Some(1));
    assert_eq!(rig.ctrl.pacer().pending_len(), 1);
    assert!(rig.ctrl.has_cached_snapshot());

    let new_epoch = rig.ctrl.on_stream_reset(384, 128);
    assert_eq!(new_epoch, 2);
    rig.rx.on_stream_reset(new_epoch, 384, 128);
    assert!(!rig.ctrl.has_cached_snapshot());
    assert_eq!(rig.ctrl.pacer().pending_len(), 0);
    rig.assert_grid(0, 0);
    assert!(rig
        .ctrl
        .poll_next_display_ctrl_msg(t_pre_reset + 100)
        .is_none());
    rig.assert_reject(&old_epoch_msg, Reject::EpochMismatch);

    let t_e2 = rig.settle(t_pre_reset + 200, 1, &[51, 52, 53]);
    let (t_a, t_b) = (t_e2 + 100, t_e2 + 200);
    rig.dynamic(t_a, 2, &[0]);
    rig.dynamic(t_b, 4, &[1]);

    let snap_e2 = build_frame(&[61, 62, 53]);
    let t_collect = t_b + DEFAULT_STILL_DELAY_MS;
    let fetches_before = rig.fetches;
    let enq = rig.slice(t_collect, MAX_STILL_TILES_PER_ROUND, &snap_e2);
    assert_eq!((enq, rig.fetches), (Some(2), fetches_before + 1));

    let (msgs, _) = rig.drain_and_verify(t_collect, 2, 4, &[(0, 61), (1, 62)]);
    rig.assert_grid(0, 3);
    rig.reject_hdr(&msgs[0], 1, 4, Reject::EpochMismatch);
    rig.reject_hdr(&msgs[0], 2, 2, Reject::SupersededByDynamicFrame);
}

/// 与桥接层相同的两类信号。A 出包时 B 可过期或仍在途，未提交的 B 不得覆盖 A。
#[test]
fn desktop_signals_wait_for_latest_snapshot_and_decode_exact_pixels() {
    let (a, b) = (Rect::new(8, 8, 16, 16), Rect::new(168, 40, 16, 16));
    for b_submitted in [false, true] {
        let mut rig = Rig::new(1, 3);
        let t = rig.settle(0, 1, &[1, 2, 3]) + 100;
        rig.ctrl.on_desktop_tick(t, Some(&[a]), None, true);
        let next = [b];
        rig.ctrl.on_desktop_tick(
            t + 5,
            b_submitted.then_some(next.as_slice()),
            Some(4),
            b_submitted,
        );
        rig.rx.on_dynamic_frame(4, &[]);
        let quiet = t + 5 + DEFAULT_STILL_DELAY_MS;
        if b_submitted {
            assert_eq!(rig.slice(quiet, 6, &build_frame(&[11, 2, 3])), None);
            assert_eq!(rig.fetches, 0);
            rig.ctrl.on_desktop_tick(quiet + 1, None, Some(7), false);
            rig.rx.on_dynamic_frame(7, &[]);
            let fresh = quiet + 1 + DEFAULT_STILL_DELAY_MS;
            assert_eq!(rig.slice(fresh, 6, &build_frame(&[11, 22, 3])), Some(2));
            rig.drain_and_verify(fresh, 1, 7, &[(0, 11), (1, 22)]);
        } else {
            assert_eq!(rig.slice(quiet, 6, &build_frame(&[11, 2, 3])), Some(1));
            rig.drain_and_verify(quiet, 1, 4, &[(0, 11)]);
        }
        assert_eq!(rig.fetches, 1);
        rig.assert_grid(0, 3);
    }
}
