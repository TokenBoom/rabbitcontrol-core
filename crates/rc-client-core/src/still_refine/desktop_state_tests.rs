use super::*;
const A: Rect = Rect::new(1, 1, 4, 4);
const B: Rect = Rect::new(129, 1, 4, 4);
fn ctl() -> HostStillRefineController {
    let mut h = HostStillRefineController::new(3, 256, 128, true);
    h.on_client_media_caps(
        Some(&RefinementCapability {
            supported: true,
            true_rgb_capture: true,
            formats: vec!["qoi".to_string()],
        }),
        CodecSelectionPref::Auto,
    );
    h.update_network(20_000_000, 0.0);
    h
}
#[test]
fn desktop_submission_waits_for_batch_even_after_timeout() {
    let mut h = ctl();
    h.on_desktop_tick(0, Some(&[A]), None, true);
    assert!(!h.should_collect_snapshot(800));
    h.on_desktop_tick(900, None, None, false);
    assert!(!h.should_collect_snapshot(1800));
    h.on_desktop_tick(2000, Some(&[B]), None, true);
    h.on_desktop_tick(2010, None, Some(21), false);
    assert!(h.should_collect_snapshot(3000));
    assert!(h.grid().tile_at(0, 0).unwrap().dirty && h.grid().tile_at(1, 0).unwrap().dirty);
}
#[test]
fn desktop_empty_tick_keeps_grid_clean() {
    let mut h = ctl();
    h.on_desktop_tick(0, None, None, false);
    assert!(!h.should_collect_snapshot(5000));
    assert!(!h.grid().tile_at(1, 0).unwrap().dirty);
}
#[test]
fn desktop_same_tick_no_publish_while_another_encode_pending() {
    let mut h = ctl();
    h.on_desktop_tick(0, Some(&[A]), None, true);
    h.on_desktop_tick(10, Some(&[B]), Some(4), true);
    assert!(!h.should_collect_snapshot(1000));
    h.on_desktop_tick(1100, None, Some(7), false);
    assert!(h.should_collect_snapshot(2000));
    let frame = CpuFrame {
        width: 256,
        height: 128,
        format: PixelFormat::Bgra8,
        stride: 1024,
        data: make_solid_pixels(256, 128, [42, 23, 1, 255]),
    };
    assert_eq!(h.collect_and_enqueue_from_frame(2100, None, &frame), 2);
    let mut sent = vec![];
    for t in [2100, 2300, 2500, 2700] {
        if let Some(DisplayControlMsg::StillTileRefine { base_frame_seq, .. }) =
            h.poll_next_display_ctrl_msg(t)
        {
            sent.push(base_frame_seq);
        }
    }
    assert_eq!(sent, [7, 7]);
    assert!(!h.should_collect_snapshot(3000));
}
#[test]
fn desktop_zero_is_real_and_stale_unsubmitted_b_is_ignored() {
    let mut h = ctl();
    h.on_desktop_tick(0, Some(&[A]), None, true);
    h.on_desktop_tick(10, None, Some(0), false);
    assert!(h.should_collect_snapshot(1000));
    assert!(!h.grid().tile_at(1, 0).unwrap().dirty);
    let frame = CpuFrame {
        width: 256,
        height: 128,
        format: PixelFormat::Bgra8,
        stride: 1024,
        data: make_solid_pixels(256, 128, [42, 23, 1, 255]),
    };
    assert_eq!(h.collect_and_enqueue_from_frame(1000, None, &frame), 1);
    let msg = [1000, 1200]
        .into_iter()
        .find_map(|t| h.poll_next_display_ctrl_msg(t));
    assert!(matches!(
        msg,
        Some(DisplayControlMsg::StillTileRefine {
            base_frame_seq: 0,
            ..
        })
    ));
}
#[test]
fn desktop_reset_forgets_unpublished_dirty() {
    let mut h = ctl();
    h.on_desktop_tick(0, Some(&[A]), None, true);
    h.on_stream_reset(256, 128);
    h.on_desktop_tick(20, Some(&[B]), None, true);
    h.on_desktop_tick(30, None, Some(4), false);
    assert!(h.should_collect_snapshot(1000));
    assert!(!h.grid().tile_at(0, 0).unwrap().dirty);
    assert!(h.grid().tile_at(1, 0).unwrap().dirty);
}

#[test]
fn desktop_dirty_bound_and_full_screen_are_absorbing() {
    for (n, full, expect_second) in [(63, false, false), (64, false, true), (1, true, true)] {
        let mut h = ctl();
        h.on_desktop_tick(0, Some(&vec![A; n]), None, true);
        if full {
            h.on_desktop_tick(10, Some(&[]), None, true);
        }
        h.on_desktop_tick(20, Some(&[A]), Some(30), false);
        assert!(h.grid().tile_at(0, 0).unwrap().dirty);
        assert_eq!(h.grid().tile_at(1, 0).unwrap().dirty, expect_second);
    }
}
