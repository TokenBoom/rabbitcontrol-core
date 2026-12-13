//! #57 P0-2 `HostPipeline` 单槽被新内容取代后的留存生命周期局部契约回归测试。
//!
//! 范围声明：本模块直接驱动真实 [`rc_pipeline::HostPipeline::with_backends_paced`] 与
//! [`rc_pipeline::HostPipeline::set_tx_queue_backpressure`]，复用 `super::media` 采集与编码桩，
//! 仅验证 `HostPipeline` + `CapMailbox` 单槽留存状态机的局部契约，**不宣称**覆盖完整
//! `HostSession`/`ClientSession`、真实 `Pacer` 或多窗口流。

#[path = "held_slot_harness.rs"]
mod slot_harness;

use rc_pipeline::DiffMode;
use rc_trace::Outcome;

use super::{unique_marker, TARGET_LATENCY_22MS_US};
use slot_harness::{HeldSlotHarness, TraceDropEntry, MAX_IN_FLIGHT_60FPS};

/// ① 对照（无覆盖保留 B）：
/// 两普通编码请求实际在途（`in_flight == 2`）→ `(true, true)` 暂存 B → 解除背压 `(false, false)`
/// 且满员 tick 进入 `EncodeQuota` → 预算内释放 1 个额度且无新采集，首次有额度调度即交付 B 且仅一次。
#[test]
fn p0_2_held_slot_quota_control_preserves_b_without_overwrite() {
    let m = |slot| unique_marker(0x21, 0, 0, slot);
    let (m_idr, m_f1, m_f2, m_b) = (m(1), m(2), m(3), m(4));
    let (t_idr, t_f1, t_f2, t_b, t_full, t_rel) =
        (100_000, 101_000, 102_000, 103_000, 104_000, 110_000);

    let mut h = HeldSlotHarness::new(DiffMode::TrustPlatform, t_idr);
    h.warmup_idr(m_idr, t_idr);
    h.fill_two_in_flight(m_f1, t_f1, m_f2, t_f2);

    h.pipeline.set_tx_queue_backpressure(true, true);
    h.inject_and_wait_ack(m_b, t_b, false);
    h.tick(t_b);
    let in_flight_hold = h.pipeline.in_flight_len();

    h.pipeline.set_tx_queue_backpressure(false, false);
    h.tick(t_full);
    let diag_full = h.pipeline.diag_snapshot();

    h.release_one_and_tick(t_rel);
    let diag_first = h.pipeline.diag_snapshot();
    h.drain_all_in_flight(t_rel);
    h.tick(t_rel + 1_000);
    let diag_final = h.pipeline.diag_snapshot();

    h.log_observation(
        "CTRL-B",
        &format!(
            "ts(b={t_b}, full={t_full}, rel={t_rel}) in_flight(hold={in_flight_hold}, \
             full={}, first_slot={}) first_slot_enc={}",
            diag_full.in_flight_len, diag_first.in_flight_len, diag_first.sched_raw.encoded
        ),
        &diag_final,
    );

    assert_eq!(in_flight_hold, MAX_IN_FLIGHT_60FPS);
    assert_eq!(diag_full.in_flight_len, MAX_IN_FLIGHT_60FPS);
    assert_eq!(diag_full.sched_raw.dropped_budget, 0);
    assert_eq!(diag_first.sched_raw.encoded, 4);
    let encoded = h.encoded_records();
    assert_eq!(
        encoded.iter().map(|r| r.marker).collect::<Vec<_>>(),
        vec![m_idr, m_f1, m_f2, m_b]
    );
    assert_eq!(
        (encoded[3].capture_ts_us, encoded[3].encoded_at_us),
        (t_b, t_rel)
    );
    assert_eq!(
        h.wire_summary(),
        vec![
            (m_idr, t_idr, true),
            (m_f1, t_f1, false),
            (m_f2, t_f2, false),
            (m_b, t_b, false),
        ]
    );
    assert_eq!(
        (
            diag_final.tx_backpressure_drops,
            diag_final.cap_mailbox_overwrites,
            diag_final.sched_raw.dropped_budget,
            diag_final.sched_raw.dropped_stale,
            diag_final.sched_raw.dropped_repeat,
        ),
        (0, 0, 0, 0, 0)
    );
}

/// ①a：两请求实际在途 → `(true, true)` 暂存 B → C 在背压期覆盖 B → 未 tick 即解除背压
/// `(false, false)`，此刻编码额度仍满 → 满员 tick → 预算内释放额度且无新采集，首次有额度调度即交付 C。
///
/// 预期归因：B 计背压丢弃 1，邮箱覆盖 0，调度器 `Budget` 0；释放前不丢 C、不送 B，交付 C 且仅一次。
#[test]
fn p0_2_held_slot_overwrite_in_backpressure_then_release_under_full_quota() {
    let m = |slot| unique_marker(0x22, 0, 0, slot);
    let (m_idr, m_f1, m_f2, m_b, m_c) = (m(1), m(2), m(3), m(4), m(5));
    let (t_idr, t_f1, t_f2, t_b, t_c, t_full, t_rel) = (
        100_000, 101_000, 102_000, 103_000, 105_000, 106_000, 112_000,
    );

    let mut h = HeldSlotHarness::new(DiffMode::TrustPlatform, t_idr);
    h.warmup_idr(m_idr, t_idr);
    h.fill_two_in_flight(m_f1, t_f1, m_f2, t_f2);

    h.pipeline.set_tx_queue_backpressure(true, true);
    h.inject_and_wait_ack(m_b, t_b, false);
    h.tick(t_b);
    let in_flight_hold = h.pipeline.in_flight_len();

    // C 在背压期覆盖 B，不 tick 即解除背压，此时 2 个在途编码仍未完成。
    h.inject_and_wait_ack(m_c, t_c, false);
    h.pipeline.set_tx_queue_backpressure(false, false);
    h.tick(t_full);
    let diag_full = h.pipeline.diag_snapshot();

    h.release_one_and_tick(t_rel);
    let diag_first = h.pipeline.diag_snapshot();
    h.drain_all_in_flight(t_rel);
    h.tick(t_rel + 1_000);
    let diag_final = h.pipeline.diag_snapshot();

    h.log_observation(
        "CASE-1A-BP-OVERWRITE",
        &format!(
            "ts(b={t_b}, c={t_c}, full={t_full}, rel={t_rel}, c_age={}) \
             in_flight(hold={in_flight_hold}, full={}, first_slot={}) \
             at_full(sched_budget={}, tx_bp={}) first_slot_enc={}",
            t_rel - t_c,
            diag_full.in_flight_len,
            diag_first.in_flight_len,
            diag_full.sched_raw.dropped_budget,
            diag_full.tx_backpressure_drops,
            diag_first.sched_raw.encoded
        ),
        &diag_final,
    );

    assert_eq!(in_flight_hold, MAX_IN_FLIGHT_60FPS);
    assert_eq!(diag_full.in_flight_len, MAX_IN_FLIGHT_60FPS);
    assert_eq!(
        diag_full.sched_raw.dropped_budget, 0,
        "额度释放前不得因 Budget 丢弃覆盖后的 C"
    );
    assert_eq!(
        diag_first.sched_raw.encoded, 4,
        "首次有额度调度即须交付 C（IDR+F1+F2+C）"
    );
    let encoded = h.encoded_records();
    assert_eq!(
        encoded.iter().map(|r| r.marker).collect::<Vec<_>>(),
        vec![m_idr, m_f1, m_f2, m_c],
        "不得送 B，且 C 必须恰好编码交付一次"
    );
    assert_eq!(
        (encoded[3].capture_ts_us, encoded[3].encoded_at_us),
        (t_c, t_rel)
    );
    assert_eq!(
        h.wire_summary(),
        vec![
            (m_idr, t_idr, true),
            (m_f1, t_f1, false),
            (m_f2, t_f2, false),
            (m_c, t_c, false),
        ]
    );
    assert_eq!(
        (
            diag_final.tx_backpressure_drops,
            diag_final.cap_mailbox_overwrites,
            diag_final.sched_raw.dropped_budget,
            diag_final.sched_raw.dropped_stale,
            diag_final.sched_raw.dropped_repeat,
        ),
        (1, 0, 0, 0, 0),
        "①a 须归因 B 为背压丢弃 1、邮箱覆盖 0、调度器 Budget 0"
    );
    assert_eq!(
        h.trace_drops(),
        vec![TraceDropEntry {
            captured_us: Some(t_b),
            outcome: Outcome::DroppedBudget,
        }]
    );
}

/// ①b：两请求实际在途 → `(true, true)` 暂存 B → 先解除背压 `(false, false)` 并 tick 一次让 B
/// 等待编码额度（`EncodeQuota`）→ 再由 C 覆盖 B → 仍满员 tick → 预算内释放额度且无新采集，首次有额度调度即交付 C。
///
/// 预期归因：B 计邮箱覆盖 1，背压丢弃 0，调度器 `Budget` 0；释放前不丢 C、不送 B，交付 C 且仅一次。
#[test]
fn p0_2_held_slot_overwrite_in_encode_quota_while_still_full() {
    let m = |slot| unique_marker(0x23, 0, 0, slot);
    let (m_idr, m_f1, m_f2, m_b, m_c) = (m(1), m(2), m(3), m(4), m(5));
    let (t_idr, t_f1, t_f2, t_b, t_wait_q, t_c, t_full, t_rel) = (
        100_000, 101_000, 102_000, 103_000, 104_000, 105_000, 106_000, 112_000,
    );

    let mut h = HeldSlotHarness::new(DiffMode::TrustPlatform, t_idr);
    h.warmup_idr(m_idr, t_idr);
    h.fill_two_in_flight(m_f1, t_f1, m_f2, t_f2);

    h.pipeline.set_tx_queue_backpressure(true, true);
    h.inject_and_wait_ack(m_b, t_b, false);
    h.tick(t_b);

    // 先解除背压并满员 tick 一次，使 B 进入 EncodeQuota 等待编码额度。
    h.pipeline.set_tx_queue_backpressure(false, false);
    h.tick(t_wait_q);
    let diag_quota = h.pipeline.diag_snapshot();

    // 在 EncodeQuota 期间由 C 覆盖 B，随后仍满员 tick。
    h.inject_and_wait_ack(m_c, t_c, false);
    h.tick(t_full);
    let diag_full = h.pipeline.diag_snapshot();

    h.release_one_and_tick(t_rel);
    let diag_first = h.pipeline.diag_snapshot();
    h.drain_all_in_flight(t_rel);
    h.tick(t_rel + 1_000);
    let diag_final = h.pipeline.diag_snapshot();

    h.log_observation(
        "CASE-1B-QUOTA-OVERWRITE",
        &format!(
            "ts(b={t_b}, wait_q={t_wait_q}, c={t_c}, full={t_full}, rel={t_rel}, c_age={}) \
             in_flight(wait_q={}, full={}, first_slot={}) \
             at_full(sched_budget={}, overwrites={}) first_slot_enc={}",
            t_rel - t_c,
            diag_quota.in_flight_len,
            diag_full.in_flight_len,
            diag_first.in_flight_len,
            diag_full.sched_raw.dropped_budget,
            diag_full.cap_mailbox_overwrites,
            diag_first.sched_raw.encoded
        ),
        &diag_final,
    );

    assert_eq!(diag_quota.in_flight_len, MAX_IN_FLIGHT_60FPS);
    assert_eq!(diag_quota.sched_raw.dropped_budget, 0);
    assert_eq!(diag_full.in_flight_len, MAX_IN_FLIGHT_60FPS);
    assert_eq!(
        diag_full.sched_raw.dropped_budget, 0,
        "EncodeQuota 被 C 覆盖后在额度释放前不得因 Budget 丢弃 C"
    );
    assert_eq!(
        diag_first.sched_raw.encoded, 4,
        "首次有额度调度即须交付 C（IDR+F1+F2+C）"
    );
    let encoded = h.encoded_records();
    assert_eq!(
        encoded.iter().map(|r| r.marker).collect::<Vec<_>>(),
        vec![m_idr, m_f1, m_f2, m_c],
        "不得送 B，且 C 必须恰好编码交付一次"
    );
    assert_eq!(
        (encoded[3].capture_ts_us, encoded[3].encoded_at_us),
        (t_c, t_rel)
    );
    assert_eq!(
        h.wire_summary(),
        vec![
            (m_idr, t_idr, true),
            (m_f1, t_f1, false),
            (m_f2, t_f2, false),
            (m_c, t_c, false),
        ]
    );
    assert_eq!(
        (
            diag_final.tx_backpressure_drops,
            diag_final.cap_mailbox_overwrites,
            diag_final.sched_raw.dropped_budget,
            diag_final.sched_raw.dropped_stale,
            diag_final.sched_raw.dropped_repeat,
        ),
        (0, 1, 0, 0, 0),
        "①b 须归因 B 为邮箱覆盖 1、背压丢弃 0、调度器 Budget 0"
    );
}

/// ②-1：回绕超期（无需满额）——持有 B 后由 C 覆盖，覆盖至解除背压之间不 tick；
/// `C.ts = u32::MAX - 10_000`，`now_us = 12_000`（真实回绕年龄 `22_001 µs > 22 ms`），
/// 必须判定 `Stale` 且不得编码 C。
#[test]
fn p0_2_held_slot_wraparound_expired_after_overwrite_must_drop_stale() {
    let m = |slot| unique_marker(0x24, 0, 0, slot);
    let (m_idr, m_b, m_c) = (m(1), m(2), m(3));
    let (t_idr, t_b, t_c, t_now) = (
        u32::MAX - 25_000,
        u32::MAX - 15_000,
        u32::MAX - 10_000,
        12_000u32,
    );
    let real_age_us = t_now.wrapping_sub(t_c);
    assert_eq!(real_age_us, 22_001);

    let mut h = HeldSlotHarness::new(DiffMode::TrustPlatform, t_idr);
    h.warmup_idr(m_idr, t_idr);

    h.pipeline.set_tx_queue_backpressure(true, true);
    h.inject_and_wait_ack(m_b, t_b, false);
    h.tick(t_b);

    // C 覆盖 B 后不 tick 即解除背压，时钟回绕至 now_us = 12_000。
    h.inject_and_wait_ack(m_c, t_c, false);
    h.pipeline.set_tx_queue_backpressure(false, false);
    h.tick(t_now);
    let in_flight_after_tick = h.pipeline.in_flight_len();
    h.drain_all_in_flight(t_now);
    let diag_final = h.pipeline.diag_snapshot();

    h.log_observation(
        "CASE-2-WRAP-EXPIRED",
        &format!(
            "ts(b={t_b}, c={t_c}, now={t_now}, real_age={real_age_us}us) \
             in_flight_after_tick={in_flight_after_tick}"
        ),
        &diag_final,
    );

    assert_eq!(
        h.encoded_records()
            .iter()
            .map(|r| r.marker)
            .collect::<Vec<_>>(),
        vec![m_idr],
        "回绕实龄 22,001us 的 C 必须 Stale 丢弃，不得编码 C"
    );
    assert_eq!(
        (
            diag_final.sched_raw.dropped_stale,
            diag_final.sched_raw.dropped_budget,
            diag_final.tx_backpressure_drops,
        ),
        (1, 0, 1)
    );
    assert_eq!(
        h.trace_drops(),
        vec![
            TraceDropEntry {
                captured_us: Some(t_b),
                outcome: Outcome::DroppedBudget,
            },
            TraceDropEntry {
                captured_us: Some(t_c),
                outcome: Outcome::DroppedStale,
            },
        ]
    );
}

/// ②-2：回绕未超期（无需满额）——持有 B 期间虚拟时钟走过 `u32::MAX` 仍处于背压 `(true, true)`，
/// 回绕后在真实年龄 `< 22 ms` 时才解除背压，无新采集，B 必须可交付且不得在 `u32::MAX` 处误判过期。
#[test]
fn p0_2_held_slot_wraparound_crossing_u32_max_under_backpressure_still_deliverable() {
    let m = |slot| unique_marker(0x25, 0, 0, slot);
    let (m_idr, m_b) = (m(1), m(2));
    let (t_idr, t_b, t_rel) = (u32::MAX - 25_000, u32::MAX - 10_000, 10_000u32);
    let (age_at_max, age_at_rel) = (u32::MAX.wrapping_sub(t_b), t_rel.wrapping_sub(t_b));
    assert_eq!((age_at_max, age_at_rel), (10_000, 20_001));
    assert!(age_at_rel < TARGET_LATENCY_22MS_US);

    let mut h = HeldSlotHarness::new(DiffMode::TrustPlatform, t_idr);
    h.warmup_idr(m_idr, t_idr);

    h.pipeline.set_tx_queue_backpressure(true, true);
    h.inject_and_wait_ack(m_b, t_b, false);
    h.tick(t_b);

    // 仍在背压下，时钟走过 u32::MAX - 1 → u32::MAX → 0。
    h.tick(u32::MAX - 1);
    h.tick(u32::MAX);
    let diag_at_max = h.pipeline.diag_snapshot();
    h.tick(0);

    // 回绕后真实年龄 20,001us < 22ms 时解除背压并调度，无新采集。
    h.pipeline.set_tx_queue_backpressure(false, false);
    h.tick(t_rel);
    let in_flight_after_rel = h.pipeline.in_flight_len();
    h.drain_all_in_flight(t_rel);
    h.tick(t_rel + 1_000);
    let diag_final = h.pipeline.diag_snapshot();

    h.log_observation(
        "CASE-2-WRAP-VALID",
        &format!(
            "ts(b={t_b}, u32_max={}, rel={t_rel}, age_at_max={age_at_max}us, age_at_rel={age_at_rel}us) \
             at_max_tx_bp={} in_flight_after_rel={in_flight_after_rel}",
            u32::MAX,
            diag_at_max.tx_backpressure_drops
        ),
        &diag_final,
    );

    assert_eq!(
        diag_at_max.tx_backpressure_drops, 0,
        "时钟走过 u32::MAX（实龄 10,000us < 22ms）时仍在背压，不得误判过期丢弃 B"
    );
    let encoded = h.encoded_records();
    assert_eq!(
        encoded.iter().map(|r| r.marker).collect::<Vec<_>>(),
        vec![m_idr, m_b],
        "回绕后实龄 < 22ms 解除背压须交付 B"
    );
    assert_eq!(
        (encoded[1].capture_ts_us, encoded[1].encoded_at_us),
        (t_b, t_rel)
    );
    assert_eq!(
        h.wire_summary(),
        vec![(m_idr, t_idr, true), (m_b, t_b, false)]
    );
    assert_eq!(
        (
            diag_final.tx_backpressure_drops,
            diag_final.sched_raw.dropped_stale,
            diag_final.sched_raw.dropped_budget,
            diag_final.cap_mailbox_overwrites,
        ),
        (0, 0, 0, 0)
    );
}

/// ③ 非回绕 `TileDiff` 下 B → C，覆盖至解除之间不 tick，解除时 C 已过期（实龄 22,000 µs）：
/// 必须 `Stale` 丢弃 C 且不得推进 `TileDiff` 差分参考；随后在两 tick 间发生真实变化 E → D
///（D 与过期 C 同像素但更新了内容时刻），必须编码 D 而不得误判为 `Repeat`。
#[test]
fn p0_2_held_slot_tilediff_expired_after_overwrite_must_not_advance_diff_ref() {
    let m = |slot| unique_marker(0x26, 0, 0, slot);
    let (m_idr, m_b, m_c, m_e) = (m(1), m(2), m(3), m(4));
    let m_d_same_pixels_as_c = m_c;
    let (t_idr, t_b, t_c, t_expired, t_e, t_d) =
        (100_000, 105_000, 110_000, 132_000, 134_000, 135_000);
    assert_eq!(t_expired - t_c, TARGET_LATENCY_22MS_US);

    let mut h = HeldSlotHarness::new(DiffMode::TileDiff, t_idr);
    h.warmup_idr(m_idr, t_idr);

    h.pipeline.set_tx_queue_backpressure(true, true);
    h.inject_and_wait_ack(m_b, t_b, false);
    h.tick(t_b);

    // B→C 覆盖后不 tick 即解除背压，于 t_expired 时 C 实龄 22,000us 已过期。
    h.inject_and_wait_ack(m_c, t_c, false);
    h.pipeline.set_tx_queue_backpressure(false, false);
    h.tick(t_expired);
    let diag_expired = h.pipeline.diag_snapshot();

    // 后续真实变化 E→D 在两 tick 间覆盖，D 与过期 C 同像素；若 C 误推差分参考则 D 会被误判 Repeat。
    h.inject_and_wait_ack(m_e, t_e, false);
    h.inject_and_wait_ack(m_d_same_pixels_as_c, t_d, false);
    h.tick(t_d);
    let in_flight_after_d = h.pipeline.in_flight_len();
    h.drain_all_in_flight(t_d);
    let diag_final = h.pipeline.diag_snapshot();

    h.log_observation(
        "CASE-3-TILEDIFF-STALE",
        &format!(
            "ts(b={t_b}, c={t_c}, expired={t_expired}, e={t_e}, d={t_d}) \
             after_expired(stale={}, repeat={}) in_flight_after_d={in_flight_after_d}",
            diag_expired.sched_raw.dropped_stale, diag_expired.sched_raw.dropped_repeat
        ),
        &diag_final,
    );

    assert_eq!(diag_expired.sched_raw.dropped_stale, 1);
    assert_eq!(
        diag_final.sched_raw.dropped_repeat, 0,
        "过期 C 不得推进 TileDiff 参考导致后续同像素合法内容 D 被误判 Repeat"
    );
    let encoded = h.encoded_records();
    assert_eq!(
        encoded.iter().map(|r| r.marker).collect::<Vec<_>>(),
        vec![m_idr, m_d_same_pixels_as_c],
        "应仅编码预热 IDR 与后续合法内容 D"
    );
    assert_eq!(
        (encoded[1].capture_ts_us, encoded[1].encoded_at_us),
        (t_d, t_d)
    );
    assert_eq!(
        h.wire_summary(),
        vec![(m_idr, t_idr, true), (m_d_same_pixels_as_c, t_d, false)]
    );
    assert_eq!(
        (
            diag_final.sched_raw.dropped_stale,
            diag_final.sched_raw.dropped_budget,
            diag_final.tx_backpressure_drops,
            diag_final.cap_mailbox_overwrites,
        ),
        (1, 0, 1, 1)
    );
    assert_eq!(
        h.trace_drops(),
        vec![
            TraceDropEntry {
                captured_us: Some(t_b),
                outcome: Outcome::DroppedBudget,
            },
            TraceDropEntry {
                captured_us: Some(t_c),
                outcome: Outcome::DroppedStale,
            },
        ]
    );
}

/// 防御性反例（**单列标明：不是正常平台行为**）：
/// 正常平台遵守契约 C2（重复帧保留原始内容变化时刻）；本用例刻意构造不合 C2 的异常重复帧——
/// 在 `EncodeQuota` 期间 C 覆盖 B 后，紧接着（不 tick）注入携带更新采样时刻 `t_c_bad` 的 `repeat-C`，
/// 随后于 `t_c + 22ms` 释放编码额度。单槽必须保留 C 原始变化时刻 `t_c` 并在调度时判定 `Stale`，
/// 不得因 `slot_hold` 丢失而刷新时间戳绕过 22ms 截止时间。
#[test]
fn p0_2_held_slot_defensive_non_c2_repeat_after_overwrite_in_encode_quota() {
    let m = |slot| unique_marker(0x27, 0, 0, slot);
    let (m_idr, m_f1, m_f2, m_b, m_c) = (m(1), m(2), m(3), m(4), m(5));
    let (t_idr, t_f1, t_f2, t_b, t_wait_q, t_c, t_c_bad_repeat, t_rel_expired) = (
        100_000, 101_000, 102_000, 103_000, 104_000, 105_000, 120_000, 127_000,
    );
    assert_eq!(t_rel_expired - t_c, TARGET_LATENCY_22MS_US);
    assert!(t_rel_expired - t_c_bad_repeat < TARGET_LATENCY_22MS_US);

    let mut h = HeldSlotHarness::new(DiffMode::TrustPlatform, t_idr);
    h.warmup_idr(m_idr, t_idr);
    h.fill_two_in_flight(m_f1, t_f1, m_f2, t_f2);

    h.pipeline.set_tx_queue_backpressure(true, true);
    h.inject_and_wait_ack(m_b, t_b, false);
    h.tick(t_b);

    // 解除背压并满员 tick 一次，使 B 进入 EncodeQuota。
    h.pipeline.set_tx_queue_backpressure(false, false);
    h.tick(t_wait_q);

    // EncodeQuota 中 C 覆盖 B 后，立刻投递不合 C2 的新采样时间 repeat-C（非正常平台行为）。
    h.inject_and_wait_ack(m_c, t_c, false);
    h.inject_and_wait_ack(m_c, t_c_bad_repeat, true);

    // 于 t_c + 22ms（C 已过期、但 t_c_bad_repeat 仅 7ms）释放 1 个额度并 tick。
    h.release_one_and_tick(t_rel_expired);
    let in_flight_after_rel = h.pipeline.in_flight_len();
    h.drain_all_in_flight(t_rel_expired);
    let diag_final = h.pipeline.diag_snapshot();

    h.log_observation(
        "DEFENSIVE-NON-C2-REPEAT",
        &format!(
            "non_c2_synthetic=true ts(b={t_b}, wait_q={t_wait_q}, c={t_c}, \
             bad_repeat={t_c_bad_repeat}, rel_expired={t_rel_expired}) \
             in_flight_after_rel={in_flight_after_rel}"
        ),
        &diag_final,
    );

    assert_eq!(
        h.encoded_records()
            .iter()
            .map(|r| r.marker)
            .collect::<Vec<_>>(),
        vec![m_idr, m_f1, m_f2],
        "防御性反例：不合 C2 的重复帧不得刷新 C 的捕获时刻并绕过 22ms Stale 截止"
    );
    assert_eq!(
        (
            diag_final.sched_raw.dropped_stale,
            diag_final.sched_raw.dropped_budget,
            diag_final.tx_backpressure_drops,
            diag_final.cap_mailbox_overwrites,
        ),
        (1, 0, 0, 2)
    );
    assert_eq!(
        h.trace_drops(),
        vec![TraceDropEntry {
            captured_us: Some(t_c),
            outcome: Outcome::DroppedStale,
        }]
    );
}

#[path = "release_edge.rs"]
mod release_edge;

#[path = "host_capacity.rs"]
mod host_capacity;
