use super::*;

#[test]
fn timestamp_since_start_is_zero() {
    let start = Instant::now();
    assert_eq!(Timestamp::since(start, start), Timestamp(0));
}

#[test]
fn timestamp_since_is_micros() {
    let start = Instant::now();
    let later = start + Duration::from_millis(1);
    assert_eq!(Timestamp::since(start, later), Timestamp(1000));
}

#[test]
fn timestamp_saturates_on_overflow() {
    let start = Instant::now();
    let later = start + Duration::from_secs(7200); // 2 小时
    assert_eq!(Timestamp::since(start, later), Timestamp(u32::MAX));
}

#[test]
fn saturating_diff_handles_out_of_order() {
    // 乱序：later 到达但时间戳更小
    let earlier = Timestamp(2000);
    let later = Timestamp(1000);
    assert_eq!(later.saturating_diff(earlier), Duration::ZERO);
}

#[test]
fn frame_seq_next_and_prev() {
    assert_eq!(FrameSeq(0).next(), FrameSeq(1));
    assert_eq!(FrameSeq(0).prev(), None);
    assert_eq!(FrameSeq(1).prev(), Some(FrameSeq(0)));
}

#[test]
fn diff_us_can_be_negative() {
    assert_eq!(Timestamp(1000).diff_us(Timestamp(2000)), -1000);
}

#[test]
fn timestamp_wrapping_helpers_handle_u32_wraparound_and_sentinel() {
    let start = Instant::now();
    let wrapped = Timestamp::wrapping_since(start, start + Duration::from_secs(7200));
    let expected = (Duration::from_secs(7200).as_micros()) as u32;
    assert_eq!(wrapped, Timestamp(expected));
    assert_ne!(wrapped, Timestamp(u32::MAX));

    // 正向跨回绕：u32::MAX - 5_000 -> 10_000 经过 15_001 µs
    let before_wrap = Timestamp(u32::MAX - 5_000);
    let after_wrap = Timestamp(10_000);
    assert_eq!(after_wrap.wrapping_elapsed_us(before_wrap), 15_001);
    assert_eq!(after_wrap.wrapping_diff_us(before_wrap), 15_001);
    // 反向轻微偏移钳位为 0
    assert_eq!(before_wrap.wrapping_elapsed_us(after_wrap), 0);
    assert_eq!(before_wrap.wrapping_diff_us(after_wrap), -15_001);

    // 预算计算：跨回绕、已过期、无限哨兵 Timestamp(u32::MAX)
    assert_eq!(before_wrap.wrapping_budget_us(after_wrap), 15_001);
    assert_eq!(after_wrap.wrapping_budget_us(before_wrap), 0);
    assert_eq!(after_wrap.wrapping_budget_us(after_wrap), 0);
    assert_eq!(
        Timestamp(0).wrapping_budget_us(Timestamp(u32::MAX)),
        u32::MAX
    );
    assert_eq!(
        Timestamp(u32::MAX / 2).wrapping_budget_us(Timestamp(u32::MAX)),
        u32::MAX - (u32::MAX / 2)
    );
    assert_eq!(
        Timestamp(u32::MAX / 2 + 1).wrapping_budget_us(Timestamp(u32::MAX)),
        u32::MAX / 2
    );
    assert_eq!(
        Timestamp(u32::MAX - 22_000).wrapping_budget_us(Timestamp(u32::MAX)),
        22_000
    );
}
