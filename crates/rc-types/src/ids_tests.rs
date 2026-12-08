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
