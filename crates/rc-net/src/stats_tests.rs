use super::*;

#[test]
fn stats_loss_rate_computed_from_nacks() {
    // N8：丢包率必须由 NACK（缺失）计算，且是媒体通道口径。
    let mut e = LossEstimator::new();
    assert_eq!(e.loss_rate(), 0.0, "无样本时必须返回 0.0，不能是 NaN");

    // 100 个应到分片：97 到达、3 缺失 → 3%。
    e.observe_arrival(97);
    e.observe_nack(3);
    assert!((e.loss_rate() - 0.03).abs() < 1e-6, "got {}", e.loss_rate());
    assert_eq!(e.arrivals(), 97);
    assert_eq!(e.nacks(), 3);

    // 持续累积：再加 100 到达、5 缺失 → 8/205 ≈ 0.03902
    e.observe_arrival(100);
    e.observe_nack(5);
    let expect = 8.0f32 / 205.0;
    assert!((e.loss_rate() - expect).abs() < 1e-6);
}

#[test]
fn loss_estimator_counts_saturate() {
    // 恶意/异常流量不应导致计数溢出翻转成小比率。
    let mut e = LossEstimator::new();
    e.observe_nack(u64::MAX);
    e.observe_nack(1);
    assert_eq!(e.nacks(), u64::MAX);
    e.observe_arrival(u64::MAX);
    e.observe_arrival(1);
    assert_eq!(e.arrivals(), u64::MAX);
    // 总数饱和后比率退化为 0.5 左右，但绝不为 NaN。
    assert!(!e.loss_rate().is_nan());
}
