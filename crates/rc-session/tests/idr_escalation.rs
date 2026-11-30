//! `IdrController` 优先级抢占升级回归测试。

use rc_session::proto::IdrReason;
use rc_session::watchdog::{IdrController, IdrControllerConfig};

#[test]
fn idr_controller_escalates_watchdog_stall_to_decoder_need_keyframe() {
    let mut c = IdrController::new(IdrControllerConfig::default());
    c.request(IdrReason::WatchdogStall, 0);
    let first = c.poll(0, 0).expect("initial WatchdogStall");
    assert_eq!(first.reason, IdrReason::WatchdogStall);

    let mut now = 100_000u32;
    while now < 600_000 {
        if let Some(r) = c.poll(now, 0) {
            assert_eq!(r.reason, IdrReason::WatchdogStall);
        }
        now += 100_000;
    }
    c.request(IdrReason::DecoderNeedKeyframe, 600_000);
    let escalated = c
        .poll(600_000, 0)
        .expect("从 WatchdogStall 升级到 DecoderNeedKeyframe 必须立刻发出");
    assert_eq!(escalated.reason, IdrReason::DecoderNeedKeyframe);

    c.request(IdrReason::DecoderNeedKeyframe, 610_000);
    assert!(c.poll(610_000, 0).is_none());

    let retry = c.poll(700_000, 0).expect("重发必须沿用升级后的 reason");
    assert_eq!(retry.reason, IdrReason::DecoderNeedKeyframe);
}
