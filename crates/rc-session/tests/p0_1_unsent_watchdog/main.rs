#[allow(dead_code)]
#[path = "../p0_2_tail_delivery/media.rs"]
mod media;

mod harness;
mod transport;
mod verify;

use harness::{run_trial, BlockedOutcome, BlockedScenario, TRIALS};
use transport::assert_transport_only_blocks_watchdog_stall;
use verify::{print_scenario_summary, verify_outcome};

fn run_group(scenario: BlockedScenario) -> Vec<BlockedOutcome> {
    (0..TRIALS).map(|i| run_trial(scenario, i)).collect()
}

fn assert_group(title: &str, scenario: BlockedScenario) {
    let outcomes = run_group(scenario);
    print_scenario_summary(title, &outcomes);
    let errs: Vec<String> = outcomes
        .iter()
        .filter_map(|o| verify_outcome(o).err())
        .collect();
    assert!(
        errs.is_empty(),
        "{title} failed ({}/{}):\n{}",
        errs.len(),
        outcomes.len(),
        errs.join("\n")
    );
}

/// 情形 1（施工反例，旧实现预期红）：
/// 首次触发与含 P 的下一拍开头均被 `WouldBlock` 阻塞，确认同步解码展示 P 后下一拍解除阻塞，
/// 应无多余发送、无主机转发、无额外 IDR，且 100ms 处无重试复活。
#[test]
fn p0_1_unsent_case1_blocked_twice_sync_p_no_extra_send_or_retry() {
    assert_group(
        "case1_unsent_blocked_twice_then_sync_p",
        BlockedScenario::UnsentBlockedTwiceThenP,
    );
}

/// 情形 2（绿对照）：
/// 首次触发被阻塞，但含 P 的下一拍开头传输已可接受、P 在同拍后续 poll 才到达；
/// 禁止全局换序，冲刷先于收包，必须保持发送。
#[test]
fn p0_1_unsent_case2_unblocked_before_poll_same_tick_p_keeps_send() {
    assert_group(
        "case2_unblocked_before_poll_same_tick_p",
        BlockedScenario::UnblockedBeforePollSameTickP,
    );
}

/// 情形 3（绿对照）：
/// 首次与下一拍开头均被阻塞且实际丢 P，下一拍解除阻塞后必须立即发送并按原时点恢复，不得推迟。
#[test]
fn p0_1_unsent_case3_dropped_p_unblock_recovers_without_delay() {
    assert_group(
        "case3_dropped_p_unblock_no_delay",
        BlockedScenario::DroppedPUnblockNoDelay,
    );
}

/// 情形 4（绿对照）：
/// 首次发送已成功，100ms 前等待、100ms 后仅重试被阻塞且含 P 的下一拍开头仍阻塞；
/// 同步解码展示 P 后解除阻塞，必须继续发出该重试，不能当成未发撤回。
#[test]
fn p0_1_unsent_case4_first_sent_only_retry_blocked_not_retracted() {
    assert_group(
        "case4_first_accepted_only_retry_blocked",
        BlockedScenario::FirstAcceptedOnlyRetryBlocked,
    );
}

/// 传输过滤自检（绿对照）：
/// 确认 `EndpointTransport` 仅拒收控制端发出的 `WatchdogStall` 为 `WouldBlock`，不拦截其他控制消息。
#[test]
fn p0_1_unsent_transport_only_rejects_watchdog_stall_as_would_block() {
    assert_transport_only_blocks_watchdog_stall();
}

/// 判定器自检（G1 绿对照）：
/// 篡改恢复、推迟解除后发送、撤回已发后的阻塞重试、提前 100ms 重试或替换错帧均必被拒绝。
#[test]
fn p0_1_unsent_oracle_self_check_rejects_mutations() {
    let valid_c2 = run_trial(BlockedScenario::UnblockedBeforePollSameTickP, 0);
    verify_outcome(&valid_c2).expect("valid case2 must pass");
    let mut bad_c2 = valid_c2.clone();
    bad_c2.client_idr_attempts.pop();
    bad_c2.counts.client_reqs = 0;
    assert!(verify_outcome(&bad_c2).is_err());

    let valid_c3 = run_trial(BlockedScenario::DroppedPUnblockNoDelay, 0);
    verify_outcome(&valid_c3).expect("valid case3 must pass");
    let reject_c3 = |mutate: fn(&mut BlockedOutcome)| {
        let mut m = valid_c3.clone();
        mutate(&mut m);
        assert!(verify_outcome(&m).is_err());
    };
    reject_c3(|m| m.client_idr_attempts.last_mut().expect("last").offset_us += 1_000);
    reject_c3(|m| (m.counts.host_fwd, m.host_fwd_offsets_us) = (0, Vec::new()));
    reject_c3(|m| m.encoded.iter_mut().for_each(|e| e.is_keyframe = false));
    reject_c3(|m| m.presented.last_mut().expect("last").marker ^= 0xDEAD);

    let valid_c4 = run_trial(BlockedScenario::FirstAcceptedOnlyRetryBlocked, 0);
    verify_outcome(&valid_c4).expect("valid case4 must pass");
    let reject_c4 = |mutate: fn(&mut BlockedOutcome)| {
        let mut m = valid_c4.clone();
        mutate(&mut m);
        assert!(verify_outcome(&m).is_err());
    };
    reject_c4(|m| {
        m.client_idr_attempts.pop();
        m.counts.client_reqs = 1;
        m.counts.host_rx = 1;
        m.counts.host_fwd = 1;
        m.host_fwd_offsets_us.pop();
    });
    reject_c4(|m| m.retry_probe.attempts_before_100ms = 1);
    reject_c4(|m| m.retry_probe.attempts_at_100ms = 0);
    reject_c4(|m| m.presented.last_mut().expect("last").marker ^= 0xBEEF);
}
