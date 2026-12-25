use std::time::{Duration, Instant};

use crate::platform::{PowerActionCapability, PowerActionKind};

use super::{
    CoordinatorEffect, HostPowerCoordinator, HostPowerPhase, HostPowerPolicyContext,
    IncomingPowerRequest,
};

fn base_policy() -> HostPowerPolicyContext {
    HostPowerPolicyContext {
        allow_remote_power: true,
        confirm_remote_power_when_active: true,
        is_locked_or_prelogin: false,
        capability: PowerActionCapability::Supported,
    }
}

fn sample_req(id: &str, action: PowerActionKind, delay_secs: u16) -> IncomingPowerRequest {
    IncomingPowerRequest {
        request_id: id.to_string(),
        requester_device_id: "111222333".to_string(),
        requester_hostname: "MacBook-Pro".to_string(),
        action,
        delay_secs,
        force: false,
    }
}

#[test]
fn rejects_disabled_requires_service_unsupported_and_busy() {
    let now = Instant::now();
    let mut coord = HostPowerCoordinator::new();

    let mut p = base_policy();
    p.allow_remote_power = false;
    assert!(matches!(
        coord
            .on_incoming_request(sample_req("r-dis", PowerActionKind::Reboot, 0), &p, now)
            .as_slice(),
        [CoordinatorEffect::SendAck {
            ok: false,
            status: "rejected",
            code: Some("power_disabled"),
            ..
        }]
    ));

    let mut p = base_policy();
    p.capability = PowerActionCapability::RequiresService {
        detail: "请先安装后台服务".into(),
    };
    assert!(matches!(
        coord
            .on_incoming_request(sample_req("r-svc", PowerActionKind::Reboot, 0), &p, now)
            .as_slice(),
        [CoordinatorEffect::SendAck {
            ok: false,
            status: "rejected",
            code: Some("power_permission_denied"),
            ..
        }]
    ));

    let mut p = base_policy();
    p.capability = PowerActionCapability::Unsupported;
    assert!(matches!(
        coord
            .on_incoming_request(sample_req("r-unsup", PowerActionKind::Shutdown, 0), &p, now)
            .as_slice(),
        [CoordinatorEffect::SendAck {
            ok: false,
            status: "rejected",
            code: Some("power_unsupported"),
            ..
        }]
    ));

    // Active desktop schedules 15s confirm; concurrent request rejected with power_busy.
    let p = base_policy();
    let eff = coord.on_incoming_request(sample_req("r-1", PowerActionKind::Reboot, 0), &p, now);
    assert_eq!(eff.len(), 2);
    assert!(matches!(
        &eff[0],
        CoordinatorEffect::SendAck {
            ok: true,
            status: "scheduled",
            effective_delay_secs: 15,
            ..
        }
    ));
    assert!(matches!(
        &eff[1],
        CoordinatorEffect::ShowConfirmDialog {
            countdown_secs: 15,
            ..
        }
    ));

    let busy = coord.on_incoming_request(sample_req("r-2", PowerActionKind::Shutdown, 0), &p, now);
    assert!(matches!(
        busy.as_slice(),
        [CoordinatorEffect::SendAck {
            ok: false,
            status: "rejected",
            code: Some("power_busy"),
            ..
        }]
    ));
}

#[test]
fn active_desktop_countdown_commit_and_late_cancel_ignored() {
    let t0 = Instant::now();
    let mut coord = HostPowerCoordinator::new();
    let p = base_policy();

    let _ = coord.on_incoming_request(sample_req("r-act", PowerActionKind::Reboot, 5), &p, t0);
    assert!(matches!(
        coord.phase(t0),
        HostPowerPhase::PendingConfirm {
            remaining_secs: 15,
            ..
        }
    ));

    // 5s later -> countdown updates to 10s.
    let upd = coord.tick(t0 + Duration::from_secs(5), true);
    assert!(matches!(
        upd.as_slice(),
        [CoordinatorEffect::UpdateConfirmCountdown {
            remaining_secs: 10,
            ..
        }]
    ));

    // 15s elapsed -> dismiss dialog + send executing + commit execute.
    let commit = coord.tick(t0 + Duration::from_secs(15), true);
    assert_eq!(commit.len(), 3);
    assert!(matches!(
        &commit[0],
        CoordinatorEffect::DismissConfirmDialog { .. }
    ));
    assert!(matches!(
        &commit[1],
        CoordinatorEffect::SendStatus {
            status: "executing",
            ..
        }
    ));
    assert!(matches!(
        &commit[2],
        CoordinatorEffect::CommitExecute {
            action: PowerActionKind::Reboot,
            ..
        }
    ));
    assert!(matches!(
        coord.phase(t0 + Duration::from_secs(15)),
        HostPowerPhase::Committing { .. }
    ));

    // Late cancel after commit MUST be rejected (no cancelled status emitted).
    assert!(coord.cancel_by_controller("r-act").is_empty());
    assert!(coord.cancel_by_host("r-act").is_empty());

    coord.mark_execution_dispatched("r-act");
    assert_eq!(
        coord.phase(t0 + Duration::from_secs(16)),
        HostPowerPhase::Idle
    );
    // Replaying same request_id is deduplicated.
    assert!(coord
        .on_incoming_request(
            sample_req("r-act", PowerActionKind::Reboot, 0),
            &p,
            t0 + Duration::from_secs(16)
        )
        .is_empty());
}

#[test]
fn rechecks_allow_remote_power_at_commit_time_and_supports_dual_cancel() {
    let t0 = Instant::now();
    let mut coord = HostPowerCoordinator::new();
    let p = base_policy();

    // 1. User disables allow_remote_power during countdown -> aborts with power_disabled.
    let _ = coord.on_incoming_request(
        sample_req("r-recheck", PowerActionKind::Shutdown, 0),
        &p,
        t0,
    );
    let aborted = coord.tick(t0 + Duration::from_secs(15), false);
    assert_eq!(aborted.len(), 2);
    assert!(matches!(
        &aborted[0],
        CoordinatorEffect::DismissConfirmDialog { .. }
    ));
    assert!(matches!(
        &aborted[1],
        CoordinatorEffect::SendStatus {
            status: "failed",
            code: Some("power_disabled"),
            ..
        }
    ));
    assert_eq!(
        coord.phase(t0 + Duration::from_secs(15)),
        HostPowerPhase::Idle
    );

    // 2. Host local cancel emits cancelled_by_host.
    let _ = coord.on_incoming_request(sample_req("r-hc", PowerActionKind::Reboot, 0), &p, t0);
    let hc = coord.cancel_by_host("r-hc");
    assert!(matches!(
        hc.as_slice(),
        [
            CoordinatorEffect::DismissConfirmDialog { .. },
            CoordinatorEffect::SendStatus {
                status: "cancelled_by_host",
                code: Some("power_cancelled"),
                ..
            }
        ]
    ));

    // 3. Controller remote cancel emits cancelled_by_controller.
    let _ = coord.on_incoming_request(sample_req("r-cc", PowerActionKind::Reboot, 0), &p, t0);
    let cc = coord.cancel_by_controller("r-cc");
    assert!(matches!(
        cc.as_slice(),
        [
            CoordinatorEffect::DismissConfirmDialog { .. },
            CoordinatorEffect::SendStatus {
                status: "cancelled_by_controller",
                code: Some("power_cancelled"),
                ..
            }
        ]
    ));
}

#[test]
fn locked_or_no_confirm_uses_fast_path_grace_window() {
    let t0 = Instant::now();
    let mut coord = HostPowerCoordinator::new();

    // Locked screen with delay=0 -> 3s grace, no dialog, immediate ack="executing".
    let mut locked = base_policy();
    locked.is_locked_or_prelogin = true;
    let eff = coord.on_incoming_request(
        sample_req("r-lock", PowerActionKind::Reboot, 0),
        &locked,
        t0,
    );
    assert!(matches!(
        eff.as_slice(),
        [CoordinatorEffect::SendAck {
            ok: true,
            status: "executing",
            effective_delay_secs: 3,
            ..
        }]
    ));
    assert!(matches!(
        coord.phase(t0),
        HostPowerPhase::PendingGrace {
            remaining_secs: 3,
            ..
        }
    ));
    let commit = coord.tick(t0 + Duration::from_secs(3), true);
    // ack already sent "executing", so commit only emits CommitExecute.
    assert!(matches!(
        commit.as_slice(),
        [CoordinatorEffect::CommitExecute {
            action: PowerActionKind::Reboot,
            ..
        }]
    ));
    coord.mark_execution_dispatched("r-lock");

    // Active desktop with confirm_remote_power_when_active=false and delay=10 -> no dialog, scheduled 10s.
    let mut no_confirm = base_policy();
    no_confirm.confirm_remote_power_when_active = false;
    let eff2 = coord.on_incoming_request(
        sample_req("r-nc", PowerActionKind::Shutdown, 10),
        &no_confirm,
        t0,
    );
    assert!(matches!(
        eff2.as_slice(),
        [CoordinatorEffect::SendAck {
            ok: true,
            status: "scheduled",
            effective_delay_secs: 10,
            ..
        }]
    ));
    // Controller can cancel during 10s grace window.
    let cc = coord.cancel_by_controller("r-nc");
    assert!(matches!(
        cc.as_slice(),
        [CoordinatorEffect::SendStatus {
            status: "cancelled_by_controller",
            ..
        }]
    ));
}

#[test]
fn fast_path_executing_rejects_cancel_and_covers_confirm_failed_wake_clamp_and_eviction() {
    let t0 = Instant::now();
    let mut coord = HostPowerCoordinator::new();

    // 1) B-2: Once fast-path emits ack="executing" (3s grace), cancel_by_controller & cancel_by_host MUST be rejected.
    let mut locked = base_policy();
    locked.is_locked_or_prelogin = true;
    let eff = coord.on_incoming_request(
        sample_req("r-fast-nocancel", PowerActionKind::Reboot, 0),
        &locked,
        t0,
    );
    assert!(matches!(
        eff.as_slice(),
        [CoordinatorEffect::SendAck {
            ok: true,
            status: "executing",
            effective_delay_secs: 3,
            ..
        }]
    ));
    assert!(coord.cancel_by_controller("r-fast-nocancel").is_empty());
    assert!(coord.cancel_by_host("r-fast-nocancel").is_empty());
    assert!(matches!(
        coord.phase(t0),
        HostPowerPhase::PendingGrace { .. }
    ));

    // next_wake_delay caps at 500ms while remaining > 500ms, returns exact remainder near deadline, and None when Idle.
    assert_eq!(coord.next_wake_delay(t0), Some(Duration::from_millis(500)));
    assert_eq!(
        coord.next_wake_delay(t0 + Duration::from_millis(2_800)),
        Some(Duration::from_millis(200))
    );

    // Commit and mark_execution_failed on ack_already_executing -> empty effects, returns to Idle.
    let commit = coord.tick(t0 + Duration::from_secs(3), true);
    assert!(matches!(
        commit.as_slice(),
        [CoordinatorEffect::CommitExecute { .. }]
    ));
    assert!(coord
        .mark_execution_failed("r-fast-nocancel", "os error")
        .is_empty());
    assert_eq!(
        coord.phase(t0 + Duration::from_secs(3)),
        HostPowerPhase::Idle
    );

    // 2) delay_secs > 300 clamped to 300, confirm_now_by_host(true) -> CommitExecute + mark_execution_failed -> SendStatus("failed")
    let eff_clamp = coord.on_incoming_request(
        sample_req("r-clamp", PowerActionKind::Shutdown, 999),
        &base_policy(),
        t0,
    );
    assert!(matches!(
        eff_clamp.as_slice(),
        [
            CoordinatorEffect::SendAck {
                ok: true,
                status: "scheduled",
                effective_delay_secs: 300,
                ..
            },
            CoordinatorEffect::ShowConfirmDialog {
                countdown_secs: 300,
                ..
            }
        ]
    ));
    assert!(coord
        .next_wake_delay(t0)
        .is_some_and(|d| d <= Duration::from_secs(1)));

    let now_commit = coord.confirm_now_by_host("r-clamp", true);
    assert!(matches!(
        now_commit.as_slice(),
        [
            CoordinatorEffect::DismissConfirmDialog { .. },
            CoordinatorEffect::SendStatus {
                status: "executing",
                ..
            },
            CoordinatorEffect::CommitExecute {
                action: PowerActionKind::Shutdown,
                ..
            }
        ]
    ));
    let failed = coord.mark_execution_failed("r-clamp", "EPERM");
    assert!(matches!(
        failed.as_slice(),
        [CoordinatorEffect::SendStatus {
            status: "failed",
            code: Some("power_failed"),
            ..
        }]
    ));
    assert_eq!(coord.phase(t0), HostPowerPhase::Idle);

    // 3) confirm_now_by_host(false) -> aborts with power_disabled
    let _ = coord.on_incoming_request(
        sample_req("r-now-disabled", PowerActionKind::Reboot, 15),
        &base_policy(),
        t0,
    );
    let aborted = coord.confirm_now_by_host("r-now-disabled", false);
    assert!(matches!(
        aborted.as_slice(),
        [
            CoordinatorEffect::DismissConfirmDialog { .. },
            CoordinatorEffect::SendStatus {
                status: "failed",
                code: Some("power_disabled"),
                ..
            }
        ]
    ));

    // 4) 64-entry recent_finished ring-buffer eviction
    for i in 0..70u32 {
        let id = format!("r-ring-{i}");
        let _ = coord.on_incoming_request(
            sample_req(&id, PowerActionKind::Reboot, 15),
            &base_policy(),
            t0,
        );
        let _ = coord.cancel_by_host(&id);
    }
    // Latest entry is still deduplicated (returns empty)
    assert!(coord
        .on_incoming_request(
            sample_req("r-ring-69", PowerActionKind::Reboot, 15),
            &base_policy(),
            t0,
        )
        .is_empty());
    // Oldest entry ("r-ring-0") was evicted past 64 and is accepted again
    let re_accepted = coord.on_incoming_request(
        sample_req("r-ring-0", PowerActionKind::Reboot, 15),
        &base_policy(),
        t0,
    );
    assert!(matches!(
        re_accepted.as_slice(),
        [CoordinatorEffect::SendAck { ok: true, .. }, ..]
    ));
    let _ = coord.cancel_by_host("r-ring-0");
}
