use std::sync::atomic::Ordering as AtomicOrdering;
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use crate::display_ctrl::{self, DisplayControlMsg};

use super::controller_relay::RelayAckGate;
use super::host_worker::*;
use super::queue::*;
use super::*;

impl HostUpdateWorker {
    fn set_awaiting_relay_timeout(&mut self, timeout: Duration) {
        self.awaiting_relay_timeout = timeout;
    }
}

#[test]
fn semver_parsing_and_ordering() {
    assert!(is_newer_version("0.1.10", "0.1.9"));
    assert!(is_newer_version("v0.2.0", "0.1.99"));
    assert!(is_newer_version("1.0.0", "1.0.0-rc.1"));
    assert!(is_newer_version("1.0.0-rc.2", "1.0.0-rc.1"));
    assert!(!is_newer_version("0.1.9", "0.1.9"));
    assert!(!is_newer_version("0.1.8", "0.1.9"));
    assert!(!is_newer_version("invalid", "0.1.9"));
    assert_eq!(
        SemVer::parse("v0.1.10+abc123"),
        Some(SemVer {
            major: 0,
            minor: 1,
            patch: 10,
            pre: None,
        })
    );
}

#[test]
fn mirror_url_validation_and_application() {
    assert_eq!(sanitize_update_mirror_url("").unwrap(), "");
    assert_eq!(
        sanitize_update_mirror_url("  https://ghproxy.example.com/  ").unwrap(),
        "https://ghproxy.example.com/"
    );
    assert!(sanitize_update_mirror_url("http://insecure.example.com").is_err());
    assert!(sanitize_update_mirror_url("https://bad host/").is_err());
    assert!(sanitize_update_mirror_url("https://user@evil.com/").is_err());
    assert!(sanitize_update_mirror_url("https://?foo=bar").is_err());
    assert!(sanitize_update_mirror_url("https://#frag").is_err());
    assert!(sanitize_update_mirror_url("https://:443/").is_err());
    assert!(sanitize_update_mirror_url("https://{url}").is_err());
    assert!(sanitize_update_mirror_url("https://evil.com\\target.com/").is_err());
    assert!(sanitize_update_mirror_url("https://mirror.example.com#frag").is_err());
    assert!(validate_update_https_url("https://example.com:+443/a.dmg").is_err());
    assert!(validate_update_https_url("https://[not-an-ipv6]/a.dmg").is_err());
    assert!(validate_update_https_url("https://[::1]:8443/a.dmg").is_ok());
    assert!(validate_update_https_url("https://github.com/{foo}").is_err());
    assert!(validate_update_https_url("https://https://github.com/a").is_err());

    let target = "https://github.com/TokenBoom/rabbitcontrol-macos/releases/download/v0.1.10/RabbitControl-0.1.10-arm64.dmg";
    assert_eq!(apply_mirror_prefix("", target).unwrap(), target);
    assert_eq!(
        apply_mirror_prefix("https://mirror.test", target).unwrap(),
        format!("https://mirror.test/{target}")
    );
    assert_eq!(
        apply_mirror_prefix("https://mirror.test/proxy?u={url}", target).unwrap(),
        format!("https://mirror.test/proxy?u={target}")
    );
}

#[test]
fn parse_github_release_and_attach_sha256sums() {
    let json = r####"{
        "tag_name": "v0.1.10",
        "name": "RabbitControl v0.1.10",
        "body": "### 更新内容\n- 检查更新与远程更新",
        "published_at": "2026-11-26T08:00:00Z",
        "html_url": "https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.1.10",
        "assets": [
            {
                "name": "RabbitControl-0.1.10-arm64.dmg",
                "browser_download_url": "https://github.com/TokenBoom/rabbitcontrol-macos/releases/download/v0.1.10/RabbitControl-0.1.10-arm64.dmg",
                "size": 10485760
            },
            {
                "name": "RabbitControl-0.1.10-x86_64.dmg",
                "browser_download_url": "https://github.com/TokenBoom/rabbitcontrol-macos/releases/download/v0.1.10/RabbitControl-0.1.10-x86_64.dmg",
                "size": 11534336
            },
            {
                "name": "SHA256SUMS.txt",
                "browser_download_url": "https://github.com/TokenBoom/rabbitcontrol-macos/releases/download/v0.1.10/SHA256SUMS.txt",
                "size": 200
            },
            {
                "name": "../evil.dmg",
                "browser_download_url": "https://github.com/evil.dmg",
                "size": 100
            }
        ]
    }"####;
    let mut rel = parse_github_release_json(json).unwrap();
    assert_eq!(rel.version, "0.1.10");
    assert_eq!(rel.assets.len(), 3); // ../evil.dmg stripped

    let h1 = "a".repeat(64);
    let h2 = "b".repeat(64);
    let sums =
        format!("{h1}  RabbitControl-0.1.10-arm64.dmg\n{h2} *RabbitControl-0.1.10-x86_64.dmg\n");
    attach_sha256sums(&mut rel, &sums);

    let arm = select_asset_for_target(&rel, "macos", "aarch64").unwrap();
    assert_eq!(arm.name, "RabbitControl-0.1.10-arm64.dmg");
    assert_eq!(arm.sha256.as_deref(), Some(h1.as_str()));

    let x64 = select_asset_for_target(&rel, "macos", "x86_64").unwrap();
    assert_eq!(x64.name, "RabbitControl-0.1.10-x86_64.dmg");
    assert_eq!(x64.sha256.as_deref(), Some(h2.as_str()));
    assert!(constant_time_eq_hex(&h1, &h1.to_ascii_uppercase()));
    assert!(!constant_time_eq_hex(&h1, &h2));
}

#[test]
fn host_update_worker_rejects_guest_and_validates_relay_chunks() {
    let mut worker = HostUpdateWorker::new();
    // Guest session must always be rejected fail-closed.
    worker.handle_message(
        DisplayControlMsg::UpdateTrigger {
            target_version: "0.1.10".to_string(),
            download_url: "https://github.com/example.dmg".to_string(),
            expected_sha256: "a".repeat(64),
            asset_name: "RabbitControl-0.1.10-arm64.dmg".to_string(),
            mirror_url: String::new(),
            relay_fallback_allowed: true,
            request_id: 1,
        },
        false,
    );
    let out = worker.poll_outgoing();
    assert_eq!(out.len(), 1);
    assert!(matches!(
        out[0],
        DisplayControlMsg::UpdateStatus {
            stage: UpdateStage::Failed,
            ..
        }
    ));

    // Relay receiver runs off the media loop, rejects mismatched SHA-256, and cleans up temp file.
    let payload = b"fake-dmg-content";
    let wrong_hash = "0".repeat(64);
    worker.awaiting_relay = Some(AwaitingRelayMeta {
        target_version: "0.1.10".to_string(),
        asset_name: "RabbitControl-0.1.10-arm64.dmg".to_string(),
        expected_sha256: wrong_hash.clone(),
        request_id: 7,
        armed_at: Instant::now(),
    });
    worker.handle_message(
        DisplayControlMsg::UpdateChunkBegin {
            target_version: "0.1.10".to_string(),
            asset_name: "RabbitControl-0.1.10-arm64.dmg".to_string(),
            total_bytes: payload.len() as u64,
            expected_sha256: wrong_hash,
        },
        true,
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut begin_out = Vec::new();
    while begin_out.is_empty() && Instant::now() < deadline {
        begin_out.extend(worker.poll_outgoing());
        if begin_out.is_empty() {
            thread::sleep(Duration::from_millis(5));
        }
    }
    assert!(matches!(
        begin_out.as_slice(),
        [DisplayControlMsg::UpdateChunkAck { next_offset: 0 }]
    ));
    let tmp_path = worker.last_relay_path.clone().unwrap();
    assert!(tmp_path.exists());

    worker.handle_message(
        DisplayControlMsg::UpdateChunkData {
            offset: 0,
            data_base64: display_ctrl::base64_encode(payload),
        },
        true,
    );
    worker.handle_message(DisplayControlMsg::UpdateChunkEnd, true);

    let end_deadline = Instant::now() + Duration::from_secs(2);
    let mut saw_failed = false;
    while Instant::now() < end_deadline {
        for msg in worker.poll_outgoing() {
            if matches!(
                msg,
                DisplayControlMsg::UpdateStatus {
                    stage: UpdateStage::Failed,
                    ..
                }
            ) {
                saw_failed = true;
            }
        }
        if saw_failed && !tmp_path.exists() && !worker.is_task_running() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(saw_failed, "corrupt SHA-256 relay must emit Failed");
    assert!(
        !tmp_path.exists(),
        "corrupt relay temp file must be cleaned up"
    );
    assert!(!worker.is_task_running());
}

#[test]
fn parse_github_release_sanitizes_malicious_html_url() {
    let json = r#"{"tag_name":"v0.1.10","html_url":"javascript:alert(1)","assets":[]}"#;
    let rel = parse_github_release_json(json).unwrap();
    assert_eq!(rel.html_url, "");
}

#[test]
fn controller_relay_ignores_unarmed_host_request() {
    let mut relay = ControllerUpdateRelay::new();
    relay.maybe_start_relay_for_host_request();
    let (msgs, progs) = relay.poll();
    assert!(msgs.is_empty());
    assert!(progs.is_empty());

    // Forged future ACK beyond sent_offset must be ignored so sliding window cannot be bypassed.
    let gate = RelayAckGate::new();
    gate.set_acked(u64::MAX);
    assert_eq!(gate.state.lock().unwrap().acked_offset, 0);
    gate.note_sent(65_536);
    gate.set_acked(131_072);
    assert_eq!(gate.state.lock().unwrap().acked_offset, 0);
    gate.set_acked(65_536);
    assert_eq!(gate.state.lock().unwrap().acked_offset, 65_536);
}

#[test]
fn host_update_global_lock_and_phase_cas_prevent_concurrent_install() {
    let shared = Arc::new(HostUpdateGlobalLock::new());
    let (gen1, _cancel1) = shared.try_acquire().unwrap();
    assert!(shared.try_enter_installing(gen1));
    assert!(shared.is_installing());
    // Once installing, cancel from same or different generation must report AlreadyInstalling.
    assert!(matches!(
        shared.try_cancel_for_gen(gen1),
        CancelAttempt::AlreadyInstalling
    ));
    assert!(matches!(
        shared.try_cancel_for_gen(999),
        CancelAttempt::AlreadyInstalling
    ));
    shared.release(gen1);
    assert!(!shared.is_worker_alive());

    let (gen2, cancel2) = shared.try_acquire().unwrap();
    assert!(matches!(
        shared.try_cancel_for_gen(gen2),
        CancelAttempt::Cancelled
    ));
    assert!(cancel2.load(AtomicOrdering::Acquire));
    // Once cancelled, entering install must fail atomically.
    assert!(!shared.try_enter_installing(gen2));
    assert!(shared.is_cancelled(gen2));
    shared.release(gen2);

    // Cross-instance process lock: if another HostUpdateWorker instance holds the lock,
    // a newly constructed HostUpdateWorker must observe is_task_running() == true and reject triggers,
    // and calling UpdateCancel on w2 must NOT cancel w1's task or emit a bogus cancelled status.
    let (gen3, _cancel3) = shared.try_acquire().unwrap();
    let mut guard = WorkerAliveGuard::new(Arc::clone(&shared), gen3);
    let mut w2 = HostUpdateWorker::with_lock(Arc::clone(&shared));
    assert!(w2.is_task_running());
    w2.handle_message(DisplayControlMsg::UpdateCancel, true);
    assert!(w2.poll_outgoing().is_empty());
    assert!(!shared.is_cancelled(gen3));
    w2.handle_message(
        DisplayControlMsg::UpdateTrigger {
            target_version: "0.1.10".to_string(),
            download_url: "https://github.com/TokenBoom/rabbitcontrol-macos/releases/download/v0.1.10/RabbitControl-0.1.10-arm64.dmg".to_string(),
            expected_sha256: "a".repeat(64),
            asset_name: "RabbitControl-0.1.10-arm64.dmg".to_string(),
            mirror_url: String::new(),
            relay_fallback_allowed: true,
            request_id: 10,
        },
        true,
    );
    let out = w2.poll_outgoing();
    assert_eq!(out.len(), 1);
    assert!(matches!(
        out[0],
        DisplayControlMsg::UpdateStatus {
            stage: UpdateStage::Failed,
            ..
        }
    ));
    // Idle UpdateChunkAbort must be ignored and not emit Failed.
    guard.release();
    assert!(!w2.is_task_running());
    w2.handle_message(
        DisplayControlMsg::UpdateChunkAbort {
            reason: "late".to_string(),
        },
        true,
    );
    assert!(w2.poll_outgoing().is_empty());

    // Guest spam coalescing: flooding guest requests produces at most 1 queued rejection.
    for _ in 0..100 {
        w2.handle_message(DisplayControlMsg::UpdateCancel, false);
    }
    assert_eq!(w2.poll_outgoing().len(), 1);

    // UpdateCancel racing with buffered DirectDownloadFailedForRelay must cancel cleanly instead of resurrecting Relaying.
    let (ev_tx, ev_rx) = mpsc::channel::<HostWorkerEvent>();
    w2.owned_gen = 42;
    w2.active_request_id = 42;
    w2.busy = true;
    w2.events_rx = Some(ev_rx);
    let relay_status = progress_to_msg(
        UpdateProgress {
            stage: UpdateStage::Relaying,
            progress_pct: 0,
            downloaded_bytes: 0,
            total_bytes: 0,
            target_version: "0.1.10".to_string(),
            message: "fallback".to_string(),
            need_controller_relay: true,
            error: None,
        },
        42,
    );
    ev_tx
        .send(HostWorkerEvent::DirectDownloadFailedForRelay {
            status: relay_status,
            meta: AwaitingRelayMeta {
                target_version: "0.1.10".to_string(),
                asset_name: "RabbitControl-0.1.10-arm64.dmg".to_string(),
                expected_sha256: "a".repeat(64),
                request_id: 42,
                armed_at: Instant::now(),
            },
        })
        .unwrap();
    w2.handle_message(DisplayControlMsg::UpdateCancel, true);
    let cancel_out = w2.poll_outgoing();
    assert!(!w2.has_active_or_pending_relay());
    assert_eq!(cancel_out.len(), 1);
    assert!(matches!(
        cancel_out[0],
        DisplayControlMsg::UpdateStatus {
            stage: UpdateStage::Failed,
            need_controller_relay: false,
            request_id: 42,
            ..
        }
    ));

    // Preemption case: worker released alive_guard BEFORE sending DirectDownloadFailedForRelay,
    // and UpdateCancel arrives while events_rx is still empty.
    let (ev_tx2, ev_rx2) = mpsc::channel::<HostWorkerEvent>();
    w2.owned_gen = 43;
    w2.active_request_id = 43;
    w2.busy = true;
    w2.saw_terminal_or_install = false;
    w2.relay_target_version = "0.1.10".to_string();
    w2.events_rx = Some(ev_rx2);
    w2.handle_message(DisplayControlMsg::UpdateCancel, true);
    // Late send from resumed worker must fail because events_rx was dropped on cancel.
    assert!(ev_tx2
        .send(HostWorkerEvent::DirectDownloadFailedForRelay {
            status: progress_to_msg(
                UpdateProgress {
                    stage: UpdateStage::Relaying,
                    progress_pct: 0,
                    downloaded_bytes: 0,
                    total_bytes: 0,
                    target_version: "0.1.10".to_string(),
                    message: "late-fallback".to_string(),
                    need_controller_relay: true,
                    error: None,
                },
                43,
            ),
            meta: AwaitingRelayMeta {
                target_version: "0.1.10".to_string(),
                asset_name: "RabbitControl-0.1.10-arm64.dmg".to_string(),
                expected_sha256: "a".repeat(64),
                request_id: 43,
                armed_at: Instant::now(),
            },
        })
        .is_err());
    let cancel_out2 = w2.poll_outgoing();
    assert!(!w2.has_active_or_pending_relay());
    assert_eq!(cancel_out2.len(), 1);
    assert!(matches!(
        cancel_out2[0],
        DisplayControlMsg::UpdateStatus {
            stage: UpdateStage::Failed,
            need_controller_relay: false,
            request_id: 43,
            ..
        }
    ));

    // Buffered WorkerDone in events_rx must be drained before start_trigger so immediate retry is not rejected as busy.
    let (ev_tx3, ev_rx3) = mpsc::channel::<HostWorkerEvent>();
    w2.busy = true;
    w2.owned_gen = 44;
    w2.events_rx = Some(ev_rx3);
    ev_tx3.send(HostWorkerEvent::WorkerDone).unwrap();
    w2.handle_message(
        DisplayControlMsg::UpdateTrigger {
            target_version: "0.1.10".to_string(),
            download_url: "https://github.com/TokenBoom/rabbitcontrol-macos/releases/download/v0.1.10/RabbitControl-0.1.10-arm64.dmg".to_string(),
            expected_sha256: "a".repeat(64),
            asset_name: "RabbitControl-0.1.10-arm64.dmg".to_string(),
            mirror_url: String::new(),
            relay_fallback_allowed: true,
            request_id: 45,
        },
        true,
    );
    let retry_out = w2.poll_outgoing();
    // No platform update hooks in core unit tests, so it reaches can_self_update() rejection,
    // NOT the stale "被控端当前已有更新任务正在进行" busy error.
    assert_eq!(retry_out.len(), 1);
    match &retry_out[0] {
        DisplayControlMsg::UpdateStatus {
            stage: UpdateStage::Failed,
            message,
            request_id,
            ..
        } => {
            assert_eq!(*request_id, 45);
            assert!(
                !message.contains("已有更新任务正在进行"),
                "stale busy state must be drained before retry: {message}"
            );
        }
        other => panic!("unexpected retry status: {other:?}"),
    }

    // UpdateChunkAbort arriving after a buffered host relay Failed + WorkerDone must preserve the real host diagnostic.
    let (ev_tx4, ev_rx4) = mpsc::channel::<HostWorkerEvent>();
    let (cmd_tx4, _cmd_rx4) = mpsc::sync_channel::<RelayRxCmd>(4);
    w2.busy = true;
    w2.relay_cmd_tx = Some(cmd_tx4);
    w2.events_rx = Some(ev_rx4);
    ev_tx4
        .send(HostWorkerEvent::Outbound(fail_status_msg(
            46,
            "0.1.10",
            "real-disk-full-error",
            "real-disk-full-error",
        )))
        .unwrap();
    ev_tx4.send(HostWorkerEvent::WorkerDone).unwrap();
    w2.handle_message(
        DisplayControlMsg::UpdateChunkAbort {
            reason: "generic-abort".to_string(),
        },
        true,
    );
    let abort_out = w2.poll_outgoing();
    assert_eq!(abort_out.len(), 1);
    match &abort_out[0] {
        DisplayControlMsg::UpdateStatus {
            stage: UpdateStage::Failed,
            message,
            request_id,
            ..
        } => {
            assert_eq!(*request_id, 46);
            assert_eq!(message, "real-disk-full-error");
        }
        other => panic!("unexpected abort status: {other:?}"),
    }

    // PendingUpdateTxQueue coalesces cumulative ACKs and preserves critical terminal statuses under backpressure.
    let mut q = PendingUpdateTxQueue::new();
    for i in 1..=500u64 {
        q.enqueue(&DisplayControlMsg::UpdateChunkAck { next_offset: i }, true);
    }
    assert_eq!(q.entries.len(), 1);
    for i in 0..100u8 {
        q.enqueue(
            &progress_to_msg(
                UpdateProgress {
                    stage: UpdateStage::Relaying,
                    progress_pct: i.min(90),
                    downloaded_bytes: u64::from(i),
                    total_bytes: 100,
                    target_version: "0.1.10".to_string(),
                    message: "progress".to_string(),
                    need_controller_relay: false,
                    error: None,
                },
                47,
            ),
            true,
        );
    }
    assert!(q.entries.len() <= MAX_HOST_PENDING_UPDATE_TX);
    // Critical status must still be enqueued even when queue is full of progress frames.
    assert!(q.enqueue(
        &fail_status_msg(47, "0.1.10", "critical-err", "critical-err"),
        true
    ));
    assert!(q.entries.len() <= MAX_HOST_PENDING_UPDATE_TX);
    let mut flushed = Vec::new();
    while !q.is_empty() {
        q.flush::<(), _, _>(
            8,
            |p| {
                flushed.push(display_ctrl::decode_display_ctrl(&p).unwrap());
                Ok(())
            },
            |_| false,
        );
    }
    assert!(flushed
        .iter()
        .any(|m| matches!(m, DisplayControlMsg::UpdateChunkAck { next_offset: 500 })));
    assert!(flushed.iter().any(|m| matches!(
        m,
        DisplayControlMsg::UpdateStatus {
            stage: UpdateStage::Failed,
            ..
        }
    )));
}

/// #46 #8 回归：
/// 1) 被控端 `awaiting_relay` 超时自动清空并上报 `Failed`，拒绝迟到 `UpdateChunkBegin`；
/// 2) 控制端已确认请求因 `relay_fallback_allowed == false` 或非法 `mirror_url` 提前返回时，
///    主动输出 `UpdateChunkAbort` + 本地 `Failed`，不令被控端永久滞留。
#[test]
fn updater_awaiting_relay_timeout_and_controller_early_abort() {
    let lock = Arc::new(HostUpdateGlobalLock::new());
    let mut worker = HostUpdateWorker::with_lock(lock);
    worker.set_awaiting_relay_timeout(Duration::from_millis(10));
    worker.active_request_id = 99;
    worker.relay_target_version = "0.2.74".to_string();
    worker.awaiting_relay = Some(AwaitingRelayMeta {
        target_version: "0.2.74".to_string(),
        asset_name: "RabbitControl-0.2.74-arm64.dmg".to_string(),
        expected_sha256: "a".repeat(64),
        request_id: 99,
        armed_at: Instant::now() - Duration::from_millis(20),
    });

    let out = worker.poll_outgoing();
    assert!(!worker.has_active_or_pending_relay());
    assert_eq!(worker.active_request_id, 0);
    assert!(worker.relay_target_version.is_empty());
    assert_eq!(out.len(), 1);
    assert!(matches!(
        &out[0],
        DisplayControlMsg::UpdateStatus {
            stage: UpdateStage::Failed,
            request_id: 99,
            ..
        }
    ));

    // 超时后迟到的 UpdateChunkBegin 必须被拒绝（不得复用已过期的 awaiting_relay）
    worker.handle_message(
        DisplayControlMsg::UpdateChunkBegin {
            target_version: "0.2.74".to_string(),
            asset_name: "RabbitControl-0.2.74-arm64.dmg".to_string(),
            total_bytes: 128,
            expected_sha256: "a".repeat(64),
        },
        true,
    );
    let late_out = worker.poll_outgoing();
    assert_eq!(late_out.len(), 1);
    assert!(matches!(
        &late_out[0],
        DisplayControlMsg::UpdateStatus {
            stage: UpdateStage::Failed,
            request_id: 0,
            ..
        }
    ));

    // awaiting_relay 期间收到非法参数的 UpdateTrigger 必须同步清理 active_request_id 与 relay_target_version
    worker.active_request_id = 100;
    worker.relay_target_version = "0.2.74".to_string();
    worker.awaiting_relay = Some(AwaitingRelayMeta {
        target_version: "0.2.74".to_string(),
        asset_name: "RabbitControl-0.2.74-arm64.dmg".to_string(),
        expected_sha256: "a".repeat(64),
        request_id: 100,
        armed_at: Instant::now(),
    });
    worker.handle_message(
        DisplayControlMsg::UpdateTrigger {
            target_version: "not-a-semver".to_string(),
            download_url:
                "https://github.com/TokenBoom/rabbitcontrol-macos/releases/download/v0.2.74/app.dmg"
                    .to_string(),
            expected_sha256: "bad".to_string(),
            asset_name: "../evil.dmg".to_string(),
            mirror_url: String::new(),
            relay_fallback_allowed: true,
            request_id: 101,
        },
        true,
    );
    assert!(!worker.has_active_or_pending_relay());
    assert_eq!(worker.active_request_id, 0);
    assert!(worker.relay_target_version.is_empty());
    let invalid_out = worker.poll_outgoing();
    assert_eq!(invalid_out.len(), 1);
    assert!(matches!(
        &invalid_out[0],
        DisplayControlMsg::UpdateStatus {
            stage: UpdateStage::Failed,
            request_id: 101,
            ..
        }
    ));

    // 控制端：relay_fallback_allowed == false 时主动发 UpdateChunkAbort + LocalProgress(Failed)
    let mut relay = ControllerUpdateRelay::new();
    relay.arm_confirmed_request(RemoteUpdateRequest {
        target_version: "0.2.74".to_string(),
        download_url:
            "https://github.com/TokenBoom/rabbitcontrol-macos/releases/download/v0.2.74/app.dmg"
                .to_string(),
        expected_sha256: "a".repeat(64),
        asset_name: "app.dmg".to_string(),
        mirror_url: String::new(),
        relay_fallback_allowed: false,
    });
    relay.maybe_start_relay_for_host_request();
    assert!(!relay.is_active());
    let (msgs, progs) = relay.poll();
    assert_eq!(msgs.len(), 1);
    assert!(matches!(
        msgs[0],
        DisplayControlMsg::UpdateChunkAbort { .. }
    ));
    assert_eq!(progs.len(), 1);
    assert_eq!(progs[0].stage, UpdateStage::Failed);

    // 控制端：非法 mirror_url 同样主动发 UpdateChunkAbort + LocalProgress(Failed)
    relay.arm_confirmed_request(RemoteUpdateRequest {
        target_version: "0.2.74".to_string(),
        download_url:
            "https://github.com/TokenBoom/rabbitcontrol-macos/releases/download/v0.2.74/app.dmg"
                .to_string(),
        expected_sha256: "a".repeat(64),
        asset_name: "app.dmg".to_string(),
        mirror_url: "http://insecure.example.com".to_string(),
        relay_fallback_allowed: true,
    });
    relay.maybe_start_relay_for_host_request();
    assert!(!relay.is_active());
    let (msgs2, progs2) = relay.poll_bounded(0);
    assert!(
        msgs2.is_empty(),
        "max_outbound=0 应遵守背压上限不提前弹出 Outbound"
    );
    assert!(progs2.is_empty());
    let (msgs3, progs3) = relay.poll_bounded(4);
    assert_eq!(msgs3.len(), 1);
    assert!(matches!(
        msgs3[0],
        DisplayControlMsg::UpdateChunkAbort { .. }
    ));
    assert_eq!(progs3.len(), 1);
    assert_eq!(progs3[0].stage, UpdateStage::Failed);
}

#[test]
fn updater_anti_downgrade_and_package_verifier_enforce_security_invariants() {
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    use sha2::{Digest, Sha256};

    // 1) 防降级校验：严格拒绝降级与同版本，仅放行更高版本
    assert!(HostUpdateWorker::check_anti_downgrade("0.2.75", "0.2.74").is_ok());
    assert!(HostUpdateWorker::check_anti_downgrade("0.2.74", "0.2.74").is_err());
    assert!(HostUpdateWorker::check_anti_downgrade("0.2.73", "0.2.74").is_err());
    assert!(HostUpdateWorker::check_anti_downgrade("bad", "0.2.74").is_err());

    // 2) verify_file_sha256_and_ecdsa_p256 正常验签 + 篡改拒绝
    let tmp = std::env::temp_dir().join(format!(
        "rc-upd-verify-{}.bin",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let payload = b"rabbitcontrol-signed-update-package-v0.2.75";
    std::fs::write(&tmp, payload).unwrap();
    let sha_hex = encode_hex_lower(&Sha256::digest(payload));

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let mut signed_msg = Vec::new();
    signed_msg.extend_from_slice(UPDATE_PACKAGE_SIGNATURE_DOMAIN);
    signed_msg.extend_from_slice(sha_hex.as_bytes());
    let sig = kp.sign(&rng, &signed_msg).unwrap();

    verify_file_sha256_and_ecdsa_p256(&tmp, &sha_hex, sig.as_ref(), kp.public_key().as_ref())
        .expect("valid sha256 + ecdsa p256 signature must verify");

    // 篡改签名必须失败
    let mut bad_sig = sig.as_ref().to_vec();
    bad_sig[0] ^= 0xFF;
    assert!(
        verify_file_sha256_and_ecdsa_p256(&tmp, &sha_hex, &bad_sig, kp.public_key().as_ref())
            .is_err()
    );

    // 错误 SHA-256 必须失败
    assert!(verify_file_sha256_and_ecdsa_p256(
        &tmp,
        &"0".repeat(64),
        sig.as_ref(),
        kp.public_key().as_ref()
    )
    .is_err());

    // 3) run_host_install_and_report 在注册验签器返回 Err 时必须立即删包并回报 Failed
    struct RejectVerifier;
    impl UpdatePackageVerifier for RejectVerifier {
        fn verify_package(
            &self,
            _pkg_path: &std::path::Path,
            _expected_sha256: &str,
            _target_version: &str,
        ) -> Result<(), String> {
            Err("mock signature rejected".to_string())
        }
    }
    struct TestVerifierGuard(Option<Arc<dyn UpdatePackageVerifier>>);
    impl Drop for TestVerifierGuard {
        fn drop(&mut self) {
            let mut slot = super::verify::TEST_VERIFIER_OVERRIDE
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *slot = self.0.take();
        }
    }
    let _verifier_guard = {
        let mut slot = super::verify::TEST_VERIFIER_OVERRIDE
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        TestVerifierGuard(slot.replace(Arc::new(RejectVerifier)))
    };
    let (tx, rx) = std::sync::mpsc::channel();
    super::host_relay::run_host_install_and_report(&tx, &tmp, &sha_hex, "0.2.75", 7);
    drop(_verifier_guard);

    assert!(
        !tmp.exists(),
        "failed package verification must delete temp update package immediately"
    );
    let events: Vec<_> = rx.try_iter().collect();
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            super::host_worker::HostWorkerEvent::Outbound(DisplayControlMsg::UpdateStatus {
                stage: UpdateStage::Failed,
                error: Some(err),
                ..
            }) if err.contains("mock signature rejected")
        )),
        "expected UpdateStatus(Failed) from rejected verifier"
    );
}
