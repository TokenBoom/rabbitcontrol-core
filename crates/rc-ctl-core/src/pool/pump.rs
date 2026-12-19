//! 会话后台事件泵：消费 `SessionUpdate` / `FileEvent`，同步画面纪元、15s 租约释放与终态清理。

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rc_client_core::session_bridge::SessionUpdate;
use rc_tools::FileEvent;

use super::session::{ManagedSession, SessionLifecycle, UnlockState};

pub(super) fn run_session_event_pump(session: Arc<ManagedSession>) {
    while !session.pump_stop.load(Ordering::Acquire) {
        let mut had_event = false;
        while let Some(upd) = session.handle.try_recv_update() {
            had_event = true;
            let (lock, cv) = &*session.state;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            match upd {
                SessionUpdate::Negotiated {
                    backend, transport, ..
                } => {
                    g.lifecycle = SessionLifecycle::Ready;
                    g.backend = Some(backend);
                    g.transport = Some(transport);
                    g.last_error = None;
                }
                SessionUpdate::DisplaysState {
                    displays,
                    active_display_id,
                } => {
                    g.displays = displays;
                    g.active_display_id = active_display_id;
                }
                SessionUpdate::HostScreenState {
                    locked,
                    login_window,
                    supports_desktop_unlock,
                    no_display_output,
                    no_display_hint,
                    ..
                } => {
                    g.host_locked = locked;
                    g.host_login_window = login_window;
                    g.supports_desktop_unlock = supports_desktop_unlock;
                    g.no_display_output = no_display_output;
                    g.no_display_hint = no_display_hint;
                    if !locked && matches!(g.unlock_state, UnlockState::Verifying) {
                        g.unlock_state = UnlockState::Verified;
                        g.unlock_invalid_password = false;
                        g.unlock_retry_after_secs = None;
                    }
                }
                SessionUpdate::DesktopUnlockResult {
                    ok,
                    already_unlocked,
                    invalid_password,
                    retry_after_secs,
                    error,
                    ..
                } => {
                    if ok || already_unlocked {
                        g.unlock_state = UnlockState::Verified;
                        g.host_locked = false;
                        g.unlock_invalid_password = false;
                        g.unlock_retry_after_secs = None;
                    } else if matches!(g.unlock_state, UnlockState::Verifying) {
                        g.unlock_invalid_password = invalid_password;
                        g.unlock_retry_after_secs =
                            (retry_after_secs > 0).then_some(retry_after_secs);
                        let mut msg = error.unwrap_or_else(|| {
                            if invalid_password {
                                "密码错误，请重试".to_string()
                            } else {
                                "解锁失败".to_string()
                            }
                        });
                        if retry_after_secs > 0 && !msg.contains(&retry_after_secs.to_string()) {
                            msg.push_str(&format!("（请等待 {retry_after_secs} 秒后重试）"));
                        }
                        g.unlock_state = UnlockState::Failed(msg);
                    }
                }
                SessionUpdate::Reconnecting { reason, .. } => {
                    g.lifecycle = SessionLifecycle::Reconnecting;
                    g.last_error = Some(reason);
                    let new_epoch = session.frame_sink.advance_geometry_epoch();
                    while g.observations.current_epoch() < new_epoch {
                        g.observations.advance_epoch();
                    }
                    let released = g.held.release_all();
                    drop(g);
                    for ev in released {
                        session.input.send_input(ev);
                    }
                    cv.notify_all();
                    continue;
                }
                SessionUpdate::Ended {
                    reason, ui_error, ..
                } => {
                    let preempted = ui_error
                        .as_ref()
                        .is_some_and(|u| u.code == "session.preempted");
                    g.lifecycle = if preempted {
                        SessionLifecycle::Preempted
                    } else {
                        SessionLifecycle::Closed
                    };
                    g.last_error = Some(reason);
                    g.observations.clear_all();
                    let released = g.held.release_all();
                    drop(g);
                    for ev in released {
                        session.input.send_input(ev);
                    }
                    session.frame_sink.mark_closed();
                    session.clipboard.mark_closed();
                    session.release_udp_lease_once();
                    let _ = std::fs::remove_dir_all(&session.obs_dir);
                    cv.notify_all();
                    return;
                }
                _ => {}
            }
            cv.notify_all();
        }

        while let Some(fev) = session.handle.try_recv_file_event() {
            had_event = true;
            if let FileEvent::RemoteDir {
                path,
                entries,
                error,
            } = fev
            {
                let (lock, cv) = &*session.state;
                let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
                g.remote_dir_seq = g.remote_dir_seq.saturating_add(1);
                let seq = g.remote_dir_seq;
                g.latest_remote_dir = Some((
                    seq,
                    match error {
                        Some(err) => Err(err),
                        None => Ok((path, entries)),
                    },
                ));
                cv.notify_all();
            }
        }

        let expired = session
            .state
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .held
            .poll_expired(Instant::now());
        for ev in expired {
            session.input.send_input(ev);
        }

        if !had_event {
            std::thread::sleep(Duration::from_millis(15));
        }
    }
}
