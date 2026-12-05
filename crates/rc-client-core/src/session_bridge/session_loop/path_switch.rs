use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use rc_session::proto::{BitrateReason, ControlMessage};

use crate::app_prefs::ConnectionMode;
use crate::debug_log::{
    is_debug_log_enabled, log_p2p_event, secret_fingerprint_hex4, DebugLogRole,
};
use crate::hud::HudSnapshot;
use crate::nat::NatType;
use crate::net_iface::{discover_interfaces, InterfaceKind, InterfaceSnapshot, LocalInterface};
use crate::p2p::{P2pCandidates, P2pRole, PunchBudgetConfig, SharedPunchRateBudget};
use crate::relay_transport::{E2eeRelayTransport, RelayE2eeMode, RelayRole, TcpRelayTransport};
use crate::signal_client::ConnectGrant;
use crate::switchable_transport::{
    CandidateTransport, HysteresisConfig, HysteresisDecision, SwitchControlMsg, SwitchHandle,
    TransportPathKind, DEFAULT_SWITCH_STAGE_TIMEOUT,
};
use crate::tcp_p2p::{self, TcpP2pCandidates, DEFAULT_TCP_MTLS_TIMEOUT, DEFAULT_TCP_PUNCH_TIMEOUT};

use super::super::connect::BgP2pUpgradeMsg;
use super::super::diagnostics::stage_name_for_path_kind;
use super::super::display_ctrl::sample_hud_with_loss_window;
use super::super::routing::{
    dial_p2p_dual_track_with_snapshot, is_wan_p2p_switch_from_tcp, prepare_peer_mtls_bundle,
    prepare_reprobe_physical_udp, resolve_reprobe_local_udp_binding, resolve_switch_rtt_us,
    sync_direct_bwe_ctrl_on_path_switch_seeded, sync_relay_rtt_ctrl_for_path, DirectBweSwitchSeed,
    DualTrackUdpDialConfig, PreProbedTrackB, ReprobePhysicalUdpPrep, P2P_SWITCH_BW_PROBE_HOLD,
    WAN_P2P_SWITCH_STARTUP_CAP_BPS,
};
use super::super::tcp_routing::probe_tcp_p2p_with_physical_policy_with_snapshot;
use super::super::types::SessionUpdate;
use super::SessionLoopState;

impl SessionLoopState<'_> {
    /// 驱动运行期多路径无缝切换状态机（网络变化感知、事件上报、后台升级/降级/重探回收、滞回评估）。
    pub(in crate::session_bridge) fn pump_runtime_path_switching(&mut self) {
        self.poll_network_change_generations();
        let Some(sw_h) = self.switch_handle.clone() else {
            return;
        };

        self.drain_switch_path_events(&sw_h);
        self.drain_switch_control_and_completions(&sw_h);
        self.poll_switch_background_workers(&sw_h);
        self.evaluate_path_hysteresis(&sw_h);
    }

    pub(in crate::session_bridge) fn poll_network_change_generations(&mut self) {
        let cur_ext_gen = self.external_network_gen.load(Ordering::Acquire);
        let cur_sig_gen = self
            .cfg
            .signal_client
            .as_ref()
            .map_or(0, |sc| sc.network_generation());
        if cur_ext_gen != self.last_seen_external_network_gen
            || cur_sig_gen != self.last_seen_signal_network_gen
        {
            let prev_ext = self.last_seen_external_network_gen;
            let prev_sig = self.last_seen_signal_network_gen;
            self.last_seen_external_network_gen = cur_ext_gen;
            self.last_seen_signal_network_gen = cur_sig_gen;
            if let Some(ref bg_cancel) = self.bg_p2p_cancel_slot {
                bg_cancel.store(true, Ordering::Release);
            }
            if let Some(up_rx) = self.bg_p2p_upgrade_rx.take() {
                if let Ok(BgP2pUpgradeMsg {
                    outcome: Ok(stale_cand),
                    ..
                }) = up_rx.try_recv()
                {
                    crate::switchable_transport::reap_transport_async(stale_cand.transport);
                }
            }
            self.bg_p2p_inflight_kind = None;
            let reset_accepted = self.path_monitor.on_network_changed(Instant::now());
            self.path_monitor.set_udp_blocked(false);
            if reset_accepted {
                self.next_reprobe_uses_net_change_budget = true;
            }
            self.record_diag_network_changed();
            if is_debug_log_enabled() {
                let sid = self
                    .cfg
                    .relay_grant
                    .as_ref()
                    .map_or("-", |g| g.session_id.as_str());
                log_p2p_event(
                    DebugLogRole::Client,
                    sid,
                    "SWITCH",
                    &format!(
                        "action=network_changed ext_gen={prev_ext}->{cur_ext_gen} sig_gen={prev_sig}->{cur_sig_gen} active={}",
                        self.active_path_kind.as_label()
                    ),
                );
            }
        }
    }

    pub(in crate::session_bridge) fn drain_switch_path_events(&mut self, sw_h: &SwitchHandle) {
        for ev in sw_h.drain_path_events() {
            let prev_kind = self.active_path_kind;
            self.transport_label = ev.label;
            self.active_backend_suffix = ev.backend_suffix;
            self.mtls_active = ev.mtls_active;
            self.peer_cert_fingerprint = ev.peer_cert_fingerprint.clone();
            self.active_path_kind = ev.kind;
            if is_debug_log_enabled() {
                let sid = self
                    .cfg
                    .relay_grant
                    .as_ref()
                    .map_or("-", |g| g.session_id.as_str());
                log_p2p_event(
                    DebugLogRole::Client,
                    sid,
                    "SWITCH",
                    &format!(
                        "action=committed from={} to={} rtt_us={} mtls={}",
                        prev_kind.as_label(),
                        ev.kind.as_label(),
                        ev.rtt_us,
                        u8::from(ev.mtls_active),
                    ),
                );
            }
            // 切径提交后立刻清空旧路径 Probe RTT 窗口并刷新传输统计缓存，避免旧 TCP Relay 高 RTT 拖尾污染新路径。
            self.client.on_transport_path_switched();
            let now = Instant::now();
            // 优先取底层 QUIC 实时 SRTT 与 Host 侧 `transport_rtt_us()` 对齐，避免应用层 HealthPing 调度抖动造成边界分歧。
            let switch_rtt_us = resolve_switch_rtt_us(self.client.net_stats().rtt_us, ev.rtt_us);
            let was_tcp_rate_controlled = matches!(
                prev_kind,
                TransportPathKind::Relay | TransportPathKind::TcpP2p
            );
            let wan_p2p_from_tcp =
                is_wan_p2p_switch_from_tcp(prev_kind, self.active_path_kind, switch_rtt_us);
            if wan_p2p_from_tcp {
                self.suppress_initial_bw_probe = true;
                self.bw_probe_hold_until = None;
            } else {
                self.suppress_initial_bw_probe = false;
                self.bw_probe_hold_until = (self.active_path_kind == TransportPathKind::P2p)
                    .then(|| now + P2P_SWITCH_BW_PROBE_HOLD);
            }
            let mut cur_neg = self.client.negotiated().unwrap_or(self.negotiated);
            cur_neg.width = self.hud_width;
            cur_neg.height = self.hud_height;
            if self.current_fps > 0 {
                cur_neg.fps = self.current_fps;
            }
            let target_bps = self.last_manual_bitrate_bps.unwrap_or(cur_neg.bitrate_bps);
            cur_neg.bitrate_bps = target_bps;
            let snap = self.client.probe_snapshot();
            let pongs = snap.pongs_received;
            let initial_probe_settled = snap.initial_bitrate_bps.is_some();
            let loss_counters = self.client.rx_loss_counters();
            let fec_recovered_total = self.client.fec_recovered_total();
            self.relay_rtt_ctrl =
                sync_relay_rtt_ctrl_for_path(self.active_path_kind, target_bps, now).map(
                    |mut ctrl| {
                        ctrl.seed_last_pongs(pongs);
                        ctrl
                    },
                );
            self.direct_bwe_ctrl =
                sync_direct_bwe_ctrl_on_path_switch_seeded(DirectBweSwitchSeed {
                    prev_kind,
                    next_kind: self.active_path_kind,
                    target_bps,
                    path_rtt_us: switch_rtt_us,
                    now,
                    last_pongs: pongs,
                    loss_counters,
                    fec_recovered_total,
                    initial_probe_already_settled: initial_probe_settled,
                });
            // 从 TCP 中继/TCP P2P 切入直连路径后，由控制端权威下发一次起步码率（WAN P2P 为 <=16M，其余为 target_bps）：
            // 1) 在 0.5 RTT 内消除 Host/Controller 30ms 边界测量分歧，杜绝 Host 永久锁死 16M 或洁净 30M 被降速；
            // 2) 在有序可靠流上覆盖切径排空期间 `paused_tx` 可能残留的旧 Relay 降速 `SetBitrate(Probe)`。
            if was_tcp_rate_controlled
                && matches!(
                    self.active_path_kind,
                    TransportPathKind::P2p | TransportPathKind::Lan | TransportPathKind::MtlsLan
                )
            {
                let startup_bps = if wan_p2p_from_tcp {
                    target_bps.clamp(1, WAN_P2P_SWITCH_STARTUP_CAP_BPS)
                } else {
                    target_bps.max(1)
                };
                let mut buf = Vec::new();
                ControlMessage::SetBitrate {
                    bps: startup_bps,
                    reason: BitrateReason::Probe,
                }
                .encode(&mut buf);
                self.pending_control
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back(buf);
            }
            self.path_monitor.reset_loss_counters();
            self.update_tx.push(SessionUpdate::Negotiated {
                width: cur_neg.width,
                height: cur_neg.height,
                fps: cur_neg.fps,
                bitrate_bps: target_bps,
                backend: self.backend.clone(),
                watch_only: self.live_watch_only.load(Ordering::Acquire),
                transport: self.transport_label.to_string(),
                mtls_active: self.mtls_active,
                peer_cert_fingerprint: self.peer_cert_fingerprint.clone(),
                local_ip: super::format_non_unspecified_ip(
                    ev.local_addr.or_else(|| self.client.local_addr()),
                ),
                remote_ip: super::format_non_unspecified_ip(
                    ev.remote_addr.or_else(|| self.client.remote_addr()),
                ),
            });
            self.record_diag_path_switched(prev_kind, ev.kind);
            self.hud_loss_window.reset();
            let cur = sample_hud_with_loss_window(
                &self.client,
                &self.clock_reader,
                cur_neg,
                &mut self.hud_loss_window,
            );
            let snap = HudSnapshot::derive_with_transport(
                Some(&self.prev_hud),
                &cur,
                self.transport_label,
            )
            .with_display_mode(
                cur.width,
                cur.height,
                self.hud_display_width,
                self.hud_display_height,
                self.hud_display_hidpi,
            );
            self.update_tx.push(SessionUpdate::Hud(snap));
            self.prev_hud = cur;
        }
    }

    fn drain_switch_control_and_completions(&mut self, sw_h: &SwitchHandle) {
        for ctrl_msg in sw_h.drain_control_msgs() {
            if matches!(ctrl_msg, SwitchControlMsg::P2pReprobeAnswer { .. }) {
                if let Some(ref ans_tx) = self.reprobe_answer_tx {
                    let _ = ans_tx.send(ctrl_msg);
                }
            }
        }

        let cur_committed = sw_h.switches_committed();
        let cur_aborted = sw_h.switches_aborted();
        if cur_committed > self.last_seen_committed || cur_aborted > self.last_seen_aborted {
            let committed = cur_committed > self.last_seen_committed;
            self.last_seen_committed = cur_committed;
            self.last_seen_aborted = cur_aborted;
            let inflight_tag = self.runtime_switch_inflight.take();
            if is_debug_log_enabled() {
                let sid = self
                    .cfg
                    .relay_grant
                    .as_ref()
                    .map_or("-", |g| g.session_id.as_str());
                log_p2p_event(
                    DebugLogRole::Client,
                    sid,
                    "SWITCH",
                    &format!(
                        "action=completion kind={} committed={} active={}",
                        match inflight_tag {
                            Some(1) => "degrade",
                            Some(2) => "reprobe",
                            _ => "bg_upgrade",
                        },
                        u8::from(committed),
                        self.active_path_kind.as_label(),
                    ),
                );
            }
            match inflight_tag {
                Some(1) => self
                    .path_monitor
                    .on_degrade_finished(committed, Instant::now()),
                Some(2) => {
                    self.inflight_reprobe_is_udp_upgrade = false;
                    let now = Instant::now();
                    if committed {
                        self.path_monitor
                            .on_reprobe_finished_with_outcome(true, now);
                    } else {
                        self.path_monitor.on_switch_commit_aborted(now);
                    }
                }
                Some(3) => {
                    let now = Instant::now();
                    if committed {
                        self.path_monitor
                            .on_reprobe_finished_with_outcome(true, now);
                    } else {
                        self.path_monitor.on_switch_commit_aborted(now);
                    }
                }
                _ => {}
            }
            if !committed {
                self.record_diag_switch_aborted(inflight_tag);
            }
        }
    }

    fn poll_switch_background_workers(&mut self, sw_h: &SwitchHandle) {
        if let Some(ref up_rx) = self.bg_p2p_upgrade_rx {
            match up_rx.try_recv() {
                Ok(BgP2pUpgradeMsg {
                    outcome: Ok(cand),
                    stages,
                    fail_reasons,
                }) => {
                    self.bg_p2p_upgrade_rx = None;
                    if self.active_path_kind != TransportPathKind::Relay {
                        crate::switchable_transport::reap_transport_async(cand.transport);
                    } else {
                        let cand_kind = cand.kind;
                        self.merge_diag_bg_upgrade_progress(stages, fail_reasons);
                        if is_debug_log_enabled() {
                            let sid = self
                                .cfg
                                .relay_grant
                                .as_ref()
                                .map_or("-", |g| g.session_id.as_str());
                            log_p2p_event(
                                DebugLogRole::Client,
                                sid,
                                "SWITCH",
                                &format!(
                                    "action=bg_upgrade_submit from={} to={}",
                                    self.active_path_kind.as_label(),
                                    cand_kind.as_label(),
                                ),
                            );
                        }
                        if sw_h.initiate_switch(cand).is_ok() {
                            self.runtime_switch_inflight = Some(3);
                            self.bg_p2p_inflight_kind = Some(cand_kind);
                        } else {
                            self.bg_p2p_inflight_kind = None;
                            self.path_monitor.on_reprobe_finished(Instant::now());
                            let started = self.bg_p2p_started_at.take();
                            self.record_diag_worker_failure(
                                stage_name_for_path_kind(cand_kind),
                                started,
                                "switch_initiate_failed".into(),
                                Some("后台直连切换提交失败"),
                                false,
                            );
                        }
                    }
                }
                Ok(BgP2pUpgradeMsg {
                    outcome: Err(reason),
                    stages,
                    fail_reasons,
                }) => {
                    self.bg_p2p_upgrade_rx = None;
                    self.bg_p2p_inflight_kind = None;
                    self.path_monitor.on_reprobe_finished(Instant::now());
                    let started = self.bg_p2p_started_at.take();
                    self.record_diag_bg_upgrade_failure(started, stages, fail_reasons, reason);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.bg_p2p_upgrade_rx = None;
                    self.bg_p2p_started_at = None;
                    self.bg_p2p_inflight_kind = None;
                    self.path_monitor.on_reprobe_finished(Instant::now());
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }

        if let Some(ref drx) = self.degrade_rx {
            match drx.try_recv() {
                Ok(Ok(cand)) => {
                    self.degrade_rx = None;
                    if sw_h.initiate_switch(cand).is_err() {
                        self.runtime_switch_inflight = None;
                        self.path_monitor.on_degrade_finished(false, Instant::now());
                        let started = self.degrade_started_at.take();
                        self.record_diag_worker_failure(
                            "relay",
                            started,
                            "switch_initiate_failed".into(),
                            None,
                            false,
                        );
                    }
                }
                Ok(Err(reason)) => {
                    self.degrade_rx = None;
                    self.runtime_switch_inflight = None;
                    self.path_monitor.on_degrade_finished(false, Instant::now());
                    let started = self.degrade_started_at.take();
                    self.record_diag_worker_failure("relay", started, reason, None, false);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.degrade_rx = None;
                    self.degrade_started_at = None;
                    self.runtime_switch_inflight = None;
                    self.path_monitor.on_degrade_finished(false, Instant::now());
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }

        if let Some(ref rrx) = self.reprobe_rx {
            match rrx.try_recv() {
                Ok(Ok(cand)) => {
                    self.reprobe_rx = None;
                    self.reprobe_answer_tx = None;
                    let is_udp_upgrade = self.inflight_reprobe_is_udp_upgrade;
                    let max_rtt_us = if is_udp_upgrade {
                        self.path_monitor
                            .tcp_p2p_rtt_ms()
                            .map(|r| r.saturating_add(20).saturating_mul(1_000))
                    } else {
                        self.path_monitor
                            .relay_rtt_ms()
                            .map(|r| r.saturating_add(40).saturating_mul(1_000))
                    };
                    if is_debug_log_enabled() {
                        let sid = self
                            .cfg
                            .relay_grant
                            .as_ref()
                            .map_or("-", |g| g.session_id.as_str());
                        log_p2p_event(
                            DebugLogRole::Client,
                            sid,
                            "SWITCH",
                            &format!(
                                "action=reprobe_submit from={} to={} udp_upgrade={} max_rtt_us={}",
                                self.active_path_kind.as_label(),
                                cand.kind.as_label(),
                                u8::from(is_udp_upgrade),
                                max_rtt_us.unwrap_or(0),
                            ),
                        );
                    }
                    if sw_h
                        .submit_candidate_with_hold(
                            cand,
                            true,
                            DEFAULT_SWITCH_STAGE_TIMEOUT,
                            HysteresisConfig::default().recovery_hold_window,
                            max_rtt_us,
                            Some(HysteresisConfig::default().recovery_max_loss),
                        )
                        .is_err()
                    {
                        self.runtime_switch_inflight = None;
                        self.inflight_reprobe_is_udp_upgrade = false;
                        self.path_monitor.on_reprobe_finished(Instant::now());
                        let started = self.reprobe_started_at.take();
                        self.record_diag_worker_failure(
                            "reprobe",
                            started,
                            "switch_submit_failed".into(),
                            Some("运行期复探切换提交失败"),
                            false,
                        );
                    }
                }
                Ok(Err(reason)) => {
                    self.reprobe_rx = None;
                    self.reprobe_answer_tx = None;
                    self.runtime_switch_inflight = None;
                    self.inflight_reprobe_is_udp_upgrade = false;
                    self.path_monitor.on_reprobe_finished(Instant::now());
                    let started = self.reprobe_started_at.take();
                    let fail_reason = (reason != "cancelled" && reason != "proxy_active")
                        .then_some(reason.as_str());
                    self.record_diag_worker_failure(
                        "reprobe",
                        started,
                        reason.clone(),
                        fail_reason,
                        true,
                    );
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.reprobe_rx = None;
                    self.reprobe_answer_tx = None;
                    self.reprobe_started_at = None;
                    self.runtime_switch_inflight = None;
                    self.inflight_reprobe_is_udp_upgrade = false;
                    self.path_monitor.on_reprobe_finished(Instant::now());
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
    }

    fn evaluate_path_hysteresis(&mut self, sw_h: &SwitchHandle) {
        if !(self.is_signaling_session
            && self.runtime_mode == ConnectionMode::Auto
            && !self.proxy_active_runtime
            && self.bg_p2p_upgrade_rx.is_none()
            && sw_h.is_switch_capable()
            && !sw_h.is_switch_inflight()
            && self.runtime_switch_inflight.is_none()
            && self.last_path_sample_at.elapsed() >= Duration::from_millis(200))
        {
            return;
        }

        self.last_path_sample_at = Instant::now();
        let stats = self.client.net_stats();
        match self.path_monitor.evaluate_with_loss_counters(
            self.last_path_sample_at,
            sw_h.active_kind(),
            stats,
            self.client.rx_loss_counters(),
            sw_h.rx_silence(),
        ) {
            HysteresisDecision::Hold => {}
            HysteresisDecision::TriggerUdpUpgradeReprobe => {
                if let Some(grant) = self.cfg.relay_grant.clone() {
                    self.spawn_runtime_p2p_reprobe_worker(sw_h, &grant, true);
                } else {
                    self.path_monitor
                        .on_reprobe_finished_with_outcome(false, self.last_path_sample_at);
                }
            }
            HysteresisDecision::TriggerDegradeToRelay { reason } => {
                if is_debug_log_enabled() {
                    let sid = self
                        .cfg
                        .relay_grant
                        .as_ref()
                        .map_or("-", |g| g.session_id.as_str());
                    log_p2p_event(
                        DebugLogRole::Client,
                        sid,
                        "SWITCH",
                        &format!(
                            "action=degrade_trigger from={} reason={reason}",
                            self.active_path_kind.as_label()
                        ),
                    );
                }
                if let Some(grant) = self.cfg.relay_grant.clone() {
                    self.spawn_runtime_degrade_worker(sw_h, &grant);
                } else {
                    self.path_monitor
                        .on_degrade_finished(false, self.last_path_sample_at);
                }
            }
            HysteresisDecision::TriggerP2pReprobe => {
                if let Some(grant) = self.cfg.relay_grant.clone() {
                    self.spawn_runtime_p2p_reprobe_worker(sw_h, &grant, false);
                } else {
                    self.path_monitor
                        .on_reprobe_finished_with_outcome(false, self.last_path_sample_at);
                }
            }
        }
    }

    fn spawn_runtime_degrade_worker(&mut self, sw_h: &SwitchHandle, grant: &ConnectGrant) {
        self.runtime_switch_inflight = Some(1);
        self.degrade_started_at = Some(Instant::now());
        let (dtx, drx) = mpsc::channel();
        self.degrade_rx = Some(drx);
        let use_initial = !self.initial_relay_token_consumed
            && self.grant_obtained_at.elapsed() < Duration::from_secs(50)
            && !grant.relay_addr.is_empty()
            && !grant.relay_token.is_empty();
        let init_addr = grant.relay_addr.clone();
        let init_tok = grant.relay_token.clone();
        let peer_b = prepare_peer_mtls_bundle(&self.cfg, grant);
        let sig_opt = self.cfg.signal_client.clone();
        let target_id_opt = self
            .cfg
            .target_device_id
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| (!grant.target_id.is_empty()).then(|| grant.target_id.clone()));
        let encrypt_c = self.cfg.encrypt_connection;
        let sw_clone = sw_h.clone();
        let disc_c = Arc::clone(&self.disconnect_flag);
        if use_initial {
            self.initial_relay_token_consumed = true;
        }
        let _ = thread::Builder::new()
            .name("rc-runtime-degrade".to_string())
            .spawn(move || {
                let (relay_addr, relay_token) = if use_initial {
                    let _ = sw_clone.send_control_msg(&SwitchControlMsg::UseInitialRelay);
                    (init_addr, init_tok)
                } else if let (Some(sig), Some(tid)) = (sig_opt, target_id_opt) {
                    match sig.request_relay(&tid, Duration::from_secs(8)) {
                        Ok(fresh) => {
                            let _ = sw_clone.send_control_msg(&SwitchControlMsg::RelayAllocReady {
                                session_id: fresh.session_id,
                            });
                            (fresh.relay_addr, fresh.relay_token)
                        }
                        Err(e) => {
                            let _ = dtx.send(Err(e));
                            return;
                        }
                    }
                } else {
                    let _ = dtx.send(Err("缺少信令句柄，无法续签中继令牌".to_string()));
                    return;
                };

                let res = if encrypt_c {
                    let Some(bundle) = peer_b else {
                        let _ = dtx.send(Err("缺少 mTLS 证书".into()));
                        return;
                    };
                    let relay_mtls = bundle.to_relay_mtls_config(None);
                    E2eeRelayTransport::connect_cancellable(
                        &relay_addr,
                        RelayRole::Client,
                        &relay_token,
                        Duration::from_secs(10),
                        disc_c,
                        Some(&relay_mtls),
                        RelayE2eeMode::ClientRequired(bundle),
                    )
                    .map(|t| {
                        let fp = t
                            .peer_mtls_identity()
                            .map(|i| i.cert_fingerprint_sha256.clone());
                        CandidateTransport {
                            transport: Box::new(t),
                            kind: TransportPathKind::Relay,
                            mtls_verified: true,
                            peer_cert_fingerprint: fp,
                        }
                    })
                    .map_err(|e| format!("{e}"))
                } else if let Some(bundle) = peer_b {
                    let relay_mtls = bundle.to_relay_mtls_config(None);
                    TcpRelayTransport::connect_mtls_cancellable(
                        &relay_addr,
                        RelayRole::Client,
                        &relay_token,
                        Duration::from_secs(10),
                        disc_c,
                        &relay_mtls,
                    )
                    .map(|t| CandidateTransport {
                        transport: Box::new(t),
                        kind: TransportPathKind::Relay,
                        mtls_verified: false,
                        peer_cert_fingerprint: None,
                    })
                    .map_err(|e| format!("{e}"))
                } else {
                    TcpRelayTransport::connect_cancellable(
                        &relay_addr,
                        RelayRole::Client,
                        &relay_token,
                        Duration::from_secs(10),
                        disc_c,
                    )
                    .map(|t| CandidateTransport {
                        transport: Box::new(t),
                        kind: TransportPathKind::Relay,
                        mtls_verified: false,
                        peer_cert_fingerprint: None,
                    })
                    .map_err(|e| format!("{e}"))
                };
                let _ = dtx.send(res);
            });
    }

    fn spawn_runtime_p2p_reprobe_worker(
        &mut self,
        sw_h: &SwitchHandle,
        grant: &ConnectGrant,
        udp_upgrade_only: bool,
    ) {
        self.runtime_switch_inflight = Some(2);
        self.reprobe_started_at = Some(Instant::now());
        self.inflight_reprobe_is_udp_upgrade = udp_upgrade_only;
        let use_net_change_budget = std::mem::take(&mut self.next_reprobe_uses_net_change_budget);
        let budget_cfg = if use_net_change_budget {
            PunchBudgetConfig::network_change_reprobe()
        } else {
            PunchBudgetConfig::light_reprobe()
        };
        let (rtx, rrx) = mpsc::channel();
        let (atx, arx) = mpsc::channel();
        self.reprobe_rx = Some(rrx);
        self.reprobe_answer_tx = Some(atx);
        let sw_clone = sw_h.clone();
        let initial_nat_type = grant.self_nat_type;
        let initial_nat_delta = grant.self_nat_port_delta;
        let initial_nat_range = grant.self_nat_port_range;
        let initial_local_port = grant.local_udp_port;
        let initial_local_outbound_iface = grant.local_udp_outbound_interface.clone();
        let initial_self_pub = grant.self_public_addr.clone();
        let initial_peer_pubs = grant.peer_public_addrs.clone();
        let grant_sid = grant.session_id.clone();
        let target_id = if !grant.target_id.trim().is_empty() {
            grant.target_id.clone()
        } else {
            self.cfg.target_device_id.clone().unwrap_or_default()
        };
        let sc_opt = self.cfg.signal_client.clone();
        let encrypt_c = self.cfg.encrypt_connection;
        let proxy_active = self.proxy_active_runtime;
        let peer_bundle = prepare_peer_mtls_bundle(&self.cfg, grant);
        let q_mtls = if encrypt_c {
            peer_bundle
                .as_ref()
                .and_then(|b| b.to_quic_mtls_config().ok())
        } else {
            None
        };
        let disc_c = Arc::clone(&self.disconnect_flag);
        let _ = thread::Builder::new()
            .name("rc-runtime-p2p-reprobe".to_string())
            .spawn(move || {
                let signal_proxy_active = sc_opt.as_ref().is_some_and(|sc| sc.is_proxy_active());
                let sc_snap = sc_opt
                    .as_ref()
                    .map(|sc| sc.snapshot_p2p_reprobe_info_with_iface());
                let (sc_port, sc_outbound_iface, sc_addrs, sc_nat, sc_delta, sc_range) =
                    match sc_snap {
                        Some((p, iface, addrs, nat, d, r)) => (p, iface, addrs, Some(nat), d, r),
                        None => (None, None, Vec::new(), None, None, None),
                    };
                let (effective_proxy_active, resolved_port, local_outbound_iface) =
                    resolve_reprobe_local_udp_binding(
                        proxy_active,
                        signal_proxy_active,
                        sc_opt.is_some(),
                        sc_port,
                        sc_outbound_iface,
                        initial_local_port,
                        initial_local_outbound_iface,
                    );
                if effective_proxy_active {
                    let _ = rtx.send(Err("proxy_active".into()));
                    return;
                }
                let local_port = if let Some(p) = resolved_port {
                    p
                } else {
                    crate::bridge_shared::probe_ephemeral_udp_port().unwrap_or(0)
                };
                if local_port == 0 {
                    let _ = rtx.send(Err("port 0".into()));
                    return;
                }
                let mut sec = [0u8; 16];
                use rand::RngCore;
                rand::rngs::OsRng.fill_bytes(&mut sec);
                let mut secret_hex = String::with_capacity(32);
                for b in sec {
                    use std::fmt::Write;
                    let _ = write!(&mut secret_hex, "{b:02x}");
                }
                let probe_id = format!("rp-{:08x}", rand::rngs::OsRng.next_u32());
                let mut self_addrs = sc_addrs;
                if let Some(ref pub_raw) = initial_self_pub {
                    if let Ok(sock) = pub_raw.trim().parse::<SocketAddr>() {
                        if sock.port() != 0 {
                            let s = sock.to_string();
                            if !self_addrs.contains(&s) {
                                self_addrs.push(s);
                            }
                        }
                    }
                }
                for lan in crate::bridge_shared::collect_host_lan_addrs(local_port) {
                    if !self_addrs.contains(&lan) {
                        self_addrs.push(lan);
                    }
                }
                let self_nat_type = sc_nat
                    .filter(|n| *n != NatType::Unknown)
                    .unwrap_or(initial_nat_type);
                let self_nat_delta = sc_delta.or(initial_nat_delta);
                let self_nat_range = sc_range.or(initial_nat_range);

                if udp_upgrade_only && self_nat_type == NatType::UdpBlocked {
                    let _ = rtx.send(Err("udp_upgrade_blocked".into()));
                    return;
                }

                let prefer_tcp = !udp_upgrade_only && self_nat_type == NatType::UdpBlocked;
                let want_tcp_probe = !udp_upgrade_only && peer_bundle.is_some();
                let reprobe_iface_snap = if !effective_proxy_active
                    && !disc_c.load(Ordering::Acquire)
                    && (local_outbound_iface.is_none() || want_tcp_probe)
                {
                    discover_interfaces()
                } else {
                    InterfaceSnapshot::default()
                };
                let phys_udp_prep = if !prefer_tcp {
                    prepare_reprobe_physical_udp(
                        &mut self_addrs,
                        local_outbound_iface.as_ref(),
                        effective_proxy_active,
                        self_nat_type,
                        &reprobe_iface_snap,
                        sc_opt.as_deref(),
                        &disc_c,
                    )
                } else {
                    ReprobePhysicalUdpPrep {
                        observed_public_addr: None,
                        pre_probed_track_b: PreProbedTrackB::NotProbed,
                    }
                };
                let mut self_tcp_addrs: Vec<String> = Vec::new();
                let mut self_tcp_pub_addrs: Vec<String> = Vec::new();
                let mut local_tcp_port: Option<u16> = None;
                let mut obs_tcp_pub: Option<SocketAddr> = None;
                let mut tcp_probe_ms: Option<u32> = None;
                let mut tcp_outbound_iface: Option<LocalInterface> = None;

                if want_tcp_probe && !disc_c.load(Ordering::Acquire) {
                    if let Some(ref sc) = sc_opt {
                        if let Ok(sel) = probe_tcp_p2p_with_physical_policy_with_snapshot(
                            sc,
                            &reprobe_iface_snap,
                            Some(self_nat_type),
                            effective_proxy_active,
                            Duration::from_millis(1_500),
                            &disc_c,
                        ) {
                            let outcome = sel.probe;
                            tcp_outbound_iface = sel.outbound_interface;
                            local_tcp_port = Some(outcome.local_tcp_port);
                            obs_tcp_pub = Some(outcome.observed_tcp_addr);
                            tcp_probe_ms = Some(outcome.rtt_ms);
                            for pub_s in outcome.observed_tcp_addrs() {
                                if !self_tcp_pub_addrs.contains(&pub_s) {
                                    self_tcp_pub_addrs.push(pub_s.clone());
                                }
                                if !self_tcp_addrs.contains(&pub_s) {
                                    self_tcp_addrs.push(pub_s);
                                }
                            }
                            let lan_families =
                                crate::signal_client::UdpAddressFamilies::for_outbound_interface(
                                    tcp_outbound_iface.as_ref(),
                                );
                            for lan in sc.current_lan_addrs_for_port_families(
                                outcome.local_tcp_port,
                                lan_families,
                            ) {
                                if !self_tcp_addrs.contains(&lan) {
                                    self_tcp_addrs.push(lan);
                                }
                            }
                        }
                    }
                    if local_tcp_port.is_none() && !disc_c.load(Ordering::Acquire) {
                        if let Some(port) = crate::bridge_shared::probe_ephemeral_tcp_port() {
                            local_tcp_port = Some(port);
                            for lan in crate::bridge_shared::collect_host_lan_addrs(port) {
                                if !self_tcp_addrs.contains(&lan) {
                                    self_tcp_addrs.push(lan);
                                }
                            }
                        }
                    }
                }

                if is_debug_log_enabled() {
                    let secret_fp = secret_fingerprint_hex4(&secret_hex);
                    let probe_iface = local_outbound_iface
                        .as_ref()
                        .map_or("default", |i| i.name.as_str());
                    let default_kind = reprobe_iface_snap
                        .default_route_kind
                        .map_or("-", InterfaceKind::as_str);
                    let phys_obs = phys_udp_prep
                        .observed_public_addr
                        .map_or_else(|| "-".to_string(), |a| a.to_string());
                    log_p2p_event(
                        DebugLogRole::Client,
                        &grant_sid,
                        "COORD",
                        &format!(
                            "reprobe_id={probe_id} udp_upgrade={} net_change={} prefer_tcp={} max_pkts={} max_aux={} tcp_cands={} probe_iface={probe_iface} default_kind={default_kind} phys_obs_pub={phys_obs} secret_fp={secret_fp}",
                            u8::from(udp_upgrade_only),
                            u8::from(use_net_change_budget),
                            u8::from(prefer_tcp),
                            budget_cfg.max_total_pkts,
                            budget_cfg.max_aux_sockets,
                            self_tcp_addrs.len(),
                        ),
                    );
                }

                let self_udp_addrs_empty = self_addrs.is_empty();
                let (self_public_addrs, _) =
                    crate::signal_client::split_public_and_lan_addrs(&self_addrs, &[]);
                if sw_clone
                    .send_control_msg(&SwitchControlMsg::P2pReprobeOffer {
                        probe_id: probe_id.clone(),
                        local_udp_port: local_port,
                        addrs: self_addrs,
                        nat_type: self_nat_type,
                        nat_port_delta: self_nat_delta,
                        nat_port_range: self_nat_range,
                        punch_secret: secret_hex.clone(),
                        tcp_addrs: self_tcp_addrs,
                        prefer_tcp,
                    })
                    .is_err()
                {
                    let _ = rtx.send(Err("send offer fail".into()));
                    return;
                }

                let answer_deadline = Instant::now() + Duration::from_secs(5);
                let answer = loop {
                    if disc_c.load(Ordering::Acquire) {
                        let _ = rtx.send(Err("cancelled".into()));
                        return;
                    }
                    let Some(rem) = answer_deadline.checked_duration_since(Instant::now()) else {
                        let _ = rtx.send(Err("answer timeout".into()));
                        return;
                    };
                    match arx.recv_timeout(rem.min(Duration::from_millis(50))) {
                        Ok(SwitchControlMsg::P2pReprobeAnswer {
                            probe_id: ans_id,
                            addrs,
                            nat_type,
                            nat_port_delta,
                            nat_port_range,
                            tcp_addrs,
                            ..
                        }) if ans_id == probe_id => {
                            break (addrs, nat_type, nat_port_delta, nat_port_range, tcp_addrs);
                        }
                        Ok(_) => continue,
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            let _ = rtx.send(Err("answer disconnected".into()));
                            return;
                        }
                    }
                };
                let (peer_addrs, peer_nat, peer_delta, peer_range, peer_tcp_addrs) = answer;

                let phase_plan = crate::bridge_shared::plan_in_session_reprobe_phases(
                    udp_upgrade_only,
                    prefer_tcp,
                    self_nat_type,
                    peer_nat,
                    self_udp_addrs_empty,
                    peer_addrs.is_empty(),
                    peer_bundle.is_some(),
                    peer_tcp_addrs.is_empty(),
                );
                if phase_plan.bail_udp_upgrade_blocked {
                    let _ = rtx.send(Err("udp_upgrade_blocked".into()));
                    return;
                }

                let mut udp_err: Option<String> = None;

                if !phase_plan.skip_udp_for_tcp {
                    let reprobe_sid = format!("reprobe-{probe_id}");
                    let peer_key = (!target_id.trim().is_empty()).then_some(target_id.as_str());
                    let cooled_cfg = crate::p2p::PeerPunchCooldown::global()
                        .select_budget_for_peer_session(
                            peer_key,
                            Some(reprobe_sid.as_str()),
                            budget_cfg,
                            Instant::now(),
                        );
                    let capped_base_cfg = if cooled_cfg == PunchBudgetConfig::phase1_only() {
                        PunchBudgetConfig {
                            phase1_max_pps: budget_cfg
                                .phase1_max_pps
                                .min(cooled_cfg.phase1_max_pps),
                            phase1_max_aux: 0,
                            max_phase1_pkts: budget_cfg
                                .max_phase1_pkts
                                .min(cooled_cfg.max_phase1_pkts),
                            phase2a_max_pps: budget_cfg
                                .phase2a_max_pps
                                .min(cooled_cfg.phase2a_max_pps),
                            phase2a_max_aux: 0,
                            phase2b_max_pps: budget_cfg
                                .phase2b_max_pps
                                .min(cooled_cfg.phase2b_max_pps),
                            max_aux_sockets: 0,
                            max_total_pkts: budget_cfg
                                .max_total_pkts
                                .min(cooled_cfg.max_total_pkts),
                            max_duration: budget_cfg.max_duration,
                        }
                    } else {
                        cooled_cfg
                    };
                    let udp_phase_end = phase_plan
                        .tcp_reprobe_eligible
                        .then(|| Instant::now() + crate::bridge_shared::REPROBE_UDP_PHASE_BUDGET);
                    let (effective_budget_cfg, punch_timeout, quic_timeout) =
                        crate::bridge_shared::capped_reprobe_udp_timeouts(
                            capped_base_cfg,
                            udp_phase_end,
                            Instant::now(),
                        );
                    let (peer_public_addrs, peer_lan_addrs) =
                        crate::signal_client::split_public_and_lan_addrs(
                            &peer_addrs,
                            &initial_peer_pubs,
                        );
                    let shared_budget = Arc::new(SharedPunchRateBudget::new(effective_budget_cfg));
                    let cands = P2pCandidates {
                        session_id: reprobe_sid,
                        self_public_addrs,
                        peer_public_addr: peer_public_addrs.first().cloned(),
                        peer_public_addrs,
                        peer_lan_addrs,
                        local_udp_port: Some(local_port),
                        outbound_interface: local_outbound_iface.clone(),
                        self_nat_type,
                        self_nat_port_delta: self_nat_delta,
                        self_nat_port_range: self_nat_range,
                        peer_nat_type: peer_nat,
                        peer_nat_port_delta: peer_delta,
                        peer_nat_port_range: peer_range,
                        punch_secret: Some(secret_hex.clone()),
                        start_after_ms: None,
                        relay_fallback_after_ms: None,
                        budget: Some(Arc::clone(&shared_budget)),
                        track_label: Some("A"),
                        peer_device_id: (!target_id.trim().is_empty()).then(|| target_id.clone()),
                        ..P2pCandidates::default()
                    };
                    match dial_p2p_dual_track_with_snapshot(
                        DualTrackUdpDialConfig {
                            role: P2pRole::Client,
                            candidates: &cands,
                            quic_mtls: q_mtls.as_ref(),
                            encrypt_connection: encrypt_c,
                            outer_cancel: &disc_c,
                            punch_timeout,
                            quic_timeout,
                            signal_client: sc_opt.as_deref(),
                            budget_override: Some(shared_budget),
                            proxy_active: effective_proxy_active,
                            pre_probed_track_b: phys_udp_prep.pre_probed_track_b,
                        },
                        &reprobe_iface_snap,
                    ) {
                        Ok((transport, fp)) => {
                            let _ = rtx.send(Ok(CandidateTransport {
                                transport,
                                kind: TransportPathKind::P2p,
                                mtls_verified: !encrypt_c || fp.is_some(),
                                peer_cert_fingerprint: fp,
                            }));
                            return;
                        }
                        Err((_, Some(fatal))) => {
                            let _ = rtx.send(Err(fatal));
                            return;
                        }
                        Err((e, None)) => {
                            udp_err = Some(e);
                            if let Some(phase_end) = udp_phase_end {
                                if !crate::bridge_shared::wait_until_reprobe_udp_phase_end(
                                    phase_end, &disc_c,
                                ) {
                                    let _ = rtx.send(Err("cancelled".into()));
                                    return;
                                }
                            }
                        }
                    }
                }

                if phase_plan.tcp_reprobe_eligible && !disc_c.load(Ordering::Acquire) {
                    if let Some(bundle) = peer_bundle {
                        let (peer_pub_tcp, peer_lan_tcp) =
                            crate::signal_client::split_public_and_lan_addrs(&peer_tcp_addrs, &[]);
                        let tcp_cands = TcpP2pCandidates {
                            session_id: format!("reprobe-{probe_id}"),
                            punch_secret: secret_hex,
                            peer_public_tcp_addrs: peer_pub_tcp,
                            peer_lan_tcp_addrs: peer_lan_tcp,
                            self_public_addrs: self_tcp_pub_addrs,
                            local_tcp_port,
                            observed_public_tcp_addr: obs_tcp_pub,
                            probe_ms: tcp_probe_ms,
                            start_after_ms: None,
                            outbound_interface: tcp_outbound_iface,
                            peer_device_id: (!target_id.trim().is_empty()).then_some(target_id),
                        };
                        match tcp_p2p::attempt_tcp_p2p_mtls(
                            P2pRole::Client,
                            &tcp_cands,
                            DEFAULT_TCP_PUNCH_TIMEOUT,
                            DEFAULT_TCP_MTLS_TIMEOUT,
                            Arc::clone(&disc_c),
                            bundle,
                        ) {
                            Ok(tcp_conn) => {
                                let fp = tcp_conn
                                    .peer_mtls_identity()
                                    .map(|i| i.cert_fingerprint_sha256.clone());
                                let _ = rtx.send(Ok(CandidateTransport {
                                    transport: Box::new(tcp_conn),
                                    kind: TransportPathKind::TcpP2p,
                                    mtls_verified: fp.is_some(),
                                    peer_cert_fingerprint: fp,
                                }));
                                return;
                            }
                            Err(e) => {
                                let _ = rtx.send(Err(format!(
                                    "udp={}; tcp={e}",
                                    udp_err.as_deref().unwrap_or("skipped")
                                )));
                                return;
                            }
                        }
                    }
                }

                let _ = rtx.send(Err(udp_err.unwrap_or_else(|| "reprobe failed".to_string())));
            });
    }
}
