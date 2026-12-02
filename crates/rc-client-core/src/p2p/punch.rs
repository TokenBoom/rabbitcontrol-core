//! UDP 双向打洞主入口、租约/预算协调与诊断结果封装。

use std::collections::HashSet;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::debug_log::P2pFailCause;
use crate::nat::{canonicalize_socket_addr, NatType};

use super::budget::{PeerPunchCooldown, PunchBudgetConfig, PunchTelemetry, SharedPunchRateBudget};
use super::codec::{
    filter_double_random_direct_targets, has_global_v6_or_explicit_lan, parse_candidate_addrs,
    PunchAuthMode,
};
use super::punch_loop::{
    advance_punch_phase, all_targets_unreachable, drain_aux_sockets_rx,
    drain_aux_sockets_rx_with_slice, init_punch_loop_state, send_probe_tick, PunchLoopCtx,
};
use super::rx::{drain_punch_rx_with_telemetry, DrainOutcome};
pub(super) use super::socket::{debug_role, PunchedSocket};
use super::socket::{
    emit_udp_done_log, emit_udp_start_log, format_punch_all_unreachable_error,
    format_punch_timeout_error, prepare_punch_socket_and_targets_inner, wait_start_after_delay,
    BindPunchError,
};
use super::strategy::{
    clamp_punch_timeout, compute_p2b_swap_at, effective_start_after_ms, select_punch_strategy,
    should_fast_fail_udp_blocked,
};
use super::types::{P2pCandidates, P2pRole, PHASE2A_END, POLL_STEP};

/// 带结构化遥测快照的 UDP 打洞成功输出。
#[derive(Debug)]
pub struct PunchDiagnosedOutput {
    /// 已打通的非阻塞 UDP 套接字。
    pub socket: UdpSocket,
    /// 实测对端 UDP 地址。
    pub peer_addr: SocketAddr,
    /// 打洞总耗时。
    pub elapsed: Duration,
    /// 本次打洞结构化遥测快照。
    pub telemetry: PunchTelemetry,
}

/// 带结构化遥测与根因分类的 UDP 打洞失败详情。
#[derive(Debug)]
pub struct PunchFailure {
    /// 可读失败描述。
    pub message: String,
    /// 失败时的遥测快照。
    pub telemetry: PunchTelemetry,
    /// 自动推导的结构化根因分类码。
    pub cause: P2pFailCause,
}

/// 执行双向 UDP 打洞，成功后返回已打通的非阻塞 `UdpSocket`、实测对端地址及打洞耗时。
pub fn punch_udp_pair(
    role: P2pRole,
    candidates: &P2pCandidates,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<(UdpSocket, SocketAddr, Duration), String> {
    let punched = punch_udp_pair_with_lease(role, candidates, timeout, cancel)?;
    Ok((punched.socket, punched.peer_addr, punched.elapsed))
}

/// 执行双向 UDP 打洞并返回完整 [`PunchTelemetry`] 与结构化 [`P2pFailCause`]（供诊断与测试校验）。
pub fn punch_udp_pair_diagnosed(
    role: P2pRole,
    candidates: &P2pCandidates,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<PunchDiagnosedOutput, Box<PunchFailure>> {
    match punch_udp_pair_with_lease_diagnosed(role, candidates, timeout, cancel) {
        Ok((punched, telemetry)) => Ok(PunchDiagnosedOutput {
            socket: punched.socket,
            peer_addr: punched.peer_addr,
            elapsed: punched.elapsed,
            telemetry,
        }),
        Err(err) => Err(err),
    }
}

pub(super) fn punch_udp_pair_with_lease(
    role: P2pRole,
    candidates: &P2pCandidates,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<PunchedSocket, String> {
    punch_udp_pair_with_lease_diagnosed(role, candidates, timeout, cancel)
        .map(|(punched, _)| punched)
        .map_err(|err| err.message)
}

pub(super) fn punch_udp_pair_with_lease_diagnosed(
    role: P2pRole,
    candidates: &P2pCandidates,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<(PunchedSocket, PunchTelemetry), Box<PunchFailure>> {
    let start = Instant::now();
    let wanted_local_port = candidates.local_udp_port.unwrap_or(0);
    let mut pre_telemetry = PunchTelemetry {
        want_port: wanted_local_port,
        ..PunchTelemetry::default()
    };

    if cancel.load(Ordering::Acquire) {
        let cause = P2pFailCause::CancelledByUser;
        emit_udp_done_log(
            role,
            candidates,
            cause,
            start.elapsed(),
            &pre_telemetry,
            None,
        );
        return Err(Box::new(PunchFailure {
            message: "P2P 打洞已取消".to_string(),
            telemetry: pre_telemetry,
            cause,
        }));
    }

    let mut all_targets = parse_candidate_addrs(candidates);
    if all_targets.is_empty() {
        let cause = P2pFailCause::NoCandidates;
        emit_udp_done_log(
            role,
            candidates,
            cause,
            start.elapsed(),
            &pre_telemetry,
            None,
        );
        return Err(Box::new(PunchFailure {
            message: "没有可用的对端 UDP 候选地址".to_string(),
            telemetry: pre_telemetry,
            cause,
        }));
    }

    let has_v6_or_lan = has_global_v6_or_explicit_lan(candidates, &all_targets);
    if should_fast_fail_udp_blocked(candidates, has_v6_or_lan) {
        let cause = if candidates.self_nat_type == NatType::UdpBlocked {
            P2pFailCause::UdpBlockedSelf
        } else {
            P2pFailCause::UdpBlockedPeer
        };
        emit_udp_done_log(
            role,
            candidates,
            cause,
            start.elapsed(),
            &pre_telemetry,
            None,
        );
        return Err(Box::new(PunchFailure {
            message: "UDP 探测受阻且无可用 IPv6/LAN 候选，跳过 UDP 打洞直接回退中继".to_string(),
            telemetry: pre_telemetry,
            cause,
        }));
    }
    let both_symmetric_random = candidates.self_nat_type.is_symmetric_random()
        && candidates.peer_nat_type.is_symmetric_random();
    if both_symmetric_random {
        let direct_targets = filter_double_random_direct_targets(candidates, &all_targets);
        if direct_targets.is_empty() {
            let cause = P2pFailCause::NoRxBlackhole;
            emit_udp_done_log(
                role,
                candidates,
                cause,
                start.elapsed(),
                &pre_telemetry,
                None,
            );
            return Err(Box::new(PunchFailure {
                message: "双端均为随机对称 NAT，跳过 UDP 打洞直接回退中继".to_string(),
                telemetry: pre_telemetry,
                cause,
            }));
        }
        // 双随机对称 NAT 仅保留全球单播 IPv6 与非公网 IPv4 LAN/私网兜底候选做短窗直连探测，
        // 剔除无望公网 IPv4，彻底消除 594 包无效端口扫描。
        all_targets = direct_targets;
    }

    let budget = match candidates.budget {
        Some(ref shared) => Arc::clone(shared),
        None => {
            let base =
                PunchBudgetConfig::for_nat_pair(candidates.self_nat_type, candidates.peer_nat_type);
            let cfg = PeerPunchCooldown::global().select_budget_for_peer_session(
                candidates.peer_device_id.as_deref(),
                Some(candidates.session_id.as_str()),
                base,
                start,
            );
            Arc::new(SharedPunchRateBudget::new(cfg))
        }
    };
    let budget_cfg = budget.config();
    let effective_timeout = clamp_punch_timeout(candidates, timeout, budget_cfg.max_duration);
    let deadline = start + effective_timeout;

    // 必须在 wait_start_after_delay 之前先绑定本地打洞套接字：
    // 上层已通过 acquire_local_udp_port_for_p2p 释放了持久化探测套接字，若先 sleep 15–500ms 再绑定，
    // 空窗期内到达的 RCSA 或对端先发打洞包会触发内核回发 ICMP Port Unreachable，导致严格 NAT 拆毁映射。
    let setup = match prepare_punch_socket_and_targets_inner(candidates, &all_targets) {
        Ok(setup) => setup,
        Err(bind_err) => {
            let is_outbound_fail = matches!(bind_err, BindPunchError::OutboundInterfaceBind { .. });
            if let BindPunchError::OutboundInterfaceBind { ref err, .. } = bind_err {
                pre_telemetry.record_os_error(err);
            }
            let cause = pre_telemetry.derive_fail_cause(false, false, is_outbound_fail);
            emit_udp_done_log(
                role,
                candidates,
                cause,
                start.elapsed(),
                &pre_telemetry,
                None,
            );
            return Err(Box::new(PunchFailure {
                message: bind_err.into_message(),
                telemetry: pre_telemetry,
                cause,
            }));
        }
    };
    // 严格先声明 `port_lease` 再声明 `socket`，借 Rust 逆序 Drop 保证所有提前返回（取消/超时/错误/unwind）
    // 都必然先关闭本地套接字 FD，再归还 `LOCAL_UDP_PORT_LEASES` 租约，彻底消除端口释放乱序。
    let port_lease = setup.port_lease;
    let socket = setup.socket;
    let targets = setup.targets;
    let socket_is_ipv6 = setup.socket_is_ipv6;

    let actual_local_port = socket.local_addr().map(|a| a.port()).unwrap_or(0);
    let lease_held = port_lease.is_some();
    pre_telemetry.actual_port = actual_local_port;
    pre_telemetry.lease_held = lease_held;

    let start_after_ms = effective_start_after_ms(candidates);
    if let Err(msg) = wait_start_after_delay(start_after_ms, deadline, cancel) {
        drop(socket);
        drop(port_lease);
        let cause = P2pFailCause::CancelledByUser;
        emit_udp_done_log(
            role,
            candidates,
            cause,
            start.elapsed(),
            &pre_telemetry,
            None,
        );
        return Err(Box::new(PunchFailure {
            message: msg,
            telemetry: pre_telemetry,
            cause,
        }));
    }

    let has_ipv4 = all_targets.iter().any(SocketAddr::is_ipv4);
    let strategy = select_punch_strategy(role, candidates, &targets, socket_is_ipv6);
    let mut target_canons: HashSet<SocketAddr> = targets
        .iter()
        .copied()
        .map(canonicalize_socket_addr)
        .collect();
    let expected_role = role.opposite();
    let mut auth = PunchAuthMode::new(
        role,
        &candidates.session_id,
        candidates.punch_secret.as_deref(),
    );

    emit_udp_start_log(
        role,
        candidates,
        &strategy,
        &auth,
        &targets,
        socket_is_ipv6,
        &pre_telemetry,
        &budget_cfg,
    );

    let punch_start = Instant::now();
    let remaining_after_start = deadline.saturating_duration_since(punch_start);
    let ctx = PunchLoopCtx {
        role,
        expected_role,
        candidates,
        targets: &targets,
        socket_is_ipv6,
        has_ipv4,
        strategy: &strategy,
        timeout: effective_timeout,
        punch_start,
        deadline,
        p2b_start_at: punch_start + PHASE2A_END,
        p2b_swap_at: compute_p2b_swap_at(punch_start, effective_timeout, deadline),
        budget: Arc::clone(&budget),
        budget_cfg,
        cancel,
    };

    // 根据策略与反风暴预算初始化状态
    let mut state = init_punch_loop_state(
        &ctx,
        remaining_after_start,
        &mut target_canons,
        pre_telemetry,
    );
    let mut recv_buf = [0u8; 2048];

    loop {
        if cancel.load(Ordering::Acquire) {
            state.telemetry.tx_peak_pps = budget.peak_pps();
            state.telemetry.budget_capped |= budget.was_capped();
            let cause = state.telemetry.derive_fail_cause(false, true, false);
            emit_udp_done_log(
                role,
                candidates,
                cause,
                start.elapsed(),
                &state.telemetry,
                None,
            );
            return Err(Box::new(PunchFailure {
                message: "P2P 打洞已取消".to_string(),
                telemetry: state.telemetry.clone(),
                cause,
            }));
        }

        let now = Instant::now();
        state.maybe_release_happy_eyeballs_v4(now);

        // 若本轮即将执行 Wave 4 辅口原位轮换（且主/辅口均尚未进入半确认态），先做一次无时间片截断的终局收割，
        // 保证 72 个 Wave 1–3 套接字在销毁前全部排空，避免丢弃最后 5ms POLL_STEP 内抵达的有效回包。
        if !state.wave4_done
            && state.wave4_at.is_some_and(|t| now >= t)
            && !state.aux_sockets.is_empty()
            && state.confirmed_peer.is_none()
            && !state.aux_sockets.iter().any(|a| a.confirmed_peer.is_some())
        {
            if let Some((win_idx, peer_addr)) = drain_aux_sockets_rx_with_slice(
                &mut recv_buf,
                &ctx,
                &target_canons,
                &mut state,
                None,
            ) {
                let winner = state.take_winning_aux_socket(win_idx);
                drop(socket);
                drop(port_lease);
                let elapsed = start.elapsed();
                state.telemetry.tx_peak_pps = budget.peak_pps();
                state.telemetry.budget_capped |= budget.was_capped();
                emit_udp_done_log(
                    role,
                    candidates,
                    P2pFailCause::Ok,
                    elapsed,
                    &state.telemetry,
                    Some(peer_addr),
                );
                return Ok((
                    PunchedSocket {
                        socket: winner.socket,
                        peer_addr,
                        elapsed,
                        port_lease: None,
                    },
                    state.telemetry.clone(),
                ));
            }
        }

        // 处理分阶段/多波次状态迁移（仅在未确认对端前切换/滚动释放）
        advance_punch_phase(&ctx, &mut state, now);
        // 批量创建辅助 socket 可能耗时数毫秒，发包前重新采样当前时钟，防止双轨间出现时间倒流。
        let send_now = Instant::now();
        send_probe_tick(&socket, &auth, &ctx, &mut state, send_now);

        let mut socket_ref = &socket;
        let drain_outcome = match drain_punch_rx_with_telemetry(
            &mut recv_buf,
            socket_is_ipv6,
            &mut auth,
            expected_role,
            role,
            &target_canons,
            &mut state.confirmed_peer,
            &mut state.peer_sender_nonce,
            &mut state.valid_rx_count,
            Some(&budget),
            Some(&mut state.telemetry),
            &mut socket_ref,
        ) {
            Ok(outcome) => outcome,
            Err(err_msg) => {
                state.telemetry.tx_peak_pps = budget.peak_pps();
                state.telemetry.budget_capped |= budget.was_capped();
                let cause = state.telemetry.derive_fail_cause(false, false, false);
                emit_udp_done_log(
                    role,
                    candidates,
                    cause,
                    start.elapsed(),
                    &state.telemetry,
                    None,
                );
                return Err(Box::new(PunchFailure {
                    message: err_msg,
                    telemetry: state.telemetry.clone(),
                    cause,
                }));
            }
        };
        if let DrainOutcome::Ready(peer_addr) = drain_outcome {
            state.clear_aux_sockets();
            let elapsed = start.elapsed();
            state.telemetry.tx_peak_pps = budget.peak_pps();
            state.telemetry.budget_capped |= budget.was_capped();
            emit_udp_done_log(
                role,
                candidates,
                P2pFailCause::Ok,
                elapsed,
                &state.telemetry,
                Some(peer_addr),
            );
            return Ok((
                PunchedSocket {
                    socket,
                    peer_addr,
                    elapsed,
                    port_lease,
                },
                state.telemetry.clone(),
            ));
        }

        if let Some((win_idx, peer_addr)) =
            drain_aux_sockets_rx(&mut recv_buf, &ctx, &target_canons, &mut state)
        {
            let winner = state.take_winning_aux_socket(win_idx);
            drop(socket);
            drop(port_lease);
            let elapsed = start.elapsed();
            state.telemetry.tx_peak_pps = budget.peak_pps();
            state.telemetry.budget_capped |= budget.was_capped();
            emit_udp_done_log(
                role,
                candidates,
                P2pFailCause::Ok,
                elapsed,
                &state.telemetry,
                Some(peer_addr),
            );
            return Ok((
                PunchedSocket {
                    socket: winner.socket,
                    peer_addr,
                    elapsed,
                    port_lease: None,
                },
                state.telemetry.clone(),
            ));
        }

        if all_targets_unreachable(&ctx, &state) {
            state.telemetry.all_unreach = true;
            state.telemetry.tx_peak_pps = budget.peak_pps();
            state.telemetry.budget_capped |= budget.was_capped();
            let elapsed = start.elapsed();
            let cause = state.telemetry.derive_fail_cause(false, false, false);
            emit_udp_done_log(role, candidates, cause, elapsed, &state.telemetry, None);
            let msg = format_punch_all_unreachable_error(
                elapsed,
                candidates,
                &strategy,
                &auth,
                &targets,
                actual_local_port,
                wanted_local_port,
                state.valid_rx_count,
                cause,
            );
            return Err(Box::new(PunchFailure {
                message: msg,
                telemetry: state.telemetry.clone(),
                cause,
            }));
        }

        let now_after = Instant::now();
        if now_after >= deadline {
            state.telemetry.tx_peak_pps = budget.peak_pps();
            state.telemetry.budget_capped |= budget.was_capped();
            let cause = state.telemetry.derive_fail_cause(false, false, false);
            emit_udp_done_log(
                role,
                candidates,
                cause,
                start.elapsed(),
                &state.telemetry,
                None,
            );
            let msg = format_punch_timeout_error(
                effective_timeout,
                candidates,
                &strategy,
                &auth,
                &targets,
                actual_local_port,
                wanted_local_port,
                state.valid_rx_count,
                cause,
            );
            return Err(Box::new(PunchFailure {
                message: msg,
                telemetry: state.telemetry.clone(),
                cause,
            }));
        }

        let sleep_budget = POLL_STEP.min(deadline - now_after);
        thread::sleep(sleep_budget);
    }
}
