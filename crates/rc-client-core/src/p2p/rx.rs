//! UDP 打洞入站报文排空（`peek_from` 保留 QUIC `Initial`）与 `RCP2 v2` HMAC 报文分发校验。

use std::io::{self, ErrorKind};
use std::net::{SocketAddr, UdpSocket};
use std::time::Instant;

use crate::nat::canonicalize_socket_addr;

use super::budget::{PunchBudgetConfig, PunchTelemetry, SharedPunchRateBudget};
use super::codec::{
    decode_and_verify_punch_packet_v2_detailed, encode_punch_packet_v2, normalize_addr_for_socket,
    DecodeV2Error, PunchAuthMode,
};
use super::types::{
    P2pRole, IMMEDIATE_ACK_BURST, MAX_CONSECUTIVE_TRANSIENT_ERRORS, PUNCH_MAGIC, PUNCH_V2_FLAG_ACK,
};

/// 单次 RX 排空循环最多处理的 UDP 数据报数量（防止 UDP 洪泛饿死 `cancel` 与 `deadline` 检查）。
pub(super) const MAX_RX_DRAIN_PER_TICK: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DrainOutcome {
    Continue,
    Ready(SocketAddr),
}

pub(super) trait PunchSocketOps {
    fn peek_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
    fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
    fn send_to(&mut self, buf: &[u8], addr: SocketAddr);
    fn send_to_result(&mut self, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
        self.send_to(buf, addr);
        Ok(buf.len())
    }
}

impl PunchSocketOps for &UdpSocket {
    fn peek_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        UdpSocket::peek_from(self, buf)
    }

    fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        UdpSocket::recv_from(self, buf)
    }

    fn send_to(&mut self, buf: &[u8], addr: SocketAddr) {
        let _ = UdpSocket::send_to(self, buf, addr);
    }

    fn send_to_result(&mut self, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
        UdpSocket::send_to(self, buf, addr)
    }
}

fn send_ack_burst_with_budget(
    ops: &mut dyn PunchSocketOps,
    reply: &[u8],
    from_addr: SocketAddr,
    budget: Option<(&SharedPunchRateBudget, &PunchBudgetConfig)>,
    telemetry: Option<&mut PunchTelemetry>,
) {
    let burst = match budget {
        Some((b, cfg)) => b.try_take_reactive_ack_packets_capped(
            IMMEDIATE_ACK_BURST as u32,
            cfg.max_pps(),
            cfg.max_total_pkts,
            Instant::now(),
        ) as usize,
        None => IMMEDIATE_ACK_BURST,
    };
    let mut telemetry = telemetry;
    if let Some(t) = telemetry.as_deref_mut() {
        if burst < IMMEDIATE_ACK_BURST {
            t.budget_capped = true;
        }
    }
    for _ in 0..burst {
        match ops.send_to_result(reply, from_addr) {
            Ok(_) => {
                if let Some(t) = telemetry.as_deref_mut() {
                    t.tx_pkts = t.tx_pkts.saturating_add(1);
                }
            }
            Err(err) => {
                if let Some(t) = telemetry.as_deref_mut() {
                    t.record_os_error(&err);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn send_v2_ack_burst(
    ops: &mut dyn PunchSocketOps,
    from_addr: SocketAddr,
    self_role: P2pRole,
    session_hash: [u8; 8],
    local_sender_nonce: [u8; 8],
    peer_sender_nonce: [u8; 8],
    secret: &[u8; 16],
    budget: Option<(&SharedPunchRateBudget, &PunchBudgetConfig)>,
    telemetry: Option<&mut PunchTelemetry>,
) {
    let reply = encode_punch_packet_v2(
        self_role,
        true,
        session_hash,
        local_sender_nonce,
        peer_sender_nonce,
        secret,
    );
    send_ack_burst_with_budget(ops, &reply, from_addr, budget, telemetry);
}

#[allow(clippy::too_many_arguments)]
fn classify_punch_datagram(
    recv_buf: &mut [u8],
    n: usize,
    from_addr: SocketAddr,
    already_consumed: bool,
    auth: &mut PunchAuthMode,
    expected_role: P2pRole,
    confirmed_peer: &mut Option<SocketAddr>,
    peer_sender_nonce: &mut Option<[u8; 8]>,
    valid_rx_count: &mut u32,
    budget: Option<(&SharedPunchRateBudget, &PunchBudgetConfig)>,
    mut telemetry: Option<&mut PunchTelemetry>,
    ops: &mut dyn PunchSocketOps,
) -> Option<SocketAddr> {
    if n >= PUNCH_MAGIC.len() && &recv_buf[..PUNCH_MAGIC.len()] == PUNCH_MAGIC {
        if !already_consumed {
            // 任意 RCP2 前缀报文先从内核接收队列消费掉：合法包按规则处理，非法/伪造包静默丢弃且零回包。
            let _ = ops.recv_from(recv_buf);
        }
        let pkt = match decode_and_verify_punch_packet_v2_detailed(&recv_buf[..n], &auth.secret) {
            Ok(pkt) => pkt,
            Err(DecodeV2Error::BadHmac) => {
                if let Some(t) = telemetry.as_deref_mut() {
                    t.rx_bad_hmac = t.rx_bad_hmac.saturating_add(1);
                    t.record_rx_from(from_addr);
                }
                return None;
            }
            Err(DecodeV2Error::BadRole) => {
                if let Some(t) = telemetry.as_deref_mut() {
                    t.rx_bad_role = t.rx_bad_role.saturating_add(1);
                    t.record_rx_from(from_addr);
                }
                return None;
            }
            Err(DecodeV2Error::Malformed) => {
                // 显式保留旧版 RCP2 v1（29 字节、version=1）报文遥测计数，便于诊断旧端不兼容。
                if n == 29 && recv_buf[4] == 1 {
                    if let Some(t) = telemetry.as_deref_mut() {
                        t.rx_bad_hmac = t.rx_bad_hmac.saturating_add(1);
                        t.record_rx_from(from_addr);
                    }
                }
                return None;
            }
        };
        if let Some(t) = telemetry.as_deref_mut() {
            t.record_rx_from(from_addr);
        }
        if pkt.session_hash != auth.session_hash {
            if let Some(t) = telemetry.as_deref_mut() {
                t.rx_bad_sess = t.rx_bad_sess.saturating_add(1);
            }
            return None;
        }
        if pkt.role != expected_role {
            if let Some(t) = telemetry.as_deref_mut() {
                t.rx_bad_role = t.rx_bad_role.saturating_add(1);
            }
            return None;
        }
        let is_ack = (pkt.flags & PUNCH_V2_FLAG_ACK) != 0;
        if is_ack {
            if pkt.echo_nonce != auth.local_sender_nonce {
                if let Some(t) = telemetry.as_deref_mut() {
                    t.rx_bad_nonce = t.rx_bad_nonce.saturating_add(1);
                }
                return None;
            }
            *valid_rx_count = valid_rx_count.saturating_add(1);
            if let Some(t) = telemetry.as_deref_mut() {
                t.rx_ack = t.rx_ack.saturating_add(1);
            }
            *confirmed_peer = Some(from_addr);
            *peer_sender_nonce = Some(pkt.sender_nonce);
            // 收到合法 Ack 准备移交 QUIC 前无条件连发 IMMEDIATE_ACK_BURST 帧，避免受 20ms 限频器拦截导致单边停在打洞循环。
            send_v2_ack_burst(
                ops,
                from_addr,
                auth.role,
                auth.session_hash,
                auth.local_sender_nonce,
                pkt.sender_nonce,
                &auth.secret,
                budget,
                telemetry,
            );
            return Some(from_addr);
        } else {
            if pkt.echo_nonce != [0u8; 8] {
                if let Some(t) = telemetry.as_deref_mut() {
                    t.rx_bad_nonce = t.rx_bad_nonce.saturating_add(1);
                }
                return None;
            }
            *valid_rx_count = valid_rx_count.saturating_add(1);
            if let Some(t) = telemetry.as_deref_mut() {
                t.rx_req = t.rx_req.saturating_add(1);
            }
            let was_unconfirmed = confirmed_peer.is_none();
            // 始终成对更新 (confirmed_peer, peer_sender_nonce)，避免辅 socket 销毁后切换主 socket 发生地址/nonce 错配死锁；
            // 严禁按 is_new_endpoint 绕过 20ms 限频器，防止对端交替辅 socket 乒乓放大回包。
            *confirmed_peer = Some(from_addr);
            *peer_sender_nonce = Some(pkt.sender_nonce);
            let rate_ok = auth.rate_limiter.allow_reply(from_addr, Instant::now());
            if was_unconfirmed || rate_ok {
                send_v2_ack_burst(
                    ops,
                    from_addr,
                    auth.role,
                    auth.session_hash,
                    auth.local_sender_nonce,
                    pkt.sender_nonce,
                    &auth.secret,
                    budget,
                    telemetry,
                );
            }
            return None;
        }
    }

    let from_canon = canonicalize_socket_addr(from_addr);
    let from_confirmed = confirmed_peer.is_some_and(|p| canonicalize_socket_addr(p) == from_canon);
    if from_confirmed {
        // 仅对已通过 RCP2 v2 HMAC 认证的 confirmed_peer 移交非 RCP2（QUIC Initial）报文，
        // 严禁未认证候选源地址提前将 Host 推出打洞循环。
        if let Some(t) = telemetry {
            t.record_rx_from(from_addr);
        }
        return Some(from_addr);
    }

    if !already_consumed {
        // 未知或未认证来源的杂散非 RCP2 报文：消费丢弃，防止 peek_from 空转。
        let _ = ops.recv_from(recv_buf);
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(super) fn drain_punch_rx_with_telemetry(
    recv_buf: &mut [u8],
    socket_is_ipv6: bool,
    auth: &mut PunchAuthMode,
    expected_role: P2pRole,
    confirmed_peer: &mut Option<SocketAddr>,
    peer_sender_nonce: &mut Option<[u8; 8]>,
    valid_rx_count: &mut u32,
    budget: Option<(&SharedPunchRateBudget, &PunchBudgetConfig)>,
    mut telemetry: Option<&mut PunchTelemetry>,
    ops: &mut dyn PunchSocketOps,
) -> Result<DrainOutcome, String> {
    let mut consecutive_transient_errors = 0usize;
    let mut drained_packets = 0usize;
    loop {
        if drained_packets >= MAX_RX_DRAIN_PER_TICK {
            break;
        }
        match ops.peek_from(recv_buf) {
            Ok((n, raw_from)) => {
                consecutive_transient_errors = 0;
                drained_packets += 1;
                let from_addr = normalize_addr_for_socket(raw_from, socket_is_ipv6);
                if let Some(peer) = classify_punch_datagram(
                    recv_buf,
                    n,
                    from_addr,
                    false,
                    auth,
                    expected_role,
                    confirmed_peer,
                    peer_sender_nonce,
                    valid_rx_count,
                    budget,
                    telemetry.as_deref_mut(),
                    ops,
                ) {
                    return Ok(DrainOutcome::Ready(peer));
                }
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                break;
            }
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::Interrupted
                        | ErrorKind::ConnectionRefused
                        | ErrorKind::ConnectionReset
                ) =>
            {
                if let Some(t) = telemetry.as_deref_mut() {
                    t.record_os_error(&err);
                }
                consecutive_transient_errors += 1;
                if consecutive_transient_errors > MAX_CONSECUTIVE_TRANSIENT_ERRORS {
                    break;
                }
                if matches!(
                    err.kind(),
                    ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
                ) {
                    // Windows Winsock 发送探测包至未监听端口后会异步锁存 ICMP Port Unreachable
                    // (WSAECONNRESET=10054)；MSG_PEEK 不会清除该锁存错误，必须用非 peek 的 recv_from
                    // 清掉错误状态后再继续 peek，避免后续对端真实打洞包被永久遮蔽。
                    match ops.recv_from(recv_buf) {
                        Ok((n, raw_from)) => {
                            consecutive_transient_errors = 0;
                            drained_packets += 1;
                            let from_addr = normalize_addr_for_socket(raw_from, socket_is_ipv6);
                            if let Some(peer) = classify_punch_datagram(
                                recv_buf,
                                n,
                                from_addr,
                                true,
                                auth,
                                expected_role,
                                confirmed_peer,
                                peer_sender_nonce,
                                valid_rx_count,
                                budget,
                                telemetry.as_deref_mut(),
                                ops,
                            ) {
                                return Ok(DrainOutcome::Ready(peer));
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e)
                            if matches!(
                                e.kind(),
                                ErrorKind::Interrupted
                                    | ErrorKind::ConnectionRefused
                                    | ErrorKind::ConnectionReset
                            ) =>
                        {
                            if let Some(t) = telemetry.as_deref_mut() {
                                t.record_os_error(&e);
                            }
                            continue;
                        }
                        Err(e) => {
                            if let Some(t) = telemetry.as_deref_mut() {
                                t.record_os_error(&e);
                            }
                            return Err(format!("P2P UDP 打洞读取失败：{e}"));
                        }
                    }
                }
                continue;
            }
            Err(err) => {
                if let Some(t) = telemetry.as_deref_mut() {
                    t.record_os_error(&err);
                }
                return Err(format!("P2P UDP 打洞读取失败：{err}"));
            }
        }
    }
    Ok(DrainOutcome::Continue)
}
