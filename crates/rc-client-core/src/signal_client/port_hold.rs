use std::collections::{HashMap, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use rand::rngs::OsRng;
use rand::RngCore;
use rc_net::{NetEvent, NetStats, Transport};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::net_iface::LocalInterface;
use crate::p2p::P2pQuicConnection;

use super::addr::UdpAddressFamilies;
use super::udp_probe::RECENT_LIGHTWEIGHT_NONCE_CAP;

static ACTIVE_UDP_PROBE_SLOTS: OnceLock<Mutex<HashMap<u16, Arc<UdpProbeSlot>>>> = OnceLock::new();

pub(super) fn active_udp_probe_slots() -> &'static Mutex<HashMap<u16, Arc<UdpProbeSlot>>> {
    ACTIVE_UDP_PROBE_SLOTS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) struct UdpProbeSlotState {
    pub(super) sock: Option<UdpSocket>,
    pub(super) socket_is_ipv6: bool,
    pub(super) families: UdpAddressFamilies,
    pub(super) recent_nonces: VecDeque<[u8; 8]>,
    pub(super) pause_count: usize,
    pub(super) closed: bool,
}

impl UdpProbeSlotState {
    pub(super) fn push_recent_nonce(&mut self, nonce: [u8; 8]) {
        while self.recent_nonces.len() >= RECENT_LIGHTWEIGHT_NONCE_CAP {
            self.recent_nonces.pop_front();
        }
        self.recent_nonces.push_back(nonce);
    }
}

pub(super) struct UdpProbeSlot {
    pub(super) port: u16,
    pub(super) families: AtomicU8,
    pub(super) target: SocketAddr,
    pub(super) outbound_interface: Option<LocalInterface>,
    pub(super) device_id: String,
    pub(super) token: Option<[u8; 16]>,
    pub(super) closed: AtomicBool,
    pub(super) state: Mutex<UdpProbeSlotState>,
}

impl UdpProbeSlot {
    pub(super) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(super) fn address_families(&self) -> UdpAddressFamilies {
        UdpAddressFamilies::from_bits(self.families.load(Ordering::Acquire))
    }

    /// 绑定单一未连接（unconnected）UDP 探测套接字（三平台零 `SO_REUSEPORT` 冲突）。
    ///
    /// - 指定 `outbound_interface = Some(iface)` 时：
    ///   - 主目标为 IPv4 时强制绑定纯 `AF_INET` 套接字并施加 `apply_outbound_interface(..., false)`
    ///     （macOS / iOS `IP_BOUND_IF`、Linux / Android `SO_BINDTODEVICE`），杜绝 Darwin 双栈 `AF_INET6`
    ///     向 `::ffff:a.b.c.d` 发包回落默认路由（`utun`）；
    ///   - 主目标为 IPv6 时绑定 `AF_INET6` 套接字并施加 `apply_outbound_interface(..., true)`；
    ///   - 网卡绑定失败时严格 fail-closed 返回 `None`，绝不静默回落默认路由或 TUN。
    /// - `outbound_interface = None` 时：
    ///   优先绑定 `AF_INET6`（`[::]:port`，`IPV6_V6ONLY = false`）以在单套接字上同时承载
    ///   IPv4（`::ffff:a.b.c.d`）与 IPv6 探测包；若双栈不可用且主目标为 IPv4 则回退纯 `AF_INET`。
    pub(super) fn bind_unconnected_probe_socket(
        port: u16,
        primary_target: SocketAddr,
        outbound_interface: Option<&LocalInterface>,
    ) -> Option<(UdpSocket, bool, UdpAddressFamilies)> {
        if let Some(iface) = outbound_interface {
            if primary_target.is_ipv4() {
                let raw = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
                // 严格 fail-closed：物理出向网卡绑定失败绝不静默回落默认路由/TUN。
                crate::net_iface::apply_outbound_interface(&raw, iface, false).ok()?;
                #[cfg(unix)]
                let _ = raw.set_reuse_address(true);
                raw.bind(&SockAddr::from(SocketAddr::from(([0u8; 4], port))))
                    .ok()?;
                let sock: UdpSocket = raw.into();
                sock.set_nonblocking(true).ok()?;
                return Some((sock, false, UdpAddressFamilies::V4));
            }
            let raw = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).ok()?;
            let want_only_v6 = iface.ipv4.is_none();
            let dual_ok = if want_only_v6 {
                let _ = raw.set_only_v6(true);
                false
            } else {
                raw.set_only_v6(false).is_ok()
            };
            crate::net_iface::apply_outbound_interface(&raw, iface, true).ok()?;
            #[cfg(unix)]
            let _ = raw.set_reuse_address(true);
            raw.bind(&SockAddr::from(SocketAddr::from(([0u16; 8], port))))
                .ok()?;
            let sock: UdpSocket = raw.into();
            sock.set_nonblocking(true).ok()?;
            let families = if dual_ok {
                UdpAddressFamilies::DUAL
            } else {
                UdpAddressFamilies::V6
            };
            return Some((sock, true, families));
        }

        let try_v6_dual = || -> Option<(UdpSocket, bool, UdpAddressFamilies)> {
            let raw = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).ok()?;
            let dual_ok = raw.set_only_v6(false).is_ok();
            if primary_target.is_ipv4() && !dual_ok {
                return None;
            }
            #[cfg(unix)]
            let _ = raw.set_reuse_address(true);
            raw.bind(&SockAddr::from(SocketAddr::from(([0u16; 8], port))))
                .ok()?;
            let sock: UdpSocket = raw.into();
            sock.set_nonblocking(true).ok()?;
            let families = if dual_ok {
                UdpAddressFamilies::DUAL
            } else {
                UdpAddressFamilies::V6
            };
            Some((sock, true, families))
        };

        if let Some(res) = try_v6_dual() {
            return Some(res);
        }

        if primary_target.is_ipv4() {
            let raw = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
            #[cfg(unix)]
            let _ = raw.set_reuse_address(true);
            raw.bind(&SockAddr::from(SocketAddr::from(([0u8; 4], port))))
                .ok()?;
            let sock: UdpSocket = raw.into();
            sock.set_nonblocking(true).ok()?;
            return Some((sock, false, UdpAddressFamilies::V4));
        }

        None
    }

    pub(super) fn acquire_port_hold(self: &Arc<Self>) -> SlotPortHold {
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.pause_count = guard.pause_count.saturating_add(1);
            // 跨三平台（Linux / macOS / Windows）统一释放并关闭占用 `local_udp_port` 的未连接探测套接字，
            // 让随后启动的 P2P 打洞/QUIC 套接字独占绑定同一本地端口，避免任何 SO_REUSEPORT 分流冲突。
            drop(guard.sock.take());
        }
        SlotPortHold {
            slot: Arc::clone(self),
        }
    }
}

pub(super) struct SlotPortHold {
    slot: Arc<UdpProbeSlot>,
}

impl Drop for SlotPortHold {
    fn drop(&mut self) {
        // 预先在锁外构造 RCSP 保活包；真正持锁重绑后直接对非阻塞新套接字发包并同步更新
        // `socket_is_ipv6` 与 `recent_nonces`，绝不把 `try_clone()` 游离 FD 带出锁外与并发 `acquire_port_hold` 竞争。
        // 仅持有单一叶锁 `slot.state`，不调用阻塞网络 I/O、不访问 `ACTIVE_UDP_PROBE_SLOTS` 或其他锁。
        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);
        let refresh_pkt = super::udp_probe::build_probe_bytes_for_mode(
            &self.slot.device_id,
            nonce,
            self.slot.token,
        );

        let mut guard = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.pause_count = guard.pause_count.saturating_sub(1);
        if guard.pause_count == 0 && !guard.closed && guard.sock.is_none() {
            if let Some((sock, actual_is_ipv6, actual_families)) =
                UdpProbeSlot::bind_unconnected_probe_socket(
                    self.slot.port,
                    self.slot.target,
                    self.slot.outbound_interface.as_ref(),
                )
            {
                if let Some(ref pkt) = refresh_pkt {
                    let dest = super::udp_probe::normalize_probe_addr_for_socket(
                        self.slot.target,
                        actual_is_ipv6,
                    );
                    if sock.send_to(pkt, dest).is_ok() {
                        guard.push_recent_nonce(nonce);
                    }
                }
                guard.socket_is_ipv6 = actual_is_ipv6;
                guard.families = actual_families;
                self.slot
                    .families
                    .store(actual_families.bits(), Ordering::Release);
                guard.sock = Some(sock);
            }
        }
    }
}

/// 跨进程 UDP 端口租约外部回调钩子：当本进程 `ACTIVE_UDP_PROBE_SLOTS` 未持有指定端口时，
/// 由平台宿主层（如 `rc-host-agent` / `rc-ui`）通过 IPC 请求对端进程临时释放该 UDP 探测端口，
/// 并返回一个 RAII 租约守卫（`Drop` 时自动通知对端恢复探测）。
pub type ExternalUdpPortHoldHook =
    Arc<dyn Fn(u16) -> Option<Box<dyn std::any::Any + Send + Sync>> + Send + Sync>;

static EXTERNAL_UDP_PORT_HOLD_HOOK: OnceLock<RwLock<Option<ExternalUdpPortHoldHook>>> =
    OnceLock::new();

fn external_udp_port_hold_hook_slot() -> &'static RwLock<Option<ExternalUdpPortHoldHook>> {
    EXTERNAL_UDP_PORT_HOLD_HOOK.get_or_init(|| RwLock::new(None))
}

/// 注册或清除跨进程 UDP 端口租约回调钩子（传 `None` 清除钩子）。
pub fn set_external_udp_port_hold_hook(hook: Option<ExternalUdpPortHoldHook>) {
    let mut guard = external_udp_port_hold_hook_slot()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *guard = hook;
}

/// P2P 打洞与直连期间持有的本地 UDP 端口暂停租约（三平台统一独占释放/恢复探测套接字，
/// 未命中本进程槽位时按需委托 [`ExternalUdpPortHoldHook`] 执行跨进程端口暂停/恢复）。
pub struct LocalUdpPortHoldGuard {
    slot_hold: Option<SlotPortHold>,
    _external_hold: Option<Box<dyn std::any::Any + Send + Sync>>,
}

impl LocalUdpPortHoldGuard {
    /// 当真正暂停了本进程 `ACTIVE_UDP_PROBE_SLOTS` 中的本地探测端口槽位时返回 `true`。
    pub fn is_holding_local_slot(&self) -> bool {
        self.slot_hold.is_some()
    }

    /// 当持有任意有效端口租约（本进程探测槽位暂停或跨进程外部租约句柄）时返回 `true`。
    pub fn is_holding(&self) -> bool {
        self.slot_hold.is_some() || self._external_hold.is_some()
    }
}

/// 在三平台（Linux / macOS / Windows）执行 P2P 打洞前临时释放同端口的持久化 UDP 探测套接字；
/// 当返回的守卫被 `Drop`（打洞失败或 P2P 会话结束）时自动重新绑定同一本地端口。
///
/// 优先命中本进程 `ACTIVE_UDP_PROBE_SLOTS`（不触发外部钩子）；本进程未命中时，先读锁克隆并立即释放
/// [`ExternalUdpPortHoldHook`] 锁，再在无锁状态下调用外部钩子以委托跨进程持有者暂停端口。
pub fn acquire_local_udp_port_for_p2p(port: Option<u16>) -> LocalUdpPortHoldGuard {
    let Some(p) = port.filter(|&v| v != 0) else {
        return LocalUdpPortHoldGuard {
            slot_hold: None,
            _external_hold: None,
        };
    };
    let slot = active_udp_probe_slots()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&p)
        .cloned();
    if let Some(slot_hold) = slot.map(|s| s.acquire_port_hold()) {
        return LocalUdpPortHoldGuard {
            slot_hold: Some(slot_hold),
            _external_hold: None,
        };
    }
    let hook = external_udp_port_hold_hook_slot()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let external_hold = hook.and_then(|cb| cb(p));
    LocalUdpPortHoldGuard {
        slot_hold: None,
        _external_hold: external_hold,
    }
}

/// 绑定了端口协调租约的 P2P QUIC 传输包装：确保在 `P2pQuicConnection` 彻底释放底层
/// UDP 端点后，才归还 [`LocalUdpPortHoldGuard`] 以便探测套接字安全恢复绑定。
pub(crate) struct P2pHeldTransport {
    conn: P2pQuicConnection,
    _port_hold: LocalUdpPortHoldGuard,
}

impl P2pHeldTransport {
    pub(crate) fn new(conn: P2pQuicConnection, port_hold: LocalUdpPortHoldGuard) -> Self {
        let port_hold = if conn.holds_local_port_lease() {
            port_hold
        } else {
            // 辅口或临时口胜出时未占用持久化本地打洞端口，立即归还 port_hold 恢复 10s NAT 续活。
            drop(port_hold);
            LocalUdpPortHoldGuard {
                slot_hold: None,
                _external_hold: None,
            }
        };
        Self {
            conn,
            _port_hold: port_hold,
        }
    }

    pub(crate) fn peer_mtls_identity(&self) -> Option<rc_net::mtls::PeerMtlsIdentity> {
        self.conn.peer_mtls_identity()
    }
}

impl Transport for P2pHeldTransport {
    fn send_datagram(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.conn.send_datagram(data)
    }

    fn send_datagrams_batch(&mut self, datagrams: &[Vec<u8>]) -> rc_types::Result<usize> {
        self.conn.send_datagrams_batch(datagrams)
    }

    fn send_datagrams_owned(&mut self, datagrams: Vec<Vec<u8>>) -> rc_types::Result<usize> {
        self.conn.send_datagrams_owned(datagrams)
    }

    fn send_reliable(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.conn.send_reliable(data)
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.conn.send_reliable_urgent(data)
    }

    fn poll(&mut self, timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
        self.conn.poll(timeout)
    }

    fn stats(&self) -> NetStats {
        self.conn.stats()
    }

    fn set_pacing_rate(&mut self, bps: u64) {
        self.conn.set_pacing_rate(bps);
    }

    fn set_tail_drop_non_idr(&mut self, enabled: bool) {
        self.conn.set_tail_drop_non_idr(enabled);
    }

    fn tx_queued_bytes(&self) -> usize {
        self.conn.tx_queued_bytes()
    }

    fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
        self.conn.tx_queued_bytes_and_idr()
    }

    fn tx_queue_snapshot_for_stream(&self, layer_id: u8) -> Option<rc_net::StreamTxQueueSnapshot> {
        self.conn.tx_queue_snapshot_for_stream(layer_id)
    }

    fn tx_queued_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.conn.tx_queued_bytes_for_stream(layer_id)
    }

    fn tx_queued_idr_bytes(&self) -> usize {
        self.conn.tx_queued_idr_bytes()
    }

    fn tx_queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.conn.tx_queued_idr_bytes_for_stream(layer_id)
    }

    fn tx_dropped_datagrams(&self) -> u64 {
        self.conn.tx_dropped_datagrams()
    }

    fn tx_abandoned_idr_frames(&self) -> u64 {
        self.conn.tx_abandoned_idr_frames()
    }

    fn rx_loss_counters(&self) -> Option<(u64, u64)> {
        self.conn.rx_loss_counters()
    }

    fn notify_fec_recovered(&mut self, header: &rc_proto::MediaHeader) {
        self.conn.notify_fec_recovered(header);
    }

    fn reset_layer(&self, layer_id: u8) {
        self.conn.reset_layer(layer_id);
    }

    fn tx_diag_snapshot(&self) -> rc_net::TransportTxDiag {
        self.conn.tx_diag_snapshot()
    }

    fn rx_diag_snapshot(&self) -> rc_net::TransportRxDiag {
        self.conn.rx_diag_snapshot()
    }

    fn tx_loss_rate(&self) -> f32 {
        self.conn.tx_loss_rate()
    }

    fn reliable_tx_queued_len(&self) -> usize {
        self.conn.reliable_tx_queued_len()
    }

    fn has_live_rtt(&self) -> bool {
        self.conn.has_live_rtt()
    }

    fn wake_handle(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        self.conn.wake_handle()
    }

    fn max_media_payload_hint(&self) -> Option<usize> {
        self.conn.max_media_payload_hint()
    }

    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.conn.local_addr()
    }

    fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        self.conn.remote_addr()
    }

    fn is_reliable_media(&self) -> bool {
        self.conn.is_reliable_media()
    }
}
