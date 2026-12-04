//! 多网卡 `RCBC v1` 多播信标收发与 `RCBQ v1` 主动探测工作循环。
//!
//! 保持 `RCBC v1` 100% 向后兼容的同时，将原有单网卡绑定强化为全物理网卡多播入组与广播，
//! 并在冷启动 / `clear_and_refresh()` 切网时发送 5 字节 `RCBQ v1` 主动探测包以把冷启动发现延迟
//! 从 ~1s 降至 `< 150ms`（老端自动静默忽略）。

#![deny(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockRef, Socket, Type};

use super::beacon::{
    decode_beacon, encode_beacon, encode_beacon_query, is_beacon_query, Beacon,
    DEFAULT_PEER_TTL_MS, MULTICAST_ADDR, MULTICAST_PORT,
};
use super::iface_probe::{active_multicast_ipv4s, detect_local_lan_ipv4};
use super::DiscoveryShared;

/// 默认信标广播周期。
const BROADCAST_INTERVAL: Duration = Duration::from_millis(1_500);

/// 接收超时分片（兼顾低功耗、`clear_and_refresh()` 切网快速响应与 `stop()` 快速回收）。
const RECV_POLL_TIMEOUT: Duration = Duration::from_millis(100);

/// 多播网卡复检周期（检测局域网 IP 变化或补做首次加入失败的重试，U-M4）。
const MULTICAST_IFACE_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// `RCBQ` 主动探测二连发间隔。
const ACTIVE_PROBE_RETRY_DELAY: Duration = Duration::from_millis(200);

/// 响应 `RCBQ` 主动探测的最小限频间隔（防多播放大）。
const MIN_PROBE_REPLY_INTERVAL: Duration = Duration::from_millis(500);

/// 多播套接字与多网卡加入状态（用于 U-M3 / U-M4 周期复检与重加组）。
pub(super) struct DiscoverySocket {
    pub(super) sock: UdpSocket,
    pub(super) can_recv: bool,
    lan_iface: Option<Ipv4Addr>,
    joined_ifaces: Vec<Ipv4Addr>,
    joined_ok: bool,
}

fn join_multicast_on_ifaces(sock: &UdpSocket, ifaces: &[Ipv4Addr]) -> (Vec<Ipv4Addr>, bool) {
    let mut joined = Vec::new();
    for &ip in ifaces {
        if sock.join_multicast_v4(&MULTICAST_ADDR, &ip).is_ok() {
            joined.push(ip);
        }
    }
    if joined.is_empty() {
        let ok = sock
            .join_multicast_v4(&MULTICAST_ADDR, &Ipv4Addr::UNSPECIFIED)
            .is_ok();
        if ok {
            joined.push(Ipv4Addr::UNSPECIFIED);
        }
        return (joined, ok);
    }
    (joined, true)
}

impl DiscoverySocket {
    /// 绑定多播套接字：通过 `socket2` 开启 `SO_REUSEADDR`（Unix 下同时开启 `SO_REUSEPORT`）
    /// 后绑定 `0.0.0.0:19999` 收发双向；绑定失败时降级为临时端口只发送（U-M3 / U-M4）。
    pub(super) fn bind() -> Option<Self> {
        let active_ifaces = active_multicast_ipv4s();
        let lan_iface = active_ifaces
            .first()
            .copied()
            .or_else(detect_local_lan_ipv4);
        let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MULTICAST_PORT);

        if let Ok(raw) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
            let _ = raw.set_reuse_address(true);
            #[cfg(unix)]
            let _ = raw.set_reuse_port(true);
            if raw.bind(&bind_addr.into()).is_ok() {
                let sock: UdpSocket = raw.into();
                let _ = sock.set_read_timeout(Some(RECV_POLL_TIMEOUT));
                // 开启多播回环，依靠 `PeerTable::self_instance_id` 过滤自身回环包，
                // 从而支持同机多实例互发现（U-M3）。
                let _ = sock.set_multicast_loop_v4(true);
                if let Some(ip) = lan_iface {
                    let _ = SockRef::from(&sock).set_multicast_if_v4(&ip);
                }
                let (joined_ifaces, joined_ok) = join_multicast_on_ifaces(&sock, &active_ifaces);
                return Some(Self {
                    sock,
                    can_recv: true,
                    lan_iface,
                    joined_ifaces,
                    joined_ok,
                });
            }
        }

        if let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)) {
            let _ = sock.set_read_timeout(Some(RECV_POLL_TIMEOUT));
            let _ = sock.set_multicast_loop_v4(true);
            if let Some(ip) = lan_iface {
                let _ = SockRef::from(&sock).set_multicast_if_v4(&ip);
            }
            return Some(Self {
                sock,
                can_recv: false,
                lan_iface,
                joined_ifaces: active_ifaces,
                joined_ok: false,
            });
        }
        None
    }

    /// 检查本机局域网 IPv4 集合是否变化或首次入组失败；必要时重新设置出向网卡并重加多播组（U-M4）。
    fn refresh_multicast_iface(&mut self) {
        self.refresh_multicast_iface_inner(false);
    }

    /// 按需或强制（切网/唤醒触发）重新探测出向网卡并重加多播组。
    fn refresh_multicast_iface_inner(&mut self, force: bool) {
        let current_ifaces = active_multicast_ipv4s();
        let current_lan = current_ifaces
            .first()
            .copied()
            .or_else(detect_local_lan_ipv4);
        let ifaces_changed = current_lan != self.lan_iface
            || (!current_ifaces.is_empty() && current_ifaces != self.joined_ifaces);
        if !force && !ifaces_changed && (!self.can_recv || self.joined_ok) {
            return;
        }
        if self.can_recv && self.joined_ok && (ifaces_changed || force) {
            for &old_ip in &self.joined_ifaces {
                let _ = self.sock.leave_multicast_v4(&MULTICAST_ADDR, &old_ip);
            }
            self.joined_ifaces.clear();
            self.joined_ok = false;
        }
        self.lan_iface = current_lan;
        if let Some(ip) = current_lan {
            let _ = SockRef::from(&self.sock).set_multicast_if_v4(&ip);
        }
        if self.can_recv {
            let (joined, ok) = join_multicast_on_ifaces(&self.sock, &current_ifaces);
            self.joined_ifaces = joined;
            self.joined_ok = ok;
        } else {
            self.joined_ifaces = current_ifaces;
        }
    }

    /// 在所有活跃物理网卡上发送多播报文（无特定网卡列表时走默认出向路由）。
    fn send_multicast_all(&self, pkt: &[u8], target: SocketAddrV4) {
        let send_ifaces: Vec<Ipv4Addr> = self
            .joined_ifaces
            .iter()
            .copied()
            .filter(|ip| !ip.is_unspecified())
            .collect();
        if send_ifaces.is_empty() {
            let _ = self.sock.send_to(pkt, target);
            return;
        }
        for ip in send_ifaces {
            let _ = SockRef::from(&self.sock).set_multicast_if_v4(&ip);
            let _ = self.sock.send_to(pkt, target);
        }
    }
}

pub(super) fn run_discovery_loop(
    instance_id: u64,
    device_name: String,
    enable_active_probe: bool,
    shared: Arc<DiscoveryShared>,
) {
    let origin = Instant::now();
    let target = SocketAddrV4::new(MULTICAST_ADDR, MULTICAST_PORT);
    let mut socket_opt = DiscoverySocket::bind();
    let mut last_broadcast: Option<Instant> = None;
    let mut last_iface_check = Instant::now();
    let mut last_probe_reply: Option<Instant> = None;
    let mut active_probes_remaining: u8 = if enable_active_probe { 2 } else { 0 };
    let mut next_probe_at = Instant::now();
    let mut seen_refresh_gen = 0u64;
    let mut recv_buf = [0u8; 256];
    let query_pkt = encode_beacon_query();

    while !shared.stop_flag.load(Ordering::Acquire) {
        let now_ms = u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        let current_refresh_gen = shared.refresh_gen.load(Ordering::Acquire);
        let refresh_requested = current_refresh_gen != seen_refresh_gen;
        if refresh_requested {
            seen_refresh_gen = current_refresh_gen;
            last_broadcast = None;
            last_iface_check = Instant::now();
            if enable_active_probe {
                active_probes_remaining = 2;
                next_probe_at = Instant::now();
            }
            if let Some(ref mut ds) = socket_opt {
                ds.refresh_multicast_iface_inner(true);
            } else {
                socket_opt = DiscoverySocket::bind();
            }
        }

        if let Some(ref mut ds) = socket_opt {
            if !refresh_requested && last_iface_check.elapsed() >= MULTICAST_IFACE_CHECK_INTERVAL {
                last_iface_check = Instant::now();
                ds.refresh_multicast_iface();
            }

            // 1) 冷启动 / 切网时发送至多 2 次轻量 RCBQ 主动探测（间隔 200ms）。
            if active_probes_remaining > 0 && Instant::now() >= next_probe_at {
                ds.send_multicast_all(&query_pkt, target);
                active_probes_remaining -= 1;
                next_probe_at = Instant::now() + ACTIVE_PROBE_RETRY_DELAY;
            }

            // 2) 定期或在状态变更 / 切网刷新时发送本机 RCBC v1 信标。
            let adv = *shared.advertising.lock().unwrap_or_else(|e| e.into_inner());
            let dirty = shared.advertising_dirty.swap(false, Ordering::AcqRel);
            let should_send = dirty
                || last_broadcast
                    .map(|t| t.elapsed() >= BROADCAST_INTERVAL)
                    .unwrap_or(true);
            if should_send {
                if let Some((listen_port, requires_password)) = adv {
                    let device_id = shared
                        .local_device_id
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    let pkt = encode_beacon(&Beacon {
                        instance_id,
                        listen_port,
                        requires_password,
                        name: device_name.clone(),
                        device_id,
                    });
                    ds.send_multicast_all(&pkt, target);
                    last_broadcast = Some(Instant::now());
                } else {
                    last_broadcast = None;
                }
            }

            if refresh_requested {
                shared
                    .refresh_applied_gen
                    .store(seen_refresh_gen, Ordering::Release);
            }

            // 3) 接收同网段信标或 RCBQ 主动查询（100ms 超时分片，兼顾切网快速响应与停机回收）。
            if ds.can_recv {
                match ds.sock.recv_from(&mut recv_buf) {
                    Ok((len, src)) => {
                        let slice = &recv_buf[..len];
                        if let Some(beacon) = decode_beacon(slice) {
                            let rx_ms =
                                u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX);
                            let mut guard = shared.peers.lock().unwrap_or_else(|e| e.into_inner());
                            if shared.refresh_gen.load(Ordering::Acquire) == seen_refresh_gen {
                                guard.upsert(src.ip(), beacon, rx_ms);
                            }
                        } else if is_beacon_query(slice) {
                            let can_reply = last_probe_reply
                                .map(|t| t.elapsed() >= MIN_PROBE_REPLY_INTERVAL)
                                .unwrap_or(true);
                            if can_reply {
                                if let Some((listen_port, requires_password)) =
                                    *shared.advertising.lock().unwrap_or_else(|e| e.into_inner())
                                {
                                    let device_id = shared
                                        .local_device_id
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .clone();
                                    let pkt = encode_beacon(&Beacon {
                                        instance_id,
                                        listen_port,
                                        requires_password,
                                        name: device_name.clone(),
                                        device_id,
                                    });
                                    ds.send_multicast_all(&pkt, target);
                                    last_probe_reply = Some(Instant::now());
                                }
                            }
                        }
                    }
                    Err(_) => {
                        // 超时或临时网络错误静默忽略。
                    }
                }
            } else {
                thread::sleep(RECV_POLL_TIMEOUT);
            }
        } else {
            if refresh_requested {
                shared
                    .refresh_applied_gen
                    .store(seen_refresh_gen, Ordering::Release);
            }
            thread::sleep(RECV_POLL_TIMEOUT);
        }

        // 4) 清理过期的周期心跳节点（事件驱动的 mDNS / 外部注入节点不受心跳 TTL 淘汰）。
        shared
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .prune(now_ms, DEFAULT_PEER_TTL_MS);
    }
}
