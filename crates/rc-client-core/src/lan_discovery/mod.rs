//! 局域网设备发现引擎（Bonjour / mDNS-SD + 强化版多网卡 `RCBC v1` 多播 + 宿主外部注入三源融合）。
//!
//! 本模块**严禁引入 `tauri` 类型**，全模块 `#![deny(unsafe_code)]`；
//! 状态管理 [`PeerTable`] 遵循铁律 4（所有时间由调用方注入 `now_ms: u64`），
//! 便于离线确定性单测。
//!
//! # 双栈兼容与 Apple 合规设计
//! - **iOS**：通过 [`LanDiscoveryConfig::passive_only`] 关闭原始 UDP 多播与内置 mDNS 套接字，
//!   由 Swift 宿主调用 Apple 官方 Bonjour 系统 API（`NWBrowser` + `dnssd`）发现 `_rabbitcontrol._udp`
//!   并经 [`LanDiscoveryHandle::upsert_external_peer`] 注入统一 [`PeerTable`]，零 `multicast` 特殊授权；
//! - **macOS**：`rc-platform-macos` 通过 [`register_mdns_provider`] 注入系统 `mDNSResponder`（`dns_sd.h`）
//!   提供者，同时保留多网卡 `RCBC v1` 兼容老端；
//! - **Windows / Linux / Android**：未注册原生 [`MdnsProvider`] 时自动启用内置纯安全 Rust RFC 6762/6763
//!   mDNS-SD 引擎并与多网卡 `RCBC v1` 双栈并跑；Android 宿主亦可通过外部注入口叠加系统 `NsdManager`。

#![deny(unsafe_code)]

use std::any::Any;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

mod beacon;
mod iface_probe;
mod mdns;
mod mdns_builtin;
mod mdns_cache;
mod multicast;
mod peer_table;

/// 当前信标协议版本（同时由 `scripts/build-release-manifest.py` 直接读取）。
pub const BEACON_VERSION: u8 = 1;

/// 局域网后台发现双线程（内置 mDNS 与 `RCBC` 组播 5s 周期复检）共享网卡快照缓存的短 TTL。
pub(super) const LAN_IFACE_CACHE_TTL: Duration = Duration::from_secs(2);

pub use beacon::{
    decode_beacon, encode_beacon, encode_beacon_query, is_beacon_query, Beacon, BEACON_HEADER_LEN,
    BEACON_MAGIC, BEACON_QUERY_MAGIC, DEFAULT_PEER_TTL_MS, FLAG_REQUIRES_PASSWORD,
    MAX_BEACON_NAME_LEN, MULTICAST_ADDR, MULTICAST_PORT,
};
pub use iface_probe::{
    detect_local_interface_ips, detect_local_interface_ips_for_targets, detect_local_lan_ipv4,
    detect_local_lan_ipv4_for_targets, discover_local_lan_ipv4s, is_usable_lan_ipv4,
    local_hostname, LocalInterfaceIps,
};
pub use mdns::{
    decode_mdns_txt_record, encode_mdns_txt_record, format_mdns_instance_name,
    format_mdns_synthetic_hostname, parse_mdns_instance_name, register_mdns_provider, MdnsEvent,
    MdnsEventCallback, MdnsProvider, MdnsServiceRecord, ParsedMdnsTxt, MDNS_DOMAIN,
    MDNS_MULTICAST_ADDR, MDNS_MULTICAST_V6_ADDR, MDNS_PORT, MDNS_SERVICE_FULL_TYPE,
    MDNS_SERVICE_TYPE, MDNS_TXT_VERSION,
};
pub use peer_table::{
    is_acceptable_mdns_addr, DiscoverySource, ExternalLanPeer, LanPeer, PeerTable,
    MAX_ADDRS_PER_PEER, MAX_PEERS,
};

use beacon::is_valid_beacon_device_id;
use mdns::{current_mdns_os_tag, registered_mdns_provider};
use mdns_builtin::BuiltinMdnsHandle;
use multicast::run_discovery_loop;

#[cfg(test)]
use multicast::DiscoverySocket;

/// 局域网发现句柄运行配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanDiscoveryConfig {
    /// 是否启用传统 `RCBC v1` UDP 多播通道（`239.255.77.77:19999`；iOS 应设为 `false`）。
    pub enable_legacy_multicast: bool,
    /// 是否启用 mDNS-SD（优先使用已注册的平台 [`MdnsProvider`]，未注册时回退内置纯 Rust 引擎；iOS 应设为 `false`）。
    pub enable_mdns: bool,
    /// 是否在冷启动与切网时发送 5 字节 `RCBQ v1` 主动探测加速发现。
    pub enable_active_probe: bool,
}

impl Default for LanDiscoveryConfig {
    fn default() -> Self {
        Self {
            enable_legacy_multicast: true,
            enable_mdns: true,
            enable_active_probe: true,
        }
    }
}

impl LanDiscoveryConfig {
    /// 纯被动融合模式（不打开任何原始 UDP 多播或 5353 套接字，专供 iOS 搭配 `NWBrowser` + `dnssd` 外部注入）。
    pub const fn passive_only() -> Self {
        Self {
            enable_legacy_multicast: false,
            enable_mdns: false,
            enable_active_probe: false,
        }
    }
}

/// 广播配置状态（合并 `advertising` 与 `local_device_id`，保证单锁原子一致性与去重）。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct AdvertisingState {
    pub(super) advertising: Option<(u16, bool)>,
    pub(super) local_device_id: Option<String>,
}

/// 发现句柄与后台线程共享状态。
pub(super) struct DiscoveryShared {
    pub(super) adv_state: Mutex<AdvertisingState>,
    pub(super) advertising_dirty: AtomicBool,
    pub(super) peers: Mutex<PeerTable>,
    pub(super) refresh_gen: AtomicU64,
    pub(super) refresh_applied_gen: AtomicU64,
    pub(super) stop_flag: AtomicBool,
    /// 纯叶锁条件变量：用于无套接字降级/非超时错误退避/只发模式下的零丢唤醒定时休眠。
    pub(super) wake_cv: (Mutex<()>, Condvar),
    origin: Instant,
}

impl DiscoveryShared {
    pub(super) fn notify_wake(&self) {
        let _guard = self.wake_cv.0.lock().unwrap_or_else(|e| e.into_inner());
        self.wake_cv.1.notify_all();
    }

    pub(super) fn wait_wake_timeout(
        &self,
        seen_refresh_gen: u64,
        check_advertising_dirty: bool,
        timeout: Duration,
    ) {
        let guard = self.wake_cv.0.lock().unwrap_or_else(|e| e.into_inner());
        let is_idle = !self.stop_flag.load(Ordering::Acquire)
            && self.refresh_gen.load(Ordering::Acquire) == seen_refresh_gen
            && (!check_advertising_dirty || !self.advertising_dirty.load(Ordering::Acquire));
        if is_idle {
            let _ = self.wake_cv.1.wait_timeout(guard, timeout);
        }
    }

    pub(super) fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(super) fn apply_mdns_event_checked(&self, event: MdnsEvent, expected_gen: Option<u64>) {
        let now_ms = self.now_ms();
        let mut peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(gen) = expected_gen {
            if self.refresh_gen.load(Ordering::Acquire) != gen {
                return;
            }
        }
        match event {
            MdnsEvent::Upsert {
                instance_id,
                name,
                addrs,
                requires_password,
                device_id,
            } => {
                peers.upsert_sourced(
                    DiscoverySource::Mdns,
                    instance_id,
                    name,
                    addrs,
                    requires_password,
                    device_id,
                    now_ms,
                );
            }
            MdnsEvent::Remove { instance_id } => {
                peers.remove_source(instance_id, DiscoverySource::Mdns);
            }
        }
    }
}

enum ActiveMdnsBackend {
    Platform {
        provider: Arc<dyn MdnsProvider>,
        /// 以 `Mutex` 包装 `!Sync` 的平台浏览守卫，确保 [`LanDiscoveryHandle`] 保持 `Send + Sync`。
        browse_guard: Mutex<Option<Box<dyn Any + Send>>>,
    },
    Builtin(BuiltinMdnsHandle),
}

/// 局域网发现句柄。
///
/// 统一编排多网卡 `RCBC v1` 多播、Bonjour / mDNS-SD（原生 Provider 或内置纯 Rust 引擎）
/// 与宿主外部注入三类发现源；任一底层套接字不可用时自动静默降级，绝不 panic 或阻塞应用启动。
pub struct LanDiscoveryHandle {
    instance_id: u64,
    device_name: String,
    shared: Arc<DiscoveryShared>,
    /// 串行化 `set_advertising` / `set_local_device_id` 对 mDNS 后端的同步，防止并发乱序覆盖脑裂。
    mdns_sync_lock: Mutex<()>,
    thread: Option<JoinHandle<()>>,
    mdns: Option<ActiveMdnsBackend>,
}

impl LanDiscoveryHandle {
    /// 启动局域网发现（默认同时开启多网卡 `RCBC v1` 与 mDNS-SD；默认仅监听不广播，调用 [`Self::set_advertising`] 开启广播）。
    pub fn spawn(instance_id: u64, device_name: String) -> Self {
        Self::spawn_with_config(instance_id, device_name, LanDiscoveryConfig::default())
    }

    /// 按显式 [`LanDiscoveryConfig`] 启动局域网发现（例如 iOS 传入 [`LanDiscoveryConfig::passive_only`]）。
    pub fn spawn_with_config(
        instance_id: u64,
        device_name: String,
        config: LanDiscoveryConfig,
    ) -> Self {
        Self::spawn_inner(instance_id, device_name, config, registered_mdns_provider())
    }

    fn make_platform_mdns_callback(
        shared: Arc<DiscoveryShared>,
        expected_gen: u64,
    ) -> MdnsEventCallback {
        Arc::new(move |ev| {
            shared.apply_mdns_event_checked(ev, Some(expected_gen));
        })
    }

    pub(super) fn spawn_inner(
        instance_id: u64,
        device_name: String,
        config: LanDiscoveryConfig,
        platform_provider: Option<Arc<dyn MdnsProvider>>,
    ) -> Self {
        let shared = Arc::new(DiscoveryShared {
            adv_state: Mutex::new(AdvertisingState::default()),
            advertising_dirty: AtomicBool::new(false),
            peers: Mutex::new(PeerTable::new(instance_id)),
            refresh_gen: AtomicU64::new(0),
            refresh_applied_gen: AtomicU64::new(0),
            stop_flag: AtomicBool::new(false),
            wake_cv: (Mutex::new(()), Condvar::new()),
            origin: Instant::now(),
        });

        let thread = if config.enable_legacy_multicast {
            let t_shared = Arc::clone(&shared);
            let t_name = device_name.clone();
            let enable_probe = config.enable_active_probe;
            thread::Builder::new()
                .name("rc-ui-lan-discovery".to_string())
                .spawn(move || {
                    run_discovery_loop(instance_id, t_name, enable_probe, t_shared);
                })
                .ok()
        } else {
            None
        };

        let mdns = if config.enable_mdns {
            if let Some(provider) = platform_provider {
                let init_gen = shared.refresh_gen.load(Ordering::Acquire);
                let on_event = Self::make_platform_mdns_callback(Arc::clone(&shared), init_gen);
                match provider.start_browsing(on_event) {
                    Ok(guard) => Some(ActiveMdnsBackend::Platform {
                        provider,
                        browse_guard: Mutex::new(Some(guard)),
                    }),
                    Err(err) => {
                        eprintln!(
                            "rc-client-core lan_discovery: platform mDNS start_browsing failed ({err}); falling back to builtin mDNS"
                        );
                        Some(ActiveMdnsBackend::Builtin(BuiltinMdnsHandle::spawn(
                            instance_id,
                            Arc::clone(&shared),
                        )))
                    }
                }
            } else {
                Some(ActiveMdnsBackend::Builtin(BuiltinMdnsHandle::spawn(
                    instance_id,
                    Arc::clone(&shared),
                )))
            }
        } else {
            None
        };

        Self {
            instance_id,
            device_name,
            shared,
            mdns_sync_lock: Mutex::new(()),
            thread,
            mdns,
        }
    }

    fn build_mdns_record_from(&self, state: &AdvertisingState) -> Option<MdnsServiceRecord> {
        let (listen_port, requires_password) = state.advertising?;
        if listen_port == 0 {
            return None;
        }
        Some(MdnsServiceRecord {
            instance_id: self.instance_id,
            device_name: self.device_name.clone(),
            listen_port,
            requires_password,
            device_id: state.local_device_id.clone(),
            os_tag: Some(current_mdns_os_tag().to_string()),
        })
    }

    fn sync_mdns_record(&self, record: Option<MdnsServiceRecord>) {
        let Some(ref backend) = self.mdns else {
            return;
        };
        match backend {
            ActiveMdnsBackend::Platform { provider, .. } => {
                if let Err(err) = provider.set_advertising(self.instance_id, record) {
                    eprintln!(
                        "rc-client-core lan_discovery: platform mDNS set_advertising failed: {err}"
                    );
                }
            }
            ActiveMdnsBackend::Builtin(builtin) => {
                builtin.set_advertising(record);
            }
        }
    }

    /// 设置本机广播状态：`Some((listen_port, requires_password))` 开启双栈广播，`None` 停止广播并发送 mDNS Goodbye。
    ///
    /// 幂等去重：目标状态未变化时直接短路，避免重复触发 mDNS / `RCBC` 公告。
    pub fn set_advertising(&self, target: Option<(u16, bool)>) {
        let _sync_guard = self
            .mdns_sync_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let record = {
            let mut state = self
                .shared
                .adv_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if state.advertising == target {
                return;
            }
            state.advertising = target;
            self.shared.advertising_dirty.store(true, Ordering::Release);
            self.build_mdns_record_from(&state)
        };
        self.sync_mdns_record(record);
        drop(_sync_guard);
        self.shared.notify_wake();
    }

    /// 设置本机关联的 9 位数字设备码（仅合法 9 位数字会随 `RCBC` 信标与 mDNS TXT 广播）。
    ///
    /// 幂等去重：设备码未变化时直接短路；未处于广播状态时仅记录状态而不触发多余网络公告。
    pub fn set_local_device_id(&self, device_id: Option<String>) {
        let normalized = device_id
            .map(|s| s.trim().to_string())
            .filter(|s| is_valid_beacon_device_id(s));
        let _sync_guard = self
            .mdns_sync_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let record = {
            let mut state = self
                .shared
                .adv_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if state.local_device_id == normalized {
                return;
            }
            state.local_device_id = normalized;
            if state.advertising.is_none() {
                return;
            }
            self.shared.advertising_dirty.store(true, Ordering::Release);
            self.build_mdns_record_from(&state)
        };
        self.sync_mdns_record(record);
        drop(_sync_guard);
        self.shared.notify_wake();
    }

    /// 从宿主原生发现框架（如 iOS `NWBrowser` + `dnssd` 或 Android `NsdManager`）注入或刷新一个在线节点。
    ///
    /// 该节点以事件常驻租约写入 [`PeerTable`]（不受 6s 多播心跳 TTL 淘汰）；
    /// 返回 `true` 表示记录有效并已写入。
    pub fn upsert_external_peer(&self, peer: ExternalLanPeer) -> bool {
        let addrs = peer.parsed_addrs();
        if addrs.is_empty() {
            return false;
        }
        let now_ms = self.shared.now_ms();
        self.shared
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .upsert_sourced(
                DiscoverySource::ExternalInjected,
                peer.instance_id,
                peer.name,
                addrs,
                peer.requires_password,
                peer.device_id,
                now_ms,
            )
    }

    /// 从 [`PeerTable`] 摘除一条由宿主外部注入的节点记录（若同时存在其他活跃来源则保留其余来源）。
    pub fn remove_external_peer(&self, instance_id: u64) {
        self.shared
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove_source(instance_id, DiscoverySource::ExternalInjected);
    }

    /// 获取当前在线局域网节点快照。
    pub fn peers(&self) -> Vec<LanPeer> {
        self.shared
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot()
    }

    /// 查询指定 9 位设备码最近活跃的首选局域网直连地址（`UDP LAN` 路由快查）。
    pub fn lookup_lan_addr(&self, device_id: &str) -> Option<SocketAddr> {
        self.shared
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lookup_addr(device_id)
    }

    /// 查询指定 9 位设备码的全部局域网直连候选地址（多网卡 / 双栈排序，最多 4 个供 Happy Eyeballs 竞速）。
    pub fn lookup_lan_addrs(&self, device_id: &str) -> Vec<SocketAddr> {
        self.shared
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lookup_addrs(device_id)
    }

    /// 切网后立刻清空已缓存的局域网节点表，并通知所有活跃通道重新探测网卡、重发主动查询并刷新 mDNS 公告。
    ///
    /// 锁顺序严格遵守 `mdns_sync_lock` →（短作用域 `peers` 并立即释放）→ `browse_guard` → `provider.*`，
    /// 避免在持 `peers` 锁期间调用 `provider` 导致同步回调 `on_event -> peers.lock()` 触发 AB-AA 自死锁，
    /// 同时串行化并发 `clear_and_refresh` 防止旧代次倒置覆盖新订阅。
    pub fn clear_and_refresh(&self) {
        let _sync_guard = self
            .mdns_sync_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::net_iface::invalidate_interface_cache();
        let next_gen = self.shared.refresh_gen.fetch_add(1, Ordering::AcqRel) + 1;
        {
            self.shared
                .peers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
        if self.thread.is_none() {
            self.shared
                .refresh_applied_gen
                .store(next_gen, Ordering::Release);
        }
        if let Some(ref backend) = self.mdns {
            match backend {
                ActiveMdnsBackend::Platform {
                    provider,
                    browse_guard,
                } => {
                    let mut guard = browse_guard.lock().unwrap_or_else(|e| e.into_inner());
                    // 1. 先释放旧订阅（旧回调闭包绑定旧 gen，释放瞬间在途事件会被 refresh_gen 守卫拦截）。
                    drop(guard.take());
                    // 2. 再通知平台 provider 清空缓存并重启浏览（先于新 AddSubscriber）。
                    provider.refresh();
                    // 3. 仅在未停机时用最新 refresh_gen 重建订阅，避免刷新后失明或停机后泄漏守卫。
                    if !self.shared.stop_flag.load(Ordering::Acquire) {
                        let cur_gen = self.shared.refresh_gen.load(Ordering::Acquire);
                        let on_event =
                            Self::make_platform_mdns_callback(Arc::clone(&self.shared), cur_gen);
                        match provider.start_browsing(on_event) {
                            Ok(new_guard) => *guard = Some(new_guard),
                            Err(err) => {
                                eprintln!(
                                    "rc-client-core lan_discovery: platform mDNS start_browsing failed during refresh ({err})"
                                );
                                *guard = None;
                            }
                        }
                    }
                }
                ActiveMdnsBackend::Builtin(builtin) => builtin.refresh(),
            }
        }
        drop(_sync_guard);
        self.shared.notify_wake();
    }

    /// 停止全部发现后台任务并发送 mDNS Goodbye（幂等）。
    pub fn stop(&mut self) {
        self.shared.stop_flag.store(true, Ordering::Release);
        self.shared.notify_wake();
        if let Some(backend) = self.mdns.take() {
            match backend {
                ActiveMdnsBackend::Platform {
                    provider,
                    browse_guard,
                } => {
                    let _ = provider.set_advertising(self.instance_id, None);
                    let guard = browse_guard
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take();
                    drop(guard);
                }
                ActiveMdnsBackend::Builtin(mut builtin) => {
                    builtin.stop();
                }
            }
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for LanDiscoveryHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests;
