use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::upnp::{map_udp_port, renew_udp_mapping, unmap_udp_port, UpnpMappingLease, UpnpStatus};

use super::shared_state::SharedState;
use super::udp_probe::ExternalMappingCheck;

/// UPnP / NAT-PMP 自动端口映射租期（1800 秒）。
pub(super) const UPNP_LEASE_SECS: u32 = 1800;
/// UPnP / NAT-PMP 探测、映射与续租超时上限（1500ms）。
pub(super) const UPNP_MAP_TIMEOUT: Duration = Duration::from_millis(1500);
/// UPnP / NAT-PMP 长连期间异步续租周期（900 秒，租期一半）。
pub(super) const UPNP_RENEW_INTERVAL: Duration = Duration::from_secs(900);
/// UPnP / NAT-PMP 尽力退租超时上限（500ms）。
const UPNP_UNMAP_TIMEOUT: Duration = Duration::from_millis(500);

impl SharedState {
    pub(super) fn disable_upnp_mapping(&self) {
        let old_lease = {
            let mut lease_guard = self.upnp_lease.lock().unwrap_or_else(|e| e.into_inner());
            self.upnp_enabled.store(false, Ordering::Release);
            self.upnp_gen.fetch_add(1, Ordering::AcqRel);
            self.upnp_heartbeat_needed.store(false, Ordering::Release);
            let old = lease_guard.take();
            *self
                .upnp_external_addr
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            *self.upnp_status.lock().unwrap_or_else(|e| e.into_inner()) = UpnpStatus::Disabled;
            old
        };
        if let Some(lease) = old_lease {
            spawn_upnp_unmap_task(lease);
        }
    }

    pub(super) fn prepare_upnp_if_enabled(
        &self,
        expected_udp_port: Option<u16>,
        next_status: UpnpStatus,
    ) -> Option<u64> {
        let (result, old_lease) = {
            let mut lease_guard = self.upnp_lease.lock().unwrap_or_else(|e| e.into_inner());
            if !self.upnp_enabled.load(Ordering::Acquire) || self.stop_flag.load(Ordering::Acquire)
            {
                return None;
            }
            if let Some(expected) = expected_udp_port {
                if self.local_udp_port.load(Ordering::Acquire) != expected {
                    return None;
                }
            }
            let next_gen = self.upnp_gen.fetch_add(1, Ordering::AcqRel) + 1;
            self.upnp_heartbeat_needed.store(false, Ordering::Release);
            let old = lease_guard.take();
            *self
                .upnp_external_addr
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            *self.upnp_status.lock().unwrap_or_else(|e| e.into_inner()) = next_status;
            (Some(next_gen), old)
        };
        if let Some(lease) = old_lease {
            spawn_upnp_unmap_task(lease);
        }
        result
    }

    /// 持 `upnp_lease -> upnp_external_addr -> upnp_status` 锁原子开启 UPnP 并复检当前 UDP 端口与连接态，
    /// 与并发 `clear_active_writer` / `reset_upnp_for_disconnect` 串行化，避免为已清零的旧端口发起无效映射。
    pub(super) fn enable_upnp_and_prepare(&self) -> Option<(u16, u64)> {
        // 在持 `upnp_lease` 锁之前快照 `(snap_port, snap_families)` 保持无环锁顺序，
        // 持锁后再以原子 `local_udp_port` 复检，与并发 `clear_active_writer` / `reset_upnp_for_disconnect` 严格串行化。
        let (snap_port, snap_families) = self.snapshot_local_udp_port_and_families();
        let (spawn_args, old_lease) = {
            let mut lease_guard = self.upnp_lease.lock().unwrap_or_else(|e| e.into_inner());
            if self.stop_flag.load(Ordering::Acquire) {
                return None;
            }
            let was_enabled = self.upnp_enabled.swap(true, Ordering::AcqRel);
            let mut addr_guard = self
                .upnp_external_addr
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut status_guard = self.upnp_status.lock().unwrap_or_else(|e| e.into_inner());
            if was_enabled
                && matches!(
                    *status_guard,
                    UpnpStatus::Discovering | UpnpStatus::Mapped { .. }
                )
            {
                return None;
            }

            let live_port = self.local_udp_port.load(Ordering::Acquire);
            let (port, families) = if live_port == 0 {
                (0, super::addr::UdpAddressFamilies::NONE)
            } else if live_port == snap_port {
                (snap_port, snap_families)
            } else {
                (live_port, self.local_udp_families())
            };
            let is_loopback = self.server_is_loopback.load(Ordering::Acquire);
            let is_proxied = self.proxy_active.load(Ordering::Acquire);

            let next_gen = self.upnp_gen.fetch_add(1, Ordering::AcqRel) + 1;
            self.upnp_heartbeat_needed.store(false, Ordering::Release);
            let old = lease_guard.take();
            *addr_guard = None;

            let (next_status, to_spawn) = if is_proxied {
                (
                    UpnpStatus::Unavailable {
                        reason: "已启用网络代理，已跳过 UPnP 网关探测".to_string(),
                    },
                    None,
                )
            } else if port == 0 || families == super::addr::UdpAddressFamilies::NONE {
                (UpnpStatus::Discovering, None)
            } else if !families.supports_v4() {
                (
                    UpnpStatus::Unavailable {
                        reason: "当前 UDP 探测套接字仅支持 IPv6，无需 IPv4 UPnP 映射".to_string(),
                    },
                    None,
                )
            } else if is_loopback {
                (
                    UpnpStatus::Unavailable {
                        reason: "本地回环调试模式已跳过 UPnP 网关探测".to_string(),
                    },
                    None,
                )
            } else {
                (UpnpStatus::Discovering, Some((port, next_gen)))
            };
            *status_guard = next_status;
            (to_spawn, old)
        };
        if let Some(lease) = old_lease {
            spawn_upnp_unmap_task(lease);
        }
        spawn_args
    }

    pub(super) fn reset_upnp_for_disconnect(&self) {
        let old_lease = {
            let mut lease_guard = self.upnp_lease.lock().unwrap_or_else(|e| e.into_inner());
            self.upnp_gen.fetch_add(1, Ordering::AcqRel);
            self.upnp_heartbeat_needed.store(false, Ordering::Release);
            let old = lease_guard.take();
            *self
                .upnp_external_addr
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            let next_status = if self.upnp_enabled.load(Ordering::Acquire)
                && !self.stop_flag.load(Ordering::Acquire)
            {
                UpnpStatus::Discovering
            } else {
                UpnpStatus::Disabled
            };
            *self.upnp_status.lock().unwrap_or_else(|e| e.into_inner()) = next_status;
            old
        };
        if let Some(lease) = old_lease {
            spawn_upnp_unmap_task(lease);
        }
    }

    pub(super) fn cleanup_upnp_on_stop(&self) {
        let old_lease = {
            let mut lease_guard = self.upnp_lease.lock().unwrap_or_else(|e| e.into_inner());
            self.upnp_gen.fetch_add(1, Ordering::AcqRel);
            self.upnp_heartbeat_needed.store(false, Ordering::Release);
            let old = lease_guard.take();
            *self
                .upnp_external_addr
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            if !self.upnp_enabled.load(Ordering::Acquire) {
                *self.upnp_status.lock().unwrap_or_else(|e| e.into_inner()) = UpnpStatus::Disabled;
            }
            old
        };
        if let Some(lease) = old_lease {
            spawn_upnp_unmap_task(lease);
        }
    }
}

fn spawn_upnp_unmap_task(lease: UpnpMappingLease) {
    let _ = thread::Builder::new()
        .name("rc-upnp-unmap".to_string())
        .spawn(move || {
            unmap_udp_port(&lease, UPNP_UNMAP_TIMEOUT);
        });
}

pub(super) fn spawn_upnp_map_task(shared: Arc<SharedState>, bound_udp_port: u16, generation: u64) {
    let _ = thread::Builder::new()
        .name("rc-upnp-map".to_string())
        .spawn(move || {
            if shared.upnp_gen.load(Ordering::Acquire) != generation
                || shared.local_udp_port.load(Ordering::Acquire) != bound_udp_port
                || !shared.upnp_enabled.load(Ordering::Acquire)
                || shared.proxy_active.load(Ordering::Acquire)
                || shared.stop_flag.load(Ordering::Acquire)
            {
                return;
            }
            let res = verify_mapped_lease_or_unmap(
                &shared,
                generation,
                map_udp_port(bound_udp_port, UPNP_LEASE_SECS, UPNP_MAP_TIMEOUT),
            );
            apply_upnp_map_result(&shared, generation, res);
        });
}

pub(super) fn maybe_spawn_upnp_renew(shared: &Arc<SharedState>) {
    if !shared.upnp_enabled.load(Ordering::Acquire)
        || shared.proxy_active.load(Ordering::Acquire)
        || shared.stop_flag.load(Ordering::Acquire)
    {
        return;
    }
    let (generation, lease_opt) = {
        let lease_guard = shared.upnp_lease.lock().unwrap_or_else(|e| e.into_inner());
        (shared.upnp_gen.load(Ordering::Acquire), lease_guard.clone())
    };
    let Some(lease) = lease_opt else {
        return;
    };
    let shared_bg = Arc::clone(shared);
    let _ = thread::Builder::new()
        .name("rc-upnp-renew".to_string())
        .spawn(move || {
            let res = verify_mapped_lease_or_unmap(
                &shared_bg,
                generation,
                renew_udp_mapping(&lease, UPNP_LEASE_SECS, UPNP_MAP_TIMEOUT),
            );
            apply_upnp_map_result(&shared_bg, generation, res);
        });
}

fn verify_mapped_lease_or_unmap(
    shared: &SharedState,
    generation: u64,
    result: Result<UpnpMappingLease, String>,
) -> Result<UpnpMappingLease, String> {
    let Ok(lease) = result else {
        return result;
    };
    if shared.proxy_active.load(Ordering::Acquire)
        || shared.upnp_gen.load(Ordering::Acquire) != generation
        || shared.stop_flag.load(Ordering::Acquire)
    {
        unmap_udp_port(&lease, UPNP_UNMAP_TIMEOUT);
        return Err("UPnP/PCP 自检前状态已失效或代理激活".to_string());
    }
    let probe_opt = shared
        .active_probe
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(probe) = probe_opt {
        if let ExternalMappingCheck::Unreachable(reason) = probe
            .verify_external_mapping_reachability(
                lease.external_addr,
                &shared.nat_profile,
                &shared.stop_flag,
            )
        {
            unmap_udp_port(&lease, UPNP_UNMAP_TIMEOUT);
            return Err(reason);
        }
    }
    Ok(lease)
}

pub(super) fn trigger_upnp_for_bound_udp(
    shared: &Arc<SharedState>,
    bound_udp_port: u16,
    bound_udp_families: super::addr::UdpAddressFamilies,
    server_is_loopback: bool,
) {
    if !shared.upnp_enabled.load(Ordering::Acquire) || shared.stop_flag.load(Ordering::Acquire) {
        return;
    }
    if bound_udp_port == 0 || bound_udp_families == super::addr::UdpAddressFamilies::NONE {
        let _ = shared.prepare_upnp_if_enabled(
            None,
            UpnpStatus::Unavailable {
                reason: "未绑定持久化 UDP 探测端口".to_string(),
            },
        );
        return;
    }
    if !bound_udp_families.supports_v4() {
        let _ = shared.prepare_upnp_if_enabled(
            Some(bound_udp_port),
            UpnpStatus::Unavailable {
                reason: "当前 UDP 探测套接字仅支持 IPv6，无需 IPv4 UPnP 映射".to_string(),
            },
        );
        return;
    }
    if server_is_loopback {
        let _ = shared.prepare_upnp_if_enabled(
            Some(bound_udp_port),
            UpnpStatus::Unavailable {
                reason: "本地回环调试模式已跳过 UPnP 网关探测".to_string(),
            },
        );
        return;
    }
    if let Some(generation) =
        shared.prepare_upnp_if_enabled(Some(bound_udp_port), UpnpStatus::Discovering)
    {
        spawn_upnp_map_task(Arc::clone(shared), bound_udp_port, generation);
    }
}

pub(super) fn apply_upnp_map_result(
    shared: &SharedState,
    generation: u64,
    result: Result<UpnpMappingLease, String>,
) {
    let mut lease_to_unmap: Option<UpnpMappingLease> = None;
    {
        let mut lease_guard = shared.upnp_lease.lock().unwrap_or_else(|e| e.into_inner());
        let stale = shared.upnp_gen.load(Ordering::Acquire) != generation
            || !shared.upnp_enabled.load(Ordering::Acquire)
            || shared.stop_flag.load(Ordering::Acquire);
        if stale {
            if let Ok(stale_lease) = result {
                lease_to_unmap = Some(stale_lease);
            }
        } else {
            match result {
                Ok(lease) => {
                    let ext_str = lease.external_addr.to_string();
                    let proto_str = lease.protocol.as_str().to_string();
                    let new_ext_addr = lease.external_addr;
                    if let Some(prev) = lease_guard.replace(lease) {
                        if prev.external_addr != new_ext_addr {
                            lease_to_unmap = Some(prev);
                        }
                    }
                    let mut addr_guard = shared
                        .upnp_external_addr
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let changed = addr_guard.as_deref() != Some(ext_str.as_str());
                    *addr_guard = Some(ext_str.clone());
                    let mut status_guard =
                        shared.upnp_status.lock().unwrap_or_else(|e| e.into_inner());
                    *status_guard = UpnpStatus::Mapped {
                        external_addr: ext_str,
                        protocol: proto_str,
                    };
                    if changed {
                        shared.upnp_heartbeat_needed.store(true, Ordering::Release);
                    }
                }
                Err(reason) => {
                    *lease_guard = None;
                    *shared
                        .upnp_external_addr
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = None;
                    *shared.upnp_status.lock().unwrap_or_else(|e| e.into_inner()) =
                        UpnpStatus::Unavailable { reason };
                }
            }
        }
    }
    if let Some(lease) = lease_to_unmap {
        unmap_udp_port(&lease, UPNP_UNMAP_TIMEOUT);
    }
}
