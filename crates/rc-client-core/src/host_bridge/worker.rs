use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rc_net::quic::{QuicAcceptWake, QuicEndpoint};

use super::approver::UiApprover;
use super::pipeline_factory::{
    bind_mtls_lan_endpoint, format_display_addr, BuiltUiHost, HostListener,
};
use super::queues::{
    drain_connect_cancels_and_match, drain_idle_force_disconnect_and_reconcile,
    emit_peer_connected, lan_stale_signal_cutoff, BoundedHostUpdateQueue,
    BoundedRelayIncomingQueue, PersistentOwnerTerminals,
};
use super::session_loop::drive_ui_host_session_with_switch_and_tracking;
use super::transport_dial::{
    build_and_handshake_transport, maybe_rotate_password_after_session, HandshakeTransportOutcome,
};
use super::transport_worker::serve_relay_incoming;
use super::types::{
    resolve_host_rate_limit_key, ActiveControllerPeerHints, ActiveRelayInterrupt, AuthRuntimeState,
    HostControllerTracking, HostTransportKind, HostUpdate, HostWorkerOptions, PasswordState,
    SharedActiveControllers, SharedFileTransferDir, DEFAULT_HOST_PORT, HOST_ACCEPT_SLICE,
    HOST_IDLE_ACCEPT_SLICE, HOST_QUIC_HANDSHAKE_TIMEOUT, RELAY_INCOMING_TTL,
};

/// 可随时被 `stop_flag` 打断的有界短退避，防止恶意/故障客户端高频触发 accept 错误导致 tight-loop 烧 CPU。
pub(super) fn sleep_cancelable(duration: Duration, stop_flag: &AtomicBool) {
    let deadline = Instant::now() + duration;
    while !stop_flag.load(Ordering::Acquire) {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

/// 根据连续 accept 非超时错误次数计算有界退避时长（前 2 次零退避，第 3 次起 20ms→40ms→50ms）。
pub(super) fn accept_error_backoff(consecutive_errors: u32) -> Option<Duration> {
    if consecutive_errors < 3 {
        None
    } else {
        let ms = 20u64
            .saturating_mul(u64::from(consecutive_errors - 2))
            .min(50);
        Some(Duration::from_millis(ms))
    }
}

struct HostWorkerCtx {
    actual_addr: SocketAddr,
    display_addr: String,
    listen_addr_shared: Arc<Mutex<SocketAddr>>,
    opts: HostWorkerOptions,
    updates: Arc<BoundedHostUpdateQueue>,
    approver: UiApprover,
    password_state: Arc<Mutex<PasswordState>>,
    password_version: Arc<AtomicU64>,
    auth_state: Arc<Mutex<AuthRuntimeState>>,
    config_version: Arc<AtomicU64>,
    incoming_relay: Arc<BoundedRelayIncomingQueue>,
    active_relay_interrupt: Arc<Mutex<Option<ActiveRelayInterrupt>>>,
    active_controllers: SharedActiveControllers,
    disconnect_flag: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    close_reason: Arc<AtomicU8>,
    lock_screen_count: Arc<AtomicU64>,
    file_transfer_dir: SharedFileTransferDir,
    idle_wake: Arc<QuicAcceptWake>,
    pending_listening_notify: bool,
    observed_pw_ver: u64,
    observed_cfg_ver: u64,
    owner_terminals: PersistentOwnerTerminals,
}

impl HostWorkerCtx {
    fn listener_backend_label(&self, listener: &HostListener) -> String {
        match listener {
            HostListener::MtlsLan { .. } | HostListener::AwaitingMtlsCert => {
                if self.opts.prefer_hardware {
                    "auto".to_string()
                } else {
                    "fake".to_string()
                }
            }
        }
    }

    fn try_build_listener_at(
        &self,
        addr: SocketAddr,
        cur_auth: &AuthRuntimeState,
    ) -> Result<HostListener, String> {
        match cur_auth.mtls_config.as_ref() {
            Some(bundle) => bind_mtls_lan_endpoint(addr, bundle)
                .map(|endpoint| HostListener::MtlsLan { endpoint }),
            None => {
                Err("pki.cert_missing: missing mtls_config for mandatory mTLS listener".to_string())
            }
        }
    }

    fn rebuild_listener(&mut self) -> Option<HostListener> {
        // #46 #12：与 `auth_state` 同锁原子读取 `version`，杜绝 `cur_auth` 与 `observed_cfg_ver` 撕裂。
        let (cur_auth, observed_cfg_ver) = {
            let st = self.auth_state.lock().unwrap_or_else(|e| e.into_inner());
            (st.clone(), st.version)
        };
        self.observed_cfg_ver = observed_cfg_ver;
        self.observed_pw_ver = self.password_version.load(Ordering::Acquire);
        if cur_auth.mtls_config.is_none() {
            return Some(HostListener::AwaitingMtlsCert);
        }

        // 前一轮 `QuicEndpoint` 在 tokio 后台异步释放 UDP 端口，
        // 立即重绑 `actual_addr` 可能短暂遇到 `AddrInUse`；短退避重试至多 24 次（~480ms），
        // 并在纯 IPv4 宿主机上支持 `[::]:port -> 0.0.0.0:port` 即时回退（含 AwaitingMtlsCert 升级）。
        let allow_ephemeral =
            self.actual_addr.port() == DEFAULT_HOST_PORT || self.opts.ephemeral_listen_port;
        let stop_flag = Arc::clone(&self.stop_flag);
        let actual_addr = self.actual_addr;
        let mut emitted_fallback_listening = false;
        let bind_res = super::handle::bind_with_fallbacks(
            actual_addr,
            24,
            Duration::from_millis(20),
            allow_ephemeral,
            Some(&stop_flag),
            |addr| self.try_build_listener_at(addr, &cur_auth),
        );
        match bind_res {
            Ok(l) => {
                let bound_addr = match &l {
                    HostListener::MtlsLan { endpoint } => endpoint.local_addr().ok(),
                    HostListener::AwaitingMtlsCert => None,
                };
                if let Some(new_addr) = bound_addr {
                    if new_addr != self.actual_addr {
                        self.actual_addr = new_addr;
                        *self
                            .listen_addr_shared
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = new_addr;
                        self.display_addr = format_display_addr(new_addr);
                        let backend = self.listener_backend_label(&l);
                        self.updates.push(HostUpdate::Listening {
                            listen_addr: self.actual_addr.to_string(),
                            display_addr: self.display_addr.clone(),
                            backend,
                        });
                        emitted_fallback_listening = true;
                    }
                }
                if self.pending_listening_notify
                    && !emitted_fallback_listening
                    && !self.stop_flag.load(Ordering::Acquire)
                {
                    let backend = self.listener_backend_label(&l);
                    self.updates.push(HostUpdate::Listening {
                        listen_addr: self.actual_addr.to_string(),
                        display_addr: self.display_addr.clone(),
                        backend,
                    });
                }
                self.pending_listening_notify = false;
                Some(l)
            }
            Err(last_err) => {
                if !self.stop_flag.load(Ordering::Acquire) {
                    self.updates.push(HostUpdate::error(last_err));
                }
                None
            }
        }
    }

    fn compute_idle_wait_slice(&self) -> Duration {
        if self.owner_terminals.engine.active_count() > 0 {
            return HOST_ACCEPT_SLICE;
        }
        if let Some(rem) = self
            .incoming_relay
            .next_ready_delay(RELAY_INCOMING_TTL, Duration::from_millis(180))
        {
            return rem.clamp(Duration::from_millis(5), HOST_ACCEPT_SLICE);
        }
        HOST_IDLE_ACCEPT_SLICE
    }

    fn serve_awaiting_mtls_cert(&mut self) {
        while !self.stop_flag.load(Ordering::Acquire) {
            let seen_wake_gen = self.idle_wake.current_gen();
            self.owner_terminals
                .sync_auth_and_poll(Some(self.auth_state.as_ref()));
            let _ = drain_idle_force_disconnect_and_reconcile(Some(&self.opts.signal_client));
            let _ = drain_connect_cancels_and_match(
                Some(&self.opts.signal_client),
                &self.incoming_relay,
                None,
            );
            if let Some(incoming) = self
                .incoming_relay
                .pop_ready(RELAY_INCOMING_TTL, Duration::from_millis(180))
            {
                self.updates.push(HostUpdate::from_spec_code(
                    crate::ui_error::codes::PKI_CERT_MISSING,
                    format!("incoming peer_id={}", incoming.peer_id),
                ));
                self.incoming_relay.purge_expired(RELAY_INCOMING_TTL);
                continue;
            }
            if self.config_version.load(Ordering::Acquire) != self.observed_cfg_ver {
                self.pending_listening_notify = true;
                break;
            }
            let wait_slice = self.compute_idle_wait_slice();
            let _ = self
                .idle_wake
                .wait_timeout(seen_wake_gen, Some(&self.stop_flag), wait_slice);
        }
    }

    /// 返回 `true` 表示外层 worker 循环应立即 `break`。
    fn serve_mtls_lan_listener(&mut self, endpoint: QuicEndpoint) -> bool {
        // mTLS LAN 监听循环：保持 endpoint 复用，直到需要切回 Plain、config_version 变更或收到信令入站会话。
        let mut need_rebind = false;
        let mut consecutive_accept_errors: u32 = 0;
        while !self.stop_flag.load(Ordering::Acquire) {
            let seen_wake_gen = self.idle_wake.current_gen();
            self.owner_terminals
                .sync_auth_and_poll(Some(self.auth_state.as_ref()));
            let _ = drain_idle_force_disconnect_and_reconcile(Some(&self.opts.signal_client));
            let _ = drain_connect_cancels_and_match(
                Some(&self.opts.signal_client),
                &self.incoming_relay,
                None,
            );
            if let Some(incoming) = self
                .incoming_relay
                .pop_ready(RELAY_INCOMING_TTL, Duration::from_millis(180))
            {
                serve_relay_incoming(
                    incoming,
                    &self.incoming_relay,
                    self.actual_addr,
                    &self.display_addr,
                    &self.opts,
                    &self.updates,
                    &self.approver,
                    &self.password_state,
                    &self.password_version,
                    &self.auth_state,
                    &self.config_version,
                    &self.active_relay_interrupt,
                    &self.active_controllers,
                    &self.disconnect_flag,
                    &self.stop_flag,
                    &self.close_reason,
                    &self.lock_screen_count,
                    &mut self.owner_terminals,
                    &self.file_transfer_dir,
                    Some(&endpoint),
                );
                self.incoming_relay.purge_expired(RELAY_INCOMING_TTL);
                continue;
            }
            if self.config_version.load(Ordering::Acquire) != self.observed_cfg_ver {
                need_rebind = true;
                self.pending_listening_notify = true;
                break;
            }
            self.observed_pw_ver = self.password_version.load(Ordering::Acquire);
            let wait_slice = self.compute_idle_wait_slice();
            match endpoint.accept_with_handshake_timeout_and_wake(
                wait_slice,
                HOST_QUIC_HANDSHAKE_TIMEOUT,
                Some(&self.stop_flag),
                Some((&self.idle_wake, seen_wake_gen)),
            ) {
                Ok(quic_transport) => {
                    consecutive_accept_errors = 0;
                    let session_started_at = Instant::now();
                    self.disconnect_flag.store(false, Ordering::Release);
                    let mtls_peer_did = quic_transport
                        .peer_mtls_identity()
                        .map(|id| id.device_id.clone());
                    let peer_label = match mtls_peer_did.as_deref() {
                        Some(did) => {
                            format!("设备 {} (LAN mTLS @ {})", did, quic_transport.remote_addr())
                        }
                        None => format!("{} (LAN mTLS)", quic_transport.remote_addr()),
                    };
                    let peer_rate_limit_key = resolve_host_rate_limit_key(
                        HostTransportKind::MtlsLan,
                        mtls_peer_did.as_deref(),
                        None,
                    );
                    match build_and_handshake_transport(
                        Box::new(quic_transport),
                        HostTransportKind::MtlsLan,
                        &peer_label,
                        peer_rate_limit_key,
                        self.actual_addr,
                        &self.opts,
                        &self.updates,
                        &self.approver,
                        &self.password_state,
                        &self.password_version,
                        &self.auth_state,
                        &self.config_version,
                        &self.disconnect_flag,
                        &self.stop_flag,
                    ) {
                        HandshakeTransportOutcome::Ready {
                            built,
                            streaming_started,
                            live_pw_ver,
                            live_cfg_ver,
                        } => {
                            let BuiltUiHost {
                                mut host,
                                clock,
                                clock_anchor,
                                backend_label,
                                hardware_video_active,
                                wake_guard,
                            } = *built;
                            streaming_started.store(true, Ordering::Release);
                            emit_peer_connected(&host, &peer_label, &self.updates);
                            let (hint_name, hint_hostname, hint_os) = mtls_peer_did
                                .as_deref()
                                .map(|did| {
                                    self.incoming_relay
                                        .peer_meta_hint_for(did, RELAY_INCOMING_TTL)
                                })
                                .unwrap_or((None, None, None));
                            let initial_hw_active = hardware_video_active.load(Ordering::Acquire)
                                || (self.opts.prefer_hardware
                                    && host.is_initial_pipeline_pending());
                            let outcome = drive_ui_host_session_with_switch_and_tracking(
                                &mut host,
                                &clock,
                                Some(&clock_anchor),
                                &self.updates,
                                &self.password_version,
                                live_pw_ver,
                                &self.config_version,
                                live_cfg_ver,
                                &self.disconnect_flag,
                                &self.stop_flag,
                                &self.close_reason,
                                HostTransportKind::MtlsLan,
                                self.opts.prefer_hardware,
                                self.opts.audio_enabled,
                                initial_hw_active,
                                &self.lock_screen_count,
                                Some(self.auth_state.as_ref()),
                                &mut self.owner_terminals,
                                wake_guard,
                                Arc::clone(&self.file_transfer_dir),
                                &self.opts.allow_assist_file_transfer,
                                &self.opts.window_mode_allowed,
                                Some(&self.incoming_relay),
                                mtls_peer_did.as_deref(),
                                session_started_at,
                                None,
                                Some(HostControllerTracking {
                                    active_controllers: Arc::clone(&self.active_controllers),
                                    peer_hints: ActiveControllerPeerHints {
                                        session_id_hint: None,
                                        relay_peer_id: None,
                                        relay_peer_name: hint_name,
                                        relay_peer_hostname: hint_hostname,
                                        relay_peer_os: hint_os,
                                        mtls_peer_did: mtls_peer_did.clone(),
                                        remote_addr: peer_label,
                                    },
                                    signal_client: Arc::clone(&self.opts.signal_client),
                                }),
                                Some(&endpoint),
                                Some(backend_label.as_ref()),
                            );
                            let reason = outcome.reason;
                            let last_backend = backend_label
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .clone();
                            self.disconnect_flag.store(false, Ordering::Release);
                            drop(host);
                            maybe_rotate_password_after_session(
                                &self.password_state,
                                &self.password_version,
                                &self.auth_state,
                                &self.updates,
                                &self.stop_flag,
                            );
                            self.updates.push(HostUpdate::ClientDisconnected { reason });
                            if !self.stop_flag.load(Ordering::Acquire) {
                                if crate::debug_log::is_debug_log_enabled() {
                                    crate::debug_log::log_host_lifecycle_event(
                                        "back_to_listening",
                                        &format!("path=mtls_lan addr={}", self.actual_addr),
                                    );
                                }
                                self.updates.push(HostUpdate::Listening {
                                    listen_addr: self.actual_addr.to_string(),
                                    display_addr: self.display_addr.clone(),
                                    backend: last_backend,
                                });
                            }
                            if outcome.preempted_by_incoming {
                                self.incoming_relay.purge_expired(RELAY_INCOMING_TTL);
                            } else {
                                self.incoming_relay.purge_for_peer_before(
                                    mtls_peer_did.as_deref(),
                                    lan_stale_signal_cutoff(session_started_at, Instant::now()),
                                    RELAY_INCOMING_TTL,
                                );
                            }
                        }
                        HandshakeTransportOutcome::Failed(_)
                        | HandshakeTransportOutcome::BuildError => {
                            self.disconnect_flag.store(false, Ordering::Release);
                        }
                    }
                }
                Err(rc_types::Error::Timeout(_)) => {
                    consecutive_accept_errors = 0;
                    continue;
                }
                Err(err) if rc_net::quic::is_endpoint_stopped_error(&err) => {
                    need_rebind = true;
                    self.pending_listening_notify = true;
                    break;
                }
                Err(_) => {
                    // 单个非法/半开客户端握手失败不得重建整个 UDP 端点；
                    // 连续失败 >= 3 次时做有界短退避，防高频恶意连接空转烧 CPU。
                    consecutive_accept_errors = consecutive_accept_errors.saturating_add(1);
                    if let Some(backoff) = accept_error_backoff(consecutive_accept_errors) {
                        sleep_cancelable(backoff, &self.stop_flag);
                    }
                    continue;
                }
            }
        }
        drop(endpoint);
        !need_rebind && self.stop_flag.load(Ordering::Acquire)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_host_worker(
    actual_addr: SocketAddr,
    listen_addr_shared: Arc<Mutex<SocketAddr>>,
    opts: HostWorkerOptions,
    first_listener: HostListener,
    updates: Arc<BoundedHostUpdateQueue>,
    approver: UiApprover,
    password_state: Arc<Mutex<PasswordState>>,
    password_version: Arc<AtomicU64>,
    auth_state: Arc<Mutex<AuthRuntimeState>>,
    config_version: Arc<AtomicU64>,
    incoming_relay: Arc<BoundedRelayIncomingQueue>,
    active_relay_interrupt: Arc<Mutex<Option<ActiveRelayInterrupt>>>,
    active_controllers: SharedActiveControllers,
    disconnect_flag: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    close_reason: Arc<AtomicU8>,
    lock_screen_count: Arc<AtomicU64>,
    file_transfer_dir: SharedFileTransferDir,
    idle_wake: Arc<QuicAcceptWake>,
) {
    let display_addr = format_display_addr(actual_addr);
    let mut ctx = HostWorkerCtx {
        actual_addr,
        display_addr,
        listen_addr_shared,
        opts,
        updates,
        approver,
        password_state,
        password_version,
        auth_state,
        config_version,
        incoming_relay,
        active_relay_interrupt,
        active_controllers,
        disconnect_flag,
        stop_flag,
        close_reason,
        lock_screen_count,
        file_transfer_dir,
        idle_wake,
        pending_listening_notify: false,
        // U-M1：`first_listener` 在 `HostHandle::spawn` 时以初始版本 0 构造；
        // 若在工作线程进入此处前调用方已调用 `set_password` 或修改鉴权配置，必须立即可见并重建。
        observed_pw_ver: 0,
        observed_cfg_ver: 0,
        owner_terminals: PersistentOwnerTerminals::new(),
    };

    let initial_backend = ctx.listener_backend_label(&first_listener);
    ctx.updates.push(HostUpdate::Listening {
        listen_addr: ctx.actual_addr.to_string(),
        display_addr: ctx.display_addr.clone(),
        backend: initial_backend,
    });

    let mut next_listener = Some(first_listener);

    while !ctx.stop_flag.load(Ordering::Acquire) {
        ctx.owner_terminals
            .sync_auth_and_poll(Some(ctx.auth_state.as_ref()));
        let listener = match next_listener.take() {
            Some(l) => l,
            None => match ctx.rebuild_listener() {
                Some(l) => l,
                None => break,
            },
        };

        match listener {
            HostListener::AwaitingMtlsCert => ctx.serve_awaiting_mtls_cert(),
            HostListener::MtlsLan { endpoint } => {
                if ctx.serve_mtls_lan_listener(endpoint) {
                    break;
                }
            }
        }
    }
}
