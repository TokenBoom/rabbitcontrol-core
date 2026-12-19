//! 多路并发无头会话池（最多 [`MAX_CONCURRENT_SESSIONS`] = 8 路）与动态原始视频广播扇出。

pub mod device_book;
mod input_ops;
mod pump;
pub mod session;

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rc_client_core::codec_selector::CodecSelectionPref;
use rc_client_core::session_bridge::{
    SessionHandle, SessionHeadlessOverrides, SessionMtlsBundle, UiSessionConfig,
};
use rc_pipeline::RawVideoFrame;
use rc_render::Renderer;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use device_book::{validate_alias, CredentialSource, DeviceBook, DeviceBookEntry};
pub use session::{
    ManagedSession, RemoteDirListing, SessionLifecycle, SessionStatusSnapshot, UnlockState,
};

use crate::arbiter::ControlArbiter;
use crate::clipboard::AgentClipboardSlot;
use crate::error::{CtlError, CtlErrorCode};
use crate::frame_sink::HeadlessFrameSink;
use crate::hooks::{
    ConnectGrantRequest, CredentialSlot, CtlPlatformHooks, DeviceSummary, ResolvedConnectTarget,
};
use crate::input_engine::{HeldInputLeaseTracker, IdempotencyCache};
use crate::observation::ObservationStore;

/// 单守护进程允许的最大并发远控会话数。
pub const MAX_CONCURRENT_SESSIONS: usize = 8;

/// 广播给本地 Web 监看页的原始视频帧数据包。
#[derive(Debug, Clone)]
pub struct BroadcastVideoFrame {
    /// 所属会话 ID。
    pub session_id: String,
    /// 帧序号。
    pub seq: u64,
    /// 是否关键帧（IDR）。
    pub is_idr: bool,
    /// 编解码器名称（`"h264"` / `"hevc"` / `"av1"`）。
    pub codec: &'static str,
    /// 原始编码载荷（Annex-B）。
    pub data: Vec<u8>,
}

/// 原始视频帧广播监听器回调类型（供本地监看页服务动态注册/卸载）。
pub type VideoBroadcastSink = Arc<dyn Fn(BroadcastVideoFrame) + Send + Sync>;

/// `connect` 操作参数（手动实现脱敏 `Debug`，严禁在日志中泄露临时密码）。
#[derive(Clone, Serialize, Deserialize)]
pub struct ConnectOptions {
    /// 目标：设备别名、9 位设备码或 `ip:port` 直连地址。
    pub target: String,
    /// 授权模式：`"observe"`（仅观看）或 `"control"`（允许 Agent 控制）；缺省时优先沿用设备簿 `default_mode`，否则默认 `"control"`。
    #[serde(default)]
    pub mode: Option<String>,
    /// 目标正在被他人控制时是否强制抢占接管（默认 `false`）。
    #[serde(default)]
    pub takeover: bool,
    /// 是否优先启用硬件视频解码（默认 `true`；`--no-hw` 设为 `false` 时走真实软件解码器而非 `FakeDecoder`）。
    #[serde(default = "default_true")]
    pub prefer_hardware: bool,
    /// 仅在本地交互网页授权时传入的临时密码（内存自动清零，CLI 参数严禁接收明文密码）。
    #[serde(skip)]
    pub interactive_password: Option<Zeroizing<String>>,
    /// 仅测试/直连模式使用：显式注入的 mTLS 证书束。
    #[serde(skip)]
    pub explicit_mtls: Option<SessionMtlsBundle>,
}

impl fmt::Debug for ConnectOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectOptions")
            .field("target", &self.target)
            .field("mode", &self.mode)
            .field("takeover", &self.takeover)
            .field("prefer_hardware", &self.prefer_hardware)
            .field(
                "interactive_password",
                &self.interactive_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("has_explicit_mtls", &self.explicit_mtls.is_some())
            .finish()
    }
}

fn default_true() -> bool {
    true
}

/// 会话列表摘要条目。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummary {
    /// 会话 ID。
    pub session_id: String,
    /// 目标标识。
    pub target: String,
    /// 别名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// 生命周期阶段。
    pub lifecycle: SessionLifecycle,
    /// 控制权状态。
    pub control_state: crate::arbiter::ControlState,
    /// 当前分辨率。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<[u32; 2]>,
    /// 是否有已解码帧。
    pub has_frame: bool,
}

struct PendingTargetGuard<'a> {
    pool: &'a MultiSessionPool,
    target: String,
}

impl Drop for PendingTargetGuard<'_> {
    fn drop(&mut self) {
        self.pool
            .connecting_targets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.target);
    }
}

/// 多会话池管理器。
pub struct MultiSessionPool {
    config_dir: PathBuf,
    obs_root: PathBuf,
    hooks: Arc<dyn CtlPlatformHooks>,
    sessions: Mutex<BTreeMap<String, Arc<ManagedSession>>>,
    connecting_targets: Mutex<HashSet<String>>,
    next_sid: AtomicU64,
    video_sink: Arc<Mutex<Option<VideoBroadcastSink>>>,
    last_activity: Mutex<Instant>,
}

impl MultiSessionPool {
    /// 构造多会话池。
    #[must_use]
    pub fn new(config_dir: PathBuf, hooks: Arc<dyn CtlPlatformHooks>) -> Self {
        let obs_root = config_dir.join("obs");
        Self {
            config_dir,
            obs_root,
            hooks,
            sessions: Mutex::new(BTreeMap::new()),
            connecting_targets: Mutex::new(HashSet::new()),
            next_sid: AtomicU64::new(1),
            video_sink: Arc::new(Mutex::new(None)),
            last_activity: Mutex::new(Instant::now()),
        }
    }

    /// 返回配置目录路径。
    #[must_use]
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// 返回平台钩子句柄。
    #[must_use]
    pub fn hooks(&self) -> &Arc<dyn CtlPlatformHooks> {
        &self.hooks
    }

    /// 刷新最近活跃时间（供守护进程空闲超时回收判断）。
    pub fn touch(&self) {
        *self.last_activity.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    /// 距上次操作或最后一条活跃会话结束已空闲的时长（已终结会话不阻塞空闲回收）。
    #[must_use]
    pub fn idle_duration(&self) -> Duration {
        let active_count = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|s| !s.is_terminal())
            .count();
        let connecting_count = self
            .connecting_targets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        if active_count > 0 || connecting_count > 0 {
            return Duration::ZERO;
        }
        self.last_activity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .elapsed()
    }

    /// 动态注册或卸载本地监看页的原始视频广播接收器（对已建连和新建连会话均实时生效）。
    pub fn set_video_broadcast_sink(&self, sink: Option<VideoBroadcastSink>) {
        *self.video_sink.lock().unwrap_or_else(|e| e.into_inner()) = sink;
    }

    /// 汇总本机已登录同账号设备 + 本地设备簿记录。
    pub fn list_devices(&self) -> Result<Vec<DeviceSummary>, CtlError> {
        self.touch();
        let book = DeviceBook::load(&self.config_dir)?;
        let mut out = self.hooks.list_account_devices()?;

        for entry in book.devices.values() {
            if let Some(existing) = out.iter_mut().find(|d| d.device_id == entry.target) {
                existing.alias = Some(entry.alias.clone());
            } else {
                out.push(DeviceSummary {
                    device_id: entry.target.clone(),
                    alias: Some(entry.alias.clone()),
                    name: entry.alias.clone(),
                    os: "unknown".to_string(),
                    online: true,
                    source: "local_book".to_string(),
                    allow_remote_control: true,
                    active_controllers: Vec::new(),
                });
            }
        }
        Ok(out)
    }

    /// 列出全部会话摘要（包含刚断开待查询终态的会话，同时在建连时自动淘汰超额终态条目）。
    #[must_use]
    pub fn list_sessions(&self) -> Vec<SessionSummary> {
        self.touch();
        let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .map(|s| {
                let snap = s.status_snapshot();
                SessionSummary {
                    session_id: snap.session_id,
                    target: snap.target,
                    alias: snap.alias,
                    lifecycle: snap.lifecycle,
                    control_state: snap.control_state,
                    resolution: snap.resolution,
                    has_frame: snap.has_frame,
                }
            })
            .collect()
    }

    /// 按会话 ID 获取受管会话句柄。
    pub fn get_session(&self, sid: &str) -> Result<Arc<ManagedSession>, CtlError> {
        self.touch();
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(sid)
            .cloned()
            .ok_or_else(|| {
                CtlError::new(
                    CtlErrorCode::SessionNotFound,
                    format!("会话 {sid} 不存在或已断开"),
                )
            })
    }

    /// 建立新远控会话（支持同账号守护协同、设备簿别名与局域网 `ip:port` 直连）。
    pub fn connect(&self, mut opts: ConnectOptions) -> Result<SessionStatusSnapshot, CtlError> {
        self.touch();

        let book = DeviceBook::load(&self.config_dir)?;
        let book_entry = book.resolve(&opts.target).cloned();
        let resolved_mode = opts
            .mode
            .as_deref()
            .or_else(|| book_entry.as_ref().map(|e| e.default_mode.as_str()))
            .unwrap_or("control");
        if resolved_mode != "observe" && resolved_mode != "control" {
            return Err(CtlError::new(
                CtlErrorCode::InvalidArgs,
                "mode 仅支持 observe 或 control",
            ));
        }
        let allow_control = resolved_mode == "control";

        let resolved_target = book_entry
            .as_ref()
            .map(|e| e.target.clone())
            .unwrap_or_else(|| opts.target.clone());
        let alias = book_entry.as_ref().map(|e| e.alias.clone());

        // 原子清理已终结旧会话，并预占目标锁与容量配额，彻底消除并发建连 TOCTOU 竞态。
        {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let mut connecting = self
                .connecting_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            sessions.retain(|_, s| !s.is_terminal());
            let active_total = sessions.len() + connecting.len();
            if active_total >= MAX_CONCURRENT_SESSIONS {
                return Err(CtlError::new(
                    CtlErrorCode::SessionLimitReached,
                    format!("并行会话数已达上限 {MAX_CONCURRENT_SESSIONS}"),
                ));
            }
            if connecting.contains(&resolved_target)
                || sessions.values().any(|s| s.target == resolved_target)
            {
                return Err(CtlError::new(
                    CtlErrorCode::DeviceAlreadyConnected,
                    format!(
                        "目标设备 {resolved_target} 已存在活跃或建连中会话，请复用既有 session_id"
                    ),
                ));
            }
            connecting.insert(resolved_target.clone());
        }
        let _pending_guard = PendingTargetGuard {
            pool: self,
            target: resolved_target.clone(),
        };

        let password =
            self.resolve_access_password(book_entry.as_ref(), opts.interactive_password.take())?;

        let direct_addr = resolved_target.parse::<SocketAddr>().ok();
        let grant_target = if let Some(addr) = direct_addr {
            let mtls = opts.explicit_mtls.take().ok_or_else(|| {
                CtlError::new(
                    CtlErrorCode::AuthRequired,
                    "直连模式缺少 mTLS 设备证书束，请先登录本机 RabbitControl 或完成 setup",
                )
            })?;
            ResolvedConnectTarget {
                connect_addr: addr,
                relay_grant: None,
                mtls_config: mtls,
                owner_grant: None,
                owner_signer: None,
                lan_direct_addrs: vec![addr],
                self_device_id: Some("rcctl-cli".to_string()),
                self_device_name: Some("RabbitControl CLI".to_string()),
                udp_port_lease_id: None,
            }
        } else {
            let grant_req = ConnectGrantRequest {
                target_device_id: resolved_target.clone(),
                takeover: opts.takeover,
                mode: if allow_control {
                    "control".to_string()
                } else {
                    "watch_only".to_string()
                },
                timeout_ms: 10_000,
            };
            self.hooks
                .request_connect_grant(&grant_req)?
                .ok_or_else(|| {
                    CtlError::new(
                        CtlErrorCode::AuthRequired,
                        format!(
                            "无法解析目标 {resolved_target}：本机未检测到已登录的 RabbitControl 后台服务，请登录客户端或使用 ip:port 直连"
                        ),
                    )
                })?
        };

        let sid = format!("s{}", self.next_sid.fetch_add(1, Ordering::AcqRel));
        let obs_dir = self.obs_root.join(&sid);
        let frame_sink = HeadlessFrameSink::new();
        let clipboard = AgentClipboardSlot::new();
        let udp_lease = grant_target.udp_port_lease_id;

        let renderer_sink = frame_sink.clone();
        let renderer_hooks = Arc::clone(&self.hooks);
        let cb_slot_factory = clipboard.clone();
        let cb_slot_resp = clipboard.clone();
        let video_sink_slot = Arc::clone(&self.video_sink);
        let tap_sid = sid.clone();
        let raw_video_tap = Arc::new(move |frame: &RawVideoFrame<'_>| {
            let sink_opt = video_sink_slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(sink) = sink_opt {
                let codec = match frame.codec {
                    rc_encode::Codec::H264 => "h264",
                    rc_encode::Codec::Hevc => "hevc",
                    rc_encode::Codec::Av1 => "av1",
                };
                sink(BroadcastVideoFrame {
                    session_id: tap_sid.clone(),
                    seq: frame.seq.0,
                    is_idr: frame.kind == rc_types::FrameKind::Idr,
                    codec,
                    data: frame.data.to_vec(),
                });
            }
        });

        let overrides = SessionHeadlessOverrides {
            raw_video_tap: Some(raw_video_tap),
            renderer_factory: Some(Arc::new(move |_pcfg| {
                Ok((
                    Box::new(renderer_sink.as_renderer_with_hooks(Arc::clone(&renderer_hooks)))
                        as Box<dyn Renderer>,
                    "headless".to_string(),
                ))
            })),
            clipboard_factory: Some(Arc::new(move || Some(Box::new(cb_slot_factory.backend())))),
            on_clipboard_pull_resp: Some(Arc::new(move |req_id, available, text| {
                cb_slot_resp.on_pull_response(req_id, available, text);
            })),
        };

        let cfg = build_ui_session_config(
            grant_target,
            password.map(|z| z.to_string()),
            allow_control,
            opts.prefer_hardware,
            resolved_target.clone(),
        );

        let handle = match SessionHandle::try_spawn_with_overrides(cfg, None, Some(overrides)) {
            Ok(h) => h,
            Err(e) => {
                if let Some(lid) = udp_lease {
                    self.hooks.release_p2p_udp_port_lease(lid);
                }
                return Err(CtlError::new(
                    CtlErrorCode::Internal,
                    format!("启动会话线程失败: {e}"),
                ));
            }
        };
        let input = handle.input_handle();

        let state = Arc::new((
            Mutex::new(session::SessionMutableState {
                lifecycle: SessionLifecycle::Connecting,
                arbiter: ControlArbiter::new(allow_control),
                observations: ObservationStore::new(&sid),
                held: HeldInputLeaseTracker::new(),
                idempotency: IdempotencyCache::new(),
                transport: None,
                backend: None,
                displays: Vec::new(),
                active_display_id: 0,
                host_locked: false,
                host_login_window: false,
                supports_desktop_unlock: false,
                no_display_output: false,
                no_display_hint: None,
                unlock_state: UnlockState::Idle,
                unlock_invalid_password: false,
                unlock_retry_after_secs: None,
                agent_cursor_norm: None,
                last_error: None,
                last_idr_req_at: None,
                latest_remote_dir: None,
                remote_dir_seq: 0,
            }),
            Condvar::new(),
        ));

        let unlock_credential = book_entry
            .as_ref()
            .map(|e| e.unlock_credential.clone())
            .unwrap_or(CredentialSource::Prompt);
        let pump_stop = Arc::new(AtomicBool::new(false));
        let managed = Arc::new(ManagedSession {
            session_id: sid.clone(),
            target: resolved_target,
            alias,
            obs_dir,
            started_at: Instant::now(),
            handle,
            input,
            frame_sink,
            clipboard,
            udp_port_lease_id: Mutex::new(udp_lease),
            files_ls_lock: Mutex::new(()),
            unlock_op_lock: Mutex::new(()),
            hooks: Arc::clone(&self.hooks),
            unlock_credential,
            state,
            pump_stop,
            pump_thread: Mutex::new(None),
        });

        let pump_session = Arc::clone(&managed);
        let pump_handle = match thread::Builder::new()
            .name(format!("rcctl-pump-{sid}"))
            .spawn(move || pump::run_session_event_pump(pump_session))
        {
            Ok(th) => th,
            Err(e) => {
                managed.shutdown();
                return Err(CtlError::new(
                    CtlErrorCode::Internal,
                    format!("启动会话事件泵线程失败: {e}"),
                ));
            }
        };
        *managed
            .pump_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(pump_handle);

        let snap = managed.status_snapshot();
        {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let mut connecting = self
                .connecting_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            connecting.remove(&managed.target);
            sessions.insert(sid, managed);
        }
        Ok(snap)
    }

    /// 判断目标在本地设备簿中是否配置为交互式输入访问密码（`CredentialSource::Prompt`）。
    #[must_use]
    pub fn needs_prompt_password(&self, target: &str) -> bool {
        let Ok(book) = DeviceBook::load(&self.config_dir) else {
            return false;
        };
        book.resolve(target)
            .is_some_and(|e| matches!(e.access_credential, CredentialSource::Prompt))
    }

    fn resolve_access_password(
        &self,
        entry: Option<&DeviceBookEntry>,
        interactive: Option<Zeroizing<String>>,
    ) -> Result<Option<Zeroizing<String>>, CtlError> {
        if interactive.is_some() {
            return Ok(interactive);
        }
        let Some(entry) = entry else {
            return Ok(None);
        };
        match &entry.access_credential {
            CredentialSource::AccountOrNone => Ok(None),
            CredentialSource::Keyring => self
                .hooks
                .credential_get(&entry.alias, CredentialSlot::AccessPassword)
                .map(|opt| opt.map(Zeroizing::new)),
            CredentialSource::EnvVar { env_var } => match std::env::var(env_var) {
                Ok(v) if !v.is_empty() => Ok(Some(Zeroizing::new(v))),
                _ => Err(CtlError::new(
                    CtlErrorCode::CredentialUnavailable,
                    format!("环境变量 {env_var} 未设置或为空"),
                )),
            },
            CredentialSource::Prompt => Err(CtlError::new(
                CtlErrorCode::AuthRequired,
                format!("设备 {} 需要用户在本地监看页输入访问密码", entry.alias),
            )),
        }
    }

    /// 断开并回收指定会话（自动归还 P2P UDP 端口租约、释放按键并清理截图 PNG）。
    pub fn disconnect(&self, sid: &str) -> Result<(), CtlError> {
        self.touch();
        let removed = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sid)
            .ok_or_else(|| {
                CtlError::new(
                    CtlErrorCode::SessionNotFound,
                    format!("会话 {sid} 不存在或已断开"),
                )
            })?;
        removed.shutdown();
        self.touch();
        Ok(())
    }

    /// 断开并回收全部会话（守护进程停机时调用）。
    pub fn disconnect_all(&self) {
        let all: Vec<Arc<ManagedSession>> = {
            let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard).into_values().collect()
        };
        for s in all {
            s.shutdown();
        }
        self.touch();
    }
}

/// 构造无头会话池传给 `SessionHandle` 的 [`UiSessionConfig`]。
///
/// 保持 `prefer_hardware: true` 以确保进入真实平台媒体栈（而非落回无法解码真实码流的 `FakeDecoder`），
/// 同时通过 `prefer_hardware_decode` 精确控制 `--no-hw`（`false` 时请求平台软件解码器）。
pub fn build_ui_session_config(
    grant_target: ResolvedConnectTarget,
    password: Option<String>,
    allow_control: bool,
    prefer_hardware_decode: bool,
    resolved_target: String,
) -> UiSessionConfig {
    UiSessionConfig {
        connect_addr: grant_target.connect_addr,
        password,
        watch_only: !allow_control,
        prefer_hardware: true,
        prefer_hardware_decode,
        clipboard_enabled: allow_control,
        audio_enabled: false,
        still_refinement_enabled: true,
        codec_selection_pref: CodecSelectionPref::UltraLowLatency,
        relay_grant: grant_target.relay_grant,
        mtls_config: Some(grant_target.mtls_config),
        owner_grant: grant_target.owner_grant,
        owner_signer: grant_target.owner_signer,
        lan_direct_addrs: grant_target.lan_direct_addrs,
        target_device_id: Some(resolved_target),
        self_device_id: grant_target.self_device_id,
        self_device_name: grant_target.self_device_name,
        ..UiSessionConfig::default()
    }
}

impl Drop for MultiSessionPool {
    fn drop(&mut self) {
        self.disconnect_all();
    }
}
