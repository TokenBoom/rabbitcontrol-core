use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::cert_manager::CertManager;
use crate::server_config::ServerConfig;

use super::http::AuthHttpClient;
use super::types::{
    delete_auth_session, load_auth_session, save_auth_session, AuthClientError, AuthTokenResponse,
    LoginRequest, RegisterRequest, StoredAuthSession,
};

fn default_unix_time_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(u64::MAX)
}

/// 认证状态文件跨进程互斥锁等待上限（须大于单次 HTTP 连接 5s + 读写 10s = 15s，防止慢刷拖垮登录/重载）。
pub(super) const AUTH_FILE_LOCK_TIMEOUT: Duration = Duration::from_secs(20);

/// 线程安全的登录状态管理器：串行化 Refresh Token 轮换、启动恢复与后台自动续期。
pub struct AuthSessionManager {
    pub(super) server_config: Mutex<ServerConfig>,
    pub(super) session: Mutex<Option<StoredAuthSession>>,
    pub(super) refresh_lock: Mutex<()>,
    pub(super) session_epoch: AtomicU64,
    pub(super) auth_path: Mutex<PathBuf>,
    pub(super) cert_manager: Mutex<Arc<CertManager>>,
    pub(super) clock_fn: Arc<dyn Fn() -> u64 + Send + Sync>,
    file_lock_timeout: Duration,
}

impl fmt::Debug for AuthSessionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let logged_in = match self.session.try_lock() {
            Ok(g) => Some(g.is_some()),
            Err(std::sync::TryLockError::Poisoned(e)) => Some(e.into_inner().is_some()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        };
        let path = match self.auth_path.try_lock() {
            Ok(g) => g.display().to_string(),
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner().display().to_string(),
            Err(std::sync::TryLockError::WouldBlock) => "<locked>".to_string(),
        };
        f.debug_struct("AuthSessionManager")
            .field("auth_path", &path)
            .field("logged_in", &logged_in)
            .finish()
    }
}

impl Drop for AuthSessionManager {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(
            &mut *self.server_config.lock().unwrap_or_else(|e| e.into_inner()),
        );
        if let Some(sess) = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            zeroize::Zeroize::zeroize(sess);
        }
    }
}

impl AuthSessionManager {
    /// 构造认证会话管理器。
    pub fn new(
        server_config: ServerConfig,
        auth_path: PathBuf,
        cert_manager: Arc<CertManager>,
    ) -> Self {
        Self {
            server_config: Mutex::new(server_config),
            session: Mutex::new(None),
            refresh_lock: Mutex::new(()),
            session_epoch: AtomicU64::new(0),
            auth_path: Mutex::new(auth_path),
            cert_manager: Mutex::new(cert_manager),
            clock_fn: Arc::new(default_unix_time_sec),
            file_lock_timeout: AUTH_FILE_LOCK_TIMEOUT,
        }
    }

    /// 注入确定性时钟函数（Unix 秒），供离线单测验证临期刷新与证书续签。
    pub fn with_clock(mut self, clock_fn: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock_fn = clock_fn;
        self
    }

    #[cfg(test)]
    pub(super) fn with_file_lock_timeout(mut self, timeout: Duration) -> Self {
        self.file_lock_timeout = timeout;
        self
    }

    pub(super) fn auth_file_lock_timeout(&self) -> Duration {
        self.file_lock_timeout
    }

    /// 更新当前使用的服务器配置（如首次探测保存 CA 后更新配置）。
    pub fn update_server_config(&self, cfg: ServerConfig) {
        let mut old = std::mem::replace(
            &mut *self.server_config.lock().unwrap_or_else(|e| e.into_inner()),
            cfg,
        );
        zeroize::Zeroize::zeroize(&mut old);
    }

    /// 返回当前内存中的服务器配置快照。
    pub fn server_config(&self) -> ServerConfig {
        self.server_config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 返回当前登录态快照（未登录时返回 `None`）。
    pub fn current_session(&self) -> Option<StoredAuthSession> {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(super) fn current_epoch_and_session(&self) -> Option<(u64, StoredAuthSession)> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = self.session_epoch.load(Ordering::Acquire);
        guard.clone().map(|sess| (epoch, sess))
    }

    /// 返回当前内存中的认证凭据文件路径快照。
    pub fn auth_path(&self) -> PathBuf {
        self.auth_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 返回内部 [`CertManager`] 引用句柄。
    pub fn cert_manager(&self) -> Arc<CertManager> {
        self.cert_manager
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 仅当当前内存中仍处于同账号已登录态时同步 `rc-daemon` 刷新的会话（无锁竞争复活已登出态）。
    pub fn apply_external_session_if_logged_in(&self, mut next: StoredAuthSession) -> bool {
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let Some(prev) = guard.as_ref() else {
            zeroize::Zeroize::zeroize(&mut next);
            return false;
        };
        if !prev.user_id.eq_ignore_ascii_case(next.user_id.trim()) {
            zeroize::Zeroize::zeroize(&mut next);
            return false;
        }
        if let Some(mut old) = guard.replace(next) {
            zeroize::Zeroize::zeroize(&mut old);
        }
        true
    }

    /// 将 `rc-daemon` 单点刷新得到的最新登录会话同步到内存缓存。
    pub fn apply_external_session(&self, next: StoredAuthSession) {
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let user_changed = match guard.as_ref() {
            Some(prev) => !prev.user_id.eq_ignore_ascii_case(next.user_id.trim()),
            None => true,
        };
        if user_changed {
            self.session_epoch.fetch_add(1, Ordering::AcqRel);
        }
        if let Some(mut old) = guard.replace(next) {
            zeroize::Zeroize::zeroize(&mut old);
        }
    }

    /// 检查磁盘 `auth.json` 是否已被后台守护进程（或外部注销）清空，若是则原子清理内存会话并返回 `true`。
    pub fn sync_external_wipe_from_disk(&self) -> bool {
        if self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_none()
        {
            return false;
        }
        let auth_path = self.auth_path();
        let Some(_file_lock) =
            crate::config_paths::acquire_file_lock(&auth_path, Duration::from_millis(300))
        else {
            return false;
        };
        if let Some(mut disk) = load_auth_session(&auth_path) {
            zeroize::Zeroize::zeroize(&mut disk);
            return false;
        }
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut old) = guard.take() {
            zeroize::Zeroize::zeroize(&mut old);
            self.session_epoch.fetch_add(1, Ordering::AcqRel);
            true
        } else {
            false
        }
    }

    /// 检查磁盘 `auth.json` 是否已由 `rc-daemon` 在离线启动恢复后重新写入未过期会话；
    /// 若当前内存仍为空且磁盘已有有效会话，则零网络同步到内存并返回 `true`。
    pub fn sync_external_login_from_disk(&self) -> bool {
        if self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            return false;
        }
        let auth_path = self.auth_path();
        let Some(_file_lock) =
            crate::config_paths::acquire_file_lock(&auth_path, Duration::from_millis(300))
        else {
            return false;
        };
        let Some(mut disk) = load_auth_session(&auth_path) else {
            return false;
        };
        if disk.access_expires_at_unix_sec <= self.now_sec() {
            zeroize::Zeroize::zeroize(&mut disk);
            return false;
        }
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(disk);
            self.session_epoch.fetch_add(1, Ordering::AcqRel);
            true
        } else {
            zeroize::Zeroize::zeroize(&mut disk);
            false
        }
    }

    pub(super) fn now_sec(&self) -> u64 {
        (self.clock_fn)()
    }

    /// 获取已校验的 Unix 秒时钟；系统时钟回拨至 1970 前（哨兵 `u64::MAX`）时 fail-closed 拒绝写盘持久化（#45 #5）。
    pub(super) fn checked_unix_time_sec(&self) -> Result<u64, AuthClientError> {
        let now = self.now_sec();
        if now == u64::MAX {
            return Err(AuthClientError::Protocol(
                "系统时钟异常，拒绝持久化凭据".to_string(),
            ));
        }
        Ok(now)
    }

    pub(super) fn build_http_client(
        &self,
    ) -> Result<(AuthHttpClient, ServerConfig), AuthClientError> {
        let mut cfg = self.server_config();
        match AuthHttpClient::from_server_config(&cfg) {
            Ok(client) => Ok((client, cfg)),
            Err(err) => {
                zeroize::Zeroize::zeroize(&mut cfg);
                Err(err)
            }
        }
    }

    pub(super) fn persist_token_response_to_path(
        &self,
        auth_path: &Path,
        cfg: &ServerConfig,
        mut resp: AuthTokenResponse,
        fallback_user: Option<&StoredAuthSession>,
        expected_epoch: Option<u64>,
    ) -> Result<StoredAuthSession, AuthClientError> {
        let now = match self.checked_unix_time_sec() {
            Ok(ts) => ts,
            Err(err) => {
                zeroize::Zeroize::zeroize(&mut resp);
                return Err(err);
            }
        };
        let expires_in = resp.expires_in_sec.max(1);
        let (user_id, email, display_name, role, must_change_password) = match resp.user.take() {
            Some(u) => (
                u.id.trim().to_ascii_lowercase(),
                u.email.trim().to_ascii_lowercase(),
                u.display_name,
                u.role,
                u.must_change_password,
            ),
            None => {
                let Some(prev) = fallback_user else {
                    zeroize::Zeroize::zeroize(&mut resp);
                    return Err(AuthClientError::Protocol(
                        "服务端令牌响应缺少 user 字段".to_string(),
                    ));
                };
                (
                    prev.user_id.clone(),
                    prev.email.clone(),
                    prev.display_name.clone(),
                    prev.role.clone(),
                    prev.must_change_password,
                )
            }
        };

        let Some(access_expires_at_unix_sec) = now
            .checked_add(expires_in)
            .filter(|&ts| ts > 0 && ts != u64::MAX)
        else {
            zeroize::Zeroize::zeroize(&mut resp);
            return Err(AuthClientError::Protocol(
                "访问令牌过期时间戳异常，拒绝持久化凭据".to_string(),
            ));
        };
        let mut next = StoredAuthSession {
            user_id,
            email,
            display_name,
            role,
            must_change_password,
            access_token: std::mem::take(&mut resp.access_token),
            refresh_token: std::mem::take(&mut resp.refresh_token),
            access_expires_at_unix_sec,
            server_host: cfg.server_host.trim().to_string(),
            api_port: cfg.api_port,
        };
        let mut sess_guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(epoch) = expected_epoch {
            if self.session_epoch.load(Ordering::Acquire) != epoch {
                zeroize::Zeroize::zeroize(&mut next);
                return Err(AuthClientError::ReloginRequired(
                    "会话已注销或切换服务器，取消令牌写回".to_string(),
                ));
            }
        } else {
            self.session_epoch.fetch_add(1, Ordering::AcqRel);
        }
        if let Err(err) = save_auth_session(auth_path, &next) {
            zeroize::Zeroize::zeroize(&mut next);
            return Err(AuthClientError::Protocol(err));
        }
        if let Some(mut old) = sess_guard.replace(next.clone()) {
            zeroize::Zeroize::zeroize(&mut old);
        }
        Ok(next)
    }

    pub(super) fn persist_token_response(
        &self,
        cfg: &ServerConfig,
        mut resp: AuthTokenResponse,
        fallback_user: Option<&StoredAuthSession>,
        expected_epoch: Option<u64>,
    ) -> Result<StoredAuthSession, AuthClientError> {
        let auth_path = self.auth_path();
        let Some(_file_lock) =
            crate::config_paths::acquire_file_lock(&auth_path, self.auth_file_lock_timeout())
        else {
            zeroize::Zeroize::zeroize(&mut resp);
            return Err(AuthClientError::Network(
                "获取本地认证锁超时，已取消写入登录凭据".to_string(),
            ));
        };
        self.persist_token_response_to_path(&auth_path, cfg, resp, fallback_user, expected_epoch)
    }

    /// 立即清空内存与磁盘中的认证会话及设备证书，并递增会话代次防止并发刷新复活旧态。
    pub fn wipe_local_credentials(&self) {
        let auth_path = self.auth_path();
        // 登出/强制清理不可失败：此处尽力获取跨进程文件锁以串行化删档，即使超时也必须完成本地凭据清理。
        let _file_lock = crate::config_paths::acquire_file_lock(&auth_path, Duration::from_secs(5));
        let mut sess_guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        self.session_epoch.fetch_add(1, Ordering::AcqRel);
        if let Some(mut old) = sess_guard.take() {
            zeroize::Zeroize::zeroize(&mut old);
        }
        let _ = delete_auth_session(&auth_path);
        let _ = self.cert_manager().clear_device_cert();
    }

    /// 仅当当前 `session_epoch` 仍等于 `expected_epoch` 时才清空指定路径上的本地凭据（调用方须已持有 `auth_path` 锁）。
    pub(super) fn wipe_local_credentials_if_epoch_at_with_lock_held(
        &self,
        auth_path: &Path,
        cert_mgr: &CertManager,
        expected_epoch: u64,
    ) -> bool {
        let mut sess_guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if self.session_epoch.load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        self.session_epoch.fetch_add(1, Ordering::AcqRel);
        if let Some(mut old) = sess_guard.take() {
            zeroize::Zeroize::zeroize(&mut old);
        }
        let _ = delete_auth_session(auth_path);
        let _ = cert_mgr.clear_device_cert();
        true
    }

    /// 原子清空本地凭据、递增会话代次并返回登出前服务器配置与会话副本（无任何网络 I/O）。
    pub fn take_logout_context_and_wipe(&self) -> (ServerConfig, Option<StoredAuthSession>) {
        let auth_path = self.auth_path();
        // 登出清理不可失败：此处尽力获取跨进程文件锁，超时仍须立即清空本地凭据与内存会话。
        let _file_lock = crate::config_paths::acquire_file_lock(&auth_path, Duration::from_secs(5));
        let mut sess_guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        self.session_epoch.fetch_add(1, Ordering::AcqRel);
        let prev = sess_guard.take();
        let cfg = self.server_config();
        let _ = delete_auth_session(&auth_path);
        let _ = self.cert_manager().clear_device_cert();
        (cfg, prev)
    }

    /// 使用指定服务器配置与旧会话副本向远端通知注销（可在无锁后台线程中执行）。
    pub fn notify_remote_logout(
        cfg: &ServerConfig,
        session: Option<&StoredAuthSession>,
        device_id: Option<&str>,
    ) -> Result<(), AuthClientError> {
        let Some(sess) = session else {
            return Ok(());
        };
        let client = AuthHttpClient::from_server_config(cfg)?;
        let effective_did = device_id
            .map(str::to_string)
            .or_else(|| cfg.cached_device_id.clone());
        client.logout(
            &sess.access_token,
            Some(&sess.refresh_token),
            effective_did.as_deref(),
        )
    }

    /// 登录账号并原子持久化凭据；若绑定了设备且非改密受限态，顺带更新期望证书绑定。
    pub fn login(
        &self,
        email: &str,
        password: &str,
        hostname: Option<&str>,
        os: Option<&str>,
    ) -> Result<StoredAuthSession, AuthClientError> {
        let (client, cfg) = self.build_http_client()?;
        let cfg = zeroize::Zeroizing::new(cfg);
        let pubkey_hex = self.cert_manager().device_pubkey_hex();
        let req = zeroize::Zeroizing::new(LoginRequest {
            email: email.trim().to_ascii_lowercase(),
            password: password.to_string(),
            device_key: Some(cfg.device_key.clone()),
            hostname: hostname.map(str::to_string),
            os: os.map(str::to_string),
            app_version: Some(crate::platform::current_app_version()),
            arch: Some(crate::platform::current_app_arch().to_string()),
            device_pubkey: Some(pubkey_hex),
        });
        let resp = client.login(&req)?;
        let device_id = resp
            .device
            .as_ref()
            .map(|d| d.device_id.clone())
            .or_else(|| cfg.cached_device_id.clone());
        let session = self.persist_token_response(&cfg, resp, None, None)?;
        if let Some(did) = device_id {
            self.cert_manager()
                .set_expected_binding(&session.user_id, &did);
        }
        Ok(session)
    }

    /// 自助注册账号并自动登录持久化凭据。
    pub fn register(
        &self,
        email: &str,
        password: &str,
        display_name: Option<&str>,
        hostname: Option<&str>,
        os: Option<&str>,
    ) -> Result<StoredAuthSession, AuthClientError> {
        let (client, cfg) = self.build_http_client()?;
        let cfg = zeroize::Zeroizing::new(cfg);
        let pubkey_hex = self.cert_manager().device_pubkey_hex();
        let req = zeroize::Zeroizing::new(RegisterRequest {
            email: email.trim().to_ascii_lowercase(),
            password: password.to_string(),
            display_name: display_name.map(|s| s.trim().to_string()),
            device_key: Some(cfg.device_key.clone()),
            hostname: hostname.map(str::to_string),
            os: os.map(str::to_string),
            app_version: Some(crate::platform::current_app_version()),
            arch: Some(crate::platform::current_app_arch().to_string()),
            device_pubkey: Some(pubkey_hex),
        });
        let resp = client.register(&req)?;
        let device_id = resp
            .device
            .as_ref()
            .map(|d| d.device_id.clone())
            .or_else(|| cfg.cached_device_id.clone());
        let session = self.persist_token_response(&cfg, resp, None, None)?;
        if let Some(did) = device_id {
            self.cert_manager()
                .set_expected_binding(&session.user_id, &did);
        }
        Ok(session)
    }

    /// 修改当前用户密码并原子更新新的全权限令牌。
    pub fn change_password(
        &self,
        current_password: &str,
        new_password: &str,
    ) -> Result<StoredAuthSession, AuthClientError> {
        let (epoch, prev) = self
            .current_epoch_and_session()
            .ok_or_else(|| AuthClientError::ReloginRequired("当前未登录".to_string()))?;
        let prev = zeroize::Zeroizing::new(prev);
        let token = zeroize::Zeroizing::new(self.ensure_valid_access_token()?);
        if self.session_epoch.load(Ordering::Acquire) != epoch {
            return Err(AuthClientError::ReloginRequired(
                "会话已注销或切换账号，请重新登录后再修改密码".to_string(),
            ));
        }
        let (client, cfg) = self.build_http_client()?;
        let cfg = zeroize::Zeroizing::new(cfg);
        let resp = client.change_password(&token, current_password, new_password)?;
        self.persist_token_response(&cfg, resp, Some(&prev), Some(epoch))
    }

    /// 登出并立即清理本地 `auth.json` 与设备证书，再尽最大努力通知服务端吊销当前会话。
    pub fn logout(&self, device_id: Option<&str>) -> Result<(), AuthClientError> {
        let (cfg, prev) = {
            let _refresh_guard = self.refresh_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.take_logout_context_and_wipe()
        };
        let cfg = zeroize::Zeroizing::new(cfg);
        let mut prev = prev;
        let res = Self::notify_remote_logout(&cfg, prev.as_ref(), device_id);
        if let Some(p) = prev.as_mut() {
            zeroize::Zeroize::zeroize(p);
        }
        res
    }
}
