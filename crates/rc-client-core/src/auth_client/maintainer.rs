use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::cert_manager::{CertManager, DeviceCertMetadata};
use crate::server_config::parse_device_id_input;

use super::session_manager::AuthSessionManager;
use super::tls_wire::{parse_rfc3339_unix_sec, resolve_cert_expiry_unix_sec};
use super::types::{load_auth_session, AuthClientError, StoredAuthSession};

/// Access Token 临期自动轮换窗口（距离过期不足 180 秒即触发刷新）。
pub const TOKEN_REFRESH_LEAD_SECS: u64 = 180;

/// 后台维护线程句柄，释放时通知线程退出并等待优雅收敛。
pub struct AuthMaintainerHandle {
    stop_state: Arc<(Mutex<bool>, Condvar)>,
    join: Option<JoinHandle<()>>,
}

impl AuthMaintainerHandle {
    /// 主动停止并回收后台维护线程。
    pub fn stop(&mut self) {
        {
            let (lock, cv) = &*self.stop_state;
            let mut stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
            *stopped = true;
            cv.notify_all();
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for AuthMaintainerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

impl AuthSessionManager {
    /// 切换模式（用户态 ↔ 系统服务托管目录）时持有 `refresh_lock` 串行重绑定 `auth.json` 与 `certs/` 路径并从磁盘重载。
    pub fn rebind_storage(
        &self,
        new_auth_path: PathBuf,
        new_cert_manager: Arc<CertManager>,
    ) -> Result<Option<StoredAuthSession>, AuthClientError> {
        let res = {
            let _refresh_guard = self.refresh_lock.lock().unwrap_or_else(|e| e.into_inner());
            {
                let mut p = self.auth_path.lock().unwrap_or_else(|e| e.into_inner());
                *p = new_auth_path.clone();
            }
            {
                let mut cm = self.cert_manager.lock().unwrap_or_else(|e| e.into_inner());
                *cm = Arc::clone(&new_cert_manager);
            }
            self.reload_from_disk_locked(&new_auth_path, &new_cert_manager)
        };
        self.finish_restore_cert_check(res)
    }

    /// 忽略内存缓存强制从当前 `auth.json` 重新加载登录态（支持同机其他进程登出或切换账号后刷新）。
    pub fn reload_from_disk(&self) -> Result<Option<StoredAuthSession>, AuthClientError> {
        let res = self.reload_from_disk_raw();
        self.finish_restore_cert_check(res)
    }

    /// 仅从磁盘重新加载并在临期时刷新会话令牌（跳过设备证书签发检查），供 `rc-daemon::EnsureAccessToken`
    /// 使用，避免证书接口瞬态故障或设备解绑导致有效 `access_token` 被拒绝返回。
    pub fn reload_session_from_disk_without_cert_check(
        &self,
    ) -> Result<Option<StoredAuthSession>, AuthClientError> {
        self.reload_from_disk_raw()
            .map(|opt| opt.map(|(sess, _)| sess))
    }

    fn reload_from_disk_raw(
        &self,
    ) -> Result<Option<(StoredAuthSession, Option<String>)>, AuthClientError> {
        let _refresh_guard = self.refresh_lock.lock().unwrap_or_else(|e| e.into_inner());
        let auth_path = self.auth_path();
        let cert_mgr = self.cert_manager();
        self.reload_from_disk_locked(&auth_path, &cert_mgr)
    }

    fn reload_from_disk_locked(
        &self,
        auth_path: &Path,
        cert_mgr: &Arc<CertManager>,
    ) -> Result<Option<(StoredAuthSession, Option<String>)>, AuthClientError> {
        let baseline_epoch = {
            let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            let next_epoch = self
                .session_epoch
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            *guard = None;
            next_epoch
        };
        self.restore_on_startup_locked(auth_path, cert_mgr, baseline_epoch)
    }

    fn finish_restore_cert_check(
        &self,
        res: Result<Option<(StoredAuthSession, Option<String>)>, AuthClientError>,
    ) -> Result<Option<StoredAuthSession>, AuthClientError> {
        match res {
            Ok(Some((sess, Some(did)))) if !sess.must_change_password => {
                let _ = self.ensure_device_cert(&did)?;
                Ok(Some(sess))
            }
            Ok(Some((sess, _))) => Ok(Some(sess)),
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// 确保返回有效的 Access Token：若距过期不足 `180s` 则加锁串行刷新并原子落盘。
    ///
    /// 多线程并发调用时通过双重检查锁确保同一轮仅发送一次 `/api/v1/auth/refresh`，
    /// 避免并发刷新触发服务端 Refresh Token 重放检测。
    /// 若服务端返回 `401` 或 `token_reuse_detected`，清空本地凭据与设备证书并返回 [`AuthClientError::ReloginRequired`]。
    pub fn ensure_valid_access_token(&self) -> Result<String, AuthClientError> {
        let now = self.now_sec();
        if let Some(sess) = self.current_session() {
            if now.saturating_add(TOKEN_REFRESH_LEAD_SECS) < sess.access_expires_at_unix_sec {
                return Ok(sess.access_token);
            }
        } else {
            return Err(AuthClientError::ReloginRequired("当前未登录".to_string()));
        }

        let _refresh_guard = self.refresh_lock.lock().unwrap_or_else(|e| e.into_inner());

        // 双重检查：若前一个持有锁的线程已完成刷新，直接复用新令牌。
        let now_after_lock = self.now_sec();
        let (epoch, current) = self
            .current_epoch_and_session()
            .ok_or_else(|| AuthClientError::ReloginRequired("当前未登录".to_string()))?;
        if now_after_lock.saturating_add(TOKEN_REFRESH_LEAD_SECS)
            < current.access_expires_at_unix_sec
        {
            return Ok(current.access_token);
        }

        self.perform_refresh_locked(epoch, &current, None)
    }

    /// 当业务请求收到 `401 Unauthorized` 时强制串行刷新一次（若其他线程已刷新则直接返回新令牌）。
    pub fn refresh_after_unauthorized(
        &self,
        failed_access_token: &str,
    ) -> Result<String, AuthClientError> {
        let _refresh_guard = self.refresh_lock.lock().unwrap_or_else(|e| e.into_inner());

        let (epoch, current) = self
            .current_epoch_and_session()
            .ok_or_else(|| AuthClientError::ReloginRequired("当前未登录".to_string()))?;
        if current.access_token != failed_access_token
            && self.now_sec() < current.access_expires_at_unix_sec
        {
            return Ok(current.access_token);
        }
        self.perform_refresh_locked(epoch, &current, Some(failed_access_token))
    }

    /// 仅当当前 `session_epoch` 仍等于 `expected_epoch` 时清空内存态（不动磁盘，避免误删其他账号凭据）。
    fn clear_memory_session_if_epoch(&self, expected_epoch: u64) {
        let mut sess_guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if self.session_epoch.load(Ordering::Acquire) != expected_epoch {
            return;
        }
        self.session_epoch.fetch_add(1, Ordering::AcqRel);
        *sess_guard = None;
    }

    fn perform_refresh_locked(
        &self,
        epoch: u64,
        current: &StoredAuthSession,
        failed_access_token: Option<&str>,
    ) -> Result<String, AuthClientError> {
        let auth_path = self.auth_path();
        let cert_mgr = self.cert_manager();
        let Some(_file_lock) =
            crate::config_paths::acquire_file_lock(&auth_path, self.auth_file_lock_timeout())
        else {
            return Err(AuthClientError::Network(
                "获取本地认证锁超时，已取消本次刷新以避免并发重放".to_string(),
            ));
        };
        let disk = match load_auth_session(&auth_path) {
            Some(d) if d.user_id.eq_ignore_ascii_case(current.user_id.trim()) => d,
            _ => {
                // 磁盘 auth.json 已被其他进程登出清除或切换账号，严禁继续刷新并复活旧会话。
                self.clear_memory_session_if_epoch(epoch);
                return Err(AuthClientError::ReloginRequired(
                    "登录状态已在其他窗口退出或切换账号，请重新登录".to_string(),
                ));
            }
        };

        let can_adopt = match failed_access_token {
            Some(failed) => {
                disk.access_token != failed && self.now_sec() < disk.access_expires_at_unix_sec
            }
            None => {
                self.now_sec().saturating_add(TOKEN_REFRESH_LEAD_SECS)
                    < disk.access_expires_at_unix_sec
            }
        };
        if can_adopt {
            let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            if self.session_epoch.load(Ordering::Acquire) != epoch {
                return Err(AuthClientError::ReloginRequired(
                    "会话已注销或切换账号，请重新登录".to_string(),
                ));
            }
            *guard = Some(disk.clone());
            return Ok(disk.access_token);
        }

        // 发起一次性 Refresh Token 轮换前先校验系统时钟，避免时钟异常时消耗服务端单次 RT 后写盘拒收触发重放吊销（#45 #5）。
        let _ = self.checked_unix_time_sec()?;
        let refresh_token_to_use = zeroize::Zeroizing::new(disk.refresh_token.clone());
        let (client, cfg) = self.build_http_client()?;
        let cfg = zeroize::Zeroizing::new(cfg);
        match client.refresh(&refresh_token_to_use) {
            Ok(resp) => {
                // HTTP 往返结束后再次核对磁盘未在途中被登出或换号（防止超长 HTTP 窗口覆盖新态）。
                let still_same_user = load_auth_session(&auth_path)
                    .is_some_and(|d| d.user_id.eq_ignore_ascii_case(current.user_id.trim()));
                if !still_same_user {
                    self.clear_memory_session_if_epoch(epoch);
                    return Err(AuthClientError::ReloginRequired(
                        "登录会话在刷新期间已退出或切换账号，取消写回".to_string(),
                    ));
                }
                let updated = self.persist_token_response_to_path(
                    &auth_path,
                    &cfg,
                    resp,
                    Some(current),
                    Some(epoch),
                )?;
                Ok(updated.access_token)
            }
            Err(err)
                if err.is_unauthorized()
                    || err.is_token_reuse()
                    || matches!(err, AuthClientError::Api { status: 403, .. }) =>
            {
                let still_same_user = load_auth_session(&auth_path)
                    .is_some_and(|d| d.user_id.eq_ignore_ascii_case(current.user_id.trim()));
                if still_same_user {
                    let _ = self.wipe_local_credentials_if_epoch_at_with_lock_held(
                        &auth_path, &cert_mgr, epoch,
                    );
                } else {
                    self.clear_memory_session_if_epoch(epoch);
                }
                Err(AuthClientError::ReloginRequired(err.to_string()))
            }
            Err(err) => {
                let still_same_user = load_auth_session(&auth_path)
                    .is_some_and(|d| d.user_id.eq_ignore_ascii_case(current.user_id.trim()));
                if !still_same_user {
                    self.clear_memory_session_if_epoch(epoch);
                    return Err(AuthClientError::ReloginRequired(
                        "登录状态在刷新失败期间已在其他窗口退出或切换账号".to_string(),
                    ));
                }
                Err(err)
            }
        }
    }

    /// 检查并按需为指定 `device_id` 申请或续签设备证书（缺失、`< 48h` 或账号/设备不匹配时触发）。
    ///
    /// 返回 `Ok(true)` 表示本次执行了新证书签发，`Ok(false)` 表示当前证书仍有效无需续签。
    pub fn ensure_device_cert(&self, device_id: &str) -> Result<bool, AuthClientError> {
        let norm_did = parse_device_id_input(device_id)
            .ok_or_else(|| AuthClientError::Config(format!("无效设备码：{device_id:?}")))?;
        let (epoch, sess) = {
            let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            let epoch = self.session_epoch.load(Ordering::Acquire);
            let sess = guard.clone().ok_or_else(|| {
                AuthClientError::ReloginRequired("尚未登录，无法签发设备证书".to_string())
            })?;
            (epoch, sess)
        };

        if sess.must_change_password {
            return Err(AuthClientError::Api {
                status: 403,
                code: "password_change_required".to_string(),
                message: "首次登录必须修改密码后才能签发设备证书".to_string(),
            });
        }

        let now = self.now_sec();
        if !self
            .cert_manager()
            .needs_renewal_for(now, &sess.user_id, &norm_did)
        {
            return Ok(false);
        }

        let _ = self.checked_unix_time_sec()?;
        let csr_pem = self
            .cert_manager()
            .generate_csr_pem(Some(&format!("rc-device-{norm_did}")))
            .map_err(AuthClientError::Protocol)?;
        let (client, cfg) = self.build_http_client()?;
        let _cfg_guard = zeroize::Zeroizing::new(cfg);

        let mut token = self.ensure_valid_access_token()?;
        let issued = match client.issue_device_cert(&token, &norm_did, &csr_pem) {
            Ok(res) => res,
            Err(err) if err.is_unauthorized() => {
                token = self.refresh_after_unauthorized(&token)?;
                client.issue_device_cert(&token, &norm_did, &csr_pem)?
            }
            Err(err) => return Err(err),
        };

        let persist_now = self.checked_unix_time_sec()?;
        let expires_at_unix_sec = resolve_cert_expiry_unix_sec(&issued, persist_now)?;
        let issued_at_unix_sec = parse_rfc3339_unix_sec(&issued.issued_at).unwrap_or(persist_now);
        let meta = DeviceCertMetadata {
            serial_hex: issued.serial_hex,
            user_id: issued.user_id,
            device_id: issued.device_id,
            expires_at_unix_sec,
            fingerprint_sha256: issued.fingerprint_sha256,
            issued_at_unix_sec,
        };
        let sess_guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if self.session_epoch.load(Ordering::Acquire) != epoch
            || sess_guard
                .as_ref()
                .map(|current| current.user_id != sess.user_id)
                .unwrap_or(true)
        {
            return Err(AuthClientError::ReloginRequired(
                "会话已注销或切换账号，取消设备证书写回".to_string(),
            ));
        }
        self.cert_manager()
            .save_device_cert(&issued.cert_pem, &meta)
            .map_err(AuthClientError::Protocol)?;

        if !issued.ca_cert_pem.trim().is_empty() {
            let mut cfg = self.server_config();
            if cfg
                .ca_cert_pem
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            {
                cfg.ca_cert_pem = Some(issued.ca_cert_pem);
                self.update_server_config(cfg);
            }
        }
        Ok(true)
    }

    /// 重启恢复：从磁盘 `auth.json` 读取登录态；若 Access Token 已过期或临期，加跨进程锁后静默刷新并检查续签证书。
    pub fn restore_on_startup(&self) -> Result<Option<StoredAuthSession>, AuthClientError> {
        let baseline_epoch = {
            let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_some() {
                return Ok(guard.clone());
            }
            self.session_epoch.load(Ordering::Acquire)
        };
        let res = {
            let _refresh_guard = self.refresh_lock.lock().unwrap_or_else(|e| e.into_inner());
            let auth_path = self.auth_path();
            let cert_mgr = self.cert_manager();
            self.restore_on_startup_locked(&auth_path, &cert_mgr, baseline_epoch)
        };
        self.finish_restore_cert_check(res)
    }

    fn restore_on_startup_locked(
        &self,
        auth_path: &Path,
        cert_mgr: &Arc<CertManager>,
        baseline_epoch: u64,
    ) -> Result<Option<(StoredAuthSession, Option<String>)>, AuthClientError> {
        let Some(_file_lock) =
            crate::config_paths::acquire_file_lock(auth_path, self.auth_file_lock_timeout())
        else {
            return Err(AuthClientError::Network(
                "获取本地认证锁超时，暂缓启动恢复".to_string(),
            ));
        };
        {
            let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref s) = *guard {
                return Ok(Some((s.clone(), self.server_config().cached_device_id)));
            }
            if self.session_epoch.load(Ordering::Acquire) != baseline_epoch {
                return Ok(None);
            }
        }
        let Some(stored) = load_auth_session(auth_path) else {
            return Ok(None);
        };
        let cfg = self.server_config();
        if !cfg.server_host.trim().is_empty()
            && cfg.api_port != 0
            && (!stored
                .server_host
                .trim()
                .eq_ignore_ascii_case(cfg.server_host.trim())
                || stored.api_port != cfg.api_port)
        {
            let _ = self.wipe_local_credentials_if_epoch_at_with_lock_held(
                auth_path,
                cert_mgr,
                baseline_epoch,
            );
            return Ok(None);
        }

        if cfg.server_host.trim().is_empty() || cfg.api_port == 0 {
            if stored.access_expires_at_unix_sec <= self.now_sec() {
                return Ok(None);
            }
            let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref s) = *guard {
                return Ok(Some((s.clone(), cfg.cached_device_id.clone())));
            }
            if self.session_epoch.load(Ordering::Acquire) != baseline_epoch {
                return Ok(None);
            }
            self.session_epoch.fetch_add(1, Ordering::AcqRel);
            *guard = Some(stored.clone());
            return Ok(Some((stored, cfg.cached_device_id.clone())));
        }

        let needs_refresh = self.now_sec().saturating_add(TOKEN_REFRESH_LEAD_SECS)
            >= stored.access_expires_at_unix_sec;
        let restored = if !needs_refresh {
            let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref s) = *guard {
                return Ok(Some((s.clone(), cfg.cached_device_id.clone())));
            }
            if self.session_epoch.load(Ordering::Acquire) != baseline_epoch {
                return Ok(None);
            }
            self.session_epoch.fetch_add(1, Ordering::AcqRel);
            *guard = Some(stored.clone());
            Some(stored)
        } else {
            let _ = self.checked_unix_time_sec()?;
            let (client, live_cfg) = self.build_http_client()?;
            let live_cfg = zeroize::Zeroizing::new(live_cfg);
            match client.refresh(&stored.refresh_token) {
                Ok(resp) => {
                    let still_same_user = load_auth_session(auth_path)
                        .is_some_and(|d| d.user_id.eq_ignore_ascii_case(stored.user_id.trim()));
                    if !still_same_user {
                        return Ok(None);
                    }
                    let updated = self.persist_token_response_to_path(
                        auth_path,
                        &live_cfg,
                        resp,
                        Some(&stored),
                        Some(baseline_epoch),
                    )?;
                    Some(updated)
                }
                Err(err)
                    if err.is_unauthorized()
                        || err.is_token_reuse()
                        || matches!(err, AuthClientError::Api { status: 403, .. }) =>
                {
                    let still_same_user = load_auth_session(auth_path)
                        .is_some_and(|d| d.user_id.eq_ignore_ascii_case(stored.user_id.trim()));
                    if still_same_user {
                        let _ = self.wipe_local_credentials_if_epoch_at_with_lock_held(
                            auth_path,
                            cert_mgr,
                            baseline_epoch,
                        );
                    }
                    return Err(AuthClientError::ReloginRequired(err.to_string()));
                }
                Err(err) => {
                    let still_same_user = load_auth_session(auth_path)
                        .is_some_and(|d| d.user_id.eq_ignore_ascii_case(stored.user_id.trim()));
                    if still_same_user && stored.access_expires_at_unix_sec > self.now_sec() {
                        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.is_none()
                            && self.session_epoch.load(Ordering::Acquire) == baseline_epoch
                        {
                            self.session_epoch.fetch_add(1, Ordering::AcqRel);
                            *guard = Some(stored);
                        }
                    }
                    return Err(err);
                }
            }
        };
        Ok(restored.map(|s| (s, cfg.cached_device_id)))
    }

    /// 启动后台定时维护线程：周期检查 Access Token 临期自动轮换与设备证书 `< 48h` 自动续签。
    ///
    /// 返回的 [`AuthMaintainerHandle`] 支持 `stop()` 或 `Drop` 时立即优雅唤醒退出。
    pub fn spawn_background_maintainer<F>(
        self: &Arc<Self>,
        check_interval: Duration,
        device_id_fn: F,
    ) -> AuthMaintainerHandle
    where
        F: Fn() -> Option<String> + Send + Sync + 'static,
    {
        self.spawn_background_maintainer_with_callbacks(check_interval, device_id_fn, || {}, |_| {})
    }

    /// 启动后台定时维护线程，并在证书发生静默续签或 Refresh Token 吊销需要重新登录时回调通知宿主。
    pub fn spawn_background_maintainer_with_callbacks<F, C, R>(
        self: &Arc<Self>,
        check_interval: Duration,
        device_id_fn: F,
        on_cert_renewed: C,
        on_relogin_required: R,
    ) -> AuthMaintainerHandle
    where
        F: Fn() -> Option<String> + Send + Sync + 'static,
        C: Fn() + Send + Sync + 'static,
        R: Fn(String) + Send + Sync + 'static,
    {
        let mgr = Arc::clone(self);
        let stop_state = Arc::new((Mutex::new(false), Condvar::new()));
        let stop_clone = Arc::clone(&stop_state);
        let interval = check_interval.max(Duration::from_millis(50));

        let join = thread::Builder::new()
            .name("rc-auth-maintainer".to_string())
            .spawn(move || {
                let (lock, cv) = &*stop_clone;
                loop {
                    let offline_pending = mgr.current_session().is_none()
                        && load_auth_session(&mgr.auth_path()).is_some()
                        && !mgr.server_config().server_host.trim().is_empty();
                    let wait_for = if offline_pending {
                        interval.min(Duration::from_secs(5))
                    } else {
                        interval
                    };
                    {
                        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                        if *guard {
                            break;
                        }
                        let (guard, _) = cv
                            .wait_timeout(guard, wait_for)
                            .unwrap_or_else(|e| e.into_inner());
                        if *guard {
                            break;
                        }
                    }

                    let Some(sess) = mgr.current_session() else {
                        if !mgr.server_config().server_host.trim().is_empty()
                            && load_auth_session(&mgr.auth_path()).is_some()
                        {
                            match mgr.restore_on_startup() {
                                Ok(Some(_)) => on_cert_renewed(),
                                Ok(None) => {}
                                Err(AuthClientError::ReloginRequired(msg)) => {
                                    on_relogin_required(msg);
                                }
                                Err(_) => {}
                            }
                        }
                        continue;
                    };
                    if mgr.server_config().server_host.trim().is_empty() {
                        continue;
                    }

                    if let Err(AuthClientError::ReloginRequired(msg)) =
                        mgr.ensure_valid_access_token()
                    {
                        on_relogin_required(msg);
                        continue;
                    }
                    if !sess.must_change_password {
                        if let Some(did) = device_id_fn() {
                            match mgr.ensure_device_cert(&did) {
                                Ok(true) => on_cert_renewed(),
                                Ok(false) => {}
                                Err(AuthClientError::ReloginRequired(msg)) => {
                                    on_relogin_required(msg);
                                }
                                Err(_) => {}
                            }
                        }
                    }
                }
            })
            .ok();

        AuthMaintainerHandle { stop_state, join }
    }
}
