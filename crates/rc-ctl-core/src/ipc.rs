//! 本机 CLI ↔ `rcctl daemon` 鉴权 IPC 协议与抽象传输层。
//!
//! 通信格式：单行 UTF-8 JSON（NDJSON，单帧上限 [`MAX_IPC_LINE_BYTES`] = 512 KiB），
//! 每条请求均携带随机 256-bit `ipc.secret` 并以常量时间比对校验，防止同机低权限进程冒充指令。

use std::fmt;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::error::{CtlError, CtlErrorCode};
use crate::input_engine::ActionStep;
use crate::observation::PixelRect;

/// 单条 IPC 请求/响应最大行字节数（512 KiB）。
pub const MAX_IPC_LINE_BYTES: usize = 512 * 1024;

/// 共享密钥随机字节长度（32B = 64 位小写 hex）。
pub const IPC_SECRET_BYTES: usize = 32;

/// CLI 发往本机 `rcctl daemon` 的结构化请求枚举。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonRequest {
    /// 存活探针。
    Ping,
    /// 优雅停止守护进程。
    Stop,
    /// 返回诊断摘要（守护 PID、活跃会话数、监看页端口、本机服务协同状态）。
    Doctor,
    /// 列出全部可用设备（同账号 + 本地设备簿）。
    Devices,
    /// 建立新远控会话。
    Connect {
        /// 目标别名、9 位码或 `ip:port`。
        target: String,
        /// `"observe"` 或 `"control"`（缺省时优先沿用设备簿 `default_mode`）。
        #[serde(default)]
        mode: Option<String>,
        /// 是否抢占他人会话。
        #[serde(default)]
        takeover: bool,
        /// 是否自动打开本机浏览器实时监看页。
        #[serde(default = "default_true")]
        open_viewer: bool,
        /// 是否优先硬件解码。
        #[serde(default = "default_true")]
        prefer_hardware: bool,
    },
    /// 列出全部活跃会话。
    Sessions,
    /// 查询单会话状态（可选等待就绪或解锁完成）。
    Status {
        /// 会话 ID。
        session_id: String,
        /// 可选等待就绪超时（毫秒）。
        #[serde(default)]
        wait_ready_ms: u64,
        /// 可选等待解锁完成超时（毫秒）。
        #[serde(default)]
        wait_unlocked_ms: u64,
    },
    /// 在本机浏览器重新打开指定会话的实时监看页。
    OpenViewer {
        /// 会话 ID。
        session_id: String,
    },
    /// 断开指定会话或全部会话。
    Disconnect {
        /// 指定会话 ID（`None` 且 `all == true` 时断开全部）。
        #[serde(default)]
        session_id: Option<String>,
        /// 是否断开全部会话。
        #[serde(default)]
        all: bool,
    },
    /// 截取当前画面 PNG 并返回观测元数据。
    Screenshot {
        /// 会话 ID。
        session_id: String,
        /// 可选源帧裁剪区域。
        #[serde(default)]
        region: Option<PixelRect>,
        /// 可选最长边（64..=2048，默认 1280）。
        #[serde(default)]
        max_edge: Option<u32>,
        /// 可选等待超时（毫秒，默认 3000）。
        #[serde(default = "default_screenshot_timeout")]
        timeout_ms: u64,
    },
    /// 基于已有观测等待画面变化或稳定后截新图。
    Wait {
        /// 会话 ID。
        session_id: String,
        /// 起始观测 ID。
        observation_id: String,
        /// `true` 等变化，`false` 等稳定。
        changed: bool,
        /// 稳定持续时长（毫秒）。
        #[serde(default = "default_stable_ms")]
        stable_ms: u64,
        /// 最大等待超时（毫秒）。
        #[serde(default = "default_wait_timeout")]
        timeout_ms: u64,
    },
    /// 执行单步结构化动作。
    Action {
        /// 会话 ID。
        session_id: String,
        /// 可选起始观测 ID（坐标动作必填）。
        #[serde(default)]
        observation_id: Option<String>,
        /// 可选幂等操作 ID。
        #[serde(default)]
        operation_id: Option<String>,
        /// 具体动作。
        step: ActionStep,
        /// 是否在动作后等待画面变化并附带新截图。
        #[serde(default)]
        observe_after: bool,
    },
    /// 执行 1~8 步动作序列。
    Batch {
        /// 会话 ID。
        session_id: String,
        /// 起始观测 ID。
        observation_id: String,
        /// 可选幂等操作 ID。
        #[serde(default)]
        operation_id: Option<String>,
        /// 动作列表。
        steps: Vec<ActionStep>,
        /// 动作间最小间隔（毫秒，默认 80，上限 500）。
        #[serde(default = "default_interval_ms")]
        interval_ms: u64,
        /// 是否在序列末尾等待变化并返回新截图（默认 `false`，与 CLI `--observe-after` 保持一致）。
        #[serde(default)]
        observe_after: bool,
    },
    /// 释放当前会话持有的全部键鼠状态。
    ReleaseInputs {
        /// 会话 ID。
        session_id: String,
    },
    /// 列出远端可用显示器。
    DisplayList {
        /// 会话 ID。
        session_id: String,
    },
    /// 切换远端显示器。
    DisplaySelect {
        /// 会话 ID。
        session_id: String,
        /// 目标显示器 ID。
        display_id: u32,
    },
    /// 读取远端剪贴板文本（隔离本机剪贴板）。
    ClipboardGet {
        /// 会话 ID。
        session_id: String,
    },
    /// 写入远端剪贴板文本（隔离本机剪贴板）。
    ClipboardSet {
        /// 会话 ID。
        session_id: String,
        /// 要写入的 UTF-8 文本。
        text: String,
    },
    /// 分页浏览远端目录。
    FilesLs {
        /// 会话 ID。
        session_id: String,
        /// 可选远端目录路径（空表示默认主目录）。
        #[serde(default)]
        path: Option<String>,
        /// 分页偏移。
        #[serde(default)]
        offset: usize,
    },
    /// 上传本地文件到远端目录。
    FilesUpload {
        /// 会话 ID。
        session_id: String,
        /// 本地源文件路径。
        local_path: String,
        /// 远端目标目录。
        remote_dir: String,
        /// 同名时是否覆盖。
        #[serde(default)]
        overwrite: bool,
    },
    /// 从远端下载文件到本地目录。
    FilesDownload {
        /// 会话 ID。
        session_id: String,
        /// 远端源文件路径。
        remote_path: String,
        /// 本地目标目录。
        local_dir: String,
        /// 同名时是否覆盖。
        #[serde(default)]
        overwrite: bool,
    },
    /// 查询文件传输任务进度。
    FilesStatus {
        /// 会话 ID。
        session_id: String,
        /// 可选任务 ID。
        #[serde(default)]
        task_id: Option<u64>,
    },
    /// 取消进行中的文件传输任务。
    FilesCancel {
        /// 会话 ID。
        session_id: String,
        /// 任务 ID。
        task_id: u64,
    },
    /// Agent 主动放弃控制权（退回 `HumanPaused`，CLI 绝无恢复接口）。
    ControlYield {
        /// 会话 ID。
        session_id: String,
    },
    /// Agent 请求用户在本地监看页输入远端系统锁屏密码。
    UnlockRequest {
        /// 会话 ID。
        session_id: String,
    },
    /// 取消进行中的远端锁屏解锁弹窗或解锁验证。
    UnlockCancel {
        /// 会话 ID。
        session_id: String,
    },
}

fn default_true() -> bool {
    true
}

fn default_screenshot_timeout() -> u64 {
    3_000
}

fn default_stable_ms() -> u64 {
    400
}

fn default_wait_timeout() -> u64 {
    10_000
}

fn default_interval_ms() -> u64 {
    80
}

/// 带鉴权密钥的 IPC 请求信封（手动实现脱敏 `Debug`，严禁在日志中泄露 `secret`）。
#[derive(Clone, Serialize, Deserialize)]
pub struct IpcEnvelope {
    /// 256-bit 共享密钥（十六进制字符串）。
    pub secret: String,
    /// 实际请求载荷。
    pub request: DaemonRequest,
}

impl fmt::Debug for IpcEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcEnvelope")
            .field("secret", &"[REDACTED]")
            .field("request", &self.request)
            .finish()
    }
}

/// IPC 统一响应信封（直接对齐 CLI JSON 输出与语义退出码）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    /// 是否成功。
    pub ok: bool,
    /// 语义化 CLI 退出码（0 = 成功）。
    pub exit_code: u8,
    /// 成功数据载荷。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    /// 失败结构化错误。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<CtlError>,
}

impl IpcResponse {
    /// 构造成功响应。
    #[must_use]
    pub fn ok(data: serde_json::Value) -> Self {
        Self {
            ok: true,
            exit_code: 0,
            data: Some(data),
            error: None,
        }
    }

    /// 构造失败响应。
    #[must_use]
    pub fn err(err: CtlError) -> Self {
        let code = err.exit_code();
        Self {
            ok: false,
            exit_code: code,
            data: None,
            error: Some(err),
        }
    }
}

/// 生成 32 字节小写十六进制随机令牌（供 `ipc.secret`、一次性 `/launch/<nonce>`、Cookie、CSRF 复用）。
#[must_use]
pub fn generate_hex_token_32() -> String {
    let mut raw = [0u8; IPC_SECRET_BYTES];
    rand::thread_rng().fill_bytes(&mut raw);
    let mut out = String::with_capacity(IPC_SECRET_BYTES * 2);
    for b in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// 常量时间比对两个令牌字符串，杜绝时序侧信道。
#[must_use]
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// 共享密钥文件路径。
#[must_use]
pub fn ipc_secret_path(config_dir: &Path) -> PathBuf {
    config_dir.join("ipc.secret")
}

/// 读取或初始化 `config_dir/ipc.secret`（Unix 下强制目录 `0700`、文件 `0600`，原子创建消除并发竞态）。
pub fn load_or_create_ipc_secret(config_dir: &Path) -> Result<String, CtlError> {
    std::fs::create_dir_all(config_dir).map_err(|e| {
        CtlError::new(
            CtlErrorCode::IoError,
            format!("创建 CLI 配置目录失败 ({}): {e}", config_dir.display()),
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(config_dir, std::fs::Permissions::from_mode(0o700));
    }
    let path = ipc_secret_path(config_dir);
    if let Some(valid) = try_read_valid_secret(&path)? {
        tighten_secret_permissions(&path);
        return Ok(valid);
    }

    let secret = generate_hex_token_32();
    match create_new_secret_file(&path, &secret) {
        Ok(()) => Ok(secret),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // 并发初始化竞争：等待创建方完成写入（最多 500ms）。
            let deadline = Instant::now() + Duration::from_millis(500);
            while Instant::now() < deadline {
                if let Some(valid) = try_read_valid_secret(&path)? {
                    tighten_secret_permissions(&path);
                    return Ok(valid);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            // 旧文件已损坏/为空：原子替换（临时文件 + rename）。
            replace_secret_file_atomic(config_dir, &path, &secret)?;
            Ok(secret)
        }
        Err(e) => Err(CtlError::new(
            CtlErrorCode::IoError,
            format!("写入 ipc.secret 失败 ({}): {e}", path.display()),
        )),
    }
}

fn try_read_valid_secret(path: &Path) -> Result<Option<String>, CtlError> {
    match std::fs::read_to_string(path) {
        Ok(content) => {
            let trimmed = content.trim();
            if trimmed.len() == IPC_SECRET_BYTES * 2
                && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
            {
                Ok(Some(trimmed.to_string()))
            } else {
                Ok(None)
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CtlError::new(
            CtlErrorCode::IoError,
            format!("读取 ipc.secret 失败 ({}): {e}", path.display()),
        )),
    }
}

fn tighten_secret_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn create_new_secret_file(path: &Path, secret: &str) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(secret.as_bytes())?;
    f.sync_all()
}

fn replace_secret_file_atomic(
    config_dir: &Path,
    path: &Path,
    secret: &str,
) -> Result<(), CtlError> {
    let tmp = config_dir.join(format!("ipc.secret.tmp.{}", generate_hex_token_32()));
    create_new_secret_file(&tmp, secret).map_err(|e| {
        CtlError::new(
            CtlErrorCode::IoError,
            format!("写入临时 ipc.secret 失败 ({}): {e}", tmp.display()),
        )
    })?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(CtlError::new(
            CtlErrorCode::IoError,
            format!("替换 ipc.secret 失败 ({}): {e}", path.display()),
        ));
    }
    tighten_secret_permissions(path);
    Ok(())
}

/// 读取单行有界 UTF-8 NDJSON 帧（严禁无界 `read_line` 耗尽内存）。
pub fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, CtlError> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let avail = reader
            .fill_buf()
            .map_err(|e| CtlError::new(CtlErrorCode::IoError, format!("IPC 读取失败: {e}")))?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            total += pos + 1;
            if total > max_bytes {
                return Err(CtlError::new(
                    CtlErrorCode::InvalidArgs,
                    format!("IPC 消息超过上限 {max_bytes} 字节"),
                ));
            }
            buf.extend_from_slice(&avail[..pos]);
            reader.consume(pos + 1);
            break;
        }
        total += avail.len();
        if total > max_bytes {
            return Err(CtlError::new(
                CtlErrorCode::InvalidArgs,
                format!("IPC 消息超过上限 {max_bytes} 字节"),
            ));
        }
        buf.extend_from_slice(avail);
        let len = avail.len();
        reader.consume(len);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| CtlError::new(CtlErrorCode::InvalidArgs, format!("IPC 非法 UTF-8: {e}")))
}

/// 本地 IPC 客户端/服务端传输抽象（macOS 用 UDS+`getpeereid`+`flock`，Windows 用 Named Pipe+Mutex）。
pub trait LocalIpcTransport: Send + Sync {
    /// 客户端单次往返调用。
    ///
    /// 契约：
    /// - 建连前即可确认守护未运行（文件不存在 / `ConnectionRefused` / `NotFound`）时，必须返回
    ///   [`CtlErrorCode::DaemonNotRunning`]（`side_effect_possible = false`），允许 CLI 安全自动拉起并重试；
    /// - 一旦连接建立并开始发送请求，后续写/读/超时/EOF 失败必须返回 `IoError` 且
    ///   `side_effect_possible = true`，严禁 CLI 自动重放非幂等命令。
    fn round_trip(
        &self,
        config_dir: &Path,
        line: &str,
        timeout: Duration,
    ) -> Result<String, CtlError>;

    /// 守护进程独占绑定监听并循环服务，直到 `stop` 置位。
    ///
    /// 若已有存活守护进程持有锁，返回 `Err(CtlErrorCode::DeviceAlreadyConnected)` 供调用方安全退出。
    fn serve_loop(
        &self,
        config_dir: &Path,
        stop: Arc<AtomicBool>,
        handler: Arc<dyn Fn(String) -> String + Send + Sync>,
    ) -> Result<(), CtlError>;
}

const MAX_IPC_CONNS: usize = 32;

/// 纯跨平台 `127.0.0.1` 回环 TCP 传输实现（供离线跨平台集成测试与无 UDS/Pipe 桩使用）。
#[derive(Debug, Default)]
pub struct LoopbackTcpIpc;

impl LoopbackTcpIpc {
    fn addr_file(config_dir: &Path) -> PathBuf {
        config_dir.join("daemon.addr")
    }
}

impl LocalIpcTransport for LoopbackTcpIpc {
    fn round_trip(
        &self,
        config_dir: &Path,
        line: &str,
        timeout: Duration,
    ) -> Result<String, CtlError> {
        let addr_str = std::fs::read_to_string(Self::addr_file(config_dir)).map_err(|e| {
            CtlError::new(CtlErrorCode::DaemonNotRunning, format!("守护未运行: {e}"))
        })?;
        let addr: SocketAddr = addr_str.trim().parse().map_err(|e| {
            CtlError::new(CtlErrorCode::DaemonNotRunning, format!("守护地址无效: {e}"))
        })?;
        let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| {
            CtlError::new(CtlErrorCode::DaemonNotRunning, format!("连接守护失败: {e}"))
        })?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        stream
            .write_all(format!("{line}\n").as_bytes())
            .and_then(|_| stream.flush())
            .map_err(|e| {
                CtlError::new(CtlErrorCode::IoError, format!("写入守护失败: {e}"))
                    .with_side_effect_possible(true)
            })?;
        let mut reader = BufReader::new(stream);
        read_bounded_line(&mut reader, MAX_IPC_LINE_BYTES)
            .map_err(|e| e.with_side_effect_possible(true))?
            .ok_or_else(|| {
                CtlError::new(CtlErrorCode::IoError, "守护提前关闭连接")
                    .with_side_effect_possible(true)
            })
    }

    fn serve_loop(
        &self,
        config_dir: &Path,
        stop: Arc<AtomicBool>,
        handler: Arc<dyn Fn(String) -> String + Send + Sync>,
    ) -> Result<(), CtlError> {
        std::fs::create_dir_all(config_dir)
            .map_err(|e| CtlError::new(CtlErrorCode::IoError, format!("创建目录失败: {e}")))?;
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| CtlError::new(CtlErrorCode::IoError, format!("绑定回环监听失败: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| CtlError::new(CtlErrorCode::IoError, format!("读取本地地址失败: {e}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| CtlError::new(CtlErrorCode::IoError, format!("设置非阻塞失败: {e}")))?;
        let addr_path = Self::addr_file(config_dir);
        std::fs::write(&addr_path, local_addr.to_string())
            .map_err(|e| CtlError::new(CtlErrorCode::IoError, format!("写入守护地址失败: {e}")))?;

        let active_conns = Arc::new(AtomicUsize::new(0));
        let inflight = Arc::new((Mutex::new(0usize), Condvar::new()));

        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    if active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_IPC_CONNS {
                        active_conns.fetch_sub(1, Ordering::AcqRel);
                        drop(stream);
                        continue;
                    }
                    {
                        let mut n = inflight.0.lock().unwrap_or_else(|e| e.into_inner());
                        *n += 1;
                    }
                    let h = Arc::clone(&handler);
                    let active_bg = Arc::clone(&active_conns);
                    let inflight_bg = Arc::clone(&inflight);
                    let spawned = std::thread::Builder::new()
                        .name("rcctl-ipc-conn".to_string())
                        .spawn(move || {
                            struct Guard(Arc<AtomicUsize>, Arc<(Mutex<usize>, Condvar)>);
                            impl Drop for Guard {
                                fn drop(&mut self) {
                                    self.0.fetch_sub(1, Ordering::AcqRel);
                                    let mut n = self.1 .0.lock().unwrap_or_else(|e| e.into_inner());
                                    *n = n.saturating_sub(1);
                                    self.1 .1.notify_all();
                                }
                            }
                            let _guard = Guard(active_bg, inflight_bg);
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(65)));
                            let mut writer = match stream.try_clone() {
                                Ok(w) => w,
                                Err(_) => return,
                            };
                            let mut reader = BufReader::new(stream);
                            if let Ok(Some(req_line)) =
                                read_bounded_line(&mut reader, MAX_IPC_LINE_BYTES)
                            {
                                let resp = h(req_line);
                                let _ = writer.write_all(format!("{resp}\n").as_bytes());
                                let _ = writer.flush();
                            }
                        });
                    if spawned.is_err() {
                        active_conns.fetch_sub(1, Ordering::AcqRel);
                        let mut n = inflight.0.lock().unwrap_or_else(|e| e.into_inner());
                        *n = n.saturating_sub(1);
                        inflight.1.notify_all();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
        let _ = std::fs::remove_file(&addr_path);
        // 等待正在处理的 IPC 连接（尤其是 Stop 响应）完成刷盘，上限 2 秒。
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut n = inflight.0.lock().unwrap_or_else(|e| e.into_inner());
        while *n > 0 {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (next, _) = inflight
                .1
                .wait_timeout(n, rem)
                .unwrap_or_else(|e| e.into_inner());
            n = next;
        }
        Ok(())
    }
}
