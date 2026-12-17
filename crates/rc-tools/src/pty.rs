//! 跨平台伪终端（PTY）控制反转（IoC）抽象与全局提供者注册口。
//!
//! 本模块保持 100% 纯安全跨平台 Rust（零 `unsafe`、零平台原生 SDK 依赖）：
//! - Unix 平台内置 `crate::pty_unix::PtyProcess` 默认实现，无需额外注册即可开箱使用；
//! - Windows 等非 Unix 平台由对应平台总成（例如 `rc-platform-win` → `rc-pty-win`）在进程启动阶段
//!   通过 [`register_pty_provider`] 注入真实 PTY（如 ConPTY）实现。

#![deny(missing_docs)]
#![deny(unsafe_code)]

use std::fmt;
use std::sync::{Arc, OnceLock};

/// 后台读取缓冲上限（128 KiB），超出时丢弃最旧字节以防内存无界增长。
pub const PTY_OUTPUT_BUFFER_CAP: usize = 128 * 1024;

/// 单个 PTY 非阻塞待写队列上限（4 MiB，按需增长并在刷空后回收内存），
/// 既可完整容纳 ≥1 MiB 大段粘贴突刺，又防止流控挂起终端时阻塞或内存无界增长。
pub const PTY_PENDING_WRITE_CAP: usize = 4 * 1024 * 1024;

/// 向伪终端写入输入字节时的结构化错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyWriteError {
    /// 有界待写队列已满（临时反压，绝不可据此回收或终止会话）。
    BufferFull,
    /// 底层 PTY 管道/描述符发生致命 I/O 错误（应回收会话并通知远端退出）。
    Io(String),
}

impl fmt::Display for PtyWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferFull => write!(
                f,
                "pty pending write buffer full ({PTY_PENDING_WRITE_CAP} bytes)"
            ),
            Self::Io(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for PtyWriteError {}

/// 单个伪终端（PTY）会话的跨平台抽象接口。
///
/// 所有方法均在宿主事件循环线程中同步调用，平台实现必须保证全部方法**非阻塞**
/// （绝不阻塞音视频采集/编码/输入注入热路径），并在 `Drop` 时有界清理子进程树与句柄。
pub trait PtySession: Send {
    /// 返回终端初始标题（例如 Shell 名称）。
    fn title(&self) -> &str;

    /// 返回终端初始工作目录。
    fn cwd(&self) -> &str;

    /// 返回当前尚未落盘到内核 PTY 的待写字节总数（含在途写块）。
    fn pending_write_len(&self) -> usize;

    /// 返回子进程是否已被观察并记录退出。
    fn has_exited(&self) -> bool;

    /// 非阻塞刷出待写队列，返回本次实际向底层 PTY 推进的字节数；
    /// 无进展时返回 `Ok(0)`，绝不可伪造推进以防触发上层事件循环忙等。
    fn try_flush_count(&mut self) -> Result<usize, String>;

    /// 非阻塞向伪终端写入用户输入字节；
    /// 若待写缓冲剩余空间不足，必须原子返回 `Err(PtyWriteError::BufferFull)` 且绝不截断 UTF-8/ANSI 序列。
    fn write_input(&mut self, data: &[u8]) -> Result<(), PtyWriteError>;

    /// 调整伪终端窗口行列尺寸（行列均由调用方钳位至 `1..=512`，实现层亦应防御性校验）。
    fn resize(&mut self, cols: u16, rows: u16) -> Result<(), String>;

    /// 非阻塞拉取最多 `max_bytes` 字节终端输出。
    fn try_read_output_up_to(&mut self, max_bytes: usize) -> Vec<u8>;

    /// 非阻塞查询子进程是否已退出并返回退出码；一旦退出后续调用必须保持幂等返回同一退出码。
    fn try_wait(&mut self) -> Option<i32>;

    /// 后台读取线程是否已收到 EOF/挂断并结束读取。
    fn is_reader_eof(&self) -> bool;
}

/// 平台伪终端后端工厂（由各平台总成在进程启动早期经 [`register_pty_provider`] 注册）。
pub trait PtyProvider: Send + Sync {
    /// 按指定初始行列数启动一个新的交互式 Shell 伪终端会话。
    fn spawn(&self, cols: u16, rows: u16) -> Result<Box<dyn PtySession>, String>;
}

static PTY_PROVIDER: OnceLock<Arc<dyn PtyProvider>> = OnceLock::new();

/// 注册进程级平台 PTY 后端提供者（幂等仅首次生效，语义对齐 `register_audio_provider`）。
///
/// 返回 `true` 表示本次注册成功；返回 `false` 表示此前已有提供者注册。
pub fn register_pty_provider(provider: Arc<dyn PtyProvider>) -> bool {
    PTY_PROVIDER.set(provider).is_ok()
}

/// 当前平台是否具备可用的 PTY 后端（已注册自定义提供者，或处于 Unix 内置默认后端平台）。
pub fn is_pty_supported() -> bool {
    PTY_PROVIDER.get().is_some() || cfg!(unix)
}

/// 不支持 PTY 平台时的标准错误提示文案（保持与历史版本 100% 兼容）。
pub(crate) const PTY_UNSUPPORTED_ERROR: &str = "PTY is not supported on this platform";

/// `TerminalHostEngine` 使用的 PTY 后端选择策略。
pub(crate) enum PtyBackendMode {
    /// 优先使用全局注册的 [`PtyProvider`]，未注册时在 Unix 回退内置 `crate::pty_unix::PtyProcess`。
    Default,
    /// 使用显式注入的 [`PtyProvider`]（隔离单测或自定义宿主）。
    Explicit(Arc<dyn PtyProvider>),
    /// 仅单测用：模拟未注册后端的非 Unix 平台。
    #[cfg(test)]
    Disabled,
}

impl PtyBackendMode {
    pub(crate) fn is_available(&self) -> bool {
        match self {
            Self::Default => is_pty_supported(),
            Self::Explicit(_) => true,
            #[cfg(test)]
            Self::Disabled => false,
        }
    }

    pub(crate) fn spawn(&self, cols: u16, rows: u16) -> Result<PtyHandle, String> {
        match self {
            Self::Explicit(provider) => provider.spawn(cols, rows).map(PtyHandle::Custom),
            #[cfg(test)]
            Self::Disabled => Err(PTY_UNSUPPORTED_ERROR.to_string()),
            Self::Default => {
                if let Some(provider) = PTY_PROVIDER.get() {
                    return provider.spawn(cols, rows).map(PtyHandle::Custom);
                }
                #[cfg(unix)]
                {
                    crate::pty_unix::PtyProcess::spawn(cols, rows).map(PtyHandle::Unix)
                }
                #[cfg(not(unix))]
                {
                    let _ = (cols, rows);
                    Err(PTY_UNSUPPORTED_ERROR.to_string())
                }
            }
        }
    }
}

/// `TerminalHostEngine` 内部统一持有的 PTY 句柄。
///
/// Unix 内置路径免去额外堆装箱并保留内部测试观测能力，自定义/Windows 平台通过 [`PtySession`] 调度。
pub(crate) enum PtyHandle {
    #[cfg(unix)]
    Unix(crate::pty_unix::PtyProcess),
    Custom(Box<dyn PtySession>),
}

impl PtyHandle {
    pub(crate) fn title(&self) -> &str {
        match self {
            #[cfg(unix)]
            Self::Unix(p) => p.title(),
            Self::Custom(p) => p.title(),
        }
    }

    pub(crate) fn cwd(&self) -> &str {
        match self {
            #[cfg(unix)]
            Self::Unix(p) => p.cwd(),
            Self::Custom(p) => p.cwd(),
        }
    }

    pub(crate) fn pending_write_len(&self) -> usize {
        match self {
            #[cfg(unix)]
            Self::Unix(p) => p.pending_write_len(),
            Self::Custom(p) => p.pending_write_len(),
        }
    }

    pub(crate) fn try_flush_count(&mut self) -> Result<usize, String> {
        match self {
            #[cfg(unix)]
            Self::Unix(p) => p.try_flush_count(),
            Self::Custom(p) => p.try_flush_count(),
        }
    }

    pub(crate) fn write_input(&mut self, data: &[u8]) -> Result<(), PtyWriteError> {
        match self {
            #[cfg(unix)]
            Self::Unix(p) => p.write_input_typed(data),
            Self::Custom(p) => p.write_input(data),
        }
    }

    pub(crate) fn resize(&mut self, cols: u16, rows: u16) -> Result<(), String> {
        match self {
            #[cfg(unix)]
            Self::Unix(p) => p.resize(cols, rows),
            Self::Custom(p) => p.resize(cols, rows),
        }
    }

    pub(crate) fn try_read_output_up_to(&mut self, max_bytes: usize) -> Vec<u8> {
        match self {
            #[cfg(unix)]
            Self::Unix(p) => p.try_read_output_up_to(max_bytes),
            Self::Custom(p) => p.try_read_output_up_to(max_bytes),
        }
    }

    pub(crate) fn try_wait(&mut self) -> Option<i32> {
        match self {
            #[cfg(unix)]
            Self::Unix(p) => p.try_wait(),
            Self::Custom(p) => p.try_wait(),
        }
    }

    pub(crate) fn is_reader_eof(&self) -> bool {
        match self {
            #[cfg(unix)]
            Self::Unix(p) => p.is_reader_eof(),
            Self::Custom(p) => p.is_reader_eof(),
        }
    }

    #[cfg(all(test, unix))]
    pub(crate) fn buffered_output_contains(&self, needle: &[u8]) -> bool {
        match self {
            Self::Unix(p) => p.buffered_output_contains(needle),
            Self::Custom(_) => false,
        }
    }
}
