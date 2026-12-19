//! `rcctl` 跨平台 CLI 参数与子命令定义（macOS 与 Windows 100% 对齐）。

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

use crate::input_engine::ButtonName;

/// RabbitControl 无头远控与 Agent 自动化命令行（`rcctl`）。
#[derive(Debug, Parser)]
#[command(name = "rcctl", version, about = "RabbitControl 跨平台无头远控 CLI")]
pub struct Cli {
    /// 可选覆盖配置目录（默认读取 `RCCTL_CONFIG_DIR` 或平台标准配置目录）。
    #[arg(long, global = true)]
    pub config_dir: Option<PathBuf>,

    /// 子命令。
    #[command(subcommand)]
    pub command: Command,
}

/// 鼠标按钮 CLI 枚举。
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliButton {
    /// 左键。
    Left,
    /// 右键。
    Right,
    /// 中键。
    Middle,
    /// 侧键 X1。
    X1,
    /// 侧键 X2。
    X2,
}

impl From<CliButton> for ButtonName {
    fn from(b: CliButton) -> Self {
        match b {
            CliButton::Left => Self::Left,
            CliButton::Right => Self::Right,
            CliButton::Middle => Self::Middle,
            CliButton::X1 => Self::X1,
            CliButton::X2 => Self::X2,
        }
    }
}

/// 顶层子命令集合。
#[derive(Debug, Subcommand)]
pub enum Command {
    /// 配置设备簿别名与凭据提供器（密码存系统凭据库，绝不入明文文件）。
    Setup {
        /// 设备别名（如 `office-win`）。
        #[arg(long)]
        alias: String,
        /// 目标 9 位设备码或 `ip:port` 直连地址。
        #[arg(long)]
        target: String,
        /// 默认模式（`observe` / `control`）。
        #[arg(long, default_value = "observe")]
        mode: String,
        /// 凭据来源（`account` / `keyring` / `env` / `prompt`）。
        #[arg(long, default_value = "account")]
        credential: String,
        /// 当 `--credential env` 时指定环境变量名（仅保存变量名，不保存密码值）。
        #[arg(long)]
        password_env: Option<String>,
        /// 当 `--credential keyring` 时从 stdin 读取密码写入系统凭据库（防进入 shell 历史）。
        #[arg(long, conflicts_with = "unlock_password_stdin")]
        password_stdin: bool,
        /// 锁屏解锁凭据来源（`prompt` / `keyring` / `env`，默认 `prompt`）。
        #[arg(long, default_value = "prompt")]
        unlock_credential: String,
        /// 当 `--unlock-credential env` 时指定环境变量名（仅保存变量名，不保存密码值）。
        #[arg(long)]
        unlock_password_env: Option<String>,
        /// 当 `--unlock-credential keyring` 时从 stdin 读取锁屏解锁密码写入系统凭据库。
        #[arg(long, conflicts_with = "password_stdin")]
        unlock_password_stdin: bool,
    },
    /// 从本地设备簿删除指定别名并清理关联的系统凭据槽位。
    Remove {
        /// 设备别名。
        alias: String,
    },
    /// 自检本机守护状态、本机图形会话、解码器与桌面协同状态。
    Doctor,
    /// 列出全部可用设备（同账号在线设备 + 本地设备簿）。
    Devices,
    /// 建立远控会话（自动拉起本机 `rcctl daemon` 与浏览器实时监看页）。
    Connect {
        /// 设备别名、9 位设备码或 `ip:port`。
        target: String,
        /// 会话模式：`control` 或 `observe`（未传时优先沿用设备簿 `default_mode`）。
        #[arg(long)]
        mode: Option<String>,
        /// 目标正被他人控制时强制接管。
        #[arg(long)]
        takeover: bool,
        /// 禁用自动拉起浏览器监看页。
        #[arg(long)]
        no_viewer: bool,
        /// 禁用硬件解码（调试/无 GPU 兜底）。
        #[arg(long)]
        no_hw: bool,
    },
    /// 列出所有活动会话。
    Sessions,
    /// 查询指定会话状态（支持等待就绪或等待解锁）。
    Status {
        /// 会话 ID。
        session_id: String,
        /// 等待会话就绪的最长毫秒数。
        #[arg(long, default_value_t = 0)]
        wait_ready: u64,
        /// 等待锁屏解锁的最长毫秒数。
        #[arg(long, default_value_t = 0)]
        wait_unlocked: u64,
    },
    /// 在本机浏览器重新打开指定会话的实时监看页。
    Viewer {
        /// 会话 ID。
        session_id: String,
    },
    /// 断开指定会话或全部会话。
    Disconnect {
        /// 会话 ID（与 `--all` 二选一）。
        session_id: Option<String>,
        /// 断开全部会话。
        #[arg(long)]
        all: bool,
    },
    /// 截取远端当前画面 PNG 并返回观测元数据与 `image_path`。
    Screenshot {
        /// 会话 ID。
        session_id: String,
        /// 可选源帧裁剪区域 `x,y,w,h`。
        #[arg(long)]
        region: Option<String>,
        /// 可选最长边（64..=2048，默认 1280）。
        #[arg(long)]
        max_edge: Option<u32>,
        /// 等待可用帧超时（毫秒）。
        #[arg(long, default_value_t = 3000)]
        timeout: u64,
    },
    /// 基于已有观测等待画面变化或稳定后返回新截图。
    Wait {
        /// 会话 ID。
        session_id: String,
        /// 起始观测 ID。
        #[arg(long)]
        obs: String,
        /// 等待画面变化。
        #[arg(long, conflicts_with = "stable")]
        changed: bool,
        /// 等待画面稳定。
        #[arg(long, conflicts_with = "changed")]
        stable: bool,
        /// 判定稳定所需持续毫秒数。
        #[arg(long, default_value_t = 400)]
        stable_ms: u64,
        /// 超时毫秒数。
        #[arg(long, default_value_t = 10000)]
        timeout: u64,
    },
    /// 单击或双击观测图像坐标 `(x, y)`。
    Click {
        /// 会话 ID。
        session_id: String,
        /// 观测 ID。
        #[arg(long)]
        obs: String,
        /// 图像 X 坐标。
        #[arg(long)]
        x: u32,
        /// 图像 Y 坐标。
        #[arg(long)]
        y: u32,
        /// 鼠标按钮。
        #[arg(long, value_enum, default_value_t = CliButton::Left)]
        button: CliButton,
        /// 是否双击。
        #[arg(long)]
        double: bool,
        /// 逗号分隔修饰键（如 `CTRL,SHIFT`）。
        #[arg(long)]
        r#mod: Option<String>,
        /// 幂等操作 ID。
        #[arg(long)]
        op: Option<String>,
        /// 动作后自动等变化并返回新截图。
        #[arg(long)]
        observe_after: bool,
    },
    /// 移动指针到观测图像坐标 `(x, y)`。
    Move {
        /// 会话 ID。
        session_id: String,
        /// 观测 ID。
        #[arg(long)]
        obs: String,
        /// 图像 X 坐标。
        #[arg(long)]
        x: u32,
        /// 图像 Y 坐标。
        #[arg(long)]
        y: u32,
        /// 逗号分隔修饰键。
        #[arg(long)]
        r#mod: Option<String>,
        /// 幂等操作 ID。
        #[arg(long)]
        op: Option<String>,
    },
    /// 从起点拖至终点。
    Drag {
        /// 会话 ID。
        session_id: String,
        /// 观测 ID。
        #[arg(long)]
        obs: String,
        /// 起点 `x,y`。
        #[arg(long)]
        from: String,
        /// 终点 `x,y`。
        #[arg(long)]
        to: String,
        /// 鼠标按钮。
        #[arg(long, value_enum, default_value_t = CliButton::Left)]
        button: CliButton,
        /// 拖拽时长（毫秒）。
        #[arg(long, default_value_t = 180)]
        duration_ms: u64,
        /// 逗号分隔修饰键。
        #[arg(long)]
        r#mod: Option<String>,
        /// 幂等操作 ID。
        #[arg(long)]
        op: Option<String>,
        /// 动作后自动等变化并返回新截图。
        #[arg(long)]
        observe_after: bool,
    },
    /// 在指定坐标滚动滚轮。
    Scroll {
        /// 会话 ID。
        session_id: String,
        /// 观测 ID。
        #[arg(long)]
        obs: String,
        /// 图像 X 坐标。
        #[arg(long)]
        x: u32,
        /// 图像 Y 坐标。
        #[arg(long)]
        y: u32,
        /// 水平滚动行数。
        #[arg(long, default_value_t = 0, allow_hyphen_values = true)]
        dx: i16,
        /// 垂直滚动行数（正向上、负向下）。
        #[arg(long, default_value_t = 0, allow_hyphen_values = true)]
        dy: i16,
        /// 逗号分隔修饰键。
        #[arg(long)]
        r#mod: Option<String>,
        /// 幂等操作 ID。
        #[arg(long)]
        op: Option<String>,
        /// 动作后自动等变化并返回新截图。
        #[arg(long)]
        observe_after: bool,
    },
    /// 按下并抬起单个按键。
    Key {
        /// 会话 ID。
        session_id: String,
        /// 标准键名（如 `ENTER`、`ESC`、`F5`）。
        key: String,
        /// 逗号分隔修饰键。
        #[arg(long)]
        r#mod: Option<String>,
        /// 按住时长（毫秒）。
        #[arg(long, default_value_t = 20)]
        duration_ms: u64,
        /// 幂等操作 ID。
        #[arg(long)]
        op: Option<String>,
        /// 动作后自动等变化并返回新截图。
        #[arg(long)]
        observe_after: bool,
    },
    /// 发送组合快捷键（`+` 分隔，如 `META+L`、`CTRL+SHIFT+P`）。
    Hotkey {
        /// 会话 ID。
        session_id: String,
        /// 组合键字符串。
        combo: String,
        /// 按住时长（毫秒）。
        #[arg(long, default_value_t = 25)]
        duration_ms: u64,
        /// 幂等操作 ID。
        #[arg(long)]
        op: Option<String>,
        /// 动作后自动等变化并返回新截图。
        #[arg(long)]
        observe_after: bool,
    },
    /// 输入 UTF-8 Unicode 文本（走 `StreamBEvent::UnicodeText` 直打）。
    Type {
        /// 会话 ID。
        session_id: String,
        /// 要输入的文本（与 `--stdin` 二选一）。
        #[arg(conflicts_with = "stdin")]
        text: Option<String>,
        /// 从标准输入读取文本。
        #[arg(long)]
        stdin: bool,
        /// 幂等操作 ID。
        #[arg(long)]
        op: Option<String>,
        /// 动作后自动等变化并返回新截图。
        #[arg(long)]
        observe_after: bool,
    },
    /// 批量执行 1~8 步 JSON 动作序列（从 stdin 读取 JSON 数组）。
    Batch {
        /// 会话 ID。
        session_id: String,
        /// 起始观测 ID。
        #[arg(long)]
        obs: String,
        /// 从标准输入读取动作 JSON 数组。
        #[arg(long)]
        stdin: bool,
        /// 步骤间隔（毫秒）。
        #[arg(long, default_value_t = 80)]
        interval_ms: u64,
        /// 幂等操作 ID。
        #[arg(long)]
        op: Option<String>,
        /// 末尾自动等变化并返回新截图。
        #[arg(long)]
        observe_after: bool,
    },
    /// 释放会话持有的全部键鼠状态。
    ReleaseInputs {
        /// 会话 ID。
        session_id: String,
    },
    /// 查询或切换远端显示器。
    Display {
        /// 会话 ID。
        session_id: String,
        /// 列出全部显示器。
        #[arg(long, conflicts_with = "select")]
        list: bool,
        /// 切换至指定显示器 ID。
        #[arg(long, conflicts_with = "list")]
        select: Option<u32>,
    },
    /// 读写远端剪贴板（与本机剪贴板完全隔离）。
    Clipboard {
        /// 剪贴板操作。
        #[command(subcommand)]
        action: ClipboardCmd,
    },
    /// 远端文件浏览与分块传输工具。
    Files {
        /// 文件操作。
        #[command(subcommand)]
        action: FilesCmd,
    },
    /// Agent 主动放弃控制权（退回 `HumanPaused`，只能由监看页人工恢复）。
    Control {
        /// 会话 ID。
        session_id: String,
        /// 仅允许 `off`（主动放弃控制权）。
        mode: String,
    },
    /// 请求用户在本地监看页安全输入远端锁屏密码（密码绝不经由 Agent）。
    UnlockRequest {
        /// 会话 ID。
        session_id: String,
    },
    /// 取消进行中的远端锁屏解锁请求或验证。
    UnlockCancel {
        /// 会话 ID。
        session_id: String,
    },
    /// 本机 Session Daemon 生命周期管理。
    Daemon {
        /// 守护操作。
        #[command(subcommand)]
        action: DaemonCmd,
    },
    /// 输出或一键安装内置 `rabbitcontrol` Agent `SKILL.md`。
    Skill {
        /// Skill 操作。
        #[command(subcommand)]
        action: SkillCmd,
    },
}

/// 剪贴板子命令。
#[derive(Debug, Subcommand)]
pub enum ClipboardCmd {
    /// 读取远端文本剪贴板。
    Get {
        /// 会话 ID。
        session_id: String,
    },
    /// 写入远端文本剪贴板。
    Set {
        /// 会话 ID。
        session_id: String,
        /// 文本内容（与 `--stdin` 二选一）。
        #[arg(conflicts_with = "stdin")]
        text: Option<String>,
        /// 从标准输入读取文本。
        #[arg(long)]
        stdin: bool,
    },
}

/// 文件工具子命令。
#[derive(Debug, Subcommand)]
pub enum FilesCmd {
    /// 浏览远端目录。
    Ls {
        /// 会话 ID。
        session_id: String,
        /// 可选远端目录路径。
        path: Option<String>,
        /// 分页偏移。
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// 上传本地文件到远端目录。
    Upload {
        /// 会话 ID。
        session_id: String,
        /// 本地源文件路径。
        local_path: String,
        /// 远端目标目录。
        remote_dir: String,
        /// 同名覆盖。
        #[arg(long)]
        overwrite: bool,
    },
    /// 下载远端文件到本地目录。
    Download {
        /// 会话 ID。
        session_id: String,
        /// 远端源文件路径。
        remote_path: String,
        /// 本地目标目录。
        local_dir: String,
        /// 同名覆盖。
        #[arg(long)]
        overwrite: bool,
    },
    /// 查询文件传输任务进度。
    Status {
        /// 会话 ID。
        session_id: String,
        /// 可选任务 ID。
        #[arg(long)]
        task_id: Option<u64>,
    },
    /// 取消进行中的传输任务。
    Cancel {
        /// 会话 ID。
        session_id: String,
        /// 任务 ID。
        task_id: u64,
    },
}

/// 守护进程子命令。
#[derive(Debug, Subcommand)]
pub enum DaemonCmd {
    /// 前台运行守护进程（通常由 `rcctl` 首次调用自动在后台拉起）。
    Run {
        /// 空闲自动退出秒数（默认 600 秒）。
        #[arg(long, default_value_t = 600)]
        idle_secs: u64,
    },
    /// 停止运行中的本机守护进程。
    Stop,
    /// 查询守护进程是否存活。
    Status,
}

/// Skill 子命令。
#[derive(Debug, Subcommand)]
pub enum SkillCmd {
    /// 将内置 `SKILL.md` 打印到 stdout。
    Show,
    /// 一键安装 `SKILL.md` 到本机 Agent skills 目录。
    Install {
        /// 目标目录（默认 `~/.agents/skills/rabbitcontrol`）。
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}
