//! S4 性能 HUD 真数据差分聚合（T21 API 契约 §2）。
//!
//! 全部纯函数、时间与观测值全部注入（铁律 4）：前端不做本地时钟计算，
//! 只格式化渲染本模块产出的 [`HudSnapshot`]。

#![deny(unsafe_code)]

/// 观测原始快照（会话线程从 `ClientSession` 访问器取；全部注入数据）。
#[derive(Clone, Debug, PartialEq)]
pub struct HudSample {
    /// 采样时刻（微秒，会话钟）。
    pub at_us: u64,
    /// 累计上屏帧数（`controller.displayed` 语义）。
    pub displayed: u64,
    /// 累计接收字节（`NetStats.bytes_recv`）。
    pub bytes_recv: u64,
    /// 探测平滑 RTT（微秒；无样本时 `None`）。
    pub rtt_us: Option<u32>,
    /// 丢包率（`NetStats.loss_rate`，范围 `0.0..=1.0`）。
    pub loss_rate: f32,
    /// 当前帧时间 p50（毫秒；偏移换算后的 e2e 最近窗口，无样本 `None`）。
    pub e2e_p50_ms: Option<f64>,
    /// Welcome 裁定宽度（像素）。
    pub width: u32,
    /// Welcome 裁定高度（像素）。
    pub height: u32,
}

/// S4 HUD 快照（`serde::Serialize` 仅用于 Tauri IPC 边界）。
#[derive(serde::Serialize, Clone, Debug, PartialEq)]
pub struct HudSnapshot {
    /// `"00:00:11"`（会话钟换算；71.6min 饱和刷新由 T17 守卫，UI 无需处理）。
    pub elapsed: String,
    /// 传输摘要，例如 `"UDP LAN"` 或 `"TCP Relay"`。
    pub transport: &'static str,
    /// 区间平均帧率（帧/秒）。
    pub fps: f64,
    /// 区间平均接收码率（kbps）。
    pub bitrate_kbps: f64,
    /// 平滑 RTT（毫秒），无样本时 `None`。
    pub rtt_ms: Option<f64>,
    /// 帧时间 p50（毫秒），无样本时 `None`。
    pub frame_ms: Option<f64>,
    /// 丢包百分比（`0.0..=100.0`）。
    pub loss_pct: f64,
    /// 实际编码流分辨率标签，如 `"1920x1080"` 或 `"2774x1802"`。
    pub resolution: String,
    /// 当前生效显示器逻辑宽度（pt/px，如 `1512`；`0` 表示未知或未区分）。
    pub display_width: u32,
    /// 当前生效显示器逻辑高度（pt/px，如 `982`；`0` 表示未知或未区分）。
    pub display_height: u32,
    /// 当前显示模式是否启用 HiDPI 缩放。
    pub display_hidpi: bool,
    /// 面向 UI 展示的分辨率文案（HiDPI 缩放流如 `"1512×982 HiDPI (2774x1802)"`，其余为 `"1920x1080"`）。
    pub resolution_label: String,
}

/// 将编码流分辨率与可选逻辑显示模式格式化为 HUD 分辨率文案：
/// - 当 `display_hidpi == true`、逻辑宽高均非零且与流分辨率不同时，同时展示逻辑模式与流像素，
///   例如 `"1512×982 HiDPI (2774x1802)"`；
/// - 非 HiDPI、逻辑宽高为 `0` 或与流分辨率一致时仅返回 `"{width}x{height}"`，避免重复。
pub fn format_hud_resolution_label(
    width: u32,
    height: u32,
    display_width: u32,
    display_height: u32,
    display_hidpi: bool,
) -> String {
    if display_hidpi
        && display_width > 0
        && display_height > 0
        && (display_width != width || display_height != height)
    {
        format!("{display_width}×{display_height} HiDPI ({width}x{height})")
    } else {
        format!("{width}x{height}")
    }
}

impl HudSnapshot {
    /// 由相邻两次观测差分计算（纯函数，时间注入，单测钉死）：
    /// - `fps = Δdisplayed / Δt`
    /// - `bitrate_kbps = Δbytes_recv × 8 / Δt / 1000`
    /// - `Δt == 0` 或首样本（无 `prev`）时 `fps` / `bitrate_kbps` 均为 `0.0`（诚实显示，不沿旧值）。
    pub fn derive(prev: Option<&HudSample>, cur: &HudSample) -> Self {
        Self::derive_with_transport(prev, cur, "UDP LAN")
    }

    /// 同 [`Self::derive`]，但由调用方显式指定传输层标签（如 `"UDP LAN"` 或 `"TCP Relay"`）。
    pub fn derive_with_transport(
        prev: Option<&HudSample>,
        cur: &HudSample,
        transport: &'static str,
    ) -> Self {
        let (fps, bitrate_kbps) = match prev {
            Some(p) if cur.at_us > p.at_us => {
                let dt_s = (cur.at_us - p.at_us) as f64 / 1_000_000.0;
                let d_frames = cur.displayed.saturating_sub(p.displayed) as f64;
                let d_bytes = cur.bytes_recv.saturating_sub(p.bytes_recv) as f64;
                let fps = d_frames / dt_s;
                let bitrate_kbps = (d_bytes * 8.0) / dt_s / 1000.0;
                (
                    if fps.is_finite() { fps } else { 0.0 },
                    if bitrate_kbps.is_finite() {
                        bitrate_kbps
                    } else {
                        0.0
                    },
                )
            }
            _ => (0.0, 0.0),
        };

        let rtt_ms = cur.rtt_us.map(|us| f64::from(us) / 1000.0);
        let frame_ms = cur.e2e_p50_ms.filter(|v| v.is_finite() && *v >= 0.0);
        let loss_raw = f64::from(cur.loss_rate) * 100.0;
        let loss_pct = if loss_raw.is_finite() {
            loss_raw.clamp(0.0, 100.0)
        } else {
            0.0
        };

        let resolution = format!("{}x{}", cur.width, cur.height);
        Self {
            elapsed: format_elapsed_hms(cur.at_us),
            transport,
            fps,
            bitrate_kbps,
            rtt_ms,
            frame_ms,
            loss_pct,
            resolution_label: resolution.clone(),
            resolution,
            display_width: 0,
            display_height: 0,
            display_hidpi: false,
        }
    }

    /// 附加被控端逻辑显示模式，生成与顶部显示菜单一致的 `resolution_label`。
    pub fn with_display_mode(
        mut self,
        stream_width: u32,
        stream_height: u32,
        display_width: u32,
        display_height: u32,
        display_hidpi: bool,
    ) -> Self {
        if display_width > 0 && display_height > 0 {
            self.display_width = display_width;
            self.display_height = display_height;
            self.display_hidpi = display_hidpi;
        } else {
            self.display_width = 0;
            self.display_height = 0;
            self.display_hidpi = false;
        }
        self.resolution_label = format_hud_resolution_label(
            stream_width,
            stream_height,
            self.display_width,
            self.display_height,
            self.display_hidpi,
        );
        self
    }
}

/// 将会话微秒钟格式化为 `HH:MM:SS`。
fn format_elapsed_hms(at_us: u64) -> String {
    let total_secs = at_us / 1_000_000;
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    format!("{hours:02}:{mins:02}:{secs:02}")
}

#[cfg(test)]
#[path = "hud_tests.rs"]
mod tests;
