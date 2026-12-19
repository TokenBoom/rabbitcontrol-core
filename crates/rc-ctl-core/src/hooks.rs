//! 平台控制反转（IoC）钩子契约。
//!
//! macOS（`rabbitcontrol-macos/crates/rc-ctl`）与 Windows（`rabbitcontrol-win/crates/rc-ctl`）
//! 各自实现 [`CtlPlatformHooks`] 注入原生能力，核心引擎本身保持零 OS/GUI 依赖。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rc_capture::FrameTexture;
use rc_client_core::cert_manager::OwnerGrantPayload;
use rc_client_core::session_bridge::SessionMtlsBundle;
use rc_client_core::signal_client::{ActiveControllerSummary, ConnectGrant};
use rc_decode::DecodedFrame;
use rc_session::auth::OwnerTicketSigner;
use rc_types::PixelFormat;
use serde::{Deserialize, Serialize};

use crate::error::{CtlError, CtlErrorCode};
use crate::frame_sink::BgraImage;

/// 本机可发现/可连接的设备摘要（来自同账号守护服务或本地设备簿）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSummary {
    /// 9 位设备码或局域网地址标识。
    pub device_id: String,
    /// 可选本地别名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// 设备展示名称。
    pub name: String,
    /// 操作系统标识（`"macos"` / `"windows"` / `"linux"` 等）。
    pub os: String,
    /// 是否在线。
    pub online: bool,
    /// 来源（`"account"` / `"local_book"`）。
    pub source: String,
    /// 当前是否允许被远控。
    pub allow_remote_control: bool,
    /// 当前正在控制该设备的活跃控制端列表。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_controllers: Vec<ActiveControllerSummary>,
}

/// 向本机守护服务申请出站建连凭据的入参。
#[derive(Debug, Clone)]
pub struct ConnectGrantRequest {
    /// 目标 9 位设备码。
    pub target_device_id: String,
    /// 是否强制接管他人会话。
    pub takeover: bool,
    /// 请求的会话模式（`"control"` / `"watch_only"`）。
    pub mode: String,
    /// 超时毫秒数。
    pub timeout_ms: u64,
}

/// 经本机守护服务或直连配置解析出的建连要素。
#[derive(Clone)]
pub struct ResolvedConnectTarget {
    /// 直连地址（直连模式使用；走信令 `relay_grant` 时可为占位地址）。
    pub connect_addr: SocketAddr,
    /// 可选信令下发的 P2P/中继连接凭据。
    pub relay_grant: Option<ConnectGrant>,
    /// 强制 mTLS 证书束。
    pub mtls_config: SessionMtlsBundle,
    /// 可选同账号本人自控票据载荷。
    pub owner_grant: Option<OwnerGrantPayload>,
    /// 可选同账号本人自控 Ed25519 签名器。
    pub owner_signer: Option<Arc<dyn OwnerTicketSigner>>,
    /// 局域网发现命中的直连候选地址。
    pub lan_direct_addrs: Vec<SocketAddr>,
    /// 本端设备 ID（供 `ControllerMeta` 上报）。
    pub self_device_id: Option<String>,
    /// 本端设备名称（供 `ControllerMeta` 上报）。
    pub self_device_name: Option<String>,
    /// 可选跨进程 P2P UDP 端口租约 ID（断连时归还）。
    pub udp_port_lease_id: Option<u64>,
}

/// 凭据槽位种类（访问密码与系统锁屏密码严格分槽存储）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialSlot {
    /// 设备访问密码（协作码/固定密码）。
    AccessPassword,
    /// 远端系统锁屏密码。
    UnlockPassword,
}

impl CredentialSlot {
    /// 返回稳定的账户后缀标识。
    #[must_use]
    pub const fn key_suffix(self) -> &'static str {
        match self {
            Self::AccessPassword => "access",
            Self::UnlockPassword => "unlock",
        }
    }
}

/// 在 `Renderer::present()` 返回前同步保留所有权的解码帧句柄（杜绝 GPU 借用指针 UAF）。
///
/// - macOS：`CFRetained<CVPixelBuffer>`（+1 引用计数，热路径零 CPU 拷贝，按需截图时只读映射回读）；
/// - Windows：`ID3D11Texture2D` 同步 `AddRef` 或 staging 拷贝；
/// - CPU 兜底：[`CpuRetainedFrame`]。
pub trait RetainedFrame: Send + Sync {
    /// 帧宽（像素）。
    fn width(&self) -> u32;
    /// 帧高（像素）。
    fn height(&self) -> u32;
    /// 按需将当前保留帧只读回读为紧密排列的 CPU `BGRA8` 图像。
    fn readback_bgra(&self) -> Result<BgraImage, String>;
}

/// 纯 CPU 解码帧的 [`RetainedFrame`] 默认实现。
#[derive(Debug, Clone)]
pub struct CpuRetainedFrame(pub DecodedFrame);

impl RetainedFrame for CpuRetainedFrame {
    fn width(&self) -> u32 {
        self.0.width
    }

    fn height(&self) -> u32 {
        self.0.height
    }

    fn readback_bgra(&self) -> Result<BgraImage, String> {
        readback_cpu_frame_bgra(&self.0)
    }
}

/// 平台能力注入契约（macOS / Windows 各自实现）。
pub trait CtlPlatformHooks: Send + Sync {
    /// 在 `Renderer::present()` 返回前同步保留解码帧所有权（热路径零拷贝，防止异步截图 UAF）。
    ///
    /// 默认支持 `FrameTexture::Cpu`；macOS/Windows 覆写以同步 retain `CVPixelBuffer` / D3D11 纹理。
    fn retain_decoded_frame(&self, frame: &DecodedFrame) -> Result<Arc<dyn RetainedFrame>, String> {
        match &frame.texture {
            FrameTexture::Cpu(_) => Ok(Arc::new(CpuRetainedFrame(frame.clone()))),
            #[allow(unreachable_patterns)]
            other => Err(format!(
                "platform GPU frame retention not implemented for {other:?}"
            )),
        }
    }

    /// 将解码帧读回为紧密排列的 CPU `BGRA8` 图像（默认经 [`Self::retain_decoded_frame`] 回读）。
    fn readback_frame_bgra(&self, frame: &DecodedFrame) -> Result<BgraImage, String> {
        self.retain_decoded_frame(frame)?.readback_bgra()
    }

    /// 从系统安全凭据库（macOS Keychain / Windows CredMan）读取密文；不存在返回 `Ok(None)`。
    fn credential_get(
        &self,
        device_key: &str,
        slot: CredentialSlot,
    ) -> Result<Option<String>, CtlError> {
        let _ = (device_key, slot);
        Err(CtlError::new(
            CtlErrorCode::CredentialUnavailable,
            "当前平台未注册系统凭据库后端",
        ))
    }

    /// 向系统安全凭据库写入密文（严禁降级为明文文件）。
    fn credential_set(
        &self,
        device_key: &str,
        slot: CredentialSlot,
        secret: &str,
    ) -> Result<(), CtlError> {
        let _ = (device_key, slot, secret);
        Err(CtlError::new(
            CtlErrorCode::CredentialUnavailable,
            "当前平台未注册系统凭据库后端",
        ))
    }

    /// 从系统安全凭据库删除指定凭据。
    fn credential_delete(&self, device_key: &str, slot: CredentialSlot) -> Result<(), CtlError> {
        let _ = (device_key, slot);
        Ok(())
    }

    /// 检测当前运行环境是否存在本机图形桌面会话（SSH / Windows Session 0 返回 `false`）。
    fn has_local_gui(&self) -> bool {
        false
    }

    /// 使用本机默认浏览器打开一次性监看启动 URL（绝不将 URL 打印给 Agent）。
    fn open_browser(&self, url: &str) -> Result<(), String> {
        let _ = url;
        Err("当前环境不支持自动拉起系统浏览器".to_string())
    }

    /// 通过本机 RabbitControl 守护服务查询同账号设备列表（未登录/未运行服务时返回空列表）。
    fn list_account_devices(&self) -> Result<Vec<DeviceSummary>, CtlError> {
        Ok(Vec::new())
    }

    /// 通过本机 RabbitControl 守护服务申请建连凭据与 mTLS 证书束。
    ///
    /// 返回 `Ok(None)` 表示本机未运行桌面守护服务（调用方可回退到独立直连配置）；
    /// 返回 `Err(HostSignalOwnedByGui)` 表示前台 GUI 正在独占信令（严禁抢占）。
    fn request_connect_grant(
        &self,
        req: &ConnectGrantRequest,
    ) -> Result<Option<ResolvedConnectTarget>, CtlError> {
        let _ = req;
        Ok(None)
    }

    /// 归还通过本机守护服务租借的跨进程 P2P UDP 端口租约（无租约为空操作）。
    fn release_p2p_udp_port_lease(&self, lease_id: u64) {
        let _ = lease_id;
    }

    /// 返回默认 CLI 配置目录（如 `~/.config/rabbitcontrol/cli` 或 `%LOCALAPPDATA%\RabbitControl\cli`）。
    fn default_config_dir(&self) -> PathBuf {
        std::env::temp_dir().join("rabbitcontrol-cli")
    }

    /// 脱离父进程在后台拉起 `rcctl daemon`（macOS `setsid`，Windows `CREATE_NO_WINDOW | DETACHED_PROCESS`）。
    fn spawn_detached_daemon(&self, config_dir: &Path) -> Result<(), String> {
        let _ = config_dir;
        Err("当前平台未实现后台守护脱离拉起".to_string())
    }

    /// 返回本机守护协同状态诊断字符串（供 `rcctl doctor` 输出）。
    fn desktop_service_status(&self) -> serde_json::Value {
        serde_json::json!({ "connected": false, "mode": "standalone" })
    }
}

/// 纯 CPU 帧读回兜底实现（处理 `FrameTexture::Cpu` 的 `Bgra8` / `Rgba8`，供单测与软件解码共享）。
pub fn readback_cpu_frame_bgra(frame: &DecodedFrame) -> Result<BgraImage, String> {
    match &frame.texture {
        FrameTexture::Cpu(cpu) => {
            let w = cpu.width as usize;
            let h = cpu.height as usize;
            if w == 0 || h == 0 {
                return Err("decoded CPU frame has zero dimensions".to_string());
            }
            let expected_row = w.saturating_mul(4);
            let stride = cpu.stride as usize;
            if stride < expected_row || cpu.data.len() < stride.saturating_mul(h) {
                return Err("decoded CPU frame stride/buffer mismatch".to_string());
            }
            let mut out = Vec::with_capacity(expected_row * h);
            match cpu.format {
                PixelFormat::Bgra8 => {
                    for row in 0..h {
                        let start = row * stride;
                        out.extend_from_slice(&cpu.data[start..start + expected_row]);
                    }
                    Ok(BgraImage {
                        width: cpu.width,
                        height: cpu.height,
                        data: out,
                    })
                }
                PixelFormat::Rgba8 => {
                    for row in 0..h {
                        let start = row * stride;
                        for px in cpu.data[start..start + expected_row].as_chunks::<4>().0 {
                            out.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
                        }
                    }
                    Ok(BgraImage {
                        width: cpu.width,
                        height: cpu.height,
                        data: out,
                    })
                }
                other => Err(format!(
                    "unsupported CPU pixel format for readback: {other:?}"
                )),
            }
        }
        #[allow(unreachable_patterns)]
        other => Err(format!(
            "platform GPU frame readback not implemented for {other:?}"
        )),
    }
}

/// 默认桩实现（供纯跨平台单测与离线模拟使用）。
#[derive(Debug, Default)]
pub struct StubPlatformHooks;

impl CtlPlatformHooks for StubPlatformHooks {}
