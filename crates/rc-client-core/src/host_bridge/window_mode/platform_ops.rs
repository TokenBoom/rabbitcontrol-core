//! 窗口模式只读慢平台查询后台工作线程（STAB-P0-4）。
//!
//! 将 `list_apps`、`get_app_icons`、`capture_live_window_icon` 从 60fps 媒体主循环完全剥离至
//! 有界后台工作线程 `rc-win-platform-ops`，结果携带单调 `generation` 标识由主循环非阻塞轮询消费，
//! 会话切换 / 锁屏 / 退场 / 切观看态后自动丢弃在途陈旧应答，绝不阻塞视频帧推流。

#![deny(unsafe_code)]

use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;

use crate::display_ctrl::{
    self, RemoteAppIcon, RemoteAppInfo, MAX_APP_ICONS_PER_REQUEST, MAX_APP_ICONS_RESPONSE_BYTES,
};
use crate::window_platform::WindowPlatformHooks;

/// 后台只读平台查询请求有界队列容量（防客户端刷屏导致内存无界增长）。
pub(super) const PLATFORM_OPS_REQ_CAP: usize = 16;

/// 后台只读平台查询响应有界队列容量。
const PLATFORM_OPS_RESP_CAP: usize = 16;

/// 后台平台查询请求（均携带发起时刻的会话代次 `generation`）。
pub(super) enum PlatformOpsReq {
    ListApps {
        generation: u64,
        vd_cap_epoch: u64,
    },
    GetAppIcons {
        generation: u64,
        app_ids: Vec<String>,
    },
    CaptureLiveWindowIcon {
        generation: u64,
        window_id: u32,
        app_id: String,
    },
    /// 虚拟屏隔离模式下，将冷启慢应用或运行期新建的主/次级窗口异步迁入目标虚拟屏（零阻塞媒体主循环）。
    MigrateAppToVirtualDisplay {
        generation: u64,
        vd_generation: u64,
        app_id: String,
        virtual_display_id: u32,
    },
}

impl PlatformOpsReq {
    #[inline]
    fn generation(&self) -> u64 {
        match self {
            Self::ListApps { generation, .. }
            | Self::GetAppIcons { generation, .. }
            | Self::CaptureLiveWindowIcon { generation, .. }
            | Self::MigrateAppToVirtualDisplay { generation, .. } => *generation,
        }
    }
}

/// 后台平台查询应答（主循环核对 `generation` 一致后才消费发送）。
pub(super) enum PlatformOpsResp {
    ListApps {
        generation: u64,
        vd_cap_epoch: u64,
        result: Result<Vec<RemoteAppInfo>, String>,
        /// `Some(cap)` 表示后台探测成功；`None` 表示探测异常或已过期跳过对账、保留原值。
        probed_virtual_display: Option<Option<bool>>,
    },
    GetAppIcons {
        generation: u64,
        icons: Vec<RemoteAppIcon>,
    },
    CaptureLiveWindowIcon {
        generation: u64,
        window_id: u32,
        icon: Option<EncodedLiveWindowIcon>,
    },
    MigratedAppToVirtualDisplay {
        generation: u64,
        vd_generation: u64,
        app_id: String,
        virtual_display_id: u32,
        moved: usize,
    },
}

/// 后台线程已完成 Base64 编码的动态窗口图标载荷（避免在媒体主循环执行 Base64 编码）。
pub(super) struct EncodedLiveWindowIcon {
    pub(super) window_id: u32,
    pub(super) app_id: String,
    pub(super) live_icon_hash: String,
    pub(super) mime: String,
    pub(super) png_base64: String,
}

/// 有界后台平台查询工作线程句柄（非阻塞提交、非阻塞拉取；`Drop` 关闭通道后线程自行退出）。
pub(super) struct WindowPlatformOpsWorker {
    req_tx: mpsc::SyncSender<PlatformOpsReq>,
    resp_rx: mpsc::Receiver<PlatformOpsResp>,
}

impl WindowPlatformOpsWorker {
    /// 启动单个命名后台线程 `rc-win-platform-ops`，共享会话代次与虚拟屏迁移代次原子计数器以便直接跳过已过期排队请求。
    pub(super) fn spawn(
        hooks: Arc<dyn WindowPlatformHooks>,
        current_gen: Arc<AtomicU64>,
        current_vd_gen: Arc<AtomicU64>,
    ) -> Option<Self> {
        let (req_tx, req_rx) = mpsc::sync_channel::<PlatformOpsReq>(PLATFORM_OPS_REQ_CAP);
        let (resp_tx, resp_rx) = mpsc::sync_channel::<PlatformOpsResp>(PLATFORM_OPS_RESP_CAP);
        let spawn_res = thread::Builder::new()
            .name("rc-win-platform-ops".to_string())
            .spawn(move || {
                for req in req_rx {
                    let req_gen = req.generation();
                    if req_gen != current_gen.load(Ordering::Acquire) {
                        continue;
                    }
                    let resp = match req {
                        PlatformOpsReq::ListApps {
                            generation,
                            vd_cap_epoch,
                        } => {
                            let result = match catch_unwind(AssertUnwindSafe(|| hooks.list_apps()))
                            {
                                Ok(res) => res,
                                Err(_) => {
                                    eprintln!("[rc-ui-host] 后台枚举应用列表触发 panic，已拦截隔离");
                                    Err("window platform hooks list_apps panicked".to_string())
                                }
                            };
                            let probed_virtual_display =
                                if generation != current_gen.load(Ordering::Acquire) {
                                    None
                                } else {
                                    match catch_unwind(AssertUnwindSafe(|| {
                                        hooks.refresh_window_virtual_display_support()
                                    })) {
                                        Ok(cap) => Some(cap),
                                        Err(_) => {
                                            eprintln!(
                                                "[rc-ui-host] 后台刷新虚拟屏能力位触发 panic，已拦截隔离"
                                            );
                                            None
                                        }
                                    }
                                };
                            PlatformOpsResp::ListApps {
                                generation,
                                vd_cap_epoch,
                                result,
                                probed_virtual_display,
                            }
                        }
                        PlatformOpsReq::GetAppIcons {
                            generation,
                            app_ids,
                        } => {
                            let icons = match catch_unwind(AssertUnwindSafe(|| {
                                fetch_bounded_app_icons(hooks.as_ref(), app_ids)
                            })) {
                                Ok(list) => list,
                                Err(_) => {
                                    eprintln!("[rc-ui-host] 后台获取应用图标触发 panic，已拦截隔离");
                                    Vec::new()
                                }
                            };
                            PlatformOpsResp::GetAppIcons { generation, icons }
                        }
                        PlatformOpsReq::CaptureLiveWindowIcon {
                            generation,
                            window_id,
                            app_id,
                        } => {
                            let icon = match catch_unwind(AssertUnwindSafe(|| {
                                hooks.capture_live_window_icon(window_id, &app_id)
                            })) {
                                Ok(res) => res
                                    .ok()
                                    .flatten()
                                    .filter(|ic| !ic.png_bytes.is_empty())
                                    .map(|ic| EncodedLiveWindowIcon {
                                        window_id: ic.window_id,
                                        app_id: ic.app_id,
                                        live_icon_hash: ic.live_icon_hash,
                                        mime: ic.mime,
                                        png_base64: display_ctrl::base64_encode(&ic.png_bytes),
                                    }),
                                Err(_) => {
                                    eprintln!(
                                        "[rc-ui-host] 后台采集动态窗口图标触发 panic (window_id={window_id})，已拦截隔离"
                                    );
                                    None
                                }
                            };
                            PlatformOpsResp::CaptureLiveWindowIcon {
                                generation,
                                window_id,
                                icon,
                            }
                        }
                        PlatformOpsReq::MigrateAppToVirtualDisplay {
                            generation,
                            vd_generation,
                            app_id,
                            virtual_display_id,
                        } => {
                            let moved = if vd_generation != current_vd_gen.load(Ordering::Acquire) {
                                0
                            } else {
                                match catch_unwind(AssertUnwindSafe(|| {
                                    hooks.move_app_windows_to_virtual_display(
                                        &app_id,
                                        virtual_display_id,
                                    )
                                })) {
                                    Ok(Ok(n)) => n,
                                    Ok(Err(err)) => {
                                        eprintln!(
                                            "[rc-ui-host] 后台迁窗至虚拟屏失败 (app_id={app_id}, vdid={virtual_display_id}): {err}"
                                        );
                                        0
                                    }
                                    Err(_) => {
                                        eprintln!(
                                            "[rc-ui-host] 后台迁窗至虚拟屏触发 panic (app_id={app_id}, vdid={virtual_display_id})，已拦截隔离"
                                        );
                                        0
                                    }
                                }
                            };
                            PlatformOpsResp::MigratedAppToVirtualDisplay {
                                generation,
                                vd_generation,
                                app_id,
                                virtual_display_id,
                                moved,
                            }
                        }
                    };
                    let must_deliver_side_effect = matches!(
                        resp,
                        PlatformOpsResp::MigratedAppToVirtualDisplay { moved, .. } if moved > 0
                    );
                    if !must_deliver_side_effect && req_gen != current_gen.load(Ordering::Acquire) {
                        continue;
                    }
                    if resp_tx.send(resp).is_err() {
                        break;
                    }
                }
            });
        match spawn_res {
            Ok(_) => Some(Self { req_tx, resp_rx }),
            Err(err) => {
                eprintln!("[rc-ui-host] 启动窗口平台查询后台线程失败: {err}");
                None
            }
        }
    }

    /// 非阻塞提交平台查询请求；返回完整 `TrySendError` 供调用方区分满载与线程断开。
    pub(super) fn try_submit(
        &self,
        req: PlatformOpsReq,
    ) -> Result<(), mpsc::TrySendError<PlatformOpsReq>> {
        self.req_tx.try_send(req)
    }

    /// 非阻塞拉取下一条已完成应答。
    pub(super) fn try_recv(&self) -> Result<PlatformOpsResp, mpsc::TryRecvError> {
        self.resp_rx.try_recv()
    }
}

fn fetch_bounded_app_icons(
    hooks: &dyn WindowPlatformHooks,
    app_ids: Vec<String>,
) -> Vec<RemoteAppIcon> {
    let mut deduped = Vec::with_capacity(app_ids.len().min(MAX_APP_ICONS_PER_REQUEST));
    let mut seen = HashSet::new();
    for id in app_ids {
        if deduped.len() >= MAX_APP_ICONS_PER_REQUEST {
            break;
        }
        if !id.is_empty() && seen.insert(id.clone()) {
            deduped.push(id);
        }
    }
    if deduped.is_empty() {
        return Vec::new();
    }
    let raw_icons = hooks.get_app_icons(&deduped).unwrap_or_default();
    let mut bounded = Vec::with_capacity(raw_icons.len().min(MAX_APP_ICONS_PER_REQUEST));
    let mut approx_bytes: usize = 64;
    for icon in raw_icons.into_iter().take(MAX_APP_ICONS_PER_REQUEST) {
        let item_bytes =
            icon.app_id.len() + icon.icon_hash.len() + icon.mime.len() + icon.png_base64.len() + 96;
        if approx_bytes.saturating_add(item_bytes) > MAX_APP_ICONS_RESPONSE_BYTES {
            continue;
        }
        approx_bytes = approx_bytes.saturating_add(item_bytes);
        bounded.push(icon);
    }
    bounded
}
