//! 跨平台被控端远程重启 / 关机倒计时与确认协调状态机。
//!
//! 本模块全纯安全 Rust（`#![deny(unsafe_code)]` + `#![deny(missing_docs)]`），
//! 被 macOS（`rc-host-agent` / 独立 `rc-ui`）与 Windows（`rc-host-win` / 独立 `rc-ui`）共享复用：
//! - 单任务互斥：非空闲态拒绝并发电源请求（`power_busy`）；
//! - 确定性决策矩阵：按 `(is_locked_or_prelogin, confirm_remote_power_when_active, requested_delay_secs)`
//!   分流锁屏/登录前快路径与物理桌面活跃倒计时弹窗；
//! - 原子竞争保护：进入 `Committing` 后拒绝一切晚到取消；提交前强制复检最新 `allow_remote_power`；
//! - 有界去重环缓冲（容量 64）防止重放/陈旧 `request_id` 二次触发。

#![deny(unsafe_code)]
#![deny(missing_docs)]

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::platform::{PowerActionCapability, PowerActionKind};

/// 远程电源指令允许的最大延迟秒数（与服务端 `MAX_POWER_ACTION_DELAY_SECS` 对齐）。
pub const MAX_POWER_DELAY_SECS: u16 = 300;
/// 锁屏 / 登录前快路径及关闭本地确认时的最小优雅退场延迟（秒）。
pub const MIN_FAST_PATH_GRACE_SECS: u16 = 3;
/// 物理桌面活跃且开启本地确认时的最小倒计时保护窗口（秒）。
pub const MIN_ACTIVE_CONFIRM_SECS: u16 = 15;
/// 已终结 `request_id` 有界去重环缓冲容量。
const RECENT_FINISHED_CAP: usize = 64;

/// 被控端收到远端 `power_action` 时的当前策略与运行态快照。
#[derive(Debug, Clone)]
pub struct HostPowerPolicyContext {
    /// 本机偏好：是否允许远程重启 / 关机（`AppPrefs::allow_remote_power`）。
    pub allow_remote_power: bool,
    /// 本机偏好：活跃桌面未锁屏时是否弹出可取消本地倒计时（`AppPrefs::confirm_remote_power_when_active`）。
    pub confirm_remote_power_when_active: bool,
    /// 当前是否处于锁屏、`LoginWindow` 或 Windows `PreLogin` 等无人值守态。
    pub is_locked_or_prelogin: bool,
    /// 当前平台或后台服务的电源执行就绪能力。
    pub capability: PowerActionCapability,
}

/// 传入 [`HostPowerCoordinator::on_incoming_request`] 的远端电源请求描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingPowerRequest {
    /// 全局请求唯一 ID。
    pub request_id: String,
    /// 发起方 9 位设备码。
    pub requester_device_id: String,
    /// 发起方可读主机名。
    pub requester_hostname: String,
    /// 动作类型（重启或关机）。
    pub action: PowerActionKind,
    /// 控制端期望延迟秒数（将被按策略钳制）。
    pub delay_secs: u16,
    /// 是否强制关闭应用。
    pub force: bool,
}

/// 协调器输出给宿主的确定性指令（宿主负责发信令、弹/关原生窗、刷 `Bye` 与调 OS 电源 API）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoordinatorEffect {
    /// 立即向信令服务端回发 `power_action_ack`。
    SendAck {
        /// 请求 ID。
        request_id: String,
        /// 是否受理成功。
        ok: bool,
        /// 受理状态（`"scheduled"` / `"executing"` / `"rejected"`）。
        status: &'static str,
        /// 生效延迟秒数。
        effective_delay_secs: u16,
        /// 拒绝时的规范 wire 错误码（成功为 `None`）。
        code: Option<&'static str>,
        /// 面向用户的可读中文说明。
        message: String,
    },
    /// 向信令服务端回发终态 `power_action_status`。
    SendStatus {
        /// 请求 ID。
        request_id: String,
        /// 终态（`"executing"` / `"cancelled_by_host"` / `"cancelled_by_controller"` / `"failed"`）。
        status: &'static str,
        /// 可选规范 wire 错误码。
        code: Option<&'static str>,
        /// 面向用户的可读中文说明。
        message: String,
    },
    /// 在活跃桌面弹出原生倒计时确认窗。
    ShowConfirmDialog {
        /// 请求 ID。
        request_id: String,
        /// 发起方可读名称。
        requester_label: String,
        /// 动作类型。
        action: PowerActionKind,
        /// 倒计时总秒数。
        countdown_secs: u16,
    },
    /// 更新原生倒计时确认窗的剩余秒数。
    UpdateConfirmCountdown {
        /// 请求 ID。
        request_id: String,
        /// 剩余秒数。
        remaining_secs: u16,
    },
    /// 关闭原生倒计时确认窗（幂等）。
    DismissConfirmDialog {
        /// 请求 ID。
        request_id: String,
    },
    /// 提交执行：宿主必须先刷出上述状态帧与 `ByeReason`（重启=`SessionSwitching`，关机=`Normal`），再调用平台电源接口。
    CommitExecute {
        /// 请求 ID。
        request_id: String,
        /// 动作类型。
        action: PowerActionKind,
        /// 是否强制关闭应用。
        force: bool,
    },
}

/// 协调器当前活动状态（用于宿主查询 UI/托盘摘要）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPowerPhase {
    /// 空闲，无在途电源任务。
    Idle,
    /// 活跃桌面倒计时确认中（已弹出本地确认窗）。
    PendingConfirm {
        /// 请求 ID。
        request_id: String,
        /// 动作类型。
        action: PowerActionKind,
        /// 剩余秒数。
        remaining_secs: u16,
    },
    /// 静默优雅退场倒计时中（锁屏/登录前或关闭本地弹窗）。
    PendingGrace {
        /// 请求 ID。
        request_id: String,
        /// 动作类型。
        action: PowerActionKind,
        /// 剩余秒数。
        remaining_secs: u16,
    },
    /// 已提交执行（拒绝后续一切取消）。
    Committing {
        /// 请求 ID。
        request_id: String,
        /// 动作类型。
        action: PowerActionKind,
    },
}

struct ActivePowerTask {
    request_id: String,
    action: PowerActionKind,
    force: bool,
    show_dialog: bool,
    /// 首包 `ack` 是否已直接回报 `"executing"`（若为 `true`，提交时不再重复发 `power_action_status("executing")`）。
    ack_already_executing: bool,
    deadline: Instant,
    last_reported_rem_secs: u16,
    committing: bool,
}

/// 被控端远程电源控制协调器（纯状态机，无内部线程/锁/睡眠，支持确定性时钟驱动）。
#[derive(Default)]
pub struct HostPowerCoordinator {
    active: Option<ActivePowerTask>,
    recent_finished: VecDeque<String>,
}

impl HostPowerCoordinator {
    /// 构造处于空闲态的新协调器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 查询当前活动阶段快照。
    pub fn phase(&self, now: Instant) -> HostPowerPhase {
        let Some(ref task) = self.active else {
            return HostPowerPhase::Idle;
        };
        if task.committing {
            return HostPowerPhase::Committing {
                request_id: task.request_id.clone(),
                action: task.action,
            };
        }
        let rem = remaining_secs_ceil(task.deadline, now);
        if task.show_dialog {
            HostPowerPhase::PendingConfirm {
                request_id: task.request_id.clone(),
                action: task.action,
                remaining_secs: rem,
            }
        } else {
            HostPowerPhase::PendingGrace {
                request_id: task.request_id.clone(),
                action: task.action,
                remaining_secs: rem,
            }
        }
    }

    /// 距离下一次需要驱动 `tick` 的建议等待时长（用于事件驱动宿主睡眠上限）。
    pub fn next_wake_delay(&self, now: Instant) -> Option<Duration> {
        let task = self.active.as_ref()?;
        if task.committing {
            return None;
        }
        let rem = task.deadline.saturating_duration_since(now);
        Some(rem.min(Duration::from_millis(500)))
    }

    /// 处理入站远端 `power_action` 请求，返回宿主需立即执行的副作用列表。
    pub fn on_incoming_request(
        &mut self,
        req: IncomingPowerRequest,
        policy: &HostPowerPolicyContext,
        now: Instant,
    ) -> Vec<CoordinatorEffect> {
        let req_id = req.request_id.trim().to_string();
        if req_id.is_empty() {
            return Vec::new();
        }
        // 幂等去重：同 request_id 正在进行或近期已终结则静默忽略。
        if self.active.as_ref().is_some_and(|a| a.request_id == req_id)
            || self.recent_finished.iter().any(|id| id == &req_id)
        {
            return Vec::new();
        }

        // 1. 策略与能力门禁检查。
        if !policy.allow_remote_power {
            return vec![CoordinatorEffect::SendAck {
                request_id: req_id,
                ok: false,
                status: "rejected",
                effective_delay_secs: 0,
                code: Some("power_disabled"),
                message: "目标设备已关闭允许远程重启与关机".to_string(),
            }];
        }
        match &policy.capability {
            PowerActionCapability::Supported => {}
            PowerActionCapability::RequiresService { detail } => {
                return vec![CoordinatorEffect::SendAck {
                    request_id: req_id,
                    ok: false,
                    status: "rejected",
                    effective_delay_secs: 0,
                    code: Some("power_permission_denied"),
                    message: detail.clone(),
                }];
            }
            PowerActionCapability::Unsupported => {
                return vec![CoordinatorEffect::SendAck {
                    request_id: req_id,
                    ok: false,
                    status: "rejected",
                    effective_delay_secs: 0,
                    code: Some("power_unsupported"),
                    message: "当前平台暂不支持远程重启或关机".to_string(),
                }];
            }
        }

        // 2. 单任务互斥：已有其他进行中的倒计时或执行任务 -> 拒返回 power_busy。
        if self.active.is_some() {
            return vec![CoordinatorEffect::SendAck {
                request_id: req_id,
                ok: false,
                status: "rejected",
                effective_delay_secs: 0,
                code: Some("power_busy"),
                message: "当前已有正在进行的重启或关机任务".to_string(),
            }];
        }

        // 3. 确定性分流决策矩阵：
        //    - 活跃未锁屏桌面 && confirm_remote_power_when_active: 弹窗，延迟夹紧 15..=300s，ack="scheduled"
        //    - 锁屏/登录前 或 confirm_remote_power_when_active == false: 不弹窗，延迟夹紧 3..=300s，<=3s -> ack="executing"，>3s -> ack="scheduled"
        let show_dialog = !policy.is_locked_or_prelogin && policy.confirm_remote_power_when_active;
        let effective_delay_secs = if show_dialog {
            req.delay_secs
                .clamp(MIN_ACTIVE_CONFIRM_SECS, MAX_POWER_DELAY_SECS)
        } else {
            req.delay_secs
                .clamp(MIN_FAST_PATH_GRACE_SECS, MAX_POWER_DELAY_SECS)
        };
        let ack_status = if !show_dialog && effective_delay_secs <= MIN_FAST_PATH_GRACE_SECS {
            "executing"
        } else {
            "scheduled"
        };
        let ack_already_executing = ack_status == "executing";

        let action_zh = action_label_zh(req.action);
        let ack_msg = if ack_already_executing {
            format!("目标设备即将执行{action_zh}（约 {effective_delay_secs} 秒后）")
        } else {
            format!("将在 {effective_delay_secs} 秒后执行{action_zh}")
        };

        let requester_label = if req.requester_hostname.trim().is_empty() {
            req.requester_device_id.clone()
        } else {
            req.requester_hostname.trim().to_string()
        };

        self.active = Some(ActivePowerTask {
            request_id: req_id.clone(),
            action: req.action,
            force: req.force,
            show_dialog,
            ack_already_executing,
            deadline: now + Duration::from_secs(u64::from(effective_delay_secs)),
            last_reported_rem_secs: effective_delay_secs,
            committing: false,
        });

        let mut effects = vec![CoordinatorEffect::SendAck {
            request_id: req_id.clone(),
            ok: true,
            status: ack_status,
            effective_delay_secs,
            code: None,
            message: ack_msg,
        }];
        if show_dialog {
            effects.push(CoordinatorEffect::ShowConfirmDialog {
                request_id: req_id,
                requester_label,
                action: req.action,
                countdown_secs: effective_delay_secs,
            });
        }
        effects
    }

    /// 驱动倒计时步进：更新确认窗秒数，到点时二次复检 `allow_remote_power` 并提交执行。
    pub fn tick(&mut self, now: Instant, allow_remote_power_now: bool) -> Vec<CoordinatorEffect> {
        let Some(ref mut task) = self.active else {
            return Vec::new();
        };
        if task.committing {
            return Vec::new();
        }
        if now >= task.deadline {
            return self.commit_active(allow_remote_power_now);
        }
        if task.show_dialog {
            let rem = remaining_secs_ceil(task.deadline, now);
            if rem != task.last_reported_rem_secs {
                task.last_reported_rem_secs = rem;
                return vec![CoordinatorEffect::UpdateConfirmCountdown {
                    request_id: task.request_id.clone(),
                    remaining_secs: rem,
                }];
            }
        }
        Vec::new()
    }

    /// 响应远端控制端发来的 `power_action_cancel`；若已进入 `Committing` 或已对外承诺 `ack="executing"` 则拒绝取消（零误报）。
    pub fn cancel_by_controller(&mut self, request_id: &str) -> Vec<CoordinatorEffect> {
        self.cancel_inner(request_id, true)
    }

    /// 响应本机用户在原生确认窗点击「取消」；若已进入 `Committing` 或已对外承诺 `ack="executing"` 则拒绝取消。
    pub fn cancel_by_host(&mut self, request_id: &str) -> Vec<CoordinatorEffect> {
        self.cancel_inner(request_id, false)
    }

    /// 响应本机用户在原生确认窗点击「立即执行」：立刻二次复检开关并提交执行。
    pub fn confirm_now_by_host(
        &mut self,
        request_id: &str,
        allow_remote_power_now: bool,
    ) -> Vec<CoordinatorEffect> {
        let matches = self
            .active
            .as_ref()
            .is_some_and(|t| t.request_id == request_id.trim() && !t.committing);
        if !matches {
            return Vec::new();
        }
        self.commit_active(allow_remote_power_now)
    }

    /// 宿主在 `execute_power_action` 返回失败时调用：回收任务并在非 `ack_already_executing` 路径向控制端上报 `failed`。
    ///
    /// 注意：若首包 `ack` 已为 `"executing"`（快路径），服务端已移除 pending 路由，本方法返回空副作用列表，
    /// 宿主仍应在本机日志记录该失败原因。
    pub fn mark_execution_failed(&mut self, request_id: &str, err: &str) -> Vec<CoordinatorEffect> {
        let matched = self
            .active
            .as_ref()
            .is_some_and(|t| t.request_id == request_id.trim() && t.committing);
        if !matched {
            return Vec::new();
        }
        let task = self.active.take().unwrap();
        let req_id = task.request_id;
        self.record_finished(req_id.clone());
        if task.ack_already_executing {
            // 首包 ack 已为 executing，服务端已移除 pending 路由；仍允许返回供日志记录。
            return Vec::new();
        }
        vec![CoordinatorEffect::SendStatus {
            request_id: req_id,
            status: "failed",
            code: Some("power_failed"),
            message: format!("执行系统电源操作失败：{err}"),
        }]
    }

    /// 宿主在 `execute_power_action` 成功发起后调用，结束当前状态机槽位。
    pub fn mark_execution_dispatched(&mut self, request_id: &str) {
        if self
            .active
            .as_ref()
            .is_some_and(|t| t.request_id == request_id.trim() && t.committing)
        {
            if let Some(task) = self.active.take() {
                self.record_finished(task.request_id);
            }
        }
    }

    fn cancel_inner(&mut self, request_id: &str, by_controller: bool) -> Vec<CoordinatorEffect> {
        let trimmed = request_id.trim();
        let can_cancel = self
            .active
            .as_ref()
            .is_some_and(|t| t.request_id == trimmed && !t.committing && !t.ack_already_executing);
        if !can_cancel {
            return Vec::new();
        }
        let task = self.active.take().unwrap();
        let req_id = task.request_id;
        let action_zh = action_label_zh(task.action);
        self.record_finished(req_id.clone());

        let mut effects = Vec::new();
        if task.show_dialog {
            effects.push(CoordinatorEffect::DismissConfirmDialog {
                request_id: req_id.clone(),
            });
        }
        if !task.ack_already_executing {
            let (status, msg) = if by_controller {
                (
                    "cancelled_by_controller",
                    format!("控制端已取消本次远程{action_zh}"),
                )
            } else {
                (
                    "cancelled_by_host",
                    format!("目标设备本地用户已取消本次远程{action_zh}"),
                )
            };
            effects.push(CoordinatorEffect::SendStatus {
                request_id: req_id,
                status,
                code: Some("power_cancelled"),
                message: msg,
            });
        }
        effects
    }

    fn commit_active(&mut self, allow_remote_power_now: bool) -> Vec<CoordinatorEffect> {
        let Some(ref mut task) = self.active else {
            return Vec::new();
        };
        if task.committing {
            return Vec::new();
        }
        if !allow_remote_power_now {
            let aborted = self.active.take().unwrap();
            let req_id = aborted.request_id;
            self.record_finished(req_id.clone());
            let mut effects = Vec::new();
            if aborted.show_dialog {
                effects.push(CoordinatorEffect::DismissConfirmDialog {
                    request_id: req_id.clone(),
                });
            }
            if !aborted.ack_already_executing {
                effects.push(CoordinatorEffect::SendStatus {
                    request_id: req_id,
                    status: "failed",
                    code: Some("power_disabled"),
                    message: "倒计时期间远程重启/关机开关已关闭，操作已中止".to_string(),
                });
            }
            return effects;
        }

        task.committing = true;
        let req_id = task.request_id.clone();
        let action = task.action;
        let force = task.force;
        let show_dialog = task.show_dialog;
        let ack_already_executing = task.ack_already_executing;
        let action_zh = action_label_zh(action);

        let mut effects = Vec::new();
        if show_dialog {
            effects.push(CoordinatorEffect::DismissConfirmDialog {
                request_id: req_id.clone(),
            });
        }
        if !ack_already_executing {
            effects.push(CoordinatorEffect::SendStatus {
                request_id: req_id.clone(),
                status: "executing",
                code: None,
                message: format!("正在执行远程{action_zh}"),
            });
        }
        effects.push(CoordinatorEffect::CommitExecute {
            request_id: req_id,
            action,
            force,
        });
        effects
    }

    fn record_finished(&mut self, req_id: String) {
        if self.recent_finished.len() >= RECENT_FINISHED_CAP {
            self.recent_finished.pop_front();
        }
        self.recent_finished.push_back(req_id);
    }
}

fn remaining_secs_ceil(deadline: Instant, now: Instant) -> u16 {
    let rem = deadline.saturating_duration_since(now);
    let secs = rem.as_secs();
    let ceil = if rem.subsec_nanos() > 0 {
        secs.saturating_add(1)
    } else {
        secs
    };
    ceil.min(u64::from(MAX_POWER_DELAY_SECS)) as u16
}

fn action_label_zh(action: PowerActionKind) -> &'static str {
    match action {
        PowerActionKind::Reboot => "重启",
        PowerActionKind::Shutdown => "关机",
    }
}

#[cfg(test)]
#[path = "power_coordinator_tests.rs"]
mod tests;
