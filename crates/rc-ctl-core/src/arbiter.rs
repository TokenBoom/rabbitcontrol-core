//! 控制权四态仲裁状态机（每会话独立）。
//!
//! 安全红线：
//! - `ObserveOnly` 全程不可升级为控制态（必须断开重连并重新授权）；
//! - Agent（CLI）**永远无法**解除 `HumanPaused` 或 `HumanTakeover`，只能由已认证的本地监看网页触发；
//! - 人工接管期间若浏览器页意外断开，状态强制安全落回 `HumanPaused`（而非直接交还 Agent 防止暴走）；
//! - 任何控制权切换均单调递增 `control_generation` 并要求调用方立即释放所有按住的键鼠。

use serde::{Deserialize, Serialize};

use crate::error::{CtlError, CtlErrorCode};

/// 单会话的权威控制权状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlState {
    /// 仅观看模式（不可升级）。
    ObserveOnly,
    /// 已授权 Agent 控制远端。
    AgentControl,
    /// 用户在本地监看页暂停了 Agent（硬锁，CLI 无法恢复）。
    HumanPaused,
    /// 用户正在本地监看页人工接管键鼠。
    HumanTakeover,
}

/// 控制权变更结果：包含最新状态、最新控制代次以及是否需要立刻释放按住的键鼠。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlTransition {
    /// 切换后的状态。
    pub state: ControlState,
    /// 切换后的单调控制代次。
    pub control_generation: u64,
    /// 为 `true` 时调用方必须立即释放该会话所有 held keys/buttons。
    pub release_held_inputs: bool,
}

/// 每会话独立的控制权仲裁器。
#[derive(Debug, Clone)]
pub struct ControlArbiter {
    state: ControlState,
    control_generation: u64,
    authorized_for_control: bool,
}

impl ControlArbiter {
    /// 构造控制权仲裁器。
    ///
    /// - `allow_control == false` → 锁定为 [`ControlState::ObserveOnly`]；
    /// - `allow_control == true` → 初始进入 [`ControlState::AgentControl`]。
    #[must_use]
    pub fn new(allow_control: bool) -> Self {
        Self {
            state: if allow_control {
                ControlState::AgentControl
            } else {
                ControlState::ObserveOnly
            },
            control_generation: 1,
            authorized_for_control: allow_control,
        }
    }

    /// 返回当前控制权状态。
    #[must_use]
    pub const fn state(&self) -> ControlState {
        self.state
    }

    /// 返回当前单调控制代次（用于过滤旧批次人工/Agent 输入）。
    #[must_use]
    pub const fn control_generation(&self) -> u64 {
        self.control_generation
    }

    /// 本会话在建连授权时是否具备控制权限。
    #[must_use]
    pub const fn is_control_authorized(&self) -> bool {
        self.authorized_for_control
    }

    /// 校验 Agent 是否允许执行写操作（键鼠、剪贴板、新建文件传输等）。
    pub fn check_agent_write(&self) -> Result<u64, CtlError> {
        match self.state {
            ControlState::AgentControl => Ok(self.control_generation),
            ControlState::ObserveOnly => Err(CtlError::new(
                CtlErrorCode::ControlDenied,
                "当前会话为仅观看模式，禁止发送输入或修改操作",
            )),
            ControlState::HumanPaused => Err(CtlError::new(
                CtlErrorCode::HumanPaused,
                "用户已在监看面板暂停 Agent 控制，请等待用户点击恢复",
            )),
            ControlState::HumanTakeover => Err(CtlError::new(
                CtlErrorCode::HumanTakeover,
                "用户正在监看面板人工接管键鼠，请等待用户交还控制权",
            )),
        }
    }

    /// 校验本地监看页是否允许投递人工键鼠输入（同时核对控制代次防旧批次串入）。
    pub fn check_human_write(&self, expected_generation: Option<u64>) -> Result<u64, CtlError> {
        if self.state != ControlState::HumanTakeover {
            return Err(CtlError::new(
                CtlErrorCode::ControlDenied,
                "当前未处于人工接管状态",
            ));
        }
        if let Some(gen) = expected_generation {
            if gen != self.control_generation {
                return Err(CtlError::new(
                    CtlErrorCode::ControlDenied,
                    "人工输入控制代次已过期",
                ));
            }
        }
        Ok(self.control_generation)
    }

    /// Agent 主动放弃控制权（仅允许 `AgentControl -> HumanPaused`；CLI 绝无恢复入口）。
    pub fn agent_yield_control(&mut self) -> ControlTransition {
        if self.state == ControlState::AgentControl {
            self.state = ControlState::HumanPaused;
            self.control_generation = self.control_generation.saturating_add(1);
            ControlTransition {
                state: self.state,
                control_generation: self.control_generation,
                release_held_inputs: true,
            }
        } else {
            ControlTransition {
                state: self.state,
                control_generation: self.control_generation,
                release_held_inputs: false,
            }
        }
    }

    /// 本地已认证监看页：暂停 Agent（`AgentControl | HumanTakeover -> HumanPaused`）。
    pub fn viewer_pause(&mut self) -> Result<ControlTransition, CtlError> {
        if !self.authorized_for_control {
            return Err(CtlError::new(
                CtlErrorCode::ControlDenied,
                "仅观看会话无控制权可暂停",
            ));
        }
        let changed = self.state != ControlState::HumanPaused;
        if changed {
            self.state = ControlState::HumanPaused;
            self.control_generation = self.control_generation.saturating_add(1);
        }
        Ok(ControlTransition {
            state: self.state,
            control_generation: self.control_generation,
            release_held_inputs: changed,
        })
    }

    /// 本地已认证监看页：恢复 Agent 控制（`HumanPaused -> AgentControl`）。
    pub fn viewer_resume(&mut self) -> Result<ControlTransition, CtlError> {
        if !self.authorized_for_control {
            return Err(CtlError::new(
                CtlErrorCode::ControlDenied,
                "仅观看会话不可升级为控制会话",
            ));
        }
        let changed = self.state != ControlState::AgentControl;
        if changed {
            self.state = ControlState::AgentControl;
            self.control_generation = self.control_generation.saturating_add(1);
        }
        Ok(ControlTransition {
            state: self.state,
            control_generation: self.control_generation,
            release_held_inputs: changed,
        })
    }

    /// 本地已认证监看页：进入人工接管（`AgentControl | HumanPaused -> HumanTakeover`）。
    pub fn viewer_takeover(&mut self) -> Result<ControlTransition, CtlError> {
        if !self.authorized_for_control {
            return Err(CtlError::new(
                CtlErrorCode::ControlDenied,
                "仅观看会话不支持人工接管",
            ));
        }
        let changed = self.state != ControlState::HumanTakeover;
        if changed {
            self.state = ControlState::HumanTakeover;
            self.control_generation = self.control_generation.saturating_add(1);
        }
        Ok(ControlTransition {
            state: self.state,
            control_generation: self.control_generation,
            release_held_inputs: changed,
        })
    }

    /// 本地已认证监看页：交还 Agent 控制（`HumanTakeover -> AgentControl`）。
    pub fn viewer_release_takeover(&mut self) -> Result<ControlTransition, CtlError> {
        if self.state != ControlState::HumanTakeover {
            return Ok(ControlTransition {
                state: self.state,
                control_generation: self.control_generation,
                release_held_inputs: false,
            });
        }
        self.state = ControlState::AgentControl;
        self.control_generation = self.control_generation.saturating_add(1);
        Ok(ControlTransition {
            state: self.state,
            control_generation: self.control_generation,
            release_held_inputs: true,
        })
    }

    /// 人工接管期间浏览器连接意外关闭：强制安全落回 `HumanPaused`（绝不自动放行 Agent）。
    pub fn on_takeover_viewer_disconnected(&mut self) -> ControlTransition {
        if self.state == ControlState::HumanTakeover {
            self.state = ControlState::HumanPaused;
            self.control_generation = self.control_generation.saturating_add(1);
            ControlTransition {
                state: self.state,
                control_generation: self.control_generation,
                release_held_inputs: true,
            }
        } else {
            ControlTransition {
                state: self.state,
                control_generation: self.control_generation,
                release_held_inputs: false,
            }
        }
    }

    /// 仅当当前仍处于 `expected_gen` 对应的人工接管世代时，才在断连时落回 `HumanPaused`（防多标签页旧连接误踢新接管）。
    pub fn on_takeover_viewer_disconnected_if_gen(
        &mut self,
        expected_gen: u64,
    ) -> ControlTransition {
        if expected_gen != 0
            && self.state == ControlState::HumanTakeover
            && self.control_generation == expected_gen
        {
            self.on_takeover_viewer_disconnected()
        } else {
            ControlTransition {
                state: self.state,
                control_generation: self.control_generation,
                release_held_inputs: false,
            }
        }
    }
}
