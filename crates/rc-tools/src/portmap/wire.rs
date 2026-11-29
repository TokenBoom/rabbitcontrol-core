use serde::{Deserialize, Serialize};

/// 单个端口映射线帧最大字节数（64 KiB）。
pub const MAX_PORTMAP_WIRE_FRAME_BYTES: usize = 64 * 1024;

/// 单条 `ConnData` 负载最大字节数（32 KiB）。
pub const PORTMAP_CHUNK_SIZE: usize = 32 * 1024;

const FRAME_KIND_CONTROL: u8 = 1;
const FRAME_KIND_DATA: u8 = 2;
const FRAME_PREFIX_LEN: usize = 5;

/// 单条端口映射规则的运行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PortMapStatus {
    /// 本地端口已绑定就绪。
    Ok,
    /// 本地端口绑定失败或发生错误。
    Fail,
    /// 规则已暂停/未激活。
    Pending,
}

/// 单条端口映射规则的完整 UI 状态快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortMapRuleSnapshot {
    /// 规则唯一 ID。
    pub id: u64,
    /// 规则名称。
    pub name: String,
    /// 本地监听端口（绑定 `127.0.0.1:<local_port>`）。
    pub local_port: u16,
    /// 被控端侧目标主机/IP（如 `127.0.0.1`）。
    pub target_addr: String,
    /// 被控端侧目标端口。
    pub target_port: u16,
    /// 规则是否启用。
    pub enabled: bool,
    /// 当前运行状态。
    pub status: PortMapStatus,
    /// 当前活跃的代理连接数。
    pub active_conns: u32,
    /// 累计发送字节数（本地 -> 远端）。
    pub bytes_tx: u64,
    /// 累计接收字节数（远端 -> 本地）。
    pub bytes_rx: u64,
    /// 最近错误信息（若有）。
    pub error: Option<String>,
}

/// 端口映射线协议消息。
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortMapWireMsg {
    /// 客户端通知主机建立到目标地址的代理 TCP 连接。
    ConnOpen {
        /// 连接唯一 ID。
        conn_id: u64,
        /// 所属规则 ID。
        rule_id: u64,
        /// 目标地址。
        target_addr: String,
        /// 目标端口。
        target_port: u16,
    },
    /// 主机通知目标 TCP 连接已建立就绪。
    ConnReady {
        /// 连接唯一 ID。
        conn_id: u64,
        /// 所属规则 ID。
        rule_id: u64,
    },
    /// 主机通知目标 TCP 连接建立失败。
    ConnError {
        /// 连接唯一 ID。
        conn_id: u64,
        /// 所属规则 ID。
        rule_id: u64,
        /// 错误详情。
        message: String,
    },
    /// 双向 TCP 负载数据块（`<= 32 KiB`）。
    ConnData {
        /// 连接唯一 ID。
        conn_id: u64,
        /// 原始 TCP 字节流切片。
        data: Vec<u8>,
    },
    /// 关闭代理 TCP 连接（硬中止/重置）。
    ConnClose {
        /// 连接唯一 ID。
        conn_id: u64,
    },
    /// 优雅半关闭写方向（发送方读到 TCP EOF，通知对端刷完缓冲后关闭写端）。
    ConnHalfClose {
        /// 连接唯一 ID。
        conn_id: u64,
    },
    /// 每连接隧道流控窗口回充信用（字节）。
    ConnWindow {
        /// 连接唯一 ID。
        conn_id: u64,
        /// 新增可用发送窗口字节数。
        delta_bytes: u32,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "k", rename_all = "snake_case")]
enum PortMapControlPayload {
    #[serde(rename = "conn_open")]
    Open {
        conn_id: u64,
        rule_id: u64,
        target_addr: String,
        target_port: u16,
    },
    #[serde(rename = "conn_ready")]
    Ready { conn_id: u64, rule_id: u64 },
    #[serde(rename = "conn_error")]
    Error {
        conn_id: u64,
        rule_id: u64,
        message: String,
    },
    #[serde(rename = "conn_close")]
    Close { conn_id: u64 },
    #[serde(rename = "conn_half_close")]
    HalfClose { conn_id: u64 },
    #[serde(rename = "conn_window")]
    Window { conn_id: u64, delta_bytes: u32 },
}

#[derive(Debug, Serialize, Deserialize)]
struct PortMapDataHeader {
    conn_id: u64,
}

impl PortMapWireMsg {
    /// 编码为严格受限（`<= 64 KiB`）的二进制线帧。
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        match self {
            PortMapWireMsg::ConnData { conn_id, data } => {
                if data.len() > PORTMAP_CHUNK_SIZE {
                    return Err(format!(
                        "portmap chunk too large ({} > {PORTMAP_CHUNK_SIZE})",
                        data.len()
                    ));
                }
                let header = serde_json::to_vec(&PortMapDataHeader { conn_id: *conn_id })
                    .map_err(|e| format!("serialize portmap data header failed: {e}"))?;
                let total = FRAME_PREFIX_LEN + header.len() + data.len();
                if total > MAX_PORTMAP_WIRE_FRAME_BYTES {
                    return Err(format!(
                        "portmap data frame exceeds {MAX_PORTMAP_WIRE_FRAME_BYTES} bytes"
                    ));
                }
                let mut out = Vec::with_capacity(total);
                out.push(FRAME_KIND_DATA);
                out.extend_from_slice(&(header.len() as u32).to_le_bytes());
                out.extend_from_slice(&header);
                out.extend_from_slice(data);
                Ok(out)
            }
            other => {
                let ctrl = match other {
                    PortMapWireMsg::ConnOpen {
                        conn_id,
                        rule_id,
                        target_addr,
                        target_port,
                    } => PortMapControlPayload::Open {
                        conn_id: *conn_id,
                        rule_id: *rule_id,
                        target_addr: target_addr.clone(),
                        target_port: *target_port,
                    },
                    PortMapWireMsg::ConnReady { conn_id, rule_id } => {
                        PortMapControlPayload::Ready {
                            conn_id: *conn_id,
                            rule_id: *rule_id,
                        }
                    }
                    PortMapWireMsg::ConnError {
                        conn_id,
                        rule_id,
                        message,
                    } => PortMapControlPayload::Error {
                        conn_id: *conn_id,
                        rule_id: *rule_id,
                        message: message.clone(),
                    },
                    PortMapWireMsg::ConnClose { conn_id } => {
                        PortMapControlPayload::Close { conn_id: *conn_id }
                    }
                    PortMapWireMsg::ConnHalfClose { conn_id } => {
                        PortMapControlPayload::HalfClose { conn_id: *conn_id }
                    }
                    PortMapWireMsg::ConnWindow {
                        conn_id,
                        delta_bytes,
                    } => PortMapControlPayload::Window {
                        conn_id: *conn_id,
                        delta_bytes: *delta_bytes,
                    },
                    PortMapWireMsg::ConnData { .. } => unreachable!(),
                };
                let header = serde_json::to_vec(&ctrl)
                    .map_err(|e| format!("serialize portmap control failed: {e}"))?;
                let total = FRAME_PREFIX_LEN + header.len();
                if total > MAX_PORTMAP_WIRE_FRAME_BYTES {
                    return Err(format!(
                        "portmap control frame exceeds {MAX_PORTMAP_WIRE_FRAME_BYTES} bytes"
                    ));
                }
                let mut out = Vec::with_capacity(total);
                out.push(FRAME_KIND_CONTROL);
                out.extend_from_slice(&(header.len() as u32).to_le_bytes());
                out.extend_from_slice(&header);
                Ok(out)
            }
        }
    }

    /// 严格校验并解码二进制线帧。
    pub fn decode(frame: &[u8]) -> Result<Self, String> {
        if frame.len() < FRAME_PREFIX_LEN {
            return Err("portmap wire frame too short".to_string());
        }
        if frame.len() > MAX_PORTMAP_WIRE_FRAME_BYTES {
            return Err(format!(
                "portmap wire frame exceeds {MAX_PORTMAP_WIRE_FRAME_BYTES} bytes"
            ));
        }

        let kind = frame[0];
        let hdr_len = u32::from_le_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
        let hdr_end = FRAME_PREFIX_LEN
            .checked_add(hdr_len)
            .ok_or_else(|| "portmap header length overflow".to_string())?;
        if hdr_end > frame.len() {
            return Err("portmap header length out of bounds".to_string());
        }

        let hdr_bytes = &frame[FRAME_PREFIX_LEN..hdr_end];
        let raw_bytes = &frame[hdr_end..];

        match kind {
            FRAME_KIND_CONTROL => {
                if !raw_bytes.is_empty() {
                    return Err(
                        "portmap control frame must not contain trailing payload".to_string()
                    );
                }
                let ctrl: PortMapControlPayload = serde_json::from_slice(hdr_bytes)
                    .map_err(|e| format!("invalid portmap control json: {e}"))?;
                Ok(match ctrl {
                    PortMapControlPayload::Open {
                        conn_id,
                        rule_id,
                        target_addr,
                        target_port,
                    } => PortMapWireMsg::ConnOpen {
                        conn_id,
                        rule_id,
                        target_addr,
                        target_port,
                    },
                    PortMapControlPayload::Ready { conn_id, rule_id } => {
                        PortMapWireMsg::ConnReady { conn_id, rule_id }
                    }
                    PortMapControlPayload::Error {
                        conn_id,
                        rule_id,
                        message,
                    } => PortMapWireMsg::ConnError {
                        conn_id,
                        rule_id,
                        message,
                    },
                    PortMapControlPayload::Close { conn_id } => {
                        PortMapWireMsg::ConnClose { conn_id }
                    }
                    PortMapControlPayload::HalfClose { conn_id } => {
                        PortMapWireMsg::ConnHalfClose { conn_id }
                    }
                    PortMapControlPayload::Window {
                        conn_id,
                        delta_bytes,
                    } => PortMapWireMsg::ConnWindow {
                        conn_id,
                        delta_bytes,
                    },
                })
            }
            FRAME_KIND_DATA => {
                if raw_bytes.len() > PORTMAP_CHUNK_SIZE {
                    return Err(format!(
                        "portmap data chunk exceeds {PORTMAP_CHUNK_SIZE} bytes"
                    ));
                }
                let hdr: PortMapDataHeader = serde_json::from_slice(hdr_bytes)
                    .map_err(|e| format!("invalid portmap data header: {e}"))?;
                Ok(PortMapWireMsg::ConnData {
                    conn_id: hdr.conn_id,
                    data: raw_bytes.to_vec(),
                })
            }
            _ => Err(format!("unknown portmap wire frame kind: {kind}")),
        }
    }
}
