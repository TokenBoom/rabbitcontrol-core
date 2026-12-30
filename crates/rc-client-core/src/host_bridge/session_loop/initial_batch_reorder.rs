//! 延迟首建待定态（`is_initial_pipeline_pending() == true`）同批 `TOOL_CHANNEL_DISPLAY_CTRL`
//! 轻选项前置合并（R2.1）。
//!
//! 职责边界：
//! - 仅在首条桌面管线尚未构建前运行（稳态运行期零开销短路）；
//! - 仅解析 `"kind"` 与缺省 `false` 的 `"paused"` 字段，**绝不**调用 `decode_display_ctrl`、
//!   **绝不**在堆上复制 `TerminalUnlockRequest` / `DesktopUnlockRequest` /
//!   `VerifySystemPasswordRequest` 中的明文口令；
//! - 仅在 `TOOL_CHANNEL_DISPLAY_CTRL` 槽位集合内原位重排，非 `DISPLAY_CTRL` 通道帧绝对位置不变；
//! - 固定前置顺序：先 `SetMouseMode`（保留相对顺序），后 `SetMediaPaused { paused: true }`
//!   （仅当批内无 `SetMediaPaused { paused: false }` 时），杜绝 `pause_media()` 提前清空
//!   `pending_initial_pipeline` 导致紧随的 `SetMouseMode` 触发冗余重建；
//! - 若 `first_builder_pos` 本身即为 `ResumeBarrier`（例如同批 `[SetMediaPaused(false), SetMouseMode("remote")]`），
//!   仍将位于其后（且在下一道 `ResumeBarrier` 之前）的 `SetMouseMode` 前置至该首建之前，避免
//!   `resume_media()` 建流后再因 `SetMouseMode` 二次重建；但因批内已含 `ResumeBarrier`，不会前置任何 `PauseTrue`。

use std::borrow::Cow;

use rc_session::TOOL_CHANNEL_DISPLAY_CTRL;
use serde::Deserialize;

use crate::display_ctrl::MAX_DISPLAY_CTRL_BYTES;

#[derive(Deserialize)]
struct DisplayCtrlKindProbe<'a> {
    #[serde(borrow)]
    kind: Cow<'a, str>,
    #[serde(default)]
    paused: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InitialBatchMsgClass {
    /// 首建触发消息：在 `is_initial_pipeline_pending() == true` 时会同步创建桌面管线。
    Builder,
    /// `SetMediaPaused { paused: false }`（含省略 `"paused"` 字段的缺省恢复帧）：既是首建触发也是顺序栅栏。
    ResumeBarrier,
    /// `SetMouseMode`：待首建态下仅更新 `shows_cursor` 零建流，可安全前置。
    MouseMode,
    /// `SetMediaPaused { paused: true }`：批内无 `ResumeBarrier` 时可前置避免建流后立即拆毁。
    PauseTrue,
    /// 其他控制消息或非法载荷：保持原位不动。
    Other,
}

fn classify_display_ctrl_payload(payload: &[u8]) -> InitialBatchMsgClass {
    if payload.len() > MAX_DISPLAY_CTRL_BYTES {
        return InitialBatchMsgClass::Other;
    }
    let Ok(probe) = serde_json::from_slice::<DisplayCtrlKindProbe<'_>>(payload) else {
        return InitialBatchMsgClass::Other;
    };
    match probe.kind.as_ref() {
        "client_media_caps"
        | "set_stream"
        | "set_codec"
        | "codec_choice"
        | "switch_display"
        | "create_virtual_display" => InitialBatchMsgClass::Builder,
        "set_media_paused" => {
            if probe.paused {
                InitialBatchMsgClass::PauseTrue
            } else {
                InitialBatchMsgClass::ResumeBarrier
            }
        }
        "set_mouse_mode" => InitialBatchMsgClass::MouseMode,
        _ => InitialBatchMsgClass::Other,
    }
}

/// 在首建待定态下，将同批位于首个建流消息之后的 `SetMouseMode`（以及无恢复栅栏时的
/// `SetMediaPaused { paused: true }`）稳定前置至首个建流消息之前，避免建流后立即拆毁重建。
pub(in crate::host_bridge) fn reorder_initial_display_ctrl_batch(
    incoming_tools: &mut [(u8, Vec<u8>)],
) {
    let mut ctrl_slots: Vec<(usize, InitialBatchMsgClass)> = Vec::new();
    let mut has_resume_barrier = false;
    for (idx, (ch, payload)) in incoming_tools.iter().enumerate() {
        if *ch == TOOL_CHANNEL_DISPLAY_CTRL {
            let cls = classify_display_ctrl_payload(payload);
            if cls == InitialBatchMsgClass::ResumeBarrier {
                has_resume_barrier = true;
            }
            ctrl_slots.push((idx, cls));
        }
    }
    if ctrl_slots.len() <= 1 {
        return;
    }

    let Some(first_builder_pos) = ctrl_slots.iter().position(|(_, cls)| {
        matches!(
            cls,
            InitialBatchMsgClass::Builder | InitialBatchMsgClass::ResumeBarrier
        )
    }) else {
        return;
    };

    let mut hoist_mouse_pos: Vec<usize> = Vec::new();
    let mut hoist_pause_pos: Vec<usize> = Vec::new();
    for (pos, &(_, cls)) in ctrl_slots.iter().enumerate().skip(first_builder_pos + 1) {
        if cls == InitialBatchMsgClass::ResumeBarrier {
            break;
        }
        match cls {
            InitialBatchMsgClass::MouseMode => hoist_mouse_pos.push(pos),
            InitialBatchMsgClass::PauseTrue if !has_resume_barrier => hoist_pause_pos.push(pos),
            _ => {}
        }
    }
    if hoist_mouse_pos.is_empty() && hoist_pause_pos.is_empty() {
        return;
    }

    let mut hoisted = vec![false; ctrl_slots.len()];
    for &p in &hoist_mouse_pos {
        hoisted[p] = true;
    }
    for &p in &hoist_pause_pos {
        hoisted[p] = true;
    }

    // 构造 `TOOL_CHANNEL_DISPLAY_CTRL` 槽位的新顺序：
    // [原位于 first_builder_pos 之前] + [前置的 MouseMode] + [前置的 PauseTrue] + [原 first_builder_pos 起剩余未前置项]
    let mut new_order: Vec<usize> = Vec::with_capacity(ctrl_slots.len());
    for pos in 0..first_builder_pos {
        new_order.push(pos);
    }
    new_order.extend_from_slice(&hoist_mouse_pos);
    new_order.extend_from_slice(&hoist_pause_pos);
    for (pos, is_hoisted) in hoisted.iter().enumerate().skip(first_builder_pos) {
        if !*is_hoisted {
            new_order.push(pos);
        }
    }

    let mut extracted: Vec<Option<Vec<u8>>> = ctrl_slots
        .iter()
        .map(|&(idx, _)| Some(std::mem::take(&mut incoming_tools[idx].1)))
        .collect();
    for (&(dest_idx, _), &src_pos) in ctrl_slots.iter().zip(new_order.iter()) {
        incoming_tools[dest_idx].1 = extracted[src_pos]
            .take()
            .expect("initial batch reorder permutation must be bijective");
    }
}
