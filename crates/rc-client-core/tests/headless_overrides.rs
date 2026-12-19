//! `clipboard_pull` 与 `SessionHeadlessOverrides` 编解码、快路径预筛与转义膨胀兜底回归测试。

use std::sync::Arc;

use rc_client_core::clipboard_pull::{
    decode_clipboard_pull, encode_clipboard_pull, encode_clipboard_pull_resp_or_fallback,
    is_clipboard_pull_req_payload, ClipboardPullMsg,
};
use rc_client_core::display_ctrl::{decode_display_ctrl, encode_display_ctrl, DisplayControlMsg};
use rc_client_core::session_bridge::SessionHeadlessOverrides;
use rc_session::proto::MAX_CLIPBOARD_TEXT_BYTES;

#[test]
fn clipboard_pull_roundtrip_and_old_host_ignore_compat() {
    let req = ClipboardPullMsg::ClipboardPullReq { req_id: 42 };
    let wire = encode_clipboard_pull(&req).expect("encode req");
    assert!(is_clipboard_pull_req_payload(&wire));
    assert!(decode_display_ctrl(&wire).is_none());
    assert_eq!(decode_clipboard_pull(&wire), Some(req));

    let resp = ClipboardPullMsg::ClipboardPullResp {
        req_id: 42,
        available: true,
        text: Some("hello 世界".to_string()),
    };
    let resp_wire = encode_clipboard_pull(&resp).expect("encode resp");
    assert!(!is_clipboard_pull_req_payload(&resp_wire));
    assert!(decode_display_ctrl(&resp_wire).is_none());
    assert_eq!(decode_clipboard_pull(&resp_wire), Some(resp));

    // Normal DisplayControlMsg must fail fast prefilter without allocating.
    let normal = encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: false })
        .expect("encode normal");
    assert!(!is_clipboard_pull_req_payload(&normal));
    assert!(decode_clipboard_pull(&normal).is_none());
}

#[test]
fn clipboard_pull_rejects_oversize_and_handles_json_escape_expansion_fallback() {
    let oversize = "a".repeat(MAX_CLIPBOARD_TEXT_BYTES + 1);
    let resp = ClipboardPullMsg::ClipboardPullResp {
        req_id: 7,
        available: true,
        text: Some(oversize),
    };
    assert!(encode_clipboard_pull(&resp).is_none());

    // 50_000 bytes of NUL control chars <= 65_535 raw bytes, but expands to 300_000 JSON bytes
    // (> MAX_DISPLAY_CTRL_BYTES = 262_144). Fallback must emit available=false instead of dropping!
    let escaped_heavy = "\u{0000}".repeat(50_000);
    assert!(escaped_heavy.len() <= MAX_CLIPBOARD_TEXT_BYTES);
    assert!(encode_clipboard_pull(&ClipboardPullMsg::ClipboardPullResp {
        req_id: 9,
        available: true,
        text: Some(escaped_heavy.clone()),
    })
    .is_none());

    let fallback_wire = encode_clipboard_pull_resp_or_fallback(9, true, Some(escaped_heavy))
        .expect("fallback wire must succeed");
    assert_eq!(
        decode_clipboard_pull(&fallback_wire),
        Some(ClipboardPullMsg::ClipboardPullResp {
            req_id: 9,
            available: false,
            text: None,
        })
    );
}

#[test]
fn headless_overrides_debug_redacts_closures() {
    let ov = SessionHeadlessOverrides {
        raw_video_tap: Some(Arc::new(|_| {})),
        renderer_factory: None,
        clipboard_factory: None,
        on_clipboard_pull_resp: None,
    };
    let dbg = format!("{ov:?}");
    assert!(dbg.contains("has_raw_video_tap: true"));
    assert!(dbg.contains("has_renderer_factory: false"));
}
