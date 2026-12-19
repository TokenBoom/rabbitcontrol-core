//! `HostDisplayCtrlOutbox::set_clipboard_pull_resp` 单槽最新覆盖与因果 RPC 零挤占单测。

use crate::host_bridge::outbox::HostDisplayCtrlOutbox;

#[test]
fn clipboard_pull_resp_uses_isolated_single_slot_and_never_evicts_causal_responses() {
    let mut outbox = HostDisplayCtrlOutbox::new();
    outbox.push_response(b"causal-rpc-1".to_vec());
    outbox.push_response(b"causal-rpc-2".to_vec());

    // Repeated clipboard pull responses overwrite only the single sticky slot.
    for idx in 0..100u32 {
        outbox.set_clipboard_pull_resp(format!("clip-resp-{idx}").into_bytes());
    }

    let mut sent: Vec<String> = Vec::new();
    outbox.flush(
        16,
        |frame| -> Result<(), ()> {
            sent.push(String::from_utf8_lossy(frame).to_string());
            Ok(())
        },
        |_| false,
    );

    assert_eq!(sent, vec!["causal-rpc-1", "causal-rpc-2", "clip-resp-99"]);
    assert!(outbox.is_empty());
}
