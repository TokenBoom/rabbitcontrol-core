use crate::nat::{NatFiltering, NatType};
use crate::signal_client::ConnectGrant;

use super::super::diagnostics::{
    sanitize_diag_text, stage_name_for_transport_label, NetworkDiagTracker, MAX_DIAG_TEXT_CHARS,
    MAX_DIRECT_FAIL_REASONS, MAX_NETWORK_DIAG_STAGES,
};
use super::super::types::{NetworkDiagnostics, NetworkStageTiming, SessionUpdate};

fn sample_grant() -> ConnectGrant {
    ConnectGrant {
        session_id: "sess-diag-01".to_string(),
        relay_addr: "127.0.0.1:21117".to_string(),
        relay_token: "rtok-live-secret-99887766".to_string(),
        target_id: "123456789".to_string(),
        self_nat_type: NatType::ApdmSeq,
        self_nat_port_delta: Some(2),
        self_nat_filtering: NatFiltering::PortIndependent,
        peer_nat_type: NatType::ConeVerified,
        peer_nat_port_delta: Some(0),
        peer_nat_filtering: NatFiltering::AddressPortDependent,
        punch_secret: Some("0123456789abcdef0123456789abcdef".to_string()),
        ..ConnectGrant::default()
    }
}

#[test]
fn tracker_from_grant_populates_nat_profile_and_signal_stage() {
    let grant = sample_grant();
    let tracker = NetworkDiagTracker::from_grant(&grant, 37);
    let snap = tracker.snapshot();

    assert_eq!(snap.self_nat_type, "apdm_seq");
    assert_eq!(snap.self_nat_port_delta, Some(2));
    assert_eq!(snap.self_nat_filtering.as_deref(), Some("port_independent"));
    assert_eq!(snap.peer_nat_type, "cone_verified");
    assert_eq!(snap.peer_nat_port_delta, Some(0));
    assert_eq!(
        snap.peer_nat_filtering.as_deref(),
        Some("address_port_dependent")
    );
    assert_eq!(snap.active_transport, None);
    assert_eq!(snap.stages.len(), 1);
    assert_eq!(
        snap.stages[0],
        NetworkStageTiming {
            stage: "signal".to_string(),
            outcome: "ok".to_string(),
            elapsed_ms: 37,
            detail: None,
        }
    );
    assert!(snap.direct_fail_reasons.is_empty());
}

#[test]
fn tracker_omits_unknown_nat_filtering_and_refreshes_self_nat() {
    let grant = ConnectGrant {
        self_nat_type: NatType::Unknown,
        self_nat_filtering: NatFiltering::Unknown,
        peer_nat_type: NatType::ConeUnverified,
        peer_nat_filtering: NatFiltering::Unknown,
        ..ConnectGrant::default()
    };
    let mut tracker = NetworkDiagTracker::from_grant(&grant, 5);
    let init = tracker.snapshot();
    assert_eq!(init.self_nat_type, "unknown");
    assert_eq!(init.self_nat_filtering, None);
    assert_eq!(init.peer_nat_type, "cone_unverified");
    assert_eq!(init.peer_nat_filtering, None);

    tracker.update_self_nat(NatType::AdmSeq, Some(4), NatFiltering::EndpointIndependent);
    tracker.set_active_transport("UDP P2P");
    let updated = tracker.snapshot();
    assert_eq!(updated.self_nat_type, "adm_seq");
    assert_eq!(updated.self_nat_port_delta, Some(4));
    assert_eq!(
        updated.self_nat_filtering.as_deref(),
        Some("endpoint_independent")
    );
    assert_eq!(updated.active_transport.as_deref(), Some("UDP P2P"));
}

#[test]
fn tracker_caps_stages_at_8_with_fifo_eviction() {
    let mut tracker = NetworkDiagTracker::from_grant(&sample_grant(), 10);
    for idx in 1..=12 {
        tracker.record_stage(format!("stage_{idx}"), "ok", idx * 10, None);
    }
    let snap = tracker.snapshot();
    assert_eq!(snap.stages.len(), MAX_NETWORK_DIAG_STAGES);
    let names: Vec<&str> = snap.stages.iter().map(|s| s.stage.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "stage_5", "stage_6", "stage_7", "stage_8", "stage_9", "stage_10", "stage_11",
            "stage_12",
        ]
    );
}

#[test]
fn tracker_deduplicates_and_caps_fail_reasons_at_6() {
    let mut tracker = NetworkDiagTracker::from_grant(&sample_grant(), 10);
    tracker.push_fail_reason("   ");
    tracker.push_fail_reason("LAN 超时");
    tracker.push_fail_reason("LAN 超时");
    tracker.extend_fail_reasons([
        "UDP P2P 超时",
        "TCP P2P 超时",
        "原因 4",
        "原因 5",
        "原因 6",
        "原因 7",
        "原因 8",
    ]);
    // 再次推入已存在的失败原因不应触发淘汰。
    tracker.push_fail_reason("原因 6");

    let snap = tracker.snapshot();
    assert_eq!(snap.direct_fail_reasons.len(), MAX_DIRECT_FAIL_REASONS);
    assert_eq!(
        snap.direct_fail_reasons,
        vec![
            "TCP P2P 超时",
            "原因 4",
            "原因 5",
            "原因 6",
            "原因 7",
            "原因 8",
        ]
    );
}

#[test]
fn tracker_truncates_overlong_reasons_and_details_at_char_boundary() {
    let mut tracker = NetworkDiagTracker::from_grant(&sample_grant(), 10);
    let long_reason = "测".repeat(320);
    tracker.push_fail_reason(&long_reason);
    tracker.record_stage("udp_p2p", "failed", 350, Some("z".repeat(400)));

    let snap = tracker.snapshot();
    assert_eq!(snap.direct_fail_reasons.len(), 1);
    assert_eq!(
        snap.direct_fail_reasons[0].chars().count(),
        MAX_DIAG_TEXT_CHARS
    );
    assert!(snap.direct_fail_reasons[0].ends_with('…'));

    let detail = snap
        .stages
        .last()
        .and_then(|s| s.detail.as_deref())
        .expect("stage detail present");
    assert_eq!(detail.chars().count(), MAX_DIAG_TEXT_CHARS);
    assert!(detail.ends_with('…'));
}

#[test]
fn tracker_redacts_secrets_tokens_passwords_and_long_hex_without_breaking_ips() {
    let grant = sample_grant();
    let mut tracker = NetworkDiagTracker::from_grant(&grant, 12);
    let hex32 = "deadbeef0123456789abcdef01234567";
    let hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1MSJ9.c2lnbmF0dXJlMTIzNDU2";

    tracker.push_fail_reason(format!(
        "relay dial failed: relay_token={} punch_secret={} password=\"P@ss\\中文!\" raw_hex={hex32}",
        grant.relay_token,
        grant.punch_secret.as_deref().unwrap()
    ));
    tracker.push_fail_reason(format!(
        "auth err Authorization: Bearer {jwt} and hash {hex64}"
    ));
    tracker.push_fail_reason(format!(
        "plain leak {} and [2001:db8::1]:54321 -> 192.168.1.10:9901",
        grant.relay_token
    ));
    tracker.record_stage(
        "relay",
        "failed",
        120,
        Some(format!("token={hex32} secret:mySuperSecretVal")),
    );

    let snap = tracker.snapshot();
    let all_text = serde_json::to_string(&snap).expect("serialize diag");
    for forbidden in [
        grant.relay_token.as_str(),
        grant.punch_secret.as_deref().unwrap(),
        hex32,
        hex64,
        jwt,
        "P@ss",
        "mySuperSecretVal",
    ] {
        assert!(
            !all_text.contains(forbidden),
            "diagnostics leaked sensitive value `{forbidden}` in: {all_text}"
        );
    }
    // 正常 IPv4 / IPv6 地址必须保持可读、不被误脱敏。
    assert!(
        snap.direct_fail_reasons[2].contains("[2001:db8::1]:54321"),
        "IPv6 address should not be redacted: {}",
        snap.direct_fail_reasons[2]
    );
    assert!(
        snap.direct_fail_reasons[2].contains("192.168.1.10:9901"),
        "IPv4 address should not be redacted: {}",
        snap.direct_fail_reasons[2]
    );

    // JSON 形态键值脱敏检查。
    let json_err = sanitize_diag_text(r#"{"relay_token":"tok_abc_12345","code":"bad"}"#, &[]);
    assert!(!json_err.contains("tok_abc_12345"));
    assert!(json_err.contains("[redacted]"));
}

#[test]
fn sanitize_redacts_proxy_auth_schemes_rust_some_wrappers_and_avoids_double_brackets() {
    let known = vec!["rtok-live-secret-99887766".to_string()];

    // 1) 已知秘钥替换后进入 KV 扫描，绝不产生 `[redacted]]` 双右括号。
    let known_kv = sanitize_diag_text(
        "dial err relay_token=rtok-live-secret-99887766 failed",
        &known,
    );
    assert_eq!(known_kv, "dial err relay_token=[redacted] failed");
    assert!(!known_kv.contains("]]"));

    // 2) Authorization / Proxy-Authorization 的 Basic / Bearer / Digest / Token scheme 载荷必须全部脱敏。
    let proxy_basic = sanitize_diag_text(
        "http connect failed: Proxy-Authorization: Basic dXNlcjpwYXNz; retry",
        &[],
    );
    assert!(
        !proxy_basic.contains("dXNlcjpwYXNz"),
        "leaked basic auth: {proxy_basic}"
    );
    assert_eq!(
        proxy_basic,
        "http connect failed: Proxy-Authorization: Basic [redacted]; retry"
    );

    let auth_token = sanitize_diag_text("Authorization: Token my_api_secret_999 failed", &[]);
    assert!(!auth_token.contains("my_api_secret_999"));
    assert_eq!(auth_token, "Authorization: Token [redacted] failed");

    let auth_digest = sanitize_diag_text(
        r#"Proxy-Authorization: Digest username="alice", realm="corp", response="deadbeef1234"; err"#,
        &[],
    );
    assert!(!auth_digest.contains("alice"));
    assert!(!auth_digest.contains("deadbeef1234"));
    assert_eq!(auth_digest, "Proxy-Authorization: Digest [redacted]; err");

    // 3) Rust Debug `Some(...)` 包装（含内部引号与右括号、嵌套构造器）必须整段脱敏。
    let debug_some = sanitize_diag_text(
        r#"Cfg { password: Some("P@ss)w0rd!"), punch_secret: Some("sec_998877"), token: Some(RedactedSecret("topSecret")), ok: true }"#,
        &[],
    );
    for forbidden in ["P@ss", "w0rd!", "sec_998877", "topSecret"] {
        assert!(
            !debug_some.contains(forbidden),
            "leaked `{forbidden}` in: {debug_some}"
        );
    }
    assert_eq!(
        debug_some,
        "Cfg { password: [redacted], punch_secret: [redacted], token: [redacted], ok: true }"
    );

    // 4) `UDP LAN (mTLS)` 等传输标签必须准确映射为规范化阶段名。
    assert_eq!(stage_name_for_transport_label("UDP LAN"), "lan");
    assert_eq!(stage_name_for_transport_label("UDP LAN (mTLS)"), "lan");
    assert_eq!(stage_name_for_transport_label("UDP P2P"), "udp_p2p");
    assert_eq!(stage_name_for_transport_label("TCP P2P"), "tcp_p2p");
    assert_eq!(stage_name_for_transport_label("TCP Relay"), "relay");
}

#[test]
fn session_update_network_diagnostics_wire_json_format() {
    let minimal = SessionUpdate::NetworkDiagnostics(NetworkDiagnostics {
        self_nat_type: "cone_verified".to_string(),
        self_nat_port_delta: None,
        self_nat_filtering: None,
        peer_nat_type: "unknown".to_string(),
        peer_nat_port_delta: None,
        peer_nat_filtering: None,
        active_transport: None,
        stages: Vec::new(),
        direct_fail_reasons: Vec::new(),
    });
    let min_val = serde_json::to_value(&minimal).expect("serialize minimal NetworkDiagnostics");
    assert_eq!(min_val["kind"], "network_diagnostics");
    let min_data = min_val["data"].as_object().expect("data object");
    assert_eq!(
        min_data.get("self_nat_type").and_then(|v| v.as_str()),
        Some("cone_verified")
    );
    assert_eq!(
        min_data.get("peer_nat_type").and_then(|v| v.as_str()),
        Some("unknown")
    );
    for omitted in [
        "self_nat_port_delta",
        "self_nat_filtering",
        "peer_nat_port_delta",
        "peer_nat_filtering",
        "active_transport",
        "stages",
        "direct_fail_reasons",
    ] {
        assert!(
            !min_data.contains_key(omitted),
            "empty/None optional field `{omitted}` must be omitted from JSON: {min_val}"
        );
    }

    let full = SessionUpdate::NetworkDiagnostics(NetworkDiagnostics {
        self_nat_type: "apdm_seq".to_string(),
        self_nat_port_delta: Some(2),
        self_nat_filtering: Some("port_independent".to_string()),
        peer_nat_type: "apdm_random".to_string(),
        peer_nat_port_delta: None,
        peer_nat_filtering: Some("address_port_dependent".to_string()),
        active_transport: Some("TCP Relay".to_string()),
        stages: vec![NetworkStageTiming {
            stage: "relay".to_string(),
            outcome: "ok".to_string(),
            elapsed_ms: 88,
            detail: Some("fallback".to_string()),
        }],
        direct_fail_reasons: vec!["UDP P2P 超时".to_string()],
    });
    let full_val = serde_json::to_value(&full).expect("serialize full NetworkDiagnostics");
    assert_eq!(full_val["kind"], "network_diagnostics");
    assert_eq!(full_val["data"]["self_nat_type"], "apdm_seq");
    assert_eq!(full_val["data"]["self_nat_port_delta"], 2);
    assert_eq!(full_val["data"]["self_nat_filtering"], "port_independent");
    assert_eq!(full_val["data"]["peer_nat_type"], "apdm_random");
    assert_eq!(
        full_val["data"]["peer_nat_filtering"],
        "address_port_dependent"
    );
    assert_eq!(full_val["data"]["active_transport"], "TCP Relay");
    assert_eq!(full_val["data"]["stages"][0]["stage"], "relay");
    assert_eq!(full_val["data"]["stages"][0]["outcome"], "ok");
    assert_eq!(full_val["data"]["stages"][0]["elapsed_ms"], 88);
    assert_eq!(full_val["data"]["stages"][0]["detail"], "fallback");
    assert_eq!(full_val["data"]["direct_fail_reasons"][0], "UDP P2P 超时");
}
