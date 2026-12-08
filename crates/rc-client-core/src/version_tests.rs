use super::*;

#[test]
fn core_build_info_aggregates_versions_and_serializes_camel_case() {
    let info = core_build_info();
    assert_eq!(info.core_version, core_version());
    assert!(!info.core_version.is_empty());
    assert!(!info.git_commit.is_empty());
    assert!(!info.build_timestamp.is_empty());
    assert_eq!(
        info.session_protocol_version,
        rc_session::proto::PROTOCOL_VERSION
    );
    assert_eq!(info.punch_version, crate::p2p::PUNCH_VERSION);
    assert_eq!(info.beacon_version, crate::lan_discovery::BEACON_VERSION);
    assert_eq!(info.abi_version, CORE_ABI_VERSION);
    assert_eq!(CORE_ABI_VERSION, 2);

    let value = serde_json::to_value(&info).expect("serialize CoreBuildInfo");
    let obj = value.as_object().expect("CoreBuildInfo JSON object");
    assert_eq!(
        obj.get("coreVersion").and_then(|v| v.as_str()),
        Some(info.core_version)
    );
    assert_eq!(
        obj.get("gitCommit").and_then(|v| v.as_str()),
        Some(info.git_commit)
    );
    assert_eq!(
        obj.get("buildTimestamp").and_then(|v| v.as_str()),
        Some(info.build_timestamp)
    );
    assert_eq!(
        obj.get("sessionProtocolVersion").and_then(|v| v.as_u64()),
        Some(u64::from(rc_session::proto::PROTOCOL_VERSION))
    );
    assert_eq!(
        obj.get("punchVersion").and_then(|v| v.as_u64()),
        Some(u64::from(crate::p2p::PUNCH_VERSION))
    );
    assert_eq!(
        obj.get("beaconVersion").and_then(|v| v.as_u64()),
        Some(u64::from(crate::lan_discovery::BEACON_VERSION))
    );
    assert_eq!(
        obj.get("abiVersion").and_then(|v| v.as_u64()),
        Some(u64::from(CORE_ABI_VERSION))
    );

    // 验证与静态字符串反序列化往返一致（Deserialize 派生效验）。
    let static_json: &'static str = Box::leak(
        serde_json::to_string(&info)
            .expect("serialize json")
            .into_boxed_str(),
    );
    let parsed: CoreBuildInfo =
        serde_json::from_str(static_json).expect("deserialize CoreBuildInfo");
    assert_eq!(parsed, info);
}

#[test]
fn default_core_version_matches_workspace_version_when_env_unset() {
    if std::env::var("RC_CORE_VERSION")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .is_none()
    {
        assert_eq!(core_version(), env!("CARGO_PKG_VERSION"));
        assert!(!core_version().trim().is_empty());
    }
}
