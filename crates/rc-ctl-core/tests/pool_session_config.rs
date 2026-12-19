use std::net::SocketAddr;

use rc_client_core::relay_transport::SessionMtlsBundle;
use rc_ctl_core::hooks::ResolvedConnectTarget;
use rc_ctl_core::pool::build_ui_session_config;

fn dummy_target() -> ResolvedConnectTarget {
    ResolvedConnectTarget {
        connect_addr: SocketAddr::from(([127, 0, 0, 1], 9901)),
        relay_grant: None,
        mtls_config: SessionMtlsBundle {
            ca_cert_pem: String::new(),
            cert_pem: String::new(),
            key_pem: String::new(),
            local_user_id: String::new(),
            expected_peer_user_id: None,
            expected_peer_device_id: None,
        },
        owner_grant: None,
        owner_signer: None,
        lan_direct_addrs: Vec::new(),
        self_device_id: Some("100000001".to_string()),
        self_device_name: Some("agent".to_string()),
        udp_port_lease_id: None,
    }
}

#[test]
fn no_hw_uses_real_software_decoder_instead_of_fake_decoder() {
    // `--no-hw` 传入 prefer_hardware_decode = false：必须保持 prefer_hardware = true 避免退回 FakeDecoder
    let cfg_sw =
        build_ui_session_config(dummy_target(), None, true, false, "200000002".to_string());
    assert!(
        cfg_sw.prefer_hardware,
        "prefer_hardware must stay true so session_bridge enters real platform decoder stack"
    );
    assert!(
        !cfg_sw.prefer_hardware_decode,
        "prefer_hardware_decode must be false when --no-hw is set"
    );
    assert!(!cfg_sw.watch_only);
    assert!(cfg_sw.clipboard_enabled);

    // 默认硬件解码路径：两者均为 true
    let cfg_hw = build_ui_session_config(
        dummy_target(),
        Some("pw".to_string()),
        false,
        true,
        "200000002".to_string(),
    );
    assert!(cfg_hw.prefer_hardware);
    assert!(cfg_hw.prefer_hardware_decode);
    assert!(cfg_hw.watch_only);
    assert!(!cfg_hw.clipboard_enabled);
}
