use super::default_allow_remote_control_for_os;

#[test]
fn default_allow_remote_control_for_os_blocks_mobile_and_allows_desktop() {
    assert!(!default_allow_remote_control_for_os("android"));
    assert!(!default_allow_remote_control_for_os("Android 14"));
    assert!(!default_allow_remote_control_for_os("iOS"));
    assert!(!default_allow_remote_control_for_os("ios-arm64"));
    assert!(default_allow_remote_control_for_os("macos"));
    assert!(default_allow_remote_control_for_os("windows"));
    assert!(default_allow_remote_control_for_os("linux"));
    assert!(default_allow_remote_control_for_os(""));
}

#[test]
fn sensitive_types_redact_secrets_in_debug_and_support_zeroize() {
    use std::time::Instant;
    use zeroize::Zeroize;

    use crate::app_prefs::AppPrefs;
    use crate::auth_client::{
        AuthTokenResponse, BindDeviceRequest, DeviceRegisterRequest, DeviceRegisterResponse,
        LoginRequest, RegisterRequest, StoredAuthSession,
    };
    use crate::cert_manager::{CertManager, OwnerGrantPayload};
    use crate::host_bridge::{HostUpdate, UiHostConfig};
    use crate::nat::NatType;
    use crate::p2p::P2pCandidates;
    use crate::proxy::{ProxyConfig, ProxyMode, ProxyProtocol, ResolvedProxy};
    use crate::relay_transport::{RelayMtlsConfig, SessionMtlsBundle};
    use crate::server_config::ServerConfig;
    use crate::session_bridge::UiSessionConfig;
    use crate::signal_client::{ConnectGrant, RelayIncoming, TcpPunchCoordIncoming};
    use crate::switchable_transport::SwitchControlMsg;
    use crate::tcp_p2p::TcpP2pCandidates;

    let canary = "SUPER_SECRET_CANARY_9f8e7d6c5b4a";

    let assert_redacted = |name: &str, rendered: String| {
        assert!(
            !rendered.contains(canary),
            "{name} Debug output leaked secret canary: {rendered}"
        );
        assert!(
            rendered.contains("[REDACTED]")
                || rendered.contains("<redacted>")
                || rendered.contains("has_password"),
            "{name} Debug output missing redaction marker: {rendered}"
        );
    };

    // 1. OwnerGrantPayload
    let mut owner_grant = OwnerGrantPayload {
        ticket_id: format!("tid-{canary}"),
        user_id: "u1".to_string(),
        caller_device_id: "111222333".to_string(),
        caller_pubkey_hex: "aa".repeat(32),
        target_device_id: "444555666".to_string(),
        session_id: "s1".to_string(),
        expires_at_unix_sec: 999999,
        signature_hex: format!("sig-{canary}"),
    };
    assert_redacted("OwnerGrantPayload", format!("{owner_grant:?}"));

    // 2. CertManager
    let tmp_dir = std::env::temp_dir().join(format!(
        "rc-debug-redact-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let cm = CertManager::load_or_init(tmp_dir.clone()).expect("init CertManager");
    let cm_dbg = format!("{cm:?}");
    assert!(
        cm_dbg.contains("[REDACTED]"),
        "CertManager Debug must redact ed25519_pk8: {cm_dbg}"
    );
    drop(cm);
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 3. RelayIncoming
    let mut relay_in = RelayIncoming {
        relay_token: format!("rtok-{canary}"),
        punch_secret: Some(format!("psec-{canary}")),
        owner_grant: Some(owner_grant.clone()),
        ..Default::default()
    };
    assert_redacted("RelayIncoming", format!("{relay_in:?}"));

    // 4. ConnectGrant
    let mut grant = ConnectGrant {
        relay_token: format!("gtok-{canary}"),
        punch_secret: Some(format!("gsec-{canary}")),
        owner_grant: Some(owner_grant.clone()),
        ..Default::default()
    };
    assert_redacted("ConnectGrant", format!("{grant:?}"));

    // 5. TcpPunchCoordIncoming
    let mut tcp_coord = TcpPunchCoordIncoming {
        session_id: "s1".to_string(),
        role: "client".to_string(),
        peer_id: "604928235".to_string(),
        peer_public_tcp_addrs: Vec::new(),
        peer_lan_tcp_addrs: Vec::new(),
        punch_secret: format!("tsec-{canary}"),
        start_after_ms: None,
        nonce: None,
        received_at: Instant::now(),
    };
    assert_redacted("TcpPunchCoordIncoming", format!("{tcp_coord:?}"));

    // 6. TcpP2pCandidates & 7. P2pCandidates
    let mut tcp_cand = TcpP2pCandidates {
        punch_secret: format!("tcand-{canary}"),
        ..Default::default()
    };
    assert_redacted("TcpP2pCandidates", format!("{tcp_cand:?}"));

    let mut udp_cand = P2pCandidates {
        punch_secret: Some(format!("ucand-{canary}")),
        ..Default::default()
    };
    assert_redacted("P2pCandidates", format!("{udp_cand:?}"));

    // 8. SwitchControlMsg
    let switch_msg = SwitchControlMsg::P2pReprobeOffer {
        probe_id: "p1".to_string(),
        local_udp_port: 50000,
        addrs: Vec::new(),
        nat_type: NatType::ConeVerified,
        nat_port_delta: None,
        nat_port_range: None,
        punch_secret: format!("ssec-{canary}"),
        tcp_addrs: Vec::new(),
        prefer_tcp: false,
    };
    assert_redacted("SwitchControlMsg", format!("{switch_msg:?}"));

    // 9-15. auth_client types
    let mut reg_req = RegisterRequest {
        email: "a@b.com".to_string(),
        password: format!("pw-{canary}"),
        device_key: Some(format!("dk-{canary}")),
        ..Default::default()
    };
    assert_redacted("RegisterRequest", format!("{reg_req:?}"));

    let mut login_req = LoginRequest {
        email: "a@b.com".to_string(),
        password: format!("pw-{canary}"),
        device_key: Some(format!("dk-{canary}")),
        ..Default::default()
    };
    assert_redacted("LoginRequest", format!("{login_req:?}"));

    let mut bind_req = BindDeviceRequest {
        device_key: format!("dk-{canary}"),
        ..Default::default()
    };
    assert_redacted("BindDeviceRequest", format!("{bind_req:?}"));

    let mut dev_reg_req = DeviceRegisterRequest {
        device_key: format!("dk-{canary}"),
        ..Default::default()
    };
    assert_redacted("DeviceRegisterRequest", format!("{dev_reg_req:?}"));

    let mut dev_reg_resp = DeviceRegisterResponse {
        device_id: "604928235".to_string(),
        device_key: format!("dk-{canary}"),
        ..Default::default()
    };
    assert_redacted("DeviceRegisterResponse", format!("{dev_reg_resp:?}"));

    let mut tok_resp = AuthTokenResponse {
        access_token: format!("acc-{canary}"),
        refresh_token: format!("ref-{canary}"),
        expires_in_sec: 900,
        user: None,
        device: None,
    };
    assert_redacted("AuthTokenResponse", format!("{tok_resp:?}"));

    let mut stored = StoredAuthSession {
        user_id: "u1".to_string(),
        email: "a@b.com".to_string(),
        display_name: "U".to_string(),
        role: "user".to_string(),
        must_change_password: false,
        access_token: format!("acc-{canary}"),
        refresh_token: format!("ref-{canary}"),
        access_expires_at_unix_sec: 99999,
        server_host: "example.com".to_string(),
        api_port: 21118,
    };
    assert_redacted("StoredAuthSession", format!("{stored:?}"));

    // 16. ServerConfig
    let mut srv_cfg = ServerConfig {
        device_key: format!("dk-{canary}"),
        ..Default::default()
    };
    assert_redacted("ServerConfig", format!("{srv_cfg:?}"));

    // 17. AppPrefs
    let mut prefs = AppPrefs {
        custom_host_password: Some(format!("hpw-{canary}")),
        client_lock_salt_hex: Some(format!("salt-{canary}")),
        client_lock_hash_hex: Some(format!("hash-{canary}")),
        proxy: ProxyConfig {
            mode: ProxyMode::Manual,
            protocol: Some(ProxyProtocol::Socks5),
            host: "127.0.0.1".to_string(),
            port: 1080,
            username: Some("u".to_string()),
            password: Some(format!("ppw-{canary}")),
        },
        ..Default::default()
    };
    assert_redacted("AppPrefs", format!("{prefs:?}"));

    // 18. HostUpdate::PasswordRotated
    let host_upd = HostUpdate::PasswordRotated {
        password: format!("rot-{canary}"),
    };
    assert_redacted("HostUpdate::PasswordRotated", format!("{host_upd:?}"));

    // Also verify Zeroize clears secret fields on public POD structs
    let mut resolved_proxy = ResolvedProxy {
        protocol: ProxyProtocol::Http,
        host: "127.0.0.1".to_string(),
        port: 8080,
        username: None,
        password: Some(format!("rp-{canary}")),
    };
    let mut relay_mtls = RelayMtlsConfig {
        ca_cert_pem: "ca".to_string(),
        client_cert_pem: "cert".to_string(),
        client_key_pem: format!("key-{canary}"),
        server_name: None,
    };
    let mut sess_mtls = SessionMtlsBundle {
        ca_cert_pem: "ca".to_string(),
        cert_pem: "cert".to_string(),
        key_pem: format!("key-{canary}"),
        local_user_id: "u1".to_string(),
        expected_peer_device_id: None,
        expected_peer_user_id: None,
    };
    let mut ui_sess = UiSessionConfig {
        password: Some(format!("spw-{canary}")),
        relay_grant: Some(grant.clone()),
        mtls_config: Some(sess_mtls.clone()),
        owner_grant: Some(owner_grant.clone()),
        ..Default::default()
    };
    let mut ui_host = UiHostConfig {
        password: Some(format!("hpw-{canary}")),
        mtls_config: Some(sess_mtls.clone()),
        ..Default::default()
    };

    owner_grant.zeroize();
    relay_in.zeroize();
    grant.zeroize();
    tcp_coord.zeroize();
    tcp_cand.zeroize();
    udp_cand.zeroize();
    reg_req.zeroize();
    login_req.zeroize();
    bind_req.zeroize();
    dev_reg_req.zeroize();
    dev_reg_resp.zeroize();
    tok_resp.zeroize();
    stored.zeroize();
    srv_cfg.zeroize();
    prefs.zeroize();
    resolved_proxy.zeroize();
    relay_mtls.zeroize();
    sess_mtls.zeroize();
    ui_sess.zeroize();
    ui_host.zeroize();

    assert!(owner_grant.ticket_id.is_empty() && owner_grant.signature_hex.is_empty());
    assert!(relay_in.relay_token.is_empty() && relay_in.punch_secret.is_none());
    assert!(grant.relay_token.is_empty() && grant.punch_secret.is_none());
    assert!(tcp_coord.punch_secret.is_empty());
    assert!(tcp_cand.punch_secret.is_empty());
    assert!(udp_cand.punch_secret.is_none());
    assert!(reg_req.password.is_empty() && reg_req.device_key.is_none());
    assert!(login_req.password.is_empty() && login_req.device_key.is_none());
    assert!(bind_req.device_key.is_empty());
    assert!(dev_reg_req.device_key.is_empty());
    assert!(dev_reg_resp.device_key.is_empty());
    assert!(tok_resp.access_token.is_empty() && tok_resp.refresh_token.is_empty());
    assert!(stored.access_token.is_empty() && stored.refresh_token.is_empty());
    assert!(srv_cfg.device_key.is_empty());
    assert!(
        prefs.custom_host_password.is_none()
            && prefs.client_lock_salt_hex.is_none()
            && prefs.client_lock_hash_hex.is_none()
            && prefs.proxy.password.is_none()
    );
    assert!(resolved_proxy.password.is_none());
    assert!(relay_mtls.client_key_pem.is_empty());
    assert!(sess_mtls.key_pem.is_empty());
    assert!(
        ui_sess.password.is_none()
            && ui_sess.relay_grant.is_none()
            && ui_sess.mtls_config.is_none()
            && ui_sess.owner_grant.is_none()
    );
    assert!(ui_host.password.is_none() && ui_host.mtls_config.is_none());
}
