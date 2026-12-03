use super::*;

#[test]
fn resolve_all_catalog_entries_never_exposes_braces_without_params() {
    let platforms = [
        ErrorPlatform::Macos,
        ErrorPlatform::Windows,
        ErrorPlatform::Linux,
        ErrorPlatform::Android,
        ErrorPlatform::Ios,
        ErrorPlatform::Web,
        ErrorPlatform::Generic,
    ];
    for entry in ERROR_CATALOG {
        for platform in platforms {
            let ui = resolve_ui_error(entry.code, platform, &[], None, None);
            assert_eq!(ui.code, entry.code);
            assert!(
                !ui.title.contains('{') && !ui.title.contains('}'),
                "exposed placeholder in title for {} ({platform:?}): {}",
                entry.code,
                ui.title
            );
            assert!(
                !ui.message.contains('{') && !ui.message.contains('}'),
                "exposed placeholder in message for {} ({platform:?}): {}",
                entry.code,
                ui.message
            );
            assert!(
                !ui.suggestion.contains('{') && !ui.suggestion.contains('}'),
                "exposed placeholder in suggestion for {} ({platform:?}): {}",
                entry.code,
                ui.suggestion
            );
        }
    }
}

#[test]
fn resolve_wire_alias_and_platform_copy_override() {
    let generic = resolve_ui_error(
        "TOKEN_REUSE_DETECTED",
        ErrorPlatform::Generic,
        &[],
        Some(401),
        Some("family revoked".to_string()),
    );
    assert_eq!(generic.code, codes::AUTH_TOKEN_REUSE_DETECTED);
    assert_eq!(generic.severity, ErrorSeverity::Critical);
    assert_eq!(generic.presentation, ErrorPresentation::Modal);
    assert_eq!(generic.action, ErrorAction::Relogin);
    assert!(!generic.retryable);
    assert_eq!(generic.status, Some(401));
    assert_eq!(generic.detail.as_deref(), Some("family revoked"));

    let macos = resolve_ui_error("token_reuse", ErrorPlatform::Macos, &[], None, None);
    assert_eq!(macos.code, codes::AUTH_TOKEN_REUSE_DETECTED);
    assert!(macos.suggestion.contains("系统级后台被控服务"));
    assert_ne!(macos.suggestion, generic.suggestion);

    let web = resolve_ui_error("unauthorized", ErrorPlatform::Web, &[], Some(401), None);
    assert_eq!(web.code, codes::AUTH_UNAUTHORIZED);
    assert!(web.suggestion.contains("管理后台"));
}

#[test]
fn resolve_template_substitution_and_single_pass_safety() {
    let with_param = resolve_ui_error(
        codes::TOOL_FORBIDDEN,
        ErrorPlatform::Generic,
        &[("tool_name", "文件传输")],
        None,
        None,
    );
    assert!(with_param.message.contains("「文件传输」"));
    assert!(!with_param.message.contains("{tool_name}"));

    // Single-pass safety: param value containing `{other}` is emitted once and never re-expanded.
    let single_pass = resolve_ui_error(
        codes::DEVICE_NOT_FOUND,
        ErrorPlatform::Generic,
        &[("device_id", "{other}"), ("other", "INJECTED")],
        None,
        None,
    );
    assert!(single_pass.message.contains("{other}"));
    assert!(!single_pass.message.contains("INJECTED"));

    // Unknown code falls back to common.unknown cleanly.
    let unknown = resolve_ui_error("nonexistent.code", ErrorPlatform::Generic, &[], None, None);
    assert_eq!(unknown.code, codes::COMMON_UNKNOWN);
}

#[test]
fn auth_client_error_maps_all_variants_precisely() {
    // Api (known wire alias)
    let api_creds = AuthClientError::Api {
        status: 401,
        code: "invalid_credentials".to_string(),
        message: "bad password".to_string(),
    }
    .to_ui_error_generic();
    assert_eq!(api_creds.code, codes::AUTH_INVALID_CREDENTIALS);
    assert_eq!(api_creds.status, Some(401));
    assert_eq!(api_creds.detail.as_deref(), Some("bad password"));
    assert_eq!(api_creds.presentation, ErrorPresentation::Inline);

    // Api (unknown code falls back to HTTP status)
    let api_429 = AuthClientError::Api {
        status: 429,
        code: "custom_burst".to_string(),
        message: "slow down".to_string(),
    }
    .to_ui_error_generic();
    assert_eq!(api_429.code, codes::NETWORK_RATE_LIMITED);
    assert_eq!(api_429.status, Some(429));

    // Config
    let cfg_err = AuthClientError::Config("服务器地址不能为空".to_string()).to_ui_error_generic();
    assert_eq!(cfg_err.code, codes::VALIDATION_INVALID_CONFIG);
    let cfg_proxy = AuthClientError::Config("代理配置冲突".to_string()).to_ui_error_generic();
    assert_eq!(cfg_proxy.code, codes::PROXY_CONFIG_CONFLICT);

    // Network (timeout / dns / refused / unreachable)
    assert_eq!(
        AuthClientError::Network("connect timed out".to_string())
            .to_ui_error_generic()
            .code,
        codes::NETWORK_TIMEOUT
    );
    assert_eq!(
        AuthClientError::Network("DNS lookup failed".to_string())
            .to_ui_error_generic()
            .code,
        codes::NETWORK_DNS_FAILED
    );
    assert_eq!(
        AuthClientError::Network("connection refused".to_string())
            .to_ui_error_generic()
            .code,
        codes::NETWORK_CONNECTION_REFUSED
    );
    assert_eq!(
        AuthClientError::Network("network down".to_string())
            .to_ui_error_generic()
            .code,
        codes::NETWORK_UNREACHABLE
    );

    // Tls: distinguish pin mismatch, cert verification, cert missing, and plain TLS handshake
    assert_eq!(
        AuthClientError::Tls("Root CA 指纹不匹配（期望 aaa，实际 bbb）".to_string())
            .to_ui_error_generic()
            .code,
        codes::PKI_CA_FINGERPRINT_MISMATCH
    );
    assert_eq!(
        AuthClientError::Tls("服务器 TLS 证书无法通过所返回的 Root CA 校验".to_string())
            .to_ui_error_generic()
            .code,
        codes::PKI_MTLS_VERIFY_FAILED
    );
    assert_eq!(
        AuthClientError::Tls("HTTPS 已开启但尚未锚定 Root CA".to_string())
            .to_ui_error_generic()
            .code,
        codes::PKI_CERT_MISSING
    );
    assert_eq!(
        AuthClientError::Tls("初始化 TLS 会话失败：unexpected EOF".to_string())
            .to_ui_error_generic()
            .code,
        codes::PKI_TLS_HANDSHAKE_FAILED
    );

    // Protocol
    assert_eq!(
        AuthClientError::Protocol("解析服务端 JSON 响应失败".to_string())
            .to_ui_error_generic()
            .code,
        codes::VALIDATION_INVALID_JSON
    );
    assert_eq!(
        AuthClientError::Protocol("响应体超过大小上限".to_string())
            .to_ui_error_generic()
            .code,
        codes::VALIDATION_PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        AuthClientError::Protocol("缺少 HTTP 状态行".to_string())
            .to_ui_error_generic()
            .code,
        codes::SIGNAL_INVALID_FRAME
    );

    // ReloginRequired
    assert_eq!(
        AuthClientError::ReloginRequired("当前未登录".to_string())
            .to_ui_error_generic()
            .code,
        codes::AUTH_RELOGIN_REQUIRED
    );
    assert_eq!(
        AuthClientError::ReloginRequired("token_reuse_detected".to_string())
            .to_ui_error(ErrorPlatform::Macos)
            .code,
        codes::AUTH_TOKEN_REUSE_DETECTED
    );
}

#[test]
fn rc_types_error_maps_to_canonical_ui_errors() {
    assert_eq!(
        rc_types::Error::Timeout(std::time::Duration::from_secs(3))
            .to_ui_error_generic()
            .code,
        codes::NETWORK_TIMEOUT
    );
    assert_eq!(
        rc_types::Error::Protocol {
            offset: 0,
            msg: "authentication rejected".to_string()
        }
        .to_ui_error_generic()
        .code,
        codes::SESSION_AUTH_REJECTED
    );
    assert_eq!(
        rc_types::Error::Capture {
            recoverable: false,
            msg: "Screen Recording permission denied".to_string()
        }
        .to_ui_error(ErrorPlatform::Macos)
        .code,
        codes::PLATFORM_MACOS_SCREEN_RECORDING_DENIED
    );
    assert_eq!(
        rc_types::Error::Io(std::io::Error::new(ErrorKind::ConnectionRefused, "refused"))
            .to_ui_error_generic()
            .code,
        codes::NETWORK_CONNECTION_REFUSED
    );
}

#[test]
fn ui_error_serde_json_roundtrip_camel_case() {
    let err = tool_forbidden_ui_error(
        TOOL_CHANNEL_FILE,
        ErrorPlatform::Macos,
        Some("host disabled assist file transfer".to_string()),
    );
    let json = serde_json::to_value(&err).expect("serialize UiError");
    assert_eq!(json["code"], "tool.forbidden");
    assert_eq!(json["severity"], "warning");
    assert_eq!(json["presentation"], "modal");
    assert_eq!(json["action"], "none");
    assert_eq!(json["retryable"], false);
    assert!(json.get("status").is_none());
    assert_eq!(json["detail"], "host disabled assist file transfer");

    let parsed: UiError = serde_json::from_value(json).expect("deserialize UiError");
    assert_eq!(parsed, err);
}

#[test]
fn real_signal_session_and_relogin_messages_classify_accurately_and_blank_params_cleanly() {
    // 1) signal_client::classify_kicked_reason 全部真实中文文案精准归因
    assert_eq!(
        classify_signal_error(
            "当前设备已在其他位置登录，信令连接已被替换，已停止自动重连",
            ErrorPlatform::Generic
        )
        .code,
        codes::SIGNAL_REPLACED_BY_NEW_CONNECTION
    );
    assert_eq!(
        classify_signal_error(
            "当前设备已被管理员禁用，已停止自动重连",
            ErrorPlatform::Generic
        )
        .code,
        codes::DEVICE_DISABLED
    );
    assert_eq!(
        classify_signal_error("当前设备已被解绑，请重新登录绑定", ErrorPlatform::Generic).code,
        codes::DEVICE_UNBOUND
    );
    assert_eq!(
        classify_signal_error("当前会话已退出登录，已停止自动重连", ErrorPlatform::Generic).code,
        codes::AUTH_USER_LOGOUT
    );
    assert_eq!(
        classify_signal_error(
            "账号凭证或安全状态已变更，请重新登录",
            ErrorPlatform::Generic
        )
        .code,
        codes::ACCOUNT_UPDATED
    );
    assert_eq!(
        classify_signal_error("当前设备证书已被吊销，请重新登录", ErrorPlatform::Generic).code,
        codes::PKI_CERT_REVOKED
    );

    // 2) session_bridge::classify_relay_connect_error 全部真实中文文案精准归因
    assert_eq!(
        classify_session_reason(
            "对端未响应中继配对（对方可能离线、被控服务未就绪或网络受限）",
            ErrorPlatform::Generic
        )
        .code,
        codes::RELAY_PAIR_TIMEOUT
    );
    assert_eq!(
        classify_session_reason(
            "无法连接中继服务器（端口不可达或连接中断）：connection refused",
            ErrorPlatform::Generic
        )
        .code,
        codes::RELAY_CONNECT_FAILED
    );
    assert_eq!(
        classify_session_reason(
            "无法解析中继服务器地址，请检查网络或服务器配置：failed to lookup",
            ErrorPlatform::Generic
        )
        .code,
        codes::NETWORK_DNS_FAILED
    );

    // 3) AuthClientError::ReloginRequired 携带 403 password_change_required / account_locked
    assert_eq!(
        AuthClientError::ReloginRequired(
            "服务端返回 403 (password_change_required)：请先修改初始密码".to_string()
        )
        .to_ui_error_generic()
        .code,
        codes::AUTH_PASSWORD_CHANGE_REQUIRED
    );
    assert_eq!(
        AuthClientError::ReloginRequired(
            "服务端返回 403 (account_locked)：账号已被锁定".to_string()
        )
        .to_ui_error_generic()
        .code,
        codes::ACCOUNT_LOCKED
    );

    // 4) 纯空白模板参数不得产生双空格或裸露 `{...}`
    let blank_device = resolve_ui_error(
        codes::DEVICE_NOT_FOUND,
        ErrorPlatform::Generic,
        &[("device_id", "   ")],
        None,
        None,
    );
    assert!(!blank_device.message.contains('{'));
    assert!(!blank_device.message.contains("  "));
    assert_eq!(blank_device.message, "未找到设备的注册记录。");

    let blank_tool = resolve_ui_error(
        codes::TOOL_FORBIDDEN,
        ErrorPlatform::Generic,
        &[("tool_name", "  \t ")],
        None,
        None,
    );
    assert!(!blank_tool.message.contains('{'));
    assert!(!blank_tool.message.contains("「」"));
    assert!(!blank_tool.message.contains("  "));
}

#[test]
fn classify_signal_error_maps_proxy_407_and_conflict_before_auth_unauthorized() {
    let auth_407 = classify_signal_error(
        "代理认证失败 (407)：HTTP 代理认证失败 (407 Proxy Authentication Required)",
        ErrorPlatform::Macos,
    );
    assert_eq!(auth_407.code, codes::PROXY_AUTH_FAILED);

    let socks_auth = classify_signal_error(
        "代理认证失败 (407)：SOCKS5 代理用户名或密码认证失败",
        ErrorPlatform::Generic,
    );
    assert_eq!(socks_auth.code, codes::PROXY_AUTH_FAILED);

    let conflict = classify_signal_error(
        "proxy_config_conflict: 代理配置无效：暂不支持 https:// 加密代理",
        ErrorPlatform::Macos,
    );
    assert_eq!(conflict.code, codes::PROXY_CONFIG_CONFLICT);

    let connect_err = classify_signal_error(
        "通过代理连接信令服务器 signal.corp.internal:21116 失败：connection refused",
        ErrorPlatform::Macos,
    );
    assert_eq!(connect_err.code, codes::PROXY_CONNECT_FAILED);
}

#[test]
fn classify_target_in_session_and_preempted_errors() {
    assert_eq!(
        resolve_wire_alias("target_in_session"),
        Some(codes::SIGNAL_TARGET_IN_SESSION)
    );
    assert_eq!(
        resolve_wire_alias("session_preempted"),
        Some(codes::SESSION_PREEMPTED)
    );
    assert_eq!(
        resolve_wire_alias("preempted"),
        Some(codes::SESSION_PREEMPTED)
    );

    let direct_busy = target_in_session_ui_error(Some("target_in_session".to_string()));
    assert_eq!(direct_busy.code, codes::SIGNAL_TARGET_IN_SESSION);
    assert_eq!(direct_busy.severity, ErrorSeverity::Warning);
    assert_eq!(direct_busy.presentation, ErrorPresentation::Modal);
    assert_eq!(direct_busy.action, ErrorAction::Retry);
    assert!(direct_busy.retryable);

    let direct_preempted = preempted_ui_error(Some("ByeReceived(Preempted)".to_string()));
    assert_eq!(direct_preempted.code, codes::SESSION_PREEMPTED);
    assert_eq!(direct_preempted.severity, ErrorSeverity::Warning);
    assert_eq!(direct_preempted.presentation, ErrorPresentation::Modal);
    assert_eq!(direct_preempted.action, ErrorAction::None);
    assert!(!direct_preempted.retryable);

    let sig_busy = classify_signal_error("target_in_session", ErrorPlatform::Macos);
    assert_eq!(sig_busy.code, codes::SIGNAL_TARGET_IN_SESSION);
    assert!(sig_busy.retryable);

    let lan_busy = classify_signal_error(
        "HostBusyControlled: host already has an active controller",
        ErrorPlatform::Macos,
    );
    assert_eq!(lan_busy.code, codes::SIGNAL_TARGET_IN_SESSION);
    assert!(lan_busy.retryable);

    let sess_busy = classify_session_reason(
        "HostBusyControlled: host already has an active controller",
        ErrorPlatform::Macos,
    );
    assert_eq!(sess_busy.code, codes::SIGNAL_TARGET_IN_SESSION);
    assert!(sess_busy.retryable);

    let preempted = classify_session_reason("ByeReceived(Preempted)", ErrorPlatform::Macos);
    assert_eq!(preempted.code, codes::SESSION_PREEMPTED);
    assert!(!preempted.retryable);

    let preempted_zh = classify_session_reason("当前连接已被其他设备接管", ErrorPlatform::Macos);
    assert_eq!(preempted_zh.code, codes::SESSION_PREEMPTED);
    assert!(!preempted_zh.retryable);
}

#[test]
fn classify_session_reason_p2p_only_prefix_does_not_shadow_specific_errors() {
    let tls_err = classify_session_reason(
        "P2P 直连失败（当前为「仅 P2P」模式，未回退中继）：TLS 证书校验失败 (unknown ca)",
        ErrorPlatform::Macos,
    );
    assert_eq!(tls_err.code, codes::PKI_MTLS_VERIFY_FAILED);
    assert!(tls_err
        .detail
        .as_deref()
        .is_some_and(|d| d.contains("TLS 证书校验失败")));

    let e2ee_err = classify_session_reason(
        "P2P 直连失败（当前为「仅 P2P」模式，未回退中继）：端到端加密 (E2EE) 协商失败",
        ErrorPlatform::Macos,
    );
    assert_eq!(e2ee_err.code, codes::RELAY_E2EE_FAILED);

    let dns_err = classify_session_reason(
        "P2P 直连失败（当前为「仅 P2P」模式，未回退中继）：无法解析目标主机 DNS",
        ErrorPlatform::Macos,
    );
    assert_eq!(dns_err.code, codes::NETWORK_DNS_FAILED);

    let proto_err = classify_session_reason(
        "P2P 直连失败（当前为「仅 P2P」模式，未回退中继）：协议版本不匹配 (protocol mismatch)",
        ErrorPlatform::Macos,
    );
    assert_eq!(proto_err.code, codes::SESSION_PROTOCOL_MISMATCH);

    let hs_err = classify_session_reason(
        "P2P 直连失败（当前为「仅 P2P」模式，未回退中继）：UDP LAN 握手前连接断开",
        ErrorPlatform::Macos,
    );
    assert_eq!(hs_err.code, codes::SESSION_HANDSHAKE_FAILED);

    // 纯各阶段超时（含「未回退中继」与「超时」关键字）仍须精准归类为 NETWORK_P2P_FAILED，
    // 既不得被「中继+失败」误判为 RELAY_CONNECT_FAILED，也不得被泛化为 NETWORK_TIMEOUT，同时完整保留 detail。
    let pure_p2p_timeout = classify_session_reason(
        "P2P 直连失败（当前为「仅 P2P」模式，未回退中继）：LAN 300ms 超时；TCP P2P 4000ms 超时",
        ErrorPlatform::Macos,
    );
    assert_eq!(pure_p2p_timeout.code, codes::NETWORK_P2P_FAILED);
    assert_eq!(
        pure_p2p_timeout.detail.as_deref(),
        Some(
            "P2P 直连失败（当前为「仅 P2P」模式，未回退中继）：LAN 300ms 超时；TCP P2P 4000ms 超时"
        )
    );
}
