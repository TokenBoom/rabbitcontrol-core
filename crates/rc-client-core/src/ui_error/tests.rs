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

#[test]
fn classify_host_pipeline_init_error_separates_encoder_tcc_capture_and_platform() {
    // 1) 编码器初始化失败（macOS/Windows/Android）一律归为 codec.encoder_init_failed（非模态、零占位符）。
    let vt_err = rc_types::Error::Encoder(
        "VTCompressionSessionCreate(Hevc 1920x1080) 失败: OSStatus -12908".to_string(),
    );
    let mac_enc =
        classify_host_pipeline_init_error(&vt_err, rc_encode::Codec::Hevc, ErrorPlatform::Macos);
    assert_eq!(mac_enc.code, codes::CODEC_ENCODER_INIT_FAILED);
    assert_eq!(mac_enc.presentation, ErrorPresentation::Banner);
    assert_eq!(mac_enc.action, ErrorAction::Retry);
    assert!(mac_enc.message.contains("HEVC"));
    assert!(!mac_enc.message.contains('{'));
    assert!(mac_enc.suggestion.contains("VideoToolbox"));
    assert!(mac_enc.suggestion.contains("权限无关"));

    let win_enc = classify_host_pipeline_init_error(
        &rc_types::Error::Encoder("MFT H.264 encoder init failed".to_string()),
        rc_encode::Codec::H264,
        ErrorPlatform::Windows,
    );
    assert_eq!(win_enc.code, codes::CODEC_ENCODER_INIT_FAILED);
    assert!(win_enc.message.contains("H.264"));
    assert!(win_enc.suggestion.contains("显卡驱动"));

    // 2) 真实 macOS TCC 屏幕录制拒绝 → platform.macos.screen_recording_denied (Modal)。
    let tcc_err = rc_types::Error::Capture {
        recoverable: false,
        msg: "The user declined TCCs for application, window, display capture".to_string(),
    };
    let mac_tcc =
        classify_host_pipeline_init_error(&tcc_err, rc_encode::Codec::H264, ErrorPlatform::Macos);
    assert_eq!(mac_tcc.code, codes::PLATFORM_MACOS_SCREEN_RECORDING_DENIED);
    assert_eq!(mac_tcc.presentation, ErrorPresentation::Modal);

    // 3) Android 采集权限拒绝绝不能误判为 macOS 屏幕录制权限。
    let android_perm = rc_types::Error::Capture {
        recoverable: false,
        msg: "permission denied for screen capture".to_string(),
    };
    let and_ui = classify_host_pipeline_init_error(
        &android_perm,
        rc_encode::Codec::H264,
        ErrorPlatform::Android,
    );
    assert_eq!(and_ui.code, codes::PLATFORM_ANDROID_MEDIA_PROJECTION_DENIED);

    // 4) 非权限采集失败（如找不到显示器）→ codec.capture_failed (Banner)，DXGI → dxgi_lost。
    let cap_err = rc_types::Error::Capture {
        recoverable: true,
        msg: "找不到可采集的显示器（index=0）".to_string(),
    };
    let cap_ui =
        classify_host_pipeline_init_error(&cap_err, rc_encode::Codec::H264, ErrorPlatform::Macos);
    assert_eq!(cap_ui.code, codes::CODEC_CAPTURE_FAILED);
    assert_eq!(cap_ui.presentation, ErrorPresentation::Banner);

    let dxgi_err = rc_types::Error::Capture {
        recoverable: true,
        msg: "DXGI AcquireNextFrame access lost".to_string(),
    };
    assert_eq!(
        classify_host_pipeline_init_error(
            &dxgi_err,
            rc_encode::Codec::H264,
            ErrorPlatform::Windows
        )
        .code,
        codes::PLATFORM_WINDOWS_DXGI_LOST
    );

    // 5) InvalidConfig：编码器提供者缺失/拒绝 → encoder_init_failed；采集提供者/时钟缺失 → invalid_config。
    assert_eq!(
        classify_host_pipeline_init_error(
            &rc_types::Error::InvalidConfig(
                "no hardware encoder provider registered for codec h264".to_string()
            ),
            rc_encode::Codec::H264,
            ErrorPlatform::Macos
        )
        .code,
        codes::CODEC_ENCODER_INIT_FAILED
    );
    assert_eq!(
        classify_host_pipeline_init_error(
            &rc_types::Error::InvalidConfig("no hardware capture provider registered".to_string()),
            rc_encode::Codec::H264,
            ErrorPlatform::Macos
        )
        .code,
        codes::VALIDATION_INVALID_CONFIG
    );
    assert_eq!(
        classify_host_pipeline_init_error(
            &rc_types::Error::InvalidConfig("平台未注册低延迟主机时钟".to_string()),
            rc_encode::Codec::H264,
            ErrorPlatform::Macos
        )
        .code,
        codes::VALIDATION_INVALID_CONFIG
    );
}

#[test]
fn classify_host_error_prioritizes_encoder_init_over_hot_switch_capture_fallback() {
    let hot_vt = classify_host_error(
        "硬件分辨率/帧率热切换失败：VTCompressionSessionCreate(H264 1920x1080) 失败: OSStatus -12908",
        ErrorPlatform::Macos,
    );
    assert_eq!(hot_vt.code, codes::CODEC_ENCODER_INIT_FAILED);
    assert_eq!(hot_vt.presentation, ErrorPresentation::Banner);
    assert!(!hot_vt.message.contains('{'));

    let init_enc = classify_host_error(
        "硬件视频编码器（H.264）初始化失败，已降级为测试后端：encoder busy",
        ErrorPlatform::Macos,
    );
    assert_eq!(init_enc.code, codes::CODEC_ENCODER_INIT_FAILED);

    let real_tcc = classify_host_error(
        "硬件屏幕采集初始化失败（缺少屏幕录制权限），已降级为测试后端：TCC denied",
        ErrorPlatform::Macos,
    );
    assert_eq!(real_tcc.code, codes::PLATFORM_MACOS_SCREEN_RECORDING_DENIED);
}

#[test]
fn would_block_error_maps_to_network_timeout_ui_error() {
    let err = rc_types::Error::would_block("reliable send queue full (256)");
    let ui = err.to_ui_error_generic();
    assert_eq!(ui.code, codes::NETWORK_TIMEOUT);
    assert!(ui.retryable);
    assert!(ui
        .detail
        .as_deref()
        .is_some_and(|d| d.contains("reliable send queue full")));
}

#[test]
fn ui_error_sanitizes_ansi_osc_bidi_and_truncates_untrusted_text() {
    // 1) 剥离 ANSI CSI、OSC(BEL/ST)、BiDi 控制符、将换行转为空格并按 256 字符截断
    let raw_detail = format!(
        "\x1b[31mRED\x1b[0m\x1b]0;title\x07\x1b]8;;https://evil\x1b\\link\x1b]8;;\x1b\\\u{202E}spoof\r\nline2\t{}",
        "汉".repeat(300)
    );
    let err = resolve_ui_error(
        codes::COMMON_UNKNOWN,
        ErrorPlatform::Generic,
        &[],
        None,
        Some(raw_detail),
    );
    let detail = err.detail.as_deref().expect("detail should survive");
    assert!(!detail.contains('\x1b'));
    assert!(!detail.contains('\x07'));
    assert!(!detail.contains('\u{202E}'));
    assert!(!detail.contains('\r') && !detail.contains('\n') && !detail.contains('\t'));
    assert!(detail.contains("REDlinkspoof  line2"));
    assert!(detail.chars().count() <= 256);

    // 2) 纯 ANSI/BiDi/控制符参数必须先脱敏再判空，触发占位符整块清理（绝不渲染空「」）
    let err_empty_param = resolve_ui_error(
        codes::TOOL_FORBIDDEN,
        ErrorPlatform::Generic,
        &[("tool_name", "\x1b[31m\u{202E}\r\n\t\x00\x1b[0m")],
        None,
        Some("\x1b[31m\u{202E}\r\n\x1b[0m".to_string()),
    );
    assert!(
        !err_empty_param.message.contains("「」"),
        "empty sanitized param must not render empty brackets: {}",
        err_empty_param.message
    );
    assert!(err_empty_param.detail.is_none());
}

#[test]
fn tls_cert_expiry_distinguishes_peer_local_server_outer_relay_quic_and_crl() {
    // 1) Spec v1.0.4 新增的 pki.peer_cert_expired 规范码与 wire alias
    let peer_entry = resolve_ui_error(
        "peer_cert_expired",
        ErrorPlatform::Macos,
        &[],
        None,
        Some("invalid peer certificate: Expired".to_string()),
    );
    assert_eq!(peer_entry.code, codes::PKI_PEER_CERT_EXPIRED);
    assert_eq!(peer_entry.title, "对端设备证书已过期");
    assert_eq!(peer_entry.action, ErrorAction::Retry);
    assert!(peer_entry.retryable);

    // 2) 设备间 mTLS 对端证书过期（含 rustls 0.23 ExpiredContext Display）→ PKI_PEER_CERT_EXPIRED
    let rustls_expired_ctx = "LAN mTLS 证书校验失败: invalid peer certificate: certificate expired: verification time 1798781714 (UNIX), but certificate is not valid after 1798600000 (UNIX)";
    assert_eq!(
        classify_tls_code(rustls_expired_ctx),
        codes::PKI_PEER_CERT_EXPIRED
    );
    assert_eq!(
        classify_session_reason(rustls_expired_ctx, ErrorPlatform::Macos).code,
        codes::PKI_PEER_CERT_EXPIRED
    );
    assert_eq!(
        classify_host_error(rustls_expired_ctx, ErrorPlatform::Macos).code,
        codes::PKI_PEER_CERT_EXPIRED
    );

    // 3) 中继内层 E2EE 对端过期 & 本机过期不被吞进 RELAY_E2EE_FAILED
    let e2ee_peer_expired = "端到端 mTLS 证书身份校验失败：e2ee mtls handshake failed: invalid peer certificate: certificate expired: verification time 1798781714 (UNIX)";
    assert_eq!(
        classify_session_reason(e2ee_peer_expired, ErrorPlatform::Macos).code,
        codes::PKI_PEER_CERT_EXPIRED
    );
    let e2ee_local_expired = "端到端 mTLS 证书身份校验失败：e2ee mtls handshake failed: received fatal alert: CertificateExpired";
    assert_eq!(
        classify_session_reason(e2ee_local_expired, ErrorPlatform::Macos).code,
        codes::PKI_CERT_EXPIRED
    );

    // 4) 外层中继 `:21117`：本机证书过期（CertificateExpired alert）必须优先归为 PKI_CERT_EXPIRED；
    //    外层中继服务端证书过期则归为 PKI_TLS_HANDSHAKE_FAILED（绝不误指本机或被控端）
    let outer_local_expired = "中继服务器 mTLS 证书校验失败：relay outer mTLS handshake failed: received fatal alert: CertificateExpired";
    assert_eq!(
        classify_tls_code(outer_local_expired),
        codes::PKI_CERT_EXPIRED
    );
    assert_eq!(
        classify_session_reason(outer_local_expired, ErrorPlatform::Macos).code,
        codes::PKI_CERT_EXPIRED
    );
    let outer_server_expired = "中继服务器 mTLS 证书校验失败：relay outer mTLS handshake failed: invalid peer certificate: certificate expired: verification time 1798781714";
    assert_eq!(
        classify_tls_code(outer_server_expired),
        codes::PKI_TLS_HANDSHAKE_FAILED
    );
    assert_eq!(
        classify_session_reason(outer_server_expired, ErrorPlatform::Macos).code,
        codes::PKI_TLS_HANDSHAKE_FAILED
    );

    // 5) 单向服务器 TLS（HTTPS API `:21118` / 信令 `:21116`）服务端证书过期 → PKI_TLS_HANDSHAKE_FAILED
    let server_cert_expired =
        "invalid peer certificate: certificate expired: verification time 1798781714";
    assert_eq!(
        AuthClientError::Tls(server_cert_expired.to_string())
            .to_ui_error_generic()
            .code,
        codes::PKI_TLS_HANDSHAKE_FAILED
    );
    assert_eq!(
        classify_signal_error(server_cert_expired, ErrorPlatform::Macos).code,
        codes::PKI_TLS_HANDSHAKE_FAILED
    );

    // 6) QUIC 本机证书过期：对端发回 CONNECTION_CLOSE crypto(45)（含/不含 reason）必须归为 PKI_CERT_EXPIRED
    let quic_local_with_reason = "P2P mTLS 证书校验失败: aborted by peer: the cryptographic handshake failed: error 45: invalid peer certificate: certificate expired: verification time 1798781714";
    assert_eq!(
        classify_tls_code(quic_local_with_reason),
        codes::PKI_CERT_EXPIRED
    );
    assert_eq!(
        classify_session_reason(quic_local_with_reason, ErrorPlatform::Macos).code,
        codes::PKI_CERT_EXPIRED
    );
    let quic_local_no_reason =
        "连接/握手失败: aborted by peer: the cryptographic handshake failed: error 45";
    assert_eq!(
        classify_tls_code(quic_local_no_reason),
        codes::PKI_CERT_EXPIRED
    );
    assert_eq!(
        classify_session_reason(quic_local_no_reason, ErrorPlatform::Macos).code,
        codes::PKI_CERT_EXPIRED
    );
    assert_eq!(
        classify_host_error(quic_local_no_reason, ErrorPlatform::Macos).code,
        codes::PKI_CERT_EXPIRED
    );

    // 7) rustls 0.23 CRL 过期（ExpiredRevocationListContext）严禁误命中 PKI_PEER_CERT_EXPIRED 或 PKI_CERT_EXPIRED
    let crl_expired = "invalid peer certificate: certificate revocation list expired: verification time 1798781714 (UNIX)";
    assert_eq!(
        classify_tls_code(crl_expired),
        codes::PKI_MTLS_VERIFY_FAILED
    );
    assert_eq!(
        classify_session_reason(crl_expired, ErrorPlatform::Macos).code,
        codes::PKI_MTLS_VERIFY_FAILED
    );
    assert_eq!(
        AuthClientError::Tls(crl_expired.to_string())
            .to_ui_error_generic()
            .code,
        codes::PKI_TLS_HANDSHAKE_FAILED
    );

    // 8) 审查回归护栏：
    //    - 显式吊销叠加 CRL 来源不得丢失 PKI_CERT_REVOKED
    assert_eq!(
        classify_tls_code("invalid peer certificate: certificate revoked by CRL"),
        codes::PKI_CERT_REVOKED
    );
    //    - 本机证书过期文案即便顺带提及 peer 也不得误报为对端过期
    assert_eq!(
        classify_tls_code("local cert expired when connecting to peer"),
        codes::PKI_CERT_EXPIRED
    );
    //    - E2EE 路径携带自然语言缺失证书 / pin 不匹配信号时透传至具体 PKI 码
    assert_eq!(
        classify_session_reason("端到端加密失败：缺少设备证书", ErrorPlatform::Macos).code,
        codes::PKI_CERT_MISSING
    );
    assert_eq!(
        classify_session_reason(
            "E2EE mTLS handshake failed: missing client certificate",
            ErrorPlatform::Macos,
        )
        .code,
        codes::PKI_CERT_MISSING
    );
    assert_eq!(
        classify_session_reason("E2EE handshake failed: pin mismatch", ErrorPlatform::Macos).code,
        codes::PKI_CA_FINGERPRINT_MISMATCH
    );
    //    - 普通 E2EE 非证书类 aborted by peer / missing local 保持 RELAY_E2EE_FAILED
    assert_eq!(
        classify_session_reason(
            "E2EE session failed: aborted by peer: application closed",
            ErrorPlatform::Macos,
        )
        .code,
        codes::RELAY_E2EE_FAILED
    );
    assert_eq!(
        classify_session_reason(
            "E2EE session failed: missing local session key",
            ErrorPlatform::Macos,
        )
        .code,
        codes::RELAY_E2EE_FAILED
    );
}

#[test]
fn real_e2ee_tcp_handshake_classifies_expired_peer_vs_expired_local_cert() {
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use crate::bridge_shared::classify_relay_connect_error;
    use crate::relay_transport::{E2eeRelayTransport, RelayRole, SessionMtlsBundle};
    use crate::test_pki::{TestCa, TEST_CLIENT_DID, TEST_HOST_DID, TEST_USER_ID};

    let mut ca = TestCa::new("RabbitControl Expired E2EE Test CA");
    let (valid_host_cert, valid_host_key) = ca.issue_device(TEST_USER_ID, TEST_HOST_DID);
    let (expired_host_cert, expired_host_key) =
        ca.issue_expired_device(TEST_USER_ID, TEST_HOST_DID);
    let (valid_client_cert, valid_client_key) = ca.issue_device(TEST_USER_ID, TEST_CLIENT_DID);
    let (expired_client_cert, expired_client_key) =
        ca.issue_expired_device(TEST_USER_ID, TEST_CLIENT_DID);

    let run_pair =
        |host_cert: String, host_key: String, client_cert: String, client_key: String| -> String {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let addr = listener.local_addr().unwrap();
            let host_bundle = SessionMtlsBundle {
                ca_cert_pem: ca.ca_pem.clone(),
                cert_pem: host_cert,
                key_pem: host_key,
                local_user_id: TEST_USER_ID.to_string(),
                expected_peer_device_id: Some(TEST_CLIENT_DID.to_string()),
                expected_peer_user_id: Some(TEST_USER_ID.to_string()),
            };
            let client_bundle = SessionMtlsBundle {
                ca_cert_pem: ca.ca_pem.clone(),
                cert_pem: client_cert,
                key_pem: client_key,
                local_user_id: TEST_USER_ID.to_string(),
                expected_peer_device_id: Some(TEST_HOST_DID.to_string()),
                expected_peer_user_id: Some(TEST_USER_ID.to_string()),
            };
            let host_thread = thread::spawn(move || {
                let (sock, peer) = listener.accept().expect("accept");
                let _ = E2eeRelayTransport::from_direct_tcp_stream(
                    sock,
                    peer,
                    RelayRole::Host,
                    1_000,
                    Duration::from_secs(5),
                    Arc::new(AtomicBool::new(false)),
                    host_bundle,
                );
            });
            let sock = TcpStream::connect(addr).expect("connect");
            let client_msg = match E2eeRelayTransport::from_direct_tcp_stream(
                sock,
                addr,
                RelayRole::Client,
                1_000,
                Duration::from_secs(5),
                Arc::new(AtomicBool::new(false)),
                client_bundle,
            ) {
                Err(e) => classify_relay_connect_error(&e, true, false),
                Ok(mut transport) => {
                    // TLS 1.3 客户端在发送自身 Finished 后即视为握手结束；
                    // 当本机客户端证书过期时，服务端会在随后发回 Alert(CertificateExpired)，
                    // 由首笔 poll（对应 ClientSession 握手读帧）收到 Disconnected / Err。
                    use rc_net::{NetEvent, Transport as _};
                    let deadline = std::time::Instant::now() + Duration::from_secs(5);
                    loop {
                        match transport.poll(Duration::from_millis(50)) {
                            Err(e) => break classify_relay_connect_error(&e, true, false),
                            Ok(events) => {
                                if let Some(reason) = events.into_iter().find_map(|ev| match ev {
                                    NetEvent::Disconnected { reason } => Some(reason),
                                    _ => None,
                                }) {
                                    break reason;
                                }
                                if std::time::Instant::now() >= deadline {
                                    panic!(
                                    "expected post-handshake alert error for expired client cert"
                                );
                                }
                            }
                        }
                    }
                }
            };
            let _ = host_thread.join();
            client_msg
        };

    // 用例 1：被控端证书过期 + 主控端有效 → PKI_PEER_CERT_EXPIRED
    let peer_expired_msg = run_pair(
        expired_host_cert,
        expired_host_key,
        valid_client_cert,
        valid_client_key,
    );
    assert_eq!(
        classify_tls_code(&peer_expired_msg),
        codes::PKI_PEER_CERT_EXPIRED,
        "unexpected e2ee peer expired msg: {peer_expired_msg}"
    );
    assert_eq!(
        classify_session_reason(&peer_expired_msg, ErrorPlatform::Macos).code,
        codes::PKI_PEER_CERT_EXPIRED,
        "unexpected session reason for e2ee peer expired: {peer_expired_msg}"
    );

    // 用例 2：被控端有效 + 主控端本机证书过期 → PKI_CERT_EXPIRED
    let local_expired_msg = run_pair(
        valid_host_cert,
        valid_host_key,
        expired_client_cert,
        expired_client_key,
    );
    assert_eq!(
        classify_tls_code(&local_expired_msg),
        codes::PKI_CERT_EXPIRED,
        "unexpected e2ee local expired msg: {local_expired_msg}"
    );
    assert_eq!(
        classify_session_reason(&local_expired_msg, ErrorPlatform::Macos).code,
        codes::PKI_CERT_EXPIRED,
        "unexpected session reason for e2ee local expired: {local_expired_msg}"
    );
}

#[test]
fn real_quic_mtls_handshake_classifies_expired_peer_vs_expired_local_cert() {
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicBool;
    use std::thread;
    use std::time::Duration;

    use rc_net::quic::QuicEndpoint;
    use rc_net::{NetConfig, Role};

    use crate::relay_transport::SessionMtlsBundle;
    use crate::test_pki::{TestCa, TEST_CLIENT_DID, TEST_HOST_DID, TEST_USER_ID};

    let mut ca = TestCa::new("RabbitControl Expired QUIC Test CA");
    let (valid_host_cert, valid_host_key) = ca.issue_device(TEST_USER_ID, TEST_HOST_DID);
    let (expired_host_cert, expired_host_key) =
        ca.issue_expired_device(TEST_USER_ID, TEST_HOST_DID);
    let (valid_client_cert, valid_client_key) = ca.issue_device(TEST_USER_ID, TEST_CLIENT_DID);
    let (expired_client_cert, expired_client_key) =
        ca.issue_expired_device(TEST_USER_ID, TEST_CLIENT_DID);

    let run_quic_pair = |host_cert: String,
                         host_key: String,
                         client_cert: String,
                         client_key: String|
     -> String {
        let host_mtls = SessionMtlsBundle {
            ca_cert_pem: ca.ca_pem.clone(),
            cert_pem: host_cert,
            key_pem: host_key,
            local_user_id: TEST_USER_ID.to_string(),
            expected_peer_device_id: Some(TEST_CLIENT_DID.to_string()),
            expected_peer_user_id: Some(TEST_USER_ID.to_string()),
        }
        .to_quic_mtls_config()
        .expect("host quic mtls cfg");
        let client_mtls = SessionMtlsBundle {
            ca_cert_pem: ca.ca_pem.clone(),
            cert_pem: client_cert,
            key_pem: client_key,
            local_user_id: TEST_USER_ID.to_string(),
            expected_peer_device_id: Some(TEST_HOST_DID.to_string()),
            expected_peer_user_id: Some(TEST_USER_ID.to_string()),
        }
        .to_quic_mtls_config()
        .expect("client quic mtls cfg");

        let host_net = NetConfig {
            role: Role::Host,
            local_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            peer_addr: None,
            mtu: rc_session::DEFAULT_SESSION_MTU,
        };
        let host_ep = QuicEndpoint::new_mtls(&host_net, &host_mtls).expect("host quic ep");
        let host_addr = host_ep.local_addr().expect("host addr");
        let host_thread = thread::spawn(move || {
            let _ = host_ep.accept_with_handshake_timeout(
                Duration::from_secs(5),
                Duration::from_secs(5),
                None,
            );
        });

        let client_net = NetConfig {
            role: Role::Controller,
            local_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            peer_addr: Some(host_addr),
            mtu: rc_session::DEFAULT_SESSION_MTU,
        };
        let client_ep = QuicEndpoint::new_client(&client_net).expect("client quic ep");
        let cancel = AtomicBool::new(false);
        let client_msg = match client_ep.connect_mtls_cancelable(
            host_addr,
            &client_mtls,
            "",
            Duration::from_secs(5),
            &cancel,
        ) {
            Err(e) => e.to_string(),
            Ok(mut transport) => {
                // TLS 1.3 over QUIC：本机客户端证书过期时，Host 在收到客户端 Finished 后回发
                // CONNECTION_CLOSE (crypto(45))，由首笔 poll（ClientSession 握手读帧）收到 Disconnected / Err。
                use rc_net::{NetEvent, Transport as _};
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                loop {
                    match transport.poll(Duration::from_millis(50)) {
                        Err(e) => break e.to_string(),
                        Ok(events) => {
                            if let Some(reason) = events.into_iter().find_map(|ev| match ev {
                                NetEvent::Disconnected { reason } => Some(reason),
                                _ => None,
                            }) {
                                break reason;
                            }
                            if std::time::Instant::now() >= deadline {
                                panic!("expected post-handshake QUIC crypto(45) close for expired client cert");
                            }
                        }
                    }
                }
            }
        };
        let _ = host_thread.join();
        client_msg
    };

    // 用例 3：QUIC 被控端证书过期 + 主控端有效 → PKI_PEER_CERT_EXPIRED
    let quic_peer_msg = run_quic_pair(
        expired_host_cert,
        expired_host_key,
        valid_client_cert,
        valid_client_key,
    );
    assert_eq!(
        classify_tls_code(&quic_peer_msg),
        codes::PKI_PEER_CERT_EXPIRED,
        "unexpected quic peer expired msg: {quic_peer_msg}"
    );
    assert_eq!(
        classify_session_reason(&quic_peer_msg, ErrorPlatform::Macos).code,
        codes::PKI_PEER_CERT_EXPIRED,
        "unexpected session reason for quic peer expired: {quic_peer_msg}"
    );

    // 用例 4：QUIC 被控端有效 + 主控端本机证书过期 → PKI_CERT_EXPIRED
    let quic_local_msg = run_quic_pair(
        valid_host_cert,
        valid_host_key,
        expired_client_cert,
        expired_client_key,
    );
    assert_eq!(
        classify_tls_code(&quic_local_msg),
        codes::PKI_CERT_EXPIRED,
        "unexpected quic local expired msg: {quic_local_msg}"
    );
    assert_eq!(
        classify_session_reason(&quic_local_msg, ErrorPlatform::Macos).code,
        codes::PKI_CERT_EXPIRED,
        "unexpected session reason for quic local expired: {quic_local_msg}"
    );
}
