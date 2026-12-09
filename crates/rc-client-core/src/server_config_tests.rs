use super::*;

#[test]
fn parse_server_input_accepts_valid_variants() {
    assert_eq!(
        parse_server_input("172.16.1.2", DEFAULT_SIGNAL_PORT).unwrap(),
        ("172.16.1.2".to_string(), 21116)
    );
    assert_eq!(
        parse_server_input("172.16.1.2:22222", DEFAULT_SIGNAL_PORT).unwrap(),
        ("172.16.1.2".to_string(), 22222)
    );
    assert_eq!(
        parse_server_input("  http://172.16.1.2:21116/  ", DEFAULT_SIGNAL_PORT).unwrap(),
        ("172.16.1.2".to_string(), 21116)
    );
    assert_eq!(
        parse_server_input("HTTPS://signal.example.com", DEFAULT_SIGNAL_PORT).unwrap(),
        ("signal.example.com".to_string(), 21116)
    );
    assert_eq!(
        parse_server_input("tcp://signal.example.com:30000", DEFAULT_SIGNAL_PORT).unwrap(),
        ("signal.example.com".to_string(), 30000)
    );
    assert_eq!(
        parse_server_input("[::1]:21116", DEFAULT_SIGNAL_PORT).unwrap(),
        ("::1".to_string(), 21116)
    );
    assert_eq!(
        parse_server_input("[2001:db8::1]", DEFAULT_SIGNAL_PORT).unwrap(),
        ("2001:db8::1".to_string(), 21116)
    );
    assert_eq!(
        parse_server_input("::1", DEFAULT_SIGNAL_PORT).unwrap(),
        ("::1".to_string(), 21116)
    );
}

#[test]
fn parse_server_input_rejects_invalid_inputs() {
    for bad in [
        "",
        "   ",
        "http://",
        "172.16.1.2 21116",
        "172.16.1.2:0",
        "172.16.1.2:70000",
        "172.16.1.2:abc",
        "172.16.1.2:",
        ":21116",
        "http://172.16.1.2/api/v1",
        "[::1",
        "[not-ipv6]:21116",
        "[::1]extra",
        "bad host",
        "-bad.example.com",
        "bad..example.com",
        "服务器",
        "测试服务器",
        "12。34。56",
    ] {
        assert!(
            parse_server_input(bad, DEFAULT_SIGNAL_PORT).is_err(),
            "expected error for {bad:?}"
        );
    }
    assert!(parse_server_input("172.16.1.2", 0).is_err());
}

#[test]
fn strip_optional_scheme_handles_multibyte_utf8_without_panic() {
    assert_eq!(strip_optional_scheme("服务器"), "服务器");
    assert_eq!(strip_optional_scheme("测试服务器"), "测试服务器");
    assert_eq!(strip_optional_scheme("12。34。56"), "12。34。56");
    assert_eq!(strip_optional_scheme("HTTP://服务器"), "服务器");
    assert_eq!(strip_optional_scheme("https://测试"), "测试");
    assert_eq!(strip_optional_scheme("TCP://12。34"), "12。34");
}

#[test]
fn format_and_parse_device_id_roundtrip() {
    assert_eq!(format_device_id("604928235"), "604 928 235");
    assert_eq!(format_device_id("short"), "short");

    assert_eq!(
        parse_device_id_input("604928235"),
        Some("604928235".to_string())
    );
    assert_eq!(
        parse_device_id_input("604 928 235"),
        Some("604928235".to_string())
    );
    assert_eq!(
        parse_device_id_input("  604-928-235  "),
        Some("604928235".to_string())
    );
    // Unicode 空白（NBSP / Tab / 全角空格）与前端 JS 保持一致
    assert_eq!(
        parse_device_id_input("604\u{00A0}928\t235"),
        Some("604928235".to_string())
    );
    assert_eq!(
        parse_device_id_input("604\u{3000}928\u{3000}235"),
        Some("604928235".to_string())
    );
    assert_eq!(
        parse_device_id_input("100000000"),
        Some("100000000".to_string())
    );
    assert_eq!(
        parse_device_id_input("999999999"),
        Some("999999999".to_string())
    );

    for bad in [
        "",
        "   ",
        "000000000",
        "000 000 000",
        "000-000-000",
        "012345678",
        "012 345 678",
        "099999999",
        "12345678",
        "1234567890",
        "60492823a",
        "127.0.0.1:9901",
        "RC-8492-3310",
    ] {
        assert_eq!(
            parse_device_id_input(bad),
            None,
            "expected None for {bad:?}"
        );
    }
}

#[test]
fn generate_device_key_produces_unique_64_hex_chars() {
    let k1 = generate_device_key();
    let k2 = generate_device_key();
    assert_eq!(k1.len(), 64);
    assert_eq!(k2.len(), 64);
    assert!(k1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_ne!(k1, k2);
}

#[test]
fn load_and_save_config_atomic_roundtrip() {
    let mut suffix = [0u8; 6];
    OsRng.fill_bytes(&mut suffix);
    let dir = std::env::temp_dir().join(format!(
        "rc-ui-server-cfg-test-{}",
        encode_hex_lower(&suffix)
    ));
    let path = dir.join("nested").join("server.json");

    // Missing file falls back to sane default with fresh key.
    let initial = load_from_path(&path);
    assert!(!initial.enabled);
    assert_eq!(initial.signal_port, DEFAULT_SIGNAL_PORT);
    assert_eq!(initial.relay_port, DEFAULT_RELAY_PORT);
    assert_eq!(initial.device_key.len(), 64);

    let cfg = ServerConfig {
        enabled: true,
        server_host: "172.16.1.2".to_string(),
        signal_port: 21116,
        relay_port: 21117,
        api_port: 21118,
        use_https: true,
        ca_fingerprint_sha256: Some("aa".repeat(32)),
        ca_cert_pem: Some(
            "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----".to_string(),
        ),
        server_auth_pubkey_hex: Some("bb".repeat(32)),
        device_key: generate_device_key(),
        cached_device_id: Some("604928235".to_string()),
    };
    save_to_path(&path, &cfg).expect("save_to_path must succeed");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let loaded = load_from_path(&path);
    assert_eq!(loaded, cfg);

    // Corrupted JSON falls back cleanly without panicking.
    fs::write(&path, b"{not valid json").unwrap();
    let recovered = load_from_path(&path);
    assert!(!recovered.enabled);
    assert_eq!(recovered.device_key.len(), 64);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn load_from_path_regenerates_invalid_device_key_and_clears_cached_id() {
    let mut suffix = [0u8; 6];
    OsRng.fill_bytes(&mut suffix);
    let dir =
        std::env::temp_dir().join(format!("rc-ui-server-cfg-m5-{}", encode_hex_lower(&suffix)));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("server.json");

    // 1) 空白 device_key -> 重新生成并清空 cached_device_id
    let cases = [
        "   ".to_string(),
        "a".repeat(257),
        "abc\ndef".to_string(),
        "abc\0def".to_string(),
        "abc\x1bdef".to_string(),
    ];
    for bad_key in cases {
        let payload = serde_json::json!({
            "enabled": true,
            "server_host": "172.16.1.2",
            "signal_port": 21116,
            "relay_port": 21117,
            "device_key": bad_key,
            "cached_device_id": "604928235",
        });
        fs::write(&path, serde_json::to_vec(&payload).unwrap()).unwrap();
        let loaded = load_from_path(&path);
        assert_eq!(loaded.device_key.len(), 64);
        assert_eq!(loaded.cached_device_id, None);
    }

    // 2) 合法 device_key 带首尾空格 -> 裁剪后保留并保留 cached_device_id
    let ok_key = generate_device_key();
    let payload = serde_json::json!({
        "enabled": true,
        "server_host": "172.16.1.2",
        "signal_port": 21116,
        "relay_port": 21117,
        "device_key": format!("  {ok_key}  "),
        "cached_device_id": "604 928 235",
    });
    fs::write(&path, serde_json::to_vec(&payload).unwrap()).unwrap();
    let loaded = load_from_path(&path);
    assert_eq!(loaded.device_key, ok_key);
    assert_eq!(loaded.cached_device_id.as_deref(), Some("604928235"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn status_snapshot_serializes_with_camel_case_and_snake_case_state() {
    let rev = next_status_revision();
    let snap = ServerStatusSnapshot {
        enabled: true,
        server_host: "172.16.1.2".to_string(),
        signal_port: 21116,
        relay_port: 21117,
        state: ServerConnectionState::Connected,
        device_id: Some("604928235".to_string()),
        device_id_formatted: Some("604 928 235".to_string()),
        error_message: None,
        ui_error: None,
        signal_addr: Some("172.16.1.2:21116".to_string()),
        relay_addr: Some("172.16.1.2:21117".to_string()),
        revision: rev,
    };
    let v = serde_json::to_value(&snap).unwrap();
    assert_eq!(v["enabled"], true);
    assert_eq!(v["serverHost"], "172.16.1.2");
    assert_eq!(v["signalPort"], 21116);
    assert_eq!(v["relayPort"], 21117);
    assert_eq!(v["state"], "connected");
    assert_eq!(v["deviceId"], "604928235");
    assert_eq!(v["deviceIdFormatted"], "604 928 235");
    assert!(v["errorMessage"].is_null());
    assert_eq!(v["signalAddr"], "172.16.1.2:21116");
    assert_eq!(v["relayAddr"], "172.16.1.2:21117");
    assert_eq!(v["revision"], rev);

    // 旧 JSON 缺省 revision 时反序列化为 0
    let legacy = serde_json::json!({
        "enabled": false,
        "serverHost": "",
        "signalPort": 21116,
        "relayPort": 21117,
        "state": "disabled",
        "deviceId": null,
        "deviceIdFormatted": null,
        "errorMessage": null,
        "signalAddr": null,
        "relayAddr": null,
    });
    let parsed: ServerStatusSnapshot = serde_json::from_value(legacy).unwrap();
    assert_eq!(parsed.revision, 0);

    // disabled_snapshot 分配严格单调递增的 revision
    let cfg = ServerConfig::default();
    let d1 = cfg.disabled_snapshot();
    let d2 = cfg.disabled_snapshot();
    assert!(d1.revision > rev);
    assert!(d2.revision > d1.revision);
}

#[test]
fn legacy_server_json_deserializes_with_new_defaults_and_helpers() {
    let legacy_json = serde_json::json!({
        "enabled": true,
        "server_host": "172.16.1.2",
        "signal_port": 21116,
        "relay_port": 21117,
        "device_key": generate_device_key(),
        "cached_device_id": "604928235"
    });
    let mut cfg: ServerConfig = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(cfg.api_port, DEFAULT_API_PORT);
    assert!(cfg.use_https);
    assert_eq!(cfg.ca_fingerprint_sha256, None);
    assert_eq!(cfg.ca_cert_pem, None);
    assert_eq!(cfg.server_auth_pubkey_hex, None);
    assert!(
        !cfg.is_configured(),
        "HTTPS config without anchored ca_cert_pem must require server probe"
    );
    cfg.ca_cert_pem =
        Some("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n".to_string());
    assert!(cfg.is_configured());
    assert_eq!(cfg.api_addr().as_deref(), Some("172.16.1.2:21118"));
    assert_eq!(
        cfg.api_base_url().as_deref(),
        Some("https://172.16.1.2:21118")
    );

    let disabled = ServerConfig {
        enabled: false,
        server_host: "172.16.1.2".to_string(),
        ..ServerConfig::default()
    };
    assert!(!disabled.is_configured());

    let blank_host = ServerConfig {
        enabled: true,
        server_host: "   ".to_string(),
        ..ServerConfig::default()
    };
    assert!(!blank_host.is_configured());
    assert_eq!(blank_host.api_addr(), None);
    assert_eq!(blank_host.api_base_url(), None);
}

#[test]
fn forced_https_rejects_plaintext_in_config_and_auth_client() {
    // 1) JSON 中显式写入 use_https: false 反序列化后强制归一为 true
    let raw = serde_json::json!({
        "enabled": true,
        "server_host": "172.16.1.2",
        "signal_port": 21116,
        "relay_port": 21117,
        "api_port": 21118,
        "use_https": false,
        "ca_cert_pem": "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"
    });
    let deserialized: ServerConfig = serde_json::from_value(raw).unwrap();
    assert!(deserialized.use_https);
    assert_eq!(
        deserialized.api_base_url().as_deref(),
        Some("https://172.16.1.2:21118")
    );

    // 2) 内存中构造 use_https: false 时，is_configured() 为 false，api_base_url() 仍为 https://，
    //    AuthHttpClient::new / from_server_config 直接 fail-closed 返回 Tls 错误
    let mem_plain = ServerConfig {
        enabled: true,
        server_host: "172.16.1.2".to_string(),
        use_https: false,
        ca_cert_pem: Some(
            "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n".to_string(),
        ),
        ..ServerConfig::default()
    };
    assert!(!mem_plain.is_configured());
    assert_eq!(
        mem_plain.api_base_url().as_deref(),
        Some("https://172.16.1.2:21118")
    );
    assert!(matches!(
        crate::auth_client::AuthHttpClient::from_server_config(&mem_plain),
        Err(crate::auth_client::AuthClientError::Tls(_))
    ));
    assert!(matches!(
        crate::auth_client::AuthHttpClient::new("172.16.1.2", 21118, false, None),
        Err(crate::auth_client::AuthClientError::Tls(_))
    ));

    // 3) 持久化落盘时也会把内存中 use_https: false 强制归一为 true
    let dir = std::env::temp_dir().join(format!(
        "rc-server-cfg-forced-https-{}",
        generate_device_key().get(..8).unwrap_or("0")
    ));
    let path = dir.join("server_config.json");
    save_to_path(&path, &mem_plain).unwrap();
    let on_disk_raw = std::fs::read_to_string(&path).unwrap();
    let on_disk_val: serde_json::Value = serde_json::from_str(&on_disk_raw).unwrap();
    assert_eq!(on_disk_val["use_https"], serde_json::json!(true));
    let reloaded = load_from_path(&path);
    assert!(reloaded.use_https);
    let _ = std::fs::remove_dir_all(&dir);
}
