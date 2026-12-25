use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::cert_manager::CertManager;
use crate::server_config::ServerConfig;

use super::super::types::{HardwareWireFields, RequestWithHardware};
use super::super::{
    parse_rfc3339_unix_sec, AuthClientError, AuthHttpClient, AuthSessionManager, BindDeviceRequest,
    DeviceRegisterRequest, DeviceRegisterResponse, LoginRequest, MyDeviceInfo, RegisterRequest,
    UpdateDeviceRequest,
};
use super::{make_test_pki, spawn_mock_server, temp_test_dir};

#[test]
fn rfc3339_parser_handles_utc_fractions_and_offsets() {
    assert_eq!(parse_rfc3339_unix_sec("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(
        parse_rfc3339_unix_sec("2026-11-30T09:00:00Z"),
        Some(1_796_029_200)
    );
    assert_eq!(
        parse_rfc3339_unix_sec("2026-11-30T09:00:00.123456Z"),
        Some(1_796_029_200)
    );
    assert_eq!(
        parse_rfc3339_unix_sec("2026-11-30T17:00:00+08:00"),
        Some(1_796_029_200)
    );
    assert_eq!(parse_rfc3339_unix_sec("invalid"), None);
}

#[test]
fn https_probe_tofu_chunked_and_fingerprint_pinning_work() {
    let uid = "550e8400-e29b-41d4-a716-446655440000";
    let did = "604928235";
    let (ca_pem, ca_fp, srv_der, srv_pk8, _) = make_test_pki(uid, did);

    let provider = Arc::new(rc_net::mtls::ring_crypto_provider());
    let tls_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(srv_der)],
                PrivateKeyDer::Pkcs8(srv_pk8.into()),
            )
            .unwrap(),
    );

    let ca_pem_srv = ca_pem.clone();
    let ca_fp_srv = ca_fp.clone();
    let server = spawn_mock_server(Some(tls_cfg), move |method, path, _, _| {
        match (method, path) {
            ("GET", "/api/v1/pki/ca") => (
                200,
                true, // 同时测 Transfer-Encoding: chunked 解析
                serde_json::to_vec(&serde_json::json!({
                    "ca_cert_pem": ca_pem_srv,
                    "ca_fingerprint_sha256": ca_fp_srv,
                    "auth_pubkey_hex": "aa".repeat(32),
                }))
                .unwrap(),
            ),
            ("GET", "/api/v1/health") => (
                200,
                false,
                serde_json::to_vec(&serde_json::json!({
                    "status": "ok",
                    "postgres": "ok",
                    "ephemeral_backend": "memory",
                    "relay_engine": "tokio",
                    "uptime_sec": 42,
                    "version": "0.1.0",
                    "tls_enabled": true,
                    "ca_fingerprint_sha256": ca_fp_srv,
                    "allow_registration": true,
                    "cache_backend": "memory",
                }))
                .unwrap(),
            ),
            ("GET", "/api/v1/auth/config") => (
                200,
                false,
                serde_json::to_vec(&serde_json::json!({ "allow_registration": false })).unwrap(),
            ),
            _ => (404, false, b"{}".to_vec()),
        }
    });

    let client = AuthHttpClient::new("127.0.0.1", server.port, true, None).unwrap();
    let probe = client
        .probe_server(Some(&ca_fp))
        .expect("TOFU probe with matching fingerprint must succeed");
    assert_eq!(probe.health.status, "ok");
    assert!(probe.health.tls_enabled);
    assert!(!probe.allow_registration);
    assert_eq!(
        probe.ca_bundle.as_ref().unwrap().ca_fingerprint_sha256,
        ca_fp
    );
    assert!(probe.tls_leaf_fingerprint_sha256.is_some());

    // 错误指纹必须被拒
    let err = client.probe_server(Some(&"ff".repeat(32))).unwrap_err();
    assert!(matches!(err, AuthClientError::Tls(_)));
}

#[test]
fn my_device_info_allow_remote_control_serde_and_patch_request() {
    // 1. Legacy server omits allow_remote_control -> android/ios => false, macos/windows => true
    let legacy_android: MyDeviceInfo = serde_json::from_value(serde_json::json!({
        "device_id": "100000001",
        "os": "android",
        "allow_remote_assist": false
    }))
    .unwrap();
    assert!(!legacy_android.allow_remote_control);
    assert!(!legacy_android.wol_capable);
    let ser_android = serde_json::to_value(&legacy_android).unwrap();
    assert_eq!(ser_android["allow_remote_control"], false);
    assert_eq!(ser_android["wol_capable"], false);

    let legacy_ios: MyDeviceInfo = serde_json::from_value(serde_json::json!({
        "device_id": "100000002",
        "os": "iOS 18",
        "allow_remote_assist": false
    }))
    .unwrap();
    assert!(!legacy_ios.allow_remote_control);

    let legacy_macos: MyDeviceInfo = serde_json::from_value(serde_json::json!({
        "device_id": "100000003",
        "os": "macos",
        "allow_remote_assist": false
    }))
    .unwrap();
    assert!(legacy_macos.allow_remote_control);
    let ser_macos = serde_json::to_value(&legacy_macos).unwrap();
    assert_eq!(ser_macos["allow_remote_control"], true);

    // 2. New server explicit allow_remote_control overrides OS default
    let enabled_android: MyDeviceInfo = serde_json::from_value(serde_json::json!({
        "device_id": "100000004",
        "os": "android",
        "allow_remote_assist": false,
        "allow_remote_control": true
    }))
    .unwrap();
    assert!(enabled_android.allow_remote_control);

    let disabled_macos: MyDeviceInfo = serde_json::from_value(serde_json::json!({
        "device_id": "100000005",
        "os": "macos",
        "allow_remote_assist": false,
        "allow_remote_control": false,
        "wol_capable": true
    }))
    .unwrap();
    assert!(!disabled_macos.allow_remote_control);
    assert!(disabled_macos.wol_capable);
    assert_eq!(
        serde_json::to_value(&disabled_macos).unwrap()["wol_capable"],
        true
    );

    // 3. UpdateDeviceRequest skips None fields
    let patch_only_rc = serde_json::to_value(&UpdateDeviceRequest {
        allow_remote_control: Some(true),
        ..UpdateDeviceRequest::default()
    })
    .unwrap();
    assert_eq!(
        patch_only_rc,
        serde_json::json!({ "allow_remote_control": true })
    );

    // 4. AuthHttpClient::set_device_allow_remote_control sends PATCH /api/v1/me/devices/{id}
    let server = spawn_mock_server(None, |method, path, headers, body| {
        assert_eq!(method, "PATCH");
        assert_eq!(path, "/api/v1/me/devices/604928235");
        assert_eq!(
            headers.get("authorization").map(String::as_str),
            Some("Bearer acc-patch-test")
        );
        let req_json: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_eq!(
            req_json,
            serde_json::json!({ "allow_remote_control": true })
        );
        (
            200,
            false,
            serde_json::to_vec(&serde_json::json!({
                "device": {
                    "device_id": "604928235",
                    "formatted_id": "604 928 235",
                    "hostname": "Pixel",
                    "os": "android",
                    "allow_remote_assist": false,
                    "allow_remote_control": true
                }
            }))
            .unwrap(),
        )
    });
    let ca_pem = crate::test_pki::shared_pki().ca_pem.clone();
    let client = AuthHttpClient::new("127.0.0.1", server.port, true, Some(ca_pem)).unwrap();
    let updated = client
        .set_device_allow_remote_control("acc-patch-test", "604 928 235", true)
        .expect("set_device_allow_remote_control must succeed");
    assert_eq!(updated.device_id, "604928235");
    assert_eq!(updated.os, "android");
    assert!(updated.allow_remote_control);
    assert!(!updated.allow_remote_assist);
}

#[test]
fn hardware_info_wire_compat_in_requests_and_my_devices() {
    use crate::platform::{
        lock_test_device_hardware_info, DeviceHardwareInfo, MAX_CPU_MODEL_BYTES,
        MAX_GPU_MODEL_BYTES, MAX_MAC_ADDRESS_BYTES, MAX_OS_VERSION_BYTES, MAX_TOTAL_MEMORY_MB,
    };

    let hw_guard = lock_test_device_hardware_info();
    let hw_keys = [
        "cpu_model",
        "mac_address",
        "total_memory_mb",
        "os_version",
        "gpu_model",
    ];

    // 1. 请求结构体与 Wire 包装空值/0 值通过 skip_serializing_if 自动省略（保持旧服务端兼容性）
    let empty_wire = serde_json::to_value(&RequestWithHardware {
        base: &LoginRequest {
            email: "a@b.com".into(),
            password: "pw".into(),
            ..LoginRequest::default()
        },
        hardware: HardwareWireFields {
            cpu_model: Some("   ".into()),
            mac_address: Some(String::new()),
            total_memory_mb: Some(0),
            os_version: None,
            gpu_model: Some(String::new()),
        },
    })
    .unwrap();
    for key in hw_keys {
        assert!(
            empty_wire.get(key).is_none(),
            "RequestWithHardware 空字段 {key} 不应被序列化"
        );
    }

    let empty_dev_reg = serde_json::to_value(&DeviceRegisterRequest {
        device_key: "k".repeat(64),
        total_memory_mb: Some(0),
        ..DeviceRegisterRequest::default()
    })
    .unwrap();
    for key in hw_keys {
        assert!(
            empty_dev_reg.get(key).is_none(),
            "DeviceRegisterRequest 空字段 {key} 不应被序列化"
        );
    }

    // 2. MyDeviceInfo & DeviceRegisterResponse 解析新字段（含 Default、完整值、缺省字段与 null 容错）
    assert_eq!(MyDeviceInfo::default().total_memory_mb, 0);
    assert_eq!(DeviceRegisterResponse::default().total_memory_mb, 0);

    let legacy_dev: MyDeviceInfo = serde_json::from_value(serde_json::json!({
        "device_id": "604928235",
        "hostname": "old-mac",
        "os": "macos",
        "allow_remote_assist": false
    }))
    .unwrap();
    assert_eq!(legacy_dev.cpu_model, "");
    assert_eq!(legacy_dev.mac_address, "");
    assert_eq!(legacy_dev.total_memory_mb, 0);
    assert_eq!(legacy_dev.os_version, "");
    assert_eq!(legacy_dev.gpu_model, "");

    let null_hw_dev: MyDeviceInfo = serde_json::from_value(serde_json::json!({
        "device_id": "604928236",
        "hostname": "null-mac",
        "os": "macos",
        "cpu_model": null,
        "mac_address": null,
        "total_memory_mb": null,
        "os_version": null,
        "gpu_model": null
    }))
    .unwrap();
    assert_eq!(null_hw_dev.cpu_model, "");
    assert_eq!(null_hw_dev.total_memory_mb, 0);

    let full_hw_dev: MyDeviceInfo = serde_json::from_value(serde_json::json!({
        "device_id": "604928237",
        "hostname": "m3-mac",
        "os": "macos",
        "cpu_model": "Apple M3 Max",
        "mac_address": "aa:bb:cc:dd:ee:ff",
        "total_memory_mb": 32768,
        "os_version": "macOS 15.1",
        "gpu_model": "Apple M3 Max"
    }))
    .unwrap();
    assert_eq!(full_hw_dev.cpu_model, "Apple M3 Max");
    assert_eq!(full_hw_dev.mac_address, "aa:bb:cc:dd:ee:ff");
    assert_eq!(full_hw_dev.total_memory_mb, 32768);
    assert_eq!(full_hw_dev.os_version, "macOS 15.1");
    assert_eq!(full_hw_dev.gpu_model, "Apple M3 Max");

    let legacy_dev_reg: DeviceRegisterResponse = serde_json::from_value(serde_json::json!({
        "device_id": "604928238",
        "hostname": "old-dev-reg",
        "os": "linux"
    }))
    .unwrap();
    assert_eq!(legacy_dev_reg.cpu_model, "");
    assert_eq!(legacy_dev_reg.mac_address, "");
    assert_eq!(legacy_dev_reg.total_memory_mb, 0);
    assert_eq!(legacy_dev_reg.os_version, "");
    assert_eq!(legacy_dev_reg.gpu_model, "");

    let null_dev_reg: DeviceRegisterResponse = serde_json::from_value(serde_json::json!({
        "device_id": "604928239",
        "cpu_model": null,
        "mac_address": null,
        "total_memory_mb": null,
        "os_version": null,
        "gpu_model": null
    }))
    .unwrap();
    assert_eq!(null_dev_reg.cpu_model, "");
    assert_eq!(null_dev_reg.mac_address, "");
    assert_eq!(null_dev_reg.total_memory_mb, 0);
    assert_eq!(null_dev_reg.os_version, "");
    assert_eq!(null_dev_reg.gpu_model, "");

    // 3. 登录、注册、绑定设备、/api/v1/devices/register 与 AuthSessionManager::{login, register}
    //    自动附带 platform::device_hardware_info()，并在空值或无 device_key 时省略，脏值自动清洗截断
    let recorded = Arc::new(Mutex::new(Vec::<(String, serde_json::Value)>::new()));
    let recorded_srv = Arc::clone(&recorded);

    let server = spawn_mock_server(None, move |method, path, _headers, body| {
        let req_json: serde_json::Value = if body.is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_slice(body).unwrap()
        };
        recorded_srv
            .lock()
            .unwrap()
            .push((format!("{method} {path}"), req_json.clone()));
        match (method, path) {
            ("POST", "/api/v1/auth/register") | ("POST", "/api/v1/auth/login") => (
                200,
                false,
                serde_json::to_vec(&serde_json::json!({
                    "access_token": "acc-hw",
                    "refresh_token": "ref-hw",
                    "expires_in_sec": 900,
                    "user": {
                        "id": "u-hw",
                        "email": "alice@example.com",
                        "display_name": "Alice",
                        "role": "user",
                        "status": "active"
                    },
                    "device": {
                        "device_id": "604928237",
                        "hostname": "m3-mac",
                        "os": "macos",
                        "cpu_model": "Apple M3 Max",
                        "mac_address": "aa:bb:cc:dd:ee:ff",
                        "total_memory_mb": 65536,
                        "os_version": "macOS 15.2",
                        "gpu_model": "Apple M3 Max (40-core)"
                    }
                }))
                .unwrap(),
            ),
            ("POST", "/api/v1/me/devices/bind") => (
                200,
                false,
                serde_json::to_vec(&serde_json::json!({
                    "device": {
                        "device_id": "604928237",
                        "hostname": "m3-mac",
                        "os": "macos",
                        "cpu_model": "Apple M3 Max",
                        "mac_address": "aa:bb:cc:dd:ee:ff",
                        "total_memory_mb": 65536,
                        "os_version": "macOS 15.2",
                        "gpu_model": "Apple M3 Max (40-core)"
                    }
                }))
                .unwrap(),
            ),
            ("POST", "/api/v1/devices/register") => (
                200,
                false,
                serde_json::to_vec(&serde_json::json!({
                    "device_id": "604928237",
                    "formatted_id": "604 928 237",
                    "device_key": req_json["device_key"],
                    "hostname": "m3-mac",
                    "os": "macos",
                    "cpu_model": "Apple M3 Max",
                    "mac_address": "aa:bb:cc:dd:ee:ff",
                    "total_memory_mb": 65536,
                    "os_version": "macOS 15.2",
                    "gpu_model": "Apple M3 Max (40-core)"
                }))
                .unwrap(),
            ),
            ("GET", "/api/v1/me/devices") => (
                200,
                false,
                serde_json::to_vec(&serde_json::json!({
                    "devices": [{
                        "device_id": "604928237",
                        "formatted_id": "604 928 237",
                        "hostname": "m3-mac",
                        "os": "macos",
                        "cpu_model": "Apple M3 Max",
                        "mac_address": "aa:bb:cc:dd:ee:ff",
                        "total_memory_mb": 65536,
                        "os_version": "macOS 15.2",
                        "gpu_model": "Apple M3 Max (40-core)",
                        "allow_remote_assist": false
                    }]
                }))
                .unwrap(),
            ),
            _ => (404, false, b"{}".to_vec()),
        }
    });

    let hw = DeviceHardwareInfo {
        cpu_model: "Apple M3 Max".into(),
        mac_address: "aa:bb:cc:dd:ee:ff".into(),
        total_memory_mb: 65536,
        os_version: "macOS 15.2".into(),
        gpu_model: "Apple M3 Max (40-core)".into(),
    };
    hw_guard.set(Some(hw));

    let ca_pem = crate::test_pki::shared_pki().ca_pem.clone();
    let client = AuthHttpClient::new("127.0.0.1", server.port, true, Some(ca_pem)).unwrap();
    let reg_resp = client
        .register(&RegisterRequest {
            email: "alice@example.com".into(),
            password: "pw".into(),
            device_key: Some("k".repeat(64)),
            ..RegisterRequest::default()
        })
        .unwrap();
    assert_eq!(reg_resp.device.as_ref().unwrap().cpu_model, "Apple M3 Max");

    let login_resp = client
        .login(&LoginRequest {
            email: "alice@example.com".into(),
            password: "pw".into(),
            device_key: Some("k".repeat(64)),
            ..LoginRequest::default()
        })
        .unwrap();
    assert_eq!(
        login_resp.device.as_ref().unwrap().cpu_model,
        "Apple M3 Max"
    );

    let bound = client
        .bind_device(
            "acc-hw",
            &BindDeviceRequest {
                device_key: "k".repeat(64),
                hostname: Some("m3-mac".into()),
                os: Some("macos".into()),
                ..BindDeviceRequest::default()
            },
        )
        .unwrap();
    assert_eq!(bound.total_memory_mb, 65536);

    let dev_reg = client
        .register_device(&DeviceRegisterRequest {
            device_key: "k".repeat(64),
            hostname: Some("m3-mac".into()),
            os: Some("macos".into()),
            ..DeviceRegisterRequest::default()
        })
        .unwrap();
    assert_eq!(dev_reg.os_version, "macOS 15.2");
    assert_eq!(dev_reg.gpu_model, "Apple M3 Max (40-core)");

    let devices = client.list_my_devices("acc-hw").unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].cpu_model, "Apple M3 Max");
    assert_eq!(devices[0].mac_address, "aa:bb:cc:dd:ee:ff");
    assert_eq!(devices[0].total_memory_mb, 65536);
    assert_eq!(devices[0].os_version, "macOS 15.2");
    assert_eq!(devices[0].gpu_model, "Apple M3 Max (40-core)");

    // AuthSessionManager::{register, login} 自动附带硬件信息
    let dir = temp_test_dir("auth_mgr_hw");
    let cert_mgr = Arc::new(CertManager::load_or_init(dir.join("certs")).unwrap());
    let cfg = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".into(),
        api_port: server.port,
        use_https: true,
        ca_cert_pem: Some(crate::test_pki::shared_pki().ca_pem.clone()),
        device_key: "d".repeat(64),
        ..ServerConfig::default()
    };
    let mgr = AuthSessionManager::new(cfg, dir.join("auth.json"), cert_mgr);
    mgr.register(
        "alice@example.com",
        "pw",
        Some("Alice"),
        Some("m3-mac"),
        Some("macos"),
    )
    .unwrap();
    mgr.login("alice@example.com", "pw", Some("m3-mac"), Some("macos"))
        .unwrap();

    {
        let reqs = recorded.lock().unwrap();
        let hw_requests: Vec<&serde_json::Value> = reqs
            .iter()
            .filter(|(op, _)| op.starts_with("POST "))
            .map(|(_, body)| body)
            .collect();
        assert_eq!(hw_requests.len(), 6);
        for body in hw_requests {
            assert_eq!(body["cpu_model"], "Apple M3 Max");
            assert_eq!(body["mac_address"], "aa:bb:cc:dd:ee:ff");
            assert_eq!(body["total_memory_mb"], 65536);
            assert_eq!(body["os_version"], "macOS 15.2");
            assert_eq!(body["gpu_model"], "Apple M3 Max (40-core)");
        }
    }

    // 3b. 无 device_key 的登录/注册不附带硬件字段；空硬件信息不发送空字段
    recorded.lock().unwrap().clear();
    client
        .register(&RegisterRequest {
            email: "alice@example.com".into(),
            password: "pw".into(),
            device_key: None,
            ..RegisterRequest::default()
        })
        .unwrap();
    client
        .login(&LoginRequest {
            email: "alice@example.com".into(),
            password: "pw".into(),
            device_key: None,
            ..LoginRequest::default()
        })
        .unwrap();
    hw_guard.set(None);
    client
        .login(&LoginRequest {
            email: "alice@example.com".into(),
            password: "pw".into(),
            device_key: Some("k".repeat(64)),
            ..LoginRequest::default()
        })
        .unwrap();
    client
        .bind_device(
            "acc-hw",
            &BindDeviceRequest {
                device_key: "k".repeat(64),
                ..BindDeviceRequest::default()
            },
        )
        .unwrap();
    client
        .register_device(&DeviceRegisterRequest {
            device_key: "k".repeat(64),
            ..DeviceRegisterRequest::default()
        })
        .unwrap();
    {
        let reqs = recorded.lock().unwrap();
        assert_eq!(reqs.len(), 5);
        for (op, body) in reqs.iter() {
            for key in hw_keys {
                assert!(
                    body.get(key).is_none(),
                    "{op} 在无 device_key 或空硬件信息时不应携带 {key}"
                );
            }
        }
    }

    // 3c. 脏硬件元数据（控制字符/NUL/超长 UTF-8/u64::MAX）在平台钩子与 DeviceRegisterRequest 侧均被清洗与钳制
    recorded.lock().unwrap().clear();
    hw_guard.set(Some(DeviceHardwareInfo {
        cpu_model: format!("CPU\0\r\n {}", "中".repeat(50)),
        mac_address: format!("aa:bb:cc\n{}", "1".repeat(80)),
        total_memory_mb: u64::MAX,
        os_version: format!("OS\t\0 {}", "v".repeat(200)),
        gpu_model: format!("GPU\r\n {}", "g".repeat(200)),
    }));
    client
        .login(&LoginRequest {
            email: "alice@example.com".into(),
            password: "pw".into(),
            device_key: Some("k".repeat(64)),
            ..LoginRequest::default()
        })
        .unwrap();
    client
        .register_device(&DeviceRegisterRequest {
            device_key: "k".repeat(64),
            cpu_model: Some(format!("Direct\0\n {}", "x".repeat(200))),
            mac_address: Some(format!("00:11\r\n{}", "z".repeat(80))),
            total_memory_mb: Some(u64::MAX),
            os_version: Some(format!("DirectOS\n {}", "o".repeat(200))),
            gpu_model: Some(format!("DirectGPU\0 {}", "u".repeat(200))),
            ..DeviceRegisterRequest::default()
        })
        .unwrap();
    {
        let reqs = recorded.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        for (_, body) in reqs.iter() {
            let cpu = body["cpu_model"].as_str().unwrap();
            let mac = body["mac_address"].as_str().unwrap();
            let os_ver = body["os_version"].as_str().unwrap();
            let gpu = body["gpu_model"].as_str().unwrap();
            let mem = body["total_memory_mb"].as_u64().unwrap();
            assert!(!cpu.chars().any(char::is_control) && !cpu.contains('\0'));
            assert!(cpu.len() <= MAX_CPU_MODEL_BYTES);
            assert!(!mac.chars().any(char::is_control) && !mac.contains('\0'));
            assert!(mac.len() <= MAX_MAC_ADDRESS_BYTES);
            assert!(!os_ver.chars().any(char::is_control) && !os_ver.contains('\0'));
            assert!(os_ver.len() <= MAX_OS_VERSION_BYTES);
            assert!(!gpu.chars().any(char::is_control) && !gpu.contains('\0'));
            assert!(gpu.len() <= MAX_GPU_MODEL_BYTES);
            assert_eq!(mem, MAX_TOTAL_MEMORY_MB);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn my_device_info_deserializes_active_controllers_with_legacy_fallback() {
    let with_ctrls: MyDeviceInfo = serde_json::from_value(serde_json::json!({
        "device_id": "123456789",
        "in_session": true,
        "active_controllers": [{
            "session_id": "s-1",
            "controller_device_id": "111222333",
            "controller_device_name": "Alice Mac",
            "controller_os": "macos",
            "is_owner": true,
            "mode": "remote_control",
            "connected_at_ms": 1763800000000u64
        }]
    }))
    .expect("deserialize with active_controllers");
    assert!(with_ctrls.in_session);
    assert_eq!(with_ctrls.active_controllers.len(), 1);
    assert_eq!(with_ctrls.active_controllers[0].session_id, "s-1");
    assert!(with_ctrls.active_controllers[0].is_owner);

    let legacy_null: MyDeviceInfo = serde_json::from_value(serde_json::json!({
        "device_id": "123456789",
        "active_controllers": null
    }))
    .expect("deserialize with null active_controllers");
    assert!(legacy_null.active_controllers.is_empty());

    let legacy_missing: MyDeviceInfo = serde_json::from_value(serde_json::json!({
        "device_id": "123456789"
    }))
    .expect("deserialize without active_controllers");
    assert!(legacy_missing.active_controllers.is_empty());
    assert_eq!(legacy_missing.wol_reachable, None);
    assert!(legacy_missing.wol_reachability_reason.is_empty());
    assert!(!legacy_missing.power_control_capable);
    assert!(legacy_missing.lan_addrs.is_empty());
    assert!(legacy_missing.last_lan_addrs.is_empty());

    let with_wol_power: MyDeviceInfo = serde_json::from_value(serde_json::json!({
        "device_id": "123456789",
        "wol_capable": true,
        "wol_reachable": true,
        "wol_reachability_reason": "self_lan",
        "power_control_capable": true,
        "lan_addrs": ["192.168.1.20:50000"],
        "last_lan_addrs": ["192.168.1.20"]
    }))
    .expect("deserialize with wol_reachable and power_control_capable");
    assert_eq!(with_wol_power.wol_reachable, Some(true));
    assert_eq!(with_wol_power.wol_reachability_reason, "self_lan");
    assert!(with_wol_power.power_control_capable);
    assert_eq!(with_wol_power.lan_addrs, vec!["192.168.1.20:50000"]);
    assert_eq!(with_wol_power.last_lan_addrs, vec!["192.168.1.20"]);

    let null_fields: MyDeviceInfo = serde_json::from_value(serde_json::json!({
        "device_id": "123456789",
        "wol_reachable": null,
        "wol_reachability_reason": null,
        "power_control_capable": null,
        "lan_addrs": null,
        "last_lan_addrs": null
    }))
    .expect("deserialize with explicit nulls");
    assert_eq!(null_fields.wol_reachable, None);
    assert!(null_fields.wol_reachability_reason.is_empty());
    assert!(!null_fields.power_control_capable);
    assert!(null_fields.lan_addrs.is_empty());
    assert!(null_fields.last_lan_addrs.is_empty());
}

#[test]
fn http_request_extra_headers_validate_and_attach_device_id() {
    use super::super::tls_wire::build_http_request_with_headers;

    let ok = build_http_request_with_headers(
        "GET",
        "/api/v1/me/devices",
        "127.0.0.1:21118",
        Some("tok"),
        &[("X-RC-Device-Id", "111222333")],
        None,
    );
    let ok_str = String::from_utf8(ok).unwrap();
    assert!(ok_str.contains("X-RC-Device-Id: 111222333\r\n"));

    let crlf_injected = build_http_request_with_headers(
        "GET",
        "/api/v1/me/devices",
        "127.0.0.1:21118",
        None,
        &[("X-RC-Device-Id", "111\r\nInjected: yes")],
        None,
    );
    let crlf_str = String::from_utf8(crlf_injected).unwrap();
    assert!(!crlf_str.contains("Injected"));
    assert!(!crlf_str.contains("X-RC-Device-Id"));

    let bad_name = build_http_request_with_headers(
        "GET",
        "/api/v1/me/devices",
        "127.0.0.1:21118",
        None,
        &[("Bad Header", "111222333")],
        None,
    );
    let bad_name_str = String::from_utf8(bad_name).unwrap();
    assert!(!bad_name_str.contains("Bad Header"));

    // B-3: trailing CRLF before trim & non-ASCII bytes must be rejected
    let trailing_crlf = build_http_request_with_headers(
        "GET",
        "/api/v1/me/devices",
        "127.0.0.1:21118",
        None,
        &[("X-RC-Device-Id", "111222333\r\n")],
        None,
    );
    assert!(!String::from_utf8(trailing_crlf)
        .unwrap()
        .contains("X-RC-Device-Id"));

    let non_ascii = build_http_request_with_headers(
        "GET",
        "/api/v1/me/devices",
        "127.0.0.1:21118",
        None,
        &[("X-RC-Device-Id", "设备123")],
        None,
    );
    assert!(!String::from_utf8(non_ascii)
        .unwrap()
        .contains("X-RC-Device-Id"));
}

#[test]
fn resolve_cert_expiry_validates_device_cert_pem() {
    use super::super::tls_wire::resolve_cert_expiry_unix_sec;
    use super::super::types::IssuedDeviceCertResponse;

    let (_, _, _, _, valid_cert_pem) = make_test_pki("u-cert", "123456789");
    let make_resp = |cert_pem: &str, expires_at_unix_sec: Option<u64>, expires_at: &str| {
        IssuedDeviceCertResponse {
            serial_hex: "01".repeat(16),
            user_id: "u-cert".to_string(),
            device_id: "123456789".to_string(),
            fingerprint_sha256: "aa".repeat(32),
            cert_pem: cert_pem.to_string(),
            ca_cert_pem: String::new(),
            issued_at: "2026-12-09T00:00:00Z".to_string(),
            expires_at: expires_at.to_string(),
            expires_at_unix_sec,
        }
    };

    // 空串、纯乱码、空 PEM 块、截断/损坏 base64、私钥块均必须被拒绝（即便带有 expires_at_unix_sec）。
    for bad in [
        "",
        "   \r\n  ",
        "not a pem certificate",
        "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\n@@@invalid-base64@@@\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\nMIIB",
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
    ] {
        let err =
            resolve_cert_expiry_unix_sec(&make_resp(bad, Some(1_900_000_000), ""), 1_700_000_000)
                .expect_err("invalid device cert PEM must be rejected");
        assert!(
            matches!(err, AuthClientError::Tls(_)),
            "expected AuthClientError::Tls for {bad:?}, got {err:?}"
        );
    }

    // 合法 PEM 无过期时间时按 7 天兜底。
    let fallback =
        resolve_cert_expiry_unix_sec(&make_resp(&valid_cert_pem, None, ""), 1_700_000_000)
            .expect("valid PEM should fallback to 7 days");
    assert_eq!(fallback, 1_700_000_000 + 7 * 86_400);

    // 合法 PEM 带显式时间戳时返回显式值。
    let explicit = resolve_cert_expiry_unix_sec(
        &make_resp(&valid_cert_pem, Some(1_800_000_000), ""),
        1_700_000_000,
    )
    .expect("valid PEM with explicit expiry");
    assert_eq!(explicit, 1_800_000_000);

    // 合法 PEM 仅带 RFC3339 expires_at 时解析该时间而非走 7 天兜底。
    let rfc3339 = resolve_cert_expiry_unix_sec(
        &make_resp(&valid_cert_pem, None, "2026-12-16T00:00:00Z"),
        1_700_000_000,
    )
    .expect("valid PEM with RFC3339 expiry");
    assert_eq!(
        rfc3339,
        super::super::tls_wire::parse_rfc3339_unix_sec("2026-12-16T00:00:00Z").unwrap()
    );
}

#[test]
fn anchored_endpoints_fail_closed_before_tcp_dial_when_ca_cert_missing() {
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicBool::new(false));
    let accepted_bg = Arc::clone(&accepted);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let jh = thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            if listener.accept().is_ok() {
                accepted_bg.store(true, Ordering::Release);
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    // 1) AuthHttpClient::new(..., true, None) 在锚定接口上必须直接 fail-closed 且不拨号 TCP
    let client_direct = AuthHttpClient::new("127.0.0.1", port, true, None).unwrap();
    assert!(matches!(
        client_direct.fetch_auth_config(),
        Err(AuthClientError::Tls(_))
    ));
    assert!(matches!(
        client_direct.login(&LoginRequest {
            email: "a@example.com".to_string(),
            password: "secret".to_string(),
            device_key: None,
            hostname: None,
            os: None,
            app_version: None,
            arch: None,
            device_pubkey: None,
        }),
        Err(AuthClientError::Tls(_))
    ));

    // 2) AuthHttpClient::from_server_config(&cfg_without_ca) 同样 fail-closed 且不拨号 TCP
    let cfg_no_ca = ServerConfig {
        enabled: true,
        server_host: "127.0.0.1".to_string(),
        api_port: port,
        use_https: true,
        ca_cert_pem: None,
        ..ServerConfig::default()
    };
    let client_from_cfg = AuthHttpClient::from_server_config(&cfg_no_ca).unwrap();
    assert!(matches!(
        client_from_cfg.refresh("ref-tok"),
        Err(AuthClientError::Tls(_))
    ));

    stop.store(true, Ordering::Release);
    let _ = jh.join();
    assert!(
        !accepted.load(Ordering::Acquire),
        "anchored AuthHttpClient endpoints without ca_cert_pem must fail closed BEFORE dialing TCP"
    );
}
