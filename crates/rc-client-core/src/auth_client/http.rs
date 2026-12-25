use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection};
use serde::{Deserialize, Serialize};

use crate::server_config::{parse_device_id_input, ServerConfig};

use super::tls_wire::{
    build_anchored_tls_config, build_http_request, build_http_request_with_headers,
    connect_tcp_with_timeout, format_http_host_header, parse_api_error, parse_json_response,
    parse_server_name, sha256_hex, verify_ca_bundle_integrity, verify_captured_tls_against_ca,
    write_and_read_http, CapturedTlsChain, RawHttpResponse, TofuProbeCertVerifier,
};
use super::types::{
    fill_hardware_fields_from_platform, AuthClientError, AuthConfigResponse, AuthTokenResponse,
    AuthUserInfo, BindDeviceRequest, CaBundleResponse, DeviceRegisterRequest,
    DeviceRegisterResponse, HardwareWireFields, HealthStatusResponse, IssuedDeviceCertResponse,
    LoginRequest, MyDeviceInfo, RegisterRequest, RequestWithHardware, ServerProbeResult,
    UpdateDeviceRequest,
};

/// TCP 连接超时（5 秒）。
pub const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// TCP 读写超时（10 秒）。
pub const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// 同步轻量 HTTPS（TLS 1.3）API 客户端（全局强制加密，禁止明文 HTTP）。
#[derive(Debug, Clone)]
pub struct AuthHttpClient {
    server_host: String,
    api_port: u16,
    ca_cert_pem: Option<String>,
    connect_timeout: Duration,
    io_timeout: Duration,
    proxy: Option<crate::proxy::ProxyConfig>,
}

impl AuthHttpClient {
    /// 由 [`ServerConfig`] 构造客户端（`cfg.use_https == false` 时直接 fail-closed 拒绝）。
    pub fn from_server_config(cfg: &ServerConfig) -> Result<Self, AuthClientError> {
        if !cfg.use_https {
            return Err(AuthClientError::Tls(
                "已强制要求 HTTPS，禁止明文 HTTP 连接".to_string(),
            ));
        }
        let host = cfg.server_host.trim().to_string();
        if host.is_empty() {
            return Err(AuthClientError::Config("服务器地址不能为空".to_string()));
        }
        if cfg.api_port == 0 {
            return Err(AuthClientError::Config("API 端口不能为 0".to_string()));
        }
        Ok(Self {
            server_host: host,
            api_port: cfg.api_port,
            ca_cert_pem: cfg
                .ca_cert_pem
                .as_ref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            connect_timeout: HTTP_CONNECT_TIMEOUT,
            io_timeout: HTTP_IO_TIMEOUT,
            proxy: None,
        })
    }

    /// 显式指定连接参数构造客户端（`use_https == false` 时直接 fail-closed 拒绝）。
    pub fn new(
        server_host: impl Into<String>,
        api_port: u16,
        use_https: bool,
        ca_cert_pem: Option<String>,
    ) -> Result<Self, AuthClientError> {
        if !use_https {
            return Err(AuthClientError::Tls(
                "已强制要求 HTTPS，禁止明文 HTTP 连接".to_string(),
            ));
        }
        let host = server_host.into().trim().to_string();
        if host.is_empty() {
            return Err(AuthClientError::Config("服务器地址不能为空".to_string()));
        }
        if api_port == 0 {
            return Err(AuthClientError::Config("API 端口不能为 0".to_string()));
        }
        Ok(Self {
            server_host: host,
            api_port,
            ca_cert_pem: ca_cert_pem
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            connect_timeout: HTTP_CONNECT_TIMEOUT,
            io_timeout: HTTP_IO_TIMEOUT,
            proxy: None,
        })
    }

    /// 为本 HTTP 客户端绑定显式出站代理配置（覆盖进程级活跃代理配置）。
    pub fn with_proxy(mut self, proxy: crate::proxy::ProxyConfig) -> Self {
        self.proxy = Some(proxy);
        self
    }

    /// 动态设置或清除本 HTTP 客户端的显式出站代理配置（`None` 表示跟随进程级活跃代理配置）。
    pub fn set_proxy(&mut self, proxy: Option<crate::proxy::ProxyConfig>) {
        self.proxy = proxy;
    }

    fn effective_proxy(&self) -> crate::proxy::ProxyConfig {
        self.proxy
            .clone()
            .unwrap_or_else(crate::proxy::active_proxy_config)
    }

    /// 首次配置探测：拉取 `/api/v1/pki/ca` 与 `/api/v1/health`（及可选 `/api/v1/auth/config`）。
    ///
    /// - 当启用 HTTPS 且尚未锚定 `ca_cert_pem` 时，执行 TOFU 引导校验：
    ///   先通过 TLS 握手捕获对端证书链并获取 `/api/v1/pki/ca`，再校验 CA 指纹，
    ///   并用拉取到的 Root CA 反向验证对端 TLS 叶子证书链合法性，防止中间人投毒；
    /// - 若传入 `expected_ca_fingerprint_sha256`，则严格比对 CA 指纹。
    pub fn probe_server(
        &self,
        expected_ca_fingerprint_sha256: Option<&str>,
    ) -> Result<ServerProbeResult, AuthClientError> {
        let start = Instant::now();
        let expected_fp = expected_ca_fingerprint_sha256
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let (ca_bundle, leaf_fp, verified_client) = if let Some(ref anchored_pem) = self.ca_cert_pem
        {
            let ca: Option<CaBundleResponse> = match self.get_json("/api/v1/pki/ca", None) {
                Ok(bundle) => {
                    verify_ca_bundle_integrity(&bundle, expected_fp.as_deref())?;
                    Some(bundle)
                }
                Err(AuthClientError::Api { status: 404, .. }) => None,
                Err(err) => return Err(err),
            };
            let mut client = Self::new(
                self.server_host.clone(),
                self.api_port,
                true,
                Some(anchored_pem.clone()),
            )?;
            client.set_proxy(self.proxy.clone());
            (ca, None, client)
        } else {
            let (resp, captured) = self.execute_tofu_probe("GET", "/api/v1/pki/ca", None, None)?;
            let bundle: CaBundleResponse = parse_json_response(resp)?;
            verify_ca_bundle_integrity(&bundle, expected_fp.as_deref())?;
            verify_captured_tls_against_ca(&self.server_host, &captured, &bundle.ca_cert_pem)?;
            let leaf_fp = sha256_hex(&captured.end_entity_der);
            let mut client = Self::new(
                self.server_host.clone(),
                self.api_port,
                true,
                Some(bundle.ca_cert_pem.clone()),
            )?;
            client.set_proxy(self.proxy.clone());
            (Some(bundle), Some(leaf_fp), client)
        };

        let health: HealthStatusResponse = verified_client.get_json("/api/v1/health", None)?;
        let allow_registration = match verified_client.fetch_auth_config() {
            Ok(cfg) => cfg.allow_registration,
            Err(_) => health.allow_registration,
        };
        let latency_ms = start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;

        Ok(ServerProbeResult {
            health,
            ca_bundle,
            allow_registration,
            tls_leaf_fingerprint_sha256: leaf_fp,
            latency_ms,
        })
    }

    /// 拉取服务端 Root CA 与 Ed25519 鉴权公钥（`GET /api/v1/pki/ca`）。
    pub fn fetch_ca_bundle(&self) -> Result<CaBundleResponse, AuthClientError> {
        if self.ca_cert_pem.is_none() {
            let (resp, captured) = self.execute_tofu_probe("GET", "/api/v1/pki/ca", None, None)?;
            let bundle: CaBundleResponse = parse_json_response(resp)?;
            verify_ca_bundle_integrity(&bundle, None)?;
            verify_captured_tls_against_ca(&self.server_host, &captured, &bundle.ca_cert_pem)?;
            Ok(bundle)
        } else {
            let bundle: CaBundleResponse = self.get_json("/api/v1/pki/ca", None)?;
            verify_ca_bundle_integrity(&bundle, None)?;
            Ok(bundle)
        }
    }

    /// 查询认证公共配置（`GET /api/v1/auth/config`）。
    pub fn fetch_auth_config(&self) -> Result<AuthConfigResponse, AuthClientError> {
        self.get_json("/api/v1/auth/config", None)
    }

    /// 注册新用户（`POST /api/v1/auth/register`）。
    ///
    /// 当请求携带 `device_key` 时，自动在请求体附带 [`crate::platform::device_hardware_info`] 硬件字段。
    pub fn register(&self, req: &RegisterRequest) -> Result<AuthTokenResponse, AuthClientError> {
        if req
            .device_key
            .as_deref()
            .is_some_and(|k| !k.trim().is_empty())
        {
            let payload = RequestWithHardware {
                base: req,
                hardware: HardwareWireFields::from_platform(),
            };
            self.post_json("/api/v1/auth/register", None, &payload)
        } else {
            self.post_json("/api/v1/auth/register", None, req)
        }
    }

    /// 邮箱密码登录（`POST /api/v1/auth/login`）。
    ///
    /// 当请求携带 `device_key` 时，自动在请求体附带 [`crate::platform::device_hardware_info`] 硬件字段。
    pub fn login(&self, req: &LoginRequest) -> Result<AuthTokenResponse, AuthClientError> {
        if req
            .device_key
            .as_deref()
            .is_some_and(|k| !k.trim().is_empty())
        {
            let payload = RequestWithHardware {
                base: req,
                hardware: HardwareWireFields::from_platform(),
            };
            self.post_json("/api/v1/auth/login", None, &payload)
        } else {
            self.post_json("/api/v1/auth/login", None, req)
        }
    }

    /// 公共设备注册（`POST /api/v1/devices/register`），自动附带宿主硬件信息。
    pub fn register_device(
        &self,
        req: &DeviceRegisterRequest,
    ) -> Result<DeviceRegisterResponse, AuthClientError> {
        let mut payload = zeroize::Zeroizing::new(req.clone());
        let p = &mut *payload;
        fill_hardware_fields_from_platform(
            &mut p.cpu_model,
            &mut p.mac_address,
            &mut p.total_memory_mb,
            &mut p.os_version,
            &mut p.gpu_model,
        );
        self.post_json("/api/v1/devices/register", None, &*payload)
    }

    /// 原子轮换 Refresh Token（`POST /api/v1/auth/refresh`）。
    pub fn refresh(&self, refresh_token: &str) -> Result<AuthTokenResponse, AuthClientError> {
        #[derive(Serialize)]
        struct Body<'a> {
            refresh_token: &'a str,
        }
        self.post_json("/api/v1/auth/refresh", None, &Body { refresh_token })
    }

    /// 登出当前会话并吊销对应设备证书（`POST /api/v1/auth/logout`）。
    pub fn logout(
        &self,
        access_token: &str,
        refresh_token: Option<&str>,
        device_id: Option<&str>,
    ) -> Result<(), AuthClientError> {
        #[derive(Serialize)]
        struct Body<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            refresh_token: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            device_id: Option<&'a str>,
        }
        let _: serde_json::Value = self.post_json(
            "/api/v1/auth/logout",
            Some(access_token),
            &Body {
                refresh_token,
                device_id,
            },
        )?;
        Ok(())
    }

    /// 修改当前用户密码（`POST /api/v1/auth/change-password`）。
    pub fn change_password(
        &self,
        access_token: &str,
        current_password: &str,
        new_password: &str,
    ) -> Result<AuthTokenResponse, AuthClientError> {
        #[derive(Serialize)]
        struct Body<'a> {
            current_password: &'a str,
            new_password: &'a str,
        }
        self.post_json(
            "/api/v1/auth/change-password",
            Some(access_token),
            &Body {
                current_password,
                new_password,
            },
        )
    }

    /// 获取当前登录用户信息（`GET /api/v1/me`）。
    pub fn fetch_me(&self, access_token: &str) -> Result<AuthUserInfo, AuthClientError> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum MePayload {
            Wrapped { user: AuthUserInfo },
            Flat(AuthUserInfo),
        }
        let parsed: MePayload = self.get_json("/api/v1/me", Some(access_token))?;
        Ok(match parsed {
            MePayload::Wrapped { user } => user,
            MePayload::Flat(user) => user,
        })
    }

    /// 列出当前用户绑定的所有设备（`GET /api/v1/me/devices`）。
    pub fn list_my_devices(
        &self,
        access_token: &str,
    ) -> Result<Vec<MyDeviceInfo>, AuthClientError> {
        self.list_my_devices_for_device(access_token, None)
    }

    /// 列出当前用户绑定的所有设备（`GET /api/v1/me/devices`），可选附带已校验的本机 9 位设备码
    /// `X-RC-Device-Id` 请求头，供服务端精确区分 `lan_peer` 与 `self_lan` WoL 可达性。
    pub fn list_my_devices_for_device(
        &self,
        access_token: &str,
        local_device_id: Option<&str>,
    ) -> Result<Vec<MyDeviceInfo>, AuthClientError> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum DevicesPayload {
            Wrapped { devices: Vec<MyDeviceInfo> },
            List(Vec<MyDeviceInfo>),
        }
        let norm_did = local_device_id.and_then(parse_device_id_input);
        let extra_headers: Vec<(&str, &str)> = norm_did
            .as_deref()
            .map(|did| vec![("X-RC-Device-Id", did)])
            .unwrap_or_default();
        let resp = self.execute_with_headers(
            "GET",
            "/api/v1/me/devices",
            Some(access_token),
            &extra_headers,
            None,
        )?;
        let parsed: DevicesPayload = parse_json_response(resp)?;
        Ok(match parsed {
            DevicesPayload::Wrapped { devices } => devices,
            DevicesPayload::List(devices) => devices,
        })
    }

    /// 将设备绑定到当前登录账号（`POST /api/v1/me/devices/bind`），自动附带宿主硬件信息。
    pub fn bind_device(
        &self,
        access_token: &str,
        req: &BindDeviceRequest,
    ) -> Result<MyDeviceInfo, AuthClientError> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum BindPayload {
            Wrapped { device: MyDeviceInfo },
            Flat(MyDeviceInfo),
        }
        let payload = RequestWithHardware {
            base: req,
            hardware: HardwareWireFields::from_platform(),
        };
        let parsed: BindPayload =
            self.post_json("/api/v1/me/devices/bind", Some(access_token), &payload)?;
        Ok(match parsed {
            BindPayload::Wrapped { device } => device,
            BindPayload::Flat(device) => device,
        })
    }

    /// 修改已绑定设备的别名（`PATCH /api/v1/me/devices/{id}`）。
    pub fn rename_device(
        &self,
        access_token: &str,
        device_id: &str,
        alias: &str,
    ) -> Result<MyDeviceInfo, AuthClientError> {
        #[derive(Serialize)]
        struct Body<'a> {
            alias: &'a str,
        }
        let path = device_subpath(device_id)?;
        let resp: DevicePatchPayload =
            self.patch_json(&path, Some(access_token), &Body { alias })?;
        Ok(resp.into_device())
    }

    /// 按需增量更新已绑定设备的别名、远程协助或允许远控开关（`PATCH /api/v1/me/devices/{id}`）。
    pub fn update_device(
        &self,
        access_token: &str,
        device_id: &str,
        req: &UpdateDeviceRequest,
    ) -> Result<MyDeviceInfo, AuthClientError> {
        let path = device_subpath(device_id)?;
        let resp: DevicePatchPayload = self.patch_json(&path, Some(access_token), req)?;
        Ok(resp.into_device())
    }

    /// 更新已绑定设备的「允许他人远程协助」开关（`PATCH /api/v1/me/devices/{id}`）。
    pub fn set_device_allow_remote_assist(
        &self,
        access_token: &str,
        device_id: &str,
        allow_remote_assist: bool,
    ) -> Result<MyDeviceInfo, AuthClientError> {
        self.update_device(
            access_token,
            device_id,
            &UpdateDeviceRequest {
                allow_remote_assist: Some(allow_remote_assist),
                ..UpdateDeviceRequest::default()
            },
        )
    }

    /// 更新已绑定设备的「允许被远程控制（含本人自控）」开关（`PATCH /api/v1/me/devices/{id}`）。
    pub fn set_device_allow_remote_control(
        &self,
        access_token: &str,
        device_id: &str,
        allow_remote_control: bool,
    ) -> Result<MyDeviceInfo, AuthClientError> {
        self.update_device(
            access_token,
            device_id,
            &UpdateDeviceRequest {
                allow_remote_control: Some(allow_remote_control),
                ..UpdateDeviceRequest::default()
            },
        )
    }

    /// 从当前账号解绑并移除指定设备（`DELETE /api/v1/me/devices/{id}`）。
    pub fn remove_device(
        &self,
        access_token: &str,
        device_id: &str,
    ) -> Result<(), AuthClientError> {
        let path = device_subpath(device_id)?;
        let resp = self.execute("DELETE", &path, Some(access_token), None)?;
        if resp.status >= 400 {
            return Err(parse_api_error(resp.status, &resp.body));
        }
        Ok(())
    }

    /// 提交 PKCS#10 CSR 并申请签发 7 天设备证书（`POST /api/v1/certs/issue`）。
    pub fn issue_device_cert(
        &self,
        access_token: &str,
        device_id: &str,
        csr_pem: &str,
    ) -> Result<IssuedDeviceCertResponse, AuthClientError> {
        #[derive(Serialize)]
        struct Body<'a> {
            device_id: String,
            csr_pem: &'a str,
        }
        let norm_did = parse_device_id_input(device_id)
            .ok_or_else(|| AuthClientError::Config(format!("无效设备码：{device_id:?}")))?;
        self.post_json(
            "/api/v1/certs/issue",
            Some(access_token),
            &Body {
                device_id: norm_did,
                csr_pem,
            },
        )
    }

    fn get_json<Resp: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        bearer_token: Option<&str>,
    ) -> Result<Resp, AuthClientError> {
        let resp = self.execute("GET", path, bearer_token, None)?;
        parse_json_response(resp)
    }

    fn post_json<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        bearer_token: Option<&str>,
        req: &Req,
    ) -> Result<Resp, AuthClientError> {
        let body = zeroize::Zeroizing::new(
            serde_json::to_vec(req)
                .map_err(|e| AuthClientError::Protocol(format!("序列化请求体失败：{e}")))?,
        );
        let resp = self.execute("POST", path, bearer_token, Some(&body))?;
        parse_json_response(resp)
    }

    fn patch_json<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        bearer_token: Option<&str>,
        req: &Req,
    ) -> Result<Resp, AuthClientError> {
        let body = zeroize::Zeroizing::new(
            serde_json::to_vec(req)
                .map_err(|e| AuthClientError::Protocol(format!("序列化请求体失败：{e}")))?,
        );
        let resp = self.execute("PATCH", path, bearer_token, Some(&body))?;
        parse_json_response(resp)
    }

    fn execute(
        &self,
        method: &str,
        path: &str,
        bearer_token: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<RawHttpResponse, AuthClientError> {
        self.execute_with_headers(method, path, bearer_token, &[], body)
    }

    fn execute_with_headers(
        &self,
        method: &str,
        path: &str,
        bearer_token: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<RawHttpResponse, AuthClientError> {
        let ca_pem = self.ca_cert_pem.as_deref().ok_or_else(|| {
            AuthClientError::Tls("HTTPS 已强制开启但尚未锚定 Root CA，请先探测服务器".to_string())
        })?;
        let tls_cfg = build_anchored_tls_config(ca_pem)?;
        let server_name = parse_server_name(&self.server_host)?;

        let proxy = zeroize::Zeroizing::new(self.effective_proxy());
        let stream = connect_tcp_with_timeout(
            &self.server_host,
            self.api_port,
            self.connect_timeout,
            self.io_timeout,
            &proxy,
        )?;
        let host_header = format_http_host_header(&self.server_host, self.api_port);
        let req_bytes = zeroize::Zeroizing::new(build_http_request_with_headers(
            method,
            path,
            &host_header,
            bearer_token,
            extra_headers,
            body,
        ));

        let conn = ClientConnection::new(tls_cfg, server_name)
            .map_err(|e| AuthClientError::Tls(format!("初始化 TLS 会话失败：{e}")))?;
        let mut tls_stream = rustls::StreamOwned::new(conn, stream);
        write_and_read_http(&mut tls_stream, &req_bytes)
    }

    fn execute_tofu_probe(
        &self,
        method: &str,
        path: &str,
        bearer_token: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<(RawHttpResponse, CapturedTlsChain), AuthClientError> {
        let proxy = zeroize::Zeroizing::new(self.effective_proxy());
        let stream = connect_tcp_with_timeout(
            &self.server_host,
            self.api_port,
            self.connect_timeout,
            self.io_timeout,
            &proxy,
        )?;
        let host_header = format_http_host_header(&self.server_host, self.api_port);
        let req_bytes = zeroize::Zeroizing::new(build_http_request(
            method,
            path,
            &host_header,
            bearer_token,
            body,
        ));

        let captured = Arc::new(Mutex::new(None));
        let verifier = Arc::new(TofuProbeCertVerifier {
            supported_algs: rc_net::mtls::ring_crypto_provider().signature_verification_algorithms,
            captured: Arc::clone(&captured),
        });
        let tls_cfg =
            ClientConfig::builder_with_provider(Arc::new(rc_net::mtls::ring_crypto_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| AuthClientError::Tls(format!("配置 TLS 协议版本失败：{e}")))?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth();

        let server_name = parse_server_name(&self.server_host)?;
        let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
            .map_err(|e| AuthClientError::Tls(format!("初始化 TOFU TLS 会话失败：{e}")))?;
        let mut tls_stream = rustls::StreamOwned::new(conn, stream);
        let resp = write_and_read_http(&mut tls_stream, &req_bytes)?;

        let chain = captured
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or_else(|| AuthClientError::Tls("TLS 握手未提供对端证书".to_string()))?;
        Ok((resp, chain))
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DevicePatchPayload {
    Wrapped { device: MyDeviceInfo },
    Flat(MyDeviceInfo),
}

impl DevicePatchPayload {
    fn into_device(self) -> MyDeviceInfo {
        match self {
            Self::Wrapped { device } => device,
            Self::Flat(device) => device,
        }
    }
}

fn device_subpath(device_id: &str) -> Result<String, AuthClientError> {
    let norm = parse_device_id_input(device_id)
        .ok_or_else(|| AuthClientError::Config(format!("无效设备码：{device_id:?}")))?;
    Ok(format!("/api/v1/me/devices/{norm}"))
}
