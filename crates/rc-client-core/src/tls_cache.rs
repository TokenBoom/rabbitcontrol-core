//! 客户端 `rustls::ClientConfig` 有界结构化缓存。
//!
//! 统一服务于信令（`:21116` TLS 1.3）、TCP P2P 探测（`:21116` TLS 1.3）、
//! 外层中继（`:21117` mTLS TLS 1.3）与认证/PKI HTTPS API（`:21118`）四个锚定 Root CA
//! 的客户端入口：
//! - 复用同一份 `Arc<ClientConfig>` 内的 `rustls` 客户端会话缓存，与服务端无状态
//!   `Ticketer` 配合实现 TLS 1.3 1-RTT PSK 会话恢复，同时显式禁用 0-RTT early data；
//! - 避免每次重连、探测或 HTTPS 请求重复解析 PEM 与构建 `RootCertStore`；
//! - 使用精确结构化键（禁止 u64 裸哈希碰撞）并仅对私钥保存 SHA-256 摘要，避免在进程
//!   全局静态缓存键中长期保留私钥明文副本；容量上限为 `MAX_CLIENT_CFG_CACHE`，满容时按
//!   FIFO 淘汰最旧条目。

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::{Arc, Mutex, OnceLock};

use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};

/// 进程内 `ClientConfig` 缓存最大条目数（防动态配置/测试场景无限增长）。
pub(crate) const MAX_CLIENT_CFG_CACHE: usize = 32;

/// 客户端 TLS 协议版本策略（纳入结构化键，防止不同安全策略混用同一 `ClientConfig`）。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) enum TlsVersionPolicy {
    /// 强制 TLS 1.3（用于信令、TCP P2P 探测与 mTLS 中继）。
    Tls13Only,
    /// rustls 安全默认版本（用于 HTTPS API，与服务端 `with_safe_default_protocol_versions` 对齐）。
    SafeDefault,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct ClientTlsCacheKey {
    policy: TlsVersionPolicy,
    ca_pem: Vec<u8>,
    /// 客户端认证材料：`(客户端证书链 PEM 精确字节, 客户端私钥 SHA-256 摘要)`。
    client_auth: Option<(Vec<u8>, [u8; 32])>,
}

struct BoundedClientCfgCache {
    map: HashMap<ClientTlsCacheKey, Arc<ClientConfig>>,
    order: VecDeque<ClientTlsCacheKey>,
    cap: usize,
}

impl BoundedClientCfgCache {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    fn get(&self, key: &ClientTlsCacheKey) -> Option<Arc<ClientConfig>> {
        self.map.get(key).cloned()
    }

    fn insert_or_get(
        &mut self,
        key: ClientTlsCacheKey,
        cfg: Arc<ClientConfig>,
    ) -> Arc<ClientConfig> {
        if let Some(existing) = self.map.get(&key) {
            return Arc::clone(existing);
        }
        while self.map.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            } else {
                self.map.clear();
                break;
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, Arc::clone(&cfg));
        cfg
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

static GLOBAL_CLIENT_CFG_CACHE: OnceLock<Mutex<BoundedClientCfgCache>> = OnceLock::new();

fn global_cache() -> &'static Mutex<BoundedClientCfgCache> {
    GLOBAL_CLIENT_CFG_CACHE
        .get_or_init(|| Mutex::new(BoundedClientCfgCache::new(MAX_CLIENT_CFG_CACHE)))
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn parse_root_cert_store(ca_cert_pem: &str) -> Result<RootCertStore, String> {
    let mut reader = io::BufReader::new(ca_cert_pem.as_bytes());
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| format!("解析 Root CA PEM 失败：{e}"))?;
    if certs.is_empty() {
        return Err("Root CA PEM 不包含任何证书".to_string());
    }
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| format!("导入 Root CA 到信任库失败：{e}"))?;
    }
    Ok(roots)
}

fn build_anchored_uncached(
    policy: TlsVersionPolicy,
    ca_cert_pem: &str,
) -> Result<Arc<ClientConfig>, String> {
    let roots = parse_root_cert_store(ca_cert_pem)?;
    let provider = Arc::new(rc_net::mtls::ring_crypto_provider());
    let builder = ClientConfig::builder_with_provider(provider);
    let builder = match policy {
        TlsVersionPolicy::Tls13Only => builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("配置 TLS 1.3 版本失败：{e}"))?,
        TlsVersionPolicy::SafeDefault => builder
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("配置 TLS 协议版本失败：{e}"))?,
    };
    let mut cfg = builder.with_root_certificates(roots).with_no_client_auth();
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}

fn build_mtls_tls13_uncached(
    ca_cert_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> Result<Arc<ClientConfig>, String> {
    let roots = parse_root_cert_store(ca_cert_pem)?;

    let mut cert_reader = io::BufReader::new(client_cert_pem.as_bytes());
    let client_certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| format!("解析客户端证书 PEM 失败：{e}"))?;
    if client_certs.is_empty() {
        return Err("客户端证书 PEM 不包含任何证书".to_string());
    }

    let mut key_reader = io::BufReader::new(client_key_pem.as_bytes());
    let client_key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("解析客户端私钥 PEM 失败：{e}"))?
        .ok_or_else(|| "客户端私钥 PEM 不包含任何私钥".to_string())?;

    let provider = Arc::new(rc_net::mtls::ring_crypto_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("配置 mTLS TLS 1.3 版本失败：{e}"))?
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| format!("配置 mTLS 客户端证书失败：{e}"))?;
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}

fn get_or_insert_with(
    cache: &Mutex<BoundedClientCfgCache>,
    key: ClientTlsCacheKey,
    build: impl FnOnce() -> Result<Arc<ClientConfig>, String>,
) -> Result<Arc<ClientConfig>, String> {
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hit) = guard.get(&key) {
            return Ok(hit);
        }
    }
    let built = build()?;
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    Ok(guard.insert_or_get(key, built))
}

/// 获取或构造并缓存「锚定 Root CA + TLS 1.3 专用 + 无客户端证书」的 `Arc<ClientConfig>`。
pub(crate) fn anchored_tls13_client_config(ca_cert_pem: &str) -> Result<Arc<ClientConfig>, String> {
    let trimmed_ca = ca_cert_pem.trim();
    let key = ClientTlsCacheKey {
        policy: TlsVersionPolicy::Tls13Only,
        ca_pem: trimmed_ca.as_bytes().to_vec(),
        client_auth: None,
    };
    get_or_insert_with(global_cache(), key, || {
        build_anchored_uncached(TlsVersionPolicy::Tls13Only, trimmed_ca)
    })
}

/// 获取或构造并缓存「锚定 Root CA + 安全默认协议版本 + 无客户端证书」的 `Arc<ClientConfig>`。
pub(crate) fn anchored_safe_default_client_config(
    ca_cert_pem: &str,
) -> Result<Arc<ClientConfig>, String> {
    let trimmed_ca = ca_cert_pem.trim();
    let key = ClientTlsCacheKey {
        policy: TlsVersionPolicy::SafeDefault,
        ca_pem: trimmed_ca.as_bytes().to_vec(),
        client_auth: None,
    };
    get_or_insert_with(global_cache(), key, || {
        build_anchored_uncached(TlsVersionPolicy::SafeDefault, trimmed_ca)
    })
}

/// 获取或构造并缓存「锚定 Root CA + TLS 1.3 专用 + 客户端 mTLS 身份」的 `Arc<ClientConfig>`。
pub(crate) fn mtls_tls13_client_config(
    ca_cert_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> Result<Arc<ClientConfig>, String> {
    let trimmed_ca = ca_cert_pem.trim();
    let trimmed_cert = client_cert_pem.trim();
    let trimmed_key = client_key_pem.trim();
    let key = ClientTlsCacheKey {
        policy: TlsVersionPolicy::Tls13Only,
        ca_pem: trimmed_ca.as_bytes().to_vec(),
        client_auth: Some((
            trimmed_cert.as_bytes().to_vec(),
            sha256_bytes(trimmed_key.as_bytes()),
        )),
    };
    get_or_insert_with(global_cache(), key, || {
        build_mtls_tls13_uncached(trimmed_ca, trimmed_cert, trimmed_key)
    })
}

#[cfg(test)]
#[path = "tls_cache_tests.rs"]
mod tests;
