use std::sync::{Arc, Mutex};

use rustls::{ClientConnection, HandshakeKind, ServerConfig, ServerConnection};

use super::{
    anchored_safe_default_client_config, anchored_tls13_client_config, build_anchored_uncached,
    get_or_insert_with, mtls_tls13_client_config, BoundedClientCfgCache, ClientTlsCacheKey,
    TlsVersionPolicy,
};
use crate::test_pki::{shared_pki, TestCa};

#[test]
fn anchored_and_mtls_configs_cache_by_structured_key_and_disable_early_data() {
    let pki_a = shared_pki();
    let ca_b = TestCa::new("RabbitControl Test Root CA B");

    // 相同 CA + 相同策略命中同一 Arc<ClientConfig>（包括首尾空白规范化）
    let sig_1 = anchored_tls13_client_config(&pki_a.ca_pem).unwrap();
    let sig_2 = anchored_tls13_client_config(&format!("\n{}\n", pki_a.ca_pem)).unwrap();
    assert!(Arc::ptr_eq(&sig_1, &sig_2));
    assert!(!sig_1.enable_early_data);

    // 不同策略（Tls13Only vs SafeDefault）绝不混用
    let api_1 = anchored_safe_default_client_config(&pki_a.ca_pem).unwrap();
    let api_2 = anchored_safe_default_client_config(&pki_a.ca_pem).unwrap();
    assert!(Arc::ptr_eq(&api_1, &api_2));
    assert!(!Arc::ptr_eq(&sig_1, &api_1));
    assert!(!api_1.enable_early_data);

    // 不同 CA 绝不混用
    let sig_b = anchored_tls13_client_config(&ca_b.ca_pem).unwrap();
    assert!(!Arc::ptr_eq(&sig_1, &sig_b));

    // mTLS 相同凭证命中同一 Arc，不同客户端证书/CA 严格隔离
    let mtls_host_1 =
        mtls_tls13_client_config(&pki_a.ca_pem, &pki_a.host_cert_pem, &pki_a.host_key_pem).unwrap();
    let mtls_host_2 =
        mtls_tls13_client_config(&pki_a.ca_pem, &pki_a.host_cert_pem, &pki_a.host_key_pem).unwrap();
    let mtls_client =
        mtls_tls13_client_config(&pki_a.ca_pem, &pki_a.client_cert_pem, &pki_a.client_key_pem)
            .unwrap();
    assert!(Arc::ptr_eq(&mtls_host_1, &mtls_host_2));
    assert!(!Arc::ptr_eq(&mtls_host_1, &mtls_client));
    assert!(!Arc::ptr_eq(&mtls_host_1, &sig_1));
    assert!(!mtls_host_1.enable_early_data);
}

#[test]
fn bounded_cache_evicts_oldest_entry_in_fifo_order() {
    let ca_1 = TestCa::new("RabbitControl FIFO CA 1");
    let ca_2 = TestCa::new("RabbitControl FIFO CA 2");
    let ca_3 = TestCa::new("RabbitControl FIFO CA 3");
    let cache = Mutex::new(BoundedClientCfgCache::new(2));

    let make_key = |pem: &str| ClientTlsCacheKey {
        policy: TlsVersionPolicy::Tls13Only,
        ca_pem: pem.trim().as_bytes().to_vec(),
        client_auth: None,
    };

    let c1 = get_or_insert_with(&cache, make_key(&ca_1.ca_pem), || {
        build_anchored_uncached(TlsVersionPolicy::Tls13Only, &ca_1.ca_pem)
    })
    .unwrap();
    let c2 = get_or_insert_with(&cache, make_key(&ca_2.ca_pem), || {
        build_anchored_uncached(TlsVersionPolicy::Tls13Only, &ca_2.ca_pem)
    })
    .unwrap();
    assert_eq!(cache.lock().unwrap().len(), 2);

    // 插入第 3 项应淘汰最旧的 ca_1，保留 ca_2
    let c3 = get_or_insert_with(&cache, make_key(&ca_3.ca_pem), || {
        build_anchored_uncached(TlsVersionPolicy::Tls13Only, &ca_3.ca_pem)
    })
    .unwrap();
    assert_eq!(cache.lock().unwrap().len(), 2);

    // ca_2 与 ca_3 仍命中缓存
    let c2_again = get_or_insert_with(&cache, make_key(&ca_2.ca_pem), || {
        build_anchored_uncached(TlsVersionPolicy::Tls13Only, &ca_2.ca_pem)
    })
    .unwrap();
    let c3_again = get_or_insert_with(&cache, make_key(&ca_3.ca_pem), || {
        build_anchored_uncached(TlsVersionPolicy::Tls13Only, &ca_3.ca_pem)
    })
    .unwrap();
    assert!(Arc::ptr_eq(&c2, &c2_again));
    assert!(Arc::ptr_eq(&c3, &c3_again));

    // ca_1 已被淘汰，重新获取将构造新 Arc
    let c1_rebuilt = get_or_insert_with(&cache, make_key(&ca_1.ca_pem), || {
        build_anchored_uncached(TlsVersionPolicy::Tls13Only, &ca_1.ca_pem)
    })
    .unwrap();
    assert!(!Arc::ptr_eq(&c1, &c1_rebuilt));
    assert_eq!(cache.lock().unwrap().len(), 2);
}

#[test]
fn invalid_pem_inputs_return_error_without_poisoning_cache() {
    assert!(anchored_tls13_client_config("").is_err());
    assert!(anchored_safe_default_client_config("not a pem").is_err());
    let pki = shared_pki();
    assert!(mtls_tls13_client_config(&pki.ca_pem, "", &pki.host_key_pem).is_err());
    assert!(mtls_tls13_client_config(&pki.ca_pem, &pki.host_cert_pem, "").is_err());
}

#[test]
fn cached_client_config_resumes_tls13_session_with_stateless_server_ticketer() {
    let mut ca = TestCa::new("RabbitControl Resumption CA");
    let (server_cert_pem, server_key_pem) = ca.issue_server_loopback();
    let provider = Arc::new(rc_net::mtls::ring_crypto_provider());
    let mut cert_reader = std::io::BufReader::new(server_cert_pem.as_bytes());
    let server_certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<_, _>>()
        .unwrap();
    let mut key_reader = std::io::BufReader::new(server_key_pem.as_bytes());
    let server_key = rustls_pemfile::private_key(&mut key_reader)
        .unwrap()
        .unwrap();

    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(server_certs, server_key)
        .unwrap();
    server_cfg.ticketer = rustls::crypto::ring::Ticketer::new().unwrap();
    server_cfg.max_early_data_size = 0;
    let server_cfg = Arc::new(server_cfg);

    let run_once = || {
        // 模拟业务层每次重连都通过缓存入口获取 ClientConfig
        let client_cfg = anchored_tls13_client_config(&ca.ca_pem).unwrap();
        let mut c = ClientConnection::new(client_cfg, "127.0.0.1".try_into().unwrap()).unwrap();
        let mut s = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
        let mut buf = Vec::new();
        for _ in 0..8 {
            buf.clear();
            c.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                s.read_tls(&mut &buf[..]).unwrap();
                s.process_new_packets().unwrap();
            }
            buf.clear();
            s.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                c.read_tls(&mut &buf[..]).unwrap();
                c.process_new_packets().unwrap();
            }
        }
        assert!(!c.is_handshaking());
        assert!(!s.is_handshaking());
        (c, s)
    };

    let (c1, _) = run_once();
    assert_eq!(c1.handshake_kind(), Some(HandshakeKind::Full));

    let (c2, s2) = run_once();
    assert_eq!(c2.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(s2.handshake_kind(), Some(HandshakeKind::Resumed));
}

#[test]
fn insert_or_get_preserves_existing_arc_and_key_digest_separates_mismatched_keys() {
    let pki = shared_pki();
    let cache = Mutex::new(BoundedClientCfgCache::new(4));
    let key = ClientTlsCacheKey {
        policy: TlsVersionPolicy::Tls13Only,
        ca_pem: pki.ca_pem.trim().as_bytes().to_vec(),
        client_auth: None,
    };

    let first = build_anchored_uncached(TlsVersionPolicy::Tls13Only, &pki.ca_pem).unwrap();
    let second = build_anchored_uncached(TlsVersionPolicy::Tls13Only, &pki.ca_pem).unwrap();
    assert!(!Arc::ptr_eq(&first, &second));

    {
        let mut guard = cache.lock().unwrap();
        let inserted = guard.insert_or_get(key.clone(), Arc::clone(&first));
        let racing = guard.insert_or_get(key.clone(), Arc::clone(&second));
        assert!(Arc::ptr_eq(&inserted, &first));
        assert!(Arc::ptr_eq(&racing, &first));
        assert_eq!(guard.len(), 1);
    }

    // 同 CA + 同客户端证书 + 不同（不匹配）私钥绝不能误命中已缓存的合法 mTLS 条目
    let valid =
        mtls_tls13_client_config(&pki.ca_pem, &pki.host_cert_pem, &pki.host_key_pem).unwrap();
    let mismatched = mtls_tls13_client_config(&pki.ca_pem, &pki.host_cert_pem, &pki.client_key_pem);
    assert!(
        mismatched.is_err(),
        "mismatched client key must miss cache and fail cert/key verification"
    );
    let valid_again =
        mtls_tls13_client_config(&pki.ca_pem, &pki.host_cert_pem, &pki.host_key_pem).unwrap();
    assert!(Arc::ptr_eq(&valid, &valid_again));
}
