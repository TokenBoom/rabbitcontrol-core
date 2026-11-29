use super::*;
use rand::rngs::OsRng;
use rand::RngCore;
use ring::signature::{ECDSA_P256_SHA256_ASN1, ED25519};

fn temp_test_dir(tag: &str) -> PathBuf {
    let mut suffix = [0u8; 6];
    OsRng.fill_bytes(&mut suffix);
    std::env::temp_dir().join(format!("rc-ui-cert-{tag}-{}", encode_hex_lower(&suffix)))
}

struct ParsedTlv<'a> {
    tag: u8,
    full: &'a [u8],
    body: &'a [u8],
    rest: &'a [u8],
}

fn read_der_tlv(input: &[u8]) -> Option<ParsedTlv<'_>> {
    let tag = *input.first()?;
    let lb = *input.get(1)?;
    let (hdr_len, len) = if lb < 0x80 {
        (2usize, lb as usize)
    } else {
        let cnt = (lb & 0x7F) as usize;
        let mut val = 0usize;
        for &b in input.get(2..2 + cnt)? {
            val = (val << 8) | (b as usize);
        }
        (2 + cnt, val)
    };
    let end = hdr_len + len;
    let full = input.get(..end)?;
    let body = input.get(hdr_len..end)?;
    let rest = input.get(end..)?;
    Some(ParsedTlv {
        tag,
        full,
        body,
        rest,
    })
}

/// 用纯 Rust DER 生成器签发自签名 CA 证书与绑定到 CA 的设备叶子证书（用于离线 mTLS 测试）。
fn test_issue_ca_and_leaf_pem(
    leaf_spki_der: &[u8],
    user_id: &str,
    device_id: &str,
) -> (String, String) {
    let rng = SystemRandom::new();
    let ca_pk8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let ca_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_pk8.as_ref(), &rng).unwrap();

    let ca_spki = build_ec_spki_der(ca_kp.public_key().as_ref());
    let ca_dn = build_cn_dn_der("RabbitControl Test Root CA");
    let ca_ext = build_ca_extensions_der();
    let ca_cert_der = sign_x509_v3(
        &ca_kp,
        &[0x01],
        &ca_dn,
        &ca_dn,
        "250101000000Z",
        "350101000000Z",
        &ca_spki,
        &ca_ext,
    );

    let leaf_cn = format!("rc-device-{device_id}");
    let leaf_dn = build_cn_dn_der(&leaf_cn);
    let san_uri = format!("urn:rabbitcontrol:user:{user_id}:device:{device_id}");
    let san_dns = format!("device-{device_id}.rc.internal");
    let leaf_ext = build_leaf_extensions_der(&san_uri, &san_dns);
    let leaf_cert_der = sign_x509_v3(
        &ca_kp,
        &[0x02, 0x10],
        &ca_dn,
        &leaf_dn,
        "250101000000Z",
        "350101000000Z",
        leaf_spki_der,
        &leaf_ext,
    );

    (
        encode_pem("CERTIFICATE", &ca_cert_der),
        encode_pem("CERTIFICATE", &leaf_cert_der),
    )
}

fn build_ec_spki_der(uncompressed_pub: &[u8]) -> Vec<u8> {
    let mut alg_body = Vec::new();
    alg_body.extend_from_slice(&der_oid(OID_EC_PUBLIC_KEY));
    alg_body.extend_from_slice(&der_oid(OID_PRIME256V1));
    let mut spki = Vec::new();
    spki.extend_from_slice(&der_sequence(&alg_body));
    spki.extend_from_slice(&der_bit_string(uncompressed_pub));
    der_sequence(&spki)
}

fn build_cn_dn_der(cn: &str) -> Vec<u8> {
    let mut atv = Vec::new();
    atv.extend_from_slice(&der_oid(OID_COMMON_NAME));
    atv.extend_from_slice(&der_tlv(0x0C, cn.as_bytes()));
    der_sequence(&der_tlv(0x31, &der_sequence(&atv)))
}

fn build_ca_extensions_der() -> Vec<u8> {
    // BasicConstraints (2.5.29.19) critical=true, cA=true
    let bc = [
        der_oid(&[0x55, 0x1D, 0x13]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &der_sequence(&der_tlv(0x01, &[0xFF]))),
    ]
    .concat();
    // KeyUsage (2.5.29.15) critical=true, keyCertSign + cRLSign + digitalSignature
    let ku = [
        der_oid(&[0x55, 0x1D, 0x0F]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &der_tlv(0x03, &[0x01, 0x86])),
    ]
    .concat();
    der_tlv(
        0xA3,
        &der_sequence(&[der_sequence(&bc), der_sequence(&ku)].concat()),
    )
}

fn build_leaf_extensions_der(san_uri: &str, san_dns: &str) -> Vec<u8> {
    let bc = [
        der_oid(&[0x55, 0x1D, 0x13]),
        der_tlv(0x04, &der_sequence(&[])),
    ]
    .concat();
    let ku = [
        der_oid(&[0x55, 0x1D, 0x0F]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &der_tlv(0x03, &[0x05, 0xA0])),
    ]
    .concat();
    // EKU (2.5.29.37): serverAuth (1.3.6.1.5.5.7.3.1), clientAuth (1.3.6.1.5.5.7.3.2)
    let eku_oids = [
        der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]),
        der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]),
    ]
    .concat();
    let eku = [
        der_oid(&[0x55, 0x1D, 0x25]),
        der_tlv(0x04, &der_sequence(&eku_oids)),
    ]
    .concat();
    let san_entries = [
        der_tlv(0x86, san_uri.as_bytes()),
        der_tlv(0x82, san_dns.as_bytes()),
    ]
    .concat();
    let san = [
        der_oid(&[0x55, 0x1D, 0x11]),
        der_tlv(0x04, &der_sequence(&san_entries)),
    ]
    .concat();
    der_tlv(
        0xA3,
        &der_sequence(
            &[
                der_sequence(&bc),
                der_sequence(&ku),
                der_sequence(&eku),
                der_sequence(&san),
            ]
            .concat(),
        ),
    )
}

#[allow(clippy::too_many_arguments)]
fn sign_x509_v3(
    ca_kp: &EcdsaKeyPair,
    serial: &[u8],
    issuer_dn: &[u8],
    subject_dn: &[u8],
    not_before: &str,
    not_after: &str,
    spki_der: &[u8],
    exts: &[u8],
) -> Vec<u8> {
    let sig_alg = der_sequence(&der_oid(OID_ECDSA_WITH_SHA256));
    let validity = der_sequence(
        &[
            der_tlv(0x17, not_before.as_bytes()),
            der_tlv(0x17, not_after.as_bytes()),
        ]
        .concat(),
    );
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x02, &[0x02]))); // v3
    tbs_body.extend_from_slice(&der_tlv(0x02, serial));
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(issuer_dn);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(subject_dn);
    tbs_body.extend_from_slice(spki_der);
    tbs_body.extend_from_slice(exts);
    let tbs = der_sequence(&tbs_body);
    let sig = ca_kp.sign(&SystemRandom::new(), &tbs).unwrap();
    let mut cert_body = Vec::new();
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(&sig_alg);
    cert_body.extend_from_slice(&der_bit_string(sig.as_ref()));
    der_sequence(&cert_body)
}

#[test]
fn key_persistence_and_pkcs10_csr_matches_backend_contract() {
    let dir = temp_test_dir("csr");
    let mgr1 = CertManager::load_or_init(dir.clone()).expect("init cert manager");
    let pub1 = mgr1.device_pubkey_hex();
    assert_eq!(pub1.len(), 64);
    assert!(pub1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    // 再次加载应复用同一份磁盘密钥
    let mgr2 = CertManager::load_or_init(dir.clone()).expect("reload cert manager");
    assert_eq!(mgr2.device_pubkey_hex(), pub1);
    assert_eq!(mgr2.tls_key_pem().unwrap(), mgr1.tls_key_pem().unwrap());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ed_mode = fs::metadata(dir.join(ED25519_KEY_FILENAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let tls_mode = fs::metadata(dir.join(TLS_KEY_FILENAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(ed_mode, 0o600);
        assert_eq!(tls_mode, 0o600);
    }

    // 生成 PKCS#10 CSR 并逐字段校验 DER 结构与 ECDSA-P256-SHA256 自签名
    let csr_pem = mgr2
        .generate_csr_pem(Some("rc-device-604928235"))
        .expect("generate CSR");
    assert!(csr_pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));
    let item = rustls_pemfile::read_one(&mut BufReader::new(csr_pem.as_bytes()))
        .unwrap()
        .unwrap();
    let csr_der = match item {
        rustls_pemfile::Item::Csr(der) => der.to_vec(),
        other => panic!("expected CSR item, got {other:?}"),
    };

    let outer = read_der_tlv(&csr_der).unwrap();
    assert_eq!(outer.tag, 0x30);
    assert!(outer.rest.is_empty());

    let cri = read_der_tlv(outer.body).unwrap();
    assert_eq!(cri.tag, 0x30);
    let alg = read_der_tlv(cri.rest).unwrap();
    assert_eq!(alg.tag, 0x30);
    let oid = read_der_tlv(alg.body).unwrap();
    assert_eq!(oid.tag, 0x06);
    assert_eq!(oid.body, OID_ECDSA_WITH_SHA256);

    let sig = read_der_tlv(alg.rest).unwrap();
    assert_eq!(sig.tag, 0x03);
    assert!(sig.rest.is_empty());
    assert_eq!(sig.body[0], 0x00);
    let sig_bytes = &sig.body[1..];

    // 解析 CertificationRequestInfo 内的 SPKI 并验证自签名
    let ver = read_der_tlv(cri.body).unwrap();
    assert_eq!(ver.body, &[0x00]);
    let subj = read_der_tlv(ver.rest).unwrap();
    let spki = read_der_tlv(subj.rest).unwrap();
    assert_eq!(spki.tag, 0x30);
    assert_eq!(spki.rest, &[0xA0, 0x00]);

    let spki_alg = read_der_tlv(spki.body).unwrap();
    let ec_oid = read_der_tlv(spki_alg.body).unwrap();
    let curve_oid = read_der_tlv(ec_oid.rest).unwrap();
    assert_eq!(ec_oid.body, OID_EC_PUBLIC_KEY);
    assert_eq!(curve_oid.body, OID_PRIME256V1);
    assert!(curve_oid.rest.is_empty());

    let pk = read_der_tlv(spki_alg.rest).unwrap();
    assert_eq!(pk.tag, 0x03);
    assert!(pk.rest.is_empty());
    assert_eq!(pk.body[0], 0x00);
    let raw_pub = &pk.body[1..];
    assert_eq!(raw_pub.len(), 65);
    assert_eq!(raw_pub[0], 0x04);

    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, raw_pub)
        .verify(cri.full, sig_bytes)
        .expect("CSR self-signature must verify");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cert_persistence_renewal_clear_and_mtls_config_work() {
    let dir = temp_test_dir("mtls");
    let mgr = CertManager::load_or_init(dir.clone()).unwrap();
    assert!(mgr.needs_renewal(1_700_000_000));

    // 提取本地 TLS 公钥构造测试用 CA 签发叶子证书
    let tls_pem = mgr.tls_key_pem().unwrap();
    let pk8 = match rustls_pemfile::private_key(&mut BufReader::new(tls_pem.as_bytes()))
        .unwrap()
        .unwrap()
    {
        rustls::pki_types::PrivateKeyDer::Pkcs8(k) => k.secret_pkcs8_der().to_vec(),
        _ => unreachable!(),
    };
    let tls_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pk8, &SystemRandom::new())
            .unwrap();
    let spki_der = build_ec_spki_der(tls_kp.public_key().as_ref());
    let uid = "550e8400-e29b-41d4-a716-446655440000";
    let did = "604928235";
    let (ca_pem, leaf_pem) = test_issue_ca_and_leaf_pem(&spki_der, uid, did);

    let now = 1_700_000_000u64;
    let meta = DeviceCertMetadata {
        serial_hex: "0210".to_string(),
        user_id: uid.to_string(),
        device_id: did.to_string(),
        expires_at_unix_sec: now + 7 * 86_400,
        fingerprint_sha256: String::new(),
        issued_at_unix_sec: now,
    };
    mgr.save_device_cert(&leaf_pem, &meta).unwrap();

    assert!(!mgr.needs_renewal(now));
    assert!(!mgr.needs_renewal_for(now, uid, did));
    // 剩余 < 48h 触发续签
    assert!(mgr.needs_renewal(now + 7 * 86_400 - CERT_RENEWAL_WINDOW_SECS));
    assert!(mgr.needs_renewal(now + 7 * 86_400 - 3600));
    // 用户或设备切换触发续签
    assert!(mgr.needs_renewal_for(now, "11111111-1111-1111-1111-111111111111", did));
    assert!(mgr.needs_renewal_for(now, uid, "999888777"));

    let mtls = mgr
        .build_mtls_config(
            &ca_pem,
            Some("987 654 321".to_string()),
            Some(uid.to_string()),
        )
        .expect("build MtlsConfig");
    assert_eq!(mtls.ca_certs.len(), 1);
    assert_eq!(mtls.expected_peer_device_id.as_deref(), Some("987654321"));
    assert_eq!(mtls.expected_peer_user_id.as_deref(), Some(uid));
    assert_eq!(mtls.identity.cert_chain().len(), 1);

    // 登出清理
    mgr.clear_device_cert().unwrap();
    assert!(mgr.load_device_cert().is_none());
    assert!(mgr.needs_renewal(now));
    assert!(mgr.build_mtls_config(&ca_pem, None, None).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn owner_ticket_signer_and_verifier_roundtrip_and_reject_tamper() {
    let dir = temp_test_dir("owner");
    let mgr = CertManager::load_or_init(dir.clone()).unwrap();
    let caller_pk8 = fs::read(dir.join(ED25519_KEY_FILENAME)).unwrap();
    let caller_pub_hex = mgr.device_pubkey_hex();

    let srv_pk8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let srv_kp = Ed25519KeyPair::from_pkcs8(srv_pk8.as_ref()).unwrap();
    let srv_pub_hex = encode_hex_lower(srv_kp.public_key().as_ref());

    let uid = "550e8400-e29b-41d4-a716-446655440000".to_string();
    let caller_did = "111222333".to_string();
    let target_did = "444555666".to_string();
    let now = 1_750_000_000u64;

    let mut grant = OwnerGrantPayload {
        ticket_id: "ab".repeat(16),
        user_id: uid.clone(),
        caller_device_id: caller_did.clone(),
        caller_pubkey_hex: caller_pub_hex,
        target_device_id: target_did.clone(),
        session_id: "sig-sess-001".to_string(),
        expires_at_unix_sec: now + 60,
        signature_hex: String::new(),
    };
    let msg = owner_grant_signing_message(&grant).unwrap();
    assert!(msg.starts_with(OWNER_GRANT_DOMAIN));
    grant.signature_hex = encode_hex_lower(srv_kp.sign(&msg).as_ref());

    let signer = RcOwnerTicketSigner::new(grant.clone(), caller_pk8).unwrap();
    let verifier =
        RcOwnerTicketVerifier::new(&srv_pub_hex, uid.clone(), target_did.clone()).unwrap();

    let payload = signer.ticket_payload();
    let verified = verifier.verify_ticket(&payload, now).unwrap();
    assert_eq!(verified.ticket_id, grant.ticket_id);
    assert_eq!(verified.user_id, uid);
    assert_eq!(verified.caller_device_id, caller_did);
    assert_eq!(verified.target_device_id, target_did);

    let salt = [0x42u8; AUTH_SALT_LEN];
    let hello_sid = 987_654_321u64;
    let pop_sig = signer.sign_challenge(hello_sid, &salt).unwrap();
    assert_eq!(pop_sig.len(), 64);
    verifier
        .verify_challenge_signature(&verified, hello_sid, &salt, &pop_sig)
        .expect("valid PoP signature must verify");

    // 过期票据必须被拒
    assert!(verifier.verify_ticket(&payload, now + 60).is_err());

    // 篡改票据必须被拒
    let mut tampered_grant = grant.clone();
    tampered_grant.session_id = "evil-sess".to_string();
    let tampered_bytes = serde_json::to_vec(&tampered_grant).unwrap();
    assert!(verifier.verify_ticket(&tampered_bytes, now).is_err());

    // 错 target_device_id 必须被拒
    let wrong_target_verifier =
        RcOwnerTicketVerifier::new(&srv_pub_hex, uid.clone(), "999888777".to_string()).unwrap();
    assert!(wrong_target_verifier.verify_ticket(&payload, now).is_err());

    // 错 user_id 必须被拒
    let wrong_user_verifier = RcOwnerTicketVerifier::new(
        &srv_pub_hex,
        "00000000-0000-0000-0000-000000000000".to_string(),
        target_did.clone(),
    )
    .unwrap();
    assert!(wrong_user_verifier.verify_ticket(&payload, now).is_err());

    // 错 hello_session_id / 错 salt / 篡改 PoP 签名必须被拒
    assert!(verifier
        .verify_challenge_signature(&verified, hello_sid + 1, &salt, &pop_sig)
        .is_err());
    let mut bad_salt = salt;
    bad_salt[0] ^= 0xFF;
    assert!(verifier
        .verify_challenge_signature(&verified, hello_sid, &bad_salt, &pop_sig)
        .is_err());
    let mut bad_sig = pop_sig.clone();
    bad_sig[0] ^= 0xFF;
    assert!(verifier
        .verify_challenge_signature(&verified, hello_sid, &salt, &bad_sig)
        .is_err());

    // 额外验证规范 PoP 消息格式
    let pop_msg = owner_pop_signing_message(hello_sid, &salt, &target_did);
    assert!(pop_msg.starts_with(OWNER_POP_DOMAIN));
    let caller_pub_bytes = decode_hex(&verified.caller_pubkey_hex).unwrap();
    UnparsedPublicKey::new(&ED25519, &caller_pub_bytes)
        .verify(&pop_msg, &pop_sig)
        .unwrap();

    let _ = fs::remove_dir_all(&dir);
}
