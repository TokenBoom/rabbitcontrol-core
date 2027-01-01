#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use rc_net::quic::Identity;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

use crate::relay_transport::SessionMtlsBundle;

pub(crate) const TEST_USER_ID: &str = "usr-test";
pub(crate) const TEST_HOST_DID: &str = "100000001";
pub(crate) const TEST_CLIENT_DID: &str = "200000002";

const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(tag);
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() <= 0xFF {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.push((body.len() >> 8) as u8);
        out.push((body.len() & 0xFF) as u8);
    }
    out.extend_from_slice(body);
    out
}

fn der_sequence(body: &[u8]) -> Vec<u8> {
    der_tlv(0x30, body)
}

fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = B64.encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

fn build_ec_spki_der(uncompressed_pub: &[u8]) -> Vec<u8> {
    let alg_body = [der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)].concat();
    let spki = [der_sequence(&alg_body), der_bit_string(uncompressed_pub)].concat();
    der_sequence(&spki)
}

fn build_cn_dn_der(cn: &str) -> Vec<u8> {
    let atv = [der_oid(OID_COMMON_NAME), der_tlv(0x0C, cn.as_bytes())].concat();
    der_sequence(&der_tlv(0x31, &der_sequence(&atv)))
}

fn sign_x509_v3(
    ca_kp: &EcdsaKeyPair,
    serial: u8,
    issuer_dn: &[u8],
    subject_dn: &[u8],
    spki_der: &[u8],
    exts: &[u8],
) -> Vec<u8> {
    sign_x509_v3_with_validity(
        ca_kp,
        serial,
        issuer_dn,
        subject_dn,
        spki_der,
        exts,
        b"250101000000Z",
        b"350101000000Z",
    )
}

#[allow(clippy::too_many_arguments)]
fn sign_x509_v3_with_validity(
    ca_kp: &EcdsaKeyPair,
    serial: u8,
    issuer_dn: &[u8],
    subject_dn: &[u8],
    spki_der: &[u8],
    exts: &[u8],
    not_before: &[u8],
    not_after: &[u8],
) -> Vec<u8> {
    let sig_alg = der_sequence(&der_oid(OID_ECDSA_WITH_SHA256));
    let validity = der_sequence(&[der_tlv(0x17, not_before), der_tlv(0x17, not_after)].concat());
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x02, &[0x02])));
    tbs_body.extend_from_slice(&der_tlv(0x02, &[serial]));
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(issuer_dn);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(subject_dn);
    tbs_body.extend_from_slice(spki_der);
    tbs_body.extend_from_slice(exts);
    let tbs = der_sequence(&tbs_body);
    let sig = ca_kp.sign(&SystemRandom::new(), &tbs).unwrap();
    let cert_body = [tbs, sig_alg, der_bit_string(sig.as_ref())].concat();
    der_sequence(&cert_body)
}

pub(crate) struct TestCa {
    pub(crate) ca_pem: String,
    ca_dn: Vec<u8>,
    ca_kp: EcdsaKeyPair,
    next_serial: u8,
}

impl TestCa {
    pub(crate) fn new(cn: &str) -> Self {
        let rng = SystemRandom::new();
        let pk8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let ca_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pk8.as_ref(), &rng).unwrap();
        let ca_spki = build_ec_spki_der(ca_kp.public_key().as_ref());
        let ca_dn = build_cn_dn_der(cn);
        let bc = [
            der_oid(&[0x55, 0x1D, 0x13]),
            der_tlv(0x01, &[0xFF]),
            der_tlv(0x04, &der_sequence(&der_tlv(0x01, &[0xFF]))),
        ]
        .concat();
        let ku = [
            der_oid(&[0x55, 0x1D, 0x0F]),
            der_tlv(0x01, &[0xFF]),
            der_tlv(0x04, &der_tlv(0x03, &[0x01, 0x86])),
        ]
        .concat();
        let exts = der_tlv(
            0xA3,
            &der_sequence(&[der_sequence(&bc), der_sequence(&ku)].concat()),
        );
        let ca_der = sign_x509_v3(&ca_kp, 1, &ca_dn, &ca_dn, &ca_spki, &exts);
        Self {
            ca_pem: encode_pem("CERTIFICATE", &ca_der),
            ca_dn,
            ca_kp,
            next_serial: 2,
        }
    }

    pub(crate) fn issue_leaf(&mut self, cn: &str, san_entries: &[Vec<u8>]) -> (String, String) {
        self.issue_leaf_with_validity(cn, san_entries, b"250101000000Z", b"350101000000Z")
    }

    pub(crate) fn issue_leaf_with_validity(
        &mut self,
        cn: &str,
        san_entries: &[Vec<u8>],
        not_before: &[u8],
        not_after: &[u8],
    ) -> (String, String) {
        let rng = SystemRandom::new();
        let pk8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pk8.as_ref(), &rng).unwrap();
        let spki = build_ec_spki_der(kp.public_key().as_ref());
        let dn = build_cn_dn_der(cn);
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
        let san = [
            der_oid(&[0x55, 0x1D, 0x11]),
            der_tlv(0x04, &der_sequence(&san_entries.concat())),
        ]
        .concat();
        let exts = der_tlv(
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
        );
        let serial = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(2);
        let cert_der = sign_x509_v3_with_validity(
            &self.ca_kp,
            serial,
            &self.ca_dn,
            &dn,
            &spki,
            &exts,
            not_before,
            not_after,
        );
        (
            encode_pem("CERTIFICATE", &cert_der),
            encode_pem("PRIVATE KEY", pk8.as_ref()),
        )
    }

    pub(crate) fn issue_device(&mut self, user_id: &str, device_id: &str) -> (String, String) {
        let san_uri = format!("urn:rabbitcontrol:user:{user_id}:device:{device_id}");
        let san_dns = format!("device-{device_id}.rc.internal");
        self.issue_leaf(
            &format!("rc-device-{device_id}"),
            &[
                der_tlv(0x86, san_uri.as_bytes()),
                der_tlv(0x82, san_dns.as_bytes()),
                der_tlv(0x87, &[127, 0, 0, 1]),
            ],
        )
    }

    pub(crate) fn issue_expired_device(
        &mut self,
        user_id: &str,
        device_id: &str,
    ) -> (String, String) {
        let san_uri = format!("urn:rabbitcontrol:user:{user_id}:device:{device_id}");
        let san_dns = format!("device-{device_id}.rc.internal");
        self.issue_leaf_with_validity(
            &format!("rc-device-{device_id}"),
            &[
                der_tlv(0x86, san_uri.as_bytes()),
                der_tlv(0x82, san_dns.as_bytes()),
                der_tlv(0x87, &[127, 0, 0, 1]),
            ],
            b"200101000000Z",
            b"210101000000Z",
        )
    }

    pub(crate) fn issue_server_loopback(&mut self) -> (String, String) {
        self.issue_leaf(
            "127.0.0.1",
            &[
                der_tlv(0x82, b"localhost"),
                der_tlv(0x82, b"rabbitcontrol"),
                der_tlv(0x82, b"auth-backend.corp.internal"),
                der_tlv(0x82, b"signal-backend.corp.internal"),
                der_tlv(0x82, b"signal.corp.internal"),
                der_tlv(0x87, &[127, 0, 0, 1]),
                der_tlv(0x87, &std::net::Ipv6Addr::LOCALHOST.octets()),
            ],
        )
    }
}

pub(crate) struct SharedTestPki {
    pub(crate) ca_pem: String,
    pub(crate) host_cert_pem: String,
    pub(crate) host_key_pem: String,
    pub(crate) client_cert_pem: String,
    pub(crate) client_key_pem: String,
    pub(crate) relay_cert_pem: String,
    pub(crate) relay_key_pem: String,
}

pub(crate) fn shared_pki() -> &'static SharedTestPki {
    static PKI: OnceLock<SharedTestPki> = OnceLock::new();
    PKI.get_or_init(|| {
        let mut ca = TestCa::new("RabbitControl Test Root CA");
        let (host_cert_pem, host_key_pem) = ca.issue_device(TEST_USER_ID, TEST_HOST_DID);
        let (client_cert_pem, client_key_pem) = ca.issue_device(TEST_USER_ID, TEST_CLIENT_DID);
        let (relay_cert_pem, relay_key_pem) = ca.issue_server_loopback();
        SharedTestPki {
            ca_pem: ca.ca_pem,
            host_cert_pem,
            host_key_pem,
            client_cert_pem,
            client_key_pem,
            relay_cert_pem,
            relay_key_pem,
        }
    })
}

pub(crate) fn host_mtls_bundle() -> SessionMtlsBundle {
    let p = shared_pki();
    SessionMtlsBundle {
        cert_pem: p.host_cert_pem.clone(),
        key_pem: p.host_key_pem.clone(),
        ca_cert_pem: p.ca_pem.clone(),
        local_user_id: TEST_USER_ID.to_string(),
        expected_peer_device_id: None,
        expected_peer_user_id: None,
    }
}

pub(crate) fn client_mtls_bundle() -> SessionMtlsBundle {
    let p = shared_pki();
    SessionMtlsBundle {
        cert_pem: p.client_cert_pem.clone(),
        key_pem: p.client_key_pem.clone(),
        ca_cert_pem: p.ca_pem.clone(),
        local_user_id: TEST_USER_ID.to_string(),
        expected_peer_device_id: Some(TEST_HOST_DID.to_string()),
        expected_peer_user_id: None,
    }
}

pub(crate) fn mtls_bundle_for_peer(expected_peer_did: &str) -> SessionMtlsBundle {
    let mut b = client_mtls_bundle();
    b.expected_peer_device_id = Some(expected_peer_did.to_string());
    b
}

pub(crate) fn server_tls_config() -> Arc<rustls::ServerConfig> {
    static CFG: OnceLock<Arc<rustls::ServerConfig>> = OnceLock::new();
    Arc::clone(CFG.get_or_init(|| {
        let p = shared_pki();
        let certs = Identity::certs_from_pem(&p.relay_cert_pem).unwrap();
        let key = rustls_pemfile::private_key(&mut p.relay_key_pem.as_bytes())
            .unwrap()
            .unwrap();
        Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rc_net::mtls::ring_crypto_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
        )
    }))
}

pub(crate) fn wrap_server_tls(
    tcp: std::net::TcpStream,
) -> rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream> {
    let conn = rustls::ServerConnection::new(server_tls_config()).unwrap();
    rustls::StreamOwned::new(conn, tcp)
}

pub(crate) fn mtls_relay_server_config() -> Arc<rustls::ServerConfig> {
    let p = shared_pki();
    let mut root_store = rustls::RootCertStore::empty();
    for cert in Identity::certs_from_pem(&p.ca_pem).unwrap() {
        root_store.add(cert).unwrap();
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(root_store),
        Arc::new(rc_net::mtls::ring_crypto_provider()),
    )
    .build()
    .unwrap();
    let certs = Identity::certs_from_pem(&p.relay_cert_pem).unwrap();
    let key = rustls_pemfile::private_key(&mut p.relay_key_pem.as_bytes())
        .unwrap()
        .unwrap();
    Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(rc_net::mtls::ring_crypto_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .unwrap(),
    )
}

/// 启动支持 mTLS + `RCR1` 配对转发的单会话模拟中继（双向零拷贝字节转发）。
pub(crate) fn spawn_mtls_rcr1_relay_once() -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>)
{
    let cfg = mtls_relay_server_config();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        let mut streams = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(15);
        while streams.len() < 2 && Instant::now() < deadline && !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((tcp, _)) => {
                    tcp.set_nonblocking(false).unwrap();
                    tcp.set_nodelay(true).ok();
                    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    tcp.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
                    let conn = rustls::ServerConnection::new(Arc::clone(&cfg)).unwrap();
                    let mut tls = rustls::StreamOwned::new(conn, tcp);
                    let mut hdr = [0u8; 6];
                    if tls.read_exact(&mut hdr).is_ok() && &hdr[..4] == b"RCR1" {
                        let mut tok = vec![0u8; usize::from(hdr[5])];
                        if tls.read_exact(&mut tok).is_ok() {
                            streams.push(tls);
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        if streams.len() != 2 {
            return;
        }
        for s in &mut streams {
            let _ = s.write_all(&[0x00]);
            let _ = s.flush();
        }
        let mut it = streams.into_iter();
        let mut s0 = it.next().unwrap();
        let mut s1 = it.next().unwrap();
        s0.sock.set_nonblocking(true).unwrap();
        s1.sock.set_nonblocking(true).unwrap();
        let mut buf0 = [0u8; 16384];
        let mut buf1 = [0u8; 16384];
        while !stop_c.load(Ordering::Acquire) {
            let mut progressed = false;
            match s0.read(&mut buf0) {
                Ok(0) => break,
                Ok(n) => {
                    s1.sock.set_nonblocking(false).ok();
                    if s1.write_all(&buf0[..n]).is_err() || s1.flush().is_err() {
                        break;
                    }
                    s1.sock.set_nonblocking(true).ok();
                    progressed = true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
            match s1.read(&mut buf1) {
                Ok(0) => break,
                Ok(n) => {
                    s0.sock.set_nonblocking(false).ok();
                    if s0.write_all(&buf1[..n]).is_err() || s0.flush().is_err() {
                        break;
                    }
                    s0.sock.set_nonblocking(true).ok();
                    progressed = true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
            if !progressed {
                thread::sleep(Duration::from_millis(2));
            }
        }
    });
    (addr, stop, handle)
}
