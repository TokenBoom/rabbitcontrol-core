mod multistream;
mod queues_and_framing;
mod roundtrip_and_mtls;

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rc_net::quic::Identity;
use rc_net::{NetEvent, Transport};

use super::transport::TcpRelayTransport;
use super::types::REPLY_OK;

impl super::queues::EnqueueOutcome {
    pub(super) const fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }
}

impl super::queues::TxQueue {
    pub(super) fn pop_next(&self) -> Option<Vec<u8>> {
        use std::sync::atomic::Ordering;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(frame) = guard.urgent.pop_front() {
                return Some(frame);
            }
            if let Some(frame) = guard.reliable.pop_front() {
                self.queued_reliable_len
                    .store(guard.reliable.len(), Ordering::Relaxed);
                return Some(frame);
            }
            if let Some(item) = guard.datagram.pop_front() {
                guard.sub_datagram_accounting(item.layer_id, item.frame.len(), item.is_idr);
                self.sync_atomic_bytes(&guard);
                return Some(item.frame);
            }
            if guard.flush_needed {
                guard.flush_needed = false;
                continue;
            }
            if guard.closed {
                return None;
            }
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// 本地模拟 `RCR1` 中继服务器：验证双方握手令牌与角色，回复 `0x00` 后双向透明转发。
pub(super) fn spawn_mock_relay_pair_server(expected_token: String) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = thread::spawn(move || {
        let (mut s1, _) = listener.accept().unwrap();
        let (mut s2, _) = listener.accept().unwrap();
        let _ = s1.set_nodelay(true);
        let _ = s2.set_nodelay(true);

        let r1 = read_rcr1_handshake(&mut s1, &expected_token);
        let r2 = read_rcr1_handshake(&mut s2, &expected_token);
        assert_ne!(r1, r2, "host and client must use complementary roles");
        assert!(matches!(r1, 1 | 2) && matches!(r2, 1 | 2));

        s1.write_all(&[REPLY_OK]).unwrap();
        s2.write_all(&[REPLY_OK]).unwrap();

        let mut s1_r = s1.try_clone().unwrap();
        let mut s2_w = s2.try_clone().unwrap();
        let t1 = thread::spawn(move || {
            let _ = io::copy(&mut s1_r, &mut s2_w);
            let _ = s2_w.shutdown(Shutdown::Write);
        });
        let t2 = thread::spawn(move || {
            let _ = io::copy(&mut s2, &mut s1);
            let _ = s1.shutdown(Shutdown::Write);
        });
        let _ = t1.join();
        let _ = t2.join();
    });

    (addr, handle)
}

fn read_rcr1_handshake(stream: &mut TcpStream, expected_token: &str) -> u8 {
    let mut head = [0u8; 6];
    stream.read_exact(&mut head).unwrap();
    assert_eq!(&head[0..4], b"RCR1");
    let role = head[4];
    let token_len = head[5] as usize;
    let mut token = vec![0u8; token_len];
    stream.read_exact(&mut token).unwrap();
    assert_eq!(std::str::from_utf8(&token).unwrap(), expected_token);
    role
}

pub(super) fn collect_until(
    transport: &mut TcpRelayTransport,
    expected: usize,
    deadline: Instant,
) -> Vec<NetEvent> {
    let mut out = Vec::new();
    while out.len() < expected && Instant::now() < deadline {
        let mut batch = transport.poll(Duration::from_millis(50)).unwrap();
        out.append(&mut batch);
    }
    out
}

pub(super) fn wait_for_event(transport: &mut impl Transport, want: &NetEvent) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        for ev in transport.poll(Duration::from_millis(20)).unwrap() {
            if &ev == want {
                return;
            }
        }
    }
    panic!("timed out waiting for NetEvent: {want:?}");
}

pub(crate) mod mtls_test_certs {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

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

    fn build_ca_extensions_der() -> Vec<u8> {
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
        der_tlv(
            0xA3,
            &der_sequence(&[der_sequence(&bc), der_sequence(&ku)].concat()),
        )
    }

    fn build_leaf_extensions_der(san_entries: &[Vec<u8>]) -> Vec<u8> {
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
        spki_der: &[u8],
        exts: &[u8],
    ) -> Vec<u8> {
        let sig_alg = der_sequence(&der_oid(OID_ECDSA_WITH_SHA256));
        let validity = der_sequence(
            &[
                der_tlv(0x17, b"250101000000Z"),
                der_tlv(0x17, b"350101000000Z"),
            ]
            .concat(),
        );
        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x02, &[0x02])));
        tbs_body.extend_from_slice(&der_tlv(0x02, serial));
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

    pub struct TestCa {
        pub ca_pem: String,
        ca_dn: Vec<u8>,
        ca_kp: EcdsaKeyPair,
        next_serial: u8,
    }

    impl TestCa {
        pub fn new(cn: &str) -> Self {
            let rng = SystemRandom::new();
            let pk8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let ca_kp =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pk8.as_ref(), &rng)
                    .unwrap();
            let ca_spki = build_ec_spki_der(ca_kp.public_key().as_ref());
            let ca_dn = build_cn_dn_der(cn);
            let ca_der = sign_x509_v3(
                &ca_kp,
                &[0x01],
                &ca_dn,
                &ca_dn,
                &ca_spki,
                &build_ca_extensions_der(),
            );
            Self {
                ca_pem: encode_pem("CERTIFICATE", &ca_der),
                ca_dn,
                ca_kp,
                next_serial: 2,
            }
        }

        pub fn issue_device(&mut self, user_id: &str, device_id: &str) -> (String, String) {
            let rng = SystemRandom::new();
            let pk8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pk8.as_ref(), &rng)
                .unwrap();
            let spki = build_ec_spki_der(kp.public_key().as_ref());
            let dn = build_cn_dn_der(&format!("rc-device-{device_id}"));
            let san_uri = format!("urn:rabbitcontrol:user:{user_id}:device:{device_id}");
            let san_dns = format!("device-{device_id}.rc.internal");
            let serial = self.next_serial;
            self.next_serial += 1;
            let cert_der = sign_x509_v3(
                &self.ca_kp,
                &[serial],
                &self.ca_dn,
                &dn,
                &spki,
                &build_leaf_extensions_der(&[
                    der_tlv(0x86, san_uri.as_bytes()),
                    der_tlv(0x82, san_dns.as_bytes()),
                    der_tlv(0x87, &[127, 0, 0, 1]),
                ]),
            );
            (
                encode_pem("CERTIFICATE", &cert_der),
                encode_pem("PRIVATE KEY", pk8.as_ref()),
            )
        }

        pub fn issue_server_for_loopback(&mut self) -> (String, String) {
            let rng = SystemRandom::new();
            let pk8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pk8.as_ref(), &rng)
                .unwrap();
            let spki = build_ec_spki_der(kp.public_key().as_ref());
            let dn = build_cn_dn_der("127.0.0.1");
            let serial = self.next_serial;
            self.next_serial += 1;
            let cert_der = sign_x509_v3(
                &self.ca_kp,
                &[serial],
                &self.ca_dn,
                &dn,
                &spki,
                &build_leaf_extensions_der(&[
                    der_tlv(0x82, b"localhost"),
                    der_tlv(0x87, &[127, 0, 0, 1]),
                ]),
            );
            (
                encode_pem("CERTIFICATE", &cert_der),
                encode_pem("PRIVATE KEY", pk8.as_ref()),
            )
        }
    }
}

pub(crate) fn build_mock_mtls_relay_server_config(
    ca_pem: &str,
    srv_cert_pem: &str,
    srv_key_pem: &str,
) -> Arc<rustls::ServerConfig> {
    let mut root_store = rustls::RootCertStore::empty();
    for cert in Identity::certs_from_pem(ca_pem).unwrap() {
        root_store.add(cert).unwrap();
    }
    let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(root_store),
        Arc::new(rc_net::mtls::ring_crypto_provider()),
    )
    .build()
    .unwrap();
    let certs = Identity::certs_from_pem(srv_cert_pem).unwrap();
    let key = rustls_pemfile::private_key(&mut srv_key_pem.as_bytes())
        .unwrap()
        .unwrap();
    let cfg =
        rustls::ServerConfig::builder_with_provider(Arc::new(rc_net::mtls::ring_crypto_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(certs, key)
            .unwrap();
    Arc::new(cfg)
}

pub(crate) fn spawn_mock_mtls_relay_server(
    server_cfg: Arc<rustls::ServerConfig>,
) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let mut conns: Vec<(
            u8,
            String,
            rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
        )> = Vec::new();
        for _ in 0..2 {
            let (tcp, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
            let mut stream = rustls::StreamOwned::new(conn, tcp);
            let mut hdr = [0u8; 6];
            if stream.read_exact(&mut hdr).is_err() {
                return;
            }
            assert_eq!(&hdr[..4], b"RCR1");
            let role = hdr[4];
            let tok_len = usize::from(hdr[5]);
            let mut tok = vec![0u8; tok_len];
            stream.read_exact(&mut tok).unwrap();
            let tok_s = String::from_utf8(tok).unwrap();
            conns.push((role, tok_s, stream));
        }
        assert_eq!(conns[0].1, conns[1].1);
        for (_, _, s) in &mut conns {
            s.write_all(&[0x00]).unwrap();
            s.flush().unwrap();
        }
        let (mut s0, mut s1) = {
            let mut it = conns.into_iter();
            (it.next().unwrap().2, it.next().unwrap().2)
        };
        let s0_tcp = s0.sock.try_clone().unwrap();
        let s1_tcp = s1.sock.try_clone().unwrap();
        // 简单轮询双向转发，使用 StreamOwned（各自独占一端）需拆半工；改用直接读取每条可用记录转发太复杂，
        // 这里设置短 read_timeout 轮流读取并转发。
        s0.sock
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        s1.sock
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        let f = thread::spawn(move || {
            let mut buf = [0u8; 8192];
            let mut closed0 = false;
            let mut closed1 = false;
            let deadline = Instant::now() + Duration::from_secs(5);
            while !(closed0 && closed1) && Instant::now() < deadline {
                if !closed0 {
                    match s0.read(&mut buf) {
                        Ok(0) => {
                            closed0 = true;
                            let _ = s1_tcp.shutdown(Shutdown::Write);
                        }
                        Ok(n) => {
                            if s1.write_all(&buf[..n]).is_err() || s1.flush().is_err() {
                                break;
                            }
                        }
                        Err(e)
                            if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                        Err(_) => closed0 = true,
                    }
                }
                if !closed1 {
                    match s1.read(&mut buf) {
                        Ok(0) => {
                            closed1 = true;
                            let _ = s0_tcp.shutdown(Shutdown::Write);
                        }
                        Ok(n) => {
                            if s0.write_all(&buf[..n]).is_err() || s0.flush().is_err() {
                                break;
                            }
                        }
                        Err(e)
                            if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                        Err(_) => closed1 = true,
                    }
                }
            }
        });
        let _ = f.join();
    });
    (addr, handle)
}
