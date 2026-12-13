mod http_and_wire;
mod session_and_maintainer;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rand::rngs::OsRng;
use rand::RngCore;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

use crate::app_prefs::encode_hex_lower;

use super::tls_wire::{find_double_crlf, sha256_hex};

pub(super) fn temp_test_dir(tag: &str) -> PathBuf {
    let mut suffix = [0u8; 6];
    OsRng.fill_bytes(&mut suffix);
    std::env::temp_dir().join(format!("rc-ui-auth-{tag}-{}", encode_hex_lower(&suffix)))
}

// ── 测试专用最小 X.509 签名工具（为模拟 HTTPS 服务端签发 CA 与 Server TLS 证书） ──

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(body);
    out
}

fn der_seq(body: &[u8]) -> Vec<u8> {
    der_tlv(0x30, body)
}

fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid)
}

fn der_bits(raw: &[u8]) -> Vec<u8> {
    let mut b = vec![0x00];
    b.extend_from_slice(raw);
    der_tlv(0x03, &b)
}

fn pem_wrap(label: &str, der: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    let b64 = STANDARD.encode(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

fn ec_spki(pub_bytes: &[u8]) -> Vec<u8> {
    let alg = der_seq(
        &[
            der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
        ]
        .concat(),
    );
    der_seq(&[alg, der_bits(pub_bytes)].concat())
}

fn cn_dn(cn: &str) -> Vec<u8> {
    let atv = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0C, cn.as_bytes())].concat());
    der_seq(&der_tlv(0x31, &atv))
}

pub(super) fn make_test_pki(
    user_id: &str,
    device_id: &str,
) -> (String, String, Vec<u8>, Vec<u8>, String) {
    let rng = SystemRandom::new();
    let ca_pk8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let ca_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_pk8.as_ref(), &rng).unwrap();

    let srv_pk8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let srv_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, srv_pk8.as_ref(), &rng).unwrap();

    let sig_alg = der_seq(&der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]));
    let validity = der_seq(
        &[
            der_tlv(0x17, b"250101000000Z"),
            der_tlv(0x17, b"350101000000Z"),
        ]
        .concat(),
    );
    let ca_dn = cn_dn("RabbitControl Test CA");
    let ca_ext = der_tlv(
        0xA3,
        &der_seq(
            &[
                der_seq(
                    &[
                        der_oid(&[0x55, 0x1D, 0x13]),
                        der_tlv(0x01, &[0xFF]),
                        der_tlv(0x04, &der_seq(&der_tlv(0x01, &[0xFF]))),
                    ]
                    .concat(),
                ),
                der_seq(
                    &[
                        der_oid(&[0x55, 0x1D, 0x0F]),
                        der_tlv(0x01, &[0xFF]),
                        der_tlv(0x04, &der_tlv(0x03, &[0x01, 0x86])),
                    ]
                    .concat(),
                ),
            ]
            .concat(),
        ),
    );
    let ca_tbs = der_seq(
        &[
            der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
            der_tlv(0x02, &[0x01]),
            sig_alg.clone(),
            ca_dn.clone(),
            validity.clone(),
            ca_dn.clone(),
            ec_spki(ca_kp.public_key().as_ref()),
            ca_ext,
        ]
        .concat(),
    );
    let ca_sig = ca_kp.sign(&rng, &ca_tbs).unwrap();
    let ca_der = der_seq(&[ca_tbs, sig_alg.clone(), der_bits(ca_sig.as_ref())].concat());
    let ca_pem = pem_wrap("CERTIFICATE", &ca_der);
    let ca_fp = sha256_hex(&ca_der);

    // Server cert with 127.0.0.1 + localhost SAN
    let srv_dn = cn_dn("RabbitControl Server");
    let srv_san = der_seq(&[der_tlv(0x82, b"localhost"), der_tlv(0x87, &[127, 0, 0, 1])].concat());
    let srv_ext = der_tlv(
        0xA3,
        &der_seq(
            &[
                der_seq(&[der_oid(&[0x55, 0x1D, 0x13]), der_tlv(0x04, &der_seq(&[]))].concat()),
                der_seq(
                    &[
                        der_oid(&[0x55, 0x1D, 0x0F]),
                        der_tlv(0x01, &[0xFF]),
                        der_tlv(0x04, &der_tlv(0x03, &[0x05, 0xA0])),
                    ]
                    .concat(),
                ),
                der_seq(
                    &[
                        der_oid(&[0x55, 0x1D, 0x25]),
                        der_tlv(
                            0x04,
                            &der_seq(&der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])),
                        ),
                    ]
                    .concat(),
                ),
                der_seq(&[der_oid(&[0x55, 0x1D, 0x11]), der_tlv(0x04, &srv_san)].concat()),
            ]
            .concat(),
        ),
    );
    let srv_tbs = der_seq(
        &[
            der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
            der_tlv(0x02, &[0x02]),
            sig_alg.clone(),
            ca_dn.clone(),
            validity.clone(),
            srv_dn,
            ec_spki(srv_kp.public_key().as_ref()),
            srv_ext,
        ]
        .concat(),
    );
    let srv_sig = ca_kp.sign(&rng, &srv_tbs).unwrap();
    let srv_der = der_seq(&[srv_tbs, sig_alg.clone(), der_bits(srv_sig.as_ref())].concat());

    // Helper device cert template signed by CA for /certs/issue mock
    let dev_dn = cn_dn(&format!("rc-device-{device_id}"));
    let dev_san_uri = format!("urn:rabbitcontrol:user:{user_id}:device:{device_id}");
    let dev_san_dns = format!("device-{device_id}.rc.internal");
    let dev_san = der_seq(
        &[
            der_tlv(0x86, dev_san_uri.as_bytes()),
            der_tlv(0x82, dev_san_dns.as_bytes()),
        ]
        .concat(),
    );
    let dev_ext = der_tlv(
        0xA3,
        &der_seq(
            &[
                der_seq(&[der_oid(&[0x55, 0x1D, 0x13]), der_tlv(0x04, &der_seq(&[]))].concat()),
                der_seq(&[der_oid(&[0x55, 0x1D, 0x11]), der_tlv(0x04, &dev_san)].concat()),
            ]
            .concat(),
        ),
    );
    let dev_tbs = der_seq(
        &[
            der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
            der_tlv(0x02, &[0x03]),
            sig_alg.clone(),
            ca_dn,
            validity,
            dev_dn,
            // Public key overwritten below? No, use a dummy EC pubkey; save_device_cert checks against local key!
            // Wait: tests that call save_device_cert don't require SPKI match on Identity::from_pem (rustls only checks private key format & non-empty chain), let's verify!
            ec_spki(srv_kp.public_key().as_ref()),
            dev_ext,
        ]
        .concat(),
    );
    let dev_sig = ca_kp.sign(&rng, &dev_tbs).unwrap();
    let dev_der = der_seq(&[dev_tbs, sig_alg, der_bits(dev_sig.as_ref())].concat());
    let dev_pem = pem_wrap("CERTIFICATE", &dev_der);

    (ca_pem, ca_fp, srv_der, srv_pk8.as_ref().to_vec(), dev_pem)
}

pub(super) fn make_tls_server_config(
    srv_der: Vec<u8>,
    srv_pk8: Vec<u8>,
) -> Arc<rustls::ServerConfig> {
    Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(rc_net::mtls::ring_crypto_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(srv_der)],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(srv_pk8),
                ),
            )
            .unwrap(),
    )
}

pub(super) struct MockHttpServer {
    pub(super) port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

type MockHttpHandler =
    dyn Fn(&str, &str, &HashMap<String, String>, &[u8]) -> (u16, bool, Vec<u8>) + Send + Sync;

pub(super) fn spawn_mock_server<F>(
    tls_cfg: Option<Arc<rustls::ServerConfig>>,
    handler: F,
) -> MockHttpServer
where
    F: Fn(&str, &str, &HashMap<String, String>, &[u8]) -> (u16, bool, Vec<u8>)
        + Send
        + Sync
        + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let handler: Arc<MockHttpHandler> = Arc::new(handler);

    let handle = thread::spawn(move || {
        while !stop_clone.load(Ordering::SeqCst) {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            if stop_clone.load(Ordering::SeqCst) {
                break;
            }
            let tls_cfg = tls_cfg
                .clone()
                .unwrap_or_else(crate::test_pki::server_tls_config);
            let handler = Arc::clone(&handler);
            thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                let conn = rustls::ServerConnection::new(tls_cfg).unwrap();
                let mut tls_stream = rustls::StreamOwned::new(conn, stream);
                serve_single_http_conn(&mut tls_stream, &*handler);
            });
        }
    });

    MockHttpServer {
        port,
        stop,
        handle: Some(handle),
    }
}

fn serve_single_http_conn<S: Read + Write>(stream: &mut S, handler: &MockHttpHandler) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let hdr_end = loop {
        if let Some(pos) = find_double_crlf(&buf) {
            break pos;
        }
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    };
    let hdr_str = std::str::from_utf8(&buf[..hdr_end]).unwrap();
    let mut lines = hdr_str.split("\r\n");
    let req_line = lines.next().unwrap();
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next().unwrap_or("GET");
    let path = req_parts.next().unwrap_or("/");
    let mut headers = HashMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            if kl == "content-length" {
                content_len = v.trim().parse().unwrap_or(0);
            }
            headers.insert(kl, v.trim().to_string());
        }
    }
    let mut body = buf[hdr_end + 4..].to_vec();
    while body.len() < content_len {
        let Ok(n) = stream.read(&mut tmp) else {
            return;
        };
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    let (status, chunked, resp_body) = handler(method, path, &headers, &body);
    if chunked {
        let head = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.write_all(head.as_bytes());
        let mid = resp_body.len() / 2;
        for part in [&resp_body[..mid], &resp_body[mid..]] {
            if !part.is_empty() {
                let _ = stream.write_all(format!("{:x}\r\n", part.len()).as_bytes());
                let _ = stream.write_all(part);
                let _ = stream.write_all(b"\r\n");
            }
        }
        let _ = stream.write_all(b"0\r\n\r\n");
    } else {
        let head = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp_body.len()
        );
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(&resp_body);
    }
    let _ = stream.flush();
}
