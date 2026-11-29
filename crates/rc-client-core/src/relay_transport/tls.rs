use std::io::{self, ErrorKind, Read, Write};
use std::sync::Arc;

use rc_net::mtls::{cert_sha256_hex, parse_rc_san_uri, PeerMtlsIdentity};
use rc_net::quic::Identity;
use rc_types::{Error, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, DistinguishedName,
    OtherError, RootCertStore, ServerConfig, ServerConnection, SignatureScheme,
};

use super::types::{RelayMtlsConfig, SessionMtlsBundle};

fn cert_rejected(reason: impl Into<String>) -> rustls::Error {
    rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
        io::Error::new(ErrorKind::InvalidData, reason.into()),
    ))))
}

fn validate_e2ee_peer_san_uri(
    end_entity: &[u8],
    expected_user_id: Option<&str>,
    expected_device_id: Option<&str>,
) -> std::result::Result<(), rustls::Error> {
    let Some((user_id, device_id)) = parse_rc_san_uri(end_entity) else {
        return Err(cert_rejected(
            "peer certificate missing valid urn:rabbitcontrol:user:<uid>:device:<did> SAN URI",
        ));
    };
    if let Some(exp_uid) = expected_user_id {
        if !user_id.eq_ignore_ascii_case(exp_uid) {
            return Err(cert_rejected(format!(
                "peer certificate user_id mismatch: expected {exp_uid}, got {user_id}"
            )));
        }
    }
    if let Some(exp_did) = expected_device_id {
        if device_id != exp_did {
            return Err(cert_rejected(format!(
                "peer certificate device_id mismatch: expected {exp_did}, got {device_id}"
            )));
        }
    }
    Ok(())
}

#[derive(Debug)]
struct RcE2eeClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    expected_user_id: Option<String>,
    expected_device_id: Option<String>,
}

impl ClientCertVerifier for RcE2eeClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        validate_e2ee_peer_san_uri(
            end_entity.as_ref(),
            self.expected_user_id.as_deref(),
            self.expected_device_id.as_deref(),
        )?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }
}

#[derive(Debug)]
struct RcE2eeServerCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    expected_user_id: Option<String>,
    expected_device_id: Option<String>,
}

impl ServerCertVerifier for RcE2eeServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        validate_e2ee_peer_san_uri(
            end_entity.as_ref(),
            self.expected_user_id.as_deref(),
            self.expected_device_id.as_deref(),
        )?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

fn build_root_cert_store(ca_cert_pem: &str) -> Result<RootCertStore> {
    let ca_certs = Identity::certs_from_pem(ca_cert_pem)?;
    if ca_certs.is_empty() {
        return Err(Error::InvalidConfig(
            "relay CA PEM contains no certificates".to_string(),
        ));
    }
    let mut roots = RootCertStore::empty();
    for c in ca_certs {
        roots
            .add(c)
            .map_err(|e| Error::InvalidConfig(format!("invalid relay CA cert: {e}")))?;
    }
    Ok(roots)
}

pub(super) fn parse_relay_server_name(
    relay_addr: &str,
    override_name: Option<&str>,
) -> Result<ServerName<'static>> {
    let host_str = if let Some(over) = override_name.map(str::trim).filter(|s| !s.is_empty()) {
        over.trim_start_matches('[')
            .trim_end_matches(']')
            .to_string()
    } else {
        let trimmed = relay_addr.trim();
        if let Some(rest) = trimmed.strip_prefix('[') {
            if let Some((ip_part, _)) = rest.split_once(']') {
                ip_part.to_string()
            } else {
                trimmed.to_string()
            }
        } else if trimmed.bytes().filter(|&b| b == b':').count() == 1 {
            let (host, _) = trimmed.split_once(':').expect("single colon");
            host.to_string()
        } else {
            trimmed.to_string()
        }
    };
    ServerName::try_from(host_str)
        .map_err(|e| Error::InvalidConfig(format!("invalid relay TLS server name: {e}")))
}

pub(super) fn build_outer_relay_client_config(mtls: &RelayMtlsConfig) -> Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = build_root_cert_store(&mtls.ca_cert_pem)?;
    let identity = Identity::from_pem(&mtls.client_cert_pem, &mtls.client_key_pem)?;
    ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::InvalidConfig(format!("relay outer tls versions: {e}")))?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            identity.cert_chain().to_vec(),
            identity
                .cert_chain()
                .first()
                .and_then(|_| {
                    rustls_pemfile::private_key(&mut mtls.client_key_pem.as_bytes())
                        .ok()
                        .flatten()
                })
                .ok_or_else(|| Error::InvalidConfig("invalid relay client key pem".to_string()))?,
        )
        .map_err(|e| Error::InvalidConfig(format!("relay outer client auth cert: {e}")))
}

pub(super) fn build_e2ee_server_config(bundle: &SessionMtlsBundle) -> Result<ServerConfig> {
    let mtls = bundle.to_quic_mtls_config().map_err(Error::InvalidConfig)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    for c in &mtls.ca_certs {
        roots
            .add(c.clone())
            .map_err(|e| Error::InvalidConfig(format!("e2ee root cert: {e}")))?;
    }
    let inner = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
        .build()
        .map_err(|e| Error::InvalidConfig(format!("e2ee client verifier: {e}")))?;
    let verifier = Arc::new(RcE2eeClientCertVerifier {
        inner,
        expected_user_id: mtls.expected_peer_user_id,
        expected_device_id: mtls.expected_peer_device_id,
    });
    let key = rustls_pemfile::private_key(&mut bundle.key_pem.as_bytes())
        .map_err(|e| Error::InvalidConfig(format!("e2ee key pem: {e}")))?
        .ok_or_else(|| Error::InvalidConfig("e2ee key pem empty".to_string()))?;
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::InvalidConfig(format!("e2ee tls versions: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(mtls.identity.cert_chain().to_vec(), key)
        .map_err(|e| Error::InvalidConfig(format!("e2ee server cert: {e}")))
}

pub(super) fn build_e2ee_client_config(
    bundle: &SessionMtlsBundle,
) -> Result<(ClientConfig, ServerName<'static>)> {
    let mtls = bundle.to_quic_mtls_config().map_err(Error::InvalidConfig)?;
    let peer_did = mtls.expected_peer_device_id.as_deref().ok_or_else(|| {
        Error::InvalidConfig(
            "E2EE relay client requires expected_peer_device_id to verify peer certificate"
                .to_string(),
        )
    })?;
    let server_name = ServerName::try_from(format!("device-{peer_did}.rc.internal"))
        .map_err(|e| Error::InvalidConfig(format!("e2ee server name: {e}")))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    for c in &mtls.ca_certs {
        roots
            .add(c.clone())
            .map_err(|e| Error::InvalidConfig(format!("e2ee root cert: {e}")))?;
    }
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
        .build()
        .map_err(|e| Error::InvalidConfig(format!("e2ee server verifier: {e}")))?;
    let verifier = Arc::new(RcE2eeServerCertVerifier {
        inner,
        expected_user_id: mtls.expected_peer_user_id,
        expected_device_id: mtls.expected_peer_device_id,
    });
    let key = rustls_pemfile::private_key(&mut bundle.key_pem.as_bytes())
        .map_err(|e| Error::InvalidConfig(format!("e2ee key pem: {e}")))?
        .ok_or_else(|| Error::InvalidConfig("e2ee key pem empty".to_string()))?;
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::InvalidConfig(format!("e2ee tls versions: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(mtls.identity.cert_chain().to_vec(), key)
        .map_err(|e| Error::InvalidConfig(format!("e2ee client cert: {e}")))?;
    Ok((cfg, server_name))
}

pub(super) enum E2eeTlsConn {
    Client(Box<ClientConnection>),
    Server(Box<ServerConnection>),
}

impl E2eeTlsConn {
    pub(super) fn is_handshaking(&self) -> bool {
        match self {
            Self::Client(c) => c.is_handshaking(),
            Self::Server(s) => s.is_handshaking(),
        }
    }

    pub(super) fn wants_read(&self) -> bool {
        match self {
            Self::Client(c) => c.wants_read(),
            Self::Server(s) => s.wants_read(),
        }
    }

    pub(super) fn wants_write(&self) -> bool {
        match self {
            Self::Client(c) => c.wants_write(),
            Self::Server(s) => s.wants_write(),
        }
    }

    pub(super) fn read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize> {
        match self {
            Self::Client(c) => c.read_tls(rd),
            Self::Server(s) => s.read_tls(rd),
        }
    }

    pub(super) fn write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize> {
        match self {
            Self::Client(c) => c.write_tls(wr),
            Self::Server(s) => s.write_tls(wr),
        }
    }

    pub(super) fn process_new_packets(
        &mut self,
    ) -> std::result::Result<rustls::IoState, rustls::Error> {
        match self {
            Self::Client(c) => c.process_new_packets(),
            Self::Server(s) => s.process_new_packets(),
        }
    }

    fn write_plaintext(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Client(c) => c.writer().write(buf),
            Self::Server(s) => s.writer().write(buf),
        }
    }

    fn read_plaintext(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Client(c) => c.reader().read(buf),
            Self::Server(s) => s.reader().read(buf),
        }
    }

    pub(super) fn peer_identity(&self) -> Option<PeerMtlsIdentity> {
        let certs = match self {
            Self::Client(c) => c.peer_certificates(),
            Self::Server(s) => s.peer_certificates(),
        }?;
        let leaf = certs.first()?.as_ref();
        let (user_id, device_id) = parse_rc_san_uri(leaf)?;
        Some(PeerMtlsIdentity {
            user_id,
            device_id,
            cert_fingerprint_sha256: cert_sha256_hex(leaf),
        })
    }
}

pub(super) struct TlsStack {
    pub(super) outer: Option<Box<ClientConnection>>,
    pub(super) inner: Option<E2eeTlsConn>,
}

impl TlsStack {
    pub(super) fn drain_client_out(
        conn: &mut ClientConnection,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        while conn.wants_write() {
            conn.write_tls(out)?;
        }
        Ok(())
    }

    pub(super) fn write_all_client(
        conn: &mut ClientConnection,
        mut plain: &[u8],
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        while !plain.is_empty() {
            let n = conn.writer().write(plain)?;
            if n == 0 {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "tls writer returned 0",
                ));
            }
            plain = &plain[n..];
            Self::drain_client_out(conn, out)?;
        }
        Self::drain_client_out(conn, out)?;
        Ok(())
    }

    pub(super) fn drain_e2ee_out(conn: &mut E2eeTlsConn, out: &mut Vec<u8>) -> io::Result<()> {
        while conn.wants_write() {
            conn.write_tls(out)?;
        }
        Ok(())
    }

    fn write_all_e2ee(
        conn: &mut E2eeTlsConn,
        mut plain: &[u8],
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        while !plain.is_empty() {
            let n = conn.write_plaintext(plain)?;
            if n == 0 {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "e2ee tls writer returned 0",
                ));
            }
            plain = &plain[n..];
            Self::drain_e2ee_out(conn, out)?;
        }
        Self::drain_e2ee_out(conn, out)?;
        Ok(())
    }

    pub(super) fn encrypt_into(
        &mut self,
        plain: &[u8],
        mid_scratch: &mut Vec<u8>,
        wire_out: &mut Vec<u8>,
    ) -> io::Result<()> {
        wire_out.clear();
        let mid_slice: &[u8] = match self.inner.as_mut() {
            Some(inner) => {
                mid_scratch.clear();
                Self::write_all_e2ee(inner, plain, mid_scratch)?;
                mid_scratch.as_slice()
            }
            None => plain,
        };
        match self.outer.as_mut() {
            Some(outer) => Self::write_all_client(outer, mid_slice, wire_out),
            None => {
                wire_out.extend_from_slice(mid_slice);
                Ok(())
            }
        }
    }

    pub(super) fn drain_pending_writes_into(
        &mut self,
        mid_scratch: &mut Vec<u8>,
        wire_out: &mut Vec<u8>,
    ) -> io::Result<()> {
        mid_scratch.clear();
        wire_out.clear();
        if let Some(inner) = self.inner.as_mut() {
            Self::drain_e2ee_out(inner, mid_scratch)?;
        }
        match self.outer.as_mut() {
            Some(outer) => {
                if !mid_scratch.is_empty() {
                    Self::write_all_client(outer, mid_scratch, wire_out)
                } else {
                    Self::drain_client_out(outer, wire_out)
                }
            }
            None => {
                wire_out.extend_from_slice(mid_scratch);
                Ok(())
            }
        }
    }

    fn drain_client_reader(conn: &mut ClientConnection, out: &mut Vec<u8>) -> io::Result<bool> {
        let mut tmp = [0u8; 16 * 1024];
        loop {
            match conn.reader().read(&mut tmp) {
                Ok(0) => return Ok(true),
                Ok(n) => out.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(e),
            }
        }
    }

    fn drain_e2ee_reader(conn: &mut E2eeTlsConn, out: &mut Vec<u8>) -> io::Result<bool> {
        let mut tmp = [0u8; 16 * 1024];
        loop {
            match conn.read_plaintext(&mut tmp) {
                Ok(0) => return Ok(true),
                Ok(n) => out.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(e),
            }
        }
    }

    fn feed_client_ciphertext(
        conn: &mut ClientConnection,
        mut net: &[u8],
        out: &mut Vec<u8>,
    ) -> io::Result<bool> {
        let mut eof = false;
        while !net.is_empty() {
            let n = conn.read_tls(&mut net)?;
            let state = conn
                .process_new_packets()
                .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
            if Self::drain_client_reader(conn, out)? || state.peer_has_closed() {
                eof = true;
            }
            if n == 0 {
                break;
            }
        }
        Ok(eof)
    }

    fn feed_e2ee_ciphertext(
        conn: &mut E2eeTlsConn,
        mut net: &[u8],
        out: &mut Vec<u8>,
    ) -> io::Result<bool> {
        let mut eof = false;
        while !net.is_empty() {
            let n = conn.read_tls(&mut net)?;
            let state = conn
                .process_new_packets()
                .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
            if Self::drain_e2ee_reader(conn, out)? || state.peer_has_closed() {
                eof = true;
            }
            if n == 0 {
                break;
            }
        }
        Ok(eof)
    }

    pub(super) fn drain_buffered_plaintext(
        &mut self,
        out_plain: &mut Vec<u8>,
    ) -> io::Result<(bool, bool)> {
        let mut eof = false;
        let mut mid = Vec::new();
        if let Some(outer) = self.outer.as_mut() {
            if Self::drain_client_reader(outer, &mut mid)? {
                eof = true;
            }
        }
        if let Some(inner) = self.inner.as_mut() {
            if !mid.is_empty() && Self::feed_e2ee_ciphertext(inner, &mid, out_plain)? {
                eof = true;
            }
            if Self::drain_e2ee_reader(inner, out_plain)? {
                eof = true;
            }
        } else {
            out_plain.extend_from_slice(&mid);
        }
        Ok((self.wants_write(), eof))
    }

    pub(super) fn decrypt_chunk_into(
        &mut self,
        net_bytes: &[u8],
        mid_scratch: &mut Vec<u8>,
        out_plain: &mut Vec<u8>,
    ) -> io::Result<(bool, bool)> {
        let mut eof = false;
        let mid_slice: &[u8] = if let Some(outer) = self.outer.as_mut() {
            mid_scratch.clear();
            if Self::feed_client_ciphertext(outer, net_bytes, mid_scratch)? {
                eof = true;
            }
            mid_scratch.as_slice()
        } else {
            net_bytes
        };

        if let Some(inner) = self.inner.as_mut() {
            if !mid_slice.is_empty() && Self::feed_e2ee_ciphertext(inner, mid_slice, out_plain)? {
                eof = true;
            }
        } else {
            out_plain.extend_from_slice(mid_slice);
        }

        Ok((self.wants_write(), eof))
    }

    fn wants_write(&self) -> bool {
        self.outer.as_ref().is_some_and(|c| c.wants_write())
            || self.inner.as_ref().is_some_and(|c| c.wants_write())
    }
}
