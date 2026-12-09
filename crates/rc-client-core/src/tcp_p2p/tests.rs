use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use rc_net::{NetEvent, Transport};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};

use crate::debug_log::P2pFailCause;
use crate::net_iface::LocalInterface;
use crate::p2p::P2pRole;
use crate::relay_transport::tests::mtls_test_certs::TestCa;
use crate::relay_transport::SessionMtlsBundle;

use super::{
    attempt_tcp_p2p_mtls, build_tcp_probe_tls_config, decode_and_verify_rcpt_packet,
    decode_punch_secret_strict, derive_rcpt_session_hash, encode_rcpt_packet,
    parse_tcp_probe_server_name, plan_tcp_punch_targets, probe_tcp_external_addr, punch_tcp_pair,
    RcptDecodeError, RcptKind, TcpP2pCandidates, MAX_INCOMING_TCP_PROBES, MAX_TCP_OUTBOUND_SYNS,
    MAX_TCP_TARGETS, RCPT_FLAG_WINNER, RCPT_KIND_HELLO, RCPT_KIND_READY, RCPT_KIND_SELECT,
    RCPT_MAGIC, RCPT_PACKET_LEN, RCPT_VERSION,
};

const TEST_SECRET_HEX: &str = "0123456789abcdef0123456789abcdef";
const OTHER_SECRET_HEX: &str = "fedcba9876543210fedcba9876543210";
const TEST_PROBE_TOKEN: &str = "abcdef0123456789abcdef0123456789";

fn pick_ephemeral_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn read_framed_json(stream: &mut impl Read) -> Value {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).expect("read frame len");
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).expect("read frame payload");
    serde_json::from_slice(&payload).expect("parse frame json")
}

fn write_framed_json(stream: &mut impl Write, val: &Value) {
    let payload = serde_json::to_vec(val).expect("serialize frame json");
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    stream.write_all(&frame).expect("write framed json");
    stream.flush().expect("flush framed json");
}

fn build_mock_tls_server_config(cert_pem: &str, key_pem: &str) -> Arc<ServerConfig> {
    let mut cert_reader = BufReader::new(cert_pem.as_bytes());
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<_, _>>()
        .expect("parse server certs");
    let mut key_reader = BufReader::new(key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .expect("read server key")
        .expect("server key present");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13 server")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("single server cert");
    Arc::new(cfg)
}

fn collect_until(transport: &mut impl Transport, expected: usize) -> Vec<NetEvent> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut out = Vec::new();
    while out.len() < expected && Instant::now() < deadline {
        let mut batch = transport.poll(Duration::from_millis(20)).expect("poll");
        out.append(&mut batch);
    }
    out
}

#[test]
fn rcpt_codec_roundtrip_and_strict_rejections() {
    // 严格密钥解析：拒绝空串、短串、长串、非十六进制、空白包裹
    assert!(decode_punch_secret_strict("").is_err());
    assert!(decode_punch_secret_strict("0123456789abcdef").is_err());
    assert!(decode_punch_secret_strict("0123456789abcdef0123456789abcdef0").is_err());
    assert!(decode_punch_secret_strict("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz").is_err());
    assert!(decode_punch_secret_strict(" 0123456789abcdef0123456789abcdef").is_err());

    let secret = decode_punch_secret_strict(TEST_SECRET_HEX).expect("valid 32-hex secret");
    let wrong_secret = decode_punch_secret_strict(OTHER_SECRET_HEX).expect("valid other secret");

    // session_hash 必须与 <= v0.2.74 域分离 FNV-1a + SplitMix64 已知答案向量严格一致（零线协议破坏）
    let hash8 = derive_rcpt_session_hash("sess-rcpt-001");
    assert_eq!(hash8, [0x7c, 0x9e, 0xb2, 0x01, 0x69, 0x09, 0x61, 0x3c]);
    assert_ne!(derive_rcpt_session_hash("sess-rcpt-002"), hash8);

    let s_nonce = [1, 2, 3, 4, 5, 6, 7, 8];
    let e_nonce = [9, 10, 11, 12, 13, 14, 15, 16];

    // HELLO / READY / SELECT(WINNER) / SELECT(LOSER) 全量往返
    let cases = [
        (
            RcptKind::Hello,
            P2pRole::Host,
            0u8,
            [0u8; 8],
            RCPT_KIND_HELLO,
        ),
        (
            RcptKind::Ready,
            P2pRole::Host,
            0u8,
            e_nonce,
            RCPT_KIND_READY,
        ),
        (
            RcptKind::Select,
            P2pRole::Client,
            RCPT_FLAG_WINNER,
            e_nonce,
            RCPT_KIND_SELECT,
        ),
        (
            RcptKind::Select,
            P2pRole::Client,
            0x00,
            e_nonce,
            RCPT_KIND_SELECT,
        ),
    ];

    for (kind, role, flags, echo, wire_kind) in cases {
        let wire = encode_rcpt_packet(kind, role, flags, hash8, s_nonce, echo, &secret);
        assert_eq!(wire.len(), RCPT_PACKET_LEN);
        assert_eq!(&wire[0..4], RCPT_MAGIC);
        assert_eq!(wire[4], RCPT_VERSION);
        assert_eq!(wire[5], wire_kind);
        assert_eq!(wire[6], role as u8);
        assert_eq!(wire[7], flags);

        let parsed = decode_and_verify_rcpt_packet(&wire, &secret).expect("valid RCPT must decode");
        assert_eq!(parsed.version, RCPT_VERSION);
        assert_eq!(parsed.kind, kind);
        assert_eq!(parsed.role, role);
        assert_eq!(parsed.flags, flags);
        assert_eq!(parsed.session_hash, hash8);
        assert_eq!(parsed.sender_nonce, s_nonce);
        assert_eq!(parsed.echo_nonce, echo);

        // 错误密钥必须拒绝
        assert_eq!(
            decode_and_verify_rcpt_packet(&wire, &wrong_secret),
            Err(RcptDecodeError::InvalidHmac)
        );
    }

    // 篡改任意单字节（0..48）均必须拒绝
    let hello = encode_rcpt_packet(
        RcptKind::Hello,
        P2pRole::Client,
        0,
        hash8,
        s_nonce,
        [0u8; 8],
        &secret,
    );
    for idx in 0..RCPT_PACKET_LEN {
        let mut tampered = hello;
        tampered[idx] ^= 0x01;
        assert!(
            decode_and_verify_rcpt_packet(&tampered, &secret).is_err(),
            "byte tamper at offset {idx} must be rejected"
        );
    }

    // 长度不对拒绝
    assert_eq!(
        decode_and_verify_rcpt_packet(&hello[..47], &secret),
        Err(RcptDecodeError::InvalidLength)
    );

    // 合法签名但非法 flags / 非零 HELLO echo_nonce / 非法 role / 非法 kind 拒绝
    let bad_flags_hello = encode_rcpt_packet(
        RcptKind::Hello,
        P2pRole::Host,
        RCPT_FLAG_WINNER,
        hash8,
        s_nonce,
        [0u8; 8],
        &secret,
    );
    assert_eq!(
        decode_and_verify_rcpt_packet(&bad_flags_hello, &secret),
        Err(RcptDecodeError::InvalidFlags)
    );

    let bad_hello_echo = encode_rcpt_packet(
        RcptKind::Hello,
        P2pRole::Host,
        0,
        hash8,
        s_nonce,
        e_nonce,
        &secret,
    );
    assert_eq!(
        decode_and_verify_rcpt_packet(&bad_hello_echo, &secret),
        Err(RcptDecodeError::InvalidHelloEchoNonce)
    );
}

#[test]
fn target_planner_enforces_priority_and_max_cap() {
    // 1. 同站点：LAN 优先于公网，上限 3 条
    let same_site = TcpP2pCandidates {
        self_public_addrs: vec!["203.0.113.10:40000".to_string()],
        peer_public_tcp_addrs: vec![
            "203.0.113.10:50000".to_string(),
            "203.0.113.10:50001".to_string(),
        ],
        peer_lan_tcp_addrs: vec![
            "192.168.1.20:51000".to_string(),
            "192.168.1.21:51001".to_string(),
            "0.0.0.0:1234".to_string(),
            "169.254.1.2:5555".to_string(),
        ],
        ..TcpP2pCandidates::default()
    };
    let planned_same = plan_tcp_punch_targets(&same_site);
    assert_eq!(planned_same.len(), MAX_TCP_TARGETS);
    assert_eq!(
        planned_same[0],
        "192.168.1.20:51000".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        planned_same[1],
        "192.168.1.21:51001".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        planned_same[2],
        "203.0.113.10:50000".parse::<SocketAddr>().unwrap()
    );

    // 2. 跨站点：主公网优先 + 最多 1 条跨站点私网兜底，总计 <= 3
    let cross_site = TcpP2pCandidates {
        self_public_addrs: vec!["198.51.100.10:40000".to_string()],
        peer_public_tcp_addrs: vec!["203.0.113.20:50000".to_string()],
        peer_lan_tcp_addrs: vec![
            "10.0.0.5:51000".to_string(),
            "10.0.0.6:51001".to_string(),
            "127.0.0.1:51002".to_string(),
        ],
        ..TcpP2pCandidates::default()
    };
    let planned_cross = plan_tcp_punch_targets(&cross_site);
    assert_eq!(planned_cross.len(), 2);
    assert_eq!(
        planned_cross[0],
        "203.0.113.20:50000".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        planned_cross[1],
        "10.0.0.5:51000".parse::<SocketAddr>().unwrap()
    );
}

#[test]
fn probe_tcp_external_addr_plain_and_tls_and_error_cases() {
    let cancel = AtomicBool::new(false);
    let pki = crate::test_pki::shared_pki();
    let shared_client_tls = build_tcp_probe_tls_config(&pki.ca_pem).expect("build shared tls cfg");
    let shared_sname = parse_tcp_probe_server_name("127.0.0.1").expect("parse server name");

    // 1. 缺失 tls_config 必须 0ms fail-closed 拒绝明文 TcpProbe（#45 #10），且绝不拨号 TCP
    let no_dial_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    no_dial_listener.set_nonblocking(true).unwrap();
    let no_dial_addr = no_dial_listener.local_addr().unwrap();
    let no_dial_accepted = Arc::new(AtomicBool::new(false));
    let no_dial_accepted_bg = Arc::clone(&no_dial_accepted);
    let no_dial_stop = Arc::new(AtomicBool::new(false));
    let no_dial_stop_bg = Arc::clone(&no_dial_stop);
    let no_dial_jh = thread::spawn(move || {
        while !no_dial_stop_bg.load(Ordering::Acquire) {
            if no_dial_listener.accept().is_ok() {
                no_dial_accepted_bg.store(true, Ordering::Release);
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
    });
    let plain_err = probe_tcp_external_addr(
        no_dial_addr,
        "123456789",
        TEST_PROBE_TOKEN,
        None,
        None,
        None,
        Duration::from_secs(2),
        &cancel,
    )
    .expect_err("plaintext TcpProbe without tls_config must fail closed");
    no_dial_stop.store(true, Ordering::Release);
    let _ = no_dial_jh.join();
    assert_eq!(plain_err.cause, P2pFailCause::TcpProbeFailed);
    assert!(plain_err.message.contains("TLS"));
    assert!(
        !no_dial_accepted.load(Ordering::Acquire),
        "missing tls_config must fail closed BEFORE dialing TCP"
    );

    // 2. TLS 1.3 成功 + nonce 校验
    let mut ca = TestCa::new("TcpProbeTestCA");
    let (srv_cert, srv_key) = ca.issue_server_for_loopback();
    let tls_srv_cfg = build_mock_tls_server_config(&srv_cert, &srv_key);
    let tls_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_srv_addr = tls_listener.local_addr().unwrap();
    let tls_srv_handle = thread::spawn(move || {
        let (tcp, peer) = tls_listener.accept().unwrap();
        let conn = ServerConnection::new(tls_srv_cfg).unwrap();
        let mut tls_stream = StreamOwned::new(conn, tcp);
        let req = read_framed_json(&mut tls_stream);
        assert_eq!(req["type"], "tcp_probe");
        assert_eq!(req["device_id"], "123456789");
        assert_eq!(req["probe_token"], TEST_PROBE_TOKEN);
        let nonce = req["nonce"].as_str().unwrap().to_string();
        assert!(!nonce.is_empty());
        write_framed_json(
            &mut tls_stream,
            &json!({
                "type": "tcp_probe_ack",
                "observed_tcp_addr": peer.to_string(),
                "nonce": nonce,
            }),
        );
    });

    let client_tls = build_tcp_probe_tls_config(&ca.ca_pem).expect("build tls cfg");
    let sname = parse_tcp_probe_server_name("127.0.0.1").expect("parse server name");
    let tls_outcome = probe_tcp_external_addr(
        tls_srv_addr,
        "123456789",
        TEST_PROBE_TOKEN,
        None,
        Some(client_tls),
        Some(sname),
        Duration::from_secs(2),
        &cancel,
    )
    .expect("tls tcp_probe must succeed");
    assert_ne!(tls_outcome.local_tcp_port, 0);
    assert_eq!(
        tls_outcome.observed_tcp_addr.port(),
        tls_outcome.local_tcp_port
    );
    assert!(tls_outcome.observed_tcp_addr.ip().is_loopback());
    tls_srv_handle.join().unwrap();

    // 3. nonce 不匹配拒绝（经 TLS 1.3）
    let bad_nonce_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_nonce_addr = bad_nonce_listener.local_addr().unwrap();
    let bad_nonce_srv = thread::spawn(move || {
        let (tcp, peer) = bad_nonce_listener.accept().unwrap();
        let mut s = crate::test_pki::wrap_server_tls(tcp);
        let _ = read_framed_json(&mut s);
        write_framed_json(
            &mut s,
            &json!({
                "type": "tcp_probe_ack",
                "observed_tcp_addr": peer.to_string(),
                "nonce": "deadbeef00000000",
            }),
        );
    });
    let err = probe_tcp_external_addr(
        bad_nonce_addr,
        "123456789",
        TEST_PROBE_TOKEN,
        None,
        Some(Arc::clone(&shared_client_tls)),
        Some(shared_sname.clone()),
        Duration::from_secs(2),
        &cancel,
    )
    .expect_err("mismatched nonce must fail");
    assert_eq!(err.cause, P2pFailCause::TcpProbeFailed);
    bad_nonce_srv.join().unwrap();

    // 4. 服务端返回 error 帧拒绝（经 TLS 1.3）
    let err_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let err_addr = err_listener.local_addr().unwrap();
    let err_srv = thread::spawn(move || {
        let (tcp, _) = err_listener.accept().unwrap();
        let mut s = crate::test_pki::wrap_server_tls(tcp);
        let _ = read_framed_json(&mut s);
        write_framed_json(
            &mut s,
            &json!({
                "type": "error",
                "code": "unauthorized",
                "message": "invalid probe token",
            }),
        );
    });
    let err = probe_tcp_external_addr(
        err_addr,
        "123456789",
        TEST_PROBE_TOKEN,
        None,
        Some(Arc::clone(&shared_client_tls)),
        Some(shared_sname.clone()),
        Duration::from_secs(2),
        &cancel,
    )
    .expect_err("server error frame must fail");
    assert_eq!(err.cause, P2pFailCause::TcpProbeFailed);
    assert!(err.message.contains("unauthorized"));
    err_srv.join().unwrap();

    // 5. 指定无效出向网卡必须 fail-closed 返回 TunHijackSuspected
    let bad_iface = LocalInterface {
        name: "rc_nonexistent_iface_999".to_string(),
        index: Some(999_999),
        ipv4: None,
        ipv6: None,
    };
    let iface_err = probe_tcp_external_addr(
        tls_srv_addr,
        "123456789",
        TEST_PROBE_TOKEN,
        Some(&bad_iface),
        Some(shared_client_tls),
        Some(shared_sname),
        Duration::from_secs(2),
        &cancel,
    )
    .expect_err("invalid outbound iface must fail closed");
    assert_eq!(iface_err.cause, P2pFailCause::TunHijackSuspected);
}

#[test]
fn simultaneous_dual_connect_arbitration_picks_same_winner_zero_deadlock() {
    let host_port = pick_ephemeral_port();
    let client_port = pick_ephemeral_port();
    let barrier = Arc::new(Barrier::new(2));

    let host_candidates = TcpP2pCandidates {
        session_id: "sess-dual-arb-1".to_string(),
        punch_secret: TEST_SECRET_HEX.to_string(),
        peer_lan_tcp_addrs: vec![format!("127.0.0.1:{client_port}")],
        local_tcp_port: Some(host_port),
        ..TcpP2pCandidates::default()
    };
    let client_candidates = TcpP2pCandidates {
        session_id: "sess-dual-arb-1".to_string(),
        punch_secret: TEST_SECRET_HEX.to_string(),
        peer_lan_tcp_addrs: vec![format!("127.0.0.1:{host_port}")],
        local_tcp_port: Some(client_port),
        ..TcpP2pCandidates::default()
    };

    let b_host = Arc::clone(&barrier);
    let host_cancel = Arc::new(AtomicBool::new(false));
    let host_jh = thread::spawn(move || {
        b_host.wait();
        punch_tcp_pair(
            P2pRole::Host,
            &host_candidates,
            Duration::from_secs(3),
            host_cancel,
        )
    });

    let b_client = Arc::clone(&barrier);
    let client_cancel = Arc::new(AtomicBool::new(false));
    let client_jh = thread::spawn(move || {
        b_client.wait();
        punch_tcp_pair(
            P2pRole::Client,
            &client_candidates,
            Duration::from_secs(3),
            client_cancel,
        )
    });

    let mut host_res = host_jh
        .join()
        .unwrap()
        .expect("host dual-connect punch must succeed");
    let mut client_res = client_jh
        .join()
        .unwrap()
        .expect("client dual-connect punch must succeed");

    // 胜出套接字必须清除 20ms RCPT 轮询超时，避免后续调用方意外读超时
    assert_eq!(host_res.stream.read_timeout().unwrap(), None);
    assert_eq!(host_res.stream.write_timeout().unwrap(), None);
    assert_eq!(client_res.stream.read_timeout().unwrap(), None);
    assert_eq!(client_res.stream.write_timeout().unwrap(), None);

    // 双方必须选中同一条物理 TCP 四元组，彻底无双连死锁
    assert_eq!(
        host_res.stream.local_addr().unwrap(),
        client_res.stream.peer_addr().unwrap()
    );
    assert_eq!(
        host_res.stream.peer_addr().unwrap(),
        client_res.stream.local_addr().unwrap()
    );
    assert!(host_res.metrics.rcpt_ok >= 1);
    assert!(client_res.metrics.rcpt_ok >= 1);

    // 验证胜出流立即可双向收发应用字节（无任何多余残余字节）
    client_res
        .stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    host_res
        .stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    client_res.stream.write_all(b"PING_WINNER").unwrap();
    let mut got = [0u8; 11];
    host_res.stream.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"PING_WINNER");

    host_res.stream.write_all(b"PONG_WINNER").unwrap();
    client_res.stream.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"PONG_WINNER");
}

#[test]
fn client_arbitration_sends_select_loser_on_duplicate_verified_stream() {
    // 确定性验证：当 Host 与 Client 同时存在两条均完成 HELLO+READY 的连接时，
    // Client 严格只对其中一条发送 RCPT_FLAG_WINNER，另一条收到 flags=0x00 并礼貌关闭。
    let secret = decode_punch_secret_strict(TEST_SECRET_HEX).unwrap();
    let session_id = "sess-dup-loser-exact";
    let session_hash = derive_rcpt_session_hash(session_id);

    let host_l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let host_l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let a1 = host_l1.local_addr().unwrap();
    let a2 = host_l2.local_addr().unwrap();

    let ready_barrier = Arc::new(Barrier::new(2));
    let spawn_fake_host = |listener: TcpListener, barrier: Arc<Barrier>, nonce_byte: u8| {
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
            let host_nonce = [nonce_byte; 8];
            let hello = encode_rcpt_packet(
                RcptKind::Hello,
                P2pRole::Host,
                0,
                session_hash,
                host_nonce,
                [0u8; 8],
                &secret,
            );
            s.write_all(&hello).unwrap();
            let mut peer_hello_buf = [0u8; RCPT_PACKET_LEN];
            s.read_exact(&mut peer_hello_buf).unwrap();
            let peer_hello = decode_and_verify_rcpt_packet(&peer_hello_buf, &secret).unwrap();
            assert_eq!(peer_hello.kind, RcptKind::Hello);
            assert_eq!(peer_hello.role, P2pRole::Client);

            // 同步后再同时发 READY，制造并发双流仲裁竞争
            barrier.wait();
            let ready = encode_rcpt_packet(
                RcptKind::Ready,
                P2pRole::Host,
                0,
                session_hash,
                host_nonce,
                peer_hello.sender_nonce,
                &secret,
            );
            s.write_all(&ready).unwrap();

            let mut sel_buf = [0u8; RCPT_PACKET_LEN];
            s.read_exact(&mut sel_buf).unwrap();
            let sel = decode_and_verify_rcpt_packet(&sel_buf, &secret).unwrap();
            assert_eq!(sel.kind, RcptKind::Select);
            assert_eq!(sel.role, P2pRole::Client);
            assert_eq!(sel.echo_nonce, host_nonce);
            if sel.flags == 0x00 {
                // 淘汰流必须立即收到 EOF
                let mut eof_probe = [0u8; 4];
                let n = s.read(&mut eof_probe).unwrap_or(0);
                assert_eq!(n, 0, "loser stream must close cleanly");
            }
            sel.flags
        })
    };

    let h1 = spawn_fake_host(host_l1, Arc::clone(&ready_barrier), 0x11);
    let h2 = spawn_fake_host(host_l2, ready_barrier, 0x22);

    let client_candidates = TcpP2pCandidates {
        session_id: session_id.to_string(),
        punch_secret: TEST_SECRET_HEX.to_string(),
        peer_lan_tcp_addrs: vec![a1.to_string(), a2.to_string()],
        ..TcpP2pCandidates::default()
    };
    let res = punch_tcp_pair(
        P2pRole::Client,
        &client_candidates,
        Duration::from_secs(3),
        Arc::new(AtomicBool::new(false)),
    )
    .expect("client must elect exactly one winner");
    drop(res);

    let f1 = h1.join().unwrap();
    let f2 = h2.join().unwrap();
    let mut flags = [f1, f2];
    flags.sort_unstable();
    assert_eq!(
        flags,
        [0x00, RCPT_FLAG_WINNER],
        "expected exactly one winner (0x01) and one duplicate loser (0x00)"
    );
}

#[test]
fn stray_scanner_and_invalid_hmac_rejected_without_blocking_real_peer() {
    let host_port = pick_ephemeral_port();
    let session_id = "sess-stray-guard";
    let wrong_secret = decode_punch_secret_strict(OTHER_SECRET_HEX).unwrap();
    let other_hash = derive_rcpt_session_hash("different-session");
    let valid_secret = decode_punch_secret_strict(TEST_SECRET_HEX).unwrap();

    let host_candidates = TcpP2pCandidates {
        session_id: session_id.to_string(),
        punch_secret: TEST_SECRET_HEX.to_string(),
        local_tcp_port: Some(host_port),
        ..TcpP2pCandidates::default()
    };
    let host_cancel = Arc::new(AtomicBool::new(false));
    let host_jh = thread::spawn(move || {
        punch_tcp_pair(
            P2pRole::Host,
            &host_candidates,
            Duration::from_secs(3),
            host_cancel,
        )
    });

    // 等 Host 监听器就绪后先发送 3 条恶意/杂散连接：随机垃圾、错误 HMAC、错误 session_hash
    let target: SocketAddr = format!("127.0.0.1:{host_port}").parse().unwrap();
    let connect_retry = || {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match TcpStream::connect(target) {
                Ok(s) => return s,
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                Err(e) => panic!("failed to connect to host listener: {e}"),
            }
        }
    };

    // 1. 垃圾字节
    {
        let mut s = connect_retry();
        let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: stray\r\n\r\n0123456789abcdef0123456789");
        let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
        let mut drain = [0u8; 64];
        let _ = s.read(&mut drain);
    }
    // 2. 错误密钥 HMAC
    {
        let mut s = connect_retry();
        let bad_hmac = encode_rcpt_packet(
            RcptKind::Hello,
            P2pRole::Client,
            0,
            derive_rcpt_session_hash(session_id),
            [1u8; 8],
            [0u8; 8],
            &wrong_secret,
        );
        let _ = s.write_all(&bad_hmac);
    }
    // 3. 正确密钥但错误 session_hash
    {
        let mut s = connect_retry();
        let bad_sess = encode_rcpt_packet(
            RcptKind::Hello,
            P2pRole::Client,
            0,
            other_hash,
            [2u8; 8],
            [0u8; 8],
            &valid_secret,
        );
        let _ = s.write_all(&bad_sess);
    }

    // 紧接着真实 Client 发起连接，必须顺利收敛
    let client_candidates = TcpP2pCandidates {
        session_id: session_id.to_string(),
        punch_secret: TEST_SECRET_HEX.to_string(),
        peer_lan_tcp_addrs: vec![target.to_string()],
        ..TcpP2pCandidates::default()
    };
    let client_res = punch_tcp_pair(
        P2pRole::Client,
        &client_candidates,
        Duration::from_secs(3),
        Arc::new(AtomicBool::new(false)),
    )
    .expect("real client must succeed despite stray scanners");
    let host_res = host_jh
        .join()
        .unwrap()
        .expect("host must accept real client after rejecting stray probes");

    assert!(
        host_res.metrics.rcpt_bad >= 3,
        "expected >= 3 rejected stray probes, got {}",
        host_res.metrics.rcpt_bad
    );
    assert_eq!(host_res.metrics.rcpt_ok, 1);
    assert_eq!(
        host_res.stream.peer_addr().unwrap(),
        client_res.stream.local_addr().unwrap()
    );
}

#[test]
fn incoming_flood_drops_listener_at_max_incoming_probes_cap() {
    let host_port = pick_ephemeral_port();
    let host_candidates = TcpP2pCandidates {
        session_id: "sess-flood-cap".to_string(),
        punch_secret: TEST_SECRET_HEX.to_string(),
        local_tcp_port: Some(host_port),
        ..TcpP2pCandidates::default()
    };
    let host_jh = thread::spawn(move || {
        punch_tcp_pair(
            P2pRole::Host,
            &host_candidates,
            Duration::from_millis(600),
            Arc::new(AtomicBool::new(false)),
        )
    });

    let target: SocketAddr = format!("127.0.0.1:{host_port}").parse().unwrap();
    let ready_deadline = Instant::now() + Duration::from_secs(1);
    let mut first = loop {
        match TcpStream::connect(target) {
            Ok(s) => break s,
            Err(_) if Instant::now() < ready_deadline => thread::sleep(Duration::from_millis(5)),
            Err(e) => panic!("host listener did not start in time: {e}"),
        }
    };
    let _ = first.write_all(&[0xFF; RCPT_PACKET_LEN]);
    drop(first);

    // 连续发送超过 MAX_INCOMING_TCP_PROBES 的垃圾连接，触发触顶释放监听套接字
    let mut saw_refused = false;
    for _ in 0..(MAX_INCOMING_TCP_PROBES + 8) {
        match TcpStream::connect(target) {
            Ok(mut s) => {
                let _ = s.write_all(&[0xAA; RCPT_PACKET_LEN]);
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                saw_refused = true;
                break;
            }
        }
    }

    let err = host_jh
        .join()
        .unwrap()
        .expect_err("flood-only host punch must fail");
    assert_eq!(err.cause, P2pFailCause::TcpRcptFailed);
    assert!(
        err.rcpt_bad as usize <= MAX_INCOMING_TCP_PROBES,
        "rcpt_bad must never exceed MAX_INCOMING_TCP_PROBES ({MAX_INCOMING_TCP_PROBES}), got {}",
        err.rcpt_bad
    );
    assert!(
        saw_refused,
        "listener should be dropped once MAX_INCOMING_TCP_PROBES is reached"
    );
}

#[test]
fn anti_storm_outbound_syn_hard_cap_never_exceeds_limit() {
    // 构造多于 MAX_TCP_TARGETS 的不可达候选（含公网端口偏移 +1/+2 与低 TTL 预开洞），
    // 跑满全部 3 波 [0, 600, 1600]ms 后断言总出向 SYN 严格 <= MAX_TCP_OUTBOUND_SYNS (12)。
    let closed1 = pick_ephemeral_port();
    let closed2 = pick_ephemeral_port();
    let closed3 = pick_ephemeral_port();
    let closed4 = pick_ephemeral_port();
    let candidates = TcpP2pCandidates {
        session_id: "sess-syn-cap".to_string(),
        punch_secret: TEST_SECRET_HEX.to_string(),
        self_public_addrs: vec!["198.51.100.1:40000".to_string()],
        peer_public_tcp_addrs: vec![
            "203.0.113.1:50000".to_string(),
            "203.0.113.2:50010".to_string(),
            "203.0.113.3:50020".to_string(),
            "203.0.113.4:50030".to_string(),
        ],
        peer_lan_tcp_addrs: vec![
            format!("127.0.0.1:{closed1}"),
            format!("127.0.0.1:{closed2}"),
            format!("127.0.0.1:{closed3}"),
            format!("127.0.0.1:{closed4}"),
        ],
        ..TcpP2pCandidates::default()
    };

    let err = punch_tcp_pair(
        P2pRole::Client,
        &candidates,
        Duration::from_millis(1_850),
        Arc::new(AtomicBool::new(false)),
    )
    .expect_err("unreachable targets must time out");

    assert_eq!(err.cause, P2pFailCause::TcpPunchTimeout);
    assert!(
        err.syn_sent > 0 && err.syn_sent <= MAX_TCP_OUTBOUND_SYNS,
        "syn_sent must be in 1..={MAX_TCP_OUTBOUND_SYNS}, got {}",
        err.syn_sent
    );
}

#[test]
fn punch_cancellation_aborts_within_250ms() {
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);
    let closed_port = pick_ephemeral_port();
    let candidates = TcpP2pCandidates {
        session_id: "sess-cancel-fast".to_string(),
        punch_secret: TEST_SECRET_HEX.to_string(),
        peer_lan_tcp_addrs: vec![format!("127.0.0.1:{closed_port}")],
        start_after_ms: Some(400),
        ..TcpP2pCandidates::default()
    };

    let trigger_jh = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        cancel_trigger.store(true, Ordering::Release);
        Instant::now()
    });

    let err = punch_tcp_pair(
        P2pRole::Client,
        &candidates,
        Duration::from_secs(10),
        cancel,
    )
    .expect_err("cancelled punch must fail");
    let finished_at = Instant::now();
    let cancelled_at = trigger_jh.join().unwrap();

    assert_eq!(err.cause, P2pFailCause::CancelledByUser);
    let abort_latency = finished_at.saturating_duration_since(cancelled_at);
    assert!(
        abort_latency <= Duration::from_millis(250),
        "cancellation must abort within 250ms, took {abort_latency:?}"
    );
}

#[test]
fn attempt_tcp_p2p_mtls_e2e_roundtrip_and_device_id_mismatch_rejection() {
    let mut ca = TestCa::new("TcpP2pMtlsTestCA");
    let (host_cert, host_key) = ca.issue_device("user-alpha", "222222222");
    let (client_cert, client_key) = ca.issue_device("user-alpha", "111111111");

    // 1. 双向 mTLS 正常建连 + 三通道往返
    let host_port = pick_ephemeral_port();
    let client_port = pick_ephemeral_port();
    let barrier = Arc::new(Barrier::new(2));

    let host_candidates = TcpP2pCandidates {
        session_id: "sess-mtls-e2e-ok".to_string(),
        punch_secret: TEST_SECRET_HEX.to_string(),
        peer_lan_tcp_addrs: vec![format!("127.0.0.1:{client_port}")],
        local_tcp_port: Some(host_port),
        peer_device_id: Some("111111111".to_string()),
        ..TcpP2pCandidates::default()
    };
    let client_candidates = TcpP2pCandidates {
        session_id: "sess-mtls-e2e-ok".to_string(),
        punch_secret: TEST_SECRET_HEX.to_string(),
        peer_lan_tcp_addrs: vec![format!("127.0.0.1:{host_port}")],
        local_tcp_port: Some(client_port),
        peer_device_id: Some("222222222".to_string()),
        ..TcpP2pCandidates::default()
    };

    let host_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: host_cert.clone(),
        key_pem: host_key.clone(),
        local_user_id: "user-alpha".to_string(),
        expected_peer_device_id: Some("111111111".to_string()),
        expected_peer_user_id: Some("user-alpha".to_string()),
    };
    let client_bundle = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: client_cert.clone(),
        key_pem: client_key.clone(),
        local_user_id: "user-alpha".to_string(),
        expected_peer_device_id: Some("222222222".to_string()),
        expected_peer_user_id: Some("user-alpha".to_string()),
    };

    let b_h = Arc::clone(&barrier);
    let host_jh = thread::spawn(move || {
        b_h.wait();
        attempt_tcp_p2p_mtls(
            P2pRole::Host,
            &host_candidates,
            Duration::from_secs(3),
            Duration::from_secs(3),
            Arc::new(AtomicBool::new(false)),
            host_bundle,
        )
    });
    let b_c = Arc::clone(&barrier);
    let client_jh = thread::spawn(move || {
        b_c.wait();
        attempt_tcp_p2p_mtls(
            P2pRole::Client,
            &client_candidates,
            Duration::from_secs(3),
            Duration::from_secs(3),
            Arc::new(AtomicBool::new(false)),
            client_bundle,
        )
    });

    let mut host_conn = host_jh
        .join()
        .unwrap()
        .expect("host tcp p2p mTLS must succeed");
    let mut client_conn = client_jh
        .join()
        .unwrap()
        .expect("client tcp p2p mTLS must succeed");

    let host_seen_peer = host_conn
        .peer_mtls_identity()
        .expect("host must verify client mTLS identity");
    assert_eq!(host_seen_peer.user_id, "user-alpha");
    assert_eq!(host_seen_peer.device_id, "111111111");

    let client_seen_peer = client_conn
        .peer_mtls_identity()
        .expect("client must verify host mTLS identity");
    assert_eq!(client_seen_peer.user_id, "user-alpha");
    assert_eq!(client_seen_peer.device_id, "222222222");

    // Host -> Client: Datagram + Reliable + ReliableUrgent
    host_conn.send_datagram(b"tcp-p2p-dgram").unwrap();
    host_conn.send_reliable(b"tcp-p2p-rel").unwrap();
    host_conn.send_reliable_urgent(b"tcp-p2p-urg").unwrap();

    let c_got = collect_until(&mut client_conn, 3);
    assert_eq!(c_got.len(), 3, "expected 3 events on client, got {c_got:?}");
    assert!(c_got.contains(&NetEvent::Datagram(b"tcp-p2p-dgram".to_vec())));
    assert!(c_got.contains(&NetEvent::Reliable(b"tcp-p2p-rel".to_vec())));
    assert!(c_got.contains(&NetEvent::ReliableUrgent(b"tcp-p2p-urg".to_vec())));

    // Client -> Host: ReliableUrgent + Reliable + Datagram
    client_conn.send_reliable_urgent(b"input-click").unwrap();
    client_conn.send_reliable(b"ctrl-ack").unwrap();
    client_conn.send_datagram(b"probe-dgram").unwrap();

    let h_got = collect_until(&mut host_conn, 3);
    assert_eq!(h_got.len(), 3, "expected 3 events on host, got {h_got:?}");
    assert!(h_got.contains(&NetEvent::ReliableUrgent(b"input-click".to_vec())));
    assert!(h_got.contains(&NetEvent::Reliable(b"ctrl-ack".to_vec())));
    assert!(h_got.contains(&NetEvent::Datagram(b"probe-dgram".to_vec())));

    drop(client_conn);
    drop(host_conn);

    // 2. expected_peer_device_id 不匹配必须返回 P2pFailCause::MtlsVerifyFailed
    let host_port2 = pick_ephemeral_port();
    let client_port2 = pick_ephemeral_port();
    let barrier2 = Arc::new(Barrier::new(2));

    let host_candidates2 = TcpP2pCandidates {
        session_id: "sess-mtls-mismatch".to_string(),
        punch_secret: TEST_SECRET_HEX.to_string(),
        peer_lan_tcp_addrs: vec![format!("127.0.0.1:{client_port2}")],
        local_tcp_port: Some(host_port2),
        ..TcpP2pCandidates::default()
    };
    let client_candidates2 = TcpP2pCandidates {
        session_id: "sess-mtls-mismatch".to_string(),
        punch_secret: TEST_SECRET_HEX.to_string(),
        peer_lan_tcp_addrs: vec![format!("127.0.0.1:{host_port2}")],
        local_tcp_port: Some(client_port2),
        ..TcpP2pCandidates::default()
    };

    let host_bundle2 = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem.clone(),
        cert_pem: host_cert,
        key_pem: host_key,
        local_user_id: "user-alpha".to_string(),
        expected_peer_device_id: Some("111111111".to_string()),
        expected_peer_user_id: Some("user-alpha".to_string()),
    };
    // Client 期望 999999999，但 Host 证书 SAN 为 222222222
    let client_bundle_wrong = SessionMtlsBundle {
        ca_cert_pem: ca.ca_pem,
        cert_pem: client_cert,
        key_pem: client_key,
        local_user_id: "user-alpha".to_string(),
        expected_peer_device_id: Some("999999999".to_string()),
        expected_peer_user_id: Some("user-alpha".to_string()),
    };

    let b2_h = Arc::clone(&barrier2);
    let host_jh2 = thread::spawn(move || {
        b2_h.wait();
        attempt_tcp_p2p_mtls(
            P2pRole::Host,
            &host_candidates2,
            Duration::from_secs(3),
            Duration::from_secs(3),
            Arc::new(AtomicBool::new(false)),
            host_bundle2,
        )
    });
    let b2_c = Arc::clone(&barrier2);
    let client_jh2 = thread::spawn(move || {
        b2_c.wait();
        attempt_tcp_p2p_mtls(
            P2pRole::Client,
            &client_candidates2,
            Duration::from_secs(3),
            Duration::from_secs(3),
            Arc::new(AtomicBool::new(false)),
            client_bundle_wrong,
        )
    });

    let client_err = client_jh2
        .join()
        .unwrap()
        .err()
        .expect("mismatched expected_peer_device_id must fail on client");
    assert_eq!(
        client_err.cause,
        P2pFailCause::MtlsVerifyFailed,
        "unexpected client error: {client_err}"
    );

    let host_err = host_jh2
        .join()
        .unwrap()
        .err()
        .expect("host handshake must also fail when client rejects cert");
    assert_eq!(
        host_err.cause,
        P2pFailCause::MtlsVerifyFailed,
        "unexpected host error: {host_err}"
    );
}

#[test]
fn tcp_punch_does_not_fallback_to_ephemeral_port_on_same_target_across_waves() {
    // 构造不可达保留网段（TEST-NET-3）作为对端目标，使第 1 波 connect 停留在 pending_dials，
    // 验证第 2/3 波跳过已在途目标、不触发 EADDRINUSE 回退临时源端口 0 浪费 syn_sent。
    let candidates = TcpP2pCandidates {
        session_id: "sess-tcp-no-ephemeral-fallback".to_string(),
        punch_secret: TEST_SECRET_HEX.to_string(),
        self_public_addrs: vec!["198.51.100.1:40000".to_string()],
        peer_public_tcp_addrs: vec!["203.0.113.55:50000".to_string()],
        ..TcpP2pCandidates::default()
    };

    let err = punch_tcp_pair(
        P2pRole::Client,
        &candidates,
        Duration::from_millis(1_850),
        Arc::new(AtomicBool::new(false)),
    )
    .expect_err("blackhole peer must time out");

    assert_eq!(err.cause, P2pFailCause::TcpPunchTimeout);
    // preopen(1) + wave0(50000: 1) + wave1(50001: 1, 50000 skipped!) + wave2(50002: 1, 50000 skipped!) <= 4
    assert!(
        err.syn_sent <= 4,
        "in-flight target must not be re-dialed across waves with ephemeral port fallback, got syn_sent={}",
        err.syn_sent
    );
}

#[test]
fn target_planner_preserves_dual_family_public_targets_within_cap() {
    // 跨站点：对端公网列表前面有多个 IPv4、尾部有 IPv6 时，交错调度必须在 3 槽上限内保留两族。
    let cross_site = TcpP2pCandidates {
        self_public_addrs: vec![
            "198.51.100.10:40000".to_string(),
            "[2001:db8:1111::10]:40000".to_string(),
        ],
        peer_public_tcp_addrs: vec![
            "203.0.113.20:50000".to_string(),
            "203.0.113.21:50001".to_string(),
            "203.0.113.22:50002".to_string(),
            "[2001:db8:2222::20]:50000".to_string(),
        ],
        peer_lan_tcp_addrs: vec!["10.0.0.5:50000".to_string()],
        ..TcpP2pCandidates::default()
    };
    let planned = plan_tcp_punch_targets(&cross_site);
    assert_eq!(planned.len(), MAX_TCP_TARGETS);
    assert_eq!(
        planned[0],
        "203.0.113.20:50000".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        planned[1],
        "[2001:db8:2222::20]:50000".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        planned[2],
        "203.0.113.21:50001".parse::<SocketAddr>().unwrap()
    );
}

#[test]
fn probe_tcp_external_addr_supports_scheme_a_same_port_dual_stack() {
    let Ok(v6_listener) = TcpListener::bind("[::1]:0") else {
        return; // 环境无 IPv6 回环时跳过
    };
    let v4_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let v4_srv = v4_listener.local_addr().unwrap();
    let v6_srv = v6_listener.local_addr().unwrap();

    let serve_one = |listener: TcpListener| {
        thread::spawn(move || {
            let (tcp, peer) = listener.accept().unwrap();
            let mut s = crate::test_pki::wrap_server_tls(tcp);
            let req = read_framed_json(&mut s);
            let nonce = req["nonce"].as_str().unwrap().to_string();
            write_framed_json(
                &mut s,
                &json!({
                    "type": "tcp_probe_ack",
                    "observed_tcp_addr": peer.to_string(),
                    "nonce": nonce,
                }),
            );
        })
    };
    let h4 = serve_one(v4_listener);
    let h6 = serve_one(v6_listener);

    let client_tls = build_tcp_probe_tls_config(&crate::test_pki::shared_pki().ca_pem).unwrap();
    let cancel = AtomicBool::new(false);
    let mut primary = super::probe_tcp_external_addr_with_stop_and_port(
        v4_srv,
        "123456789",
        TEST_PROBE_TOKEN,
        None,
        Some(Arc::clone(&client_tls)),
        None,
        Duration::from_secs(2),
        &cancel,
        None,
        None,
    )
    .expect("primary v4 probe");
    let secondary = super::probe_tcp_external_addr_with_stop_and_port(
        v6_srv,
        "123456789",
        TEST_PROBE_TOKEN,
        None,
        Some(client_tls),
        None,
        Duration::from_secs(2),
        &cancel,
        None,
        Some(primary.local_tcp_port),
    )
    .expect("secondary v6 probe on exact same local port");
    h4.join().unwrap();
    h6.join().unwrap();

    assert_eq!(secondary.local_tcp_port, primary.local_tcp_port);
    assert!(primary.observed_tcp_addr.is_ipv4());
    assert!(secondary.observed_tcp_addr.is_ipv6());
    primary.secondary_observed_tcp_addr = Some(secondary.observed_tcp_addr);
    assert_eq!(
        primary.observed_tcp_addrs(),
        vec![
            primary.observed_tcp_addr.to_string(),
            secondary.observed_tcp_addr.to_string(),
        ]
    );

    // 验证双栈临时端口探测工具均返回非零端口。
    assert!(crate::bridge_shared::probe_ephemeral_udp_port().is_some());
    assert!(crate::bridge_shared::probe_ephemeral_tcp_port().is_some());
}
