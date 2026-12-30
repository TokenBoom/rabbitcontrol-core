use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rc_types::Error;

use crate::{NetConfig, Role};

use super::super::{Identity, QuicAcceptWake, QuicEndpoint};

const CERT_PEM: &str = include_str!("../../../tests/certs/server-cert.pem");
const KEY_PEM: &str = include_str!("../../../tests/certs/server-key.pem");

fn make_host_ep() -> (
    QuicEndpoint,
    SocketAddr,
    Identity,
    Vec<rustls::pki_types::CertificateDer<'static>>,
) {
    let ident = Identity::from_pem(CERT_PEM, KEY_PEM).expect("identity");
    let certs = Identity::certs_from_pem(CERT_PEM).expect("certs");
    let host_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Host, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("host ep");
    let addr = host_ep.local_addr().expect("host addr");
    (host_ep, addr, ident, certs)
}

#[test]
fn accept_with_wake_returns_promptly_on_notify_and_handles_pre_notify_without_missed_wake() {
    let (host_ep, _addr, _ident, _certs) = make_host_ep();
    let wake = Arc::new(QuicAcceptWake::new());

    // 1) Phase A 外部线程 30ms 后 notify()（未置 cancel）：远早于 5s wait_timeout 返回 Timeout。
    let seen_gen = wake.current_gen();
    let wake_t = Arc::clone(&wake);
    let notifier = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        wake_t.notify();
    });
    let t0 = Instant::now();
    let res = host_ep.accept_with_handshake_timeout_and_wake(
        Duration::from_secs(5),
        Duration::from_secs(2),
        None,
        Some((&wake, seen_gen)),
    );
    let elapsed = t0.elapsed();
    notifier.join().expect("notifier join");
    assert!(
        matches!(res, Err(Error::Timeout(_))),
        "notify without cancel must return Timeout, got {:?}",
        res.err()
    );
    assert!(
        elapsed < Duration::from_millis(400),
        "wake.notify() must interrupt 5s wait promptly (elapsed={elapsed:?})"
    );

    // 2) 先 notify 再进入 accept（seen_gen < current_gen）：零丢唤醒，立即返回。
    let stale_gen = wake.current_gen();
    wake.notify();
    let t1 = Instant::now();
    let res2 = host_ep.accept_with_handshake_timeout_and_wake(
        Duration::from_secs(5),
        Duration::from_secs(2),
        None,
        Some((&wake, stale_gen)),
    );
    let elapsed2 = t1.elapsed();
    assert!(matches!(res2, Err(Error::Timeout(_))));
    assert!(
        elapsed2 < Duration::from_millis(100),
        "pre-notified wake must return immediately without blocking (elapsed={elapsed2:?})"
    );
}

#[test]
fn accept_with_wake_cancels_promptly_in_phase_a_and_phase_b_accept_stream() {
    let (host_ep, host_addr, ident, certs) = make_host_ep();
    let wake = Arc::new(QuicAcceptWake::new());
    let cancel = Arc::new(AtomicBool::new(false));

    // 1) Phase A 取消：cancel.store(true) + wake.notify() 在 < 400ms 内返回 cancelled。
    let seen_a = wake.current_gen();
    let wake_a = Arc::clone(&wake);
    let cancel_a = Arc::clone(&cancel);
    let stopper_a = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        cancel_a.store(true, Ordering::Release);
        wake_a.notify();
    });
    let t0 = Instant::now();
    let res_a = host_ep.accept_with_handshake_timeout_and_wake(
        Duration::from_secs(5),
        Duration::from_secs(4),
        Some(&cancel),
        Some((&wake, seen_a)),
    );
    let elapsed_a = t0.elapsed();
    stopper_a.join().expect("stopper_a join");
    assert!(
        matches!(res_a, Err(Error::Network(ref m)) if m == "cancelled"),
        "Phase A cancel must return cancelled, got {:?}",
        res_a.err()
    );
    assert!(
        elapsed_a < Duration::from_millis(400),
        "Phase A cancel must wake promptly (elapsed={elapsed_a:?})"
    );

    // 2) Phase B 取消（已建立底层 QUIC 连接、停在 accept_stream 等待双引导流）：
    //    置 cancel + notify() 必须 < 400ms 立即唤醒中止，验证 accept_stream 透传生效。
    cancel.store(false, Ordering::Release);
    let seen_b = wake.current_gen();
    let host_ep_b = host_ep.clone();
    let wake_b = Arc::clone(&wake);
    let cancel_b = Arc::clone(&cancel);
    let accepter = std::thread::spawn(move || {
        host_ep_b.accept_with_handshake_timeout_and_wake(
            Duration::from_secs(5),
            Duration::from_secs(5),
            Some(&cancel_b),
            Some((&wake_b, seen_b)),
        )
    });

    // 启动原始 quinn 客户端：仅完成 QUIC/TLS 握手，刻意不打开两条引导流，使 Host 停在 Phase B accept_stream。
    let mut roots = rustls::RootCertStore::empty();
    for der in &certs {
        roots.add(der.clone()).expect("add root");
    }
    let mut tls_client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_client.alpn_protocols = vec![super::super::ALPN.to_vec()];
    let quic_client_cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_client).expect("quic client tls"),
    ));
    let raw_udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("raw udp");
    let raw_ep = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        raw_udp,
        Arc::new(quinn::SmolRuntime),
    )
    .expect("raw quinn ep");
    let connecting = raw_ep
        .connect_with(quic_client_cfg, host_addr, "rabbitcontrol")
        .expect("raw connect");
    let _raw_conn = super::super::workers::block_on(connecting).expect("raw quic handshake ok");

    // 同步不变量：`quinn` 客户端 `connecting` 仅在服务端已退出 Phase A（`endpoint.accept()` 返回
    // `Incoming`）并在 Phase B（`finish_accept_incoming`）调用 `incoming.accept()` 完成 TLS 握手后
    // 才会返回 `Ok`，因此此刻 accepter 必然已处于 Phase B（`break_on_gen = false`），不存在落回 Phase A
    // 导致非取消 `notify()` 误触发 `Timeout` 的竞态。
    // 确认非取消 notify 不会打断正在进行中的 Phase B（sleep 40ms 后 accepter 仍在等待引导流），
    // 随后置 cancel + notify() 立即在 < 400ms 内中止 Phase B！
    wake.notify();
    std::thread::sleep(Duration::from_millis(40));
    assert!(
        !accepter.is_finished(),
        "non-cancel notify must not abort in-flight Phase B handshake/accept_stream"
    );
    let t_b = Instant::now();
    cancel.store(true, Ordering::Release);
    wake.notify();
    let res_b = accepter.join().expect("accepter join");
    let elapsed_b = t_b.elapsed();
    assert!(
        matches!(res_b, Err(Error::Network(ref m)) if m == "cancelled"),
        "Phase B accept_stream cancel must return cancelled, got {:?}",
        res_b.err()
    );
    assert!(
        elapsed_b < Duration::from_millis(400),
        "Phase B cancel must wake promptly via QuicAcceptWake (elapsed={elapsed_b:?})"
    );
    let _ = ident;
}

#[test]
fn quic_accept_wake_wait_timeout_supports_multi_waiters_and_pure_timeout() {
    let wake = Arc::new(QuicAcceptWake::new());

    // 1) 纯超时返回 false。
    let g0 = wake.current_gen();
    let t0 = Instant::now();
    assert!(!wake.wait_timeout(g0, None, Duration::from_millis(30)));
    assert!(t0.elapsed() >= Duration::from_millis(20));

    // 2) 先 notify 后 wait_timeout 立即返回 true（零丢唤醒）。
    let g1 = wake.current_gen();
    wake.notify();
    assert!(wake.wait_timeout(g1, None, Duration::from_secs(2)));

    // 3) 多线程并发等待同一 QuicAcceptWake：单次 notify 必须唤醒全部等待者且退出互不覆写。
    let g2 = wake.current_gen();
    let w1 = Arc::clone(&wake);
    let w2 = Arc::clone(&wake);
    let h1 = std::thread::spawn(move || w1.wait_timeout(g2, None, Duration::from_secs(5)));
    let h2 = std::thread::spawn(move || w2.wait_timeout(g2, None, Duration::from_secs(5)));
    std::thread::sleep(Duration::from_millis(30));
    let t_m = Instant::now();
    wake.notify();
    assert!(h1.join().expect("h1 join"));
    assert!(h2.join().expect("h2 join"));
    assert!(
        t_m.elapsed() < Duration::from_millis(400),
        "concurrent multi-waiters must all wake promptly"
    );
}
