//! 双栈 QUIC 端点集成测试：
//! 验证 `[::]:0` 监听同时接受 IPv4 (`127.0.0.1`) 与 IPv6 (`[::1]`) 连接，
//! 且 `QuicTransport::remote_addr` / `Transport::remote_addr` / `Transport::local_addr`
//! 将双栈内核上报的 IPv4-mapped IPv6 (`::ffff:127.0.0.1`) 规范化为原生 IPv4 (`127.0.0.1`)。

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::thread;
use std::time::Duration;

use rc_net::quic::{QuicEndpoint, QuicTransport};
use rc_net::{NetConfig, NetEvent, Role, Transport};

fn drain_until_reliable(t: &mut QuicTransport, expected: &[u8]) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        for ev in t.poll(Duration::from_millis(50)).expect("poll") {
            if let NetEvent::Reliable(data) = ev {
                assert_eq!(data, expected);
                return;
            }
        }
    }
    panic!("timed out waiting for reliable payload {expected:?}");
}

#[test]
fn dual_stack_host_endpoint_accepts_ipv4_and_ipv6_with_canonical_addrs() {
    let ident = common::identity();
    let certs = common::server_certs();

    let host_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Host, "[::]:0".parse().unwrap()),
        &ident,
    )
    .expect("dual-stack host endpoint on [::]:0");
    let host_port = host_ep.local_addr().expect("host local_addr").port();

    // 1) IPv4 客户端直连到同一双栈监听端口。
    let v4_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), host_port);
    let client_v4_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Controller, "127.0.0.1:0".parse().unwrap()),
        &ident,
    )
    .expect("client v4 endpoint");

    let host_ep_v4 = host_ep.clone();
    let accepter_v4 = thread::spawn(move || {
        host_ep_v4
            .accept(common::CONNECT_TIMEOUT)
            .expect("host accept ipv4")
    });
    let mut client_v4 = client_v4_ep
        .connect(v4_target, &certs, "rabbitcontrol", common::CONNECT_TIMEOUT)
        .expect("client v4 connect");
    let mut host_v4 = accepter_v4.join().expect("accepter_v4 thread");

    // 关键断言：绝不能暴露 `::ffff:127.0.0.1`，必须规范化为原生 IPv4 `127.0.0.1`。
    let host_seen_peer_v4 = host_v4.remote_addr();
    assert_eq!(
        host_seen_peer_v4.ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        "IPv4 peer connected to dual-stack [::] must canonicalize ::ffff:127.0.0.1 to 127.0.0.1, got {host_seen_peer_v4}"
    );
    assert!(host_seen_peer_v4.ip().is_loopback());
    assert_eq!(
        Transport::remote_addr(&host_v4),
        Some(host_seen_peer_v4),
        "Transport::remote_addr must match canonical QuicTransport::remote_addr"
    );
    if let Some(local) = Transport::local_addr(&host_v4) {
        assert!(
            !matches!(local.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()),
            "Transport::local_addr must not leak IPv4-mapped IPv6: {local}"
        );
    }

    client_v4.send_reliable(b"ping-v4").expect("send v4");
    drain_until_reliable(&mut host_v4, b"ping-v4");

    // 2) IPv6 客户端直连到同一双栈监听端口。
    let v6_target = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), host_port);
    let client_v6_ep = QuicEndpoint::new(
        &NetConfig::new(Role::Controller, "[::1]:0".parse().unwrap()),
        &ident,
    )
    .expect("client v6 endpoint");

    let host_ep_v6 = host_ep.clone();
    let accepter_v6 = thread::spawn(move || {
        host_ep_v6
            .accept(common::CONNECT_TIMEOUT)
            .expect("host accept ipv6")
    });
    let mut client_v6 = client_v6_ep
        .connect(v6_target, &certs, "rabbitcontrol", common::CONNECT_TIMEOUT)
        .expect("client v6 connect");
    let mut host_v6 = accepter_v6.join().expect("accepter_v6 thread");

    let host_seen_peer_v6 = host_v6.remote_addr();
    assert_eq!(
        host_seen_peer_v6.ip(),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        "IPv6 peer connected to dual-stack [::] must report ::1, got {host_seen_peer_v6}"
    );
    assert!(host_seen_peer_v6.ip().is_loopback());
    assert_eq!(Transport::remote_addr(&host_v6), Some(host_seen_peer_v6));

    client_v6.send_reliable(b"ping-v6").expect("send v6");
    drain_until_reliable(&mut host_v6, b"ping-v6");
}
