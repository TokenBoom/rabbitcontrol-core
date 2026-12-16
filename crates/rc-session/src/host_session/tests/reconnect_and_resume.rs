use super::*;

/// R1：Disconnected → Detached、管线保留（generation 不变）；窗口内
/// 驱动拍恒 Waiting；注入时钟推过默认 TTL 后一拍 TornDown。
#[test]
fn host_detached_keeps_pipeline_until_ttl() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    drive_until_datagram(&mut host, &handle, 400);
    let gen = host.pipeline_generation();

    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    let r = host.tick(Duration::from_millis(0)).expect("tick");
    assert!(r.closed.is_none(), "断线不再关闭会话（R1）");
    assert_eq!(host.state(), SessionState::Detached);
    assert_eq!(host.pipeline_generation(), gen, "管线保留，代数不变");
    assert_eq!(host.reconnect_stats().disconnects, 1);

    // 窗口内（默认 TTL 10s）：无新连接 → Waiting，管线仍在。
    for now_us in [0u64, 1_000, 5_000_000, 9_999_999] {
        assert_eq!(
            host.tick_detached(now_us).expect("tick_detached"),
            DetachOutcome::Waiting,
            "now={now_us} 应仍在窗口内等待"
        );
        assert_eq!(host.pipeline_generation(), gen);
    }
    // 到 TTL：一拍 TornDown；之后再拍不再重复拆除（幂等 Waiting）。
    assert_eq!(
        host.tick_detached(10_000_000).expect("tick_detached"),
        DetachOutcome::TornDown
    );
    assert_eq!(
        host.tick_detached(10_000_000).expect("tick_detached"),
        DetachOutcome::Waiting
    );
    // 拆除后账目闭合（R7）。
    assert_eq!(
        host.pipeline().trace().summary().unfinished,
        count_sent_unresolved(host.pipeline())
    );
}

/// R2/R4：窗口内 ReconnectRequest 命中 → Welcome bit0=1、管线复用
///（generation 不变）、恢复后首个产出的媒体数据报是 IDR 且 frame_seq
/// 延续（不归零）。
#[test]
fn host_resume_within_window_reuses_pipeline_with_idr() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    drive_until_datagram(&mut host, &handle, 400);
    drive_until_datagram(&mut host, &handle, 400);
    let last_seq = max_sent_seq(&handle).expect("断开前应有数据报");
    let gen = host.pipeline_generation();

    // 断线 → Detached；新连接带 ReconnectRequest{sid=4242, resume=1}。
    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    let mut incoming = MockTransport::new();
    incoming.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    let incoming_handle = incoming.clone();
    host.offer_transport(Box::new(incoming)).expect("offer");

    let outcome = host.tick_detached(1_000).expect("tick_detached");
    assert_eq!(outcome, DetachOutcome::Resumed);
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(host.pipeline_generation(), gen, "复用管线，代数不变");
    assert_eq!(host.reconnect_stats().resumes, 1);

    // 裁定回执：Welcome{bit0=1, 回显 sid}。
    let msgs = incoming_handle.reliable_decoded();
    assert_eq!(msgs.len(), 1, "只发一条 Welcome：{msgs:?}");
    match &msgs[0] {
        ControlMessage::Welcome(w) => {
            assert_eq!(w.session_id, 4242);
            assert!(w.host_flags.resume_accepted(), "bit0=1：{w:?}");
        }
        other => panic!("应回 Welcome，实际 {other:?}"),
    }

    // 恢复后首个产出的数据报：IDR 且 frame_seq 延续。
    drive_until_datagram(&mut host, &incoming_handle, 400);
    let dg = incoming_handle.datagrams_sent();
    let h = rc_pipeline::host::datagram_header(&dg[dg.len() - 1]).expect("header");
    assert!(h.is_idr(), "恢复后首个数据报必须是 IDR（request_idr 粘住）");
    assert!(
        h.frame_seq.0 > last_seq,
        "frame_seq 延续：恢复首帧 {} 应大于断线前 {}",
        h.frame_seq.0,
        last_seq
    );
    host.close(ByeReason::Normal).expect("close");
}

/// 复核遗留测试用（发现 1/2 同类）：投递一条预置消息后所有发送一律
/// 失败的死候选连接（模拟对端发完 ReconnectRequest 即死——QUIC 层
/// 感知连接死亡，send_reliable Err）。
struct DeadCandidate {
    events: Vec<NetEvent>,
}

impl Transport for DeadCandidate {
    fn send_datagram(&mut self, _data: &[u8]) -> Result<()> {
        Err(Error::Network("dead candidate".into()))
    }
    fn send_reliable(&mut self, _data: &[u8]) -> Result<()> {
        Err(Error::Network("dead candidate".into()))
    }
    fn poll(&mut self, _timeout: Duration) -> Result<Vec<NetEvent>> {
        Ok(std::mem::take(&mut self.events))
    }
    fn stats(&self) -> rc_net::NetStats {
        rc_net::NetStats::default()
    }
}

/// 复核遗留（发现 1/2 同类未清尽）：Detached 期候选已死——
/// ReconnectRequest 的 Welcome send_reliable 失败不得上抛杀 host
/// （修复前经 run 的 `?` 整个 host 停机）。吞候选纪律：计数、丢连接、
/// 保持 Detached；且 handle_reconnect 先发后迁移零副作用，旧管线
/// 原封保留——同窗口内后续合法候选仍可命中 resume。
#[test]
fn host_survives_dead_candidate_reconnect_and_still_resumes() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    drive_until_datagram(&mut host, &handle, 400);
    let gen = host.pipeline_generation();

    // 断线 → Detached；死候选带 ReconnectRequest{sid=4242, resume=1}。
    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    let mut req = Vec::new();
    ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    }
    .encode(&mut req);
    host.offer_transport(Box::new(DeadCandidate {
        events: vec![NetEvent::Reliable(req)],
    }))
    .expect("offer");

    // 修复前：Err 上抛（run 的 `?` 杀 host）；修复后：Ok(Waiting)。
    assert_eq!(
        host.tick_detached(1_000)
            .expect("死候选必须吞掉不上抛（坏候选 ≠ 坏会话）"),
        DetachOutcome::Waiting
    );
    assert_eq!(host.state(), SessionState::Detached);
    assert_eq!(host.dirty_candidates(), 1, "死候选计入丢弃");
    assert_eq!(host.pipeline_generation(), gen, "零副作用：管线未被拆");

    // 同窗口内合法候选仍可命中 resume（管线保留的收益断言）。
    let mut incoming = MockTransport::new();
    incoming.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    let incoming_handle = incoming.clone();
    host.offer_transport(Box::new(incoming)).expect("offer");
    assert_eq!(
        host.tick_detached(2_000).expect("tick_detached"),
        DetachOutcome::Resumed
    );
    assert_eq!(host.state(), SessionState::Streaming);
    assert!(
        incoming_handle
            .reliable_decoded()
            .iter()
            .any(|m| matches!(m, ControlMessage::Welcome(w) if w.host_flags.resume_accepted())),
        "后续合法候选照常拿到 Welcome{{bit0=1}}"
    );
    host.close(ByeReason::Normal).expect("close");
}

/// R2：过期后 resume=1 → bit0=0（连接保持）；同连接补发全新 Hello →
/// 新会话建立（Replaced）、generation+1、FrameSeq 归零。
#[test]
fn host_rejects_resume_after_expiry_via_fresh_hello() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    host.set_pipeline_factory(scripted_pipeline_factory());
    drive_until_datagram(&mut host, &handle, 400);
    drive_until_datagram(&mut host, &handle, 400);
    let last_seq = max_sent_seq(&handle).expect("断开前应有数据报");
    let gen = host.pipeline_generation();

    // 断线 → 推过 TTL → 拆除。
    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(
        host.tick_detached(10_000_000).expect("tick_detached"),
        DetachOutcome::TornDown
    );

    // 过期后的 resume=1：未命中 → bit0=0，连接保持。
    let mut incoming = MockTransport::new();
    incoming.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    let mut incoming_handle = incoming.clone();
    host.offer_transport(Box::new(incoming)).expect("offer");
    assert_eq!(
        host.tick_detached(10_000_000).expect("tick_detached"),
        DetachOutcome::Waiting,
        "未命中不是终局：连接保持等全新 Hello"
    );
    assert_eq!(host.state(), SessionState::Detached);
    match &incoming_handle.reliable_decoded()[0] {
        ControlMessage::Welcome(w) => {
            assert!(!w.host_flags.resume_accepted(), "过期后 bit0=0：{w:?}");
        }
        other => panic!("应回 Welcome，实际 {other:?}"),
    }

    // 同连接补发全新 Hello（新 sid）→ Replaced：generation+1、FrameSeq 归零。
    let mut fresh = hello_msg(caps(), proto::AuthMethod::None);
    if let ControlMessage::Hello(h) = &mut fresh {
        h.session_id = 5000;
    }
    incoming_handle.deliver_reliable(&fresh);
    assert_eq!(
        host.tick_detached(10_000_000).expect("tick_detached"),
        DetachOutcome::Replaced
    );
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(host.session_id(), Some(5000));
    assert_eq!(host.pipeline_generation(), gen + 1);
    assert_eq!(host.reconnect_stats().rebuilds, 1);

    // 新会话 FrameSeq 从头：首个数据报序号远小于旧纪元。
    drive_until_datagram(&mut host, &incoming_handle, 400);
    let dg = incoming_handle.datagrams_sent();
    let h = rc_pipeline::host::datagram_header(&dg[dg.len() - 1]).expect("header");
    assert!(
        h.frame_seq.0 < last_seq,
        "新会话 FrameSeq 归零：{} 应小于旧纪元 {last_seq}",
        h.frame_seq.0
    );
    host.close(ByeReason::Normal).expect("close");
}

/// R6/R7：注入时钟到守卫线 → reliable 流出现 Bye{reason=Refresh}、
/// 管线按红线拆除；随后全新 Hello → Welcome{bit0=0, bit1=1}。
#[test]
fn host_refresh_sends_bye_and_sets_epoch_bit() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, handle) = handshaken(Box::new(inj), caps());
    host.set_pipeline_factory(scripted_pipeline_factory());
    drive_until_datagram(&mut host, &handle, 400);

    // 缩短守卫线（1s）：到线前不触发，到线即触发。
    let cfg = ReconnectConfig {
        refresh_guard_us: 1_000_000,
        ..ReconnectConfig::default()
    };
    host.set_reconnect(cfg).expect("set_reconnect");
    assert!(!host.check_refresh(999_999).expect("check"));
    assert!(host.check_refresh(1_000_000).expect("check"));

    // Bye{Refresh} 已上路；管线已拆、回 accept（Detached）。
    let msgs = handle.reliable_decoded();
    assert!(
        matches!(
            msgs.last(),
            Some(ControlMessage::Bye {
                reason: ByeReason::Refresh
            })
        ),
        "守卫触发必须发 Bye(Refresh)：{msgs:?}"
    );
    assert_eq!(host.state(), SessionState::Detached);
    assert_eq!(host.reconnect_stats().refreshes, 1);
    assert_eq!(
        host.pipeline().trace().summary().unfinished,
        count_sent_unresolved(host.pipeline()),
        "刷新拆除同样走红线，账目闭合"
    );

    // 全新 Hello → 新会话，Welcome 带 bit1=1（时钟纪元已重置）。
    let mut incoming = MockTransport::new();
    let mut fresh = hello_msg(caps(), proto::AuthMethod::None);
    if let ControlMessage::Hello(h) = &mut fresh {
        h.session_id = 6000;
    }
    incoming.deliver_reliable(&fresh);
    let incoming_handle = incoming.clone();
    host.offer_transport(Box::new(incoming)).expect("offer");
    assert_eq!(
        host.tick_detached(1_000_000).expect("tick_detached"),
        DetachOutcome::Replaced
    );
    let msgs = incoming_handle.reliable_decoded();
    match &msgs[0] {
        ControlMessage::Welcome(w) => {
            assert!(!w.host_flags.resume_accepted(), "bit0=0");
            assert!(w.host_flags.clock_epoch_reset(), "bit1=1：{w:?}");
            assert_eq!(w.session_id, 6000);
        }
        other => panic!("应回 Welcome，实际 {other:?}"),
    }
    assert_eq!(host.reconnect_stats().rebuilds, 1);
    assert_eq!(host.pipeline_generation(), 2);
    host.close(ByeReason::Normal).expect("close");
}

/// R5：PathChanged 不算断线——状态仍 Streaming、path_changes 计数、
/// 数据报继续产出不断流。
#[test]
fn host_path_changed_keeps_streaming() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    drive_until_datagram(&mut host, &handle, 400);
    let before = handle.datagrams_sent().len();

    handle.deliver(NetEvent::PathChanged);
    handle.deliver(NetEvent::PathChanged);
    let r = host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(host.state(), SessionState::Streaming, "不迁移状态");
    assert!(r.closed.is_none(), "不断流不关闭");
    assert_eq!(host.reconnect_stats().path_changes, 2);

    // 迁移后媒体继续产出。
    drive_until_datagram(&mut host, &handle, 400);
    assert!(handle.datagrams_sent().len() > before, "数据报继续产出");
}

// ─────────────────────────────────────────────────────────────
// 评审修复回归锁（修复卡 A：发现 1–10 各一项）
// ─────────────────────────────────────────────────────────────

/// 发现 1：Detached 期一条脏控制消息（decode 失败）不得杀 host——
/// 丢该候选连接、计数、保持 Detached；随后合法重连仍被接受。
/// 旧行为：`ControlMessage::decode(&msg)?` 上抛，经 run 的 `?` 杀掉
/// 整个 host 进程。
#[test]
fn detached_dirty_message_drops_candidate_not_session() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    drive_until_datagram(&mut host, &handle, 400);

    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(host.state(), SessionState::Detached);

    // 脏候选：新连接首条 Reliable 是不可解码字节。
    let mut bad = MockTransport::new();
    bad.deliver(NetEvent::Reliable(vec![0x99]));
    let bad_handle = bad.clone();
    host.offer_transport(Box::new(bad)).expect("offer");
    let out = host
        .tick_detached(1_000)
        .expect("脏消息必须消化，不得上抛（发现 1）");
    assert_eq!(out, DetachOutcome::Waiting);
    assert_eq!(host.state(), SessionState::Detached, "坏候选≠坏会话");
    assert_eq!(host.dirty_candidates(), 1);
    assert!(bad_handle.reliable_sent().is_empty(), "不回任何消息");

    // 脏消息之后，合法重连仍被接受。
    let mut good = MockTransport::new();
    good.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    host.offer_transport(Box::new(good)).expect("offer");
    assert_eq!(
        host.tick_detached(2_000).expect("tick_detached"),
        DetachOutcome::Resumed,
        "脏消息后 host 仍能接受合法重连（发现 1）"
    );
    assert_eq!(host.state(), SessionState::Streaming);
    host.close(ByeReason::Normal).expect("close");
}

/// 发现 2：Detached 期 accept 的非 Timeout 错误（坏 TLS 握手包）只
/// 计数不杀 host。真 QUIC 注入：client 信任 dev 证书但 server_name
/// SAN 失配 → client 侧 TLS 拒绝 → host 侧 accept 报 Network 错。
/// 连续两次注入，host 必须计数后继续 Waiting 存活。
#[test]
fn detached_accept_errors_are_counted_not_fatal() {
    use rc_net::quic::{Identity, QuicEndpoint};
    use rc_net::{NetConfig, Role};

    let (inj, _) = RecordingInjector::new();
    let mut cfg = host_cfg(Box::new(inj));
    cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
    let mut host = HostSession::new(
        cfg,
        crate::dev_cert::DEV_CERT_PEM,
        crate::dev_cert::DEV_KEY_PEM,
        zero_clock(),
    )
    .expect("host endpoint");
    // 直达 Detached：显式驱动守卫到线（文档允许的显式驱动入口；
    // Init 态无连接/管线，此处只做状态迁移以进入 accept 路径）。
    assert!(host
        .check_refresh(crate::reconnect::REFRESH_GUARD_US)
        .expect("check"));
    assert_eq!(host.state(), SessionState::Detached);
    let host_addr = host.local_addr().expect("host addr");

    let ident = Identity::from_pem(crate::dev_cert::DEV_CERT_PEM, crate::dev_cert::DEV_KEY_PEM)
        .expect("identity");
    let certs = Identity::certs_from_pem(crate::dev_cert::DEV_CERT_PEM).expect("certs");
    // 每轮 spawn 一个坏握手 client 再驱动一拍（accept ≤2s，坏握手在
    // 回环上毫秒级失败）；至多 6 轮容错极慢的握手失败传播。
    let mut rounds = 0u32;
    while host.accept_errors() < 2 && rounds < 6 {
        let net = NetConfig {
            role: Role::Controller,
            local_addr: "127.0.0.1:0".parse().unwrap(),
            peer_addr: Some(host_addr),
            mtu: DEFAULT_MTU,
        };
        let ep = QuicEndpoint::new(&net, &ident).expect("client endpoint");
        let certs = certs.clone();
        std::thread::spawn(move || {
            // SAN 失配 → client 拒绝服务端证书 → host 侧 accept Err。
            let _ = ep.connect(
                host_addr,
                &certs,
                "san-mismatch.invalid",
                Duration::from_secs(3),
            );
        });
        let out = host
            .tick_detached(0)
            .expect("accept 错误必须消化，不得上抛（发现 2）");
        assert_eq!(out, DetachOutcome::Waiting, "坏握手后继续 Waiting");
        rounds += 1;
    }
    assert_eq!(
        host.accept_errors(),
        2,
        "连续两次坏握手各计一次（rounds={rounds}）"
    );
    assert_eq!(host.state(), SessionState::Detached, "host 仍存活");
    host.close(ByeReason::Normal).expect("close");
}

/// 发现 3：Detached 期垃圾 Hello 先检后拆——违规候选不得先拆旧管线，
/// 同窗口内后续合法 ReconnectRequest 仍能 resume 命中。旧行为：先拆
/// 后校验，垃圾 Hello 把保留中的管线拆掉且 Err 上抛，resume 必 miss。
#[test]
fn detached_garbage_hello_keeps_pipeline_for_resume() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    drive_until_datagram(&mut host, &handle, 400);
    drive_until_datagram(&mut host, &handle, 400);
    let gen = host.pipeline_generation();

    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(host.state(), SessionState::Detached);

    // 候选 1：auth_method≠0 的违规 Hello → 只丢候选，旧管线不动。
    let mut bad = MockTransport::new();
    bad.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::Password));
    let bad_handle = bad.clone();
    host.offer_transport(Box::new(bad)).expect("offer");
    assert_eq!(
        host.tick_detached(1_000)
            .expect("违规候选必须消化（发现 1/3）"),
        DetachOutcome::Waiting
    );
    assert_eq!(host.state(), SessionState::Detached);
    assert_eq!(
        host.pipeline_generation(),
        gen,
        "违规候选不得先拆旧管线（发现 3：先检后拆）"
    );
    assert_eq!(host.dirty_candidates(), 1);
    // T19 行 2（无密码 host 收到 AuthMethod::Password）：按 A5 回
    // Welcome{Rejected} 后立即断开候选连接，但绝不拆旧管线。
    let bad_msgs = bad_handle.reliable_sent();
    assert_eq!(bad_msgs.len(), 1, "行 2 拒绝应回一条 Welcome{{Rejected}}");
    match ControlMessage::decode(&bad_msgs[0]).expect("decode Welcome") {
        ControlMessage::Welcome(w) => {
            assert_eq!(w.auth_status, AuthStatus::Rejected);
        }
        other => panic!("应回 Welcome{{Rejected}}，实际 {other:?}"),
    }

    // 候选 2：合法 ReconnectRequest → 仍命中 resume。
    let mut good = MockTransport::new();
    good.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    host.offer_transport(Box::new(good)).expect("offer");
    assert_eq!(
        host.tick_detached(2_000).expect("tick_detached"),
        DetachOutcome::Resumed,
        "垃圾 Hello 后合法 ReconnectRequest 仍能 resume（发现 3）"
    );
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(host.pipeline_generation(), gen);
    host.close(ByeReason::Normal).expect("close");
}

/// 发现 4：双纪元连刷（小阈值注入钟）——第一纪元到线触发刷新后，
/// 驱动器把注入钟归零、全新 Hello 重建会话（落成即重锚基准），第二
/// 纪元时钟再到同一阈值线时必须**再次**触发。旧行为：绝对加法
/// `now < base + threshold` 在第二纪元（base+threshold=2×阈值处）
/// 永不满足，第二次刷新数学上不可能。
#[test]
fn refresh_guard_fires_in_each_epoch() {
    let (now, clock) = mutable_clock();
    let (inj, _) = RecordingInjector::new();
    let (mut host, handle) = handshaken_at(Box::new(inj), clock);
    host.set_pipeline_factory(scripted_pipeline_factory());
    drive_until_datagram(&mut host, &handle, 400);

    // 纪元 1：阈值 1s，到线触发刷新 #1。
    host.set_reconnect(ReconnectConfig {
        refresh_guard_us: 1_000_000,
        ..ReconnectConfig::default()
    })
    .expect("set_reconnect");
    *now.lock().unwrap() = 1_000_000;
    host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(host.reconnect_stats().refreshes, 1, "纪元 1 到线触发");
    assert_eq!(host.state(), SessionState::Detached);

    // 驱动器归零（第二纪元从小值起算）+ 全新 Hello 重建会话。
    *now.lock().unwrap() = 0;
    let mut incoming = MockTransport::new();
    let mut fresh = hello_msg(caps(), proto::AuthMethod::None);
    if let ControlMessage::Hello(h) = &mut fresh {
        h.session_id = 7000;
    }
    incoming.deliver_reliable(&fresh);
    let mut incoming_handle = incoming.clone();
    host.offer_transport(Box::new(incoming)).expect("offer");
    assert_eq!(
        host.tick_detached(0).expect("tick_detached"),
        DetachOutcome::Replaced
    );
    assert_eq!(host.state(), SessionState::Streaming);
    // 对端后续证据（首条控制消息）消费 bit1 待决态——纪元 2 的守卫
    // 计时不再被「刷新在途」抑制。
    incoming_handle.deliver_reliable(&ControlMessage::IdrRequest {
        reason: proto::IdrReason::DecoderNeedKeyframe,
    });
    host.tick(Duration::from_millis(0)).expect("tick");

    // 纪元 2：同一阈值线必须再次触发刷新 #2（旧行为：永不触发）。
    *now.lock().unwrap() = 1_000_000;
    host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(
        host.reconnect_stats().refreshes,
        2,
        "第二纪元照常在阈值线触发（发现 4：wrapping 纪元差）"
    );
    assert_eq!(host.state(), SessionState::Detached);
    host.close(ByeReason::Normal).expect("close");
}

/// 发现 5：两轮断线两轮 resume 都命中——resume 命中后保持窗口必须
/// 重开，第二轮断线按新时刻起算 TTL。旧行为：窗口沿用首轮锚点
///（detach 幂等不续期），第二轮在旧窗口过期后必被错杀成全量重建。
#[test]
fn resume_window_reopens_between_disconnect_rounds() {
    let (now, clock) = mutable_clock();
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken_at(Box::new(inj), clock);
    drive_until_datagram(&mut host, &handle, 400);

    // 第一轮断线（t=1s）→ 窗口内 resume 命中（t=1.5s）。
    *now.lock().unwrap() = 1_000_000;
    handle.deliver(NetEvent::Disconnected {
        reason: "drop#1".into(),
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(host.state(), SessionState::Detached);
    *now.lock().unwrap() = 1_500_000;
    let mut second = MockTransport::new();
    second.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    let mut second_handle = second.clone();
    host.offer_transport(Box::new(second)).expect("offer");
    assert_eq!(
        host.tick_detached(1_500_000).expect("tick_detached"),
        DetachOutcome::Resumed
    );
    assert_eq!(host.state(), SessionState::Streaming);

    // 第二轮断线（t=2s）：修复后窗口从 2s 重新起算。
    *now.lock().unwrap() = 2_000_000;
    second_handle.deliver(NetEvent::Disconnected {
        reason: "drop#2".into(),
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(host.state(), SessionState::Detached);

    // t=11.5s：旧锚点(1s)+TTL(10s) 已过、新锚点(2s)+TTL 未到——
    // 修复后仍 resume 命中（旧行为：窗口过期 → miss → 全量重建）。
    *now.lock().unwrap() = 11_500_000;
    let mut third = MockTransport::new();
    third.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    host.offer_transport(Box::new(third)).expect("offer");
    assert_eq!(
        host.tick_detached(11_500_000).expect("tick_detached"),
        DetachOutcome::Resumed,
        "第二轮断线也应 resume 命中（发现 5：命中后重开窗口）"
    );
    assert_eq!(host.reconnect_stats().resumes, 2);
    host.close(ByeReason::Normal).expect("close");
}

/// 发现 6：饱和刷新后的 Welcome 可能随连接丢失——对端重试时第二个
/// Welcome 必须仍带 bit1（旧行为：发出 Welcome 即消费，重试的
/// Welcome 缺 bit1 被 client `refresh_pending && !bit1` 强拒死锁）；
/// 对端后续证据（该连接首条控制/输入消息）到达后才消费。
#[test]
fn epoch_reset_bit_survives_welcome_loss_retry() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, handle) = handshaken(Box::new(inj), caps());
    host.set_pipeline_factory(scripted_pipeline_factory());
    drive_until_datagram(&mut host, &handle, 400);

    // 直接触发守卫到线 → Detached、bit1 待决。
    assert!(host
        .check_refresh(crate::reconnect::REFRESH_GUARD_US)
        .expect("check"));
    assert_eq!(host.state(), SessionState::Detached);

    // 全新 Hello #1 → Welcome 带 bit1（此刻不得消费）。
    let mut t1 = MockTransport::new();
    let mut fresh1 = hello_msg(caps(), proto::AuthMethod::None);
    if let ControlMessage::Hello(h) = &mut fresh1 {
        h.session_id = 6000;
    }
    t1.deliver_reliable(&fresh1);
    let mut t1_handle = t1.clone();
    host.offer_transport(Box::new(t1)).expect("offer");
    assert_eq!(
        host.tick_detached(1_000).expect("tick_detached"),
        DetachOutcome::Replaced
    );
    match &t1_handle.reliable_decoded()[0] {
        ControlMessage::Welcome(w) => {
            assert!(w.host_flags.clock_epoch_reset(), "首个 Welcome 带 bit1")
        }
        other => panic!("应回 Welcome，实际 {other:?}"),
    }

    // 模拟 Welcome 丢失：连接死亡（对端从未收到 Welcome）→ 回 Detached。
    t1_handle.deliver(NetEvent::Disconnected {
        reason: "welcome lost".into(),
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(host.state(), SessionState::Detached);

    // 对端重试全新 Hello #2：第二个 Welcome 必须仍带 bit1（发现 6）。
    let mut t2 = MockTransport::new();
    let mut fresh2 = hello_msg(caps(), proto::AuthMethod::None);
    if let ControlMessage::Hello(h) = &mut fresh2 {
        h.session_id = 6000;
    }
    t2.deliver_reliable(&fresh2);
    let mut t2_handle = t2.clone();
    host.offer_transport(Box::new(t2)).expect("offer");
    assert_eq!(
        host.tick_detached(1_000).expect("tick_detached"),
        DetachOutcome::Replaced
    );
    match &t2_handle.reliable_decoded()[0] {
        ControlMessage::Welcome(w) => {
            assert!(
                w.host_flags.clock_epoch_reset(),
                "重试的第二个 Welcome 仍须带 bit1：{w:?}"
            );
            assert!(!w.host_flags.resume_accepted());
        }
        other => panic!("应回 Welcome，实际 {other:?}"),
    }

    // 对端后续证据（该连接首条控制消息）→ 消费；此后的全新 Welcome
    // 不再带 bit1（消费点语义）。
    t2_handle.deliver_reliable(&ControlMessage::IdrRequest {
        reason: proto::IdrReason::DecoderNeedKeyframe,
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    t2_handle.deliver(NetEvent::Disconnected {
        reason: "done".into(),
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(host.state(), SessionState::Detached);
    let mut t3 = MockTransport::new();
    let mut fresh3 = hello_msg(caps(), proto::AuthMethod::None);
    if let ControlMessage::Hello(h) = &mut fresh3 {
        h.session_id = 6100;
    }
    t3.deliver_reliable(&fresh3);
    let t3_handle = t3.clone();
    host.offer_transport(Box::new(t3)).expect("offer");
    assert_eq!(
        host.tick_detached(2_000).expect("tick_detached"),
        DetachOutcome::Replaced
    );
    match &t3_handle.reliable_decoded()[0] {
        ControlMessage::Welcome(w) => {
            assert!(!w.host_flags.clock_epoch_reset(), "证据到达后已消费")
        }
        other => panic!("应回 Welcome，实际 {other:?}"),
    }
    host.close(ByeReason::Normal).expect("close");
}

/// 发现 7：全新会话（非 resume）不复用上一会话的 SetBitrate 记账——
/// 落成段复位 None，回落本会话协商值。
#[test]
fn fresh_session_resets_bitrate_accounting() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    // 上一会话调过 SetBitrate(400kbps)。
    handle.deliver_reliable(&ControlMessage::SetBitrate {
        bps: 400_000,
        reason: proto::BitrateReason::Probe,
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(host.current_bitrate_bps(), 400_000);

    // 断线 → 全新 Hello（新 sid）建新会话。
    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    let mut incoming = MockTransport::new();
    let mut fresh = hello_msg(caps(), proto::AuthMethod::None);
    if let ControlMessage::Hello(h) = &mut fresh {
        h.session_id = 8000;
    }
    incoming.deliver_reliable(&fresh);
    host.offer_transport(Box::new(incoming)).expect("offer");
    assert_eq!(
        host.tick_detached(1_000).expect("tick_detached"),
        DetachOutcome::Replaced
    );
    assert_eq!(
        host.current_bitrate_bps(),
        caps().bitrate_bps,
        "全新会话不复用上一会话的 SetBitrate 记账（发现 7）"
    );
    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn clear_remote_probe_bitrate_resets_recorded_probe_cap() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    assert_eq!(host.last_remote_probe_bitrate_bps(), None);

    handle.deliver_reliable(&ControlMessage::SetBitrate {
        bps: 400_000,
        reason: proto::BitrateReason::Probe,
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(host.last_remote_probe_bitrate_bps(), Some(400_000));
    assert_eq!(host.current_bitrate_bps(), 400_000);

    host.clear_remote_probe_bitrate();
    assert_eq!(host.last_remote_probe_bitrate_bps(), None);
    host.close(ByeReason::Normal).expect("close");
}

/// 发现 8：key_batches_total 只在全新会话（非 resume）复位——resume
/// 命中计数延续，两侧 InputAck `key_batch_seq` 口径对齐。
#[test]
fn key_batch_counter_reset_on_fresh_session_only() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    let click_wire = |btn| {
        let mut wire = Vec::new();
        encode_events(
            &[InputEvent::MouseButton {
                button: btn,
                pressed: true,
            }],
            &mut wire,
        );
        wire
    };

    // 会话 1：一批关键事件（点击）→ key_batches=1。
    handle.deliver(NetEvent::ReliableUrgent(click_wire(MouseButton::Left)));
    host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(host.key_batches(), 1);

    // resume 路径：断线 → 重连命中 → 计数延续。
    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    let mut c2 = MockTransport::new();
    c2.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    let mut c2_handle = c2.clone();
    host.offer_transport(Box::new(c2)).expect("offer");
    assert_eq!(
        host.tick_detached(1_000).expect("tick_detached"),
        DetachOutcome::Resumed
    );
    c2_handle.deliver(NetEvent::ReliableUrgent(click_wire(MouseButton::Right)));
    host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(host.key_batches(), 2, "resume 命中后计数延续（发现 8）");
    let acks: Vec<u64> = c2_handle
        .reliable_decoded()
        .iter()
        .filter_map(|m| match m {
            ControlMessage::InputAck { key_batch_seq, .. } => Some(*key_batch_seq),
            _ => None,
        })
        .collect();
    assert_eq!(acks, vec![2], "InputAck key_batch_seq 延续：{acks:?}");

    // 全新会话：断线 → 全新 Hello（新 sid）→ 计数归零并从 1 起算。
    c2_handle.deliver(NetEvent::Disconnected {
        reason: "drop#2".into(),
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    let mut c3 = MockTransport::new();
    let mut fresh = hello_msg(caps(), proto::AuthMethod::None);
    if let ControlMessage::Hello(h) = &mut fresh {
        h.session_id = 9000;
    }
    c3.deliver_reliable(&fresh);
    let mut c3_handle = c3.clone();
    host.offer_transport(Box::new(c3)).expect("offer");
    assert_eq!(
        host.tick_detached(2_000).expect("tick_detached"),
        DetachOutcome::Replaced
    );
    assert_eq!(host.key_batches(), 0, "全新会话关键批计数归零（发现 8）");
    c3_handle.deliver(NetEvent::ReliableUrgent(click_wire(MouseButton::Right)));
    host.tick(Duration::from_millis(0)).expect("tick");
    assert_eq!(host.key_batches(), 1);
    let acks3: Vec<u64> = c3_handle
        .reliable_decoded()
        .iter()
        .filter_map(|m| match m {
            ControlMessage::InputAck { key_batch_seq, .. } => Some(*key_batch_seq),
            _ => None,
        })
        .collect();
    assert_eq!(acks3, vec![1], "新会话 InputAck 从 1 重新起算：{acks3:?}");
    host.close(ByeReason::Normal).expect("close");
}

/// 发现 9：脏消息停机的早退路径不得吞掉本拍已注入的事件计数——
/// 同拍「先注入 1 条输入、后到脏控制消息」→ summary.events_injected
/// 必须计 1（旧行为：早退在累计之前 return，计数凭空消失）。
#[test]
fn events_counted_even_when_dirty_message_stops_tick() {
    let (inj, events) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    let click = InputEvent::MouseButton {
        button: MouseButton::Left,
        pressed: true,
    };
    let mut wire = Vec::new();
    encode_events(&[click], &mut wire);
    handle.deliver(NetEvent::ReliableUrgent(wire));
    handle.deliver(NetEvent::Reliable(vec![0x99])); // 同批脏控制消息
    let err = host
        .tick(Duration::from_millis(0))
        .expect_err("脏消息仍按 S8 停机上抛");
    assert!(matches!(err, Error::Protocol { .. }), "{err}");
    assert_eq!(
        *events.lock().unwrap(),
        vec![click],
        "同批在脏消息之前的输入已被注入"
    );
    let summary = host.close(ByeReason::Normal).expect("close");
    assert_eq!(
        summary.events_injected, 1,
        "早退路径不得丢当拍已注入计数（发现 9）"
    );
}

/// 发现 10：BwProbe 探测块不再混入媒体数据报计数——
/// summary.datagrams_sent 只计媒体，probe_datagrams_sent 单独计，
/// 两者之和恰等于传输层实际发出的全部数据报。
#[test]
fn bw_probe_datagrams_counted_separately_from_media() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    drive_until_datagram(&mut host, &handle, 400); // 至少一个媒体数据报

    let total_bytes = 100_000u32;
    let expected_chunks = crate::probe::bw_probe_chunks(7, total_bytes)
        .expect("chunks")
        .len();
    assert!(expected_chunks > 0);
    handle.deliver_reliable(&ControlMessage::BwProbeRequest {
        probe_id: 7,
        total_bytes,
    });
    host.tick(Duration::from_millis(0)).expect("tick");
    let summary = host.close(ByeReason::Normal).expect("close");

    assert_eq!(
        summary.probe_datagrams_sent, expected_chunks,
        "探测块单独计数（发现 10）"
    );
    // mock 传输记录全部数据报（媒体 + 探测）：两种口径之和恰等于总量。
    assert_eq!(
        summary.datagrams_sent + summary.probe_datagrams_sent,
        handle.datagrams_sent().len(),
        "datagrams_sent 只计媒体（发现 10）"
    );
    assert!(summary.datagrams_sent > 0, "媒体数据报照常计数");
}

#[test]
fn host_releases_held_inputs_on_detached_and_close_and_abrupt_drop() {
    struct ReleaseCountingInjector {
        releases: std::sync::Arc<AtomicU64>,
    }
    impl InputInjector for ReleaseCountingInjector {
        fn inject(&mut self, _events: &[InputEvent]) -> Result<()> {
            Ok(())
        }
        fn set_screen_size(&mut self, _w: u32, _h: u32) {}
        fn release_all_held(&mut self) -> Result<()> {
            self.releases.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }
    }

    // 1) Streaming -> Detached (on_disconnected) 释放一次；后续 Detached -> Closed 不重复释放。
    let releases = std::sync::Arc::new(AtomicU64::new(0));
    let (mut host, _handle) = handshaken(
        Box::new(ReleaseCountingInjector {
            releases: releases.clone(),
        }),
        caps(),
    );
    assert_eq!(releases.load(Ordering::Acquire), 0);
    host.on_disconnected(1000);
    assert_eq!(host.state(), SessionState::Detached);
    assert_eq!(
        releases.load(Ordering::Acquire),
        1,
        "网络闪断进 Detached 必须立刻释放被控端残留按压态"
    );
    // 幂等重入 on_disconnected 不得重复触发释放。
    host.on_disconnected(1100);
    assert_eq!(releases.load(Ordering::Acquire), 1);
    let _ = host.close(ByeReason::Normal).expect("close from detached");
    assert_eq!(
        releases.load(Ordering::Acquire),
        1,
        "已从 Detached 释放后关闭不再重复释放"
    );

    // 2) Streaming -> close(Normal) 释放一次。
    let releases_close = std::sync::Arc::new(AtomicU64::new(0));
    let (mut host2, _handle2) = handshaken(
        Box::new(ReleaseCountingInjector {
            releases: releases_close.clone(),
        }),
        caps(),
    );
    let _ = host2
        .close(ByeReason::Normal)
        .expect("close from streaming");
    assert_eq!(
        releases_close.load(Ordering::Acquire),
        1,
        "推流态正常关闭必须释放被控端残留按压态"
    );

    // 3) Streaming -> 未调用 close 直接 Drop 仍兜底释放一次。
    let releases_drop = std::sync::Arc::new(AtomicU64::new(0));
    {
        let (_host3, _handle3) = handshaken(
            Box::new(ReleaseCountingInjector {
                releases: releases_drop.clone(),
            }),
            caps(),
        );
    }
    assert_eq!(
        releases_drop.load(Ordering::Acquire),
        1,
        "推流态异常 Drop 必须兜底释放被控端残留按压态"
    );
}

#[test]
fn host_releases_held_inputs_on_watch_only_transition_once() {
    struct ReleaseCountingInjector {
        releases: std::sync::Arc<AtomicU64>,
    }
    impl InputInjector for ReleaseCountingInjector {
        fn inject(&mut self, _events: &[InputEvent]) -> Result<()> {
            Ok(())
        }
        fn set_screen_size(&mut self, _w: u32, _h: u32) {}
        fn release_all_held(&mut self) -> Result<()> {
            self.releases.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }
    }

    let releases = std::sync::Arc::new(AtomicU64::new(0));
    let (mut host, mut handle) = handshaken(
        Box::new(ReleaseCountingInjector {
            releases: releases.clone(),
        }),
        caps(),
    );
    assert_eq!(releases.load(Ordering::Acquire), 0);

    let watch_meta = crate::ControllerMeta {
        device_id: "d1".to_string(),
        device_name: "win".to_string(),
        os: "windows".to_string(),
        mode: crate::proto::CONTROLLER_MODE_WATCH_ONLY,
    };
    let ctrl_meta = crate::ControllerMeta {
        mode: crate::proto::CONTROLLER_MODE_REMOTE_CONTROL,
        ..watch_meta.clone()
    };

    // 1) 控制态 -> 观看态：触发一次 release_all_held。
    handle.deliver_reliable(&ControlMessage::ControllerMeta(watch_meta.clone()));
    host.tick(Duration::from_millis(0)).expect("tick watch");
    assert_eq!(
        releases.load(Ordering::Acquire),
        1,
        "Streaming 下首次切入 WATCH_ONLY 必须释放被控端按压态"
    );

    // 2) 重复 WATCH_ONLY：幂等不重复触发。
    handle.deliver_reliable(&ControlMessage::ControllerMeta(watch_meta.clone()));
    host.tick(Duration::from_millis(0))
        .expect("tick repeat watch");
    assert_eq!(releases.load(Ordering::Acquire), 1);

    // 3) 恢复控制态不触发释放；再次切入观看态再触发一次。
    handle.deliver_reliable(&ControlMessage::ControllerMeta(ctrl_meta));
    host.tick(Duration::from_millis(0)).expect("tick control");
    assert_eq!(releases.load(Ordering::Acquire), 1);

    handle.deliver_reliable(&ControlMessage::ControllerMeta(watch_meta));
    host.tick(Duration::from_millis(0)).expect("tick watch 2");
    assert_eq!(releases.load(Ordering::Acquire), 2);
}
