// ─────────────────────────────────────────────────────────────────
// 测试：全部离线确定性，无网络、无时间依赖
// ─────────────────────────────────────────────────────────────────

use rc_types::Error;

use super::*;

/// 样例参数（数值本身不做语义校验，取有辨识度的值锁线格式）。
fn sample_params() -> SessionParams {
    SessionParams {
        width: 1920,
        height: 1080,
        fps: 60,
        bitrate_bps: 8_000_000,
    }
}

/// 合法 Hello（version=PROTOCOL_VERSION、auth 恒空）。
fn sample_hello() -> Hello {
    Hello {
        version: PROTOCOL_VERSION,
        session_id: 0xDEAD_BEEF_1234_5678,
        requested: sample_params(),
        auth_method: AuthMethod::None,
        auth_payload: vec![],
    }
}

/// 合法 Welcome（auth_status=ChallengeRequired、host_flags=0x03，
/// 两个非零字节便于定位字段偏移）。
fn sample_welcome() -> Welcome {
    Welcome {
        session_id: 0xDEAD_BEEF_1234_5678,
        granted: sample_params(),
        auth_status: AuthStatus::ChallengeRequired,
        host_flags: HostFlags(0x03),
    }
}

/// 15 个变体各一条合法样例。截断 / 尾巴测试用：Hello 的 auth_payload
/// 与 BwProbeData 的 padding 都为空（padding 无前缀，非空时短前缀
/// 仍是合法消息）。
fn all_samples() -> Vec<ControlMessage> {
    vec![
        ControlMessage::Hello(sample_hello()),
        ControlMessage::Welcome(sample_welcome()),
        ControlMessage::IdrRequest {
            reason: IdrReason::WatchdogStall,
        },
        ControlMessage::IdrAck { frame_seq: 42 },
        ControlMessage::ProbePing {
            probe_id: 7,
            sender_clock_us: u64::MAX,
        },
        ControlMessage::ProbePong {
            probe_id: 0x1122_3344,
            echoed_clock_us: 0x0123_4567_89AB_CDEF,
            responder_clock_us: u64::MAX - 1,
        },
        // 数值参数不做语义校验：bps=0 照收（校验边界见模块文档）。
        ControlMessage::SetBitrate {
            bps: 0,
            reason: BitrateReason::Probe,
        },
        ControlMessage::BwProbeRequest {
            probe_id: 9,
            total_bytes: MAX_BW_PROBE_BYTES,
        },
        ControlMessage::BwProbeData {
            probe_id: 9,
            chunk_idx: 3,
            padding: vec![],
        },
        ControlMessage::InputAck {
            key_batch_seq: u64::MAX,
            inject_done_us: 123_456_789,
        },
        ControlMessage::ReconnectRequest {
            session_id: 99,
            resume: true,
        },
        ControlMessage::Bye {
            reason: ByeReason::Refresh,
        },
        ControlMessage::AuthChallenge(AuthChallenge {
            salt: [
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                0x0F, 0x10,
            ],
            iterations: 10_000,
        }),
        ControlMessage::AuthResponse(AuthResponse { proof: [0xAB; 32] }),
        ControlMessage::ClipboardNotify {
            text: String::new(),
        },
        ControlMessage::ToolChannel {
            channel: TOOL_CHANNEL_FILE,
            payload: vec![],
        },
        ControlMessage::AudioFrame {
            seq: 1,
            timestamp_us: 20_000,
            sample_rate: 48_000,
            channels: 2,
            codec: AUDIO_CODEC_PCM16,
            data: vec![],
        },
        ControlMessage::OwnerAuthResponse {
            signature: vec![0xAB],
        },
    ]
}

/// 合法 Hello 的 29 字节线编码。
fn hello_wire() -> Vec<u8> {
    let mut buf = Vec::new();
    ControlMessage::Hello(sample_hello()).encode(&mut buf);
    assert_eq!(buf.len(), 29);
    buf
}

/// 指定 host_flags 的合法 Welcome 线编码。
fn welcome_wire_with_flags(flags: u8) -> Vec<u8> {
    let mut w = sample_welcome();
    w.host_flags = HostFlags(flags);
    let mut buf = Vec::new();
    ControlMessage::Welcome(w).encode(&mut buf);
    buf
}

/// 18 个变体（含结构体变体与带非空 padding 的 BwProbeData）逐一
/// encode→decode→assert_eq 相等。
#[test]
fn roundtrip_all_variants() {
    let mut msgs = all_samples();
    // roundtrip 覆盖非空 padding（截断/尾巴测试才要求空 padding）。
    msgs.push(ControlMessage::BwProbeData {
        probe_id: 9,
        chunk_idx: 3,
        padding: vec![0x01, 0x09, 0x00, 0xFF],
    });
    assert_eq!(msgs.len(), 19, "18 个变体 + 非空 padding 的 BwProbeData");
    for m in &msgs {
        let mut buf = Vec::new();
        m.encode(&mut buf);
        let back = ControlMessage::decode(&buf).unwrap_or_else(|e| panic!("{m:?} 必须可往返: {e}"));
        assert_eq!(&back, m);
    }
}

/// 代表性消息逐字节断言，锁死线格式总表：Hello（29 字节，LE、
/// 字段顺序、auth_len=0）、Welcome（27 字节）、IdrRequest
/// （`[0x03, 0x01]`）、ProbePong（21 字节）。
#[test]
fn wire_layout_is_locked_to_spec() {
    // Hello：type version session_id LE w h fps bps auth_method auth_len
    let mut buf = Vec::new();
    ControlMessage::Hello(sample_hello()).encode(&mut buf);
    assert_eq!(
        buf,
        vec![
            0x01, 0x01, // type + version=1
            0x78, 0x56, 0x34, 0x12, 0xEF, 0xBE, 0xAD, 0xDE, // session_id LE
            0x80, 0x07, 0x00, 0x00, // 1920
            0x38, 0x04, 0x00, 0x00, // 1080
            0x3C, 0x00, 0x00, 0x00, // 60
            0x00, 0x12, 0x7A, 0x00, // 8_000_000
            0x00, // auth_method=None
            0x00, 0x00, // auth_len=0
        ],
        "Hello 线格式与总表不符"
    );
    assert_eq!(buf.len(), 29);

    // Welcome：type session_id granted(4×u32) auth_status host_flags
    let mut buf = Vec::new();
    ControlMessage::Welcome(sample_welcome()).encode(&mut buf);
    assert_eq!(
        buf,
        vec![
            0x02, 0x78, 0x56, 0x34, 0x12, 0xEF, 0xBE, 0xAD, 0xDE, 0x80, 0x07, 0x00, 0x00, 0x38,
            0x04, 0x00, 0x00, 0x3C, 0x00, 0x00, 0x00, 0x00, 0x12, 0x7A, 0x00,
            0x01, // auth_status=ChallengeRequired
            0x03, // host_flags=RESUME_ACCEPTED|CLOCK_EPOCH_RESET
        ],
        "Welcome 线格式与总表不符"
    );
    assert_eq!(buf.len(), 27);

    // IdrRequest：恰好 [type, reason]
    let mut buf = Vec::new();
    ControlMessage::IdrRequest {
        reason: IdrReason::WatchdogStall,
    }
    .encode(&mut buf);
    assert_eq!(buf, vec![0x03, 0x01]);

    // ProbePong：type + 4 + 8 + 8 = 21 字节
    let mut buf = Vec::new();
    ControlMessage::ProbePong {
        probe_id: 0x1122_3344,
        echoed_clock_us: 0x0123_4567_89AB_CDEF,
        responder_clock_us: u64::MAX,
    }
    .encode(&mut buf);
    assert_eq!(
        buf,
        vec![
            0x06, 0x44, 0x33, 0x22, 0x11, // probe_id LE
            0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01, // echoed LE
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // responder LE
        ],
        "ProbePong 线格式与总表不符"
    );
    assert_eq!(buf.len(), 21);

    // 全部 18 个变体的总长度逐一对照线格式总表（顺序同 all_samples）。
    let expects: Vec<(&str, usize)> = vec![
        ("Hello", 29),
        ("Welcome", 27),
        ("IdrRequest", 2),
        ("IdrAck", 9),
        ("ProbePing", 13),
        ("ProbePong", 21),
        ("SetBitrate", 6),
        ("BwProbeRequest", 9),
        ("BwProbeData(空 padding)", 9),
        ("InputAck", 17),
        ("ReconnectRequest", 10),
        ("Bye", 2),
        ("AuthChallenge", 21),
        ("AuthResponse", 33),
        ("ClipboardNotify(空文本)", 3),
        ("ToolChannel(空载荷)", 6),
        ("AudioFrame(空数据)", 17),
        ("OwnerAuthResponse(1B 签名)", 4),
    ];
    let samples = all_samples();
    assert_eq!(samples.len(), expects.len());
    for (m, (_, want)) in samples.into_iter().zip(&expects) {
        let mut buf = Vec::new();
        m.encode(&mut buf);
        assert_eq!(buf.len(), *want, "{m:?} 线长度与总表不符");
    }
}

/// 空缓冲与未知类型字节（0x00/0x13/0x99）一律 Protocol 拒收，
/// 错误文本含出错字节值。
#[test]
fn decode_rejects_empty_and_unknown_type() {
    let err = ControlMessage::decode(&[]).unwrap_err();
    assert!(matches!(err, Error::Protocol { .. }));
    assert!(err.to_string().contains("empty"), "{err}");

    for bad in [0x00u8, 0x13, 0x99] {
        let err = ControlMessage::decode(&[bad]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("0x{bad:02X}")),
            "错误文本应含出错字节值 0x{bad:02X}: {msg}"
        );
        assert!(matches!(err, Error::Protocol { .. }));
    }
}

/// 0x0D/0x0E（T19）、0x0F（T20）与 0x10/0x11/0x12 均已实装，0x01..=0x12 已无预留未实装号；
/// 未知类型号（0x13/0x99）照旧以 Protocol 拒收且错误文本含出错字节值。
#[test]
fn decode_rejects_reserved_types() {
    // 0x0F/0x10/0x11/0x12 已实装，仅给 1 字节类型号应报截断而非 unknown。
    for ty in [
        TYPE_CLIPBOARD_NOTIFY,
        TYPE_TOOL_CHANNEL,
        TYPE_AUDIO_FRAME,
        TYPE_OWNER_AUTH_RESPONSE,
    ] {
        let err = ControlMessage::decode(&[ty]).unwrap_err();
        assert!(matches!(err, Error::Protocol { .. }), "{err}");
        assert!(
            err.to_string().contains("truncated"),
            "0x{ty:02X} 实装后单字节应报截断: {err}"
        );
    }

    // 未知类型号 0x13/0x99 照旧拒收且错误文本含出错字节值。
    for unknown in [0x13u8, 0x99] {
        let err = ControlMessage::decode(&[unknown]).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, Error::Protocol { .. }), "{msg}");
        assert!(
            msg.contains(&format!("0x{unknown:02X}")),
            "错误文本应含出错字节值 0x{unknown:02X}: {msg}"
        );
    }
}

/// 对每个变体的合法编码，取每个严格前缀（0..len−1 字节）解码
/// 全部报错（消息最长 29 字节，穷举代价可忽略）。
#[test]
fn decode_rejects_truncation_at_every_offset() {
    for m in all_samples() {
        let mut buf = Vec::new();
        m.encode(&mut buf);
        for cut in 0..buf.len() {
            assert!(
                ControlMessage::decode(&buf[..cut]).is_err(),
                "{m:?} 截断到 {cut} 字节必须报错"
            );
        }
    }
}

/// 合法编码 + 1 字节尾巴报错（含 trailing 字样与 offset）。
/// BwProbeData 是设计例外：padding 无前缀、边界由数据报给出，
/// 追加字节语义上就是 padding 增长，必须无损接受。
#[test]
fn decode_rejects_trailing_bytes() {
    for m in all_samples() {
        let mut buf = Vec::new();
        m.encode(&mut buf);
        let expected_len = buf.len();
        buf.push(0xAA);
        if matches!(m, ControlMessage::BwProbeData { .. }) {
            let back = ControlMessage::decode(&buf)
                .unwrap_or_else(|e| panic!("BwProbeData 尾巴应并入 padding: {e}"));
            assert_eq!(
                back,
                ControlMessage::BwProbeData {
                    probe_id: 9,
                    chunk_idx: 3,
                    padding: vec![0xAA],
                }
            );
            continue;
        }
        let err = ControlMessage::decode(&buf).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("trailing"), "{m:?} 应报 trailing: {msg}");
        match &err {
            Error::Protocol { offset, .. } => {
                assert_eq!(*offset, expected_len, "offset 应指向期望消息末尾: {msg}")
            }
            _ => panic!("{m:?} 应报 Protocol: {err}"),
        }
    }
}

/// version=0/2/255 的 Hello 拒收且错误文本含收到的版本号与
/// PROTOCOL_VERSION；encode 出的 Hello 恒 version=1 可解。
#[test]
fn hello_version_mismatch_rejected_with_value() {
    for v in [0u8, 2, 255] {
        let mut wire = hello_wire();
        wire[1] = v;
        let err = ControlMessage::decode(&wire).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("version {v}")),
            "错误文本应含收到的版本号 {v}: {msg}"
        );
        assert!(
            msg.contains(&format!("PROTOCOL_VERSION {PROTOCOL_VERSION}")),
            "错误文本应含本地版本号: {msg}"
        );
    }
    // encode 原样写出合法构造的 version，decode 必可解回。
    let mut buf = Vec::new();
    ControlMessage::Hello(sample_hello()).encode(&mut buf);
    assert_eq!(buf[1], PROTOCOL_VERSION);
    assert_eq!(
        ControlMessage::decode(&buf).unwrap(),
        ControlMessage::Hello(sample_hello())
    );
}

/// auth_len 与实际字节数不符：声称 3 实给 0 → truncated；
/// 声称 0 多给 3 → trailing bytes。
#[test]
fn auth_len_must_equal_payload_len() {
    // auth_len=3（offset 27..29 LE）而载荷 0 字节
    let mut wire = hello_wire();
    wire[27] = 3;
    wire[28] = 0;
    let err = ControlMessage::decode(&wire).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("truncated"), "应报截断: {msg}");
    assert!(msg.contains("auth_payload"), "应指明字段: {msg}");
    assert!(matches!(err, Error::Protocol { .. }));

    // auth_len=0 而带 3 字节尾巴
    let mut wire = hello_wire();
    wire.extend_from_slice(&[1, 2, 3]);
    let err = ControlMessage::decode(&wire).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("trailing"), "应报尾巴: {msg}");
    assert!(matches!(err, Error::Protocol { .. }));
}

/// 枚举 / 布尔字段的严格值域：auth_method=3、auth_status=3、
/// IdrReason=3、BitrateReason=3、ByeReason=2、resume=2 逐个手工
/// 构包，全部拒收且文本含出错值。
#[test]
fn enum_fields_strict_value_domains() {
    // auth_method=3（Hello 的 offset 26；0/1/2 为合法枚举值）
    let mut wire = hello_wire();
    wire[26] = 3;
    let err = ControlMessage::decode(&wire).unwrap_err();
    assert!(err.to_string().contains("got 3"), "{err}");

    // auth_status=3（Welcome 的 offset 25）
    let mut wire = Vec::new();
    ControlMessage::Welcome(sample_welcome()).encode(&mut wire);
    assert_eq!(wire.len(), 27);
    wire[25] = 3;
    let err = ControlMessage::decode(&wire).unwrap_err();
    assert!(err.to_string().contains("got 3"), "{err}");

    // IdrReason=3
    let err = ControlMessage::decode(&[TYPE_IDR_REQUEST, 3]).unwrap_err();
    assert!(err.to_string().contains("got 3"), "{err}");

    // BitrateReason=3
    let mut wire = vec![TYPE_SET_BITRATE];
    wire.extend_from_slice(&0u32.to_le_bytes());
    wire.push(3);
    let err = ControlMessage::decode(&wire).unwrap_err();
    assert!(err.to_string().contains("got 3"), "{err}");

    // ByeReason=2（SessionSwitching 合法）、ByeReason=3（Preempted 合法）& ByeReason=4（越界拒收）
    assert_eq!(
        ControlMessage::decode(&[TYPE_BYE, 2]).unwrap(),
        ControlMessage::Bye {
            reason: ByeReason::SessionSwitching
        }
    );
    assert_eq!(
        ControlMessage::decode(&[TYPE_BYE, 3]).unwrap(),
        ControlMessage::Bye {
            reason: ByeReason::Preempted
        }
    );
    let mut bye_preempted_wire = Vec::new();
    ControlMessage::Bye {
        reason: ByeReason::Preempted,
    }
    .encode(&mut bye_preempted_wire);
    assert_eq!(bye_preempted_wire, vec![TYPE_BYE, 3]);
    assert_eq!(
        ControlMessage::decode(&bye_preempted_wire).unwrap(),
        ControlMessage::Bye {
            reason: ByeReason::Preempted
        }
    );
    let err = ControlMessage::decode(&[TYPE_BYE, 4]).unwrap_err();
    assert!(err.to_string().contains("got 4"), "{err}");

    // resume=2（严格 0/1）
    let mut wire = vec![TYPE_RECONNECT_REQUEST];
    wire.extend_from_slice(&7u64.to_le_bytes());
    wire.push(2);
    let err = ControlMessage::decode(&wire).unwrap_err();
    assert!(err.to_string().contains("must be 0 or 1"), "{err}");
}

/// host_flags：0x00..=0x1F（已定义位全集）可解且访问器正确；
/// 0x20/0x80/0xFF（未知高位 bit）拒收。
#[test]
fn host_flags_reject_unknown_bits() {
    for flags in 0x00u8..=HostFlags::KNOWN_MASK {
        let wire = welcome_wire_with_flags(flags);
        let decoded = ControlMessage::decode(&wire)
            .unwrap_or_else(|e| panic!("host_flags=0x{flags:02X} 应可解: {e}"));
        let ControlMessage::Welcome(w) = decoded else {
            panic!("应解出 Welcome")
        };
        assert_eq!(w.host_flags, HostFlags(flags));
        assert_eq!(
            w.host_flags.resume_accepted(),
            flags & HostFlags::RESUME_ACCEPTED != 0,
            "resume_accepted(0x{flags:02X})"
        );
        assert_eq!(
            w.host_flags.clock_epoch_reset(),
            flags & HostFlags::CLOCK_EPOCH_RESET != 0,
            "clock_epoch_reset(0x{flags:02X})"
        );
        assert_eq!(
            w.host_flags.supports_pixel_scroll(),
            flags & HostFlags::SUPPORTS_PIXEL_SCROLL != 0,
            "supports_pixel_scroll(0x{flags:02X})"
        );
        assert_eq!(
            w.host_flags.supports_controller_meta(),
            flags & HostFlags::SUPPORTS_CONTROLLER_META != 0,
            "supports_controller_meta(0x{flags:02X})"
        );
        assert_eq!(
            w.host_flags.busy_controlled(),
            flags & HostFlags::BUSY_CONTROLLED != 0,
            "busy_controlled(0x{flags:02X})"
        );
    }
    assert_eq!(HostFlags::KNOWN_BITS, HostFlags::KNOWN_MASK);
    for flags in [0x20u8, 0x80, 0xFF] {
        let wire = welcome_wire_with_flags(flags);
        let err = ControlMessage::decode(&wire).expect_err("未知 bit 应拒收");
        let msg = err.to_string();
        assert!(msg.contains("unknown bits"), "应报未知 bit: {msg}");
        assert!(msg.contains(&format!("0x{flags:02X}")), "应含出错值: {msg}");
    }
}

/// total_bytes = MAX_BW_PROBE_BYTES 恰好可解；+1 拒收且文本含上限值。
#[test]
fn bw_probe_request_caps_total_bytes() {
    // 恰好上限：roundtrip 可解
    let m = ControlMessage::BwProbeRequest {
        probe_id: 1,
        total_bytes: MAX_BW_PROBE_BYTES,
    };
    let mut buf = Vec::new();
    m.encode(&mut buf);
    assert_eq!(ControlMessage::decode(&buf).unwrap(), m);

    // +1 拒收
    let mut wire = vec![TYPE_BW_PROBE_REQUEST];
    wire.extend_from_slice(&1u32.to_le_bytes());
    wire.extend_from_slice(&(MAX_BW_PROBE_BYTES + 1).to_le_bytes());
    let err = ControlMessage::decode(&wire).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains(&format!("exceeds MAX_BW_PROBE_BYTES {MAX_BW_PROBE_BYTES}")),
        "应含上限值: {msg}"
    );
    assert!(matches!(err, Error::Protocol { .. }));
}

/// padding 为不透明字节：空、0x00/0xFF、与类型号同款的二进制垃圾
/// 均无损往返（剩余字节语义不被解释）。
#[test]
fn bw_probe_data_padding_is_opaque() {
    let paddings: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x00],
        vec![0xFF],
        vec![TYPE_HELLO, TYPE_BYE, TYPE_AUTH_CHALLENGE, 0x00, 0xFF],
        (0..=255u8).collect(),
    ];
    for padding in paddings {
        let m = ControlMessage::BwProbeData {
            probe_id: 5,
            chunk_idx: 2,
            padding: padding.clone(),
        };
        let mut buf = Vec::new();
        m.encode(&mut buf);
        assert_eq!(
            ControlMessage::decode(&buf).unwrap_or_else(|e| panic!("padding 必须可解: {e}")),
            m,
            "padding={padding:02X?} 应逐字节还原"
        );
    }
}

/// AuthChallenge：21 字节定长 `[0x0D][salt 16B][iters LE]`；roundtrip 相等。
#[test]
fn auth_challenge_roundtrip_and_wire_layout() {
    let salt = [
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE,
        0x0F,
    ];
    let iterations = 10_000u32; // 0x0000_2710 -> LE [0x10, 0x27, 0x00, 0x00]
    let msg = ControlMessage::AuthChallenge(AuthChallenge { salt, iterations });
    let mut buf = Vec::new();
    msg.encode(&mut buf);

    let mut expected = vec![TYPE_AUTH_CHALLENGE];
    expected.extend_from_slice(&salt);
    expected.extend_from_slice(&[0x10, 0x27, 0x00, 0x00]);
    assert_eq!(buf.len(), 21);
    assert_eq!(buf, expected, "AuthChallenge 线格式与规范不符");
    assert_eq!(ControlMessage::decode(&buf).unwrap(), msg);
}

/// AuthResponse：33 字节定长 `[0x0E][proof 32B]`；roundtrip 相等。
#[test]
fn auth_response_roundtrip_and_wire_layout() {
    let mut proof = [0u8; AUTH_PROOF_LEN];
    for (i, b) in proof.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(3);
    }
    let msg = ControlMessage::AuthResponse(AuthResponse { proof });
    let mut buf = Vec::new();
    msg.encode(&mut buf);

    let mut expected = vec![TYPE_AUTH_RESPONSE];
    expected.extend_from_slice(&proof);
    assert_eq!(buf.len(), 33);
    assert_eq!(buf, expected, "AuthResponse 线格式与规范不符");
    assert_eq!(ControlMessage::decode(&buf).unwrap(), msg);
}

/// AuthChallenge.iterations == 0 报 Error::Protocol（带 offset=17）。
#[test]
fn auth_challenge_rejects_zero_iterations() {
    let mut wire = vec![TYPE_AUTH_CHALLENGE];
    wire.extend_from_slice(&[0x55u8; AUTH_SALT_LEN]);
    wire.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(wire.len(), 21);

    let err = ControlMessage::decode(&wire).unwrap_err();
    match &err {
        Error::Protocol { offset, msg } => {
            assert_eq!(*offset, 1 + AUTH_SALT_LEN, "offset 应指向 iterations 字段");
            assert!(msg.contains('0'), "错误文本应含出错值 0: {msg}");
        }
        other => panic!("应报 Error::Protocol，实际: {other}"),
    }
}

/// AuthChallenge.iterations：恰 MAX_AUTH_ITERATIONS 可解；+1 拒收且错误文本含上限值。
#[test]
fn auth_challenge_iteration_bounds() {
    // 下界 1 与上界 MAX_AUTH_ITERATIONS 均可解
    for iters in [1u32, MAX_AUTH_ITERATIONS] {
        let msg = ControlMessage::AuthChallenge(AuthChallenge {
            salt: [0x22; AUTH_SALT_LEN],
            iterations: iters,
        });
        let mut buf = Vec::new();
        msg.encode(&mut buf);
        assert_eq!(
            ControlMessage::decode(&buf).unwrap(),
            msg,
            "iterations={iters} 应可解"
        );
    }

    // MAX_AUTH_ITERATIONS + 1 拒收且带 offset 与上限值
    let mut wire = vec![TYPE_AUTH_CHALLENGE];
    wire.extend_from_slice(&[0x22; AUTH_SALT_LEN]);
    wire.extend_from_slice(&(MAX_AUTH_ITERATIONS + 1).to_le_bytes());
    let err = ControlMessage::decode(&wire).unwrap_err();
    match &err {
        Error::Protocol { offset, msg } => {
            assert_eq!(*offset, 1 + AUTH_SALT_LEN, "offset 应指向 iterations 字段");
            assert!(
                msg.contains(&MAX_AUTH_ITERATIONS.to_string()),
                "错误文本应含上限值 {MAX_AUTH_ITERATIONS}: {msg}"
            );
        }
        other => panic!("应报 Error::Protocol，实际: {other}"),
    }
}

/// AuthChallenge（21B）与 AuthResponse（33B）合法编码的每个严格前缀拒收；
/// +1 尾字节拒收且带 trailing 与准确 offset。
#[test]
fn auth_messages_truncation_and_trailing() {
    let cases = [
        (
            ControlMessage::AuthChallenge(AuthChallenge {
                salt: [0xA5; AUTH_SALT_LEN],
                iterations: 64,
            }),
            21usize,
        ),
        (
            ControlMessage::AuthResponse(AuthResponse {
                proof: [0x5A; AUTH_PROOF_LEN],
            }),
            33usize,
        ),
    ];

    for (msg, expected_len) in cases {
        let mut wire = Vec::new();
        msg.encode(&mut wire);
        assert_eq!(wire.len(), expected_len);

        // 穷举每个严格前缀 0..expected_len
        for cut in 0..expected_len {
            let err = ControlMessage::decode(&wire[..cut]).unwrap_err();
            assert!(
                matches!(err, Error::Protocol { .. }),
                "{msg:?} 截断到 {cut} 字节应报 Protocol: {err}"
            );
        }

        // +1 尾字节拒收
        wire.push(0xEE);
        let err = ControlMessage::decode(&wire).unwrap_err();
        match &err {
            Error::Protocol { offset, msg: text } => {
                assert_eq!(*offset, expected_len, "trailing offset 应等于消息定长");
                assert!(text.contains("trailing"), "应含 trailing 字样: {text}");
            }
            other => panic!("{msg:?} 尾字节应报 Protocol，实际: {other}"),
        }
    }
}

/// ClipboardNotify：空文本（`[0x0F, 0x00, 0x00]`）、纯 ASCII、中文+emoji 多字节、
/// 含 NUL 字节——encode→decode 相等，且逐字节断言 `[0x0F][len u16 LE][text]` 布局
/// （NUL 透明传输、len 按字节计）。
#[test]
fn clipboard_roundtrip_and_wire_layout() {
    let cases = ["", "hello world", "你好，兔子🐇", "before\0middle\0after"];
    for text in cases {
        let msg = ControlMessage::clipboard_notify(text.to_owned()).unwrap();
        let mut wire = Vec::new();
        msg.encode(&mut wire);

        let bytes = text.as_bytes();
        let mut expected = vec![TYPE_CLIPBOARD_NOTIFY];
        expected.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
        expected.extend_from_slice(bytes);

        assert_eq!(wire, expected, "ClipboardNotify({text:?}) 线布局与规范不符");
        if text.is_empty() {
            assert_eq!(wire, vec![0x0F, 0x00, 0x00]);
        }
        let decoded = ControlMessage::decode(&wire)
            .unwrap_or_else(|e| panic!("ClipboardNotify({text:?}) 必须可解: {e}"));
        assert_eq!(decoded, msg);
    }
}

/// ClipboardNotify：合法编码的每个严格前缀报 Protocol；合法编码 + 1 尾字节报 Protocol；
/// 非法 UTF-8 载荷报 Protocol 且带准确偏移。
#[test]
fn clipboard_decode_rejects_truncation_and_trailing() {
    for text in ["", "abc", "你好🐇", "a\0b"] {
        let msg = ControlMessage::clipboard_notify(text.to_owned()).unwrap();
        let mut wire = Vec::new();
        msg.encode(&mut wire);
        let expected_len = wire.len();

        // 穷举每个严格前缀 0..expected_len
        for cut in 0..expected_len {
            let err = ControlMessage::decode(&wire[..cut]).unwrap_err();
            assert!(
                matches!(err, Error::Protocol { .. }),
                "ClipboardNotify({text:?}) 截断到 {cut} 字节应报 Protocol: {err}"
            );
        }

        // +1 尾字节拒收
        wire.push(0xCC);
        let err = ControlMessage::decode(&wire).unwrap_err();
        match &err {
            Error::Protocol {
                offset,
                msg: detail,
            } => {
                assert_eq!(*offset, expected_len, "trailing offset 应等于消息长度");
                assert!(detail.contains("trailing"), "应含 trailing 字样: {detail}");
            }
            other => panic!("ClipboardNotify({text:?}) 尾字节应报 Protocol，实际: {other}"),
        }
    }

    // 非法 UTF-8 载荷：前 2 字节 ASCII 合法，第 3 字节 0xFF 非法 → offset = 3 + 2 = 5
    let invalid_utf8 = vec![TYPE_CLIPBOARD_NOTIFY, 0x04, 0x00, b'o', b'k', 0xFF, b'!'];
    let err = ControlMessage::decode(&invalid_utf8).unwrap_err();
    match &err {
        Error::Protocol { offset, msg } => {
            assert_eq!(*offset, 5, "offset 应指向首个非法 UTF-8 字节: {msg}");
            assert!(msg.contains("UTF-8"), "应注明 UTF-8 错误: {msg}");
        }
        other => panic!("非法 UTF-8 应报 Protocol，实际: {other}"),
    }
}

/// 0x0F 从预留名单移出、可解出 `ClipboardNotify`；0x0D/0x0E 已由 T19 实装可解；
/// 未知号 0x10/0x99 照旧拒收且错误文本含出错字节值。
#[test]
fn clipboard_type_decodes_and_unknowns_still_rejected() {
    // 0x0F 可解出 ClipboardNotify
    let wire = vec![TYPE_CLIPBOARD_NOTIFY, 0x02, 0x00, b'h', b'i'];
    assert_eq!(
        ControlMessage::decode(&wire).unwrap(),
        ControlMessage::ClipboardNotify {
            text: "hi".to_owned(),
        }
    );

    // 0x0D/0x0E 已由 T19 实装，按当下实装集合验证可正常解码
    let mut ch_wire = vec![TYPE_AUTH_CHALLENGE];
    ch_wire.extend_from_slice(&[0x11; AUTH_SALT_LEN]);
    ch_wire.extend_from_slice(&1u32.to_le_bytes());
    assert!(matches!(
        ControlMessage::decode(&ch_wire).unwrap(),
        ControlMessage::AuthChallenge(_)
    ));

    let mut resp_wire = vec![TYPE_AUTH_RESPONSE];
    resp_wire.extend_from_slice(&[0x22; AUTH_PROOF_LEN]);
    assert!(matches!(
        ControlMessage::decode(&resp_wire).unwrap(),
        ControlMessage::AuthResponse(_)
    ));

    // 未知类型号 0x13/0x99 照旧拒收且含出错字节值
    for unknown in [0x13u8, 0x99] {
        let err = ControlMessage::decode(&[unknown]).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, Error::Protocol { offset: 0, .. }), "{msg}");
        assert!(
            msg.contains(&format!("0x{unknown:02X}")),
            "错误文本应含出错字节值 0x{unknown:02X}: {msg}"
        );
    }
}

/// 65535 字节恰好可构造且 encode 不 panic、可往返；65536 → Err(InvalidConfig)。
#[test]
fn clipboard_constructor_enforces_cap() {
    let max_text = "a".repeat(MAX_CLIPBOARD_TEXT_BYTES);
    assert_eq!(max_text.len(), 65535);
    let msg = ControlMessage::clipboard_notify(max_text.clone())
        .expect("恰好 MAX_CLIPBOARD_TEXT_BYTES 字节必须可构造");
    let mut wire = Vec::new();
    msg.encode(&mut wire);
    assert_eq!(wire.len(), 3 + MAX_CLIPBOARD_TEXT_BYTES);
    assert_eq!(ControlMessage::decode(&wire).unwrap(), msg);

    let over_text = "a".repeat(MAX_CLIPBOARD_TEXT_BYTES + 1);
    assert_eq!(over_text.len(), 65536);
    let err = ControlMessage::clipboard_notify(over_text).unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig(_)),
        "65536 字节必须返回 Error::InvalidConfig，实际: {err}"
    );
}

/// ToolChannel：全 5 个合法通道（含空载荷、二进制载荷、恰好 MAX_TOOL_PAYLOAD_BYTES）
/// 往返相等，且逐字节断言 `[0x10][channel: u8][len: u32 LE][payload]` 线布局。
#[test]
fn tool_channel_roundtrip_and_wire_layout() {
    for channel in [
        TOOL_CHANNEL_FILE,
        TOOL_CHANNEL_TERMINAL,
        TOOL_CHANNEL_PORTMAP,
        TOOL_CHANNEL_AUDIO_CTRL,
        TOOL_CHANNEL_DISPLAY_CTRL,
    ] {
        let payload = vec![0x00, channel, 0xAA, 0xFF, 0x42];
        let msg = ControlMessage::tool_channel(channel, payload.clone()).unwrap();
        let mut wire = Vec::new();
        msg.encode(&mut wire);

        let mut expected = vec![TYPE_TOOL_CHANNEL, channel];
        expected.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        expected.extend_from_slice(&payload);
        assert_eq!(wire, expected, "ToolChannel(ch={channel}) 线布局不符");
        assert_eq!(ControlMessage::decode(&wire).unwrap(), msg);
    }

    // 恰好 MAX_TOOL_PAYLOAD_BYTES 合法往返
    let max_msg =
        ControlMessage::tool_channel(TOOL_CHANNEL_FILE, vec![0x5Au8; MAX_TOOL_PAYLOAD_BYTES])
            .expect("MAX_TOOL_PAYLOAD_BYTES 必须合法");
    let mut wire = Vec::new();
    max_msg.encode(&mut wire);
    assert_eq!(wire.len(), 6 + MAX_TOOL_PAYLOAD_BYTES);
    assert_eq!(ControlMessage::decode(&wire).unwrap(), max_msg);
}

/// ToolChannel：非法通道（0 / 6 / 255）、超长载荷（MAX+1）、任意偏移截断与尾字节
/// 一律报 `Error::Protocol`（构造器报 `Error::InvalidConfig`）。
#[test]
fn tool_channel_rejects_invalid_channel_oversized_truncated_trailing() {
    // 非法 channel
    for bad_ch in [0u8, 6, 255] {
        assert!(matches!(
            ControlMessage::tool_channel(bad_ch, vec![1, 2]),
            Err(Error::InvalidConfig(_))
        ));
        let mut wire = vec![TYPE_TOOL_CHANNEL, bad_ch];
        wire.extend_from_slice(&0u32.to_le_bytes());
        let err = ControlMessage::decode(&wire).unwrap_err();
        assert!(
            matches!(err, Error::Protocol { offset: 1, .. }),
            "channel={bad_ch} 应报 Protocol(offset=1)，实际: {err}"
        );
    }

    // 超长载荷（MAX_TOOL_PAYLOAD_BYTES + 1）
    assert!(matches!(
        ControlMessage::tool_channel(TOOL_CHANNEL_FILE, vec![0u8; MAX_TOOL_PAYLOAD_BYTES + 1]),
        Err(Error::InvalidConfig(_))
    ));
    let mut over_wire = vec![TYPE_TOOL_CHANNEL, TOOL_CHANNEL_FILE];
    over_wire.extend_from_slice(&((MAX_TOOL_PAYLOAD_BYTES + 1) as u32).to_le_bytes());
    let err = ControlMessage::decode(&over_wire).unwrap_err();
    assert!(
        matches!(err, Error::Protocol { offset: 2, .. }),
        "超长 ToolChannel 应报 Protocol(offset=2)，实际: {err}"
    );

    // 截断与尾字节
    let msg = ControlMessage::tool_channel(TOOL_CHANNEL_TERMINAL, b"ls -la".to_vec()).unwrap();
    let mut wire = Vec::new();
    msg.encode(&mut wire);
    let expected_len = wire.len();
    for cut in 0..expected_len {
        let err = ControlMessage::decode(&wire[..cut]).unwrap_err();
        assert!(
            matches!(err, Error::Protocol { .. }),
            "ToolChannel 截断到 {cut} 字节应报 Protocol: {err}"
        );
    }
    wire.push(0xEE);
    let err = ControlMessage::decode(&wire).unwrap_err();
    match &err {
        Error::Protocol { offset, msg } => {
            assert_eq!(*offset, expected_len);
            assert!(msg.contains("trailing"), "{msg}");
        }
        other => panic!("尾字节应报 Protocol，实际: {other}"),
    }
}

/// AudioFrame：PCM16 / IMA-ADPCM、单声道 / 立体声、空数据与恰好 MAX_AUDIO_FRAME_BYTES
/// 往返相等，且逐字节断言 17 字节头 + data 线布局。
#[test]
fn audio_frame_roundtrip_and_wire_layout() {
    let packet = AudioFramePacket {
        seq: 0x0102_0304,
        timestamp_us: 0x1122_3344,
        sample_rate: 48_000,
        channels: 2,
        codec: AUDIO_CODEC_IMA_ADPCM,
        data: vec![0x10, 0x20, 0x30, 0x40],
    };
    let msg = ControlMessage::audio_frame(packet.clone()).unwrap();
    let mut wire = Vec::new();
    msg.encode(&mut wire);

    let mut expected = vec![TYPE_AUDIO_FRAME];
    expected.extend_from_slice(&packet.seq.to_le_bytes());
    expected.extend_from_slice(&packet.timestamp_us.to_le_bytes());
    expected.extend_from_slice(&packet.sample_rate.to_le_bytes());
    expected.push(packet.channels);
    expected.push(packet.codec);
    expected.extend_from_slice(&(packet.data.len() as u16).to_le_bytes());
    expected.extend_from_slice(&packet.data);
    assert_eq!(wire.len(), 17 + 4);
    assert_eq!(wire, expected, "AudioFrame 线布局不符");
    assert_eq!(ControlMessage::decode(&wire).unwrap(), msg);

    // 单声道 + PCM16 + 恰好 MAX_AUDIO_FRAME_BYTES
    let max_pkt = AudioFramePacket {
        seq: 9,
        timestamp_us: 0,
        sample_rate: 16_000,
        channels: 1,
        codec: AUDIO_CODEC_PCM16,
        data: vec![0x7Fu8; MAX_AUDIO_FRAME_BYTES],
    };
    let max_msg = ControlMessage::audio_frame(max_pkt).unwrap();
    let mut max_wire = Vec::new();
    max_msg.encode(&mut max_wire);
    assert_eq!(max_wire.len(), 17 + MAX_AUDIO_FRAME_BYTES);
    assert_eq!(ControlMessage::decode(&max_wire).unwrap(), max_msg);
}

/// AudioFrame：sample_rate 越界（0 / 4000 / 7999 / 192001 / u32::MAX）、channels=0/3、
/// codec=2/255、len > MAX_AUDIO_FRAME_BYTES、PCM16 帧长未对齐、任意偏移截断与尾字节
/// 一律报 `Error::Protocol`（构造器报 `Error::InvalidConfig`）。
#[test]
fn audio_frame_rejects_invalid_fields_oversized_truncated_trailing() {
    let valid_wire = || {
        let mut w = Vec::new();
        ControlMessage::AudioFrame {
            seq: 1,
            timestamp_us: 1000,
            sample_rate: 48_000,
            channels: 2,
            codec: AUDIO_CODEC_PCM16,
            data: vec![1, 2, 3, 4],
        }
        .encode(&mut w);
        w
    };

    // sample_rate out of MIN_AUDIO_SAMPLE_RATE..=MAX_AUDIO_SAMPLE_RATE (offset 9..13)
    for bad_rate in [
        0u32,
        4_000,
        MIN_AUDIO_SAMPLE_RATE - 1,
        MAX_AUDIO_SAMPLE_RATE + 1,
        u32::MAX,
    ] {
        let mut w = valid_wire();
        w[9..13].copy_from_slice(&bad_rate.to_le_bytes());
        let err = ControlMessage::decode(&w).unwrap_err();
        assert!(
            matches!(err, Error::Protocol { offset: 9, .. }),
            "sample_rate={bad_rate} should fail with Protocol at offset 9, got {err}"
        );
        assert!(
            matches!(
                ControlMessage::audio_frame(AudioFramePacket {
                    seq: 1,
                    timestamp_us: 0,
                    sample_rate: bad_rate,
                    channels: 2,
                    codec: AUDIO_CODEC_PCM16,
                    data: vec![],
                }),
                Err(Error::InvalidConfig(_))
            ),
            "sample_rate={bad_rate} should fail in audio_frame()"
        );
    }

    // Boundary valid sample rates (8_000 and 192_000) succeed.
    for ok_rate in [MIN_AUDIO_SAMPLE_RATE, MAX_AUDIO_SAMPLE_RATE] {
        let msg = ControlMessage::audio_frame(AudioFramePacket {
            seq: 1,
            timestamp_us: 0,
            sample_rate: ok_rate,
            channels: 2,
            codec: AUDIO_CODEC_PCM16,
            data: vec![0u8; 4],
        })
        .expect("boundary sample_rate must be accepted");
        let mut wire = Vec::new();
        msg.encode(&mut wire);
        assert_eq!(ControlMessage::decode(&wire).unwrap(), msg);
    }

    // PCM16 unaligned payload lengths rejected on both encode constructor and wire decode.
    for (ch, bad_len) in [(1u8, 1usize), (1, 3), (2, 1), (2, 2), (2, 3), (2, 6)] {
        assert!(
            matches!(
                ControlMessage::audio_frame(AudioFramePacket {
                    seq: 1,
                    timestamp_us: 0,
                    sample_rate: 48_000,
                    channels: ch,
                    codec: AUDIO_CODEC_PCM16,
                    data: vec![0u8; bad_len],
                }),
                Err(Error::InvalidConfig(_))
            ),
            "PCM16 ch={ch} len={bad_len} must be rejected in constructor"
        );
        let mut w = Vec::new();
        ControlMessage::AudioFrame {
            seq: 1,
            timestamp_us: 0,
            sample_rate: 48_000,
            channels: ch,
            codec: AUDIO_CODEC_PCM16,
            data: vec![0u8; bad_len],
        }
        .encode(&mut w);
        let err = ControlMessage::decode(&w).unwrap_err();
        assert!(
            matches!(err, Error::Protocol { offset: 15, .. }),
            "PCM16 ch={ch} len={bad_len} must be rejected at len offset 15, got {err}"
        );
    }

    // IMA-ADPCM does not require PCM16 2*ch alignment (odd/arbitrary lengths allowed).
    let adpcm_msg = ControlMessage::audio_frame(AudioFramePacket {
        seq: 2,
        timestamp_us: 0,
        sample_rate: 48_000,
        channels: 2,
        codec: AUDIO_CODEC_IMA_ADPCM,
        data: vec![0u8; 9],
    })
    .expect("IMA-ADPCM with odd byte length must succeed");
    let mut adpcm_wire = Vec::new();
    adpcm_msg.encode(&mut adpcm_wire);
    assert_eq!(ControlMessage::decode(&adpcm_wire).unwrap(), adpcm_msg);

    // channels == 0 / 3 (offset 13)
    for bad_ch in [0u8, 3, 255] {
        let mut w = valid_wire();
        w[13] = bad_ch;
        let err = ControlMessage::decode(&w).unwrap_err();
        assert!(matches!(err, Error::Protocol { offset: 13, .. }), "{err}");
        assert!(matches!(
            ControlMessage::audio_frame(AudioFramePacket {
                seq: 1,
                timestamp_us: 0,
                sample_rate: 48_000,
                channels: bad_ch,
                codec: AUDIO_CODEC_PCM16,
                data: vec![],
            }),
            Err(Error::InvalidConfig(_))
        ));
    }

    // codec > AUDIO_CODEC_IMA_ADPCM (offset 14)
    for bad_codec in [2u8, 255] {
        let mut w = valid_wire();
        w[14] = bad_codec;
        let err = ControlMessage::decode(&w).unwrap_err();
        assert!(matches!(err, Error::Protocol { offset: 14, .. }), "{err}");
        assert!(matches!(
            ControlMessage::audio_frame(AudioFramePacket {
                seq: 1,
                timestamp_us: 0,
                sample_rate: 48_000,
                channels: 2,
                codec: bad_codec,
                data: vec![],
            }),
            Err(Error::InvalidConfig(_))
        ));
    }

    // len > MAX_AUDIO_FRAME_BYTES (offset 15..17)
    let mut w = valid_wire();
    let over_len = (MAX_AUDIO_FRAME_BYTES + 1) as u16;
    w[15..17].copy_from_slice(&over_len.to_le_bytes());
    let err = ControlMessage::decode(&w).unwrap_err();
    assert!(matches!(err, Error::Protocol { offset: 15, .. }), "{err}");
    assert!(matches!(
        ControlMessage::audio_frame(AudioFramePacket {
            seq: 1,
            timestamp_us: 0,
            sample_rate: 48_000,
            channels: 2,
            codec: AUDIO_CODEC_PCM16,
            data: vec![0u8; MAX_AUDIO_FRAME_BYTES + 1],
        }),
        Err(Error::InvalidConfig(_))
    ));

    // 截断与尾字节
    let mut wire = valid_wire();
    let expected_len = wire.len();
    for cut in 0..expected_len {
        let err = ControlMessage::decode(&wire[..cut]).unwrap_err();
        assert!(
            matches!(err, Error::Protocol { .. }),
            "AudioFrame 截断到 {cut} 字节应报 Protocol: {err}"
        );
    }
    wire.push(0xBB);
    let err = ControlMessage::decode(&wire).unwrap_err();
    match &err {
        Error::Protocol { offset, msg } => {
            assert_eq!(*offset, expected_len);
            assert!(msg.contains("trailing"), "{msg}");
        }
        other => panic!("尾字节应报 Protocol，实际: {other}"),
    }
}

/// AuthMethod::OwnerTicket 往返编解码、from_u8 校验与 Hello.auth_payload 上限校验（<= 4096）。
#[test]
fn owner_ticket_hello_roundtrip_and_payload_bounds() {
    assert_eq!(AuthMethod::from_u8(0), Some(AuthMethod::None));
    assert_eq!(AuthMethod::from_u8(1), Some(AuthMethod::Password));
    assert_eq!(AuthMethod::from_u8(2), Some(AuthMethod::OwnerTicket));
    assert_eq!(AuthMethod::from_u8(3), None);
    assert_eq!(AuthMethod::from_u8(255), None);

    for payload_len in [0usize, 1, 64, MAX_OWNER_TICKET_PAYLOAD_LEN] {
        let mut h = sample_hello();
        h.auth_method = AuthMethod::OwnerTicket;
        h.auth_payload = vec![0x5C; payload_len];
        let msg = ControlMessage::Hello(h);
        let mut wire = Vec::new();
        msg.encode(&mut wire);
        assert_eq!(wire.len(), 29 + payload_len);
        assert_eq!(wire[26], 2);
        assert_eq!(ControlMessage::decode(&wire).unwrap(), msg);
    }

    // 超过 MAX_OWNER_TICKET_PAYLOAD_LEN (4096) 的 auth_len 必须拒收
    let mut wire = hello_wire();
    wire[26] = AuthMethod::OwnerTicket as u8;
    let over_len = (MAX_OWNER_TICKET_PAYLOAD_LEN + 1) as u16;
    wire[27..29].copy_from_slice(&over_len.to_le_bytes());
    wire.extend(std::iter::repeat_n(
        0x5Cu8,
        MAX_OWNER_TICKET_PAYLOAD_LEN + 1,
    ));
    let err = ControlMessage::decode(&wire).unwrap_err();
    assert!(
        matches!(err, Error::Protocol { offset: 27, .. }),
        "超长 auth_payload 应报 Protocol(offset=27)，实际: {err}"
    );
}

/// OwnerAuthResponse（0x12）：[0x12][len: u16 LE (1..=128)][signature] 往返与错包校验。
#[test]
fn owner_auth_response_roundtrip_and_validation() {
    for sig_len in [1usize, 64, MAX_OWNER_SIGNATURE_LEN] {
        let sig: Vec<u8> = (0..sig_len).map(|i| (i as u8).wrapping_mul(3)).collect();
        let msg = ControlMessage::OwnerAuthResponse {
            signature: sig.clone(),
        };
        let mut wire = Vec::new();
        msg.encode(&mut wire);

        let mut expected = vec![TYPE_OWNER_AUTH_RESPONSE];
        expected.extend_from_slice(&(sig_len as u16).to_le_bytes());
        expected.extend_from_slice(&sig);
        assert_eq!(wire, expected);
        assert_eq!(ControlMessage::decode(&wire).unwrap(), msg);

        // 严格前缀截断拒收
        for cut in 0..wire.len() {
            assert!(
                matches!(
                    ControlMessage::decode(&wire[..cut]),
                    Err(Error::Protocol { .. })
                ),
                "OwnerAuthResponse(len={sig_len}) 截断到 {cut} 字节应报 Protocol"
            );
        }
        // +1 尾字节拒收
        let expected_len = wire.len();
        wire.push(0x99);
        let err = ControlMessage::decode(&wire).unwrap_err();
        assert!(
            matches!(err, Error::Protocol { offset, ref msg } if offset == expected_len && msg.contains("trailing")),
            "尾字节应报 Protocol(offset={expected_len})，实际: {err}"
        );
    }

    // 长度 0 或 > 128 必须拒收
    for bad_len in [0u16, (MAX_OWNER_SIGNATURE_LEN + 1) as u16, u16::MAX] {
        let mut wire = vec![TYPE_OWNER_AUTH_RESPONSE];
        wire.extend_from_slice(&bad_len.to_le_bytes());
        wire.extend(vec![0xAAu8; usize::from(bad_len)]);
        let err = ControlMessage::decode(&wire).unwrap_err();
        assert!(
            matches!(err, Error::Protocol { offset: 1, .. }),
            "len={bad_len} 应报 Protocol(offset=1)，实际: {err}"
        );
    }
}

/// ControllerMeta（0x16）：roundtrip、线格式字节布局、空字段/UTF-8/边界上限及超长/截断/非法 mode 拒绝。
#[test]
fn controller_meta_roundtrip_and_rejection() {
    let cases = [
        ControllerMeta {
            device_id: "123456789".to_string(),
            device_name: "办公 MacBook Pro".to_string(),
            os: "macos".to_string(),
            mode: CONTROLLER_MODE_REMOTE_CONTROL,
        },
        ControllerMeta {
            device_id: "".to_string(),
            device_name: "".to_string(),
            os: "".to_string(),
            mode: CONTROLLER_MODE_WATCH_ONLY,
        },
        ControllerMeta {
            device_id: "d".repeat(MAX_CONTROLLER_META_FIELD_BYTES),
            device_name: "n".repeat(MAX_CONTROLLER_META_FIELD_BYTES),
            os: "o".repeat(MAX_CONTROLLER_META_FIELD_BYTES),
            mode: CONTROLLER_MODE_TOOLS,
        },
    ];

    for meta in cases {
        let msg = ControlMessage::controller_meta(meta.clone()).expect("valid meta");
        let mut wire = Vec::new();
        msg.encode(&mut wire);

        let mut expected = vec![TYPE_CONTROLLER_META];
        for s in [&meta.device_id, &meta.device_name, &meta.os] {
            expected.extend_from_slice(&(s.len() as u16).to_le_bytes());
            expected.extend_from_slice(s.as_bytes());
        }
        expected.push(meta.mode);
        assert_eq!(wire, expected);
        assert_eq!(ControlMessage::decode(&wire).unwrap(), msg);

        // 严格前缀截断拒收
        for cut in 0..wire.len() {
            assert!(
                matches!(
                    ControlMessage::decode(&wire[..cut]),
                    Err(Error::Protocol { .. })
                ),
                "ControllerMeta 截断到 {cut} 字节应报 Protocol"
            );
        }

        // 尾字节拒收
        let expected_len = wire.len();
        wire.push(0x00);
        let err = ControlMessage::decode(&wire).unwrap_err();
        assert!(
            matches!(err, Error::Protocol { offset, ref msg } if offset == expected_len && msg.contains("trailing")),
            "尾字节应报 Protocol(offset={expected_len})，实际: {err}"
        );
    }

    // 构造器拒收超长字段与非法 mode
    let over_id = ControllerMeta {
        device_id: "a".repeat(MAX_CONTROLLER_META_FIELD_BYTES + 1),
        device_name: "mac".to_string(),
        os: "macos".to_string(),
        mode: CONTROLLER_MODE_REMOTE_CONTROL,
    };
    assert!(matches!(
        ControlMessage::controller_meta(over_id),
        Err(Error::InvalidConfig(_))
    ));
    let bad_mode_meta = ControllerMeta {
        device_id: "123".to_string(),
        device_name: "mac".to_string(),
        os: "macos".to_string(),
        mode: 3,
    };
    assert!(matches!(
        ControlMessage::controller_meta(bad_mode_meta),
        Err(Error::InvalidConfig(_))
    ));

    // 线格式拒收超长字段（device_id / device_name / os）
    for field_idx in 0..3 {
        let mut wire = vec![TYPE_CONTROLLER_META];
        for idx in 0..3 {
            if idx == field_idx {
                let over = (MAX_CONTROLLER_META_FIELD_BYTES + 1) as u16;
                wire.extend_from_slice(&over.to_le_bytes());
                wire.extend(vec![b'x'; usize::from(over)]);
            } else {
                wire.extend_from_slice(&1u16.to_le_bytes());
                wire.push(b'a');
            }
        }
        wire.push(CONTROLLER_MODE_REMOTE_CONTROL);
        assert!(
            matches!(ControlMessage::decode(&wire), Err(Error::Protocol { .. })),
            "超长字段 {field_idx} 应报 Protocol"
        );
    }

    // 线格式拒收非法 UTF-8
    let mut bad_utf8 = vec![TYPE_CONTROLLER_META];
    bad_utf8.extend_from_slice(&2u16.to_le_bytes());
    bad_utf8.extend_from_slice(&[0xFF, 0xFE]);
    bad_utf8.extend_from_slice(&0u16.to_le_bytes());
    bad_utf8.extend_from_slice(&0u16.to_le_bytes());
    bad_utf8.push(0);
    assert!(matches!(
        ControlMessage::decode(&bad_utf8),
        Err(Error::Protocol { .. })
    ));

    // 线格式拒收非法 mode >= 3
    let mut bad_mode_wire = vec![TYPE_CONTROLLER_META];
    bad_mode_wire.extend_from_slice(&0u16.to_le_bytes());
    bad_mode_wire.extend_from_slice(&0u16.to_le_bytes());
    bad_mode_wire.extend_from_slice(&0u16.to_le_bytes());
    bad_mode_wire.push(3);
    assert!(matches!(
        ControlMessage::decode(&bad_mode_wire),
        Err(Error::Protocol { .. })
    ));
}
