use rc_tools::{
    is_window_drop_frame, validate_drop_filename, FileWireMsg, WindowDropDirection,
    WindowDropFinishState, WindowDropWireMsg, DEFAULT_WINDOW_DROP_CREDIT_BYTES,
    DEFAULT_WINDOW_DROP_CREDIT_CHUNKS, MAX_WINDOW_DROP_CREDIT_BYTES, MAX_WINDOW_DROP_ERROR_BYTES,
    MAX_WINDOW_DROP_FILENAME_BYTES, MAX_WINDOW_DROP_FILE_BYTES, WINDOW_DROP_CHUNK_SIZE,
    WINDOW_DROP_KIND_ACK, WINDOW_DROP_KIND_CHUNK, WINDOW_DROP_KIND_FINISH, WINDOW_DROP_KIND_START,
};

#[test]
fn constants_match_flow_control_spec() {
    assert_eq!(WINDOW_DROP_KIND_START, 0x10);
    assert_eq!(WINDOW_DROP_KIND_CHUNK, 0x11);
    assert_eq!(WINDOW_DROP_KIND_ACK, 0x12);
    assert_eq!(WINDOW_DROP_KIND_FINISH, 0x13);
    assert_eq!(MAX_WINDOW_DROP_FILE_BYTES, 512 * 1024 * 1024);
    assert_eq!(WINDOW_DROP_CHUNK_SIZE, 64 * 1024);
    assert_eq!(DEFAULT_WINDOW_DROP_CREDIT_CHUNKS, 8);
    assert_eq!(DEFAULT_WINDOW_DROP_CREDIT_BYTES, 512 * 1024);
}

#[test]
fn roundtrip_all_four_window_drop_message_kinds() {
    let msgs = vec![
        WindowDropWireMsg::DropStart {
            blob_id: 1,
            direction: WindowDropDirection::DragIn,
            window_id: 901,
            x: 320,
            y: 240,
            filename: "报告 2026.pdf".to_string(),
            total_bytes: MAX_WINDOW_DROP_FILE_BYTES,
        },
        WindowDropWireMsg::DropStart {
            blob_id: 2,
            direction: WindowDropDirection::DragOut,
            window_id: 902,
            x: -10,
            y: 12,
            filename: "archive.tar.gz".to_string(),
            total_bytes: 0,
        },
        WindowDropWireMsg::DropChunk {
            blob_id: 1,
            offset: 64 * 1024,
            data: vec![0xAB; WINDOW_DROP_CHUNK_SIZE],
        },
        WindowDropWireMsg::DropAck {
            blob_id: 1,
            next_offset: 128 * 1024,
            window_bytes: DEFAULT_WINDOW_DROP_CREDIT_BYTES,
        },
        WindowDropWireMsg::DropFinishOrCancel {
            blob_id: 1,
            state: WindowDropFinishState::Completed,
            error: None,
        },
        WindowDropWireMsg::DropFinishOrCancel {
            blob_id: 2,
            state: WindowDropFinishState::Cancelled,
            error: Some("user cancelled Finder drop".to_string()),
        },
        WindowDropWireMsg::DropFinishOrCancel {
            blob_id: 3,
            state: WindowDropFinishState::Failed,
            error: Some("disk full".to_string()),
        },
    ];

    for msg in msgs {
        let encoded = msg.encode().expect("encode valid window drop frame");
        assert!(is_window_drop_frame(&encoded));
        assert_eq!(encoded[0], msg.kind());
        // W2 FileWireMsg 必须拒收 0x10..=0x13 帧
        assert!(
            FileWireMsg::decode(&encoded).is_err(),
            "FileWireMsg must reject window drop kind 0x{:02X}",
            encoded[0]
        );
        let decoded = WindowDropWireMsg::decode(&encoded).expect("decode valid window drop frame");
        assert_eq!(decoded, msg);
        assert_eq!(decoded.blob_id(), msg.blob_id());
    }
}

#[test]
fn first_byte_demux_separates_w2_file_transfer_from_window_drop() {
    assert!(!is_window_drop_frame(&[]));

    let w2_frames = vec![
        FileWireMsg::ListDir { path: None }.encode().unwrap(),
        FileWireMsg::UploadChunk {
            id: 7,
            offset: 0,
            data: vec![1, 2, 3],
        }
        .encode()
        .unwrap(),
        FileWireMsg::DownloadChunk {
            id: 8,
            offset: 16,
            data: vec![4, 5, 6],
        }
        .encode()
        .unwrap(),
    ];

    for frame in w2_frames {
        assert!(!is_window_drop_frame(&frame));
        assert!(WindowDropWireMsg::decode(&frame).is_err());
        assert!(FileWireMsg::decode(&frame).is_ok());
    }

    // 边界首字节探测：0x0F 与 0x14 都不属于 window_drop
    assert!(!is_window_drop_frame(&[0x0F]));
    assert!(!is_window_drop_frame(&[0x14]));
    for kind in 0x10..=0x13u8 {
        assert!(is_window_drop_frame(&[kind]));
    }
}

#[test]
fn drop_start_rejects_path_traversal_and_oversized_files() {
    let bad_names = [
        "",
        "   ",
        ".",
        "..",
        "../secret.txt",
        "a/b.txt",
        "a\\b.txt",
        "/etc/passwd",
        "foo\0bar.txt",
        "bad\nname.txt",
        "C:evil.txt",
    ];
    for name in bad_names {
        assert!(
            validate_drop_filename(name).is_err(),
            "must reject dangerous filename: {name:?}"
        );
        let msg = WindowDropWireMsg::DropStart {
            blob_id: 9,
            direction: WindowDropDirection::DragIn,
            window_id: 1,
            x: 0,
            y: 0,
            filename: name.to_string(),
            total_bytes: 100,
        };
        assert!(msg.encode().is_err());
    }

    // 超长文件名（> 512 字节）
    let long_name = "a".repeat(MAX_WINDOW_DROP_FILENAME_BYTES + 1);
    assert!(validate_drop_filename(&long_name).is_err());

    // 解码端收到伪造的路径穿越 JSON 也必须拒收
    let evil_json = br#"{"blob_id":1,"direction":"drag_in","window_id":2,"x":0,"y":0,"filename":"../pwn","total_bytes":10}"#;
    let mut forged = Vec::with_capacity(5 + evil_json.len());
    forged.push(WINDOW_DROP_KIND_START);
    forged.extend_from_slice(&(evil_json.len() as u32).to_le_bytes());
    forged.extend_from_slice(evil_json);
    assert!(WindowDropWireMsg::decode(&forged).is_err());

    // 文件超过 512 MiB 必须被编解码两端拒收
    let oversized = WindowDropWireMsg::DropStart {
        blob_id: 10,
        direction: WindowDropDirection::DragIn,
        window_id: 1,
        x: 0,
        y: 0,
        filename: "big.bin".to_string(),
        total_bytes: MAX_WINDOW_DROP_FILE_BYTES + 1,
    };
    assert!(oversized.encode().is_err());

    let evil_size_json = format!(
        r#"{{"blob_id":1,"direction":"drag_in","window_id":2,"x":0,"y":0,"filename":"big.bin","total_bytes":{}}}"#,
        MAX_WINDOW_DROP_FILE_BYTES + 1
    );
    let mut forged_size = Vec::with_capacity(5 + evil_size_json.len());
    forged_size.push(WINDOW_DROP_KIND_START);
    forged_size.extend_from_slice(&(evil_size_json.len() as u32).to_le_bytes());
    forged_size.extend_from_slice(evil_size_json.as_bytes());
    assert!(WindowDropWireMsg::decode(&forged_size).is_err());
}

#[test]
fn drop_chunk_ack_and_finish_enforce_strict_bounds() {
    // DropChunk 超过 64 KiB 被拒
    let over_chunk = WindowDropWireMsg::DropChunk {
        blob_id: 1,
        offset: 0,
        data: vec![0u8; WINDOW_DROP_CHUNK_SIZE + 1],
    };
    assert!(over_chunk.encode().is_err());

    // 解码端同样拒收超过 64 KiB 的 DropChunk
    let mut forged_chunk = Vec::with_capacity(17 + WINDOW_DROP_CHUNK_SIZE + 1);
    forged_chunk.push(WINDOW_DROP_KIND_CHUNK);
    forged_chunk.extend_from_slice(&1u64.to_le_bytes());
    forged_chunk.extend_from_slice(&0u64.to_le_bytes());
    forged_chunk.resize(17 + WINDOW_DROP_CHUNK_SIZE + 1, 0xEE);
    assert!(WindowDropWireMsg::decode(&forged_chunk).is_err());

    // DropChunk offset + len 超过 512 MiB 被拒
    let past_eof = WindowDropWireMsg::DropChunk {
        blob_id: 1,
        offset: MAX_WINDOW_DROP_FILE_BYTES - 10,
        data: vec![0u8; 11],
    };
    assert!(past_eof.encode().is_err());

    // DropAck 越界信用窗口与错误帧长被拒
    let bad_ack = WindowDropWireMsg::DropAck {
        blob_id: 1,
        next_offset: 0,
        window_bytes: MAX_WINDOW_DROP_CREDIT_BYTES + 1,
    };
    assert!(bad_ack.encode().is_err());
    assert!(WindowDropWireMsg::decode(&[WINDOW_DROP_KIND_ACK; 20]).is_err());
    assert!(WindowDropWireMsg::decode(&[WINDOW_DROP_KIND_ACK; 22]).is_err());

    // DropFinishOrCancel 超长错误消息被拒
    let bad_finish = WindowDropWireMsg::DropFinishOrCancel {
        blob_id: 1,
        state: WindowDropFinishState::Failed,
        error: Some("e".repeat(MAX_WINDOW_DROP_ERROR_BYTES + 1)),
    };
    assert!(bad_finish.encode().is_err());

    // 尾部夹带多余字节的 JSON 帧被拒
    let mut with_trailing = WindowDropWireMsg::DropFinishOrCancel {
        blob_id: 5,
        state: WindowDropFinishState::Completed,
        error: None,
    }
    .encode()
    .unwrap();
    with_trailing.push(0x00);
    assert!(WindowDropWireMsg::decode(&with_trailing).is_err());
}
