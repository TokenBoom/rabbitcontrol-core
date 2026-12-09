use super::*;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::fonts::FontCatalog;

#[test]
fn terminal_wire_roundtrip_and_bounds() {
    let info = TerminalSessionInfo {
        term_id: 2,
        name: "build-watch".to_string(),
        title: "zsh".to_string(),
        cwd: "/Users/test".to_string(),
        created_at_unix_sec: 1_763_700_000,
        cols: 120,
        rows: 40,
        attached: true,
    };
    let msgs = [
        TerminalWireMsg::Open {
            term_id: 1,
            cols: 120,
            rows: 40,
            name: Some("session1".to_string()),
            attach: false,
        },
        TerminalWireMsg::Opened {
            term_id: 1,
            name: "session1".to_string(),
            created_at_unix_sec: 1_763_700_000,
            title: "zsh".to_string(),
            cwd: "/tmp".to_string(),
            attached: true,
            ok: true,
            error: None,
        },
        TerminalWireMsg::List,
        TerminalWireMsg::ListResp {
            sessions: vec![info.clone()],
        },
        TerminalWireMsg::Attach {
            term_id: 2,
            cols: 100,
            rows: 30,
        },
        TerminalWireMsg::Attached {
            term_id: 2,
            session: Some(info),
            ok: true,
            error: None,
        },
        TerminalWireMsg::Detach { term_id: 2 },
        TerminalWireMsg::Rename {
            term_id: 2,
            name: "deploy".to_string(),
        },
        TerminalWireMsg::Renamed {
            term_id: 2,
            name: "deploy".to_string(),
            ok: true,
            error: None,
        },
        TerminalWireMsg::Input {
            term_id: 1,
            data: b"ls -la\n".to_vec(),
        },
        TerminalWireMsg::Output {
            term_id: 1,
            data: vec![b'x'; TERMINAL_DATA_CHUNK_SIZE],
        },
        TerminalWireMsg::Resize {
            term_id: 1,
            cols: 80,
            rows: 24,
        },
        TerminalWireMsg::Close { term_id: 1 },
        TerminalWireMsg::Exited {
            term_id: 1,
            code: 0,
        },
    ];
    for m in msgs {
        let encoded = m.encode().unwrap();
        assert!(encoded.len() <= MAX_TERMINAL_WIRE_FRAME_BYTES);
        assert_eq!(TerminalWireMsg::decode(&encoded).unwrap(), m);
    }

    // Legacy Open / Opened payloads without optional fields must still decode cleanly.
    let legacy_open = br#"{"k":"open","term_id":7,"cols":90,"rows":30}"#;
    let mut legacy_frame = Vec::with_capacity(FRAME_PREFIX_LEN + legacy_open.len());
    legacy_frame.push(FRAME_KIND_CONTROL);
    legacy_frame.extend_from_slice(&(legacy_open.len() as u32).to_le_bytes());
    legacy_frame.extend_from_slice(legacy_open);
    assert_eq!(
        TerminalWireMsg::decode(&legacy_frame).unwrap(),
        TerminalWireMsg::Open {
            term_id: 7,
            cols: 90,
            rows: 30,
            name: None,
            attach: true,
        }
    );

    let oversized = vec![0u8; MAX_TERMINAL_WIRE_FRAME_BYTES + 1];
    assert!(TerminalWireMsg::decode(&oversized).is_err());
}

#[test]
fn validate_terminal_name_enforces_bounds_and_control_chars() {
    assert_eq!(validate_terminal_name("  session1  ").unwrap(), "session1");
    assert!(validate_terminal_name("").is_err());
    assert!(validate_terminal_name("   \t ").is_err());
    assert!(validate_terminal_name("bad\nname").is_err());
    assert!(validate_terminal_name("bad\0name").is_err());
    let max_name = "a".repeat(MAX_TERMINAL_NAME_CHARS);
    assert_eq!(validate_terminal_name(&max_name).unwrap(), max_name);
    let too_long = "a".repeat(MAX_TERMINAL_NAME_CHARS + 1);
    assert!(validate_terminal_name(&too_long).is_err());
}

#[test]
fn scrollback_ring_buffer_caps_bytes_and_avoids_split_utf8() {
    let mut buf = VecDeque::new();
    let line = "中文输出行0123456789\n";
    let iterations = (MAX_TERMINAL_SCROLLBACK_BYTES / line.len()) + 200;
    for _ in 0..iterations {
        append_scrollback(&mut buf, line.as_bytes());
    }
    assert!(buf.len() <= MAX_TERMINAL_SCROLLBACK_BYTES);
    let text = std::str::from_utf8(buf.make_contiguous())
        .expect("truncated scrollback must start on valid UTF-8 boundary");
    assert!(text.contains("中文输出行0123456789"));

    // Large single chunk without newlines must skip UTF-8 continuation bytes at front.
    let mut no_nl = VecDeque::new();
    let repeated = "中".repeat(MAX_TERMINAL_SCROLLBACK_BYTES);
    append_scrollback(&mut no_nl, repeated.as_bytes());
    assert!(no_nl.len() <= MAX_TERMINAL_SCROLLBACK_BYTES);
    let decoded = String::from_utf8_lossy(no_nl.make_contiguous());
    assert!(!decoded.starts_with('\u{FFFD}'));
}

#[test]
fn split_multibyte_utf8_across_output_chunks_decodes_without_fffd() {
    let mut client = TerminalClientEngine::new();
    let bytes_cjk = "中".as_bytes(); // [0xE4, 0xB8, 0xAD]
    assert_eq!(bytes_cjk.len(), 3);

    // Split "中" across two chunks: [0xE4, 0xB8] then [0xAD]
    let f1 = TerminalWireMsg::Output {
        term_id: 1,
        data: vec![b'A', bytes_cjk[0], bytes_cjk[1]],
    }
    .encode()
    .unwrap();
    let f2 = TerminalWireMsg::Output {
        term_id: 1,
        data: vec![bytes_cjk[2], b'B'],
    }
    .encode()
    .unwrap();

    let ev1 = client.handle_incoming(&f1);
    let ev2 = client.handle_incoming(&f2);

    let mut acc = String::new();
    for ev in ev1.into_iter().chain(ev2) {
        if let TerminalEvent::Output {
            text_utf8_lossy, ..
        } = ev
        {
            assert!(
                !text_utf8_lossy.contains('\u{FFFD}'),
                "unexpected U+FFFD in chunk: {text_utf8_lossy:?}"
            );
            acc.push_str(&text_utf8_lossy);
        }
    }
    assert_eq!(acc, "A中B");
    assert!(!client.utf8_carry.contains_key(&1));

    // 4-byte emoji split byte-by-byte across 4 chunks
    let emoji = "🦀".as_bytes();
    assert_eq!(emoji.len(), 4);
    let mut emoji_acc = String::new();
    for &b in emoji {
        let f = TerminalWireMsg::Output {
            term_id: 2,
            data: vec![b],
        }
        .encode()
        .unwrap();
        for ev in client.handle_incoming(&f) {
            if let TerminalEvent::Output {
                text_utf8_lossy, ..
            } = ev
            {
                assert!(!text_utf8_lossy.contains('\u{FFFD}'));
                emoji_acc.push_str(&text_utf8_lossy);
            }
        }
    }
    assert_eq!(emoji_acc, "🦀");

    // Leftover incomplete prefix cleared on Exited and close
    let half = TerminalWireMsg::Output {
        term_id: 3,
        data: vec![0xE4],
    }
    .encode()
    .unwrap();
    let _ = client.handle_incoming(&half);
    assert_eq!(client.utf8_carry.get(&3).map(Vec::len), Some(1));
    let exited = TerminalWireMsg::Exited {
        term_id: 3,
        code: 0,
    }
    .encode()
    .unwrap();
    let _ = client.handle_incoming(&exited);
    assert!(!client.utf8_carry.contains_key(&3));

    let half2 = TerminalWireMsg::Output {
        term_id: 4,
        data: vec![0xE4, 0xB8],
    }
    .encode()
    .unwrap();
    let _ = client.handle_incoming(&half2);
    assert_eq!(client.utf8_carry.get(&4).map(Vec::len), Some(2));
    client.close(4);
    assert!(!client.utf8_carry.contains_key(&4));
}

#[cfg(unix)]
#[test]
fn host_outgoing_queue_is_capped_at_max_terminal_outgoing_frames() {
    let mut host = TerminalHostEngine::new();
    let open = TerminalWireMsg::Open {
        term_id: 1,
        cols: 80,
        rows: 24,
        name: None,
        attach: true,
    }
    .encode()
    .unwrap();
    host.handle_incoming(&open);
    let _ = host.poll_outgoing(4); // consume Opened

    // Pre-fill outgoing queue to MAX_TERMINAL_OUTGOING_FRAMES
    for _ in 0..MAX_TERMINAL_OUTGOING_FRAMES {
        host.outgoing.push_back(vec![1, 2, 3]);
    }
    assert_eq!(host.outgoing.len(), MAX_TERMINAL_OUTGOING_FRAMES);

    // Even control-plane bursts (List) while queue is full must never push outgoing over MAX_TERMINAL_OUTGOING_FRAMES.
    let list_req = TerminalWireMsg::List.encode().unwrap();
    host.handle_incoming(&list_req);
    assert_eq!(host.outgoing.len(), MAX_TERMINAL_OUTGOING_FRAMES);

    // Produce output on the PTY and poll 1 frame: outgoing must never exceed MAX_TERMINAL_OUTGOING_FRAMES.
    let inp = TerminalWireMsg::Input {
        term_id: 1,
        data: b"echo CAP_TEST_LINE\n".to_vec(),
    }
    .encode()
    .unwrap();
    host.handle_incoming(&inp);
    let pty_deadline = Instant::now() + Duration::from_secs(3);
    while !host.pty_buffered_contains(1, b"CAP_TEST_LINE") && Instant::now() < pty_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        host.pty_buffered_contains(1, b"CAP_TEST_LINE"),
        "PTY must echo CAP_TEST_LINE into output buffer before poll_outgoing check"
    );

    // Polling 0 returns nothing and does not grow outgoing.
    assert!(host.poll_outgoing(0).is_empty());
    assert_eq!(host.outgoing.len(), MAX_TERMINAL_OUTGOING_FRAMES);

    // Polling 1 pops 1 frame without calling try_read_output while full (so len becomes MAX - 1).
    let polled = host.poll_outgoing(1);
    assert_eq!(polled.len(), 1);
    assert!(host.outgoing.len() <= MAX_TERMINAL_OUTGOING_FRAMES);
}

#[cfg(unix)]
#[test]
fn host_background_open_auto_names_and_allocates_unique_ids() {
    let mut client = TerminalClientEngine::new();
    let mut host = TerminalHostEngine::new();

    client.open_background(80, 24, None);
    client.open_background(80, 24, None);
    for f in client.poll_outgoing(8) {
        host.handle_incoming(&f);
    }
    let mut opened = Vec::new();
    for f in host.poll_outgoing(8) {
        opened.extend(client.handle_incoming(&f));
    }
    assert_eq!(opened.len(), 2);
    match (&opened[0], &opened[1]) {
        (
            TerminalEvent::Opened {
                term_id: id1,
                name: n1,
                ok: true,
                ..
            },
            TerminalEvent::Opened {
                term_id: id2,
                name: n2,
                ok: true,
                ..
            },
        ) => {
            assert_ne!(id1, id2);
            assert_eq!(n1, "session1");
            assert_eq!(n2, "session2");
        }
        other => panic!("expected 2 Opened events, got {other:?}"),
    }

    // Duplicate term_id on Open automatically allocates next unused ID without collision.
    let dup_open = TerminalWireMsg::Open {
        term_id: 1,
        cols: 80,
        rows: 24,
        name: None,
        attach: false,
    }
    .encode()
    .unwrap();
    host.handle_incoming(&dup_open);
    let frames = host.poll_outgoing(4);
    assert_eq!(frames.len(), 1);
    let evs = client.handle_incoming(&frames[0]);
    match &evs[0] {
        TerminalEvent::Opened {
            term_id,
            name,
            ok: true,
            ..
        } => {
            assert!(*term_id >= 3);
            assert_eq!(name, "session3");
        }
        other => panic!("expected Opened for dup request, got {other:?}"),
    }
    // List while an attached PTY has live output must NOT steal its live output or Exited notification.
    client.open(80, 24);
    let open_deadline = Instant::now() + Duration::from_secs(5);
    let attached_id = loop {
        for f in client.poll_outgoing(4) {
            host.handle_incoming(&f);
        }
        let mut found = None;
        for f in host.poll_outgoing(4) {
            for ev in client.handle_incoming(&f) {
                if let TerminalEvent::Opened {
                    term_id, ok: true, ..
                } = ev
                {
                    found = Some(term_id);
                }
            }
        }
        if let Some(id) = found {
            break id;
        }
        assert!(
            Instant::now() < open_deadline,
            "timed out waiting for attached PTY to open"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    client.send_input(attached_id, b"echo LIVE_OUTPUT_PRESERVED\n");
    for f in client.poll_outgoing(4) {
        host.handle_incoming(&f);
    }
    let echo_deadline = Instant::now() + Duration::from_secs(3);
    while !host.pty_buffered_contains(attached_id, b"LIVE_OUTPUT_PRESERVED")
        && Instant::now() < echo_deadline
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        host.pty_buffered_contains(attached_id, b"LIVE_OUTPUT_PRESERVED"),
        "attached PTY must produce LIVE_OUTPUT_PRESERVED before List"
    );
    client.list();
    for f in client.poll_outgoing(4) {
        host.handle_incoming(&f);
    }
    let mut live_acc = String::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !live_acc.contains("LIVE_OUTPUT_PRESERVED") {
        for f in host.poll_outgoing(16) {
            for ev in client.handle_incoming(&f) {
                if let TerminalEvent::Output {
                    term_id,
                    text_utf8_lossy,
                    ..
                } = ev
                {
                    if term_id == attached_id {
                        live_acc.push_str(&text_utf8_lossy);
                    }
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        live_acc.contains("LIVE_OUTPUT_PRESERVED"),
        "List must not steal output from attached PTY: {live_acc:?}"
    );
    assert_eq!(host.active_count(), 4);
}

#[cfg(unix)]
#[test]
fn host_close_and_open_under_full_outgoing_queue_defer_control_frames_without_leak() {
    let mut host = TerminalHostEngine::new();
    for _ in 0..MAX_TERMINAL_OUTGOING_FRAMES {
        host.outgoing.push_back(vec![1, 2, 3]);
    }
    assert_eq!(host.outgoing.len(), MAX_TERMINAL_OUTGOING_FRAMES);

    // Open while outgoing is saturated: PTY is spawned, Opened is deferred cleanly.
    let open = TerminalWireMsg::Open {
        term_id: 9,
        cols: 80,
        rows: 24,
        name: Some("full-q".to_string()),
        attach: false,
    }
    .encode()
    .unwrap();
    host.handle_incoming(&open);
    assert_eq!(host.outgoing.len(), MAX_TERMINAL_OUTGOING_FRAMES);
    assert_eq!(host.deferred_ctrl.len(), 1);
    assert_eq!(host.active_count(), 1);

    // Close while outgoing is saturated: Exited is deferred without being dropped.
    let close = TerminalWireMsg::Close { term_id: 9 }.encode().unwrap();
    host.handle_incoming(&close);
    assert_eq!(host.active_count(), 0);
    assert_eq!(host.deferred_ctrl.len(), 2);

    // Draining yields the 64 placeholder frames first, then Opened(ok=true) and Exited(code=0).
    let drained = host.poll_outgoing(MAX_TERMINAL_OUTGOING_FRAMES + 8);
    assert_eq!(drained.len(), MAX_TERMINAL_OUTGOING_FRAMES + 2);
    assert_eq!(host.deferred_ctrl.len(), 0);
    let opened = TerminalWireMsg::decode(&drained[MAX_TERMINAL_OUTGOING_FRAMES]).unwrap();
    assert!(matches!(
        opened,
        TerminalWireMsg::Opened {
            term_id: 9,
            ok: true,
            attached: false,
            ..
        }
    ));
    let exited = TerminalWireMsg::decode(&drained[MAX_TERMINAL_OUTGOING_FRAMES + 1]).unwrap();
    assert!(matches!(
        exited,
        TerminalWireMsg::Exited {
            term_id: 9,
            code: 0
        }
    ));

    // When BOTH outgoing and deferred_ctrl are saturated, Open rejects early without spawning a leaked PTY.
    for _ in 0..MAX_TERMINAL_OUTGOING_FRAMES {
        host.outgoing.push_back(vec![4, 5, 6]);
    }
    for _ in 0..MAX_DEFERRED_CTRL_FRAMES {
        host.deferred_ctrl.push_back(vec![7, 8, 9]);
    }
    let leaked_attempt = TerminalWireMsg::Open {
        term_id: 10,
        cols: 80,
        rows: 24,
        name: None,
        attach: true,
    }
    .encode()
    .unwrap();
    host.handle_incoming(&leaked_attempt);
    assert_eq!(host.active_count(), 0);
}

#[test]
fn terminal_remote_font_list_and_chunked_fetch_roundtrip() {
    let base = std::env::temp_dir().join(format!("rc-term-font-rt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();

    // Build > 32 KiB valid SFNT font (extra padding inside `post` table) so chunking triggers.
    let family = "RemoteMonoTest";
    let mut family_u16 = Vec::new();
    for u in family.encode_utf16() {
        family_u16.extend_from_slice(&u.to_be_bytes());
    }
    let mut name_tbl = Vec::new();
    name_tbl.extend_from_slice(&0u16.to_be_bytes());
    name_tbl.extend_from_slice(&1u16.to_be_bytes());
    name_tbl.extend_from_slice(&18u16.to_be_bytes());
    name_tbl.extend_from_slice(&3u16.to_be_bytes());
    name_tbl.extend_from_slice(&1u16.to_be_bytes());
    name_tbl.extend_from_slice(&0x0409u16.to_be_bytes());
    name_tbl.extend_from_slice(&1u16.to_be_bytes());
    name_tbl.extend_from_slice(&(family_u16.len() as u16).to_be_bytes());
    name_tbl.extend_from_slice(&0u16.to_be_bytes());
    name_tbl.extend_from_slice(&family_u16);

    let mut post_tbl = vec![0u8; 40 * 1024];
    post_tbl[12..16].copy_from_slice(&1u32.to_be_bytes());

    let name_off = 12 + 2 * 16;
    let name_pad = (name_tbl.len() + 3) & !3;
    let post_off = name_off + name_pad;
    let mut sfnt = Vec::new();
    sfnt.extend_from_slice(&0x0001_0000u32.to_be_bytes());
    sfnt.extend_from_slice(&2u16.to_be_bytes());
    sfnt.extend_from_slice(&32u16.to_be_bytes());
    sfnt.extend_from_slice(&1u16.to_be_bytes());
    sfnt.extend_from_slice(&0u16.to_be_bytes());
    sfnt.extend_from_slice(b"name");
    sfnt.extend_from_slice(&0u32.to_be_bytes());
    sfnt.extend_from_slice(&(name_off as u32).to_be_bytes());
    sfnt.extend_from_slice(&(name_tbl.len() as u32).to_be_bytes());
    sfnt.extend_from_slice(b"post");
    sfnt.extend_from_slice(&0u32.to_be_bytes());
    sfnt.extend_from_slice(&(post_off as u32).to_be_bytes());
    sfnt.extend_from_slice(&(post_tbl.len() as u32).to_be_bytes());
    sfnt.extend_from_slice(&name_tbl);
    sfnt.resize(post_off, 0);
    sfnt.extend_from_slice(&post_tbl);
    std::fs::write(base.join("RemoteMonoTest.ttf"), &sfnt).unwrap();

    let catalog = FontCatalog::scan_roots(std::slice::from_ref(&base));
    assert_eq!(catalog.list().len(), 1);
    let font_id = catalog.list()[0].id.clone();

    let mut host = TerminalHostEngine::new();
    host.set_font_catalog_for_test(catalog);
    let mut client = TerminalClientEngine::new();

    client.request_list_fonts();
    for f in client.poll_outgoing(4) {
        host.handle_incoming(&f);
    }
    let mut list_events = Vec::new();
    for f in host.poll_outgoing(8) {
        list_events.extend(client.handle_incoming(&f));
    }
    assert!(matches!(
        list_events.first(),
        Some(TerminalEvent::FontList { fonts }) if fonts.len() == 1 && fonts[0].family == family
    ));

    let req_id = client.request_fetch_font(font_id.clone()).unwrap();
    for f in client.poll_outgoing(4) {
        host.handle_incoming(&f);
    }

    let mut ready = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !ready {
        for f in host.poll_outgoing(16) {
            for ev in client.handle_incoming(&f) {
                if let TerminalEvent::FontReady {
                    req_id: ev_req,
                    ok,
                    error,
                    ..
                } = ev
                {
                    assert_eq!(ev_req, req_id);
                    assert!(ok, "fetch font failed: {error:?}");
                    ready = true;
                }
            }
        }
        if !ready {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    assert!(ready, "expected FontReady event");
    assert_eq!(client.get_cached_font(&font_id), Some(sfnt.as_slice()));

    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn terminal_large_paste_over_1mib_lands_intact_on_remote_pty() {
    let tmp_path = std::env::temp_dir().join(format!(
        "rc-term-paste-1mib-{}-{}.txt",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&tmp_path);

    let mut host = TerminalHostEngine::new();
    let mut client = TerminalClientEngine::new();
    let term_id = client.open(120, 40);
    for f in client.poll_outgoing(4) {
        host.handle_incoming(&f);
    }
    let mut opened_ok = false;
    for f in host.poll_outgoing(8) {
        for ev in client.handle_incoming(&f) {
            if let TerminalEvent::Opened { ok, .. } = ev {
                opened_ok = ok;
            }
        }
    }
    assert!(opened_ok, "expected PTY to open");

    // Wait for the spawned shell to be ready, then switch PTY to raw mode and read exact byte count.
    let path_str = tmp_path.to_string_lossy().into_owned();

    // Build a 1.05 MiB payload with multi-byte UTF-8 and line markers.
    let line = "RC_PASTE_LINE_0123456789_中文测试_🚀_abcdefghijklmnopqrstuvwxyz0123456789\n";
    let line_bytes = line.as_bytes();
    let repeat_count = (1_100_000 / line_bytes.len()) + 1;
    let mut payload = Vec::with_capacity(repeat_count * line_bytes.len());
    for _ in 0..repeat_count {
        payload.extend_from_slice(line_bytes);
    }
    let expected_len = payload.len();
    assert!(
        expected_len > 1024 * 1024,
        "payload must exceed 1 MiB (actual={expected_len})"
    );

    let cmd = format!(
        "stty raw -echo; printf '__RC_''GO__\\n'; head -c {expected_len} > '{path_str}'; printf '__RC_''DONE__\\n'\n"
    );
    client.send_input(term_id, cmd.as_bytes());
    let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut go_seen = false;
    let mut seen_out = String::new();
    while std::time::Instant::now() < ready_deadline {
        for f in client.poll_outgoing(8) {
            host.handle_incoming(&f);
        }
        for f in host.poll_outgoing(16) {
            for ev in client.handle_incoming(&f) {
                if let TerminalEvent::Output {
                    text_utf8_lossy, ..
                } = ev
                {
                    seen_out.push_str(&text_utf8_lossy);
                    if seen_out.contains("__RC_GO__") {
                        go_seen = true;
                    }
                }
            }
        }
        if go_seen {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        go_seen,
        "shell did not enter raw capture mode: {seen_out:?}"
    );

    // Feed in 16 KiB chunks via client -> host, draining outgoing periodically to simulate real loop.
    for chunk in payload.chunks(16 * 1024) {
        while client.available_outgoing_slots() < 2 {
            for f in client.poll_outgoing(8) {
                host.handle_incoming(&f);
            }
            let _ = host.poll_outgoing(8);
        }
        client.send_input(term_id, chunk);
        for f in client.poll_outgoing(8) {
            host.handle_incoming(&f);
        }
    }

    // Pump remaining frames and flush pending PTY writes until __RC_DONE__ arrives.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut done_seen = false;
    while std::time::Instant::now() < deadline {
        for f in client.poll_outgoing(16) {
            host.handle_incoming(&f);
        }
        for f in host.poll_outgoing(16) {
            for ev in client.handle_incoming(&f) {
                if let TerminalEvent::Output {
                    text_utf8_lossy, ..
                } = ev
                {
                    seen_out.push_str(&text_utf8_lossy);
                    if seen_out.contains("__RC_DONE__") {
                        done_seen = true;
                    }
                }
            }
        }
        if done_seen {
            break;
        }
        if host.flush_pending_writes() {
            std::thread::yield_now();
        } else {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    assert!(
        done_seen,
        "head -c did not complete within deadline: file_len={:?}, seen_out_tail={:?}",
        std::fs::metadata(&tmp_path).map(|m| m.len()),
        &seen_out[seen_out.len().saturating_sub(200)..]
    );

    let landed = std::fs::read(&tmp_path).expect("read landed paste file");
    let _ = std::fs::remove_file(&tmp_path);
    assert_eq!(
        landed.len(),
        expected_len,
        "remote file size mismatch after >1 MiB paste"
    );
    assert_eq!(landed, payload, "remote file bytes corrupted");
}

fn build_minimal_sfnt_for_test(family: &str, post_size: usize) -> Vec<u8> {
    let mut family_u16 = Vec::new();
    for u in family.encode_utf16() {
        family_u16.extend_from_slice(&u.to_be_bytes());
    }
    let mut name_tbl = Vec::new();
    name_tbl.extend_from_slice(&0u16.to_be_bytes());
    name_tbl.extend_from_slice(&1u16.to_be_bytes());
    name_tbl.extend_from_slice(&18u16.to_be_bytes());
    name_tbl.extend_from_slice(&3u16.to_be_bytes());
    name_tbl.extend_from_slice(&1u16.to_be_bytes());
    name_tbl.extend_from_slice(&0x0409u16.to_be_bytes());
    name_tbl.extend_from_slice(&1u16.to_be_bytes());
    name_tbl.extend_from_slice(&(family_u16.len() as u16).to_be_bytes());
    name_tbl.extend_from_slice(&0u16.to_be_bytes());
    name_tbl.extend_from_slice(&family_u16);

    let mut post_tbl = vec![0u8; post_size.max(32)];
    post_tbl[12..16].copy_from_slice(&1u32.to_be_bytes());

    let name_off = 12 + 2 * 16;
    let name_pad = (name_tbl.len() + 3) & !3;
    let post_off = name_off + name_pad;
    let mut sfnt = Vec::new();
    sfnt.extend_from_slice(&0x0001_0000u32.to_be_bytes());
    sfnt.extend_from_slice(&2u16.to_be_bytes());
    sfnt.extend_from_slice(&32u16.to_be_bytes());
    sfnt.extend_from_slice(&1u16.to_be_bytes());
    sfnt.extend_from_slice(&0u16.to_be_bytes());
    sfnt.extend_from_slice(b"name");
    sfnt.extend_from_slice(&0u32.to_be_bytes());
    sfnt.extend_from_slice(&(name_off as u32).to_be_bytes());
    sfnt.extend_from_slice(&(name_tbl.len() as u32).to_be_bytes());
    sfnt.extend_from_slice(b"post");
    sfnt.extend_from_slice(&0u32.to_be_bytes());
    sfnt.extend_from_slice(&(post_off as u32).to_be_bytes());
    sfnt.extend_from_slice(&(post_tbl.len() as u32).to_be_bytes());
    sfnt.extend_from_slice(&name_tbl);
    sfnt.resize(post_off, 0);
    sfnt.extend_from_slice(&post_tbl);
    sfnt
}

#[test]
fn fetch_font_gates_single_in_flight_and_coalesces_to_latest() {
    let base = std::env::temp_dir().join(format!(
        "rc-term-font-gate-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();

    let bytes_a = build_minimal_sfnt_for_test("GateFontA", 64);
    let bytes_b = build_minimal_sfnt_for_test("GateFontB", 96);
    let bytes_c = build_minimal_sfnt_for_test("GateFontC", 128);
    std::fs::write(base.join("GateFontA.ttf"), &bytes_a).unwrap();
    std::fs::write(base.join("GateFontB.ttf"), &bytes_b).unwrap();
    std::fs::write(base.join("GateFontC.ttf"), &bytes_c).unwrap();

    let catalog = FontCatalog::scan_roots(std::slice::from_ref(&base));
    let list = catalog.list();
    assert_eq!(list.len(), 3);
    let id_a = list
        .iter()
        .find(|f| f.family == "GateFontA")
        .unwrap()
        .id
        .clone();
    let id_b = list
        .iter()
        .find(|f| f.family == "GateFontB")
        .unwrap()
        .id
        .clone();
    let id_c = list
        .iter()
        .find(|f| f.family == "GateFontC")
        .unwrap()
        .id
        .clone();

    let mut host = TerminalHostEngine::new();
    host.set_font_catalog_for_test(catalog);
    // 模拟已有一笔在途字体加载，验证后续突发请求不会并发派生多线程，且仅保留最新一笔。
    host.font_load_in_flight = true;
    host.latest_font_job_seq = Some(999);

    for (req_id, fid) in [(10, id_a.clone()), (11, id_b.clone()), (12, id_c.clone())] {
        let frame = TerminalWireMsg::FetchFont {
            req_id,
            font_id: fid,
        }
        .encode()
        .unwrap();
        host.handle_incoming(&frame);
    }
    assert!(host.font_load_in_flight);
    let (pending_seq, pending_req, pending_id) = host
        .pending_font_fetch
        .clone()
        .expect("latest pending font fetch must be coalesced");
    assert_eq!(pending_req, 12);
    assert_eq!(pending_id, id_c);
    assert_eq!(host.latest_font_job_seq, Some(pending_seq));

    // 注入过期旧任务的完成回包：必须丢弃旧结果，并在排空循环后立刻拉起唯一待载字体 C。
    host.font_jobs_tx
        .send(HostFontJob::FontLoaded {
            job_seq: 999,
            req_id: 10,
            font_id: id_a.clone(),
            result: Ok((
                crate::fonts::TerminalFontInfo {
                    id: id_a,
                    family: "GateFontA".to_string(),
                    monospace: true,
                    size_bytes: bytes_a.len() as u64,
                },
                "truetype".to_string(),
                bytes_a,
            )),
        })
        .unwrap();

    let first_out = host.poll_outgoing(16);
    assert!(
        first_out.is_empty(),
        "stale FontLoaded must not emit frames: {first_out:?}"
    );
    assert!(
        host.font_load_in_flight,
        "pending font C must be launched immediately after stale FontLoaded clears in-flight"
    );
    assert!(host.pending_font_fetch.is_none());

    // 等待唯一真实加载线程完成字体 C 并验证仅收到 req_id=12 / GateFontC。
    let mut client = TerminalClientEngine::new();
    // 注册待收 req_id=12 不走 client.request_fetch_font 也可以直接解码线帧核验。
    let mut meta_seen = None;
    let mut assembled = Vec::new();
    let mut finished = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !finished {
        for f in host.poll_outgoing(16) {
            match TerminalWireMsg::decode(&f).unwrap() {
                TerminalWireMsg::FetchFontMeta {
                    req_id,
                    font_id,
                    family,
                    ok,
                    ..
                } => {
                    assert_eq!(req_id, 12);
                    assert_eq!(font_id, id_c);
                    assert_eq!(family, "GateFontC");
                    assert!(ok);
                    meta_seen = Some(req_id);
                }
                TerminalWireMsg::FetchFontChunk { req_id, data, .. } => {
                    assert_eq!(req_id, 12);
                    assembled.extend_from_slice(&data);
                }
                TerminalWireMsg::FetchFontFinish { req_id } => {
                    assert_eq!(req_id, 12);
                    finished = true;
                }
                other => panic!("unexpected wire msg: {other:?}"),
            }
            let _ = client.handle_incoming(&f);
        }
        if finished {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(meta_seen, Some(12));
    assert!(finished);
    assert_eq!(assembled, bytes_c);
    assert!(!host.font_load_in_flight);

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn fetch_font_same_req_id_and_detach_aliasing_protection_and_background_drain() {
    let base = std::env::temp_dir().join(format!(
        "rc-term-font-alias-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();

    let bytes_a = build_minimal_sfnt_for_test("AliasFontA", 64);
    let bytes_b = build_minimal_sfnt_for_test("AliasFontB", 96);
    std::fs::write(base.join("AliasFontA.ttf"), &bytes_a).unwrap();
    std::fs::write(base.join("AliasFontB.ttf"), &bytes_b).unwrap();

    let catalog = FontCatalog::scan_roots(std::slice::from_ref(&base));
    let list = catalog.list();
    let id_a = list
        .iter()
        .find(|f| f.family == "AliasFontA")
        .unwrap()
        .id
        .clone();
    let id_b = list
        .iter()
        .find(|f| f.family == "AliasFontB")
        .unwrap()
        .id
        .clone();

    let mut host = TerminalHostEngine::new();
    host.set_font_catalog_for_test(catalog);

    // 模拟旧客户端以 req_id=1 发起 fontA 加载仍在途。
    let old_seq = 1u64;
    host.font_load_in_flight = true;
    host.latest_font_job_seq = Some(old_seq);
    host.list_fonts_pending = true;

    // 断线脱离：清空等待态，但保留 in_flight 标志防止重连后并发派生第二条线程。
    host.detach_all();
    assert!(!host.list_fonts_pending);
    assert!(host.latest_font_job_seq.is_none());
    assert!(host.pending_font_fetch.is_none());
    assert!(host.font_load_in_flight);

    // 新客户端重连后再次发送 req_id=1 请求 fontB（与旧客户端 req_id 相同！）。
    let frame_b = TerminalWireMsg::FetchFont {
        req_id: 1,
        font_id: id_b.clone(),
    }
    .encode()
    .unwrap();
    host.handle_incoming(&frame_b);
    let new_seq = host.latest_font_job_seq.unwrap();
    assert!(host.pending_font_fetch.is_some());

    // 先把旧任务结果塞入通道，此时调用 poll_background 不得窃取（存在在线 pending_font_fetch）。
    host.font_jobs_tx
        .send(HostFontJob::FontLoaded {
            job_seq: old_seq.wrapping_add(10_000),
            req_id: 1,
            font_id: id_a.clone(),
            result: Ok((
                crate::fonts::TerminalFontInfo {
                    id: id_a,
                    family: "AliasFontA".to_string(),
                    monospace: true,
                    size_bytes: bytes_a.len() as u64,
                },
                "truetype".to_string(),
                bytes_a,
            )),
        })
        .unwrap();
    host.poll_background();
    assert!(
        host.font_load_in_flight,
        "poll_background must not steal font_jobs_rx while online request is pending"
    );

    // poll_outgoing 收到旧任务（尽管 req_id 同为 1，但 job_seq 不等于 new_seq），绝不回发 fontA，转而启动 fontB。
    let frames = host.poll_outgoing(16);
    assert!(frames.is_empty());
    assert!(host.font_load_in_flight);
    assert_eq!(host.latest_font_job_seq, Some(new_seq));

    let mut received_family = None;
    let mut received_bytes = Vec::new();
    let mut done = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !done {
        for f in host.poll_outgoing(16) {
            match TerminalWireMsg::decode(&f).unwrap() {
                TerminalWireMsg::FetchFontMeta {
                    req_id,
                    font_id,
                    family,
                    ok,
                    ..
                } => {
                    assert_eq!(req_id, 1);
                    assert_eq!(font_id, id_b);
                    assert!(ok);
                    received_family = Some(family);
                }
                TerminalWireMsg::FetchFontChunk { data, .. } => {
                    received_bytes.extend_from_slice(&data);
                }
                TerminalWireMsg::FetchFontFinish { req_id } => {
                    assert_eq!(req_id, 1);
                    done = true;
                }
                other => panic!("unexpected msg: {other:?}"),
            }
        }
        if !done {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    assert_eq!(received_family.as_deref(), Some("AliasFontB"));
    assert_eq!(received_bytes, bytes_b);

    // 无在线请求时 detach_all + poll_background 应主动排空旧 FontLoaded 并复位 font_load_in_flight。
    host.font_load_in_flight = true;
    host.detach_all();
    host.font_jobs_tx
        .send(HostFontJob::FontLoaded {
            job_seq: 9999,
            req_id: 1,
            font_id: id_b,
            result: Err("abandoned".to_string()),
        })
        .unwrap();
    host.poll_background();
    assert!(!host.font_load_in_flight);
    assert!(host.outgoing.is_empty());

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn catalog_scanned_none_unwind_does_not_poison_font_catalog() {
    let mut host = TerminalHostEngine::new();
    assert!(host.font_catalog.is_none());

    // 模拟扫描线程已在途，同时挂起 ListFonts 和 FetchFont。
    host.font_scan_in_flight = true;
    host.list_fonts_pending = true;
    let fetch = TerminalWireMsg::FetchFont {
        req_id: 7,
        font_id: "any-font".to_string(),
    }
    .encode()
    .unwrap();
    host.handle_incoming(&fetch);
    assert!(host.font_scan_in_flight);
    assert!(host.pending_font_fetch.is_some());

    // 模拟扫描线程 panic，unwind guard 发回 CatalogScanned(None)。
    host.font_jobs_tx
        .send(HostFontJob::CatalogScanned(None))
        .unwrap();

    let out: Vec<TerminalWireMsg> = host
        .poll_outgoing(16)
        .into_iter()
        .map(|f| TerminalWireMsg::decode(&f).unwrap())
        .collect();

    // 绝不能缓存空目录污染后续会话，且标志与等待态全部复位，两路调用方都收到明确回包。
    assert!(!host.font_scan_in_flight);
    assert!(host.font_catalog.is_none());
    assert!(!host.list_fonts_pending);
    assert!(host.pending_font_fetch.is_none());
    assert!(host.latest_font_job_seq.is_none());
    assert!(out
        .iter()
        .any(|m| matches!(m, TerminalWireMsg::ListFontsResp { fonts } if fonts.is_empty())));
    assert!(out.iter().any(|m| matches!(
        m,
        TerminalWireMsg::FetchFontMeta {
            req_id: 7,
            ok: false,
            error: Some(_),
            ..
        }
    )));
}

/// #46 #9 回归：输入粘贴洪峰填满 64 帧后，控制帧（Resize/Close/Detach）仍拥有独立配额、
/// 绝不被丢弃，且在单一 FIFO 中严格位于先前 Input 之后（无乱序抢跑）；尾部连续同 term Resize 原地合并。
#[test]
fn client_control_frames_survive_input_flood_in_causal_fifo_order_and_coalesce_resize() {
    let mut client = TerminalClientEngine::new();
    for _ in 0..(MAX_TERMINAL_OUTGOING_FRAMES + 5) {
        client.send_input(1, b"x");
    }
    assert_eq!(client.available_outgoing_slots(), 0);
    assert_eq!(client.dropped_outgoing_frames(), 5);
    assert!(client.can_enqueue(), "#46 #9：输入洪峰不得饿死控制帧配额");

    // 连续 3 次同 term Resize 合并为 1 帧，随后 Close 同样入队
    client.resize(1, 100, 30);
    client.resize(1, 120, 40);
    client.resize(1, 140, 50);
    client.close(1);

    let drained: Vec<TerminalWireMsg> = client
        .poll_outgoing(MAX_TERMINAL_OUTGOING_FRAMES + 16)
        .into_iter()
        .map(|f| TerminalWireMsg::decode(&f).unwrap())
        .collect();
    assert_eq!(drained.len(), MAX_TERMINAL_OUTGOING_FRAMES + 2);
    // 前 64 帧全是 Input，第 65 帧为合并后的 Resize(140x50)，末帧为 Close(1)
    assert!(drained[..MAX_TERMINAL_OUTGOING_FRAMES]
        .iter()
        .all(|m| matches!(m, TerminalWireMsg::Input { term_id: 1, .. })));
    assert_eq!(
        drained[MAX_TERMINAL_OUTGOING_FRAMES],
        TerminalWireMsg::Resize {
            term_id: 1,
            cols: 140,
            rows: 50,
        }
    );
    assert_eq!(
        drained[MAX_TERMINAL_OUTGOING_FRAMES + 1],
        TerminalWireMsg::Close { term_id: 1 }
    );
    assert_eq!(
        client.available_outgoing_slots(),
        MAX_TERMINAL_OUTGOING_FRAMES
    );
    assert!(client.can_enqueue());
}
