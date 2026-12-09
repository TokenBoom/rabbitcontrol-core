use super::*;
use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rc_tools_ft_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn list_local_dir_sorts_dirs_first_then_alphabetical() {
    let tmp = TempDirGuard::new("list");
    fs::create_dir(tmp.path().join("z_dir")).unwrap();
    fs::create_dir(tmp.path().join("a_dir")).unwrap();
    fs::write(tmp.path().join("b.rs"), b"fn main() {}").unwrap();
    fs::write(tmp.path().join("a.png"), b"png").unwrap();

    let (canonical, entries) = list_local_dir(tmp.path().to_str().unwrap()).unwrap();
    assert!(!canonical.is_empty());
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["a_dir", "z_dir", "a.png", "b.rs"]);
    assert!(entries[0].is_dir && entries[0].kind == "dir");
    assert!(!entries[2].is_dir && entries[2].kind == "image");
    assert!(!entries[3].is_dir && entries[3].kind == "code");
}

#[test]
fn create_local_dir_rejects_traversal_and_invalid_names() {
    let tmp = TempDirGuard::new("mkdir");
    let parent = tmp.path().to_str().unwrap();

    for bad in ["", "   ", ".", "..", "a/b", "a\\b", "../evil", "foo\0bar"] {
        assert!(
            create_local_dir(parent, bad).is_err(),
            "expected rejection for {bad:?}"
        );
    }

    let created = create_local_dir(parent, "sub_ok").unwrap();
    assert!(Path::new(&created).is_dir());

    // Double dots inside a normal filename/dir name are valid.
    let dotted = create_local_dir(parent, "report..v2").unwrap();
    assert!(Path::new(&dotted).is_dir());
    assert_eq!(
        validate_single_name("report..v2.pdf").unwrap(),
        "report..v2.pdf"
    );
}

#[test]
fn part_file_path_includes_unique_entropy_and_short_length() {
    let dir = std::env::temp_dir();
    let p1 = part_file_path(&dir, 7);
    let p2 = part_file_path(&dir, 7);
    assert_ne!(p1, p2);
    let name1 = p1.file_name().unwrap().to_str().unwrap();
    assert!(name1.starts_with(".rcpart.7."));
    assert!(
        name1.len() < 64,
        "temp filename must stay < 64 bytes, got {} ({name1})",
        name1.len()
    );
}

#[test]
fn host_outgoing_is_capped_and_rejects_cross_map_duplicate_id() {
    let tmp = TempDirGuard::new("host_cap");
    let src = tmp.path().join("sample.bin");
    fs::write(&src, b"hello").unwrap();

    let mut host = FileHostEngine::new();
    // Start upload with id 10
    let up_start = FileWireMsg::UploadStart {
        id: 10,
        remote_dir: tmp.path().to_str().unwrap().to_string(),
        file_name: "up.bin".to_string(),
        total_bytes: 5,
        conflict_policy: ConflictPolicy::Fail,
    }
    .encode()
    .unwrap();
    host.handle_incoming(&up_start);
    let _ = host.poll_outgoing(4);
    assert_eq!(host.active_upload_count(), 1);

    // Starting download with same id 10 must be rejected across maps!
    let dl_start = FileWireMsg::DownloadStart {
        id: 10,
        remote_path: src.to_str().unwrap().to_string(),
    }
    .encode()
    .unwrap();
    host.handle_incoming(&dl_start);
    let frames = host.poll_outgoing(4);
    assert_eq!(frames.len(), 1);
    match FileWireMsg::decode(&frames[0]).unwrap() {
        FileWireMsg::DownloadMeta { id, ok, .. } => {
            assert_eq!(id, 10);
            assert!(!ok);
        }
        other => panic!("unexpected msg: {other:?}"),
    }
    assert_eq!(host.active_download_count(), 0);

    // Flood ListDir frames without polling -> outgoing capped at MAX_FILE_HOST_OUTGOING_FRAMES
    let list = FileWireMsg::ListDir {
        path: Some(tmp.path().to_str().unwrap().to_string()),
    }
    .encode()
    .unwrap();
    for _ in 0..(MAX_FILE_HOST_OUTGOING_FRAMES + 20) {
        host.handle_incoming(&list);
    }
    assert_eq!(host.outgoing.len(), MAX_FILE_HOST_OUTGOING_FRAMES);

    // Critical DownloadMeta/UploadDone must still be queued when outgoing is full of ListDirResp
    let dl = FileWireMsg::DownloadStart {
        id: 99,
        remote_path: tmp.path().join("missing.bin").to_str().unwrap().to_string(),
    }
    .encode()
    .unwrap();
    host.handle_incoming(&dl);
    assert_eq!(host.outgoing.len(), MAX_FILE_HOST_OUTGOING_FRAMES);
    let tail = host.outgoing.back().unwrap();
    assert!(matches!(
        FileWireMsg::decode(tail).unwrap(),
        FileWireMsg::DownloadMeta {
            id: 99,
            ok: false,
            ..
        }
    ));
}

#[test]
fn client_caps_active_transfers_and_prunes_finished_history() {
    let tmp = TempDirGuard::new("client_cap");
    let mut client = FileClientEngine::new();

    // Cap active downloads at MAX_CONCURRENT_CLIENT_TRANSFERS (16)
    for i in 0..MAX_CONCURRENT_CLIENT_TRANSFERS {
        let res = client.start_download(
            &format!("/remote/file_{i}.bin"),
            tmp.path().to_str().unwrap(),
        );
        assert!(res.is_ok());
    }
    assert!(client
        .start_download("/remote/overflow.bin", tmp.path().to_str().unwrap())
        .is_err());

    // Cancel them all, then generate > MAX_FINISHED_HISTORY finished transfers
    let ids: Vec<u64> = client.transfers().into_iter().map(|t| t.id).collect();
    for id in ids {
        client.cancel_transfer(id);
    }
    for i in 0..(MAX_FINISHED_HISTORY + 15) {
        let id = client
            .start_download(
                &format!("/remote/hist_{i}.bin"),
                tmp.path().to_str().unwrap(),
            )
            .unwrap();
        client.cancel_transfer(id);
    }
    assert_eq!(client.transfers().len(), MAX_FINISHED_HISTORY);
}

#[cfg(unix)]
#[test]
fn upload_local_read_error_emits_drainable_local_event() {
    let tmp = TempDirGuard::new("read_err");
    let mut client = FileClientEngine::new();
    // Opening a directory succeeds on Unix, but reading from it deterministically fails with EISDIR.
    let dir_handle = File::open(tmp.path()).unwrap();
    let id = 42;
    client.transfers.insert(
        id,
        TransferItem {
            id,
            name: "broken.bin".to_string(),
            direction: TransferDirection::Upload,
            status: TransferStatus::Active,
            total_bytes: 128,
            done_bytes: 0,
            from_path: tmp.path().to_string_lossy().into_owned(),
            to_path: "/remote/broken.bin".to_string(),
            error: None,
        },
    );
    client.uploads.insert(
        id,
        ClientActiveUpload {
            file: dir_handle,
            remote_dir: "/remote".to_string(),
            offset: 0,
            total_bytes: 128,
            acked: true,
            finish_sent: false,
            last_progress_emit_at: None,
            last_progress_emit_bytes: 0,
        },
    );

    let frames = client.poll_outgoing(4);
    assert_eq!(frames.len(), 1);
    assert_eq!(
        FileWireMsg::decode(&frames[0]).unwrap(),
        FileWireMsg::CancelTransfer { id }
    );

    let events = client.drain_local_events();
    assert_eq!(events.len(), 1);
    match &events[0] {
        FileEvent::TransferUpdated(item) => {
            assert_eq!(item.id, id);
            assert_eq!(item.status, TransferStatus::Failed);
            assert!(item.error.is_some());
        }
        other => panic!("unexpected event: {other:?}"),
    }
    assert!(client.drain_local_events().is_empty());
}

#[test]
fn wire_frame_roundtrip_and_bounds() {
    let chunk = FileWireMsg::UploadChunk {
        id: 42,
        offset: 65536,
        data: vec![0xAB; FILE_CHUNK_SIZE],
    };
    let encoded = chunk.encode().unwrap();
    assert!(encoded.len() <= MAX_FILE_WIRE_FRAME_BYTES);
    assert_eq!(FileWireMsg::decode(&encoded).unwrap(), chunk);

    let oversized = vec![0u8; MAX_FILE_WIRE_FRAME_BYTES + 1];
    assert!(FileWireMsg::decode(&oversized).is_err());

    let event = FileEvent::TransferUpdated(TransferItem {
        id: 1,
        name: "demo.bin".to_string(),
        direction: TransferDirection::Upload,
        status: TransferStatus::Done,
        total_bytes: 10,
        done_bytes: 10,
        from_path: "/a".to_string(),
        to_path: "/b".to_string(),
        error: None,
    });
    let json = serde_json::to_string(&event).unwrap();
    let parsed: FileEvent = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, event);
}

#[test]
fn local_and_remote_delete_and_rename_enforce_safety() {
    let base = std::env::temp_dir().join(format!("rc-file-del-ren-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let work = base.join("work");
    let outside = base.join("outside");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let file_a = work.join("alpha.txt");
    let outside_file = outside.join("keep.txt");
    fs::write(&file_a, b"hello").unwrap();
    fs::write(&outside_file, b"keep").unwrap();

    #[cfg(unix)]
    {
        let link_to_outside = work.join("out-link");
        std::os::unix::fs::symlink(&outside, &link_to_outside).unwrap();
        // Deleting symlink removes only link, never target dir or outside_file!
        delete_local_path(link_to_outside.to_str().unwrap()).unwrap();
        assert!(!link_to_outside.exists());
        assert!(outside_file.exists());
    }

    // Root, home-dir & traversal rejection
    assert!(delete_local_path("/").is_err());
    assert!(delete_local_path("~/").is_err());
    assert!(rename_local_path("/", "root").is_err());
    assert!(rename_local_path("~/", "home").is_err());
    assert!(rename_local_path(file_a.to_str().unwrap(), "../escape").is_err());

    // Remote client <-> host roundtrip for rename + delete
    let mut client = FileClientEngine::new();
    let mut host = FileHostEngine::new();
    client.request_rename(file_a.to_str().unwrap().to_string(), "beta.txt".to_string());
    for frame in client.poll_outgoing(8) {
        host.handle_incoming(&frame);
    }
    let mut events = Vec::new();
    for frame in host.poll_outgoing(8) {
        events.extend(client.handle_incoming(&frame));
    }
    let renamed_path = match &events[0] {
        FileEvent::RenameResult {
            ok: true,
            new_path: Some(p),
            ..
        } => p.clone(),
        other => panic!("expected RenameResult ok, got {other:?}"),
    };
    assert!(Path::new(&renamed_path).exists());
    assert!(!file_a.exists());

    // Reject overwriting another existing file
    let existing = work.join("occupied.txt");
    fs::write(&existing, b"x").unwrap();
    assert!(rename_local_path(&renamed_path, "occupied.txt").is_err());

    // Remote delete
    client.request_delete(renamed_path.clone());
    for frame in client.poll_outgoing(8) {
        host.handle_incoming(&frame);
    }
    let mut del_events = Vec::new();
    for frame in host.poll_outgoing(8) {
        del_events.extend(client.handle_incoming(&frame));
    }
    match &del_events[0] {
        FileEvent::DeleteResult { ok: true, .. } => {}
        other => panic!("expected DeleteResult ok, got {other:?}"),
    }
    assert!(!Path::new(&renamed_path).exists());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn host_upload_uses_default_receive_dir_when_remote_dir_empty_and_honors_explicit_dir() {
    let base = std::env::temp_dir().join(format!(
        "rc-file-default-recv-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&base);
    let default_recv = base.join("nested").join("Download");
    let updated_recv = base.join("updated_recv");
    let explicit_dir = base.join("explicit");
    fs::create_dir_all(&explicit_dir).unwrap();

    let mut host = FileHostEngine::new().with_default_receive_dir(Some(default_recv.clone()));

    let run_upload =
        |host: &mut FileHostEngine, id: u64, remote_dir: &str, name: &str, data: &[u8]| {
            let frames = [
                FileWireMsg::UploadStart {
                    id,
                    remote_dir: remote_dir.to_string(),
                    file_name: name.to_string(),
                    total_bytes: data.len() as u64,
                    conflict_policy: ConflictPolicy::Fail,
                }
                .encode()
                .unwrap(),
                FileWireMsg::UploadChunk {
                    id,
                    offset: 0,
                    data: data.to_vec(),
                }
                .encode()
                .unwrap(),
                FileWireMsg::UploadFinish { id }.encode().unwrap(),
            ];
            for f in frames {
                host.handle_incoming(&f);
            }
            let out = host.poll_outgoing(16);
            let mut saw_ack = false;
            let mut saw_done = false;
            for f in out {
                match FileWireMsg::decode(&f).unwrap() {
                    FileWireMsg::UploadAck {
                        id: ack_id,
                        ok,
                        error,
                    } if ack_id == id => {
                        assert!(ok, "UploadAck failed: {error:?}");
                        saw_ack = true;
                    }
                    FileWireMsg::UploadDone {
                        id: done_id,
                        ok,
                        error,
                        ..
                    } if done_id == id => {
                        assert!(ok, "UploadDone failed: {error:?}");
                        saw_done = true;
                    }
                    _ => {}
                }
            }
            assert!(
                saw_ack && saw_done,
                "expected UploadAck + UploadDone for id={id}"
            );
        };

    // 1) Empty remote_dir auto-creates default_receive_dir and writes there
    assert!(!default_recv.exists());
    run_upload(&mut host, 1, "", "auto.txt", b"hello-default");
    assert_eq!(
        fs::read(default_recv.join("auto.txt")).unwrap(),
        b"hello-default"
    );

    // 2) Explicit remote_dir is still honored instead of default_receive_dir
    run_upload(
        &mut host,
        2,
        explicit_dir.to_str().unwrap(),
        "explicit.txt",
        b"hello-explicit",
    );
    assert_eq!(
        fs::read(explicit_dir.join("explicit.txt")).unwrap(),
        b"hello-explicit"
    );
    assert!(!default_recv.join("explicit.txt").exists());

    // 3) Dynamic set_default_receive_dir applies to subsequent empty remote_dir uploads
    host.set_default_receive_dir(Some(updated_recv.clone()));
    run_upload(&mut host, 3, "   ", "dynamic.txt", b"hello-updated");
    assert_eq!(
        fs::read(updated_recv.join("dynamic.txt")).unwrap(),
        b"hello-updated"
    );

    // 4) Empty PathBuf is treated as None (falls back cleanly instead of failing create_dir_all(""))
    let host_empty = FileHostEngine::new().with_default_receive_dir(Some(PathBuf::new()));
    assert_eq!(host_empty.default_receive_dir, None);

    // 5) Relative or '..' default_receive_dir is rejected with UploadAck { ok: false } without creating dirs
    for (tx_id, bad_dir) in [
        (4u64, PathBuf::from("relative/unsafe_dir")),
        (5u64, base.join("..").join("escape_dir")),
    ] {
        let mut bad_host = FileHostEngine::new().with_default_receive_dir(Some(bad_dir));
        let start = FileWireMsg::UploadStart {
            id: tx_id,
            remote_dir: String::new(),
            file_name: "bad.txt".to_string(),
            total_bytes: 3,
            conflict_policy: ConflictPolicy::Fail,
        }
        .encode()
        .unwrap();
        bad_host.handle_incoming(&start);
        let out = bad_host.poll_outgoing(4);
        assert_eq!(out.len(), 1);
        match FileWireMsg::decode(&out[0]).unwrap() {
            FileWireMsg::UploadAck {
                id,
                ok: false,
                error: Some(err),
            } => {
                assert_eq!(id, tx_id);
                assert!(err.contains("absolute path"), "unexpected err: {err}");
            }
            other => panic!("expected rejected UploadAck, got {other:?}"),
        }
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn client_abort_all_active_cleans_rcpart_releases_handles_and_clears_outgoing() {
    let base = std::env::temp_dir().join(format!(
        "rc-tools-abort-all-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let src_dir = base.join("src");
    let dst_dir = base.join("dst");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&dst_dir).unwrap();
    let src_file = src_dir.join("sample.bin");
    fs::write(&src_file, vec![0xABu8; 4096]).unwrap();

    let mut client = FileClientEngine::new();
    let up_id = client
        .start_upload(src_file.to_str().unwrap(), dst_dir.to_str().unwrap())
        .expect("start_upload");
    let dl_id = client
        .start_download(src_file.to_str().unwrap(), dst_dir.to_str().unwrap())
        .expect("start_download");

    // 模拟远端下发 DownloadMeta + 首块数据，在 dst_dir 创建真实的 `.rcpart` 临时文件。
    let meta = FileWireMsg::DownloadMeta {
        id: dl_id,
        file_name: "sample.bin".to_string(),
        total_bytes: 4096,
        ok: true,
        error: None,
    }
    .encode()
    .unwrap();
    let chunk = FileWireMsg::DownloadChunk {
        id: dl_id,
        offset: 0,
        data: vec![0xCDu8; 512],
    }
    .encode()
    .unwrap();
    let _ = client.handle_incoming(&meta);
    let _ = client.handle_incoming(&chunk);
    let part_files_before: Vec<_> = fs::read_dir(&dst_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".rcpart"))
        .collect();
    assert_eq!(
        part_files_before.len(),
        1,
        "download must have created an in-flight .rcpart file"
    );

    let evs = client.abort_all_active("permission revoked");
    assert_eq!(evs.len(), 2, "both upload and download must emit Failed");
    for item in client.transfers() {
        assert!(item.id == up_id || item.id == dl_id);
        assert_eq!(item.status, TransferStatus::Failed);
        assert_eq!(item.error.as_deref(), Some("permission revoked"));
    }
    assert!(
        client.poll_outgoing(16).is_empty(),
        "abort_all_active must clear outgoing queue without sending CancelTransfer"
    );
    let part_files_after: Vec<_> = fs::read_dir(&dst_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".rcpart"))
        .collect();
    assert!(
        part_files_after.is_empty(),
        "abort_all_active must delete in-flight .rcpart temp files"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn unicode_case_only_change_matches_ntfs_upcase_semantics() {
    assert!(is_unicode_case_only_change("Foo.txt", "foo.txt"));
    assert!(is_unicode_case_only_change("Ä.txt", "ä.txt"));
    assert!(is_unicode_case_only_change("Σ.txt", "ς.txt"));
    assert!(!is_unicode_case_only_change("Foo", "bar"));
    assert!(!is_unicode_case_only_change("ß.txt", "SS.txt"));
    assert!(!is_unicode_case_only_change("abc", "abcd"));
}

#[test]
fn rename_case_only_and_same_dir_entry_safety_checks() {
    let tmp = TempDirGuard::new("rename_case");
    let dir = tmp.path();

    // 1. 不同文件（不同 inode）：即便仅大小写差异，直接调用辅助函数也必须返回 false（拒绝覆盖）。
    #[cfg(unix)]
    {
        let file_a = dir.join("alpha_one.txt");
        let file_b = dir.join("beta_two.txt");
        fs::write(&file_a, b"aaa").unwrap();
        fs::write(&file_b, b"bbb").unwrap();
        let meta_a = fs::symlink_metadata(&file_a).unwrap();
        let meta_b = fs::symlink_metadata(&file_b).unwrap();
        assert!(
            !is_same_dir_entry_for_rename(dir, "alpha_one.txt", "ALPHA_ONE.TXT", &meta_a, &meta_b),
            "distinct inodes must never be treated as the same directory entry"
        );
    }

    // 2. 同目录硬链接 Foo 与 BAR（共享同一 inode，nlink >= 2）：
    //    - Foo -> bar 必须返回 false（封死 APFS 同目录硬链接绕过）；
    //    - Foo -> BAR 必须返回 false（双精确名同时存在）；
    //    - Foo -> foo 允许（同一条目的纯大小写变更）。
    let hl_foo = dir.join("Foo");
    let hl_bar = dir.join("BAR");
    fs::write(&hl_foo, b"hardlink-data").unwrap();
    fs::hard_link(&hl_foo, &hl_bar).unwrap();
    let meta_foo = fs::symlink_metadata(&hl_foo).unwrap();
    let meta_bar = fs::symlink_metadata(&hl_bar).unwrap();
    assert!(
        !is_same_dir_entry_for_rename(dir, "Foo", "bar", &meta_foo, &meta_bar),
        "hardlinks Foo/BAR in same dir must reject rename Foo -> bar"
    );
    assert!(
        !is_same_dir_entry_for_rename(dir, "Foo", "BAR", &meta_foo, &meta_bar),
        "hardlinks Foo/BAR in same dir must reject rename Foo -> BAR"
    );
    assert!(
        is_same_dir_entry_for_rename(dir, "Foo", "foo", &meta_foo, &meta_foo),
        "case-only rename Foo -> foo without exact sibling 'foo' must be allowed"
    );
    // 在不区分大小写文件系统（如 macOS APFS）上，真实调用 rename_local_path("Foo", "bar") 也必须报错！
    if fs::symlink_metadata(dir.join("bar")).is_ok() {
        assert!(
            rename_local_path(hl_foo.to_str().unwrap(), "bar").is_err(),
            "rename_local_path must reject Foo -> bar when hardlink BAR exists in same dir"
        );
    }

    // 3. 跨目录硬链接（本目录内仅 1 条共享该 inode）：应识别为同一条目并允许改大小写。
    let other_dir = dir.join("other");
    fs::create_dir(&other_dir).unwrap();
    let cross_a = dir.join("Cross.txt");
    fs::write(&cross_a, b"cross").unwrap();
    fs::hard_link(&cross_a, other_dir.join("Elsewhere.txt")).unwrap();
    let meta_cross = fs::symlink_metadata(&cross_a).unwrap();
    assert!(is_same_dir_entry_for_rename(
        dir,
        "Cross.txt",
        "cross.txt",
        &meta_cross,
        &meta_cross
    ));

    // 4. 大小写敏感文件系统验证：同时存在 CaseA.txt 与 casea.txt 时，rename 必须报错且不覆盖后者。
    let case_upper = dir.join("CaseA.txt");
    let case_lower = dir.join("casea.txt");
    fs::write(&case_upper, b"upper").unwrap();
    if fs::symlink_metadata(&case_lower).is_err() {
        // 大小写敏感 FS
        fs::write(&case_lower, b"lower").unwrap();
        assert!(
            rename_local_path(case_upper.to_str().unwrap(), "casea.txt").is_err(),
            "case-sensitive FS must reject overwriting existing casea.txt"
        );
        assert_eq!(fs::read(&case_lower).unwrap(), b"lower");
        assert_eq!(fs::read(&case_upper).unwrap(), b"upper");
    }

    // 5. 悬空符号链接纯大小写重命名必须成功。
    #[cfg(unix)]
    {
        let dangling = dir.join("DanglingLink");
        std::os::unix::fs::symlink(dir.join("does-not-exist-target"), &dangling).unwrap();
        let renamed = rename_local_path(dangling.to_str().unwrap(), "danglinglink")
            .expect("case-only rename of dangling symlink must succeed");
        let renamed_meta = fs::symlink_metadata(&renamed).unwrap();
        assert!(renamed_meta.file_type().is_symlink());
    }

    // 6. 非 ASCII 纯大小写重命名 Ä.txt -> ä.txt 必须成功并保留内容。
    let non_ascii = dir.join("Ä.txt");
    fs::write(&non_ascii, b"umlaut-content").unwrap();
    let renamed_umlaut = rename_local_path(non_ascii.to_str().unwrap(), "ä.txt")
        .expect("case-only rename of non-ASCII filename must succeed");
    assert_eq!(fs::read(&renamed_umlaut).unwrap(), b"umlaut-content");
}

#[test]
fn host_and_client_cancel_flag_aborts_before_atomic_rename_and_cleans_rcpart() {
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    let tmp = TempDirGuard::new("cancel_flag");
    let dir = tmp.path();

    // 1. Host 上传端：cancel_flag 置位后，UploadFinish 在 sync_all() 之后、fs::rename() 之前中止并清理 .rcpart。
    let host_target = dir.join("host_target.bin");
    fs::write(&host_target, b"keep-host-original").unwrap();

    let host_cancel = Arc::new(AtomicBool::new(false));
    let mut host = FileHostEngine::new().with_cancel_flag(Arc::clone(&host_cancel));
    let up_start = FileWireMsg::UploadStart {
        id: 1,
        remote_dir: dir.to_str().unwrap().to_string(),
        file_name: "host_target.bin".to_string(),
        total_bytes: 12,
        conflict_policy: ConflictPolicy::Overwrite,
    }
    .encode()
    .unwrap();
    let up_chunk = FileWireMsg::UploadChunk {
        id: 1,
        offset: 0,
        data: b"overwrite-me".to_vec(),
    }
    .encode()
    .unwrap();
    let up_finish = FileWireMsg::UploadFinish { id: 1 }.encode().unwrap();

    host.handle_incoming(&up_start);
    host.handle_incoming(&up_chunk);
    let _ = host.poll_outgoing(8);

    // 确认 .rcpart 临时文件存在。
    assert_eq!(
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".rcpart"))
            .count(),
        1
    );

    host_cancel.store(true, Ordering::Release);
    host.handle_incoming(&up_finish);
    let host_out = host.poll_outgoing(8);
    assert!(host_out.iter().any(|f| matches!(
        FileWireMsg::decode(f).unwrap(),
        FileWireMsg::UploadDone {
            id: 1,
            ok: false,
            error: Some(_),
            ..
        }
    )));
    // 原目标文件完好无损，且 .rcpart 已被清理。
    assert_eq!(fs::read(&host_target).unwrap(), b"keep-host-original");
    assert_eq!(
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".rcpart"))
            .count(),
        0
    );

    // 2. Client 下载端：cancel_flag 置位后，DownloadFinish 在 sync_all() 之后、fs::rename() 之前中止并清理 .rcpart。
    let client_target = dir.join("client_target.bin");
    fs::write(&client_target, b"keep-client-original").unwrap();

    let client_cancel = Arc::new(AtomicBool::new(false));
    let mut client = FileClientEngine::new().with_cancel_flag(Arc::clone(&client_cancel));
    let dl_id = client
        .start_download_with_policy(
            "/remote/client_target.bin",
            dir.to_str().unwrap(),
            ConflictPolicy::Overwrite,
        )
        .unwrap();
    let dl_meta = FileWireMsg::DownloadMeta {
        id: dl_id,
        file_name: "client_target.bin".to_string(),
        total_bytes: 12,
        ok: true,
        error: None,
    }
    .encode()
    .unwrap();
    let dl_chunk = FileWireMsg::DownloadChunk {
        id: dl_id,
        offset: 0,
        data: b"overwrite-dl".to_vec(),
    }
    .encode()
    .unwrap();
    let dl_finish = FileWireMsg::DownloadFinish { id: dl_id }.encode().unwrap();

    let _ = client.handle_incoming(&dl_meta);
    let _ = client.handle_incoming(&dl_chunk);
    assert_eq!(
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".rcpart"))
            .count(),
        1
    );

    client_cancel.store(true, Ordering::Release);
    let evs = client.handle_incoming(&dl_finish);
    assert!(evs.iter().any(|ev| matches!(
        ev,
        FileEvent::TransferUpdated(item)
            if item.id == dl_id && item.status == TransferStatus::Failed
    )));
    assert_eq!(fs::read(&client_target).unwrap(), b"keep-client-original");
    assert_eq!(
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".rcpart"))
            .count(),
        0
    );
}

#[test]
fn file_wire_extract_transfer_info_covers_all_variants_and_rejects_malformed() {
    let cases = vec![
        (FileWireMsg::ListDir { path: None }, None, None),
        (
            FileWireMsg::ListDirResp {
                path: "/".into(),
                entries: Vec::new(),
                error: None,
            },
            None,
            None,
        ),
        (
            FileWireMsg::Mkdir {
                parent: "/".into(),
                name: "a".into(),
            },
            None,
            None,
        ),
        (FileWireMsg::Delete { path: "/a".into() }, None, None),
        (
            FileWireMsg::Rename {
                path: "/a".into(),
                new_name: "b".into(),
            },
            None,
            None,
        ),
        (
            FileWireMsg::UploadStart {
                id: 11,
                remote_dir: "/tmp".into(),
                file_name: "f.bin".into(),
                total_bytes: 128,
                conflict_policy: ConflictPolicy::Fail,
            },
            Some((11, Some(TransferDirection::Upload))),
            Some((11, TransferDirection::Upload)),
        ),
        (
            FileWireMsg::UploadAck {
                id: 12,
                ok: true,
                error: None,
            },
            Some((12, Some(TransferDirection::Upload))),
            None,
        ),
        (
            FileWireMsg::UploadChunk {
                id: 13,
                offset: 64,
                data: vec![0xAA; 4096],
            },
            Some((13, Some(TransferDirection::Upload))),
            None,
        ),
        (
            FileWireMsg::UploadFinish { id: 14 },
            Some((14, Some(TransferDirection::Upload))),
            None,
        ),
        (
            FileWireMsg::UploadDone {
                id: 15,
                ok: false,
                error: Some("err".into()),
                final_name: None,
            },
            Some((15, Some(TransferDirection::Upload))),
            None,
        ),
        (
            FileWireMsg::DownloadStart {
                id: 21,
                remote_path: "/tmp/f.bin".into(),
            },
            Some((21, Some(TransferDirection::Download))),
            Some((21, TransferDirection::Download)),
        ),
        (
            FileWireMsg::DownloadMeta {
                id: 22,
                file_name: "f.bin".into(),
                total_bytes: 128,
                ok: true,
                error: None,
            },
            Some((22, Some(TransferDirection::Download))),
            None,
        ),
        (
            FileWireMsg::DownloadChunk {
                id: 23,
                offset: 0,
                data: vec![0xBB; 4096],
            },
            Some((23, Some(TransferDirection::Download))),
            None,
        ),
        (
            FileWireMsg::DownloadFinish { id: 24 },
            Some((24, Some(TransferDirection::Download))),
            None,
        ),
        (
            FileWireMsg::CancelTransfer { id: 31 },
            Some((31, None)),
            None,
        ),
    ];

    for (msg, expected_info, expected_start) in cases {
        let encoded = msg.encode().expect("encode wire msg");
        assert_eq!(FileWireMsg::extract_transfer_info(&encoded), expected_info);
        assert_eq!(
            FileWireMsg::extract_transfer_start(&encoded),
            expected_start
        );
    }

    // 截断、超限、未知帧类型、控制帧带尾随载荷均返回 None。
    assert_eq!(FileWireMsg::extract_transfer_info(&[]), None);
    assert_eq!(FileWireMsg::extract_transfer_info(&[1, 0, 0, 0]), None);
    assert_eq!(FileWireMsg::extract_transfer_info(&[9, 0, 0, 0, 0]), None);
    let mut trailing_ctrl = FileWireMsg::UploadFinish { id: 1 }.encode().unwrap();
    trailing_ctrl.push(0xFF);
    assert_eq!(FileWireMsg::extract_transfer_info(&trailing_ctrl), None);
    let oversized = vec![2u8; MAX_FILE_WIRE_FRAME_BYTES + 1];
    assert_eq!(FileWireMsg::extract_transfer_info(&oversized), None);

    // extract_abort_notification_id 仅匹配 CancelTransfer 与 UploadDone(ok=false)。
    assert_eq!(
        FileWireMsg::extract_abort_notification_id(
            &FileWireMsg::CancelTransfer { id: 42 }.encode().unwrap()
        ),
        Some(42)
    );
    assert_eq!(
        FileWireMsg::extract_abort_notification_id(
            &FileWireMsg::UploadDone {
                id: 43,
                ok: false,
                error: Some("overflow".into()),
                final_name: None,
            }
            .encode()
            .unwrap()
        ),
        Some(43)
    );
    assert_eq!(
        FileWireMsg::extract_abort_notification_id(
            &FileWireMsg::UploadDone {
                id: 44,
                ok: true,
                error: None,
                final_name: None,
            }
            .encode()
            .unwrap()
        ),
        None
    );
    assert_eq!(
        FileWireMsg::extract_abort_notification_id(
            &FileWireMsg::DownloadChunk {
                id: 45,
                offset: 0,
                data: vec![1, 2, 3],
            }
            .encode()
            .unwrap()
        ),
        None
    );
    assert_eq!(FileWireMsg::extract_abort_notification_id(&[]), None);
}

#[test]
fn file_host_engine_active_ids_track_uploads_and_downloads_accurately() {
    let tmp = TempDirGuard::new("host-active-ids");
    let src_file = tmp.path().join("src.bin");
    fs::write(&src_file, vec![0x5Au8; 1024]).unwrap();

    let mut host = FileHostEngine::new();
    assert!(host.active_upload_ids().is_empty());
    assert!(host.active_download_ids().is_empty());

    host.handle_incoming(
        &FileWireMsg::UploadStart {
            id: 7,
            remote_dir: tmp.path().to_str().unwrap().to_string(),
            file_name: "up.bin".to_string(),
            total_bytes: 16,
            conflict_policy: ConflictPolicy::Fail,
        }
        .encode()
        .unwrap(),
    );
    host.handle_incoming(
        &FileWireMsg::DownloadStart {
            id: 9,
            remote_path: src_file.to_str().unwrap().to_string(),
        }
        .encode()
        .unwrap(),
    );
    assert_eq!(host.active_upload_ids(), vec![7]);
    assert_eq!(host.active_download_ids(), vec![9]);

    host.handle_incoming(&FileWireMsg::CancelTransfer { id: 7 }.encode().unwrap());
    assert!(host.active_upload_ids().is_empty());
    assert_eq!(host.active_download_ids(), vec![9]);

    // 排空下载直至 DownloadFinish，active_download_ids 应随之清零。
    for _ in 0..8 {
        let _ = host.poll_outgoing(4);
    }
    assert!(host.active_download_ids().is_empty());
}

#[test]
fn conflict_policy_wire_backwards_compat_and_auto_rename_name_max() {
    // 1. 旧端 JSON 省略 conflict_policy / final_name 时向后兼容解码为 Fail / None。
    let legacy_start_json =
        br#"{"k":"upload_start","id":1,"remote_dir":"/tmp","file_name":"a.txt","total_bytes":5}"#;
    let mut legacy_start = vec![1u8];
    legacy_start.extend_from_slice(&(legacy_start_json.len() as u32).to_le_bytes());
    legacy_start.extend_from_slice(legacy_start_json);
    assert_eq!(
        FileWireMsg::decode(&legacy_start).unwrap(),
        FileWireMsg::UploadStart {
            id: 1,
            remote_dir: "/tmp".to_string(),
            file_name: "a.txt".to_string(),
            total_bytes: 5,
            conflict_policy: ConflictPolicy::Fail,
        }
    );

    let legacy_done_json = br#"{"k":"upload_done","id":1,"ok":true,"error":null}"#;
    let mut legacy_done = vec![1u8];
    legacy_done.extend_from_slice(&(legacy_done_json.len() as u32).to_le_bytes());
    legacy_done.extend_from_slice(legacy_done_json);
    assert_eq!(
        FileWireMsg::decode(&legacy_done).unwrap(),
        FileWireMsg::UploadDone {
            id: 1,
            ok: true,
            error: None,
            final_name: None,
        }
    );

    // 2. AutoRename 候选名规则与 POSIX NAME_MAX (255 字节) + UTF-8 字符边界。
    assert_eq!(build_auto_rename_candidate(".env", 1), ".env (1)");
    assert_eq!(
        build_auto_rename_candidate(".env.local", 2),
        ".env (2).local"
    );
    assert_eq!(
        build_auto_rename_candidate("archive.tar.gz", 1),
        "archive.tar (1).gz"
    );
    assert_eq!(build_auto_rename_candidate("readme", 3), "readme (3)");
    assert_eq!(build_auto_rename_candidate("file.", 1), "file. (1)");

    let long_ascii = format!("{}.txt", "a".repeat(251));
    assert_eq!(long_ascii.len(), 255);
    let renamed_ascii = build_auto_rename_candidate(&long_ascii, 99);
    assert!(renamed_ascii.len() <= 255);
    assert!(renamed_ascii.ends_with(" (99).txt"));
    assert!(validate_single_name(&renamed_ascii).is_ok());

    let long_utf8 = format!("{}.log", "中".repeat(83));
    assert_eq!(long_utf8.len(), 83 * 3 + 4);
    let renamed_utf8 = build_auto_rename_candidate(&long_utf8, 123);
    assert!(renamed_utf8.len() <= 255);
    assert!(renamed_utf8.ends_with(" (123).log"));
    assert!(validate_single_name(&renamed_utf8).is_ok());
}

#[test]
fn upload_and_download_conflict_policies_fail_overwrite_autorename_and_toctou() {
    let local = TempDirGuard::new("conflict_local");
    let remote = TempDirGuard::new("conflict_remote");

    let src_file = local.path().join("report.txt");
    fs::write(&src_file, b"new-upload-body").unwrap();
    let existing_remote = remote.path().join("report.txt");
    fs::write(&existing_remote, b"original-remote").unwrap();

    let mut client = FileClientEngine::new();
    let mut host = FileHostEngine::new();

    // 1) 上传默认 Fail 前检：Host 在 UploadStart 阶段直接拒绝，不建 .rcpart，不覆盖原文件。
    let fail_id = client
        .start_upload(src_file.to_str().unwrap(), remote.path().to_str().unwrap())
        .unwrap();
    for f in client.poll_outgoing(4) {
        host.handle_incoming(&f);
    }
    assert_eq!(host.active_upload_count(), 0);
    let acks = host.poll_outgoing(4);
    assert_eq!(acks.len(), 1);
    let mut saw_conflict = false;
    for ev in client.handle_incoming(&acks[0]) {
        if let FileEvent::TransferUpdated(item) = ev {
            if item.id == fail_id {
                assert_eq!(item.status, TransferStatus::Failed);
                assert!(item
                    .error
                    .as_deref()
                    .is_some_and(|e| e.starts_with(FILE_CONFLICT_ERROR_PREFIX)));
                saw_conflict = true;
            }
        }
    }
    assert!(saw_conflict);
    assert_eq!(fs::read(&existing_remote).unwrap(), b"original-remote");

    // 2) 上传 Fail 完成期 TOCTOU：启动时目标不存在，落盘前并发创建同名文件 -> 拒绝覆盖且清理 .rcpart。
    let race_src = local.path().join("race.txt");
    fs::write(&race_src, b"race-upload").unwrap();
    let race_id = client
        .start_upload(race_src.to_str().unwrap(), remote.path().to_str().unwrap())
        .unwrap();
    let start_f = client.poll_outgoing(1);
    host.handle_incoming(&start_f[0]);
    let ack_f = host.poll_outgoing(1);
    let _ = client.handle_incoming(&ack_f[0]);
    // 传输进行中：远端并发冒出同名文件。
    let race_target = remote.path().join("race.txt");
    fs::write(&race_target, b"concurrent-winner").unwrap();
    for f in client.poll_outgoing(8) {
        host.handle_incoming(&f);
    }
    let done_f = host.poll_outgoing(8);
    assert!(done_f.iter().any(|f| matches!(
        FileWireMsg::decode(f).unwrap(),
        FileWireMsg::UploadDone {
            id,
            ok: false,
            error: Some(ref err),
            final_name: None,
        } if id == race_id && err.starts_with(FILE_CONFLICT_ERROR_PREFIX)
    )));
    assert_eq!(fs::read(&race_target).unwrap(), b"concurrent-winner");
    assert_eq!(
        fs::read_dir(remote.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".rcpart"))
            .count(),
        0
    );

    // 3) 上传 AutoRename：自动落盘为 report (1).txt，并更新 Client TransferItem.name / to_path。
    let rename_id = client
        .start_upload_with_policy(
            src_file.to_str().unwrap(),
            remote.path().to_str().unwrap(),
            ConflictPolicy::AutoRename,
        )
        .unwrap();
    for _ in 0..8 {
        for f in client.poll_outgoing(8) {
            host.handle_incoming(&f);
        }
        for f in host.poll_outgoing(8) {
            let _ = client.handle_incoming(&f);
        }
    }
    assert_eq!(fs::read(&existing_remote).unwrap(), b"original-remote");
    assert_eq!(
        fs::read(remote.path().join("report (1).txt")).unwrap(),
        b"new-upload-body"
    );
    let renamed_item = client
        .transfers()
        .into_iter()
        .find(|t| t.id == rename_id)
        .unwrap();
    assert_eq!(renamed_item.status, TransferStatus::Done);
    assert_eq!(renamed_item.name, "report (1).txt");
    assert!(renamed_item.to_path.ends_with("/report (1).txt"));

    // 4) 恶意 UploadDone.final_name 包含路径穿越时被客户端忽略。
    let evil_src = local.path().join("safe.txt");
    fs::write(&evil_src, b"ok").unwrap();
    let evil_id = client
        .start_upload_with_policy(
            evil_src.to_str().unwrap(),
            "/remote/dir",
            ConflictPolicy::AutoRename,
        )
        .unwrap();
    let _ = client.poll_outgoing(4);
    let evil_done = FileWireMsg::UploadDone {
        id: evil_id,
        ok: true,
        error: None,
        final_name: Some("../escape.txt".to_string()),
    }
    .encode()
    .unwrap();
    let _ = client.handle_incoming(&evil_done);
    let safe_item = client
        .transfers()
        .into_iter()
        .find(|t| t.id == evil_id)
        .unwrap();
    assert_eq!(safe_item.name, "safe.txt");
    assert_eq!(safe_item.to_path, "/remote/dir/safe.txt");

    // 5) 上传 Overwrite：显式覆盖已有文件。
    let ov_id = client
        .start_upload_with_policy(
            src_file.to_str().unwrap(),
            remote.path().to_str().unwrap(),
            ConflictPolicy::Overwrite,
        )
        .unwrap();
    for _ in 0..8 {
        for f in client.poll_outgoing(8) {
            host.handle_incoming(&f);
        }
        for f in host.poll_outgoing(8) {
            let _ = client.handle_incoming(&f);
        }
    }
    assert_eq!(fs::read(&existing_remote).unwrap(), b"new-upload-body");
    assert_eq!(
        client
            .transfers()
            .into_iter()
            .find(|t| t.id == ov_id)
            .unwrap()
            .status,
        TransferStatus::Done
    );

    // 6) 下载默认 Fail 前检：直接返回 Err，不发 DownloadStart/CancelTransfer，不插 TransferItem。
    let dl_err = client
        .start_download(
            existing_remote.to_str().unwrap(),
            local.path().to_str().unwrap(),
        )
        .unwrap_err();
    assert!(dl_err.starts_with(FILE_CONFLICT_ERROR_PREFIX));
    assert!(client.poll_outgoing(4).is_empty());

    // 7) 下载 Fail 的 DownloadMeta 期 TOCTOU：发 CancelTransfer，标 Failed，不建 .rcpart。
    let meta_race_remote = remote.path().join("meta_race.txt");
    fs::write(&meta_race_remote, b"remote-meta-race").unwrap();
    let dl_meta_race_id = client
        .start_download(
            meta_race_remote.to_str().unwrap(),
            local.path().to_str().unwrap(),
        )
        .unwrap();
    let _ = client.poll_outgoing(4);
    fs::write(local.path().join("meta_race.txt"), b"local-winner").unwrap();
    let meta_frame = FileWireMsg::DownloadMeta {
        id: dl_meta_race_id,
        file_name: "meta_race.txt".to_string(),
        total_bytes: 16,
        ok: true,
        error: None,
    }
    .encode()
    .unwrap();
    let meta_evs = client.handle_incoming(&meta_frame);
    assert!(meta_evs.iter().any(|ev| matches!(
        ev,
        FileEvent::TransferUpdated(it)
            if it.id == dl_meta_race_id
                && it.status == TransferStatus::Failed
                && it.error.as_deref().is_some_and(|e| e.starts_with(FILE_CONFLICT_ERROR_PREFIX))
    )));
    let cancel_out = client.poll_outgoing(4);
    assert_eq!(cancel_out.len(), 1);
    assert_eq!(
        FileWireMsg::decode(&cancel_out[0]).unwrap(),
        FileWireMsg::CancelTransfer {
            id: dl_meta_race_id
        }
    );
    assert_eq!(
        fs::read(local.path().join("meta_race.txt")).unwrap(),
        b"local-winner"
    );

    // 8) 下载 AutoRename：自动落盘为 report (1).txt 并更新 TransferItem。
    let dl_rename_id = client
        .start_download_with_policy(
            existing_remote.to_str().unwrap(),
            local.path().to_str().unwrap(),
            ConflictPolicy::AutoRename,
        )
        .unwrap();
    for _ in 0..8 {
        for f in client.poll_outgoing(8) {
            host.handle_incoming(&f);
        }
        for f in host.poll_outgoing(8) {
            let _ = client.handle_incoming(&f);
        }
    }
    assert_eq!(
        fs::read(local.path().join("report (1).txt")).unwrap(),
        b"new-upload-body"
    );
    let dl_item = client
        .transfers()
        .into_iter()
        .find(|t| t.id == dl_rename_id)
        .unwrap();
    assert_eq!(dl_item.status, TransferStatus::Done);
    assert_eq!(dl_item.name, "report (1).txt");
    assert!(dl_item.to_path.ends_with("report (1).txt"));
}

#[test]
fn upload_and_download_progress_events_are_symmetric_and_time_throttled() {
    let local = TempDirGuard::new("progress_local");
    let remote = TempDirGuard::new("progress_remote");

    // 10 个 64 KiB 分块（640 KiB），在 < 100ms 内连续推送时单路只应产出 1 次中间进度 + 1 次终态 Done。
    let body = vec![0x7Au8; FILE_CHUNK_SIZE * 10];
    let up_src = local.path().join("burst_up.bin");
    fs::write(&up_src, &body).unwrap();

    let mut client = FileClientEngine::new();
    let mut host = FileHostEngine::new();

    let up_id = client
        .start_upload(up_src.to_str().unwrap(), remote.path().to_str().unwrap())
        .unwrap();
    let start_f = client.poll_outgoing(1);
    host.handle_incoming(&start_f[0]);
    let ack_f = host.poll_outgoing(1);
    let _ = client.handle_incoming(&ack_f[0]);

    // 先发送 5 块（瞬时完成）-> local_events 严格只产出 1 条中间进度事件。
    let first_batch = client.poll_outgoing(5);
    assert_eq!(first_batch.len(), 5);
    for f in &first_batch {
        host.handle_incoming(f);
    }
    let first_evs = client.drain_local_events();
    assert_eq!(
        first_evs.len(),
        1,
        "burst of 5 upload chunks within 100ms must coalesce to 1 progress event"
    );
    assert!(matches!(
        &first_evs[0],
        FileEvent::TransferUpdated(item)
            if item.id == up_id && item.status == TransferStatus::Active && item.done_bytes > 0
    ));

    // 等待超过 100ms 节流窗口后再发剩余 5 块 + UploadFinish -> 再产出 1 条中间进度事件。
    std::thread::sleep(std::time::Duration::from_millis(110));
    let second_batch = client.poll_outgoing(10);
    for f in &second_batch {
        host.handle_incoming(f);
    }
    let second_evs = client.drain_local_events();
    assert_eq!(
        second_evs.len(),
        1,
        "post-window burst of 5 upload chunks must emit 1 throttled progress event"
    );
    // 终态 UploadDone 立即无节流发出。
    let done_frames = host.poll_outgoing(4);
    let mut done_evs = Vec::new();
    for f in &done_frames {
        done_evs.extend(client.handle_incoming(f));
    }
    assert!(done_evs.iter().any(|ev| matches!(
        ev,
        FileEvent::TransferUpdated(item)
            if item.id == up_id && item.status == TransferStatus::Done && item.done_bytes == body.len() as u64
    )));

    // 下载端对称验证：连续接收 10 块（< 100ms）仅产出 1 条中间进度事件，终态 DownloadFinish 必达。
    let dl_src = remote.path().join("burst_dl.bin");
    fs::write(&dl_src, &body).unwrap();
    let dl_id = client
        .start_download(dl_src.to_str().unwrap(), local.path().to_str().unwrap())
        .unwrap();
    for f in client.poll_outgoing(4) {
        host.handle_incoming(&f);
    }
    let mut active_progress_count = 0usize;
    let mut saw_done = false;
    for _ in 0..8 {
        for f in host.poll_outgoing(8) {
            for ev in client.handle_incoming(&f) {
                if let FileEvent::TransferUpdated(item) = ev {
                    if item.id == dl_id {
                        if item.status == TransferStatus::Active && item.done_bytes > 0 {
                            active_progress_count += 1;
                        } else if item.status == TransferStatus::Done {
                            saw_done = true;
                            assert_eq!(item.done_bytes, body.len() as u64);
                        }
                    }
                }
            }
        }
    }
    assert!(
        (1..=2).contains(&active_progress_count),
        "10-chunk rapid download must be throttled (got {active_progress_count} active progress events)"
    );
    assert!(saw_done, "download Done event must always be emitted");
}
