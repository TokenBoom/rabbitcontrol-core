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
            offset: 0,
            total_bytes: 128,
            acked: true,
            finish_sent: false,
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
