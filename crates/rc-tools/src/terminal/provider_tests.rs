use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use crate::pty::{PtyProvider, PtySession, PtyWriteError, PTY_UNSUPPORTED_ERROR};

use super::{TerminalClientEngine, TerminalEvent, TerminalHostEngine, TerminalWireMsg};

#[derive(Default)]
struct FakePtyState {
    received_input: Vec<u8>,
    output_queue: VecDeque<u8>,
    resizes: Vec<(u16, u16)>,
    pending_write_len: usize,
    next_flush_progress: usize,
    write_error: Option<PtyWriteError>,
    exit_code: Option<i32>,
    reader_eof: bool,
    dropped: bool,
}

struct FakePtySession {
    title: String,
    cwd: String,
    state: Arc<Mutex<FakePtyState>>,
}

impl PtySession for FakePtySession {
    fn title(&self) -> &str {
        &self.title
    }

    fn cwd(&self) -> &str {
        &self.cwd
    }

    fn pending_write_len(&self) -> usize {
        self.state.lock().unwrap().pending_write_len
    }

    fn has_exited(&self) -> bool {
        self.state.lock().unwrap().exit_code.is_some()
    }

    fn try_flush_count(&mut self) -> Result<usize, String> {
        let mut st = self.state.lock().unwrap();
        let n = st.next_flush_progress;
        st.next_flush_progress = 0;
        st.pending_write_len = st.pending_write_len.saturating_sub(n);
        Ok(n)
    }

    fn write_input(&mut self, data: &[u8]) -> Result<(), PtyWriteError> {
        let mut st = self.state.lock().unwrap();
        if let Some(err) = st.write_error.clone() {
            return Err(err);
        }
        st.received_input.extend_from_slice(data);
        Ok(())
    }

    fn resize(&mut self, cols: u16, rows: u16) -> Result<(), String> {
        self.state.lock().unwrap().resizes.push((cols, rows));
        Ok(())
    }

    fn try_read_output_up_to(&mut self, max_bytes: usize) -> Vec<u8> {
        let mut st = self.state.lock().unwrap();
        let take = st.output_queue.len().min(max_bytes);
        st.output_queue.drain(..take).collect()
    }

    fn try_wait(&mut self) -> Option<i32> {
        self.state.lock().unwrap().exit_code
    }

    fn is_reader_eof(&self) -> bool {
        self.state.lock().unwrap().reader_eof
    }
}

impl Drop for FakePtySession {
    fn drop(&mut self) {
        self.state.lock().unwrap().dropped = true;
    }
}

struct FakePtyProvider {
    spawned: Mutex<Vec<Arc<Mutex<FakePtyState>>>>,
    spawn_error: Mutex<Option<String>>,
}

impl FakePtyProvider {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            spawned: Mutex::new(Vec::new()),
            spawn_error: Mutex::new(None),
        })
    }

    fn latest_state(&self) -> Arc<Mutex<FakePtyState>> {
        Arc::clone(self.spawned.lock().unwrap().last().unwrap())
    }
}

impl PtyProvider for FakePtyProvider {
    fn spawn(&self, cols: u16, rows: u16) -> Result<Box<dyn PtySession>, String> {
        if let Some(err) = self.spawn_error.lock().unwrap().clone() {
            return Err(err);
        }
        let state = Arc::new(Mutex::new(FakePtyState::default()));
        state.lock().unwrap().resizes.push((cols, rows));
        self.spawned.lock().unwrap().push(Arc::clone(&state));
        Ok(Box::new(FakePtySession {
            title: "powershell.exe".to_string(),
            cwd: r"C:\Users\Tester".to_string(),
            state,
        }))
    }
}

fn pump(client: &mut TerminalClientEngine, host: &mut TerminalHostEngine) -> Vec<TerminalEvent> {
    let mut events = Vec::new();
    for frame in client.poll_outgoing(64) {
        host.handle_incoming(&frame);
    }
    for frame in host.poll_outgoing(64) {
        events.extend(client.handle_incoming(&frame));
    }
    events
}

#[test]
fn custom_pty_provider_full_lifecycle_works_cross_platform() {
    let provider = FakePtyProvider::new();
    let mut client = TerminalClientEngine::new();
    let mut host = TerminalHostEngine::with_provider(provider.clone());

    client.open_background(100, 30, Some("win-shell".to_string()));
    let events = pump(&mut client, &mut host);
    let req_id = events
        .iter()
        .find_map(|ev| match ev {
            TerminalEvent::Opened {
                term_id,
                name,
                title,
                cwd,
                attached: false,
                ok: true,
                error: None,
                ..
            } if name == "win-shell" && title == "powershell.exe" && cwd == r"C:\Users\Tester" => {
                Some(*term_id)
            }
            _ => None,
        })
        .expect("expected Opened event for background win-shell");
    assert_eq!(host.active_count(), 1);

    // 后台输出由 poll_background 排空进 scrollback，attach 后自动回放。
    let st = provider.latest_state();
    st.lock()
        .unwrap()
        .output_queue
        .extend(b"PS C:\\Users\\Tester> ");
    host.poll_background();

    client.attach(req_id, 120, 40);
    let events = pump(&mut client, &mut host);
    assert!(events.iter().any(|ev| matches!(
        ev,
        TerminalEvent::Attached {
            term_id,
            ok: true,
            ..
        } if *term_id == req_id
    )));
    assert!(events.iter().any(|ev| matches!(
        ev,
        TerminalEvent::Output {
            term_id,
            text_utf8_lossy,
            ..
        } if *term_id == req_id && text_utf8_lossy.contains(r"PS C:\Users\Tester>")
    )));
    assert_eq!(st.lock().unwrap().resizes, vec![(100, 30), (120, 40)]);

    // 输入、重命名与缩放均正常透传。
    client.send_input(req_id, b"dir\r");
    client.rename(req_id, "build-box".to_string());
    client.resize(req_id, 132, 43);
    let events = pump(&mut client, &mut host);
    assert_eq!(st.lock().unwrap().received_input, b"dir\r");
    assert!(events.iter().any(|ev| matches!(
        ev,
        TerminalEvent::Renamed {
            term_id,
            name,
            ok: true,
            ..
        } if *term_id == req_id && name == "build-box"
    )));
    assert_eq!(st.lock().unwrap().resizes.last(), Some(&(132, 43)));

    // 脱离后保持会话存活，显式关闭时销毁并触发 Drop。
    client.detach(req_id);
    let _ = pump(&mut client, &mut host);
    assert_eq!(host.active_count(), 1);
    assert!(!st.lock().unwrap().dropped);

    client.close(req_id);
    let events = pump(&mut client, &mut host);
    assert!(events
        .iter()
        .any(|ev| matches!(ev, TerminalEvent::Exited { term_id, code: 0 } if *term_id == req_id)));
    assert_eq!(host.active_count(), 0);
    assert!(st.lock().unwrap().dropped);
}

#[test]
fn custom_pty_provider_buffer_full_does_not_kill_session_while_fatal_io_reaps_cleanly() {
    let provider = FakePtyProvider::new();
    let mut client = TerminalClientEngine::new();
    let mut host = TerminalHostEngine::with_provider(provider.clone());

    let term_id = client.open(80, 24);
    let _ = pump(&mut client, &mut host);
    let st = provider.latest_state();

    // 1. BufferFull 属于临时反压，绝不可回收会话，且无进度 flush 返回 false 防止忙等。
    {
        let mut g = st.lock().unwrap();
        g.pending_write_len = 1024;
        g.next_flush_progress = 0;
        g.write_error = Some(PtyWriteError::BufferFull);
    }
    assert!(host.has_pending_write());
    assert!(!host.flush_pending_writes());

    client.send_input(term_id, b"burst");
    let events = pump(&mut client, &mut host);
    assert!(
        !events
            .iter()
            .any(|ev| matches!(ev, TerminalEvent::Exited { .. })),
        "BufferFull must never terminate PTY session"
    );
    assert_eq!(host.active_count(), 1);

    // 写进展 > 0 时 flush_pending_writes 返回 true。
    st.lock().unwrap().next_flush_progress = 1024;
    assert!(host.flush_pending_writes());
    assert!(!host.has_pending_write());

    // 2. 致命 Io 错误时应排空尾输出、发出 Exited 并销毁会话。
    {
        let mut g = st.lock().unwrap();
        g.write_error = Some(PtyWriteError::Io("broken pipe".to_string()));
        g.output_queue.extend(b"FINAL_TAIL");
        g.exit_code = Some(7);
    }
    client.send_input(term_id, b"after-death");
    let events = pump(&mut client, &mut host);
    assert!(events.iter().any(|ev| matches!(
        ev,
        TerminalEvent::Output {
            term_id: tid,
            text_utf8_lossy,
            ..
        } if *tid == term_id && text_utf8_lossy == "FINAL_TAIL"
    )));
    assert!(events.iter().any(
        |ev| matches!(ev, TerminalEvent::Exited { term_id: tid, code: 7 } if *tid == term_id)
    ));
    assert_eq!(host.active_count(), 0);
    assert!(st.lock().unwrap().dropped);
}

#[test]
fn disabled_backend_preserves_unsupported_error_without_mutating_state() {
    let mut host = TerminalHostEngine::new_without_backend_for_test();

    let open = TerminalWireMsg::Open {
        term_id: 9,
        cols: 80,
        rows: 24,
        name: Some("s1".to_string()),
        attach: true,
    }
    .encode()
    .unwrap();
    host.handle_incoming(&open);

    let attach = TerminalWireMsg::Attach {
        term_id: 9,
        cols: 80,
        rows: 24,
    }
    .encode()
    .unwrap();
    host.handle_incoming(&attach);

    let rename = TerminalWireMsg::Rename {
        term_id: 9,
        name: "renamed".to_string(),
    }
    .encode()
    .unwrap();
    host.handle_incoming(&rename);

    let msgs: Vec<TerminalWireMsg> = host
        .poll_outgoing(16)
        .into_iter()
        .map(|f| TerminalWireMsg::decode(&f).unwrap())
        .collect();
    assert_eq!(msgs.len(), 3);
    assert!(matches!(
        &msgs[0],
        TerminalWireMsg::Opened {
            term_id: 9,
            ok: false,
            error: Some(err),
            ..
        } if err == PTY_UNSUPPORTED_ERROR
    ));
    assert!(matches!(
        &msgs[1],
        TerminalWireMsg::Attached {
            term_id: 9,
            ok: false,
            error: Some(err),
            ..
        } if err == PTY_UNSUPPORTED_ERROR
    ));
    assert!(matches!(
        &msgs[2],
        TerminalWireMsg::Renamed {
            term_id: 9,
            ok: false,
            error: Some(err),
            ..
        } if err == PTY_UNSUPPORTED_ERROR
    ));
    assert_eq!(host.active_count(), 0);
}

#[test]
fn custom_pty_provider_spawn_error_and_natural_exit_are_propagated_cleanly() {
    let provider = FakePtyProvider::new();
    *provider.spawn_error.lock().unwrap() =
        Some("登录前或系统服务模式下不支持远程终端".to_string());
    let mut client = TerminalClientEngine::new();
    let mut host = TerminalHostEngine::with_provider(provider.clone());

    let req1 = client.open(80, 24);
    let events = pump(&mut client, &mut host);
    assert!(events.iter().any(|ev| matches!(
        ev,
        TerminalEvent::Opened {
            term_id,
            ok: false,
            error: Some(err),
            ..
        } if *term_id == req1 && err.contains("登录前")
    )));
    assert_eq!(host.active_count(), 0);

    // 清除错误后成功打开，模拟自然退出 + 尾输出排空。
    *provider.spawn_error.lock().unwrap() = None;
    let req2 = client.open(80, 24);
    let events = pump(&mut client, &mut host);
    assert!(events.iter().any(
        |ev| matches!(ev, TerminalEvent::Opened { term_id, ok: true, .. } if *term_id == req2)
    ));

    let st = provider.latest_state();
    {
        let mut g = st.lock().unwrap();
        g.output_queue.extend(b"BYE_TAIL\r\n");
        g.exit_code = Some(0);
        g.reader_eof = true;
    }
    let events = pump(&mut client, &mut host);
    assert!(events.iter().any(|ev| matches!(
        ev,
        TerminalEvent::Output {
            term_id,
            text_utf8_lossy,
            ..
        } if *term_id == req2 && text_utf8_lossy.contains("BYE_TAIL")
    )));
    assert!(events
        .iter()
        .any(|ev| matches!(ev, TerminalEvent::Exited { term_id, code: 0 } if *term_id == req2)));
    assert_eq!(host.active_count(), 0);
    assert!(st.lock().unwrap().dropped);
}
