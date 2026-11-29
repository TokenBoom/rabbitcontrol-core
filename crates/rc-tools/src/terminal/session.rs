#[cfg(any(unix, test))]
use std::collections::VecDeque;
#[cfg(unix)]
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use crate::pty_unix::PtyProcess;

#[cfg(unix)]
use super::wire::TerminalSessionInfo;
#[cfg(any(unix, test))]
use super::wire::MAX_TERMINAL_SCROLLBACK_BYTES;

#[cfg(unix)]
pub(super) const EXIT_DRAIN_GRACE: Duration = Duration::from_millis(250);
#[cfg(unix)]
pub(super) const BACKGROUND_DRAIN_CHUNK_BYTES: usize = 64 * 1024;

#[cfg(any(unix, test))]
pub(super) fn append_scrollback(scrollback: &mut VecDeque<u8>, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let mut trimmed = false;
    if data.len() >= MAX_TERMINAL_SCROLLBACK_BYTES {
        scrollback.clear();
        let start = data.len() - MAX_TERMINAL_SCROLLBACK_BYTES;
        scrollback.extend(&data[start..]);
        trimmed = true;
    } else {
        scrollback.extend(data);
        while scrollback.len() > MAX_TERMINAL_SCROLLBACK_BYTES {
            scrollback.pop_front();
            trimmed = true;
        }
    }
    if trimmed {
        // 截断后优先对齐到最近换行符，避免从半行甚至半个 UTF-8 字符中间开始回放。
        let newline_pos = scrollback.iter().take(256).position(|&b| b == b'\n');
        if let Some(idx) = newline_pos {
            for _ in 0..=idx {
                scrollback.pop_front();
            }
        } else {
            let mut skipped = 0usize;
            while skipped < 4 {
                match scrollback.front().copied() {
                    Some(b) if (b & 0xC0) == 0x80 => {
                        scrollback.pop_front();
                        skipped += 1;
                    }
                    _ => break,
                }
            }
        }
    }
}

#[cfg(unix)]
pub(super) struct HostPtySession {
    pub(super) pty: PtyProcess,
    pub(super) name: String,
    pub(super) title: String,
    pub(super) cwd: String,
    pub(super) created_at_unix_sec: u64,
    pub(super) cols: u16,
    pub(super) rows: u16,
    pub(super) attached: bool,
    pub(super) scrollback: VecDeque<u8>,
    pub(super) pending_exit: Option<(i32, Instant)>,
}

#[cfg(unix)]
impl HostPtySession {
    pub(super) fn info(&self, term_id: u32) -> TerminalSessionInfo {
        TerminalSessionInfo {
            term_id,
            name: self.name.clone(),
            title: self.title.clone(),
            cwd: self.cwd.clone(),
            created_at_unix_sec: self.created_at_unix_sec,
            cols: self.cols,
            rows: self.rows,
            attached: self.attached,
        }
    }
}

#[cfg(unix)]
pub(super) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
