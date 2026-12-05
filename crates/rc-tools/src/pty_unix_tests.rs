use super::*;
use std::time::{Duration, Instant};

struct PipeSwapGuard<'a> {
    pty: &'a mut PtyProcess,
    orig_master_fd: RawFd,
    pipe_rd: RawFd,
    pipe_wr: RawFd,
}

impl Drop for PipeSwapGuard<'_> {
    fn drop(&mut self) {
        self.pty.master_fd = self.orig_master_fd;
        // SAFETY: `pipe_rd` and `pipe_wr` were created by `libc::pipe` and owned exclusively by this guard.
        unsafe {
            libc::close(self.pipe_wr);
            libc::close(self.pipe_rd);
        }
    }
}

fn swap_master_with_nonblocking_pipe(pty: &mut PtyProcess) -> PipeSwapGuard<'_> {
    let mut pipe_fds = [-1 as libc::c_int; 2];
    // SAFETY: `pipe_fds` is a valid mutable 2-element `c_int` array.
    assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0, "pipe");
    let pipe_rd = pipe_fds[0];
    let pipe_wr = pipe_fds[1];
    // SAFETY: `pipe_wr` and `pipe_rd` are valid open pipe descriptors owned by this test.
    unsafe {
        for fd in [pipe_wr, pipe_rd] {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            assert!(flags >= 0, "F_GETFL on pipe");
            assert!(
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) >= 0,
                "F_SETFL O_NONBLOCK on pipe"
            );
        }
    }
    let orig_master_fd = pty.master_fd;
    pty.master_fd = pipe_wr;
    PipeSwapGuard {
        pty,
        orig_master_fd,
        pipe_rd,
        pipe_wr,
    }
}

#[test]
fn master_fd_is_nonblocking_and_write_never_blocks_on_ctrl_s() {
    let mut pty = PtyProcess::spawn(80, 24).expect("spawn pty");

    // SAFETY: `pty.master_fd` is valid for the lifetime of `pty`.
    let flags = unsafe { libc::fcntl(pty.master_fd, libc::F_GETFL) };
    assert!(flags >= 0);
    assert_ne!(
        flags & libc::O_NONBLOCK,
        0,
        "master_fd must have O_NONBLOCK"
    );

    // Pause terminal output with Ctrl+S and burst large input; must return immediately without blocking.
    let started = Instant::now();
    let _ = pty.write_input(&[0x13]);
    let burst = vec![b'a'; 32 * 1024];
    for _ in 0..8 {
        let _ = pty.write_input(&burst);
    }
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "write_input blocked under flow-control pause"
    );
    assert!(pty.pending_write_len() <= PTY_PENDING_WRITE_CAP);
}

#[test]
fn try_wait_sets_exited_flag_and_is_idempotent() {
    let mut pty = PtyProcess::spawn(80, 24).expect("spawn pty");
    assert!(!pty.has_exited());
    pty.write_input(b"exit 0\n").expect("write exit");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut code = None;
    while Instant::now() < deadline {
        let _ = pty.try_read_output();
        if let Some(c) = pty.try_wait() {
            code = Some(c);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    assert_eq!(code, Some(0));
    assert!(pty.has_exited());
    assert_eq!(pty.try_wait(), Some(0));
}

#[test]
fn write_input_rejects_overflow_atomically_without_slicing_utf8() {
    let mut pty = PtyProcess::spawn(80, 24).expect("spawn pty");
    assert!(
        pty.master_fd > libc::STDERR_FILENO,
        "master_fd must be relocated above STDERR_FILENO"
    );
    // SAFETY: `pty.master_fd` is valid for the lifetime of `pty`.
    let fd_flags = unsafe { libc::fcntl(pty.master_fd, libc::F_GETFD) };
    assert!(fd_flags >= 0);
    assert_ne!(
        fd_flags & libc::FD_CLOEXEC,
        0,
        "master_fd must have FD_CLOEXEC"
    );

    let guard = swap_master_with_nonblocking_pipe(&mut pty);

    // Fill `pipe_wr` until writes spill into `pending_write` (`pipe_rd` is never read).
    let fill = vec![b'x'; 4096];
    for _ in 0..1024 {
        if guard.pty.pending_write_len() > 0 {
            break;
        }
        if guard.pty.write_input(&fill).is_err() {
            break;
        }
    }
    assert!(
        guard.pty.pending_write_len() > 0,
        "non-blocking pipe buffer must saturate"
    );
    // Top up pending_write to leave exactly 2 bytes free.
    let cur = guard.pty.pending_write_len();
    if cur < PTY_PENDING_WRITE_CAP - 2 {
        guard
            .pty
            .pending_write
            .extend(std::iter::repeat(b'y').take(PTY_PENDING_WRITE_CAP - 2 - cur));
    } else if cur > PTY_PENDING_WRITE_CAP - 2 {
        guard.pty.pending_write.truncate(PTY_PENDING_WRITE_CAP - 2);
    }
    let before_len = guard.pty.pending_write_len();
    assert_eq!(before_len, PTY_PENDING_WRITE_CAP - 2);

    // Attempt to write 3-byte UTF-8 "中" ([0xE4, 0xB8, 0xAD]): must fail atomically without pushing partial bytes!
    let cjk = "中".as_bytes();
    assert_eq!(cjk.len(), 3);
    let res = guard.pty.write_input(cjk);
    assert!(res.is_err(), "expected atomic overflow rejection");
    assert_eq!(
        guard.pty.pending_write_len(),
        before_len,
        "pending_write must not be partially mutated on overflow"
    );
    assert_ne!(
        guard.pty.pending_write.back().copied(),
        Some(0xE4),
        "must not slice leading UTF-8 byte into pending_write"
    );
    drop(guard);
}

#[test]
fn write_input_rejects_oversized_single_payload_before_writing_and_shrinks_after_flush() {
    let mut pty = PtyProcess::spawn(80, 24).expect("spawn pty");
    let guard = swap_master_with_nonblocking_pipe(&mut pty);

    // 1) Oversized single write must fail atomically with zero bytes written to the underlying fd.
    let oversized = vec![b'Z'; PTY_PENDING_WRITE_CAP + 1];
    let err = guard
        .pty
        .write_input(&oversized)
        .expect_err("oversized single write must be rejected");
    assert!(err.contains("pending write buffer full"));
    assert_eq!(guard.pty.pending_write_len(), 0);
    let mut probe = [0u8; 16];
    // SAFETY: `pipe_rd` is valid, non-blocking, and owned exclusively by `guard`.
    let n = unsafe { libc::read(guard.pipe_rd, probe.as_mut_ptr().cast(), probe.len()) };
    assert_eq!(n, -1, "oversized write must not partially write to fd");
    assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);

    // 2) Burst > 1 MiB across 32 KiB chunks into a saturated pipe: all chunks queue without loss,
    //    then draining the pipe + try_flush delivers every byte in exact order and shrinks capacity.
    let total_chunks = 36usize; // 36 * 32 KiB = 1.125 MiB
    let mut expected = Vec::with_capacity(total_chunks * 32 * 1024);
    for idx in 0..total_chunks {
        let byte = b'a' + (idx % 26) as u8;
        let chunk = vec![byte; 32 * 1024];
        expected.extend_from_slice(&chunk);
        guard
            .pty
            .write_input(&chunk)
            .expect("1.125 MiB burst must fit within PTY_PENDING_WRITE_CAP");
    }
    assert!(
        guard.pty.pending_write_len() > 512 * 1024,
        "pending_write should absorb backpressure when pipe is full"
    );

    let mut received = Vec::with_capacity(expected.len());
    let mut read_buf = [0u8; 16 * 1024];
    loop {
        // SAFETY: `pipe_rd` is valid and non-blocking; `read_buf` is a valid stack buffer.
        let n = unsafe { libc::read(guard.pipe_rd, read_buf.as_mut_ptr().cast(), read_buf.len()) };
        if n > 0 {
            received.extend_from_slice(&read_buf[..n as usize]);
            guard.pty.try_flush().expect("try_flush");
            continue;
        }
        if guard.pty.pending_write_len() == 0 {
            break;
        }
        guard.pty.try_flush().expect("try_flush");
    }

    assert_eq!(received.len(), expected.len());
    assert_eq!(received, expected);
    assert_eq!(guard.pty.pending_write_len(), 0);
    assert!(
        guard.pty.pending_write.capacity() <= PTY_PENDING_WRITE_SHRINK_THRESHOLD,
        "pending_write capacity should shrink after draining large burst (actual={})",
        guard.pty.pending_write.capacity()
    );
    drop(guard);
}
