use std::io::{self, ErrorKind, Read};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rc_net::NetEvent;

use super::queues::{RxQueue, TxBatch, TxQueue};
use super::tls::TlsStack;
use super::types::{
    RelayShutdownHandle, CH_DATAGRAM, CH_RELIABLE, CH_RELIABLE_URGENT, MAX_RELAY_FRAME_LEN,
    RELAY_READER_TLS_BUF_BYTES, RELAY_TX_BATCH_MAX_BYTES,
};
use super::wire::{read_exact_frame_cancellable, write_all_retry, FrameReadError};

/// 中继长会话复用缓冲区峰值回缩阈值（256 KiB）：常规 32–64 KiB 媒体/工具块批处理永不触发。
const RELAY_BUF_SHRINK_THRESHOLD_BYTES: usize = 256 * 1024;
/// 峰值回缩目标容量（64 KiB）：回缩后仍足以零分配承接后续常态媒体帧与控制批。
const RELAY_BUF_SHRINK_TARGET_BYTES: usize = 64 * 1024;

#[inline]
pub(super) fn maybe_shrink_relay_buf(buf: &mut Vec<u8>) {
    if buf.capacity() > RELAY_BUF_SHRINK_THRESHOLD_BYTES {
        buf.clear();
        buf.shrink_to(RELAY_BUF_SHRINK_TARGET_BYTES);
    }
}

pub(super) fn writer_loop(
    mut stream: TcpStream,
    tls_stack: Option<Arc<Mutex<TlsStack>>>,
    tx: Arc<TxQueue>,
    rx: Arc<RxQueue>,
    shutdown_handle: RelayShutdownHandle,
    bytes_sent: Arc<AtomicU64>,
) {
    struct WriterExitGuard<'a>(&'a TxQueue);
    impl Drop for WriterExitGuard<'_> {
        fn drop(&mut self) {
            self.0.mark_writer_exited();
        }
    }
    let _exit_guard = WriterExitGuard(&tx);

    let mut plain_buf = Vec::with_capacity(RELAY_TX_BATCH_MAX_BYTES + 2048);
    let mut mid_scratch = Vec::with_capacity(RELAY_TX_BATCH_MAX_BYTES + 256);
    let mut wire_buf = Vec::with_capacity(RELAY_TX_BATCH_MAX_BYTES + 512);

    while let Some(batch) = tx.pop_batch_into(&mut plain_buf, RELAY_TX_BATCH_MAX_BYTES) {
        let payload_len = match (&tls_stack, batch) {
            (None, TxBatch::Frames { payload_bytes }) => {
                if let Err(err) = write_all_retry(&mut stream, &plain_buf) {
                    // 任何写错误（含部分写超时）必须立刻切断套接字，避免帧边界错位。
                    shutdown_handle.shutdown();
                    rx.push_disconnected(format!("relay write error: {err}"));
                    return;
                }
                payload_bytes
            }
            (None, TxBatch::FlushTls) => 0,
            (Some(tls), TxBatch::Frames { payload_bytes }) => {
                let res = tls.lock().unwrap_or_else(|e| e.into_inner()).encrypt_into(
                    &plain_buf,
                    &mut mid_scratch,
                    &mut wire_buf,
                );
                if let Err(err) = res {
                    shutdown_handle.shutdown();
                    rx.push_disconnected(format!("relay tls encrypt error: {err}"));
                    return;
                }
                if let Err(err) = write_all_retry(&mut stream, &wire_buf) {
                    shutdown_handle.shutdown();
                    rx.push_disconnected(format!("relay write error: {err}"));
                    return;
                }
                payload_bytes
            }
            (Some(tls), TxBatch::FlushTls) => {
                let res = tls
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .drain_pending_writes_into(&mut mid_scratch, &mut wire_buf);
                if let Err(err) = res {
                    shutdown_handle.shutdown();
                    rx.push_disconnected(format!("relay tls flush error: {err}"));
                    return;
                }
                if !wire_buf.is_empty() {
                    if let Err(err) = write_all_retry(&mut stream, &wire_buf) {
                        shutdown_handle.shutdown();
                        rx.push_disconnected(format!("relay write error: {err}"));
                        return;
                    }
                }
                0
            }
        };
        if payload_len > 0 {
            bytes_sent.fetch_add(payload_len, Ordering::Relaxed);
        }
        maybe_shrink_relay_buf(&mut plain_buf);
        maybe_shrink_relay_buf(&mut mid_scratch);
        maybe_shrink_relay_buf(&mut wire_buf);
    }
}

const RELAY_RX_STALLED_REASON: &str = "relay reliable rx queue stalled (consumer unresponsive)";

pub(super) fn reader_loop_plain(
    stream: TcpStream,
    initial_plaintext: Vec<u8>,
    rx: Arc<RxQueue>,
    shutdown_handle: RelayShutdownHandle,
    bytes_recv: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
) {
    if initial_plaintext.is_empty() {
        let mut stream = stream;
        loop {
            match read_exact_frame_cancellable(&mut stream, &cancel) {
                Ok((ch, payload)) => {
                    if !dispatch_decoded_frame(ch, payload, &rx, &bytes_recv) {
                        rx.push_disconnected(RELAY_RX_STALLED_REASON.to_string());
                        shutdown_handle.shutdown();
                        return;
                    }
                }
                Err(FrameReadError::Eof) => {
                    rx.push_disconnected("relay stream closed by peer".to_string());
                    return;
                }
                Err(FrameReadError::Cancelled) => {
                    rx.push_disconnected("relay shutdown requested".to_string());
                    return;
                }
                Err(FrameReadError::Protocol(reason)) => {
                    rx.push_disconnected(reason);
                    return;
                }
                Err(FrameReadError::Io(err)) => {
                    rx.push_disconnected(format!("relay read error: {err}"));
                    return;
                }
            }
        }
    } else {
        let mut chained = io::Cursor::new(initial_plaintext).chain(stream);
        loop {
            match read_exact_frame_cancellable(&mut chained, &cancel) {
                Ok((ch, payload)) => {
                    if !dispatch_decoded_frame(ch, payload, &rx, &bytes_recv) {
                        rx.push_disconnected(RELAY_RX_STALLED_REASON.to_string());
                        shutdown_handle.shutdown();
                        return;
                    }
                }
                Err(FrameReadError::Eof) => {
                    rx.push_disconnected("relay stream closed by peer".to_string());
                    return;
                }
                Err(FrameReadError::Cancelled) => {
                    rx.push_disconnected("relay shutdown requested".to_string());
                    return;
                }
                Err(FrameReadError::Protocol(reason)) => {
                    rx.push_disconnected(reason);
                    return;
                }
                Err(FrameReadError::Io(err)) => {
                    rx.push_disconnected(format!("relay read error: {err}"));
                    return;
                }
            }
        }
    }
}

fn dispatch_decoded_frame(ch: u8, payload: Vec<u8>, rx: &RxQueue, bytes_recv: &AtomicU64) -> bool {
    bytes_recv.fetch_add(payload.len() as u64, Ordering::Relaxed);
    match ch {
        CH_DATAGRAM => {
            rx.push_datagram(payload);
            true
        }
        CH_RELIABLE => rx.push_reliable(NetEvent::Reliable(payload)),
        CH_RELIABLE_URGENT => rx.push_reliable(NetEvent::ReliableUrgent(payload)),
        _ => unreachable!("channel validated in read_exact_frame"),
    }
}

pub(super) fn drain_plain_frames(
    plain_buf: &mut Vec<u8>,
    read_pos: &mut usize,
    rx: &RxQueue,
    bytes_recv: &AtomicU64,
    datagram_batch: &mut Vec<Vec<u8>>,
) -> std::result::Result<(), String> {
    datagram_batch.clear();
    loop {
        let avail = &plain_buf[*read_pos..];
        if avail.len() < 5 {
            break;
        }
        let ch = avail[0];
        let len = u32::from_be_bytes([avail[1], avail[2], avail[3], avail[4]]) as usize;
        if !matches!(ch, CH_DATAGRAM | CH_RELIABLE | CH_RELIABLE_URGENT) {
            rx.push_datagram_batch(datagram_batch);
            return Err(format!("relay invalid channel id: {ch}"));
        }
        if len > MAX_RELAY_FRAME_LEN {
            rx.push_datagram_batch(datagram_batch);
            return Err(format!(
                "relay frame length {len} exceeds maximum {MAX_RELAY_FRAME_LEN}"
            ));
        }
        let total = 5 + len;
        if avail.len() < total {
            break;
        }
        let payload = avail[5..total].to_vec();
        *read_pos += total;
        if ch == CH_DATAGRAM {
            bytes_recv.fetch_add(payload.len() as u64, Ordering::Relaxed);
            datagram_batch.push(payload);
        } else {
            rx.push_datagram_batch(datagram_batch);
            if !dispatch_decoded_frame(ch, payload, rx, bytes_recv) {
                return Err(RELAY_RX_STALLED_REASON.to_string());
            }
        }
    }
    rx.push_datagram_batch(datagram_batch);
    if *read_pos > 0 {
        if *read_pos >= plain_buf.len() {
            plain_buf.clear();
            *read_pos = 0;
            maybe_shrink_relay_buf(plain_buf);
        } else if *read_pos >= 64 * 1024 {
            plain_buf.drain(..*read_pos);
            *read_pos = 0;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn reader_loop_tls(
    mut stream: TcpStream,
    tls: Arc<Mutex<TlsStack>>,
    initial_plaintext: Vec<u8>,
    tx: Arc<TxQueue>,
    rx: Arc<RxQueue>,
    shutdown_handle: RelayShutdownHandle,
    bytes_recv: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
) {
    let mut plain_buf = initial_plaintext;
    let mut read_pos = 0usize;
    let mut net_buf = vec![0u8; RELAY_READER_TLS_BUF_BYTES];
    let mut mid_scratch = Vec::with_capacity(RELAY_READER_TLS_BUF_BYTES);
    let mut datagram_batch = Vec::with_capacity(32);

    // 先排空握手结束时 TLS 缓冲中可能已携带的首批明文载荷（无需额外 TCP 读）。
    let init_res = tls
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .drain_buffered_plaintext(&mut plain_buf);
    match init_res {
        Ok((wants_write, init_eof)) => {
            if wants_write {
                tx.request_flush();
            }
            if let Err(reason) = drain_plain_frames(
                &mut plain_buf,
                &mut read_pos,
                &rx,
                &bytes_recv,
                &mut datagram_batch,
            ) {
                let stalled = reason == RELAY_RX_STALLED_REASON;
                rx.push_disconnected(reason);
                if stalled {
                    shutdown_handle.shutdown();
                }
                return;
            }
            if init_eof {
                if read_pos < plain_buf.len() {
                    rx.push_disconnected(
                        "relay stream hit EOF before completing frame".to_string(),
                    );
                } else {
                    rx.push_disconnected("relay stream closed by peer".to_string());
                }
                return;
            }
        }
        Err(err) => {
            rx.push_disconnected(format!("relay tls read error: {err}"));
            return;
        }
    }

    loop {
        if cancel.load(Ordering::Acquire) {
            rx.push_disconnected("relay shutdown requested".to_string());
            return;
        }
        // 绝不持有 tls 锁阻塞在 TcpStream::read() 上，保证写线程零阻塞全双工转发。
        let n = match stream.read(&mut net_buf) {
            Ok(0) => {
                if read_pos < plain_buf.len() {
                    rx.push_disconnected(
                        "relay stream hit EOF before completing frame".to_string(),
                    );
                } else {
                    rx.push_disconnected("relay stream closed by peer".to_string());
                }
                return;
            }
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if cancel.load(Ordering::Acquire) {
                    rx.push_disconnected("relay shutdown requested".to_string());
                    return;
                }
                continue;
            }
            Err(e) => {
                rx.push_disconnected(format!("relay read error: {e}"));
                return;
            }
        };

        let decrypt_res = tls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .decrypt_chunk_into(&net_buf[..n], &mut mid_scratch, &mut plain_buf);
        match decrypt_res {
            Ok((wants_write, eof)) => {
                if wants_write {
                    tx.request_flush();
                }
                if let Err(reason) = drain_plain_frames(
                    &mut plain_buf,
                    &mut read_pos,
                    &rx,
                    &bytes_recv,
                    &mut datagram_batch,
                ) {
                    let stalled = reason == RELAY_RX_STALLED_REASON;
                    rx.push_disconnected(reason);
                    if stalled {
                        shutdown_handle.shutdown();
                    }
                    return;
                }
                if eof {
                    if read_pos < plain_buf.len() {
                        rx.push_disconnected(
                            "relay stream hit EOF before completing frame".to_string(),
                        );
                    } else {
                        rx.push_disconnected("relay stream closed by peer".to_string());
                    }
                    return;
                }
            }
            Err(err) => {
                rx.push_disconnected(format!("relay tls read error: {err}"));
                return;
            }
        }
    }
}
