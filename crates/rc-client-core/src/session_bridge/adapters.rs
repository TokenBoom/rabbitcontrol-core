use std::collections::VecDeque;
use std::ffi::c_void;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_audio::{decode_ima_adpcm, AudioPlayer};
use rc_input::{InputCapture, InputEvent};
use rc_net::quic::QuicEndpoint;
use rc_net::{NetEvent, NetStats, Transport};
use rc_pipeline::{ControllerPipeline, PipelineConfig};
use rc_render::Renderer;
use rc_session::{AudioFramePacket, ClipboardBackend, AUDIO_CODEC_IMA_ADPCM, AUDIO_CODEC_PCM16};

use crate::platform::PreallocatedRenderSurface;
use crate::relay_transport::RelayShutdownHandle;

use super::queues::BoundedInputQueue;

/// 由有界输入队列喂给 `ClientSession` 的自定义 `InputCapture`。
pub(in crate::session_bridge) struct BridgeInputCapture {
    pub(in crate::session_bridge) queue: Arc<BoundedInputQueue>,
    pub(in crate::session_bridge) watch_only: Arc<AtomicBool>,
}

impl InputCapture for BridgeInputCapture {
    fn next_events(&mut self, _timeout: Duration) -> rc_types::Result<Vec<InputEvent>> {
        if self.watch_only.load(Ordering::Acquire) {
            let _ = self.queue.drain_all();
            return Ok(Vec::new());
        }
        Ok(self.queue.drain_all())
    }
}

// ─────────────────────────────────────────────────────────────────
// 渲染器与传输层桥接包装（零改动 rc-pipeline / rc-session）
// ─────────────────────────────────────────────────────────────────

/// 共享渲染器句柄（会话线程用于 `StageRect` resize，不改 `ControllerPipeline` API）。
pub(in crate::session_bridge) type RendererHandle = Arc<Mutex<Box<dyn Renderer>>>;

/// 当前会话实际激活解码器后端标签与诚实加速证据共享槽（无锁修订号门控，零热路径锁争用与堆分配）。
pub(in crate::session_bridge) struct ActiveDecoderInfoShared {
    rev: AtomicU64,
    inner: Mutex<(Option<String>, rc_pipeline::CodecAccelerationEvidence)>,
}

impl ActiveDecoderInfoShared {
    pub(in crate::session_bridge) fn new() -> Self {
        Self {
            rev: AtomicU64::new(0),
            inner: Mutex::new((None, rc_pipeline::CodecAccelerationEvidence::Unverified)),
        }
    }

    pub(in crate::session_bridge) fn set(
        &self,
        backend: Option<String>,
        accel: rc_pipeline::CodecAccelerationEvidence,
    ) {
        *self.inner.lock().unwrap_or_else(|e| e.into_inner()) = (backend, accel);
        self.rev.fetch_add(1, Ordering::Release);
    }

    pub(in crate::session_bridge) fn revision(&self) -> u64 {
        self.rev.load(Ordering::Acquire)
    }

    pub(in crate::session_bridge) fn snapshot(
        &self,
    ) -> (u64, Option<String>, rc_pipeline::CodecAccelerationEvidence) {
        let rev = self.rev.load(Ordering::Acquire);
        let (backend, accel) = self.inner.lock().unwrap_or_else(|e| e.into_inner()).clone();
        (rev, backend, accel)
    }
}

pub(in crate::session_bridge) type ActiveDecoderInfoSlot = Arc<ActiveDecoderInfoShared>;

/// 保持离屏 `CAMetalLayer` 存活的渲染器租约（纯安全封装，零 `unsafe`）。
///
/// 内部持有底层 [`Renderer`] 的强引用：只要任意 `LayerLease` 存活，底层 `MetalRenderer`
/// 及其 `CAMetalLayer` 就绝不会被释放。跨线程派发到主线程的 `attach_layer` /
/// `sync_layer_frame` / `detach_layer` 闭包持有本租约的 clone，彻底消除主线程闭包与
/// 会话线程退出（含 `Ended` / 窗口销毁 / 并发重连）之间的 use-after-free 竞态。
#[derive(Clone)]
pub struct LayerLease {
    renderer: RendererHandle,
    layer_addr: usize,
}

impl LayerLease {
    /// 由共享渲染器句柄与借用 `CAMetalLayer` 地址构造保活租约；`layer_addr == 0` 返回 `None`。
    pub fn from_renderer(
        renderer: Arc<Mutex<Box<dyn Renderer>>>,
        layer_addr: usize,
    ) -> Option<Self> {
        if layer_addr == 0 {
            None
        } else {
            Some(Self {
                renderer,
                layer_addr,
            })
        }
    }

    /// 返回借用的 `CAMetalLayer` 原始指针（调用方须在持有本租约存活期间于主线程使用）。
    pub fn as_ptr(&self) -> *mut c_void {
        self.layer_addr as *mut c_void
    }

    /// 返回借用地址（仅用于日志/比较，不解引用）。
    pub fn addr(&self) -> usize {
        self.layer_addr
    }

    /// 判断两份租约是否指向同一渲染器实例的同一 `CAMetalLayer`（防地址复用 ABA）。
    pub fn same_layer(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.renderer, &other.renderer) && self.layer_addr == other.layer_addr
    }
}

impl fmt::Debug for LayerLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LayerLease")
            .field("layer_addr", &format_args!("{:#x}", self.layer_addr))
            .finish()
    }
}

/// 管线工厂构建产物。
pub(in crate::session_bridge) struct BuiltPipeline {
    pub(in crate::session_bridge) pipeline: ControllerPipeline,
    pub(in crate::session_bridge) backend_label: String,
    pub(in crate::session_bridge) renderer: RendererHandle,
    pub(in crate::session_bridge) pending_resize: Arc<AtomicU64>,
    pub(in crate::session_bridge) layer_addr: usize,
    pub(in crate::session_bridge) is_hardware: bool,
}

pub(in crate::session_bridge) fn pack_stage_rect(width: u32, height: u32) -> u64 {
    (u64::from(width) << 32) | u64::from(height)
}

fn unpack_stage_rect(packed: u64) -> (u32, u32) {
    ((packed >> 32) as u32, (packed & 0xffff_ffff) as u32)
}

pub(in crate::session_bridge) fn apply_stage_rect_nonblocking(
    rend: &RendererHandle,
    pending_resize: &AtomicU64,
    width: u32,
    height: u32,
) -> bool {
    match rend.try_lock() {
        Ok(mut guard) => {
            pending_resize.store(0, Ordering::Release);
            let _ = guard.resize((width, height));
            true
        }
        Err(std::sync::TryLockError::WouldBlock) => {
            pending_resize.store(pack_stage_rect(width, height), Ordering::Release);
            false
        }
        Err(std::sync::TryLockError::Poisoned(poisoned)) => {
            let mut guard = poisoned.into_inner();
            pending_resize.store(0, Ordering::Release);
            let _ = guard.resize((width, height));
            true
        }
    }
}

pub(in crate::session_bridge) fn apply_stage_rect_to_slot(
    renderer_handle: &Mutex<Option<RendererHandle>>,
    renderer_pending_resize: &Mutex<Arc<AtomicU64>>,
    width: u32,
    height: u32,
) {
    let rend_opt = renderer_handle
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let pending = Arc::clone(
        &renderer_pending_resize
            .lock()
            .unwrap_or_else(|e| e.into_inner()),
    );
    if let Some(rend) = rend_opt {
        apply_stage_rect_nonblocking(&rend, &pending, width, height);
    }
}

/// 共享渲染器包装：让会话线程在不改 `ControllerPipeline` API 的前提下无阻塞响应 `StageRect` resize 与光标更新。
pub(in crate::session_bridge) struct SharedRenderer {
    inner: RendererHandle,
    pending_resize: Arc<AtomicU64>,
    pub(in crate::session_bridge) pending_cursor: Arc<Mutex<Option<(i32, i32, bool)>>>,
    pub(in crate::session_bridge) pending_cursor_shape: Arc<Mutex<Option<rc_render::CursorShape>>>,
    pub(in crate::session_bridge) pending_cursor_compositing: Arc<Mutex<Option<bool>>>,
}

impl SharedRenderer {
    pub(in crate::session_bridge) fn new(
        inner: RendererHandle,
        pending_resize: Arc<AtomicU64>,
    ) -> Self {
        Self {
            inner,
            pending_resize,
            pending_cursor: Arc::new(Mutex::new(None)),
            pending_cursor_shape: Arc::new(Mutex::new(None)),
            pending_cursor_compositing: Arc::new(Mutex::new(None)),
        }
    }
}

impl Renderer for SharedRenderer {
    fn present(&mut self, frame: rc_decode::DecodedFrame) -> rc_types::Result<rc_types::Timestamp> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let packed = self.pending_resize.swap(0, Ordering::AcqRel);
        if packed != 0 {
            let (w, h) = unpack_stage_rect(packed);
            if w > 0 && h > 0 {
                let _ = guard.resize((w, h));
            }
        }
        if let Some(on) = self
            .pending_cursor_compositing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            guard.set_cursor_compositing(on);
        }
        if let Some(shape) = self
            .pending_cursor_shape
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = guard.set_cursor_shape(&shape);
        }
        if let Some((x, y, visible)) = self
            .pending_cursor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            guard.set_cursor((x, y), visible);
        }
        guard.present(frame)
    }

    fn resize(&mut self, size: (u32, u32)) -> rc_types::Result<()> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.pending_resize.store(0, Ordering::Release);
        guard.resize(size)
    }

    fn set_vsync(&mut self, on: bool) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_vsync(on);
    }

    fn set_pacing_fps(&mut self, fps: Option<u32>) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_pacing_fps(fps);
    }

    fn set_cursor(&mut self, pos: (i32, i32), visible: bool) {
        match self.inner.try_lock() {
            Ok(mut guard) => {
                *self
                    .pending_cursor
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                guard.set_cursor(pos, visible);
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                // `present()` 正在等待 `CAMetalLayer::nextDrawable()` 回收时，绝不阻塞主会话循环，
                // 缓存最新光标等待 `present()` 在持锁区间原子补刷。
                *self
                    .pending_cursor
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some((pos.0, pos.1, visible));
            }
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                *self
                    .pending_cursor
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                poisoned.into_inner().set_cursor(pos, visible);
            }
        }
    }

    fn set_cursor_shape(&mut self, shape: &rc_render::CursorShape) -> rc_types::Result<()> {
        shape.validate()?;
        match self.inner.try_lock() {
            Ok(mut guard) => {
                *self
                    .pending_cursor_shape
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                guard.set_cursor_shape(shape)
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                *self
                    .pending_cursor_shape
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(shape.clone());
                Ok(())
            }
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                *self
                    .pending_cursor_shape
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                poisoned.into_inner().set_cursor_shape(shape)
            }
        }
    }

    fn set_cursor_compositing(&mut self, on: bool) {
        match self.inner.try_lock() {
            Ok(mut guard) => {
                *self
                    .pending_cursor_compositing
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                guard.set_cursor_compositing(on);
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                *self
                    .pending_cursor_compositing
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(on);
            }
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                *self
                    .pending_cursor_compositing
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                poisoned.into_inner().set_cursor_compositing(on);
            }
        }
    }

    fn apply_still_tile(&mut self, patch: &rc_render::StillTilePatch) -> rc_types::Result<()> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .apply_still_tile(patch)
    }

    fn invalidate_still_tiles(&mut self, dirty_rects: &[rc_types::Rect]) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate_still_tiles(dirty_rects);
    }

    fn clear_still_tiles(&mut self) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear_still_tiles();
    }

    fn diag_counters(&self) -> Option<Arc<rc_render::RenderDiagCounters>> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .diag_counters()
    }
}

/// 按平台、硬件偏好及可选无头旁路覆盖构造剪贴板后端。
///
/// 若 `overrides.clipboard_factory` 为 `Some`，直接走自定义每会话隔离剪贴板后端（绝不触碰本机系统剪贴板）；
/// 否则沿用既有策略：仅 `prefer_hardware == true` 时挂接本机真实系统剪贴板。
pub(in crate::session_bridge) fn create_clipboard_backend(
    prefer_hardware: bool,
    overrides: Option<&super::headless_overrides::SessionHeadlessOverrides>,
) -> Option<Box<dyn ClipboardBackend>> {
    if let Some(factory) = overrides.and_then(|o| o.clipboard_factory.as_ref()) {
        return factory();
    }
    if !prefer_hardware {
        return None;
    }
    rc_session::create_system_clipboard().ok()
}

/// 包装底层 [`Transport`]（`QuicTransport`、`P2pQuicConnection` 或 `TcpRelayTransport`）：
/// - 在 `poll` 入口响应本地断连标记（H3：握手期即时中止 45s 等待并取消远端审批弹窗，中继态即时切断套接字）；
/// - 在 `poll` 入口排空上层排队的手动控制消息（如 `SetBitrate(Manual)`），
///   无需改动 `rc-session` 状态机或协议。
pub(in crate::session_bridge) struct BridgeTransport {
    pub(in crate::session_bridge) inner: Box<dyn Transport>,
    pub(in crate::session_bridge) pending_control: Arc<Mutex<VecDeque<Vec<u8>>>>,
    pub(in crate::session_bridge) disconnect_flag: Arc<AtomicBool>,
    pub(in crate::session_bridge) relay_shutdown: Option<RelayShutdownHandle>,
    pub(in crate::session_bridge) streaming_started: Arc<AtomicBool>,
}

impl BridgeTransport {
    fn flush_pending_control(&mut self) {
        if !self.streaming_started.load(Ordering::Acquire) {
            return;
        }
        loop {
            let next_msg = {
                let mut q = self
                    .pending_control
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                q.pop_front()
            };
            let Some(msg) = next_msg else {
                break;
            };
            match self.inner.send_reliable(&msg) {
                Ok(()) => {}
                Err(e) if e.is_would_block() => {
                    let mut q = self
                        .pending_control
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    q.push_front(msg);
                    break;
                }
                Err(_) => break,
            }
        }
    }
}

impl Transport for BridgeTransport {
    fn send_datagram(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.inner.send_datagram(data)
    }

    fn send_datagrams_batch(&mut self, datagrams: &[Vec<u8>]) -> rc_types::Result<usize> {
        self.inner.send_datagrams_batch(datagrams)
    }

    fn send_datagrams_owned(&mut self, datagrams: Vec<Vec<u8>>) -> rc_types::Result<usize> {
        self.inner.send_datagrams_owned(datagrams)
    }

    fn send_reliable(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.inner.send_reliable(data)
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.inner.send_reliable_urgent(data)
    }

    fn poll(&mut self, timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
        if self.disconnect_flag.load(Ordering::Acquire)
            && (self.relay_shutdown.is_some() || !self.streaming_started.load(Ordering::Acquire))
        {
            if let Some(ref handle) = self.relay_shutdown {
                handle.shutdown();
            }
            return Ok(vec![NetEvent::Disconnected {
                reason: "用户主动断开".to_string(),
            }]);
        }
        self.flush_pending_control();
        self.inner.poll(timeout)
    }

    fn stats(&self) -> NetStats {
        self.inner.stats()
    }

    fn set_pacing_rate(&mut self, bps: u64) {
        self.inner.set_pacing_rate(bps);
    }

    fn set_tail_drop_non_idr(&mut self, enabled: bool) {
        self.inner.set_tail_drop_non_idr(enabled);
    }

    fn tx_queued_bytes(&self) -> usize {
        self.inner.tx_queued_bytes()
    }

    fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
        self.inner.tx_queued_bytes_and_idr()
    }

    fn tx_queue_snapshot_for_stream(&self, layer_id: u8) -> Option<rc_net::StreamTxQueueSnapshot> {
        self.inner.tx_queue_snapshot_for_stream(layer_id)
    }

    fn tx_queued_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.inner.tx_queued_bytes_for_stream(layer_id)
    }

    fn tx_queued_idr_bytes(&self) -> usize {
        self.inner.tx_queued_idr_bytes()
    }

    fn tx_queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.inner.tx_queued_idr_bytes_for_stream(layer_id)
    }

    fn tx_dropped_datagrams(&self) -> u64 {
        self.inner.tx_dropped_datagrams()
    }

    fn tx_abandoned_idr_frames(&self) -> u64 {
        self.inner.tx_abandoned_idr_frames()
    }

    fn rx_loss_counters(&self) -> Option<(u64, u64)> {
        self.inner.rx_loss_counters()
    }

    fn notify_fec_recovered(&mut self, header: &rc_proto::MediaHeader) {
        self.inner.notify_fec_recovered(header);
    }

    fn reset_layer(&self, layer_id: u8) {
        self.inner.reset_layer(layer_id);
    }

    fn tx_diag_snapshot(&self) -> rc_net::TransportTxDiag {
        self.inner.tx_diag_snapshot()
    }

    fn rx_diag_snapshot(&self) -> rc_net::TransportRxDiag {
        self.inner.rx_diag_snapshot()
    }

    fn tx_loss_rate(&self) -> f32 {
        self.inner.tx_loss_rate()
    }

    fn reliable_tx_queued_len(&self) -> usize {
        self.inner.reliable_tx_queued_len()
    }

    fn has_live_rtt(&self) -> bool {
        self.inner.has_live_rtt()
    }

    fn wake_handle(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        self.inner.wake_handle()
    }

    fn max_media_payload_hint(&self) -> Option<usize> {
        self.inner.max_media_payload_hint()
    }

    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.remote_addr()
    }

    fn is_reliable_media(&self) -> bool {
        self.inner.is_reliable_media()
    }
}

pub(in crate::session_bridge) struct LanQuicTransport {
    pub(in crate::session_bridge) transport: rc_net::quic::QuicTransport,
    pub(in crate::session_bridge) _endpoint: QuicEndpoint,
}

impl Transport for LanQuicTransport {
    fn send_datagram(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.transport.send_datagram(data)
    }

    fn send_datagrams_batch(&mut self, datagrams: &[Vec<u8>]) -> rc_types::Result<usize> {
        self.transport.send_datagrams_batch(datagrams)
    }

    fn send_datagrams_owned(&mut self, datagrams: Vec<Vec<u8>>) -> rc_types::Result<usize> {
        self.transport.send_datagrams_owned(datagrams)
    }

    fn send_reliable(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.transport.send_reliable(data)
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> rc_types::Result<()> {
        self.transport.send_reliable_urgent(data)
    }

    fn poll(&mut self, timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
        self.transport.poll(timeout)
    }

    fn stats(&self) -> NetStats {
        self.transport.stats()
    }

    fn set_pacing_rate(&mut self, bps: u64) {
        self.transport.set_pacing_rate(bps);
    }

    fn set_tail_drop_non_idr(&mut self, enabled: bool) {
        self.transport.set_tail_drop_non_idr(enabled);
    }

    fn tx_queued_bytes(&self) -> usize {
        self.transport.tx_queued_bytes()
    }

    fn tx_queued_bytes_and_idr(&self) -> Option<(usize, usize)> {
        self.transport.tx_queued_bytes_and_idr()
    }

    fn tx_queue_snapshot_for_stream(&self, layer_id: u8) -> Option<rc_net::StreamTxQueueSnapshot> {
        self.transport.tx_queue_snapshot_for_stream(layer_id)
    }

    fn tx_queued_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.transport.tx_queued_bytes_for_stream(layer_id)
    }

    fn tx_queued_idr_bytes(&self) -> usize {
        self.transport.tx_queued_idr_bytes()
    }

    fn tx_queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
        self.transport.tx_queued_idr_bytes_for_stream(layer_id)
    }

    fn tx_dropped_datagrams(&self) -> u64 {
        self.transport.tx_dropped_datagrams()
    }

    fn tx_abandoned_idr_frames(&self) -> u64 {
        self.transport.tx_abandoned_idr_frames()
    }

    fn rx_loss_counters(&self) -> Option<(u64, u64)> {
        self.transport.rx_loss_counters()
    }

    fn notify_fec_recovered(&mut self, header: &rc_proto::MediaHeader) {
        self.transport.notify_fec_recovered(header);
    }

    fn reset_layer(&self, layer_id: u8) {
        self.transport.reset_layer(layer_id);
    }

    fn tx_diag_snapshot(&self) -> rc_net::TransportTxDiag {
        self.transport.tx_diag_snapshot()
    }

    fn rx_diag_snapshot(&self) -> rc_net::TransportRxDiag {
        self.transport.rx_diag_snapshot()
    }

    fn tx_loss_rate(&self) -> f32 {
        self.transport.tx_loss_rate()
    }

    fn reliable_tx_queued_len(&self) -> usize {
        self.transport.reliable_tx_queued_len()
    }

    fn has_live_rtt(&self) -> bool {
        self.transport.has_live_rtt()
    }

    fn is_reliable_media(&self) -> bool {
        self.transport.is_reliable_media()
    }

    fn wake_handle(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        self.transport.wake_handle()
    }

    fn max_media_payload_hint(&self) -> Option<usize> {
        self.transport.max_media_payload_hint()
    }

    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.transport.local_addr()
    }

    fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        Transport::remote_addr(&self.transport)
    }
}

/// 按收到音频包的 `(sample_rate, channels)` 校验/重建播放器（M9）：
/// 若格式与当前播放器不同，先调用旧播放器 `stop()` 再按新格式重建并同步静音态。
pub(in crate::session_bridge) fn ensure_audio_player_for_format(
    audio_player: &mut Option<Box<dyn AudioPlayer>>,
    audio_player_format: &mut Option<(u32, u8)>,
    sample_rate: u32,
    channels: u8,
    audio_muted: bool,
    make_player: impl FnOnce(u32, u8) -> Box<dyn AudioPlayer>,
) {
    let target_format = (sample_rate, channels);
    if *audio_player_format != Some(target_format) {
        if let Some(mut old_player) = audio_player.take() {
            old_player.stop();
        }
        let mut player = make_player(sample_rate, channels);
        player.set_muted(audio_muted);
        *audio_player = Some(player);
        *audio_player_format = Some(target_format);
    }
}

/// 将收到的音频帧包解码为线性 PCM16 采样；不支持的编码或非法包返回 `None`。
pub(in crate::session_bridge) fn decode_audio_packet_samples(
    pkt: &AudioFramePacket,
) -> Option<Vec<i16>> {
    match pkt.codec {
        AUDIO_CODEC_IMA_ADPCM => decode_ima_adpcm(&pkt.data, pkt.channels).ok(),
        AUDIO_CODEC_PCM16 => {
            if !pkt.data.len().is_multiple_of(2) {
                return None;
            }
            let mut samples = Vec::with_capacity(pkt.data.len() / 2);
            for chunk in pkt.data.as_chunks::<2>().0 {
                samples.push(i16::from_le_bytes([chunk[0], chunk[1]]));
            }
            Some(samples)
        }
        _ => None,
    }
}

/// 构造音频控制 JSON 载荷（`{"muted": bool}`）。
pub(in crate::session_bridge) fn encode_audio_ctrl_muted(muted: bool) -> Vec<u8> {
    serde_json::json!({ "muted": muted })
        .to_string()
        .into_bytes()
}

#[derive(Clone)]
pub(in crate::session_bridge) enum ActiveRelayInterrupt {
    Dialing(Arc<AtomicBool>),
    Connected(RelayShutdownHandle),
}

impl ActiveRelayInterrupt {
    pub(in crate::session_bridge) fn interrupt(&self) {
        match self {
            Self::Dialing(cancel) => cancel.store(true, Ordering::Release),
            Self::Connected(handle) => handle.shutdown(),
        }
    }
}

pub(in crate::session_bridge) struct RelayInterruptSlotGuard<'a> {
    pub(in crate::session_bridge) slot: &'a Mutex<Option<ActiveRelayInterrupt>>,
}

impl Drop for RelayInterruptSlotGuard<'_> {
    fn drop(&mut self) {
        *self.slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// 构造控制端管线（硬件优先 + 假后端降级；离线单测兼容入口）。
#[cfg(test)]
pub(in crate::session_bridge) fn build_controller_pipeline(
    pcfg: &PipelineConfig,
    prefer_hardware: bool,
    prefer_hardware_decode: bool,
    session_start: Instant,
    preallocated_surface: Option<&PreallocatedRenderSurface>,
) -> rc_types::Result<BuiltPipeline> {
    let info_slot: ActiveDecoderInfoSlot = Arc::new(ActiveDecoderInfoShared::new());
    let manual_bypass = Arc::new(AtomicBool::new(false));
    build_controller_pipeline_with_policy(
        pcfg,
        prefer_hardware,
        prefer_hardware_decode,
        session_start,
        preallocated_surface,
        &info_slot,
        &manual_bypass,
    )
}

/// 构造控制端管线并挂载会话级解码器热切策略与诚实加速诊断槽（N11：严禁覆盖 `prefer_hardware_decode == false`）。
#[allow(dead_code)]
pub(in crate::session_bridge) fn build_controller_pipeline_with_policy(
    pcfg: &PipelineConfig,
    prefer_hardware: bool,
    prefer_hardware_decode: bool,
    session_start: Instant,
    preallocated_surface: Option<&PreallocatedRenderSurface>,
    active_decoder_info: &ActiveDecoderInfoSlot,
    manual_bypass_cache: &Arc<AtomicBool>,
) -> rc_types::Result<BuiltPipeline> {
    build_controller_pipeline_with_overrides(
        pcfg,
        prefer_hardware,
        prefer_hardware_decode,
        session_start,
        preallocated_surface,
        active_decoder_info,
        manual_bypass_cache,
        None,
    )
}

/// 构造控制端管线（支持无头渲染器覆盖与原始编码帧只读旁路 `raw_video_tap`）。
#[allow(clippy::too_many_arguments)]
pub(in crate::session_bridge) fn build_controller_pipeline_with_overrides(
    pcfg: &PipelineConfig,
    prefer_hardware: bool,
    prefer_hardware_decode: bool,
    session_start: Instant,
    preallocated_surface: Option<&PreallocatedRenderSurface>,
    active_decoder_info: &ActiveDecoderInfoSlot,
    manual_bypass_cache: &Arc<AtomicBool>,
    overrides: Option<&super::headless_overrides::SessionHeadlessOverrides>,
) -> rc_types::Result<BuiltPipeline> {
    let raw_tap = overrides.and_then(|o| o.raw_video_tap.clone());
    let custom_renderer = overrides.and_then(|o| o.renderer_factory.as_ref());
    if prefer_hardware {
        match try_hardware_controller_stack_with_policy(
            pcfg,
            prefer_hardware_decode,
            session_start,
            preallocated_surface,
            active_decoder_info,
            manual_bypass_cache,
            custom_renderer,
        ) {
            Ok(mut hw) => {
                if raw_tap.is_some() {
                    hw.pipeline.set_raw_video_tap(raw_tap);
                }
                return Ok(hw);
            }
            Err(e) => {
                eprintln!(
                    "rc-ui: hardware controller stack unavailable, falling back to fake: {e}"
                );
            }
        }
        let (mut pipeline, renderer, pending_resize, rend_label) =
            fake_controller_stack_with_renderer(pcfg, custom_renderer)?;
        if raw_tap.is_some() {
            pipeline.set_raw_video_tap(raw_tap);
        }
        active_decoder_info.set(
            Some("fake".to_string()),
            rc_pipeline::CodecAccelerationEvidence::Software,
        );
        let backend_label = match rend_label {
            Some(rl) => format!("fake+{rl}(降级)"),
            None => "fake(降级)".to_string(),
        };
        return Ok(BuiltPipeline {
            pipeline,
            backend_label,
            renderer,
            pending_resize,
            layer_addr: 0,
            is_hardware: false,
        });
    }
    let _ = (session_start, prefer_hardware_decode);
    let (mut pipeline, renderer, pending_resize, rend_label) =
        fake_controller_stack_with_renderer(pcfg, custom_renderer)?;
    if raw_tap.is_some() {
        pipeline.set_raw_video_tap(raw_tap);
    }
    active_decoder_info.set(
        Some("fake".to_string()),
        rc_pipeline::CodecAccelerationEvidence::Software,
    );
    let backend_label = match rend_label {
        Some(rl) => format!("fake+{rl}"),
        None => "fake".to_string(),
    };
    Ok(BuiltPipeline {
        pipeline,
        backend_label,
        renderer,
        pending_resize,
        layer_addr: 0,
        is_hardware: false,
    })
}

/// 平台真实解码 + 硬件/无头渲染栈（`prefer_hardware_decode == false` 时保留真实平台后端但诚实传递软解策略）。
fn try_hardware_controller_stack_with_policy(
    pcfg: &PipelineConfig,
    prefer_hardware_decode: bool,
    session_start: Instant,
    preallocated_surface: Option<&PreallocatedRenderSurface>,
    active_decoder_info: &ActiveDecoderInfoSlot,
    manual_bypass_cache: &Arc<AtomicBool>,
    custom_renderer: Option<&super::headless_overrides::HeadlessRendererFactory>,
) -> rc_types::Result<BuiltPipeline> {
    let mut hw_cfg = pcfg.clone();
    hw_cfg.prefer_hardware = prefer_hardware_decode;
    let init_policy = rc_pipeline::CodecAttemptPolicy {
        mode: rc_pipeline::CodecAttemptMode::Auto,
        require_hardware: false,
        bypass_soft_probe_cache: false,
        allow_low_perf_candidate: false,
        attempt_id: 0,
    };
    let created = rc_pipeline::select_decoder_for_attempt(&hw_cfg, &init_policy)?;
    let dl = created.label;
    let initial_accel = created.acceleration;
    if dl == "fake" {
        return Err(rc_types::Error::InvalidConfig(format!(
            "hardware decoder unavailable, got {dl}"
        )));
    }
    let (mut renderer_box, rend_label, layer_addr) = if let Some(factory) = custom_renderer {
        let (r, label) = factory(pcfg)?;
        (r, label, 0usize)
    } else {
        let hw_rend = crate::platform::create_hardware_renderer(
            pcfg.resolution.width,
            pcfg.resolution.height,
            session_start,
            preallocated_surface,
        )
        .map_err(rc_types::Error::InvalidConfig)?;
        (
            hw_rend.renderer,
            hw_rend.label.to_string(),
            hw_rend.layer_addr,
        )
    };
    // 生产渲染默认关闭同步 `AntiBurstPacer` 阻塞等待（实测 120fps 下同步睡 4.16ms 会直接抬高
    // frm +4.1ms 并把 `rc-ctrl-decode` 拖成队列积压与 0% 丢包 IDR 风暴）；`set_pacing_fps` 接口保留供诊断显式开启。
    renderer_box.set_pacing_fps(None);
    let shared: RendererHandle = Arc::new(Mutex::new(renderer_box));
    let pending_resize = Arc::new(AtomicU64::new(0));
    let wrapper = SharedRenderer::new(Arc::clone(&shared), Arc::clone(&pending_resize));
    let mut pipeline =
        ControllerPipeline::with_backends(hw_cfg, created.decoder, Box::new(wrapper))?;
    active_decoder_info.set(Some(dl.to_string()), initial_accel);

    let swap_info = Arc::clone(active_decoder_info);
    let swap_manual = Arc::clone(manual_bypass_cache);
    pipeline.set_decoder_swap_factory(Arc::new(move |next_cfg: &PipelineConfig| {
        let mut req_cfg = next_cfg.clone();
        req_cfg.prefer_hardware = prefer_hardware_decode;
        let is_manual = swap_manual.load(Ordering::Acquire);
        let policy = rc_pipeline::CodecAttemptPolicy {
            mode: if is_manual {
                rc_pipeline::CodecAttemptMode::Manual
            } else {
                rc_pipeline::CodecAttemptMode::Auto
            },
            require_hardware: false,
            bypass_soft_probe_cache: is_manual,
            allow_low_perf_candidate: is_manual,
            attempt_id: 0,
        };
        let swapped = rc_pipeline::select_decoder_for_attempt(&req_cfg, &policy)?;
        if swapped.label == "fake" {
            return Err(rc_types::Error::Decoder(
                "decoder swap resolved to fake backend".to_string(),
            ));
        }
        swap_info.set(Some(swapped.label.to_string()), swapped.acceleration);
        Ok(swapped.decoder)
    }));

    let is_hw = prefer_hardware_decode
        && !matches!(
            initial_accel,
            rc_pipeline::CodecAccelerationEvidence::Software
        );
    Ok(BuiltPipeline {
        pipeline,
        backend_label: format!("{dl}+{rend_label}"),
        renderer: shared,
        pending_resize,
        layer_addr,
        is_hardware: is_hw,
    })
}

/// 假后端控制端栈：`FakeDecoder` + `FakeRenderer`。
pub(in crate::session_bridge) fn fake_controller_stack(
    pcfg: &PipelineConfig,
) -> rc_types::Result<(ControllerPipeline, RendererHandle, Arc<AtomicU64>)> {
    let (pipeline, shared, pending_resize, _) = fake_controller_stack_with_renderer(pcfg, None)?;
    Ok((pipeline, shared, pending_resize))
}

fn fake_controller_stack_with_renderer(
    pcfg: &PipelineConfig,
    custom_renderer: Option<&super::headless_overrides::HeadlessRendererFactory>,
) -> rc_types::Result<(
    ControllerPipeline,
    RendererHandle,
    Arc<AtomicU64>,
    Option<String>,
)> {
    let decoder = rc_decode::FakeDecoder::new(rc_decode::FakeDecoderConfig {
        resolution: pcfg.resolution,
        ..rc_decode::FakeDecoderConfig::default()
    })?;
    let (renderer_box, rend_label): (Box<dyn Renderer>, Option<String>) =
        if let Some(factory) = custom_renderer {
            let (r, label) = factory(pcfg)?;
            (r, Some(label))
        } else {
            let renderer = rc_render::FakeRenderer::new(rc_render::FakeRendererConfig {
                size: (pcfg.resolution.width, pcfg.resolution.height),
                ..rc_render::FakeRendererConfig::default()
            })?;
            (Box::new(renderer), None)
        };
    let shared: RendererHandle = Arc::new(Mutex::new(renderer_box));
    let pending_resize = Arc::new(AtomicU64::new(0));
    let wrapper = SharedRenderer::new(Arc::clone(&shared), Arc::clone(&pending_resize));
    let mut fake_cfg = pcfg.clone();
    // 明确关闭假后端管线内部的 prefer_hardware，避免热切不同 codec 时误调硬件工厂报错锁死。
    fake_cfg.prefer_hardware = false;
    let pipeline =
        ControllerPipeline::with_backends(fake_cfg, Box::new(decoder), Box::new(wrapper))?;
    Ok((pipeline, shared, pending_resize, rend_label))
}
