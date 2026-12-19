//! 无头帧接收器、静止无损文字层合成、区域裁剪缩放与有界 PNG 编码。
//!
//! 严格兼容 RabbitControl 铁律 2（屏幕静止零编码）：
//! - 正常串流期间 [`HeadlessFrameSink::present`] 仅原子覆盖单槽最新帧句柄，零 CPU 拷贝；
//! - 仅在 Agent 调用 `screenshot` / `wait` 时按需经 [`CtlPlatformHooks::readback_frame_bgra`]
//!   读回当前帧并叠加已收到的 [`StillTilePatch`] 无损文字补丁；
//! - `wait` 循环内仅计算 8×8 感知哈希，只在返回前编码一次 PNG，避免逐帧重复压缩；
//! - 输出 PNG 严格等比缩放并受 [`MAX_PNG_BYTES`]（2 MiB）硬上限约束。

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rc_decode::DecodedFrame;
use rc_render::{Renderer, StillTilePatch};
use rc_types::{PixelFormat, Rect, Result, Timestamp};

use crate::error::{CtlError, CtlErrorCode};
use crate::hooks::{CtlPlatformHooks, RetainedFrame, StubPlatformHooks};
use crate::observation::PixelRect;

/// 单张输出给 Agent 的 PNG 字节硬上限（2 MiB）。
pub const MAX_PNG_BYTES: usize = 2 * 1024 * 1024;

/// 截图默认最长边（像素）。
pub const DEFAULT_MAX_EDGE: u32 = 1280;

/// 截图允许的最小最长边（像素）。
pub const MIN_MAX_EDGE: u32 = 64;

/// 截图允许的最大最长边（像素）。
pub const MAX_MAX_EDGE: u32 = 2048;

/// 紧密排列的 CPU `BGRA8` 图像（stride = `width * 4`）。
#[derive(Debug, Clone)]
pub struct BgraImage {
    /// 图像宽度（像素）。
    pub width: u32,
    /// 图像高度（像素）。
    pub height: u32,
    /// 像素字节（`BGRA8`，长度 = `width * height * 4`）。
    pub data: Vec<u8>,
}

impl BgraImage {
    fn expected_len(&self) -> Option<usize> {
        (self.width as usize)
            .checked_mul(self.height as usize)?
            .checked_mul(4)
    }

    fn validate_buffer(&self) -> std::result::Result<(), CtlError> {
        let Some(need) = self.expected_len() else {
            return Err(CtlError::new(CtlErrorCode::Internal, "图像尺寸乘法溢出"));
        };
        if self.width == 0 || self.height == 0 || self.data.len() < need {
            return Err(CtlError::new(
                CtlErrorCode::Internal,
                "图像缓冲区尺寸无效或数据截断",
            ));
        }
        Ok(())
    }

    /// 裁剪指定像素区域（使用 `checked_add` / `checked_mul` 严格防溢出与越界）。
    pub fn crop(&self, rect: PixelRect) -> std::result::Result<Self, CtlError> {
        self.validate_buffer()?;
        let end_x = rect.x.checked_add(rect.width);
        let end_y = rect.y.checked_add(rect.height);
        if rect.width == 0
            || rect.height == 0
            || end_x.is_none_or(|x| x > self.width)
            || end_y.is_none_or(|y| y > self.height)
        {
            return Err(CtlError::new(
                CtlErrorCode::CoordOutOfBounds,
                format!(
                    "裁剪区域 ({}, {}, {}x{}) 超出源帧 {}x{}",
                    rect.x, rect.y, rect.width, rect.height, self.width, self.height
                ),
            ));
        }
        let Some(out_len) = (rect.width as usize)
            .checked_mul(rect.height as usize)
            .and_then(|n| n.checked_mul(4))
        else {
            return Err(CtlError::new(CtlErrorCode::Internal, "裁剪尺寸溢出"));
        };
        let mut out = Vec::with_capacity(out_len);
        let src_stride = (self.width as usize) * 4;
        let row_bytes = (rect.width as usize) * 4;
        for row in 0..rect.height as usize {
            let start = (rect.y as usize + row) * src_stride + (rect.x as usize) * 4;
            out.extend_from_slice(&self.data[start..start + row_bytes]);
        }
        Ok(Self {
            width: rect.width,
            height: rect.height,
            data: out,
        })
    }

    /// 按目标最长边等比双线性缩小（不放大，保持宽高比）。
    #[must_use]
    pub fn downscale_max_edge(&self, max_edge: u32) -> Self {
        let clamped = max_edge.clamp(MIN_MAX_EDGE, MAX_MAX_EDGE);
        let longest = self.width.max(self.height);
        if longest <= clamped || self.width == 0 || self.height == 0 {
            return self.clone();
        }
        let scale = f64::from(clamped) / f64::from(longest);
        let dst_w = ((f64::from(self.width) * scale).round() as u32).max(1);
        let dst_h = ((f64::from(self.height) * scale).round() as u32).max(1);
        self.resize_bilinear(dst_w, dst_h)
    }

    /// 双线性缩放至指定尺寸 `(dst_w, dst_h)`（空或畸形缓冲安全返回，绝不 panic）。
    #[must_use]
    pub fn resize_bilinear(&self, dst_w: u32, dst_h: u32) -> Self {
        if self.validate_buffer().is_err() || (dst_w == self.width && dst_h == self.height) {
            return self.clone();
        }
        let sw = self.width as usize;
        let sh = self.height as usize;
        let dw = dst_w.max(1) as usize;
        let dh = dst_h.max(1) as usize;
        let Some(out_len) = dw.checked_mul(dh).and_then(|n| n.checked_mul(4)) else {
            return self.clone();
        };
        let mut out = vec![0u8; out_len];
        let x_ratio = sw as f64 / dw as f64;
        let y_ratio = sh as f64 / dh as f64;

        for dy in 0..dh {
            let sy = ((dy as f64 + 0.5) * y_ratio - 0.5).clamp(0.0, (sh - 1) as f64);
            let y0 = sy.floor() as usize;
            let y1 = (y0 + 1).min(sh - 1);
            let fy = sy - y0 as f64;
            let inv_fy = 1.0 - fy;

            for dx in 0..dw {
                let sx = ((dx as f64 + 0.5) * x_ratio - 0.5).clamp(0.0, (sw - 1) as f64);
                let x0 = sx.floor() as usize;
                let x1 = (x0 + 1).min(sw - 1);
                let fx = sx - x0 as f64;
                let inv_fx = 1.0 - fx;

                let p00 = (y0 * sw + x0) * 4;
                let p10 = (y0 * sw + x1) * 4;
                let p01 = (y1 * sw + x0) * 4;
                let p11 = (y1 * sw + x1) * 4;
                let dst = (dy * dw + dx) * 4;

                let w00 = inv_fx * inv_fy;
                let w10 = fx * inv_fy;
                let w01 = inv_fx * fy;
                let w11 = fx * fy;

                for c in 0..4 {
                    let v = f64::from(self.data[p00 + c]) * w00
                        + f64::from(self.data[p10 + c]) * w10
                        + f64::from(self.data[p01 + c]) * w01
                        + f64::from(self.data[p11 + c]) * w11;
                    out[dst + c] = v.round().clamp(0.0, 255.0) as u8;
                }
            }
        }
        Self {
            width: dw as u32,
            height: dh as u32,
            data: out,
        }
    }

    /// 叠加一片静止无损文字补丁（[`StillTilePatch`]），提升 IDE/终端小字清晰度。
    pub fn apply_still_tile(&mut self, patch: &StillTilePatch) {
        if self.validate_buffer().is_err() {
            return;
        }
        let rx = patch.rect.x;
        let ry = patch.rect.y;
        let rw = patch.rect.width;
        let rh = patch.rect.height;
        if rw == 0
            || rh == 0
            || rx.checked_add(rw).is_none_or(|x| x > self.width)
            || ry.checked_add(rh).is_none_or(|y| y > self.height)
        {
            return;
        }
        let Some(expected) = (rw as usize)
            .checked_mul(rh as usize)
            .and_then(|n| n.checked_mul(4))
        else {
            return;
        };
        if patch.pixels.len() < expected {
            return;
        }
        let dst_stride = (self.width as usize) * 4;
        let src_stride = (rw as usize) * 4;
        match patch.format {
            PixelFormat::Bgra8 => {
                for row in 0..rh as usize {
                    let d = (ry as usize + row) * dst_stride + (rx as usize) * 4;
                    let s = row * src_stride;
                    self.data[d..d + src_stride].copy_from_slice(&patch.pixels[s..s + src_stride]);
                }
            }
            PixelFormat::Rgba8 => {
                for row in 0..rh as usize {
                    let d = (ry as usize + row) * dst_stride + (rx as usize) * 4;
                    let s = row * src_stride;
                    for col in 0..rw as usize {
                        let so = s + col * 4;
                        let doff = d + col * 4;
                        self.data[doff] = patch.pixels[so + 2];
                        self.data[doff + 1] = patch.pixels[so + 1];
                        self.data[doff + 2] = patch.pixels[so];
                        self.data[doff + 3] = patch.pixels[so + 3];
                    }
                }
            }
            _ => {}
        }
    }

    /// 计算 8×8 网格量化感知哈希（用于 `wait --changed` / `--stable` 区域内容比对）。
    #[must_use]
    pub fn compute_tile_hashes(&self) -> Vec<u64> {
        const GRID: usize = 8;
        let mut hashes = vec![0u64; GRID * GRID];
        if self.validate_buffer().is_err() {
            return hashes;
        }
        let w = self.width as usize;
        let h = self.height as usize;
        for gy in 0..GRID {
            let y0 = gy * h / GRID;
            let y1 = ((gy + 1) * h / GRID).max(y0 + 1).min(h);
            for gx in 0..GRID {
                let x0 = gx * w / GRID;
                let x1 = ((gx + 1) * w / GRID).max(x0 + 1).min(w);
                let mut hash = 0xcbf2_9ce4_8422_2325u64;
                let step_y = ((y1 - y0) / 8).max(1);
                let step_x = ((x1 - x0) / 8).max(1);
                let mut y = y0;
                while y < y1 {
                    let mut x = x0;
                    while x < x1 {
                        let off = (y * w + x) * 4;
                        let b = u64::from(self.data[off] >> 3);
                        let g = u64::from(self.data[off + 1] >> 3);
                        let r = u64::from(self.data[off + 2] >> 3);
                        let q = (r << 10) | (g << 5) | b;
                        hash ^= q;
                        hash = hash.wrapping_mul(0x0100_0000_01b3);
                        x += step_x;
                    }
                    y += step_y;
                }
                hashes[gy * GRID + gx] = hash;
            }
        }
        hashes
    }

    /// 编码为不透明 RGB PNG，超出 `max_bytes` 时按最长边等比缩小（兼顾竖屏）直至满足上限；
    /// 缩至最小边仍超限时返回明确错误。
    pub fn encode_png_bounded(
        &self,
        max_bytes: usize,
    ) -> std::result::Result<(Vec<u8>, [u32; 2]), CtlError> {
        self.validate_buffer()?;
        let mut current = self.clone();
        for _ in 0..10 {
            let bytes = encode_bgra_as_png(&current)?;
            if bytes.len() <= max_bytes {
                return Ok((bytes, [current.width, current.height]));
            }
            let longest = current.width.max(current.height);
            if longest <= MIN_MAX_EDGE {
                return Err(CtlError::new(
                    CtlErrorCode::Internal,
                    format!(
                        "PNG 缩小至最小尺寸仍超过上限 ({} > {max_bytes} 字节)",
                        bytes.len()
                    ),
                ));
            }
            let next_longest = ((f64::from(longest) * 0.75).round() as u32).max(MIN_MAX_EDGE);
            current = current.downscale_max_edge(next_longest);
        }
        Err(CtlError::new(
            CtlErrorCode::Internal,
            format!("PNG 编码在最大降采样轮次后仍超过上限 {max_bytes} 字节"),
        ))
    }
}

fn encode_bgra_as_png(img: &BgraImage) -> std::result::Result<Vec<u8>, CtlError> {
    img.validate_buffer()?;
    let w = img.width;
    let h = img.height;
    let pixel_bytes = (w as usize) * (h as usize) * 4;
    let mut rgb = Vec::with_capacity((w as usize) * (h as usize) * 3);
    for px in img.data[..pixel_bytes].as_chunks::<4>().0 {
        rgb.push(px[2]);
        rgb.push(px[1]);
        rgb.push(px[0]);
    }
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, w, h);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder
            .write_header()
            .map_err(|e| CtlError::new(CtlErrorCode::Internal, format!("PNG header 失败: {e}")))?;
        writer
            .write_image_data(&rgb)
            .map_err(|e| CtlError::new(CtlErrorCode::Internal, format!("PNG 编码失败: {e}")))?;
    }
    Ok(out)
}

/// 按需截取的 PNG 产物与元数据。
#[derive(Debug, Clone)]
pub struct ScreenshotCapture {
    /// PNG 字节流（严格 ≤ 2 MiB）。
    pub png_bytes: Vec<u8>,
    /// 源帧完整尺寸 `[width, height]`。
    pub source_size: [u32; 2],
    /// 实际截取区域（全屏或裁剪区域）。
    pub source_rect: PixelRect,
    /// 输出 PNG 像素尺寸 `[width, height]`。
    pub image_size: [u32; 2],
    /// 截取时对应的解码帧序号。
    pub frame_seq: u64,
    /// 截取时的画面几何纪元。
    pub geometry_epoch: u64,
    /// 8×8 网格感知哈希。
    pub tile_hashes: Vec<u64>,
}

struct PreparedFrame {
    scaled: BgraImage,
    source_size: [u32; 2],
    source_rect: PixelRect,
    frame_seq: u64,
    geometry_epoch: u64,
    tile_hashes: Vec<u64>,
}

impl PreparedFrame {
    fn into_png_capture(self) -> std::result::Result<ScreenshotCapture, CtlError> {
        let (png_bytes, image_size) = self.scaled.encode_png_bounded(MAX_PNG_BYTES)?;
        Ok(ScreenshotCapture {
            png_bytes,
            source_size: self.source_size,
            source_rect: self.source_rect,
            image_size,
            frame_seq: self.frame_seq,
            geometry_epoch: self.geometry_epoch,
            tile_hashes: self.tile_hashes,
        })
    }
}

/// [`HeadlessFrameSink::wait_for_frame`] 返回的已保留帧、静帧补丁列表、帧序号与几何纪元。
pub type WaitedFrame = (Arc<dyn RetainedFrame>, Vec<StillTilePatch>, u64, u64);

struct SinkInner {
    latest_frame: Option<Arc<dyn RetainedFrame>>,
    still_tiles: Vec<StillTilePatch>,
    frame_seq: u64,
    geometry_epoch: u64,
    last_resolution: Option<(u32, u32)>,
    last_frame_at: Option<Instant>,
    closed: bool,
}

/// 跨线程共享的无头帧接收句柄（供会话池与本地预览共同访问）。
#[derive(Clone)]
pub struct HeadlessFrameSink {
    inner: Arc<(Mutex<SinkInner>, Condvar)>,
}

impl Default for HeadlessFrameSink {
    fn default() -> Self {
        Self::new()
    }
}

impl HeadlessFrameSink {
    /// 创建无头帧接收器（初始 `geometry_epoch = 1`）。
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new((
                Mutex::new(SinkInner {
                    latest_frame: None,
                    still_tiles: Vec::new(),
                    frame_seq: 0,
                    geometry_epoch: 1,
                    last_resolution: None,
                    last_frame_at: None,
                    closed: false,
                }),
                Condvar::new(),
            )),
        }
    }

    /// 构造交给 `ControllerPipeline` 的 [`Renderer`] 适配器句柄（使用默认 CPU 保留钩子）。
    #[must_use]
    pub fn as_renderer(&self) -> HeadlessSinkRenderer {
        self.as_renderer_with_hooks(Arc::new(StubPlatformHooks))
    }

    /// 构造绑定平台保留钩子的 [`Renderer`] 适配器句柄（`present()` 返回前同步 retain GPU 帧）。
    #[must_use]
    pub fn as_renderer_with_hooks(&self, hooks: Arc<dyn CtlPlatformHooks>) -> HeadlessSinkRenderer {
        HeadlessSinkRenderer {
            sink: self.clone(),
            hooks,
            logical_ts: 1,
        }
    }

    /// 当前是否已在当前几何纪元收到至少一帧。
    #[must_use]
    pub fn has_frame(&self) -> bool {
        self.inner
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .latest_frame
            .is_some()
    }

    /// 返回 `(frame_seq, geometry_epoch, last_resolution)` 快照。
    #[must_use]
    pub fn snapshot_meta(&self) -> (u64, u64, Option<(u32, u32)>) {
        let g = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        (g.frame_seq, g.geometry_epoch, g.last_resolution)
    }

    /// 手动推进画面几何纪元（例如切显示器或重连后），清空旧帧并唤醒等待者。
    pub fn advance_geometry_epoch(&self) -> u64 {
        let (lock, cv) = &*self.inner;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        g.geometry_epoch = g.geometry_epoch.saturating_add(1);
        g.latest_frame = None;
        g.still_tiles.clear();
        g.last_resolution = None;
        let ep = g.geometry_epoch;
        cv.notify_all();
        ep
    }

    /// 标记会话已关闭，立即唤醒全部在途 `wait` / `screenshot` 等待者。
    pub fn mark_closed(&self) {
        let (lock, cv) = &*self.inner;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        g.closed = true;
        cv.notify_all();
    }

    /// 等待当前纪元至少有一帧就绪（或 `frame_seq > after_seq`）。
    pub fn wait_for_frame(
        &self,
        after_seq: Option<u64>,
        timeout: Duration,
    ) -> std::result::Result<WaitedFrame, CtlError> {
        let deadline = Instant::now() + timeout;
        let (lock, cv) = &*self.inner;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if g.closed {
                return Err(CtlError::new(
                    CtlErrorCode::SessionNotFound,
                    "会话已关闭，无法获取画面帧",
                ));
            }
            let seq_ok = after_seq.is_none_or(|min| g.frame_seq > min);
            if seq_ok {
                if let Some(frame) = g.latest_frame.as_ref().map(Arc::clone) {
                    return Ok((frame, g.still_tiles.clone(), g.frame_seq, g.geometry_epoch));
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(CtlError::new(
                    CtlErrorCode::FrameTimeout,
                    "等待远端画面帧超时",
                ));
            }
            let rem = deadline.saturating_duration_since(now);
            let (next_g, _) = cv.wait_timeout(g, rem).unwrap_or_else(|e| e.into_inner());
            g = next_g;
        }
    }

    fn prepare_frame(
        &self,
        _hooks: &dyn CtlPlatformHooks,
        region: Option<PixelRect>,
        max_edge: u32,
        after_seq: Option<u64>,
        timeout: Duration,
        map_oob_as_stale: bool,
    ) -> std::result::Result<PreparedFrame, CtlError> {
        let (frame, tiles, frame_seq, geometry_epoch) = self.wait_for_frame(after_seq, timeout)?;
        let mut bgra = frame
            .readback_bgra()
            .map_err(|e| CtlError::new(CtlErrorCode::Internal, format!("帧读回失败: {e}")))?;
        for tile in &tiles {
            bgra.apply_still_tile(tile);
        }
        let source_size = [bgra.width, bgra.height];
        let (cropped, source_rect) = if let Some(rect) = region {
            let c = bgra.crop(rect).map_err(|err| {
                if map_oob_as_stale && err.code == CtlErrorCode::CoordOutOfBounds {
                    CtlError::new(
                        CtlErrorCode::StaleObservation,
                        "等待期间画面分辨率缩小，原观测区域已过期，请重新截图",
                    )
                } else {
                    err
                }
            })?;
            (c, rect)
        } else {
            let rect = PixelRect {
                x: 0,
                y: 0,
                width: bgra.width,
                height: bgra.height,
            };
            (bgra, rect)
        };
        let scaled = cropped.downscale_max_edge(max_edge);
        let tile_hashes = scaled.compute_tile_hashes();
        Ok(PreparedFrame {
            scaled,
            source_size,
            source_rect,
            frame_seq,
            geometry_epoch,
            tile_hashes,
        })
    }

    /// 按需截取当前画面并编码为有界 PNG。
    pub fn capture_png(
        &self,
        hooks: &dyn CtlPlatformHooks,
        region: Option<PixelRect>,
        max_edge: u32,
        after_seq: Option<u64>,
        timeout: Duration,
    ) -> std::result::Result<ScreenshotCapture, CtlError> {
        self.prepare_frame(hooks, region, max_edge, after_seq, timeout, false)?
            .into_png_capture()
    }

    /// 等待指定区域画面发生变化（循环内仅算哈希，变化或超时后只编一次 PNG）。
    pub fn wait_until_changed(
        &self,
        hooks: &dyn CtlPlatformHooks,
        baseline_hashes: &[u64],
        region: Option<PixelRect>,
        max_edge: u32,
        after_seq: u64,
        timeout: Duration,
    ) -> std::result::Result<(ScreenshotCapture, bool), CtlError> {
        let deadline = Instant::now() + timeout;
        let mut cursor_seq = after_seq;
        let mut last_prepared: Option<PreparedFrame> = None;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                let final_frame = match last_prepared {
                    Some(f) => f,
                    None => self.prepare_frame(
                        hooks,
                        region,
                        max_edge,
                        None,
                        Duration::from_millis(50),
                        true,
                    )?,
                };
                return Ok((final_frame.into_png_capture()?, false));
            }
            match self.prepare_frame(hooks, region, max_edge, Some(cursor_seq), rem, true) {
                Ok(prep) => {
                    cursor_seq = prep.frame_seq;
                    if prep.tile_hashes != baseline_hashes {
                        return Ok((prep.into_png_capture()?, true));
                    }
                    last_prepared = Some(prep);
                }
                Err(e) if e.code == CtlErrorCode::FrameTimeout => {
                    let final_frame = match last_prepared {
                        Some(f) => f,
                        None => self.prepare_frame(
                            hooks,
                            region,
                            max_edge,
                            None,
                            Duration::from_millis(50),
                            true,
                        )?,
                    };
                    return Ok((final_frame.into_png_capture()?, false));
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// 等待指定区域画面持续稳定 `stable_for` 时长（循环内零重复 PNG 编码，契合铁律 2 静屏零帧）。
    pub fn wait_until_stable(
        &self,
        hooks: &dyn CtlPlatformHooks,
        region: Option<PixelRect>,
        max_edge: u32,
        stable_for: Duration,
        timeout: Duration,
    ) -> std::result::Result<(ScreenshotCapture, bool), CtlError> {
        let deadline = Instant::now() + timeout;
        let mut last_prep = self.prepare_frame(
            hooks,
            region,
            max_edge,
            None,
            timeout.min(Duration::from_secs(2)),
            true,
        )?;
        let mut stable_since = Instant::now();
        loop {
            let now = Instant::now();
            if now.saturating_duration_since(stable_since) >= stable_for {
                return Ok((last_prep.into_png_capture()?, true));
            }
            if now >= deadline {
                return Ok((last_prep.into_png_capture()?, false));
            }
            let need_stable =
                stable_for.saturating_sub(now.saturating_duration_since(stable_since));
            let wait_slice = need_stable.min(deadline.saturating_duration_since(now));
            match self.prepare_frame(
                hooks,
                region,
                max_edge,
                Some(last_prep.frame_seq),
                wait_slice,
                true,
            ) {
                Ok(next_prep) => {
                    if next_prep.tile_hashes != last_prep.tile_hashes {
                        stable_since = Instant::now();
                    }
                    last_prep = next_prep;
                }
                Err(e) if e.code == CtlErrorCode::FrameTimeout => {
                    if Instant::now().saturating_duration_since(stable_since) >= stable_for {
                        return Ok((last_prep.into_png_capture()?, true));
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// 交给 [`rc_pipeline::ControllerPipeline`] 的 [`Renderer`] 适配器。
pub struct HeadlessSinkRenderer {
    sink: HeadlessFrameSink,
    hooks: Arc<dyn CtlPlatformHooks>,
    logical_ts: u32,
}

impl Renderer for HeadlessSinkRenderer {
    fn present(&mut self, frame: DecodedFrame) -> Result<Timestamp> {
        // 在 `present()` 返回前同步保留帧所有权（macOS CFRetain / Windows AddRef），杜绝解码器回收导致 UAF。
        let retained = self
            .hooks
            .retain_decoded_frame(&frame)
            .map_err(rc_types::Error::InvalidFrame)?;
        let res = (retained.width(), retained.height());
        let old_frame = {
            let (lock, cv) = &*self.sink.inner;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            if g.last_resolution.is_some_and(|prev| prev != res) {
                g.geometry_epoch = g.geometry_epoch.saturating_add(1);
                g.still_tiles.clear();
            }
            g.last_resolution = Some(res);
            let prev = g.latest_frame.replace(retained);
            g.frame_seq = g.frame_seq.saturating_add(1);
            g.last_frame_at = Some(Instant::now());
            cv.notify_all();
            prev
        };
        // 锁外释放旧帧引用计数（避免 CFRelease / COM Release 阻塞渲染锁）。
        drop(old_frame);
        self.logical_ts = self.logical_ts.wrapping_add(16_667);
        Ok(Timestamp(self.logical_ts))
    }

    fn resize(&mut self, _size: (u32, u32)) -> Result<()> {
        Ok(())
    }

    fn set_vsync(&mut self, _on: bool) {}

    fn set_cursor(&mut self, _pos: (i32, i32), _visible: bool) {}

    fn apply_still_tile(&mut self, patch: &StillTilePatch) -> Result<()> {
        let (lock, cv) = &*self.sink.inner;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        g.still_tiles
            .retain(|old| !rects_intersect(old.rect, patch.rect));
        if g.still_tiles.len() >= 256 {
            g.still_tiles.remove(0);
        }
        g.still_tiles.push(patch.clone());
        g.frame_seq = g.frame_seq.saturating_add(1);
        g.last_frame_at = Some(Instant::now());
        cv.notify_all();
        Ok(())
    }

    fn invalidate_still_tiles(&mut self, dirty_rects: &[Rect]) {
        if dirty_rects.is_empty() {
            return;
        }
        let mut g = self.sink.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        g.still_tiles
            .retain(|tile| !dirty_rects.iter().any(|d| rects_intersect(tile.rect, *d)));
    }

    fn clear_still_tiles(&mut self) {
        let mut g = self.sink.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        g.still_tiles.clear();
    }
}

fn rects_intersect(a: Rect, b: Rect) -> bool {
    let ax2 = a.x.saturating_add(a.width);
    let ay2 = a.y.saturating_add(a.height);
    let bx2 = b.x.saturating_add(b.width);
    let by2 = b.y.saturating_add(b.height);
    a.x < bx2 && b.x < ax2 && a.y < by2 && b.y < ay2
}
