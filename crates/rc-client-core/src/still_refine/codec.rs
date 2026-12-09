use rc_types::{CpuFrame, PixelFormat, Rect};

use crate::display_ctrl::{base64_encode, DisplayControlMsg};

use super::{
    still_pixel_format_str, StillRefineError, MAX_QOI_DIM, MAX_QOI_PIXELS, MIN_SUBTILE_DIM,
    STILL_TILE_CODEC_QOI,
};

/// QOI 规范 4 字节文件魔数。
pub(super) const QOI_MAGIC: [u8; 4] = *b"qoif";

/// QOI 规范 14 字节头长度。
const QOI_HEADER_LEN: usize = 14;

/// QOI 规范 8 字节结束标记。
pub(super) const QOI_END_MARKER: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 1];

/// QOI 最小合法字节流长度（14B 头 + 8B 结束标记）。
pub(super) const QOI_MIN_LEN: usize = QOI_HEADER_LEN + QOI_END_MARKER.len();

// ─────────────────────────────────────────────────────────────────
// 1. 纯 Rust QOI 无损编解码器（零外部依赖、零 unsafe）
// ─────────────────────────────────────────────────────────────────

/// QOI 解码产出图像（4 字节紧致排列）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedQoiImage {
    /// 图像宽度（像素）。
    pub width: u32,
    /// 图像高度（像素）。
    pub height: u32,
    /// 输出像素格式（[`PixelFormat::Bgra8`] 或 [`PixelFormat::Rgba8`]）。
    pub format: PixelFormat,
    /// 紧密排列的未压缩像素字节（长度恒等于 `width * height * 4`）。
    pub pixels: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rgba {
    r: u8,
    g: u8,
    b: u8,
    a: u8,
}

impl Rgba {
    const ZERO: Self = Self {
        r: 0,
        g: 0,
        b: 0,
        a: 0,
    };

    const INIT_PREV: Self = Self {
        r: 0,
        g: 0,
        b: 0,
        a: 255,
    };

    #[inline]
    const fn qoi_hash(self) -> usize {
        ((self.r as usize) * 3
            + (self.g as usize) * 5
            + (self.b as usize) * 7
            + (self.a as usize) * 11)
            & 63
    }

    #[inline]
    const fn from_slice(px: &[u8], format: PixelFormat) -> Self {
        match format {
            PixelFormat::Bgra8 => Self {
                r: px[2],
                g: px[1],
                b: px[0],
                a: px[3],
            },
            PixelFormat::Rgba8 | PixelFormat::Nv12 | PixelFormat::I420 => Self {
                r: px[0],
                g: px[1],
                b: px[2],
                a: px[3],
            },
        }
    }

    #[inline]
    fn write_to(self, dst: &mut [u8], format: PixelFormat) {
        match format {
            PixelFormat::Bgra8 => {
                dst[0] = self.b;
                dst[1] = self.g;
                dst[2] = self.r;
                dst[3] = self.a;
            }
            PixelFormat::Rgba8 | PixelFormat::Nv12 | PixelFormat::I420 => {
                dst[0] = self.r;
                dst[1] = self.g;
                dst[2] = self.b;
                dst[3] = self.a;
            }
        }
    }
}

fn validate_qoi_dimensions(width: u32, height: u32) -> Result<usize, StillRefineError> {
    if width == 0 || height == 0 {
        return Err(StillRefineError::InvalidDimensions);
    }
    if width > MAX_QOI_DIM || height > MAX_QOI_DIM {
        return Err(StillRefineError::DimensionsTooLarge);
    }
    let total_pixels = (width as usize)
        .checked_mul(height as usize)
        .ok_or(StillRefineError::DimensionsTooLarge)?;
    if total_pixels > MAX_QOI_PIXELS {
        return Err(StillRefineError::DimensionsTooLarge);
    }
    Ok(total_pixels)
}

/// 将紧密排列的 `Bgra8` 或 `Rgba8` 像素缓冲编码为标准 QOI 无损字节流。
///
/// 若指定 `max_encoded_bytes`，编码过程中一旦输出长度（含 8 字节结束标记）超出预算即提前中止
/// 并返回 [`StillRefineError::PayloadBudgetExceeded`]，避免在不可压缩噪声块上浪费 CPU 与内存。
pub fn encode_qoi(
    pixels: &[u8],
    width: u32,
    height: u32,
    format: PixelFormat,
    max_encoded_bytes: Option<usize>,
) -> Result<Vec<u8>, StillRefineError> {
    if !matches!(format, PixelFormat::Bgra8 | PixelFormat::Rgba8) {
        return Err(StillRefineError::UnsupportedFormat(format));
    }
    let total_pixels = validate_qoi_dimensions(width, height)?;
    let expected_len = total_pixels
        .checked_mul(4)
        .ok_or(StillRefineError::DimensionsTooLarge)?;
    if pixels.len() != expected_len {
        return Err(StillRefineError::InvalidPixelBuffer);
    }

    if let Some(budget) = max_encoded_bytes {
        if budget < QOI_MIN_LEN {
            return Err(StillRefineError::PayloadBudgetExceeded { budget });
        }
    }

    // 预估容量（上限不超过预算或 64 KiB 初始预留，避免无谓大分配）。
    let est_cap = expected_len
        .min(64 * 1024)
        .saturating_add(QOI_MIN_LEN)
        .min(max_encoded_bytes.unwrap_or(usize::MAX));
    let mut out = Vec::with_capacity(est_cap);

    // 14B QOI 头：magic + BE width + BE height + channels(4) + colorspace(0 = sRGB + linear alpha)
    out.extend_from_slice(&QOI_MAGIC);
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&height.to_be_bytes());
    out.push(4);
    out.push(0);

    let max_body_end = max_encoded_bytes.map(|b| b.saturating_sub(QOI_END_MARKER.len()));
    let mut index = [Rgba::ZERO; 64];
    let mut prev = Rgba::INIT_PREV;
    let mut run: u8 = 0;

    for (idx, chunk) in pixels.as_chunks::<4>().0.iter().enumerate() {
        let px = Rgba::from_slice(chunk, format);
        let is_last = idx + 1 == total_pixels;

        if px == prev {
            run += 1;
            if run == 62 || is_last {
                out.push(0xC0 | (run - 1));
                run = 0;
            }
        } else {
            if run > 0 {
                out.push(0xC0 | (run - 1));
                run = 0;
            }
            let hash = px.qoi_hash();
            if index[hash] == px {
                out.push(hash as u8);
            } else {
                index[hash] = px;
                if px.a == prev.a {
                    let vr = px.r.wrapping_sub(prev.r) as i8;
                    let vg = px.g.wrapping_sub(prev.g) as i8;
                    let vb = px.b.wrapping_sub(prev.b) as i8;
                    let vg_r = vr.wrapping_sub(vg);
                    let vg_b = vb.wrapping_sub(vg);

                    if (-2..=1).contains(&vr) && (-2..=1).contains(&vg) && (-2..=1).contains(&vb) {
                        out.push(
                            0x40 | (((vr + 2) as u8) << 4)
                                | (((vg + 2) as u8) << 2)
                                | ((vb + 2) as u8),
                        );
                    } else if (-32..=31).contains(&vg)
                        && (-8..=7).contains(&vg_r)
                        && (-8..=7).contains(&vg_b)
                    {
                        out.push(0x80 | ((vg + 32) as u8));
                        out.push((((vg_r + 8) as u8) << 4) | ((vg_b + 8) as u8));
                    } else {
                        out.push(0xFE);
                        out.push(px.r);
                        out.push(px.g);
                        out.push(px.b);
                    }
                } else {
                    out.push(0xFF);
                    out.push(px.r);
                    out.push(px.g);
                    out.push(px.b);
                    out.push(px.a);
                }
            }
        }

        prev = px;

        if let Some(limit) = max_body_end {
            if out.len() > limit {
                return Err(StillRefineError::PayloadBudgetExceeded {
                    budget: max_encoded_bytes.unwrap_or(0),
                });
            }
        }
    }

    out.extend_from_slice(&QOI_END_MARKER);
    if let Some(budget) = max_encoded_bytes {
        if out.len() > budget {
            return Err(StillRefineError::PayloadBudgetExceeded { budget });
        }
    }
    Ok(out)
}

/// 将标准 QOI 字节流无损解码为 `Bgra8` 或 `Rgba8` 像素缓冲（严格防 OOM / 截断 / 越界，绝不 panic）。
pub fn decode_qoi(
    data: &[u8],
    output_format: PixelFormat,
) -> Result<DecodedQoiImage, StillRefineError> {
    if !matches!(output_format, PixelFormat::Bgra8 | PixelFormat::Rgba8) {
        return Err(StillRefineError::UnsupportedFormat(output_format));
    }
    if data.len() < QOI_MIN_LEN {
        return Err(StillRefineError::Truncated);
    }
    if data[0..4] != QOI_MAGIC {
        return Err(StillRefineError::InvalidMagic);
    }

    let width = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let height = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
    let channels = data[12];
    let colorspace = data[13];

    if channels != 3 && channels != 4 {
        return Err(StillRefineError::UnsupportedChannels(channels));
    }
    if colorspace > 1 {
        return Err(StillRefineError::InvalidColorspace(colorspace));
    }

    let total_pixels = validate_qoi_dimensions(width, height)?;
    let out_len = total_pixels
        .checked_mul(4)
        .ok_or(StillRefineError::DimensionsTooLarge)?;

    let body_end = data.len() - QOI_END_MARKER.len();
    if data[body_end..] != QOI_END_MARKER {
        return Err(StillRefineError::InvalidEndMarker);
    }
    let body = &data[QOI_HEADER_LEN..body_end];
    // QOI 单字节最大游程编码为 62 像素（QOI_OP_RUN: 1..=62），在分配像素缓冲前拦截微载荷内存放大 DoS（#45 #4）。
    if total_pixels > body.len().saturating_mul(62) {
        return Err(StillRefineError::Truncated);
    }

    let mut pixels = vec![0u8; out_len];
    let mut index = [Rgba::ZERO; 64];
    let mut px = Rgba::INIT_PREV;
    let mut pos: usize = 0;
    let mut written_pixels: usize = 0;

    while written_pixels < total_pixels {
        let b1 = *body.get(pos).ok_or(StillRefineError::Truncated)?;
        pos += 1;

        if b1 == 0xFE {
            // QOI_OP_RGB
            if pos + 3 > body.len() {
                return Err(StillRefineError::Truncated);
            }
            px.r = body[pos];
            px.g = body[pos + 1];
            px.b = body[pos + 2];
            pos += 3;
            index[px.qoi_hash()] = px;
            let dst = &mut pixels[written_pixels * 4..written_pixels * 4 + 4];
            px.write_to(dst, output_format);
            written_pixels += 1;
        } else if b1 == 0xFF {
            // QOI_OP_RGBA
            if pos + 4 > body.len() {
                return Err(StillRefineError::Truncated);
            }
            px.r = body[pos];
            px.g = body[pos + 1];
            px.b = body[pos + 2];
            px.a = body[pos + 3];
            pos += 4;
            index[px.qoi_hash()] = px;
            let dst = &mut pixels[written_pixels * 4..written_pixels * 4 + 4];
            px.write_to(dst, output_format);
            written_pixels += 1;
        } else {
            match b1 & 0xC0 {
                0x00 => {
                    // QOI_OP_INDEX
                    px = index[(b1 & 0x3F) as usize];
                    let dst = &mut pixels[written_pixels * 4..written_pixels * 4 + 4];
                    px.write_to(dst, output_format);
                    written_pixels += 1;
                }
                0x40 => {
                    // QOI_OP_DIFF
                    let dr = (((b1 >> 4) & 0x03) as i8).wrapping_sub(2);
                    let dg = (((b1 >> 2) & 0x03) as i8).wrapping_sub(2);
                    let db = ((b1 & 0x03) as i8).wrapping_sub(2);
                    px.r = px.r.wrapping_add(dr as u8);
                    px.g = px.g.wrapping_add(dg as u8);
                    px.b = px.b.wrapping_add(db as u8);
                    index[px.qoi_hash()] = px;
                    let dst = &mut pixels[written_pixels * 4..written_pixels * 4 + 4];
                    px.write_to(dst, output_format);
                    written_pixels += 1;
                }
                0x80 => {
                    // QOI_OP_LUMA
                    let b2 = *body.get(pos).ok_or(StillRefineError::Truncated)?;
                    pos += 1;
                    let vg = ((b1 & 0x3F) as i8).wrapping_sub(32);
                    let dr_dg = (((b2 >> 4) & 0x0F) as i8).wrapping_sub(8);
                    let db_dg = ((b2 & 0x0F) as i8).wrapping_sub(8);
                    px.r = px.r.wrapping_add(vg.wrapping_add(dr_dg) as u8);
                    px.g = px.g.wrapping_add(vg as u8);
                    px.b = px.b.wrapping_add(vg.wrapping_add(db_dg) as u8);
                    index[px.qoi_hash()] = px;
                    let dst = &mut pixels[written_pixels * 4..written_pixels * 4 + 4];
                    px.write_to(dst, output_format);
                    written_pixels += 1;
                }
                _ => {
                    // QOI_OP_RUN (0xC0..=0xFD -> run length 1..=62)
                    // 对齐官方 qoi.h：解码每条 op 时同步刷新 index[hash(px)] = px，
                    // 确保首像素 (0,0,0,255) 经 RUN 编码后后续可被 QOI_OP_INDEX(53) 引用。
                    index[px.qoi_hash()] = px;
                    let run_len = usize::from(b1 & 0x3F) + 1;
                    let next_written = written_pixels
                        .checked_add(run_len)
                        .ok_or(StillRefineError::CorruptStream)?;
                    if next_written > total_pixels {
                        return Err(StillRefineError::CorruptStream);
                    }
                    for i in written_pixels..next_written {
                        let dst = &mut pixels[i * 4..i * 4 + 4];
                        px.write_to(dst, output_format);
                    }
                    written_pixels = next_written;
                }
            }
        }
    }

    if pos != body.len() {
        return Err(StillRefineError::CorruptStream);
    }

    Ok(DecodedQoiImage {
        width,
        height,
        format: output_format,
        pixels,
    })
}

/// 将紧密排列的 `Bgra8` 像素编码为 QOI 无损字节流（无字节上限限制）。
pub fn encode_qoi_bgra(bgra: &[u8], width: u32, height: u32) -> Result<Vec<u8>, StillRefineError> {
    encode_qoi(bgra, width, height, PixelFormat::Bgra8, None)
}

/// 将 QOI 字节流无损解码为 `Bgra8` 像素图像。
pub fn decode_qoi_bgra(data: &[u8]) -> Result<DecodedQoiImage, StillRefineError> {
    decode_qoi(data, PixelFormat::Bgra8)
}

/// 将紧密排列的 `Rgba8` 像素编码为 QOI 无损字节流（无字节上限限制）。
pub fn encode_qoi_rgba(rgba: &[u8], width: u32, height: u32) -> Result<Vec<u8>, StillRefineError> {
    encode_qoi(rgba, width, height, PixelFormat::Rgba8, None)
}

/// 将 QOI 字节流无损解码为 `Rgba8` 像素图像。
pub fn decode_qoi_rgba(data: &[u8]) -> Result<DecodedQoiImage, StillRefineError> {
    decode_qoi(data, PixelFormat::Rgba8)
}

/// 从整帧 [`CpuFrame`] 中安全裁剪提取 `rect` 区域的紧密像素字节（支持任意对齐 `stride`）。
pub fn extract_tile_pixels(frame: &CpuFrame, rect: Rect) -> Result<Vec<u8>, StillRefineError> {
    if !matches!(frame.format, PixelFormat::Bgra8 | PixelFormat::Rgba8) {
        return Err(StillRefineError::UnsupportedFormat(frame.format));
    }
    if rect.is_empty() {
        return Err(StillRefineError::InvalidDimensions);
    }
    if rect.right() > frame.width || rect.bottom() > frame.height {
        return Err(StillRefineError::InvalidPixelBuffer);
    }
    frame
        .validate()
        .map_err(|_| StillRefineError::InvalidPixelBuffer)?;

    let row_bytes = (rect.width as usize)
        .checked_mul(4)
        .ok_or(StillRefineError::DimensionsTooLarge)?;
    let total_bytes = row_bytes
        .checked_mul(rect.height as usize)
        .ok_or(StillRefineError::DimensionsTooLarge)?;
    let stride = frame.stride as usize;
    let x_offset = (rect.x as usize)
        .checked_mul(4)
        .ok_or(StillRefineError::InvalidPixelBuffer)?;

    let mut out = Vec::with_capacity(total_bytes);
    for dy in 0..(rect.height as usize) {
        let src_row_start = (rect.y as usize + dy)
            .checked_mul(stride)
            .and_then(|v| v.checked_add(x_offset))
            .ok_or(StillRefineError::InvalidPixelBuffer)?;
        let src_row_end = src_row_start
            .checked_add(row_bytes)
            .ok_or(StillRefineError::InvalidPixelBuffer)?;
        let row = frame
            .data
            .get(src_row_start..src_row_end)
            .ok_or(StillRefineError::InvalidPixelBuffer)?;
        out.extend_from_slice(row);
    }
    Ok(out)
}

/// 编码完成的单个无损 Tile 载荷（已通过 `<= max_payload_bytes` 上限校验）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedStillTile {
    /// 所属视频流纪元号。
    pub stream_epoch: u64,
    /// 基于的动态帧序号。
    pub base_frame_seq: u64,
    /// Tile 覆盖的画面像素矩形。
    pub rect: Rect,
    /// 原始像素格式（`Bgra8` / `Rgba8`）。
    pub format: PixelFormat,
    /// QOI 压缩后的原始字节流（恒满足 `<= max_tile_payload_bytes`）。
    pub encoded_bytes: Vec<u8>,
}

impl EncodedStillTile {
    /// 转为可经 `TOOL_CHANNEL_DISPLAY_CTRL` 发送的 [`DisplayControlMsg::StillTileRefine`]。
    pub fn to_display_ctrl_msg(&self) -> Option<DisplayControlMsg> {
        let fmt = still_pixel_format_str(self.format)?;
        Some(DisplayControlMsg::StillTileRefine {
            stream_epoch: self.stream_epoch,
            base_frame_seq: self.base_frame_seq,
            x: self.rect.x,
            y: self.rect.y,
            width: self.rect.width,
            height: self.rect.height,
            format: fmt.to_string(),
            codec: STILL_TILE_CODEC_QOI.to_string(),
            data_base64: base64_encode(&self.encoded_bytes),
        })
    }
}

/// 对目标 `rect` 执行 QOI 编码；若超出 `max_payload_bytes`（默认 24 KiB），自动沿长边递归切分为更小
/// sub-tile（最小 `32×32`）；若仍超限则安全跳过，保证所有产出片严格满足 `<= max_payload_bytes`。
pub fn encode_tile_with_subdivision(
    frame: &CpuFrame,
    rect: Rect,
    stream_epoch: u64,
    base_frame_seq: u64,
    max_payload_bytes: usize,
) -> Result<Vec<EncodedStillTile>, StillRefineError> {
    let mut out = Vec::new();
    encode_tile_subdivide_recursive(
        frame,
        rect,
        stream_epoch,
        base_frame_seq,
        max_payload_bytes,
        0,
        &mut out,
    )?;
    Ok(out)
}

fn encode_tile_subdivide_recursive(
    frame: &CpuFrame,
    rect: Rect,
    stream_epoch: u64,
    base_frame_seq: u64,
    max_payload_bytes: usize,
    depth: u8,
    out: &mut Vec<EncodedStillTile>,
) -> Result<(), StillRefineError> {
    const MAX_DEPTH: u8 = 4;

    let raw = extract_tile_pixels(frame, rect)?;
    match encode_qoi(
        &raw,
        rect.width,
        rect.height,
        frame.format,
        Some(max_payload_bytes),
    ) {
        Ok(encoded_bytes) => {
            out.push(EncodedStillTile {
                stream_epoch,
                base_frame_seq,
                rect,
                format: frame.format,
                encoded_bytes,
            });
            Ok(())
        }
        Err(StillRefineError::PayloadBudgetExceeded { .. }) => {
            if depth >= MAX_DEPTH
                || (rect.width <= MIN_SUBTILE_DIM && rect.height <= MIN_SUBTILE_DIM)
            {
                // 极高熵噪声小块超过预算时安全跳过，不破坏带宽红线。
                return Ok(());
            }
            let (first, second) = if rect.width >= rect.height && rect.width > MIN_SUBTILE_DIM {
                let left_w = rect.width / 2;
                let right_w = rect.width - left_w;
                (
                    Rect::new(rect.x, rect.y, left_w, rect.height),
                    Rect::new(rect.x + left_w, rect.y, right_w, rect.height),
                )
            } else if rect.height > MIN_SUBTILE_DIM {
                let top_h = rect.height / 2;
                let bot_h = rect.height - top_h;
                (
                    Rect::new(rect.x, rect.y, rect.width, top_h),
                    Rect::new(rect.x, rect.y + top_h, rect.width, bot_h),
                )
            } else {
                return Ok(());
            };
            if !first.is_empty() {
                encode_tile_subdivide_recursive(
                    frame,
                    first,
                    stream_epoch,
                    base_frame_seq,
                    max_payload_bytes,
                    depth + 1,
                    out,
                )?;
            }
            if !second.is_empty() {
                encode_tile_subdivide_recursive(
                    frame,
                    second,
                    stream_epoch,
                    base_frame_seq,
                    max_payload_bytes,
                    depth + 1,
                    out,
                )?;
            }
            Ok(())
        }
        Err(other) => Err(other),
    }
}
