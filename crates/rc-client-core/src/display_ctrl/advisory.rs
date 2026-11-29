use super::{
    DisplayPreset, HighRefreshAdvisory, HighRefreshLevel, HighRefreshReason, StreamCodec,
    AV1_HIGH_REFRESH_MAX_PIXEL_RATE, H264_HIGH_REFRESH_MAX_PIXEL_RATE,
    HEVC_HIGH_REFRESH_MAX_PIXEL_RATE, HIGH_REFRESH_FPS_THRESHOLD, MAX_STREAM_HEIGHT,
    MAX_STREAM_WIDTH, MIN_PRESET_HEIGHT, MIN_PRESET_WIDTH, PRESET_PROXIMITY_PX,
};

/// 将正浮点数按最接近的偶数对齐（不低于 2）。
fn round_to_even(v: f64) -> u32 {
    if !v.is_finite() || v < 2.0 {
        return 2;
    }
    (((v / 2.0).round() as u32).saturating_mul(2)).max(2)
}

/// 在最大包络 `(bound_w, bound_h)` 内按 `(aspect_w, aspect_h)` 等比缩放并偶数对齐。
pub fn fit_within_cap(bound_w: u32, bound_h: u32, aspect_w: u32, aspect_h: u32) -> (u32, u32) {
    let max_even_w = bound_w & !1;
    let max_even_h = bound_h & !1;
    if max_even_w < 2 || max_even_h < 2 || aspect_w == 0 || aspect_h == 0 {
        return (max_even_w.max(2), max_even_h.max(2));
    }
    if u64::from(max_even_w) * u64::from(aspect_h) <= u64::from(max_even_h) * u64::from(aspect_w) {
        let w = max_even_w;
        let h = round_to_even(f64::from(w) * f64::from(aspect_h) / f64::from(aspect_w))
            .clamp(2, max_even_h);
        (w, h)
    } else {
        let h = max_even_h;
        let w = round_to_even(f64::from(h) * f64::from(aspect_w) / f64::from(aspect_h))
            .clamp(2, max_even_w);
        (w, h)
    }
}

/// 将控制端请求的目标 `(target_w, target_h)` 限制在 `(max_w, max_h)`（并封顶 `3840×2160`）内，
/// 同时按 `(aspect_w, aspect_h)` 保持原生宽高比并偶数对齐。
pub fn fit_target_preserving_aspect(
    target_w: u32,
    target_h: u32,
    aspect_w: u32,
    aspect_h: u32,
    max_w: u32,
    max_h: u32,
) -> (u32, u32) {
    let cap_w = max_w.clamp(2, MAX_STREAM_WIDTH) & !1;
    let cap_h = max_h.clamp(2, MAX_STREAM_HEIGHT) & !1;
    let clamped_w = target_w.clamp(2, cap_w);
    let clamped_h = target_h.clamp(2, cap_h);
    fit_within_cap(clamped_w, clamped_h, aspect_w, aspect_h)
}

/// 根据显示器原生逻辑分辨率 `(native_w, native_h)` 与最大能力 `(max_w, max_h)` 生成
/// 去重、严格保持原生宽高比、偶数对齐且按由高到低排序的分辨率预设列表。
///
/// 规则：
/// 1. 若 `max_w > native_w`（如 Retina 2x 屏），加入封顶 `3840×2160` 且等比适配的高分上限，
///    并在中间存在明显档位时补充 `1440p` 等比过渡档；
/// 2. 始终包含原生逻辑分辨率，标记 `is_native: true`，文案为 `format!("原生 {nw}×{nh}")`；
/// 3. 按目标高度 `[1440, 1080, 900, 720, 540]` 生成等比降采样档位（跳过距原生或已有档位
///    24px 以内的条目，且仅保留 `width >= 640 && height >= 360`）。
pub fn build_resolution_presets(
    native_w: u32,
    native_h: u32,
    max_w: u32,
    max_h: u32,
) -> Vec<DisplayPreset> {
    let nw = native_w & !1;
    let nh = native_h & !1;
    if nw < 2 || nh < 2 {
        return Vec::new();
    }

    let eff_max_w = max_w.max(nw).min(MAX_STREAM_WIDTH);
    let eff_max_h = max_h.max(nh).min(MAX_STREAM_HEIGHT);
    let (hi_w, hi_h) = fit_within_cap(eff_max_w, eff_max_h, nw, nh);

    let mut presets: Vec<DisplayPreset> = Vec::new();
    let is_too_close_to = |w: u32, h: u32, list: &[DisplayPreset]| -> bool {
        list.iter().any(|p| {
            (p.width == w && p.height == h)
                || p.height.abs_diff(h) <= PRESET_PROXIMITY_PX
                || (p.width.abs_diff(w) <= PRESET_PROXIMITY_PX
                    && p.height.abs_diff(h) <= PRESET_PROXIMITY_PX)
        })
    };

    // 1) Retina / 高分档位（高于原生且差距 > 24px）
    if max_w > native_w && hi_w > nw + PRESET_PROXIMITY_PX && hi_h > nh + PRESET_PROXIMITY_PX {
        presets.push(DisplayPreset {
            width: hi_w,
            height: hi_h,
            label: format!("{hi_w}×{hi_h}"),
            is_native: false,
            is_hidpi: false,
        });

        // 中间过渡档（1440p 高度）：落在原生与高分上限之间且距两端均 > 24px
        let mid_h = 1440u32;
        if mid_h > nh + PRESET_PROXIMITY_PX && mid_h + PRESET_PROXIMITY_PX < hi_h {
            let mid_w = round_to_even(f64::from(mid_h) * f64::from(nw) / f64::from(nh));
            if mid_w >= MIN_PRESET_WIDTH
                && mid_w <= hi_w
                && !is_too_close_to(mid_w, mid_h, &presets)
            {
                presets.push(DisplayPreset {
                    width: mid_w,
                    height: mid_h,
                    label: format!("{mid_w}×{mid_h}"),
                    is_native: false,
                    is_hidpi: false,
                });
            }
        }
    }

    // 2) 原生逻辑分辨率（必选）
    presets.push(DisplayPreset {
        width: nw,
        height: nh,
        label: format!("原生 {nw}×{nh}"),
        is_native: true,
        is_hidpi: false,
    });

    // 3) 降采样等比档位：[1440, 1080, 900, 720, 540]
    for target_h in [1440u32, 1080, 900, 720, 540] {
        if target_h >= nh || nh.abs_diff(target_h) <= PRESET_PROXIMITY_PX {
            continue;
        }
        let h = target_h & !1;
        let w = round_to_even(f64::from(h) * f64::from(nw) / f64::from(nh));
        if w < MIN_PRESET_WIDTH || h < MIN_PRESET_HEIGHT || w > nw {
            continue;
        }
        if is_too_close_to(w, h, &presets) {
            continue;
        }
        presets.push(DisplayPreset {
            width: w,
            height: h,
            label: format!("{w}×{h}"),
            is_native: false,
            is_hidpi: false,
        });
    }

    // 按分辨率由高到低排序，并按 (width, height) 去重保底
    presets.sort_by_key(|a| std::cmp::Reverse((a.height, a.width)));
    presets.dedup_by(|a, b| a.width == b.width && a.height == b.height);
    presets
}

/// 判断给定 `(width, height, fps)` 是否落入指定编码器的高刷满帧甜点（非高刷 `< 90fps` 恒为 `true`）。
pub fn is_within_high_refresh_sweet_spot(
    width: u32,
    height: u32,
    fps: u32,
    codec: StreamCodec,
) -> bool {
    is_within_high_refresh_sweet_spot_with_cap(width, height, fps, codec, None)
}

fn is_within_high_refresh_sweet_spot_with_cap(
    width: u32,
    height: u32,
    fps: u32,
    codec: StreamCodec,
    negotiated_max_pixel_rate: Option<u64>,
) -> bool {
    if fps < HIGH_REFRESH_FPS_THRESHOLD || width == 0 || height == 0 {
        return true;
    }
    let pixel_rate = u64::from(width)
        .saturating_mul(u64::from(height))
        .saturating_mul(u64::from(fps));
    let budget = match negotiated_max_pixel_rate {
        Some(cap) if cap > 0 => codec.high_refresh_max_pixel_rate().min(cap),
        _ => codec.high_refresh_max_pixel_rate(),
    };
    pixel_rate <= budget
}

/// 从预设列表中挑选给定帧率与编码器下的推荐高刷满帧分辨率（甜点内像素最高者，平局偏好原生/HiDPI；无甜点匹配时回退最低像素预设）。
pub fn select_recommended_preset(
    presets: &[DisplayPreset],
    fps: u32,
    codec: StreamCodec,
) -> Option<(u32, u32)> {
    select_recommended_preset_with_cap(presets, fps, codec, None)
}

fn select_recommended_preset_with_cap(
    presets: &[DisplayPreset],
    fps: u32,
    codec: StreamCodec,
    negotiated_max_pixel_rate: Option<u64>,
) -> Option<(u32, u32)> {
    let best_in_budget = presets
        .iter()
        .filter(|p| {
            is_within_high_refresh_sweet_spot_with_cap(
                p.width,
                p.height,
                fps,
                codec,
                negotiated_max_pixel_rate,
            )
        })
        .max_by_key(|p| {
            let pixels = u64::from(p.width).saturating_mul(u64::from(p.height));
            (pixels, p.is_native, p.is_hidpi)
        });
    best_in_budget
        .or_else(|| {
            presets.iter().min_by_key(|p| {
                let pixels = u64::from(p.width).saturating_mul(u64::from(p.height));
                (pixels, !p.is_native, !p.is_hidpi)
            })
        })
        .map(|p| (p.width, p.height))
}

/// 评估当前（或目标）分辨率、帧率与编解码器组合的高刷预期与 HEVC 升级建议。
pub fn evaluate_high_refresh_advisory(
    width: u32,
    height: u32,
    fps: u32,
    current_codec: StreamCodec,
    host_supports_hevc: bool,
    client_supports_hevc: bool,
    presets: &[DisplayPreset],
) -> HighRefreshAdvisory {
    evaluate_high_refresh_advisory_with_cap(
        width,
        height,
        fps,
        current_codec,
        host_supports_hevc,
        client_supports_hevc,
        presets,
        None,
    )
}

/// 带双端协商 `max_pixel_rate` 上限（用于 HEVC / 跨端甜点钳制）的 [`evaluate_high_refresh_advisory`]。
#[allow(clippy::too_many_arguments)]
pub fn evaluate_high_refresh_advisory_with_cap(
    width: u32,
    height: u32,
    fps: u32,
    current_codec: StreamCodec,
    host_supports_hevc: bool,
    client_supports_hevc: bool,
    presets: &[DisplayPreset],
    negotiated_hevc_max_pixel_rate: Option<u64>,
) -> HighRefreshAdvisory {
    if fps < HIGH_REFRESH_FPS_THRESHOLD || width == 0 || height == 0 {
        return HighRefreshAdvisory::default();
    }
    let pixel_rate = u64::from(width)
        .saturating_mul(u64::from(height))
        .saturating_mul(u64::from(fps));
    let hevc_cap = match negotiated_hevc_max_pixel_rate {
        Some(cap) if cap > 0 => HEVC_HIGH_REFRESH_MAX_PIXEL_RATE.min(cap),
        _ => HEVC_HIGH_REFRESH_MAX_PIXEL_RATE,
    };

    match current_codec {
        StreamCodec::Hevc => {
            if pixel_rate <= hevc_cap {
                HighRefreshAdvisory::default()
            } else {
                let rec = select_recommended_preset_with_cap(
                    presets,
                    fps,
                    StreamCodec::Hevc,
                    Some(hevc_cap),
                );
                HighRefreshAdvisory {
                    level: HighRefreshLevel::AboveSweetSpot,
                    reason: HighRefreshReason::HevcOverBudget,
                    can_enable_hevc: false,
                    recommended_width: rec.map(|(w, _)| w),
                    recommended_height: rec.map(|(_, h)| h),
                }
            }
        }
        StreamCodec::Av1 => {
            if pixel_rate <= AV1_HIGH_REFRESH_MAX_PIXEL_RATE {
                HighRefreshAdvisory::default()
            } else {
                let rec = select_recommended_preset(presets, fps, StreamCodec::Av1);
                HighRefreshAdvisory {
                    level: HighRefreshLevel::AboveSweetSpot,
                    reason: HighRefreshReason::HevcOverBudget,
                    can_enable_hevc: false,
                    recommended_width: rec.map(|(w, _)| w),
                    recommended_height: rec.map(|(_, h)| h),
                }
            }
        }
        StreamCodec::H264 => {
            if pixel_rate <= H264_HIGH_REFRESH_MAX_PIXEL_RATE {
                HighRefreshAdvisory::default()
            } else if host_supports_hevc && client_supports_hevc {
                if pixel_rate <= hevc_cap {
                    // 当前分辨率切 HEVC 即可落入高刷甜点，保持推荐当前分辨率避免误提示升分。
                    HighRefreshAdvisory {
                        level: HighRefreshLevel::SuggestHevc,
                        reason: HighRefreshReason::H264SuggestHevc,
                        can_enable_hevc: true,
                        recommended_width: Some(width),
                        recommended_height: Some(height),
                    }
                } else {
                    let rec = select_recommended_preset_with_cap(
                        presets,
                        fps,
                        StreamCodec::Hevc,
                        Some(hevc_cap),
                    );
                    HighRefreshAdvisory {
                        level: HighRefreshLevel::AboveSweetSpot,
                        reason: HighRefreshReason::H264SuggestHevc,
                        can_enable_hevc: true,
                        recommended_width: rec.map(|(w, _)| w),
                        recommended_height: rec.map(|(_, h)| h),
                    }
                }
            } else {
                let rec = select_recommended_preset(presets, fps, StreamCodec::H264);
                HighRefreshAdvisory {
                    level: HighRefreshLevel::AboveSweetSpot,
                    reason: HighRefreshReason::H264NoHevc,
                    can_enable_hevc: false,
                    recommended_width: rec.map(|(w, _)| w),
                    recommended_height: rec.map(|(_, h)| h),
                }
            }
        }
    }
}

/// 将分辨率预设拆分为「一级主菜单（最多 `primary_limit` 项）」与「其他分辨率二级菜单」。
///
/// 避免按像素纯降序导致 14" MBP 的原生 HiDPI（`1512×982`）与高刷甜点档被挤进二级菜单：
/// - 若总数 `<= primary_limit + 1`，全部放一级菜单（不建只有 1 项的「其他分辨率」）；
/// - 否则一级菜单优先收录：① 原生逻辑分辨率；② 当前生效分辨率；③ 高刷满帧甜点内最高清晰度档；
///   ④ 最高超清物理档；⑤ 其余按 HiDPI 优先 + 分辨率降序补足至 `primary_limit`。
pub fn partition_presets_for_menu(
    presets: &[DisplayPreset],
    current_width: u32,
    current_height: u32,
    fps: u32,
    codec: StreamCodec,
    primary_limit: usize,
) -> (Vec<DisplayPreset>, Vec<DisplayPreset>) {
    let limit = primary_limit.max(1);
    if presets.len() <= limit.saturating_add(1) {
        let mut primary = presets.to_vec();
        primary.sort_by_key(|p| (!p.is_native, std::cmp::Reverse((p.height, p.width))));
        return (primary, Vec::new());
    }

    let mut chosen = vec![false; presets.len()];
    let mut primary = Vec::with_capacity(limit);

    let mut pick = |idx: usize| {
        if primary.len() < limit && idx < presets.len() && !chosen[idx] {
            chosen[idx] = true;
            primary.push(presets[idx].clone());
        }
    };

    // 1) 原生逻辑分辨率必在一级菜单
    if let Some(idx) = presets.iter().position(|p| p.is_native) {
        pick(idx);
    }

    // 2) 当前正在使用的分辨率（若已选中且不在原生上）
    if current_width > 0 && current_height > 0 {
        if let Some(idx) = presets.iter().position(|p| {
            p.width.abs_diff(current_width) <= 2 && p.height.abs_diff(current_height) <= 2
        }) {
            pick(idx);
        }
    }

    // 3) 高刷甜点内像素最高的清晰度档位（如 2560×1600 / 1920×1200）
    if let Some((rec_w, rec_h)) = select_recommended_preset(presets, fps, codec) {
        if let Some(idx) = presets
            .iter()
            .position(|p| p.width == rec_w && p.height == rec_h)
        {
            pick(idx);
        }
    }

    // 4) 最高物理分辨率档（如 3024×1964 / 3840×2160）保持直达入口
    if let Some((idx, _)) = presets
        .iter()
        .enumerate()
        .max_by_key(|(_, p)| (p.width, p.height))
    {
        pick(idx);
    }

    // 5) 先补常用 HiDPI 档，再按像素降序补齐至 limit
    for (idx, p) in presets.iter().enumerate() {
        if p.is_hidpi {
            pick(idx);
        }
    }
    for idx in 0..presets.len() {
        pick(idx);
    }

    // 一级菜单内按「原生置顶 → 其余按分辨率降序」排布，清晰稳定
    primary.sort_by_key(|p| (!p.is_native, std::cmp::Reverse((p.height, p.width))));

    let rest = presets
        .iter()
        .enumerate()
        .filter(|(idx, _)| !chosen[*idx])
        .map(|(_, p)| p.clone())
        .collect();
    (primary, rest)
}
