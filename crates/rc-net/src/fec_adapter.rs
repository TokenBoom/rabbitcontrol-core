//! FEC 适配层：把 `rc-fec` 的组 / 恢复器接到媒体包路径上。
//!
//! # XOR 的作用域是「完整数据报」，不是裸负载
//! 丢失分片的**包头**（里面有 `payload_len`）也一起被 XOR 保护。这样恢复
//! 出来的就是原始数据报本身，长度信息无损——如果只对负载做 XOR，丢失
//! 分片的真实长度就永远找不回来（尾部真零与补零无法区分），100KB 帧
//! 「逐字节相同」的验收不可能稳定达成。
//!
//! # 组号回绕（坑 7）
//! 组号是 `u16`，65536 组后回绕。接收端按「组号 + 帧序号」联合定位组
//! （同一个组号可能同时对应多条帧的条目），绝不单靠组号。
//!
//! # 放弃策略（N7）
//! XOR 每组只能恢复 1 个丢包。缺 ≥2 时 `try_recover` 返回 `None` 且
//! **不再重试**——正确动作是请求 IDR。条目由 gc 在 500ms 内清掉。

use std::collections::HashMap;

use rc_fec::{FecConfig, XorParityBuilder};
use rc_proto::{
    HeaderFlags, HeaderFlags as HF, MediaHeader, HEADER_LEN, MAGIC, MAX_PACKETS_PER_FRAME,
    MAX_PAYLOAD,
};
use rc_types::{FrameSeq, Timestamp};

/// FEC 组条目的超时清理时长（与重组层的帧放弃线一致）。
pub const FEC_GROUP_STALE_US: u32 = 500_000;

/// 单个 FEC 子组允许的最大数据分片数上限（防止伪造超大 `chunk_len` 触发大分配或 O(N) 扫描）。
pub const MAX_FEC_CHUNK_LEN: usize = 64;

/// 单个 FEC 子组允许的最大跨步交织步长上限（当前发送端最大为 8）。
pub const MAX_FEC_STRIDE: usize = 16;

/// 接收侧 FEC 跟踪表允许同时保有的最大 `(group_id, frame_seq, layer_id)` 条目总数。
pub const MAX_FEC_TRACKED_GROUPS: usize = 256;

/// 单个 `fec_group` 桶内允许同时保有的最大条目数（防同组号碰撞洪泛）。
pub const MAX_ENTRIES_PER_GROUP_ID: usize = 8;

/// O(1) 判定全局分片序号 `g_idx` 是否属于 `(start, stride, chunk_len)` 定义的 FEC 子组。
#[inline]
pub(crate) fn is_group_member(g_idx: usize, start: usize, stride: usize, chunk_len: usize) -> bool {
    if g_idx < start || stride == 0 || chunk_len == 0 {
        return false;
    }
    let offset = g_idx - start;
    if !offset.is_multiple_of(stride) {
        return false;
    }
    offset / stride < chunk_len
}

/// 经边界校验后的 FEC 冗余包子组元数据。
#[derive(Debug, Clone, Copy)]
pub(crate) struct ValidatedParityMeta {
    pub(crate) start: usize,
    pub(crate) stride: usize,
    pub(crate) chunk_len: usize,
}

/// 校验 `PARITY` 包头中的子组参数（防超大 `chunk_len`/`stride` 及全局索引溢出）。
pub(crate) fn validate_parity_header(header: &MediaHeader) -> Option<ValidatedParityMeta> {
    let chunk_len = usize::from(header.packet_cnt);
    let stride = (header.encode_done_ts.0 as usize).max(1);
    let start = header.capture_ts.0 as usize;
    if chunk_len == 0 || chunk_len > MAX_FEC_CHUNK_LEN || stride > MAX_FEC_STRIDE {
        return None;
    }
    let last_idx = (chunk_len - 1)
        .checked_mul(stride)
        .and_then(|off| start.checked_add(off))?;
    if last_idx >= usize::from(MAX_PACKETS_PER_FRAME) {
        return None;
    }
    Some(ValidatedParityMeta {
        start,
        stride,
        chunk_len,
    })
}

/// 单子组 XOR 恢复判定结果。
pub(crate) enum GroupRecoverStatus {
    /// 子组内所有分片均已到齐，无需恢复。
    Complete,
    /// 子组恰好缺 1 片并已无损恢复出 `(missing_packet_idx, 完整数据报)`。
    Recovered(u16, Vec<u8>),
    /// 缺 ≥2 片、参数非法或恢复包头无效，无法恢复。
    IncompleteOrUnrecoverable,
}

/// 共享零拷贝单子组 XOR 恢复核心逻辑（供 [`FecReceiver`] 与 `FrameAssembler` 共同复用）。
pub(crate) fn recover_subgroup_wire<'a, F>(
    start: usize,
    stride: usize,
    chunk_len: usize,
    parity: &[u8],
    get_wire: F,
) -> GroupRecoverStatus
where
    F: Fn(usize) -> Option<&'a [u8]>,
{
    if chunk_len == 0 || chunk_len > MAX_FEC_CHUNK_LEN || stride == 0 || stride > MAX_FEC_STRIDE {
        return GroupRecoverStatus::IncompleteOrUnrecoverable;
    }
    let mut missing_global: Option<usize> = None;
    for local_idx in 0..chunk_len {
        let Some(g_idx) = local_idx
            .checked_mul(stride)
            .and_then(|off| start.checked_add(off))
        else {
            return GroupRecoverStatus::IncompleteOrUnrecoverable;
        };
        if get_wire(g_idx).is_none() {
            if missing_global.is_some() {
                return GroupRecoverStatus::IncompleteOrUnrecoverable;
            }
            missing_global = Some(g_idx);
        }
    }
    let Some(missing_g_idx) = missing_global else {
        return GroupRecoverStatus::Complete;
    };
    let Ok(missing_u16) = u16::try_from(missing_g_idx) else {
        return GroupRecoverStatus::IncompleteOrUnrecoverable;
    };
    let mut padded = parity.to_vec();
    for local_idx in 0..chunk_len {
        let g_idx = start + local_idx * stride;
        if g_idx == missing_g_idx {
            continue;
        }
        if let Some(wire) = get_wire(g_idx) {
            for (dst, &src) in padded.iter_mut().zip(wire.iter()) {
                *dst ^= src;
            }
        }
    }
    let Some(wire) = truncate_to_header(&padded) else {
        return GroupRecoverStatus::IncompleteOrUnrecoverable;
    };
    GroupRecoverStatus::Recovered(missing_u16, wire)
}

/// 把编码后的帧切成 FEC 组，生成冗余包。
///
/// 每帧分配一个组号（`u16` 回绕），把该帧的**全部数据报**作为一个 XOR 组，
/// 按观测丢包率决定是否附加 1 个冗余包（`rc-fec` 的 `parity_count` 上限为 1）。
pub struct FecSender {
    cfg: FecConfig,
    /// 下一个分配的组号（wrapping，见模块文档「组号回绕」）
    next_group: u16,
}

impl FecSender {
    /// 以 FEC 策略构造。
    pub fn new(cfg: FecConfig) -> Self {
        Self { cfg, next_group: 0 }
    }

    /// 输入一帧的完整分片，返回「数据包 + 冗余包」的发送序列。
    ///
    /// - 数据包原样返回，但其包头的 `fec_group` 字段会被改写为本组组号
    ///   （组号由发送端分配，调用方无需预先知道）；
    /// - `loss_rate` 是**实测**丢包率（来自 `stats::LossEstimator`），
    ///   经 `FecConfig::ratio_for_loss` 得出冗余率；帧分片数不足
    ///   `min_group_size` 或冗余率为 0 时不加冗余；
    /// - 冗余包的负载是全组数据报的 XOR（短包补零），长度 = 组内最长数据报；
    ///   若它超出 `MAX_PAYLOAD`（分片预算配得离谱时才会发生），出于协议
    ///   合法性放弃本组冗余。
    pub fn wrap_frame(
        &mut self,
        seq: FrameSeq,
        packets: Vec<Vec<u8>>,
        loss_rate: f32,
    ) -> Vec<Vec<u8>> {
        let n = packets.len();
        let min_g = usize::from(self.cfg.min_group_size).max(1);
        let max_g = usize::from(self.cfg.max_group_size).max(min_g);
        let ratio = self.cfg.ratio_for_loss(loss_rate);

        let mut out = packets;
        if n < min_g || ratio <= 0.0 {
            let group = self.next_group;
            self.next_group = self.next_group.wrapping_add(1);
            stamp_fec_group(&mut out, group);
            return out;
        }

        let first_hdr = out.first().and_then(|p| MediaHeader::parse(p).ok());
        let is_idr = first_hdr.is_some_and(|h| h.flags.is_idr());
        let layer_id = first_hdr
            .map(|h| h.layer_id)
            .or_else(|| {
                out.first()
                    .filter(|p| p.len() >= HEADER_LEN && p[0..4] == MAGIC.to_le_bytes())
                    .map(|p| p[27])
            })
            .unwrap_or(0);
        // IDR 帧跨 150–300 包，采用跨步交织（Stride Interleaving）抗 Wi-Fi AP / 广域网连续多包尾丢：
        // - 将相邻数据包分散到 `stride = 8` 个独立 XOR 组（零额外带宽即可扛住连续 8 包突发尾丢）；
        // - 0–3% 丢包下维持 `<1%:10, 1–3%:8`（10%–12.5% 轻量冗余），不膨胀 LAN / 轻丢包 IDR；
        // - `>=3%` 丢包（广域网 P2P 拥塞/丢包）收紧至 `block=4`（4+1，单组不可恢复概率较 block=6 减半），
        //   且严格满足 `min_interleave_group = 4`，保持 `stride = 8` 突发抗性不退化；
        // - P 帧按丢包梯度分级（<1%:12, 1–2%:8, 2–4%:6, >=4%:4），多块时启用 `stride <= 4` 抗短突发。
        let dynamic_block = if is_idr {
            if loss_rate < 0.01 {
                10usize
            } else if loss_rate < 0.03 {
                8usize
            } else {
                4usize
            }
        } else if loss_rate < 0.01 {
            12usize
        } else if loss_rate < 0.02 {
            8usize
        } else if loss_rate < 0.04 {
            6usize
        } else {
            4usize
        };
        let block_size = dynamic_block.min(max_g).max(min_g);
        let max_stride = if is_idr && n >= 64 {
            8usize
        } else if n >= min_g * 2 {
            4usize
        } else {
            1usize
        };
        let superblocks = partition_fec_superblocks(n, block_size, min_g, max_stride);

        let mut interleaved = Vec::with_capacity(
            n.saturating_add(superblocks.iter().map(|&(_, _, s)| s).sum::<usize>()),
        );
        let mut drain_iter = out.into_iter();
        for (sb_start, sb_end, stride) in superblocks {
            let sb_len = sb_end - sb_start;
            let mut sb_pkts: Vec<Vec<u8>> = drain_iter.by_ref().take(sb_len).collect();
            let base_group = self.next_group;
            self.next_group = self.next_group.wrapping_add(stride as u16);

            let mut builders: Vec<XorParityBuilder> =
                (0..stride).map(|_| XorParityBuilder::new()).collect();

            for (offset, pkt) in sb_pkts.iter_mut().enumerate() {
                let g = offset % stride;
                let group_id = base_group.wrapping_add(g as u16);
                if pkt.len() >= HEADER_LEN && pkt[0..4] == MAGIC.to_le_bytes() {
                    pkt[24..26].copy_from_slice(&group_id.to_le_bytes());
                    builders[g].push(pkt);
                }
            }

            // 超级块内数据包按原始顺序发送，紧随其后发出 `stride` 个交织校验包。
            interleaved.extend(sb_pkts);
            for (g, builder) in builders.into_iter().enumerate() {
                let chunk_len = builder.count();
                if self.cfg.parity_count(chunk_len, ratio) == 0 {
                    continue;
                }
                let parity = builder.finish();
                if parity.is_empty() {
                    continue;
                }
                if parity.len() > MAX_PAYLOAD {
                    // 组内最长数据报已经装不进一个合法数据报 → 这组分片本身
                    // 违反 N2，放弃冗余（数据包照发，交给上层诊断）。
                    continue;
                }
                let group_id = base_group.wrapping_add(g as u16);
                let hdr = MediaHeader {
                    frame_seq: seq,
                    // 兼容单组与跨步语义：子组首包的全局分片序号。
                    capture_ts: Timestamp((sb_start + g) as u32),
                    // 兼容旧端语义：`0` 或 `1` 表示连续步长 1；`> 1` 表示跨步交织步长。
                    encode_done_ts: Timestamp(if stride > 1 { stride as u32 } else { 0 }),
                    packet_idx: 0,
                    // 保持与 `stamp_and_track_datagrams` 的 `packet_cnt % 2 == 1` 奇偶异或校验一致。
                    packet_cnt: chunk_len as u16,
                    fec_group: group_id,
                    flags: {
                        let mut f = HeaderFlags::empty();
                        f.set(HF::PARITY);
                        f
                    },
                    layer_id,
                    payload_len: parity.len() as u16,
                    wire_seq: 0,
                };
                let mut pkt = vec![0u8; HEADER_LEN + parity.len()];
                {
                    let (head, body) = pkt.split_at_mut(HEADER_LEN);
                    let head_arr: &mut [u8; HEADER_LEN] = head.try_into().expect("exact split");
                    hdr.write(head_arr);
                    body.copy_from_slice(&parity);
                }
                interleaved.push(pkt);
            }
        }
        interleaved.extend(drain_iter);
        interleaved
    }
}

fn stamp_fec_group(packets: &mut [Vec<u8>], group: u16) {
    let group_le = group.to_le_bytes();
    for p in packets {
        if p.len() >= HEADER_LEN && p[0..4] == MAGIC.to_le_bytes() {
            p[24..26].copy_from_slice(&group_le);
        }
    }
}

/// 将 `n` 个数据包划分为若干超级块 `(sb_start, sb_end, stride)`，保证超级块内每个交织子组至少包含
/// `min_g` 个数据包（且 `stride > 1` 仅在每组 `>= 4` 时启用，确保旧端零误恢复兼容）。
fn partition_fec_superblocks(
    n: usize,
    block_size: usize,
    min_g: usize,
    max_stride: usize,
) -> Vec<(usize, usize, usize)> {
    let min_interleave_group = min_g.max(4);
    if max_stride <= 1 || n < min_interleave_group * 2 {
        return partition_fec_chunks(n, block_size, min_g)
            .into_iter()
            .map(|(s, e)| (s, e, 1))
            .collect();
    }
    let target_sb = block_size
        .saturating_mul(max_stride)
        .max(min_interleave_group * 2);
    let raw_ranges = partition_fec_chunks(n, target_sb, min_g);
    raw_ranges
        .into_iter()
        .map(|(s, e)| {
            let len = e - s;
            let desired_groups = len.div_ceil(block_size);
            let stride = desired_groups
                .min(len / min_interleave_group)
                .min(max_stride)
                .max(1);
            (s, e, stride)
        })
        .collect()
}

fn partition_fec_chunks(n: usize, block_size: usize, min_g: usize) -> Vec<(usize, usize)> {
    if n <= block_size {
        return vec![(0, n)];
    }
    let mut ranges = Vec::with_capacity(n.div_ceil(block_size));
    let mut pos = 0usize;
    while pos < n {
        let end = (pos + block_size).min(n);
        ranges.push((pos, end));
        pos = end;
    }
    if ranges.len() >= 2 {
        let last_len = ranges[ranges.len() - 1].1 - ranges[ranges.len() - 1].0;
        if last_len < min_g {
            let last = ranges.pop().expect("len >= 2");
            let prev = ranges.pop().expect("len >= 2");
            let combined = last.1 - prev.0;
            if combined >= min_g * 2 {
                let first_len = combined / 2;
                let mid = prev.0 + first_len;
                ranges.push((prev.0, mid));
                ranges.push((mid, last.1));
            } else {
                ranges.push((prev.0, last.1));
            }
        }
    }
    ranges
}

/// 一个 FEC 组的接收侧条目。
struct GroupEntry {
    /// 属于哪一帧（组号回绕时用于消歧，坑 7）
    seq: u64,
    /// 所属媒体流标识（`0` = 全屏，`1..=255` = 窗口流），确保多流隔离不串扰。
    layer_id: u8,
    /// 子组在整帧内的起始全局分片序号（由冗余包 `capture_ts.0` 携带）
    start_idx: Option<usize>,
    /// 子组内分片的全局序号步长（由冗余包 `encode_done_ts.0` 携带，`0` 或 `1` 表示步长 1）
    stride: usize,
    /// 子组包含的数据分片数（由冗余包 `packet_cnt` 携带）
    chunk_len: Option<usize>,
    /// 已到达的数据报（按全局 `packet_idx` 去重）
    data_packets: HashMap<usize, Vec<u8>>,
    /// 冗余负载（`PARITY` 包体）
    parity: Option<Vec<u8>>,
    /// 最近一次观察时的采样时钟（由 gc 注入刷新）
    last_seen_us: u32,
}

/// 接收侧的 FEC 恢复。
///
/// 数据分片与冗余分片都经 [`FecReceiver::observe`] 喂入；
/// [`FecReceiver::try_recover`] 只在「该组恰好缺 1 个数据分片且冗余已到」
/// 时给出恢复结果，缺 ≥2 恒为 `None`（N7）。
pub struct FecReceiver {
    /// 组号 → 条目列表（同组号可有多条：回绕 + 并发帧）
    groups: HashMap<u16, Vec<GroupEntry>>,
    /// 全部组桶内累计跟踪条目总数（精确维护，供 O(1) 全局容量门控与诊断）
    total_entries: usize,
    /// 最近一次 gc 注入的时钟（同时是包到达时刻的采样）
    last_now_us: u32,
}

impl Default for FecReceiver {
    fn default() -> Self {
        Self::new()
    }
}

impl FecReceiver {
    /// 空接收器。
    pub fn new() -> Self {
        Self {
            groups: HashMap::new(),
            total_entries: 0,
            last_now_us: 0,
        }
    }

    /// 按 `wrapping_sub` 距今最久语义淘汰全局最旧的一条 FEC 组条目，并在桶变空时同步移除空桶。
    /// 返回 `true` 表示确实淘汰了一条条目，`false` 表示当前表已空。
    fn evict_oldest_global(&mut self) -> bool {
        let now = self.last_now_us;
        let victim = self
            .groups
            .iter()
            .flat_map(|(&gid, entries)| {
                entries
                    .iter()
                    .enumerate()
                    .map(move |(idx, e)| (gid, idx, now.wrapping_sub(e.last_seen_us)))
            })
            .max_by_key(|&(_, _, age)| age);
        let Some((victim_group, victim_idx, _)) = victim else {
            return false;
        };
        let mut remove_bucket = false;
        let mut evicted = false;
        if let Some(entries) = self.groups.get_mut(&victim_group) {
            entries.remove(victim_idx);
            self.total_entries = self.total_entries.saturating_sub(1);
            remove_bucket = entries.is_empty();
            evicted = true;
        }
        if remove_bucket {
            self.groups.remove(&victim_group);
        }
        evicted
    }

    /// 查找或新建 `(group, seq, layer_id)` 条目，严格遵守每桶与全局上限。
    fn get_or_create_entry(&mut self, group: u16, seq: u64, layer_id: u8) -> &mut GroupEntry {
        if let Some(idx) = self.groups.get(&group).and_then(|entries| {
            entries
                .iter()
                .position(|e| e.seq == seq && e.layer_id == layer_id)
        }) {
            return &mut self.groups.get_mut(&group).expect("just checked")[idx];
        }

        // 先守单桶上限：满时按 wrapping_sub 淘汰本桶最旧条目。
        if let Some(entries) = self.groups.get_mut(&group) {
            if entries.len() >= MAX_ENTRIES_PER_GROUP_ID {
                let now = self.last_now_us;
                if let Some((victim_idx, _)) = entries
                    .iter()
                    .enumerate()
                    .max_by_key(|(_, e)| now.wrapping_sub(e.last_seen_us))
                {
                    entries.remove(victim_idx);
                    self.total_entries = self.total_entries.saturating_sub(1);
                }
            }
        }

        // 再守全局条目上限：按 wrapping_sub 淘汰全局最旧条目，并清理变空的桶。
        while self.total_entries >= MAX_FEC_TRACKED_GROUPS {
            if !self.evict_oldest_global() {
                self.total_entries = 0;
                break;
            }
        }

        let entries = self.groups.entry(group).or_default();
        entries.push(GroupEntry {
            seq,
            layer_id,
            start_idx: None,
            stride: 1,
            chunk_len: None,
            data_packets: HashMap::new(),
            parity: None,
            last_seen_us: self.last_now_us,
        });
        self.total_entries += 1;
        entries.last_mut().expect("just pushed")
    }

    /// 记录收到的包（数据或冗余）。
    ///
    /// 数据包会连同包头一起重建为完整数据报再进入 XOR 组——
    /// 包头里的 `payload_len` 正是恢复后截断补零的权威依据。
    pub fn observe(&mut self, header: &MediaHeader, payload: &[u8]) {
        let group = header.fec_group;
        let seq = header.frame_seq.0;
        let layer_id = header.layer_id;
        let max_packets = usize::from(MAX_PACKETS_PER_FRAME);

        if header.flags.is_parity() {
            let Some(meta) = validate_parity_header(header) else {
                return;
            };
            let ValidatedParityMeta {
                start,
                stride,
                chunk_len,
            } = meta;

            let now_us = self.last_now_us;
            let entry = self.get_or_create_entry(group, seq, layer_id);
            if entry.parity.is_some() {
                // 忽略重复冗余包，保持首条冗余包定义的组成员集合不变。
                return;
            }
            entry.last_seen_us = now_us;
            entry.start_idx = Some(start);
            entry.stride = stride;
            entry.chunk_len = Some(chunk_len);
            entry.parity = Some(payload.to_vec());
            entry
                .data_packets
                .retain(|&g_idx, _| is_group_member(g_idx, start, stride, chunk_len));
        } else {
            let cnt = usize::from(header.packet_cnt);
            let global_idx = usize::from(header.packet_idx);
            if cnt == 0 || cnt > max_packets || global_idx >= cnt {
                return;
            }

            let now_us = self.last_now_us;
            let entry = self.get_or_create_entry(group, seq, layer_id);
            if let (Some(start), Some(chunk_len)) = (entry.start_idx, entry.chunk_len) {
                if !is_group_member(global_idx, start, entry.stride, chunk_len) {
                    return;
                }
            }
            if entry.data_packets.contains_key(&global_idx)
                || entry.data_packets.len() >= MAX_FEC_CHUNK_LEN
            {
                return;
            }
            entry.last_seen_us = now_us;
            let mut wire = vec![0u8; HEADER_LEN + payload.len()];
            let (head, body) = wire.split_at_mut(HEADER_LEN);
            let head_arr: &mut [u8; HEADER_LEN] = head.try_into().expect("exact split");
            header.write(head_arr);
            body.copy_from_slice(payload);
            entry.data_packets.insert(global_idx, wire);
        }
    }

    /// 尝试恢复某组缺失的包。
    ///
    /// 返回 `Some((packet_idx, 完整数据报字节))`。同一组号有多条帧时，
    /// 从最新的条目往回尝试（回绕场景下新帧更可能是当前关注的）。
    /// 恢复成功后该条目即被消费（移除），不会重复恢复。
    pub fn try_recover(&mut self, group: u16) -> Option<(u16, Vec<u8>)> {
        let mut recovered_out = None;
        let mut remove_bucket = false;
        {
            let entries = self.groups.get_mut(&group)?;
            for i in (0..entries.len()).rev() {
                let (Some(start), Some(chunk_len), Some(parity)) = (
                    entries[i].start_idx,
                    entries[i].chunk_len,
                    entries[i].parity.as_ref(),
                ) else {
                    continue;
                };
                let stride = entries[i].stride.max(1);
                match recover_subgroup_wire(start, stride, chunk_len, parity, |g_idx| {
                    entries[i].data_packets.get(&g_idx).map(Vec::as_slice)
                }) {
                    GroupRecoverStatus::Complete => {
                        entries.remove(i);
                        self.total_entries = self.total_entries.saturating_sub(1);
                    }
                    GroupRecoverStatus::Recovered(missing_u16, wire) => {
                        entries.remove(i);
                        self.total_entries = self.total_entries.saturating_sub(1);
                        recovered_out = Some((missing_u16, wire));
                        break;
                    }
                    GroupRecoverStatus::IncompleteOrUnrecoverable => {}
                }
            }
            if entries.is_empty() {
                remove_bucket = true;
            }
        }
        if remove_bucket {
            self.groups.remove(&group);
        }
        recovered_out
    }

    /// 清理超时的组。
    ///
    /// `now_us` 同时刷新「包到达时刻」的采样时钟（与重组层同一模式）。
    /// 时钟是 u32 微秒，约 71.5 分钟回绕一次：经过时间一律用
    /// [`u32::wrapping_sub`] 计算（与 [`crate::reassemble::FrameAssembler::gc`]
    /// 同一纪律；`saturating_sub` 在回绕点会把经过时间算成 0，条目
    /// 永远清不掉）。
    pub fn gc(&mut self, now_us: u32) {
        self.last_now_us = now_us;
        let mut removed = 0usize;
        self.groups.retain(|_, entries| {
            let before = entries.len();
            entries.retain(|e| now_us.wrapping_sub(e.last_seen_us) <= FEC_GROUP_STALE_US);
            removed += before - entries.len();
            !entries.is_empty()
        });
        self.total_entries = self.total_entries.saturating_sub(removed);
    }

    /// 当前跟踪的（组号 × 帧）条目数。诊断 / 测试用。
    pub fn tracked_groups(&self) -> usize {
        self.total_entries
    }
}

/// 按 XOR 结果里的包头截断补零，返回原始数据报。
pub(crate) fn truncate_to_header(padded: &[u8]) -> Option<Vec<u8>> {
    if padded.len() < HEADER_LEN {
        return None;
    }
    let h = MediaHeader::parse(padded).ok()?;
    let end = (HEADER_LEN + h.payload_len as usize).min(padded.len());
    Some(padded[..end].to_vec())
}

impl std::fmt::Debug for FecSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FecSender")
            .field("cfg", &self.cfg)
            .field("next_group", &self.next_group)
            .finish()
    }
}

impl std::fmt::Debug for FecReceiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FecReceiver")
            .field("tracked", &self.tracked_groups())
            .field("last_now_us", &self.last_now_us)
            .finish()
    }
}

#[cfg(test)]
#[path = "fec_adapter_tests.rs"]
mod tests;
