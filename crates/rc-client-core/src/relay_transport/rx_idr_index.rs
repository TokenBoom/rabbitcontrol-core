use std::collections::VecDeque;

use rc_net::NetEvent;

use super::queues::extract_payload_media_frame_seq;
use super::types::MEDIA_MAGIC;

/// 完整 IDR 末包标志位掩码（要求 `IDR=1, LAST=1, PARITY=0`）。
const COMPLETE_IDR_MASK: u8 =
    rc_proto::HeaderFlags::IDR | rc_proto::HeaderFlags::LAST | rc_proto::HeaderFlags::PARITY;
const COMPLETE_IDR_BITS: u8 = rc_proto::HeaderFlags::IDR | rc_proto::HeaderFlags::LAST;

/// `RxQueue` 按流（`layer_id`）维护的增量完整 IDR 序号索引。
///
/// 稳态下 99.9% 的 P 帧与非末片分片经 1 字节位掩码预检 ~1ns 短路跳过，
/// 避免 `RxQueue::poll` 在积压超过 2 条时每次全表逆序解析 `MediaHeader` 并分配 4 KiB 栈数组。
/// 仅记录各层最新完整 IDR 的 `frame_seq`（绝不存队列下标）；若极端队列满淘汰命中某层最新 IDR，
/// 置 `idr_dirty = true` 并延后至下次 `poll()` 单趟重扫恢复。
#[derive(Debug, Default)]
pub(super) struct RxLatestIdrIndex {
    layer0_latest_idr: Option<u64>,
    window_latest_idr: Vec<(u8, u64)>,
    idr_dirty: bool,
}

impl RxLatestIdrIndex {
    /// 入队快路径观测：1 字节位掩码预检过滤非完整 IDR，命中后校验包头并更新对应流最大 `frame_seq`。
    #[inline]
    pub(super) fn observe_datagram(&mut self, payload: &[u8]) {
        if payload.len() >= rc_proto::HEADER_LEN
            && &payload[0..4] == MEDIA_MAGIC
            && (payload[26] & COMPLETE_IDR_MASK) == COMPLETE_IDR_BITS
        {
            if let Ok(h) = rc_proto::MediaHeader::parse(payload) {
                self.record_complete_idr(h.layer_id, h.frame_seq.0);
            }
        }
    }

    fn record_complete_idr(&mut self, layer_id: u8, frame_seq: u64) {
        if layer_id == 0 {
            if self.layer0_latest_idr.is_none_or(|prev| frame_seq > prev) {
                self.layer0_latest_idr = Some(frame_seq);
            }
            return;
        }
        if let Some((_, prev)) = self
            .window_latest_idr
            .iter_mut()
            .find(|(lid, _)| *lid == layer_id)
        {
            if frame_seq > *prev {
                *prev = frame_seq;
            }
        } else {
            self.window_latest_idr.push((layer_id, frame_seq));
        }
    }

    /// 队列满淘汰帧时同步维护索引：
    /// - `victim_layer == Some(vl)`：若该层 `latest_idr == Some(victim_seq)` 则清空该层并置 `idr_dirty = true`；
    /// - `victim_layer == None`（头部畸形淘汰所有层同 `victim_seq` 帧）：检查 `layer_id == 0` 及全部窗口层，
    ///   任一层命中即清空对应层并置 `idr_dirty = true`。
    pub(super) fn on_evict_frame(&mut self, victim_layer: Option<u8>, victim_seq: u64) {
        match victim_layer {
            Some(0) => {
                if self.layer0_latest_idr == Some(victim_seq) {
                    self.layer0_latest_idr = None;
                    self.idr_dirty = true;
                }
            }
            Some(vl) => {
                if let Some(pos) = self
                    .window_latest_idr
                    .iter()
                    .position(|&(lid, seq)| lid == vl && seq == victim_seq)
                {
                    self.window_latest_idr.swap_remove(pos);
                    self.idr_dirty = true;
                }
            }
            None => {
                if self.layer0_latest_idr == Some(victim_seq) {
                    self.layer0_latest_idr = None;
                    self.idr_dirty = true;
                }
                let before = self.window_latest_idr.len();
                self.window_latest_idr.retain(|&(_, seq)| seq != victim_seq);
                if self.window_latest_idr.len() != before {
                    self.idr_dirty = true;
                }
            }
        }
    }

    /// 是否因溢出淘汰命中最新完整 IDR 而需要单趟重建。
    #[inline]
    pub(super) const fn is_dirty(&self) -> bool {
        self.idr_dirty
    }

    /// 当前是否至少有一层记录了完整 IDR。
    #[inline]
    pub(super) fn has_any_idr(&self) -> bool {
        self.layer0_latest_idr.is_some() || !self.window_latest_idr.is_empty()
    }

    /// 查询指定流的最新完整 IDR 帧序号。
    #[inline]
    pub(super) fn latest_idr_for(&self, layer_id: u8) -> Option<u64> {
        if layer_id == 0 {
            self.layer0_latest_idr
        } else {
            self.window_latest_idr
                .iter()
                .find_map(|&(lid, seq)| (lid == layer_id).then_some(seq))
        }
    }

    /// `idr_dirty` 为真时执行单趟重扫重建每层最新完整 IDR，并清零脏标志。
    pub(super) fn rebuild_from_events(&mut self, events: &VecDeque<NetEvent>) {
        self.layer0_latest_idr = None;
        self.window_latest_idr.clear();
        for ev in events {
            if let NetEvent::Datagram(p) = ev {
                self.observe_datagram(p);
            }
        }
        self.idr_dirty = false;
    }

    /// 按各层记录的最新完整 IDR 单趟隔离裁剪过期媒体帧，绝不裁剪可靠控制与断连事件。
    /// 返回被裁剪的数据报总字节数。
    pub(super) fn trim_stale_datagrams(&self, events: &mut VecDeque<NetEvent>) -> usize {
        let mut trimmed_bytes = 0usize;
        events.retain(|ev| match ev {
            NetEvent::Datagram(p) => {
                let stale = rc_proto::peek_stream_id(p)
                    .and_then(|layer_id| self.latest_idr_for(layer_id))
                    .is_some_and(|idr_seq| {
                        extract_payload_media_frame_seq(p).is_some_and(|seq| seq < idr_seq)
                    });
                if stale {
                    trimmed_bytes = trimmed_bytes.saturating_add(p.len());
                    false
                } else {
                    true
                }
            }
            _ => true,
        });
        trimmed_bytes
    }

    /// 排空事件队列时无条件重置全部层记录与脏标志。
    #[inline]
    pub(super) fn clear(&mut self) {
        self.layer0_latest_idr = None;
        self.window_latest_idr.clear();
        self.idr_dirty = false;
    }
}
