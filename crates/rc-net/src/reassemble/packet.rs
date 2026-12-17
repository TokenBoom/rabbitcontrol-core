//! 已校验媒体数据报封装与独占数据报零复制入槽辅助逻辑。

use std::borrow::Cow;

use rc_proto::{MediaHeader, HEADER_LEN};
use rc_types::Result;

use super::{AssembledFrame, EvictedFrames, FrameAssembler};

/// 经 [`MediaHeader::parse_datagram`] 完整校验的媒体数据报。
///
/// 内部封装已解析包头与借用或独占的原始数据报字节，仅能通过 [`Self::parse`] 构造。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDatagram<'a> {
    header: MediaHeader,
    wire: Cow<'a, [u8]>,
}

impl<'a> ParsedDatagram<'a> {
    /// 解析并校验原始媒体数据报（32 字节定长包头及负载长度一致性）。
    ///
    /// 接受借用切片 `&'a [u8]` 或独占缓冲 `Vec<u8>`，仅在通过
    /// [`MediaHeader::parse_datagram`] 校验后返回构造结果。
    pub fn parse(wire: impl Into<Cow<'a, [u8]>>) -> Result<Self> {
        let wire = wire.into();
        let (header, _) = MediaHeader::parse_datagram(&wire)?;
        Ok(Self { header, wire })
    }

    /// 只读访问已校验的媒体包头。
    pub fn header(&self) -> &MediaHeader {
        &self.header
    }

    /// 只读访问已校验的完整原始数据报字节（32 字节包头 + 负载）。
    pub fn as_bytes(&self) -> &[u8] {
        &self.wire
    }
}

/// 槽位存储载体：兼容裸负载存储与零拷贝移交完整数据报（带前向偏移）。
#[derive(Debug, Clone)]
pub(super) struct SlotBuf {
    pub(super) buf: Vec<u8>,
    /// 有效负载在 `buf` 中的起始偏移：
    /// - `0`：仅存裸负载（借用路径非 FEC，或超容量回退）；
    /// - `HEADER_LEN` (32)：`buf` 持有完整数据报（32B 包头 + 负载）。
    pub(super) payload_offset: usize,
}

impl SlotBuf {
    #[inline]
    pub(super) fn payload_slice(&self) -> &[u8] {
        if self.buf.len() >= self.payload_offset {
            &self.buf[self.payload_offset..]
        } else {
            &[]
        }
    }
}

/// 分片入槽输入载体：兼容既有纯负载借用路径与已校验完整数据报独占路径。
pub(super) enum SlotPayload<'a> {
    /// 仅包含负载字节的借用切片。
    Borrowed(&'a [u8]),
    /// 经 [`ParsedDatagram::parse`] 校验的完整数据报（32B 包头 + 负载）。
    Wire(Vec<u8>),
}

impl<'a> From<&'a [u8]> for SlotPayload<'a> {
    fn from(payload: &'a [u8]) -> Self {
        Self::Borrowed(payload)
    }
}

impl<'a> SlotPayload<'a> {
    pub(super) fn from_parsed_wire(wire: Cow<'a, [u8]>) -> Self {
        match wire {
            Cow::Borrowed(bytes) => Self::Borrowed(&bytes[HEADER_LEN..]),
            Cow::Owned(bytes) => Self::Wire(bytes),
        }
    }

    pub(super) fn payload_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(payload) => payload,
            Self::Wire(wire) => &wire[HEADER_LEN..],
        }
    }

    /// 将输入载荷转为槽位存储载体。
    ///
    /// - 对非冗余、多分片、紧凑（`len == capacity`）且长度 `>= HEADER_LEN` 的独占 `Vec<u8>`：
    ///   - `stores_wire == true`（FEC 开启）：仅当前 32 字节与 `header.write` 规范重建逐字节相等时
    ///     直接移交原 `Vec`（`payload_offset = HEADER_LEN`），供零拷贝 XOR 恢复；
    ///   - `stores_wire == false`（FEC 关闭）：永不参与 XOR 恢复，直接移交原 `Vec`
    ///     （`payload_offset = HEADER_LEN`），省去非 FEC 路径的 `payload.to_vec()` 分配与复制；
    /// - 其余所有情形一律回退 [`encode_slot_buf`]，严格保证 `stores_wire == true` 时
    ///   `payload_offset = HEADER_LEN`、`stores_wire == false` 时 `payload_offset = 0`。
    pub(super) fn into_slot_buf(self, header: &MediaHeader, stores_wire: bool) -> SlotBuf {
        match self {
            Self::Borrowed(payload) => encode_slot_buf(header, payload, stores_wire),
            Self::Wire(wire) => {
                let compact_multi = !header.flags.is_parity()
                    && header.packet_cnt > 1
                    && wire.len() == wire.capacity()
                    && wire.len() >= HEADER_LEN;
                if compact_multi && (!stores_wire || header_matches_canonical(header, &wire)) {
                    SlotBuf {
                        buf: wire,
                        payload_offset: HEADER_LEN,
                    }
                } else {
                    encode_slot_buf(header, &wire[HEADER_LEN..], stores_wire)
                }
            }
        }
    }
}

/// 校验原始数据报前 32 字节是否与 [`MediaHeader::write`] 规范重建结果逐字节一致。
fn header_matches_canonical(header: &MediaHeader, wire: &[u8]) -> bool {
    if wire.len() < HEADER_LEN {
        return false;
    }
    let mut canonical = [0u8; HEADER_LEN];
    header.write(&mut canonical);
    wire[..HEADER_LEN] == canonical
}

/// 按槽位存储模式编码单分片缓冲：`stores_wire == true` 时拼接规范 32B 包头 + 负载，否则仅拷负载。
fn encode_slot_buf(header: &MediaHeader, payload: &[u8], stores_wire: bool) -> SlotBuf {
    if !stores_wire {
        return SlotBuf {
            buf: payload.to_vec(),
            payload_offset: 0,
        };
    }
    let mut wire = Vec::with_capacity(HEADER_LEN + payload.len());
    let mut head = [0u8; HEADER_LEN];
    header.write(&mut head);
    wire.extend_from_slice(&head);
    wire.extend_from_slice(payload);
    SlotBuf {
        buf: wire,
        payload_offset: HEADER_LEN,
    }
}

impl FrameAssembler {
    /// 投入一个已校验媒体数据报（与 [`Self::push_evicting`] 语义完全等价）。
    ///
    /// 当输入为独占紧凑缓冲且首次占用多包帧（无论是否开启 FEC）的合格槽位时直接移动底层
    /// `Vec<u8>`，省去一次存槽分配与复制；其余路径均与 [`Self::push_evicting`] 共用同一实现。
    pub fn push_parsed_evicting(
        &mut self,
        packet: ParsedDatagram<'_>,
    ) -> Result<(Option<AssembledFrame>, EvictedFrames)> {
        let ParsedDatagram { header, wire } = packet;
        let payload = SlotPayload::from_parsed_wire(wire);
        self.push_evicting_inner(&header, payload)
    }
}
