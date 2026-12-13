use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rc_capture::{CaptureBackend, CapturedFrame, DisplayInfo, FrameTexture, InvalidationReason};
use rc_decode::{DecodeOutput, DecodedFrame, Decoder};
use rc_encode::{BitstreamFormat, Codec, EncodedFrame, Encoder, EncoderCaps};
use rc_input::{InputCapture, InputEvent, InputInjector};
use rc_render::Renderer;
use rc_session::SessionClock;
use rc_types::{
    CaptureSeq, CpuFrame, DisplayId, Error, FrameKind, PixelFormat, Resolution, Result, Timestamp,
};

pub const PIXEL_MAGIC: u64 = 0x5243_5030_3250_584C;
pub const WIRE_HEAD_MAGIC: u64 = 0x5243_5030_3248_4452;
pub const WIRE_TAIL_MAGIC: u64 = 0x5243_5030_3254_4149;
pub const DECODED_MAGIC: u64 = 0x5243_5030_3244_4543;

const CAPTURE_FRAME_DIM: u32 = 64;
pub const WARMUP_IDR_BYTES: usize = 256;

pub fn marker_checksum(marker: u64, seq: u64, is_idr: bool) -> u64 {
    let mut z = marker
        ^ seq.rotate_left(17).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ if is_idr {
            0xD1B5_4A32_D192_ED03
        } else {
            0x94D0_49BB_1331_11EB
        };
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn write_pixel_marker(width: u32, height: u32, marker: u64) -> CpuFrame {
    let byte_len = (width as usize) * (height as usize) * 4;
    let mut data = vec![0u8; byte_len];
    let mut block = [0u8; 32];
    block[0..8].copy_from_slice(&PIXEL_MAGIC.to_le_bytes());
    block[8..16].copy_from_slice(&marker.to_le_bytes());
    block[16..24].copy_from_slice(&(!marker).to_le_bytes());
    block[24..32].copy_from_slice(&marker_checksum(marker, 0, false).to_le_bytes());
    for chunk in data.as_chunks_mut::<32>().0 {
        *chunk = block;
    }
    CpuFrame {
        width,
        height,
        format: PixelFormat::Bgra8,
        stride: width * 4,
        data,
    }
}

fn read_pixel_marker(cpu: &CpuFrame) -> Result<u64> {
    if cpu.data.len() < 32 {
        return Err(Error::Encoder(
            "captured frame buffer too small for content marker".into(),
        ));
    }
    let magic = u64::from_le_bytes(cpu.data[0..8].try_into().expect("8 bytes"));
    let marker = u64::from_le_bytes(cpu.data[8..16].try_into().expect("8 bytes"));
    let inv = u64::from_le_bytes(cpu.data[16..24].try_into().expect("8 bytes"));
    let cksum = u64::from_le_bytes(cpu.data[24..32].try_into().expect("8 bytes"));
    if magic != PIXEL_MAGIC || inv != !marker || cksum != marker_checksum(marker, 0, false) {
        return Err(Error::Encoder(
            "captured frame content marker verification failed".into(),
        ));
    }
    Ok(marker)
}

pub fn encode_verifiable_payload(
    marker: u64,
    encoded_seq: u64,
    is_idr: bool,
    payload_len: usize,
) -> Vec<u8> {
    assert!(payload_len >= 64, "verifiable payload must be >= 64 bytes");
    let fill = (marker as u8) ^ 0x5A;
    let mut data = vec![fill; payload_len];
    let cksum = marker_checksum(marker, encoded_seq, is_idr);
    data[0..8].copy_from_slice(&WIRE_HEAD_MAGIC.to_le_bytes());
    data[8..16].copy_from_slice(&marker.to_le_bytes());
    data[16..24].copy_from_slice(&encoded_seq.to_le_bytes());
    data[24..32].copy_from_slice(&cksum.to_le_bytes());

    let tail = payload_len - 32;
    data[tail..tail + 8].copy_from_slice(&WIRE_TAIL_MAGIC.to_le_bytes());
    data[tail + 8..tail + 16].copy_from_slice(&marker.to_le_bytes());
    data[tail + 16..tail + 24].copy_from_slice(&encoded_seq.to_le_bytes());
    data[tail + 24..tail + 32].copy_from_slice(&cksum.to_le_bytes());
    data
}

pub fn peek_wire_marker(payload: &[u8]) -> Option<u64> {
    if payload.len() < 16 {
        return None;
    }
    let magic = u64::from_le_bytes(payload[0..8].try_into().ok()?);
    if magic != WIRE_HEAD_MAGIC {
        return None;
    }
    Some(u64::from_le_bytes(payload[8..16].try_into().ok()?))
}

#[derive(Debug, Clone, Copy)]
pub struct CapturePermit {
    pub marker: u64,
    pub capture_ts_us: u32,
    pub is_repeat: bool,
}

/// 独立于 `SharedWake` 的采集帧落槽确认器：仅当采集线程完成 `CapMailbox::push_frame_ext`
/// 并重新进入下一次 `next_frame` 时递增序号，确保逐帧同步不受编码完成唤醒串扰。
#[derive(Clone, Default)]
pub struct CaptureAck {
    inner: Arc<(Mutex<u64>, Condvar)>,
}

impl CaptureAck {
    pub fn notify(&self, seq: u64) {
        let (lock, cv) = &*self.inner;
        let mut g = lock.lock().expect("capture ack lock");
        if seq > *g {
            *g = seq;
            cv.notify_all();
        }
    }

    pub fn wait_until(&self, expected_seq: u64, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let (lock, cv) = &*self.inner;
        let mut g = lock.lock().expect("capture ack lock");
        while *g < expected_seq {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out waiting for capture ack (acked={}, expected={expected_seq})",
                *g
            );
            let (next_g, _) = cv.wait_timeout(g, rem).expect("capture ack condvar");
            g = next_g;
        }
    }
}

pub struct ScriptedCapture {
    pub rx: Receiver<CapturePermit>,
    pub returned_count: Arc<AtomicU64>,
    pub committed_ack: CaptureAck,
    pub pending_commit_seq: Option<u64>,
    pub realtime_source: bool,
    pub realtime_queried: Arc<AtomicBool>,
    pub seq: u64,
    pub resolution: Resolution,
}

impl CaptureBackend for ScriptedCapture {
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        if let Some(committed_seq) = self.pending_commit_seq.take() {
            self.committed_ack.notify(committed_seq);
        }
        match self.rx.recv_timeout(timeout) {
            Ok(permit) => {
                self.seq += 1;
                let cpu = write_pixel_marker(CAPTURE_FRAME_DIM, CAPTURE_FRAME_DIM, permit.marker);
                self.returned_count.fetch_add(1, Ordering::Release);
                self.pending_commit_seq = Some(self.seq);
                Ok(Some(CapturedFrame {
                    texture: FrameTexture::Cpu(cpu),
                    timestamp: Timestamp(permit.capture_ts_us),
                    dirty: None,
                    seq: CaptureSeq(self.seq),
                    is_repeat: permit.is_repeat,
                    resource_guard: None,
                }))
            }
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => Ok(None),
        }
    }

    fn poll_invalidation(&mut self) -> Option<InvalidationReason> {
        None
    }

    fn rebuild(&mut self) -> Result<()> {
        Ok(())
    }

    fn display_info(&self) -> DisplayInfo {
        DisplayInfo {
            id: DisplayId(0),
            resolution: self.resolution,
            scale: 1.0,
            hdr: false,
        }
    }

    fn is_realtime_source(&self) -> bool {
        self.realtime_queried.store(true, Ordering::Release);
        self.realtime_source
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedFrameRecord {
    pub marker: u64,
    pub encoded_seq: u64,
    pub is_keyframe: bool,
    pub force_idr: bool,
    pub capture_ts_us: u32,
    pub encoded_at_us: u32,
    pub deadline_us: u32,
    pub payload_bytes: usize,
}

pub struct VerifiableEncoder {
    warmup_idr_bytes: usize,
    idr_bytes: usize,
    p_bytes: usize,
    force_next_idr: bool,
    emitted: u64,
    clock: SessionClock,
    records: Arc<Mutex<Vec<EncodedFrameRecord>>>,
}

impl VerifiableEncoder {
    pub fn new(
        idr_bytes: usize,
        p_bytes: usize,
        clock: SessionClock,
    ) -> (Self, Arc<Mutex<Vec<EncodedFrameRecord>>>) {
        let records = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                warmup_idr_bytes: WARMUP_IDR_BYTES,
                idr_bytes,
                p_bytes,
                force_next_idr: true,
                emitted: 0,
                clock,
                records: Arc::clone(&records),
            },
            records,
        )
    }
}

impl Encoder for VerifiableEncoder {
    fn encode(
        &mut self,
        frame: &CapturedFrame,
        force_idr: bool,
        deadline_ts: Timestamp,
    ) -> Result<EncodedFrame> {
        let marker = match &frame.texture {
            FrameTexture::Cpu(cpu) => read_pixel_marker(cpu)?,
            #[allow(unreachable_patterns)]
            _ => {
                return Err(Error::Encoder(
                    "VerifiableEncoder requires FrameTexture::Cpu".into(),
                ))
            }
        };
        let is_keyframe = force_idr || self.force_next_idr || self.emitted == 0;
        self.force_next_idr = false;
        self.emitted += 1;
        let payload_len = if is_keyframe {
            if self.emitted == 1 {
                self.warmup_idr_bytes
            } else {
                self.idr_bytes
            }
        } else {
            self.p_bytes
        };
        let encoded_at_us = (self.clock)();
        self.records
            .lock()
            .expect("encoded records lock")
            .push(EncodedFrameRecord {
                marker,
                encoded_seq: self.emitted,
                is_keyframe,
                force_idr,
                capture_ts_us: frame.timestamp.0,
                encoded_at_us,
                deadline_us: deadline_ts.0,
                payload_bytes: payload_len,
            });
        let data = encode_verifiable_payload(marker, self.emitted, is_keyframe, payload_len);
        Ok(EncodedFrame {
            data,
            kind: if is_keyframe {
                FrameKind::Idr
            } else {
                FrameKind::P
            },
            is_keyframe,
            encode_done_ts: frame.timestamp,
        })
    }

    fn set_bitrate(&mut self, _bps: u32) -> Result<()> {
        Ok(())
    }

    fn request_idr(&mut self) {
        self.force_next_idr = true;
    }

    fn capabilities(&self) -> EncoderCaps {
        EncoderCaps {
            codec: Codec::H264,
            hardware: false,
            max_resolution: Resolution::new(4096, 4096),
            bitstream_format: BitstreamFormat::AnnexB,
            profiles: &[66],
        }
    }

    fn flush(&mut self) -> Result<Vec<EncodedFrame>> {
        Ok(Vec::new())
    }
}

pub struct VerifiableDecoder {
    have_idr: bool,
    last_emitted_seq: Option<u64>,
    need_kf: bool,
}

impl VerifiableDecoder {
    pub fn new() -> Self {
        Self {
            have_idr: false,
            last_emitted_seq: None,
            need_kf: true,
        }
    }
}

impl Decoder for VerifiableDecoder {
    fn decode(
        &mut self,
        data: &[u8],
        kind: FrameKind,
        _deadline_ts: Timestamp,
    ) -> Result<DecodeOutput> {
        if data.len() < 64 {
            return Err(Error::Decoder(format!(
                "verifiable bitstream too short: {}",
                data.len()
            )));
        }
        let is_idr = kind == FrameKind::Idr;
        let head_magic = u64::from_le_bytes(data[0..8].try_into().expect("8 bytes"));
        let head_marker = u64::from_le_bytes(data[8..16].try_into().expect("8 bytes"));
        let head_seq = u64::from_le_bytes(data[16..24].try_into().expect("8 bytes"));
        let head_cksum = u64::from_le_bytes(data[24..32].try_into().expect("8 bytes"));

        let tail = data.len() - 32;
        let tail_magic = u64::from_le_bytes(data[tail..tail + 8].try_into().expect("8 bytes"));
        let tail_marker =
            u64::from_le_bytes(data[tail + 8..tail + 16].try_into().expect("8 bytes"));
        let tail_seq = u64::from_le_bytes(data[tail + 16..tail + 24].try_into().expect("8 bytes"));
        let tail_cksum =
            u64::from_le_bytes(data[tail + 24..tail + 32].try_into().expect("8 bytes"));

        let expected_cksum = marker_checksum(head_marker, head_seq, is_idr);
        if head_magic != WIRE_HEAD_MAGIC
            || tail_magic != WIRE_TAIL_MAGIC
            || head_marker != tail_marker
            || head_seq != tail_seq
            || head_cksum != expected_cksum
            || tail_cksum != expected_cksum
        {
            return Err(Error::Decoder(format!(
                "content marker integrity mismatch: head=({head_magic:#x},{head_marker:#x},{head_seq}) \
                 tail=({tail_magic:#x},{tail_marker:#x},{tail_seq})"
            )));
        }

        if is_idr {
            self.have_idr = true;
            self.need_kf = false;
            self.last_emitted_seq = Some(head_seq);
        } else {
            let contiguous = self
                .last_emitted_seq
                .is_some_and(|prev| head_seq == prev.saturating_add(1));
            if !self.have_idr || !contiguous {
                self.have_idr = false;
                self.need_kf = true;
                return Ok(DecodeOutput::NeedKeyframe);
            }
            self.last_emitted_seq = Some(head_seq);
        }

        let mut out = vec![0u8; 64];
        out[0..8].copy_from_slice(&DECODED_MAGIC.to_le_bytes());
        out[8..16].copy_from_slice(&head_marker.to_le_bytes());
        out[16..24].copy_from_slice(&head_seq.to_le_bytes());
        out[24..32].copy_from_slice(&u64::from(is_idr).to_le_bytes());
        out[32..40].copy_from_slice(&expected_cksum.to_le_bytes());
        Ok(DecodeOutput::Frame(DecodedFrame {
            texture: FrameTexture::Cpu(CpuFrame {
                width: 4,
                height: 4,
                format: PixelFormat::Bgra8,
                stride: 16,
                data: out,
            }),
            decode_done_ts: Timestamp(0),
            width: 4,
            height: 4,
        }))
    }

    fn needs_keyframe(&self) -> bool {
        self.need_kf
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentedFrame {
    pub marker: u64,
    pub presented_at_us: u32,
}

#[derive(Clone)]
pub struct RecordingRenderer {
    clock: SessionClock,
    frames: Arc<Mutex<Vec<PresentedFrame>>>,
}

impl RecordingRenderer {
    pub fn new(clock: SessionClock) -> (Self, Arc<Mutex<Vec<PresentedFrame>>>) {
        let frames = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                clock,
                frames: Arc::clone(&frames),
            },
            frames,
        )
    }
}

impl Renderer for RecordingRenderer {
    fn present(&mut self, frame: DecodedFrame) -> Result<Timestamp> {
        let cpu = match &frame.texture {
            FrameTexture::Cpu(c) => c,
            #[allow(unreachable_patterns)]
            _ => return Err(Error::InvalidFrame("expected FrameTexture::Cpu".into())),
        };
        if cpu.data.len() < 40 {
            return Err(Error::InvalidFrame(
                "decoded frame missing marker header".into(),
            ));
        }
        let magic = u64::from_le_bytes(cpu.data[0..8].try_into().expect("8 bytes"));
        let marker = u64::from_le_bytes(cpu.data[8..16].try_into().expect("8 bytes"));
        let encoded_seq = u64::from_le_bytes(cpu.data[16..24].try_into().expect("8 bytes"));
        let is_idr = u64::from_le_bytes(cpu.data[24..32].try_into().expect("8 bytes")) != 0;
        let cksum = u64::from_le_bytes(cpu.data[32..40].try_into().expect("8 bytes"));
        if magic != DECODED_MAGIC || cksum != marker_checksum(marker, encoded_seq, is_idr) {
            return Err(Error::InvalidFrame(
                "decoded frame marker verification failed".into(),
            ));
        }
        let now_us = (self.clock)();
        self.frames
            .lock()
            .expect("frames lock")
            .push(PresentedFrame {
                marker,
                presented_at_us: now_us,
            });
        Ok(Timestamp(now_us))
    }

    fn resize(&mut self, _size: (u32, u32)) -> Result<()> {
        Ok(())
    }

    fn set_vsync(&mut self, _on: bool) {}

    fn set_cursor(&mut self, _pos: (i32, i32), _visible: bool) {}
}

pub struct NoopInjector;
impl InputInjector for NoopInjector {
    fn inject(&mut self, _events: &[InputEvent]) -> Result<()> {
        Ok(())
    }
    fn set_screen_size(&mut self, _w: u32, _h: u32) {}
}

pub struct IdleInputCapture;
impl InputCapture for IdleInputCapture {
    fn next_events(&mut self, _timeout: Duration) -> Result<Vec<InputEvent>> {
        Ok(Vec::new())
    }
}
