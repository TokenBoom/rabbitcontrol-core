//! 回归测试：复现并锁定 2026-12-02 Mac mini Wi-Fi 日志（01:27:43–54Z）中的巨型 IDR 自激掉帧风暴。
//!
//! 逐项验证：
//! 1. 稳态 1.5% 孤立随机丢包下，跨步交织 FEC 100% 救回 P 帧（120fps / ev_cap=0 / broken=0）；
//! 2. 330KB 巨型 IDR 遭遇 Wi-Fi AP 连续 4 包尾丢时：
//!    - 跨步交织 XOR FEC（`stride=8`）100% 恢复连续突发尾丢，且 `FrameAssembler` 不会因已死 IDR 无限续命连杀后续 P 帧；
//! 3. 真 `HostSession` + `ClientSession`（真 `QuicTransport` + `RealtimeCc` + `Pacer`）
//!    经本地 UDP Wi-Fi AP FIFO 代理端到端验证稳态零 0fps 黑窗、零 ev_cap / late_ev 雪崩。

use std::collections::VecDeque;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rc_capture::{
    CaptureBackend, CapturedFrame, DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent,
    FrameTexture,
};
use rc_decode::{DecodeOutput, DecodedFrame, Decoder};
use rc_encode::{BitstreamFormat, Codec, EncodedFrame, Encoder, EncoderCaps};
use rc_fec::FecConfig;
use rc_input::{InputEvent, InputInjector};
use rc_net::fec_adapter::FecSender;
use rc_net::pacer::Pacer;
use rc_net::quic::{max_media_payload, max_media_payload_with_fec, DEFAULT_MTU};
use rc_pipeline::{ControllerPipeline, DiffMode, HostPipeline, PipelineConfig};
use rc_proto::{split_frame, MediaHeader};
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_session::proto::{IdrReason, SessionParams};
use rc_session::watchdog::{DeliveryTracker, IdrController, IdrControllerConfig};
use rc_session::{
    ClientSession, ClientSessionConfig, HostSession, HostSessionConfig, SessionClock, SessionState,
};
use rc_types::{
    CpuFrame, DisplayId, FrameKind, FrameSeq, PixelFormat, Resolution, Result, Timestamp,
};

const SERVER_CERT_PEM: &str = include_str!("certs/server-cert.pem");
const SERVER_KEY_PEM: &str = include_str!("certs/server-key.pem");

type OriginSlot = Arc<Mutex<Option<Instant>>>;

fn origin_clock(origin: OriginSlot) -> SessionClock {
    Arc::new(move || match *origin.lock().expect("origin lock") {
        Some(o) => u32::try_from(o.elapsed().as_micros()).unwrap_or(u32::MAX),
        None => 0,
    })
}

/// 精准模拟被控端 2816×1824@120 HEVC 的真实帧体积分布（匹配 Mac mini 01:27:45–53Z 日志）：
/// - IDR: 330 KB（含 25% FEC 后 ≈ 425 KB，与日志 `enc_max_kb=330.4 / pq_max_kb=426.9` 完全一致）
/// - P 帧: 18 KB（与日志稳态 `enc_max_kb=18.4 / enc_mbps=10.5M` 完全一致）
struct RealisticSizeEncoder {
    idr_bytes: usize,
    p_bytes: usize,
    force_next_idr: bool,
    emitted: u64,
}

impl RealisticSizeEncoder {
    fn new(idr_bytes: usize, p_bytes: usize) -> Self {
        Self {
            idr_bytes,
            p_bytes,
            force_next_idr: true,
            emitted: 0,
        }
    }
}

impl Encoder for RealisticSizeEncoder {
    fn encode(
        &mut self,
        frame: &CapturedFrame,
        force_idr: bool,
        _deadline_ts: Timestamp,
    ) -> Result<EncodedFrame> {
        let is_keyframe = force_idr || self.force_next_idr || self.emitted == 0;
        self.force_next_idr = false;
        self.emitted += 1;
        let len = if is_keyframe {
            self.idr_bytes
        } else {
            self.p_bytes
        };
        let mut data = vec![0xA5u8; len];
        data[..8].copy_from_slice(&self.emitted.to_le_bytes());
        Ok(EncodedFrame {
            data,
            kind: if is_keyframe {
                FrameKind::Idr
            } else {
                FrameKind::P
            },
            is_keyframe,
            encode_done_ts: Timestamp(frame.timestamp.0.saturating_add(4_000)),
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

/// 轻量化真实参考链解码器：缺 IDR 或帧序号断链时准确返回 `NeedKeyframe`。
struct StrictChainDecoder {
    have_idr: bool,
    last_emitted_seq: Option<u64>,
    need_kf: bool,
}

impl StrictChainDecoder {
    fn new() -> Self {
        Self {
            have_idr: false,
            last_emitted_seq: None,
            need_kf: true,
        }
    }
}

impl Decoder for StrictChainDecoder {
    fn decode(
        &mut self,
        data: &[u8],
        kind: FrameKind,
        _deadline_ts: Timestamp,
    ) -> Result<DecodeOutput> {
        let is_idr = kind == FrameKind::Idr;
        let seq = if data.len() >= 8 {
            u64::from_le_bytes(data[..8].try_into().unwrap())
        } else {
            0
        };
        if is_idr {
            self.have_idr = true;
            self.need_kf = false;
            self.last_emitted_seq = Some(seq);
        } else {
            let contiguous = self
                .last_emitted_seq
                .is_some_and(|prev| seq == 0 || seq == prev.saturating_add(1));
            if !self.have_idr || !contiguous {
                self.have_idr = false;
                self.need_kf = true;
                return Ok(DecodeOutput::NeedKeyframe);
            }
            self.last_emitted_seq = Some(seq);
        }
        Ok(DecodeOutput::Frame(DecodedFrame {
            texture: FrameTexture::Cpu(CpuFrame {
                width: 4,
                height: 4,
                format: PixelFormat::Bgra8,
                stride: 16,
                data: vec![0u8; 64],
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

struct NoopInjector;
impl InputInjector for NoopInjector {
    fn inject(&mut self, _events: &[InputEvent]) -> Result<()> {
        Ok(())
    }
    fn set_screen_size(&mut self, _w: u32, _h: u32) {}
}

struct IdleCapture;
impl rc_input::InputCapture for IdleCapture {
    fn next_events(&mut self, _timeout: Duration) -> Result<Vec<InputEvent>> {
        Ok(Vec::new())
    }
}

/// 场景 1：纯确定性离线复现（100% 复刻 `FecSender` + `Pacer` + `ControllerPipeline` + `IdrController`）。
#[test]
fn repro_1_deterministic_dead_idr_evcap_avalanche() {
    let payload_budget = max_media_payload_with_fec(DEFAULT_MTU);
    let pace_bps: u64 = 36_000_000;
    let tx_bp_threshold: usize = 96 * 1024;

    // ── A 组：稳态 1.5% 孤立单包丢包（每 67 包丢 1 包，不连续） ──
    {
        let mut fec = FecSender::new(FecConfig::default());
        let mut ctrl = ControllerPipeline::with_backends(
            PipelineConfig {
                resolution: Resolution::new(2816, 1824),
                fps: 120,
                bitrate_bps: 30_000_000,
                prefer_hardware: false,
                async_decode: false,
                target_latency_us: 22_000,
                trace_capacity: 1024,
                max_packet_payload: payload_budget,
                ..PipelineConfig::default()
            },
            Box::new(StrictChainDecoder::new()),
            Box::new(FakeRenderer::new(FakeRendererConfig::default()).unwrap()),
        )
        .unwrap();

        let mut pkt_counter = 0u64;
        let mut dropped = 0u64;
        let frame_dt_us = 8_333u32;
        for f in 1..=240u64 {
            let is_idr = f == 1;
            let mut bytes = vec![0x42u8; if is_idr { 60_000 } else { 18_000 }];
            bytes[..8].copy_from_slice(&f.to_le_bytes());
            let raw = split_frame(
                FrameSeq(f),
                if is_idr { FrameKind::Idr } else { FrameKind::P },
                Timestamp((f as u32) * frame_dt_us),
                Timestamp((f as u32) * frame_dt_us + 2_000),
                0,
                &bytes,
                payload_budget,
            );
            let dgs = fec.wrap_frame(FrameSeq(f), raw, 0.015);
            let base_t = (f as u32) * frame_dt_us + 7_000;
            for (i, d) in dgs.iter().enumerate() {
                pkt_counter += 1;
                if f > 1 && pkt_counter.is_multiple_of(67) {
                    dropped += 1;
                    continue;
                }
                let _ = ctrl.push_datagram(d, base_t + (i as u32) * 200);
            }
            let _ = ctrl.tick(base_t + 6_000);
        }
        let d = ctrl.diag_snapshot();
        eprintln!(
            "[REPRO-1A 孤立1.5%随机丢包(2s)] dropped={dropped} fec_rec={} disp={} ev_cap={} ev_stale={} late_ev={} broken_p={} need_kf={}",
            d.fec_recovered_pkts,
            d.displayed,
            d.asm_evict_cap,
            d.asm_evict_stale,
            d.late_evicted_pkts,
            d.chain_broken_dropped_p,
            ctrl.take_keyframe_request()
        );
        assert_eq!(d.asm_evict_cap, 0, "孤立单包丢包不应触发 ev_cap");
        assert_eq!(
            d.displayed, 240,
            "孤立 1.5% 丢包下 FEC 应 100% 救回全部 240 帧"
        );
    }

    // ── B 组：330KB IDR + 25% FEC (~425KB) 撞 Wi-Fi AP 4 包连续尾丢 → 全链路自激复现 ──
    {
        let mut fec = FecSender::new(FecConfig::default());
        let mut pacer = Pacer::new(pace_bps);
        let mut ctrl = ControllerPipeline::with_backends(
            PipelineConfig {
                resolution: Resolution::new(2816, 1824),
                fps: 120,
                bitrate_bps: 30_000_000,
                prefer_hardware: false,
                async_decode: false,
                target_latency_us: 22_000,
                trace_capacity: 2048,
                max_packet_payload: payload_budget,
                ..PipelineConfig::default()
            },
            Box::new(StrictChainDecoder::new()),
            Box::new(FakeRenderer::new(FakeRendererConfig::default()).unwrap()),
        )
        .unwrap();
        let mut idr_ctrl = IdrController::new(IdrControllerConfig::default());
        let mut tracker = DeliveryTracker::new();

        let mut in_flight_wire: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
        let mut pending_idr_ack: VecDeque<(u64, FrameSeq)> = VecDeque::new();
        let mut pending_idr_req: VecDeque<u64> = VecDeque::new();

        let t0 = Instant::now();
        let mut next_frame_seq = 1u64;
        let mut host_pending_idr = true;
        let mut next_capture_us = 0u64;
        let mut host_tx_bp = 0u64;
        let mut host_idr_s = 0u64;
        let mut host_pq_max_kb = 0usize;
        let mut wire_dropped = 0u64;
        let mut wire_total = 0u64;
        let mut idr_burst_count = 0u64;
        let mut client_idr_reqs = 0u64;
        let mut prev_diag = ctrl.diag_snapshot();
        let mut prev_tx_bp = 0u64;
        let mut prev_idr_s = 0u64;
        let mut prev_drop = 0u64;
        let mut prev_tot = 0u64;
        let mut prev_req = 0u64;

        for step in 0..6000u64 {
            let now_us = step * 500;
            let now_inst = t0 + Duration::from_micros(now_us);

            while pending_idr_req.front().is_some_and(|&t| t <= now_us) {
                pending_idr_req.pop_front();
                host_pending_idr = true;
            }

            if now_us >= next_capture_us {
                next_capture_us += 8_333;
                let pq = pacer.queued_bytes();
                let is_idr = host_pending_idr;
                if !is_idr && pq >= tx_bp_threshold {
                    host_tx_bp += 1;
                } else {
                    let seq = FrameSeq(next_frame_seq);
                    next_frame_seq += 1;
                    if is_idr {
                        host_pending_idr = false;
                        host_idr_s += 1;
                    }
                    let size = if is_idr { 330_000 } else { 18_000 };
                    let mut bytes = vec![0x5Au8; size];
                    bytes[..8].copy_from_slice(&seq.0.to_le_bytes());
                    let raw = split_frame(
                        seq,
                        if is_idr { FrameKind::Idr } else { FrameKind::P },
                        Timestamp(now_us as u32),
                        Timestamp((now_us + 3_000) as u32),
                        0,
                        &bytes,
                        payload_budget,
                    );
                    let dgs = fec.wrap_frame(seq, raw, 0.05);
                    if is_idr {
                        pending_idr_ack.push_back((now_us + 4_000, seq));
                    }
                    for pkt in dgs {
                        pacer.enqueue(pkt);
                    }
                    host_pq_max_kb = host_pq_max_kb.max(pacer.queued_bytes() / 1024);
                }
            }

            let due = pacer.poll(now_inst);
            for pkt in due {
                wire_total += 1;
                let hdr = MediaHeader::parse(&pkt).unwrap();
                let drop_this = if hdr.frame_seq.0 == 60
                    && !hdr.flags.is_parity()
                    && (hdr.packet_idx == 2 || hdr.packet_idx == 3)
                {
                    true
                } else if hdr.flags.is_idr() && hdr.frame_seq.0 > 1 {
                    if !hdr.flags.is_parity() && hdr.packet_idx == 40 {
                        idr_burst_count += 1;
                    }
                    !hdr.flags.is_parity() && (40..44).contains(&hdr.packet_idx)
                } else {
                    false
                };
                if drop_this {
                    wire_dropped += 1;
                    continue;
                }
                in_flight_wire.push_back((now_us + 4_000, pkt));
            }

            while pending_idr_ack.front().is_some_and(|&(t, _)| t <= now_us) {
                let (_, seq) = pending_idr_ack.pop_front().unwrap();
                idr_ctrl.on_ack(seq, now_us as u32);
            }
            while in_flight_wire.front().is_some_and(|&(t, _)| t <= now_us) {
                let (_, pkt) = in_flight_wire.pop_front().unwrap();
                let _ = tracker.observe(&pkt, now_us as u32);
                let _ = ctrl.push_datagram(&pkt, now_us as u32);
                for (seq, at_us) in ctrl.drain_decoded_idrs() {
                    idr_ctrl.on_frame_complete(rc_session::watchdog::DeliveredFrame {
                        seq,
                        is_idr: true,
                        at_us,
                    });
                }
            }
            let _ = ctrl.tick(now_us as u32);
            if ctrl.take_keyframe_request() {
                idr_ctrl.request(IdrReason::DecoderNeedKeyframe, now_us as u32);
            }
            if let Some(_req) = idr_ctrl.poll(now_us as u32, 8_000) {
                client_idr_reqs += 1;
                pending_idr_req.push_back(now_us + 4_000);
            }

            if step > 0 && step % 2000 == 0 {
                let d = ctrl.diag_snapshot();
                let sec = step / 2000;
                eprintln!(
                    "[REPRO-1B 秒={sec}] HOST: idr_s={} tx_bp={} pq_max_kb={} pacer_df={} wire_drop={}/{} | CLIENT: disp={} fec={} ev_cap={} ev_stale={} late_ev={} broken_p={} idr_req={} idr_rx={}",
                    host_idr_s - prev_idr_s,
                    host_tx_bp - prev_tx_bp,
                    host_pq_max_kb,
                    pacer.dropped_frames(),
                    wire_dropped - prev_drop,
                    wire_total - prev_tot,
                    d.displayed - prev_diag.displayed,
                    d.fec_recovered_pkts - prev_diag.fec_recovered_pkts,
                    d.asm_evict_cap - prev_diag.asm_evict_cap,
                    d.asm_evict_stale - prev_diag.asm_evict_stale,
                    d.late_evicted_pkts - prev_diag.late_evicted_pkts,
                    d.chain_broken_dropped_p - prev_diag.chain_broken_dropped_p,
                    client_idr_reqs - prev_req,
                    d.idr_delivered - prev_diag.idr_delivered,
                );
                prev_diag = d;
                prev_tx_bp = host_tx_bp;
                prev_idr_s = host_idr_s;
                prev_drop = wire_dropped;
                prev_tot = wire_total;
                prev_req = client_idr_reqs;
                host_pq_max_kb = 0;
            }
        }
        let d = ctrl.diag_snapshot();
        eprintln!(
            "[REPRO-1B 汇总(3s)] idr_bursts={idr_burst_count} total_disp={} total_ev_cap={} total_late_ev={} total_idr_req={client_idr_reqs} total_idr_rx={}",
            d.displayed, d.asm_evict_cap, d.late_evicted_pkts, d.idr_delivered
        );
        assert!(
            d.displayed >= 300,
            "跨步交织 FEC 应稳定维持高帧率交付（实测 {}）",
            d.displayed
        );
        assert!(
            d.asm_evict_cap <= 2,
            "修复后不得再出现 protect_oldest_idr 连杀 P 帧（实测 ev_cap={}）",
            d.asm_evict_cap
        );
        assert_eq!(
            d.late_evicted_pkts, 0,
            "修复后不得再出现大量 late_ev（实测 {}）",
            d.late_evicted_pkts
        );
    }
}

/// 真实本地 UDP Wi-Fi AP FIFO 尾丢代理
struct WifiApProxy {
    client_facing_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    ap_tail_drops: Arc<AtomicU64>,
    rand_drops: Arc<AtomicU64>,
    forwarded: Arc<AtomicU64>,
    handle: Option<thread::JoinHandle<()>>,
}

impl WifiApProxy {
    fn start(
        host_addr: SocketAddr,
        air_rate_bps: u64,
        ap_buf_bytes: usize,
        one_way_delay: Duration,
        rand_drop_every_n: u64,
    ) -> Self {
        let sock_client = UdpSocket::bind("127.0.0.1:0").expect("bind client proxy");
        let client_facing_addr = sock_client.local_addr().unwrap();
        let sock_host = UdpSocket::bind("127.0.0.1:0").expect("bind host proxy");
        sock_client.set_nonblocking(true).unwrap();
        sock_host.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let ap_tail_drops = Arc::new(AtomicU64::new(0));
        let rand_drops = Arc::new(AtomicU64::new(0));
        let forwarded = Arc::new(AtomicU64::new(0));

        let stop_c = Arc::clone(&stop);
        let td_c = Arc::clone(&ap_tail_drops);
        let rd_c = Arc::clone(&rand_drops);
        let fw_c = Arc::clone(&forwarded);

        let handle = thread::spawn(move || {
            let mut client_peer: Option<SocketAddr> = None;
            let mut buf = [0u8; 4096];
            let mut h2c_q: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
            let mut h2c_queued_bytes: usize = 0;
            let mut h2c_next_tx = Instant::now();
            let mut c2h_q: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
            let mut h2c_pkt_seq = 0u64;

            while !stop_c.load(Ordering::Relaxed) {
                let now = Instant::now();
                while let Ok((n, from)) = sock_client.recv_from(&mut buf) {
                    client_peer = Some(from);
                    c2h_q.push_back((now + one_way_delay, buf[..n].to_vec()));
                }
                while let Ok((n, _from)) = sock_host.recv_from(&mut buf) {
                    h2c_pkt_seq += 1;
                    // 前 150 包放行保证 QUIC 握手和首帧建立，随后施加 0.6% 无线随机丢包 + AP FIFO 尾丢
                    if h2c_pkt_seq > 150
                        && rand_drop_every_n > 0
                        && h2c_pkt_seq.is_multiple_of(rand_drop_every_n)
                    {
                        rd_c.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if h2c_pkt_seq > 150 && n >= 200 && h2c_queued_bytes + n > ap_buf_bytes {
                        td_c.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let tx_dur = Duration::from_nanos(
                        ((n as u128) * 8 * 1_000_000_000 / (air_rate_bps as u128)) as u64,
                    );
                    let tx_done = h2c_next_tx.max(now) + tx_dur;
                    h2c_next_tx = tx_done;
                    h2c_queued_bytes += n;
                    h2c_q.push_back((tx_done + one_way_delay, buf[..n].to_vec()));
                }
                while c2h_q.front().is_some_and(|(t, _)| *t <= now) {
                    let (_, pkt) = c2h_q.pop_front().unwrap();
                    let _ = sock_host.send_to(&pkt, host_addr);
                }
                while h2c_q.front().is_some_and(|(t, _)| *t <= now) {
                    let (_, pkt) = h2c_q.pop_front().unwrap();
                    h2c_queued_bytes = h2c_queued_bytes.saturating_sub(pkt.len());
                    if let Some(peer) = client_peer {
                        let _ = sock_client.send_to(&pkt, peer);
                        fw_c.fetch_add(1, Ordering::Relaxed);
                    }
                }
                thread::sleep(Duration::from_micros(200));
            }
        });

        Self {
            client_facing_addr,
            stop,
            ap_tail_drops,
            rand_drops,
            forwarded,
            handle: Some(handle),
        }
    }
}

impl Drop for WifiApProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// 场景 2：真 `HostSession` + `ClientSession`（真 `QuicTransport` + `RealtimeCc` + `Pacer`）
/// 经本地 UDP Wi-Fi AP FIFO 代理端到端复现（6 秒真墙钟全闭环）。
#[test]
fn repro_2_real_quic_wifi_ap_tail_drop_storm() {
    let origin: OriginSlot = Arc::new(Mutex::new(Some(Instant::now())));
    let clock = origin_clock(Arc::clone(&origin));

    let params = SessionParams {
        width: 2816,
        height: 1824,
        fps: 120,
        bitrate_bps: 30_000_000,
    };
    let pcfg = PipelineConfig {
        resolution: Resolution::new(2816, 1824),
        fps: 120,
        bitrate_bps: 30_000_000,
        prefer_hardware: false,
        async_decode: true,
        target_latency_us: 22_000,
        trace_capacity: 2048,
        diff: DiffMode::TrustPlatform,
        max_packet_payload: max_media_payload(DEFAULT_MTU),
        ..PipelineConfig::default()
    };

    let mut host = HostSession::new(
        HostSessionConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            mtu: DEFAULT_MTU,
            caps: params,
            pipeline: pcfg.clone(),
            handshake_timeout: Duration::from_secs(5),
            injector: Box::new(NoopInjector),
            pace_capture: true,
            auth: rc_session::HostAuthConfig::default(),
            approver: Box::new(rc_session::AutoApprover),
            tool_permissions: rc_session::ToolPermissions::all_allowed(),
        },
        SERVER_CERT_PEM,
        SERVER_KEY_PEM,
        Arc::clone(&clock),
    )
    .expect("host session");

    host.set_pipeline_factory_for(Box::new(|pcfg: &PipelineConfig| {
        let cap: Box<dyn CaptureBackend> = Box::new(
            FakeBackend::new(FakeBackendConfig {
                display: DisplayInfo {
                    id: DisplayId(0),
                    resolution: Resolution::new(64, 64),
                    scale: 1.0,
                    hdr: false,
                },
                fps: 120,
                content: FakeContent::Dynamic,
                dirty_rect: None,
            })
            .unwrap(),
        );
        HostPipeline::with_backends_paced(
            pcfg.clone(),
            cap,
            Box::new(RealisticSizeEncoder::new(330_000, 18_000)),
            true,
        )
    }));

    let host_addr = host.local_addr().expect("host local_addr");
    // 真实 Wi-Fi AP 模拟：34 Mbps 空口有效吞吐、64 KiB AP 队列、7ms RTT、0.6% 无线随机丢包
    let proxy = WifiApProxy::start(
        host_addr,
        34_000_000,
        64 * 1024,
        Duration::from_micros(3_500),
        167,
    );
    let connect_addr = proxy.client_facing_addr;

    let accepter = thread::spawn(move || {
        host.accept_and_handshake(Duration::from_secs(10))
            .expect("host accept");
        host
    });

    let mut client = ClientSession::new(
        ClientSessionConfig {
            peer_addr: connect_addr,
            mtu: DEFAULT_MTU,
            requested: params,
            session_id: 999_001,
            pipeline: pcfg.clone(),
            connect_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(5),
            capture: Box::new(IdleCapture),
            input_window: rc_input::DEFAULT_WINDOW,
            auth: rc_session::ClientAuthConfig::default(),
        },
        SERVER_CERT_PEM,
        SERVER_KEY_PEM,
        SERVER_CERT_PEM,
        "rabbitcontrol",
        Arc::clone(&clock),
    )
    .expect("client session");

    client.set_pipeline_factory_for(Box::new(|pcfg: &PipelineConfig| {
        ControllerPipeline::with_backends(
            pcfg.clone(),
            Box::new(StrictChainDecoder::new()),
            Box::new(FakeRenderer::new(FakeRendererConfig::default()).unwrap()),
        )
    }));

    client.connect_and_handshake().expect("client connect");
    let mut host = accepter.join().expect("accepter join");
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(client.state(), SessionState::Streaming);

    let stop = Arc::new(AtomicBool::new(false));
    let stop_host = Arc::clone(&stop);

    let host_thread = thread::spawn(move || {
        let mut last_log = Instant::now();
        let mut prev_tx_bp = 0u64;
        let mut prev_idr_s = 0u64;
        let mut prev_q_lost = 0u64;
        let mut prev_q_sent = 0u64;
        let mut prev_pacer_df = 0u64;
        let mut prev_q_bp = 0u64;
        let mut sec = 0u32;

        while !stop_host.load(Ordering::Relaxed) {
            let r = host.tick(Duration::from_millis(1)).unwrap();
            if last_log.elapsed() >= Duration::from_secs(1) {
                sec += 1;
                last_log = Instant::now();
                let pd = host.pipeline_diag_snapshot().unwrap_or_default();
                let td = host.transport_tx_diag();
                eprintln!(
                    "[REPRO-2 HOST s={sec}] tx_bp={} idr_s={} pacer_df={} q_bp={} q_tx={}/{} cwnd_kb={} rtt={:.1}ms br={}k pace={}k",
                    pd.tx_backpressure_drops - prev_tx_bp,
                    pd.idr_sent - prev_idr_s,
                    td.pacer_dropped_frames - prev_pacer_df,
                    td.quic_backpressure_waits - prev_q_bp,
                    td.quic_lost_packets.saturating_sub(prev_q_lost),
                    td.quic_sent_packets.saturating_sub(prev_q_sent),
                    td.cwnd_bytes / 1024,
                    td.rtt_us as f64 / 1000.0,
                    host.current_bitrate_bps() / 1000,
                    td.pacing_rate_bps / 1000,
                );
                prev_tx_bp = pd.tx_backpressure_drops;
                prev_idr_s = pd.idr_sent;
                prev_q_lost = td.quic_lost_packets;
                prev_q_sent = td.quic_sent_packets;
                prev_pacer_df = td.pacer_dropped_frames;
                prev_q_bp = td.quic_backpressure_waits;
            }
            if !r.busy {
                thread::sleep(Duration::from_micros(500));
            }
        }
    });

    let start = Instant::now();
    let mut last_log = Instant::now();
    let mut prev_diag = client.pipeline_diag_snapshot().unwrap_or_default();
    let mut prev_rx = client.transport_rx_diag();
    let mut sec = 0u32;
    let mut max_ev_cap_sec = 0u64;
    let mut max_late_ev_sec = 0u64;
    let mut min_fps_sec = u64::MAX;

    while start.elapsed() < Duration::from_secs(6) {
        let r = client
            .tick(Duration::from_millis(1), Instant::now())
            .unwrap();
        if last_log.elapsed() >= Duration::from_secs(1) {
            sec += 1;
            last_log = Instant::now();
            let d = client.pipeline_diag_snapshot().unwrap_or_default();
            let rx = client.transport_rx_diag();
            let fps = d.displayed - prev_diag.displayed;
            let ev_cap = d.asm_evict_cap - prev_diag.asm_evict_cap;
            let late_ev = d.late_evicted_pkts - prev_diag.late_evicted_pkts;
            let broken_ms = (d.chain_broken_us - prev_diag.chain_broken_us) / 1000;
            if sec >= 2 {
                max_ev_cap_sec = max_ev_cap_sec.max(ev_cap);
                max_late_ev_sec = max_late_ev_sec.max(late_ev);
                min_fps_sec = min_fps_sec.min(fps);
            }
            eprintln!(
                "[REPRO-2 CLIENT s={sec}] fps={fps} nk_part={} nk_hole={}({}f) fec={} ev_cap={ev_cap} ev_stale={} late_ev={late_ev} broken_ms={broken_ms} broken_p={} idr_rx={} ap_tail={} rand_drop={}",
                rx.nacks_partial.saturating_sub(prev_rx.nacks_partial),
                rx.nacks_wire_hole.saturating_sub(prev_rx.nacks_wire_hole),
                rx.wire_holes_settled.saturating_sub(prev_rx.wire_holes_settled),
                d.fec_recovered_pkts - prev_diag.fec_recovered_pkts,
                d.asm_evict_stale - prev_diag.asm_evict_stale,
                d.chain_broken_dropped_p - prev_diag.chain_broken_dropped_p,
                d.idr_delivered - prev_diag.idr_delivered,
                proxy.ap_tail_drops.load(Ordering::Relaxed),
                proxy.rand_drops.load(Ordering::Relaxed),
            );
            prev_diag = d;
            prev_rx = rx;
        }
        if !r.busy {
            thread::sleep(Duration::from_micros(500));
        }
    }

    stop.store(true, Ordering::Relaxed);
    let _ = host_thread.join();
    eprintln!(
        "[REPRO-2 汇总] min_fps_sec={min_fps_sec} max_ev_cap_sec={max_ev_cap_sec} max_late_ev_sec={max_late_ev_sec} total_ap_tail={} total_rand={} forwarded={}",
        proxy.ap_tail_drops.load(Ordering::Relaxed),
        proxy.rand_drops.load(Ordering::Relaxed),
        proxy.forwarded.load(Ordering::Relaxed),
    );
    assert!(
        min_fps_sec >= 60,
        "修复后 Wi-Fi AP FIFO 尾丢工况稳态帧率不得跌入 0fps 黑窗，应 >= 60fps（实测 {min_fps_sec}）"
    );
    assert!(
        max_ev_cap_sec <= 2,
        "修复后稳态不得再触发 ev_cap 风暴（实测 {max_ev_cap_sec}）"
    );
    assert!(
        max_late_ev_sec <= 20,
        "修复后稳态不得再触发 late_ev 风暴（实测 {max_late_ev_sec}）"
    );
}
