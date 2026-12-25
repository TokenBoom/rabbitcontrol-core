//! 被控端桌面主屏幕媒体发送、延迟 IDR 放行与 `IdrAck` 闭环子模块。
//!
//! 从 `host_session/mod.rs` 独立拆出以严守单文件体量红线，并统一非透传与预编码透传
//! 双分支的逐帧完整入队守卫（禁止对自毁/未完整入队 IDR 下发幽灵 `IdrAck` 或提前推进 `last_sent_frame_seq`）。

use crate::proto::ControlMessage;
use rc_types::{FrameSeq, Result};

use super::{stamp_and_track_datagrams, HostSession, HostTickReport};

impl HostSession {
    /// 执行单拍桌面主屏幕媒体管线驱动、逐帧完整入队守卫发包、`IdrAck` 下发与透传断链联动。
    pub(super) fn tick_desktop_media(
        &mut self,
        is_passthrough: bool,
        pacing_bps: u64,
        effective_fec_loss: f32,
        effective_payload: &mut Option<usize>,
        report: &mut HostTickReport,
    ) -> Result<()> {
        let queued_idr_bytes = self.transport.as_ref().map_or(0, |t| {
            t.tx_queued_idr_bytes_for_stream(rc_proto::DESKTOP_STREAM_ID)
        });
        if self.deferred_idr_request && queued_idr_bytes == 0 {
            self.deferred_idr_request = false;
            let deferred_reason = self
                .deferred_idr_reason
                .take()
                .unwrap_or(crate::proto::IdrReason::DecoderNeedKeyframe);
            if let Some(p) = self.pipeline.as_mut() {
                let was_pending = p.is_idr_pending();
                if deferred_reason == crate::proto::IdrReason::WatchdogStall {
                    p.request_idr_watchdog();
                } else {
                    p.request_idr();
                }
                self.idr_requests_forwarded_total =
                    self.idr_requests_forwarded_total.saturating_add(1);
                let ridx = (deferred_reason as usize).min(2);
                self.idr_requests_forwarded_by_reason[ridx] =
                    self.idr_requests_forwarded_by_reason[ridx].saturating_add(1);
                if !was_pending || p.is_pre_encoded_passthrough() {
                    self.idr_requests_armed_total = self.idr_requests_armed_total.saturating_add(1);
                }
            }
        }
        let (tx_congested, tx_idr_backpressure) =
            self.classify_desktop_tx_backpressure(is_passthrough, pacing_bps, queued_idr_bytes);
        let desktop_payload =
            *effective_payload.get_or_insert_with(|| self.effective_max_packet_payload());
        let (produced, desktop_uses_shared_seq) = match self.pipeline.as_mut() {
            Some(p) => {
                p.set_max_packet_payload(desktop_payload);
                p.set_fec_loss_rate(effective_fec_loss);
                p.set_tx_queue_backpressure(tx_congested, tx_idr_backpressure);
                (p.tick((self.clock)())?, p.uses_shared_frame_seq())
            }
            None => (None, true),
        };
        if let Some(mut datagrams) = produced {
            report.busy = true;
            let seq_offset = if desktop_uses_shared_seq {
                0
            } else {
                self.frame_seq_offset
            };
            let mut batch_max_seq = None;
            stamp_and_track_datagrams(&mut datagrams, seq_offset, &mut batch_max_seq);
            let idr_seqs = crate::watchdog::idr_frame_seqs(&datagrams);
            let mut passthrough_p_dropped = false;
            let mut latest_tx_dropped: Option<u64> = None;
            let expected = datagrams.len();
            let mut all_chunks_accepted = true;
            let mut total_sent = 0usize;
            let mut idr_sent_seqs: Vec<FrameSeq> = Vec::with_capacity(idr_seqs.len());

            if !datagrams.is_empty() {
                let mut iter = datagrams.into_iter().peekable();
                while let Some(first) = iter.next() {
                    let cur_seq = rc_proto::MediaHeader::parse(&first)
                        .ok()
                        .map(|h| h.frame_seq);
                    let mut chunk = vec![first];
                    while let Some(next) = iter.peek() {
                        let next_seq = rc_proto::MediaHeader::parse(next).ok().map(|h| h.frame_seq);
                        if next_seq == cur_seq {
                            chunk.push(iter.next().expect("peeked"));
                        } else {
                            break;
                        }
                    }
                    let is_chunk_idr = cur_seq.is_some_and(|s| idr_seqs.contains(&s));
                    let chunk_len = chunk.len();
                    let abandoned_idr_before = if is_chunk_idr {
                        self.transport
                            .as_ref()
                            .map_or(0, |t| t.tx_abandoned_idr_frames())
                    } else {
                        0
                    };
                    let dropped_before = if is_passthrough && !is_chunk_idr {
                        latest_tx_dropped.unwrap_or_else(|| {
                            self.transport
                                .as_ref()
                                .map_or(0, |t| t.tx_dropped_datagrams())
                        })
                    } else {
                        0
                    };

                    let sent = self.send_datagrams_owned_best_effort(chunk);
                    let abandoned_idr_after = if is_chunk_idr {
                        self.transport
                            .as_ref()
                            .map_or(0, |t| t.tx_abandoned_idr_frames())
                    } else {
                        0
                    };
                    let chunk_abandoned_idr =
                        is_chunk_idr && abandoned_idr_after > abandoned_idr_before;
                    let chunk_accepted = sent == chunk_len && !chunk_abandoned_idr;

                    if chunk_abandoned_idr {
                        all_chunks_accepted = false;
                        latest_tx_dropped = None;
                        if is_passthrough {
                            passthrough_p_dropped = true;
                            break;
                        }
                    } else if chunk_accepted {
                        total_sent += sent;
                        if let Some(s) = cur_seq {
                            self.record_accepted_desktop_seq(s.0);
                            self.last_sent_frame_seq =
                                Some(self.last_sent_frame_seq.map_or(s.0, |prev| prev.max(s.0)));
                            if is_chunk_idr {
                                idr_sent_seqs.push(s);
                            }
                        }
                        if is_chunk_idr {
                            latest_tx_dropped = None;
                        } else if is_passthrough {
                            let dropped_after = self
                                .transport
                                .as_ref()
                                .map_or(0, |t| t.tx_dropped_datagrams());
                            latest_tx_dropped = Some(dropped_after);
                            if dropped_after > dropped_before {
                                passthrough_p_dropped = true;
                                break;
                            }
                        }
                    } else {
                        all_chunks_accepted = false;
                        if sent > 0 {
                            total_sent += sent;
                            if !is_chunk_idr {
                                if let Some(s) = cur_seq {
                                    self.record_accepted_desktop_seq(s.0);
                                }
                            }
                        }
                        if is_chunk_idr {
                            latest_tx_dropped = None;
                        } else if is_passthrough {
                            let dropped_after = self
                                .transport
                                .as_ref()
                                .map_or(0, |t| t.tx_dropped_datagrams());
                            latest_tx_dropped = Some(dropped_after);
                            if dropped_after > dropped_before {
                                passthrough_p_dropped = true;
                                break;
                            }
                        }
                    }
                }
            }
            report.datagrams_sent = total_sent;

            if expected > 0
                && report.datagrams_sent == expected
                && !passthrough_p_dropped
                && all_chunks_accepted
            {
                self.desktop_batch_seq = batch_max_seq;
            }
            if report.datagrams_sent > 0 {
                self.desktop_tx_drain_pending = true;
                self.last_frame_sent_at = Some(self.now_us_u64());
                self.last_frame_sent_tx_dropped = latest_tx_dropped.unwrap_or_else(|| {
                    self.transport
                        .as_ref()
                        .map_or(0, |t| t.tx_dropped_datagrams())
                });
            }
            if report.datagrams_sent > 0 {
                if !idr_sent_seqs.is_empty() {
                    self.last_idr_sent_at = Some((self.clock)());
                    self.deferred_idr_request = false;
                    self.deferred_idr_reason = None;
                }
                for seq in &idr_sent_seqs {
                    let mut buf = Vec::new();
                    ControlMessage::IdrAck { frame_seq: seq.0 }.encode(&mut buf);
                    match self.transport.as_mut() {
                        Some(t) => match t.send_reliable(&buf) {
                            Ok(()) => self.pending_idr_ack = None,
                            Err(e) if e.is_would_block() => {
                                self.pending_idr_ack = idr_sent_seqs.last().map(|s| s.0);
                                break;
                            }
                            Err(_) => break,
                        },
                        None => break,
                    }
                }
            }
            if passthrough_p_dropped {
                let idr_draining = self.transport.as_ref().is_some_and(|t| {
                    t.tx_queued_idr_bytes_for_stream(rc_proto::DESKTOP_STREAM_ID) > 0
                });
                if let Some(p) = self.pipeline.as_mut() {
                    p.on_passthrough_downstream_drop(!idr_draining);
                }
                if idr_draining {
                    self.deferred_idr_request = true;
                    if self.deferred_idr_reason != Some(crate::proto::IdrReason::ReconnectRecovery)
                    {
                        self.deferred_idr_reason =
                            Some(crate::proto::IdrReason::DecoderNeedKeyframe);
                    }
                }
            }
            if report.datagrams_sent == 0 && queued_idr_bytes == 0 && !tx_congested {
                self.desktop_tx_drain_pending = false;
            }
        } else if queued_idr_bytes == 0 && !tx_congested {
            self.desktop_tx_drain_pending = false;
        }
        Ok(())
    }
}
