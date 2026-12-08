use std::sync::atomic::{AtomicU64, Ordering};

use super::*;
use crate::testkit::FakeClipboard;

/// 包装 [`FakeClipboard`] 并计数 `change_count()` 调用次数的确定性测试桩。
struct CountingClipboard {
    inner: FakeClipboard,
    change_count_calls: Arc<AtomicU64>,
}

impl CountingClipboard {
    fn new() -> (Self, Arc<AtomicU64>) {
        let calls = Arc::new(AtomicU64::new(0));
        (
            Self {
                inner: FakeClipboard::new(),
                change_count_calls: Arc::clone(&calls),
            },
            calls,
        )
    }

    fn simulate_local_copy(&mut self, text: Option<&str>) {
        self.inner.simulate_local_copy(text);
    }
}

impl ClipboardBackend for CountingClipboard {
    fn change_count(&mut self) -> Result<u64> {
        self.change_count_calls.fetch_add(1, Ordering::AcqRel);
        self.inner.change_count()
    }

    fn read_text(&mut self) -> Result<Option<String>> {
        self.inner.read_text()
    }

    fn write_text(&mut self, text: &str) -> Result<()> {
        self.inner.write_text(text)
    }
}

/// B4/CB4 确定性证明：基线拍之后首次变更**当拍**即产 `SendToPeer`（零节流延迟）。
#[test]
fn first_change_sends_immediately() {
    let mut ch = ClipboardChannel::new(ClipboardConfig::default());
    let mut cb = FakeClipboard::new();

    // 首拍建立基线
    assert_eq!(
        ch.pump_local(&mut cb, 0).expect("baseline"),
        ClipboardAction::Idle
    );

    // 本地复制后当拍即发
    cb.simulate_local_copy(Some("hello"));
    assert_eq!(
        ch.pump_local(&mut cb, 1_000).expect("first change"),
        ClipboardAction::SendToPeer("hello".to_string())
    );
    assert_eq!(ch.stats().sent, 1);
    assert_eq!(ch.stats().coalesced, 0);
}

/// CB6：首拍只记基线返回 Idle；无变更连推多拍全 Idle、stats 全零。
#[test]
fn initial_baseline_does_not_send() {
    let mut ch = ClipboardChannel::new(ClipboardConfig::default());
    let mut cb = FakeClipboard::new();
    // 连接前剪贴板已有敏感内容
    cb.simulate_local_copy(Some("pre-existing-password"));

    assert_eq!(
        ch.pump_local(&mut cb, 0).expect("baseline"),
        ClipboardAction::Idle
    );
    for t in [10_000, 100_000, 500_000, 1_000_000] {
        assert_eq!(
            ch.pump_local(&mut cb, t).expect("idle"),
            ClipboardAction::Idle
        );
    }
    assert_eq!(ch.stats(), ClipboardStats::default());
}

/// 100ms 窗口内 3 次变更 → 到期冲刷恰 1 条、内容 = 第 3 次；coalesced = 2。
#[test]
fn changes_within_window_coalesce_to_latest() {
    let mut ch = ClipboardChannel::new(ClipboardConfig::default());
    let mut cb = FakeClipboard::new();

    // 基线 + 启动窗口的首发
    assert_eq!(ch.pump_local(&mut cb, 0).unwrap(), ClipboardAction::Idle);
    cb.simulate_local_copy(Some("init"));
    assert_eq!(
        ch.pump_local(&mut cb, 10_000).unwrap(),
        ClipboardAction::SendToPeer("init".to_string())
    );

    // 100ms 窗口内（10_000..110_000）连续 3 次变更
    cb.simulate_local_copy(Some("first"));
    assert_eq!(
        ch.pump_local(&mut cb, 20_000).unwrap(),
        ClipboardAction::Idle
    );

    cb.simulate_local_copy(Some("second"));
    assert_eq!(
        ch.pump_local(&mut cb, 50_000).unwrap(),
        ClipboardAction::Idle
    );

    cb.simulate_local_copy(Some("third"));
    assert_eq!(
        ch.pump_local(&mut cb, 80_000).unwrap(),
        ClipboardAction::Idle
    );

    // 窗口到期（110_000）：冲刷恰 1 条且为第 3 次
    assert_eq!(
        ch.pump_local(&mut cb, 110_000).unwrap(),
        ClipboardAction::SendToPeer("third".to_string())
    );
    // 后续无再发
    assert_eq!(
        ch.pump_local(&mut cb, 250_000).unwrap(),
        ClipboardAction::Idle
    );

    assert_eq!(ch.stats().sent, 2);
    assert_eq!(ch.stats().coalesced, 2);
}

/// 窗口内冲刷不发生（对端零消息）；窗口过后的第一拍恰冲刷一条。
#[test]
fn pending_flushes_only_after_window() {
    let mut ch = ClipboardChannel::new(ClipboardConfig::default());
    let mut cb = FakeClipboard::new();

    assert_eq!(ch.pump_local(&mut cb, 0).unwrap(), ClipboardAction::Idle);
    cb.simulate_local_copy(Some("a"));
    assert_eq!(
        ch.pump_local(&mut cb, 1_000).unwrap(),
        ClipboardAction::SendToPeer("a".to_string())
    );

    cb.simulate_local_copy(Some("b"));
    // 窗口内多次泵均不冲刷
    for t in [2_000, 50_000, 100_999] {
        assert_eq!(ch.pump_local(&mut cb, t).unwrap(), ClipboardAction::Idle);
    }
    assert_eq!(ch.stats().sent, 1);

    // 窗口过后第一拍（1_000 + 100_000 = 101_000）恰冲刷一条
    assert_eq!(
        ch.pump_local(&mut cb, 101_000).unwrap(),
        ClipboardAction::SendToPeer("b".to_string())
    );
    assert_eq!(ch.stats().sent, 2);
    assert_eq!(
        ch.pump_local(&mut cb, 200_000).unwrap(),
        ClipboardAction::Idle
    );
}

/// CB5：`on_peer_text` 写入后 `pump_local` 观测到变更计数递增 → Idle、`echo_suppressed +1`、零外发。
#[test]
fn own_write_echo_is_suppressed() {
    let mut ch = ClipboardChannel::new(ClipboardConfig::default());
    let mut cb = FakeClipboard::new();

    assert_eq!(ch.pump_local(&mut cb, 0).unwrap(), ClipboardAction::Idle);

    assert_eq!(
        ch.on_peer_text(&mut cb, "from-peer").unwrap(),
        ClipboardAction::WrittenLocal("from-peer".to_string())
    );
    assert_eq!(cb.writes(), &["from-peer"]);

    // write_text 递增了 change_count，下一拍必须判为回声抑制
    assert_eq!(
        ch.pump_local(&mut cb, 10_000).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(ch.stats().sent, 0);
    assert_eq!(ch.stats().received, 1);
    assert_eq!(ch.stats().echo_suppressed, 1);
}

/// 用户再复制与 `last_written` 相同文本 → 抑制（对端已有同值，信息无损）。
#[test]
fn identical_local_copy_is_suppressed() {
    let mut ch = ClipboardChannel::new(ClipboardConfig::default());
    let mut cb = FakeClipboard::new();

    assert_eq!(ch.pump_local(&mut cb, 0).unwrap(), ClipboardAction::Idle);
    assert_eq!(
        ch.on_peer_text(&mut cb, "same").unwrap(),
        ClipboardAction::WrittenLocal("same".to_string())
    );
    // 吸收 write_text 的首次回声
    assert_eq!(
        ch.pump_local(&mut cb, 10_000).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(ch.stats().echo_suppressed, 1);

    // 用户再次本地复制同一文本
    cb.simulate_local_copy(Some("same"));
    assert_eq!(
        ch.pump_local(&mut cb, 500_000).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(ch.stats().sent, 0);
    assert_eq!(ch.stats().echo_suppressed, 2);
}

/// 挂起 `"old"` 期间收到对端 `"new"` → `superseded_local +1`，此后任何拍都不再发出 `"old"`。
#[test]
fn incoming_notify_discards_pending() {
    let mut ch = ClipboardChannel::new(ClipboardConfig::default());
    let mut cb = FakeClipboard::new();

    assert_eq!(ch.pump_local(&mut cb, 0).unwrap(), ClipboardAction::Idle);
    cb.simulate_local_copy(Some("start"));
    assert_eq!(
        ch.pump_local(&mut cb, 1_000).unwrap(),
        ClipboardAction::SendToPeer("start".to_string())
    );

    // 窗口内本地变更进入 pending
    cb.simulate_local_copy(Some("old"));
    assert_eq!(
        ch.pump_local(&mut cb, 20_000).unwrap(),
        ClipboardAction::Idle
    );

    // 对端通知到达：写入 "new" 并作废 pending("old")
    assert_eq!(
        ch.on_peer_text(&mut cb, "new").unwrap(),
        ClipboardAction::WrittenLocal("new".to_string())
    );
    assert_eq!(ch.stats().superseded_local, 1);

    // 窗口过后多拍均不再发出 "old"
    for t in [120_000, 300_000, 1_000_000] {
        assert_eq!(ch.pump_local(&mut cb, t).unwrap(), ClipboardAction::Idle);
    }
    assert_eq!(ch.stats().sent, 1);
    assert_eq!(ch.stats().echo_suppressed, 1);
}

/// CB3：70KB → 无 Send、`oversize_dropped +1`、绝不截断。
#[test]
fn oversize_text_dropped_not_truncated() {
    let mut ch = ClipboardChannel::new(ClipboardConfig::default());
    let mut cb = FakeClipboard::new();

    assert_eq!(ch.pump_local(&mut cb, 0).unwrap(), ClipboardAction::Idle);

    // 70KB 多字节中文字符串（约 70_000 字节 > 65535）
    let huge = "中".repeat(24_000); // 72_000 bytes
    assert!(huge.len() > MAX_CLIPBOARD_TEXT_BYTES);
    cb.simulate_local_copy(Some(&huge));

    assert_eq!(
        ch.pump_local(&mut cb, 10_000).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(
        ch.pump_local(&mut cb, 500_000).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(ch.stats().sent, 0);
    assert_eq!(ch.stats().oversize_dropped, 1);
}

/// `read_text = None`（复制图片等非文本）→ 不发、`non_text_dropped +1`。
#[test]
fn non_text_change_not_synced() {
    let mut ch = ClipboardChannel::new(ClipboardConfig::default());
    let mut cb = FakeClipboard::new();

    assert_eq!(ch.pump_local(&mut cb, 0).unwrap(), ClipboardAction::Idle);

    cb.simulate_local_copy(None);
    assert_eq!(
        ch.pump_local(&mut cb, 10_000).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(ch.stats().sent, 0);
    assert_eq!(ch.stats().non_text_dropped, 1);
}

/// `Some("")` → 发送空文本（线 len=0），对端 `write_text("")` 被调用。
#[test]
fn empty_text_syncs_clear() {
    let mut sender = ClipboardChannel::new(ClipboardConfig::default());
    let mut receiver = ClipboardChannel::new(ClipboardConfig::default());
    let mut cb_a = FakeClipboard::new();
    let mut cb_b = FakeClipboard::new();

    assert_eq!(
        sender.pump_local(&mut cb_a, 0).unwrap(),
        ClipboardAction::Idle
    );
    cb_a.simulate_local_copy(Some(""));

    let action = sender.pump_local(&mut cb_a, 10_000).unwrap();
    assert_eq!(action, ClipboardAction::SendToPeer(String::new()));

    let rx_action = receiver.on_peer_text(&mut cb_b, "").unwrap();
    assert_eq!(rx_action, ClipboardAction::WrittenLocal(String::new()));
    assert_eq!(cb_b.writes(), &[String::new()]);
}

/// 对端连发两条相同文本 → 第二条不写本机（`writes` 长度不变）。
#[test]
fn inbound_identical_text_skips_write() {
    let mut ch = ClipboardChannel::new(ClipboardConfig::default());
    let mut cb = FakeClipboard::new();

    assert_eq!(
        ch.on_peer_text(&mut cb, "dup").unwrap(),
        ClipboardAction::WrittenLocal("dup".to_string())
    );
    assert_eq!(cb.writes().len(), 1);
    assert_eq!(ch.stats().received, 1);

    assert_eq!(
        ch.on_peer_text(&mut cb, "dup").unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(cb.writes().len(), 1);
    assert_eq!(ch.stats().received, 1);
}

/// H6 回归：时钟纪元归零后调用 `reset_epoch()` 清除旧纪元 `last_sent_us` /
/// `last_count` / `last_written` / `pending` 且保留统计；新纪元从 0 起算不卡死节流。
#[test]
fn reset_epoch_allows_sync_after_clock_reset_and_preserves_stats() {
    let mut ch = ClipboardChannel::new(ClipboardConfig::default());
    let mut cb = FakeClipboard::new();

    // 旧纪元高位时刻发送一条文本，再塞一条窗口内挂起文本
    assert_eq!(
        ch.pump_local(&mut cb, 4_000_000_000).unwrap(),
        ClipboardAction::Idle
    );
    cb.simulate_local_copy(Some("old-epoch"));
    assert_eq!(
        ch.pump_local(&mut cb, 4_000_010_000).unwrap(),
        ClipboardAction::SendToPeer("old-epoch".to_string())
    );
    cb.simulate_local_copy(Some("pending-old"));
    assert_eq!(
        ch.pump_local(&mut cb, 4_000_020_000).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(ch.stats().sent, 1);

    // 重置纪元态并把会话钟归零到 0
    ch.reset_epoch();
    assert_eq!(ch.stats().sent, 1, "reset_epoch 保留累计统计");

    // 新纪元首拍记录基线（不把旧挂起/既有内容外发）
    assert_eq!(ch.pump_local(&mut cb, 0).unwrap(), ClipboardAction::Idle);

    // 新纪元本地变更在 t=1_000 立即 leading-edge 外发（不会被旧 last_sent_us 卡死）
    cb.simulate_local_copy(Some("new-epoch"));
    assert_eq!(
        ch.pump_local(&mut cb, 1_000).unwrap(),
        ClipboardAction::SendToPeer("new-epoch".to_string())
    );
    assert_eq!(ch.stats().sent, 2);
}

/// Issue #42 回归：`min_poll_interval_us = 50_000` 下 60fps 模拟 1 秒（60 拍）
/// 调用 `change_count()` 次数严格 `<= 21`，且本地复制仍在首个到期拍正常外发。
#[test]
fn min_poll_interval_60fps_limits_change_count_calls() {
    let mut ch = ClipboardChannel::new(ClipboardConfig::default());
    assert_eq!(ch.min_poll_interval_us(), 0);
    ch.set_min_poll_interval_us(50_000);
    assert_eq!(ch.min_poll_interval_us(), 50_000);

    let (mut cb, calls) = CountingClipboard::new();

    // 模拟 60fps 推进 1 秒（60 拍，步长 16_667us）
    let mut sent = Vec::new();
    for frame in 0u64..60 {
        let now_us = frame * 16_667;
        if frame == 10 {
            cb.simulate_local_copy(Some("copied-at-frame-10"));
        }
        if let ClipboardAction::SendToPeer(text) = ch.pump_local(&mut cb, now_us).unwrap() {
            sent.push((frame, text));
        }
    }

    let total_calls = calls.load(Ordering::Acquire);
    assert!(
        total_calls <= 21,
        "50ms 最小轮询间隔下 60fps 1 秒调用 change_count() 应 <= 21 次，实测 {total_calls}"
    );
    assert!(
        total_calls >= 15,
        "轮询频率应维持 ~20Hz，实测 {total_calls}"
    );
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1, "copied-at-frame-10");
    assert!(
        sent[0].0 <= 13,
        "本地复制应在 <= 50ms（约 3 拍）内检出并外发，实际在 frame {}",
        sent[0].0
    );
}

/// Issue #42 回归：在因 `min_poll_interval_us` 跳过 `change_count()` 的拍中，
/// 已到期的 `pending` 挂起槽仍须当拍立即冲刷，绝不额外延迟。
#[test]
fn pending_flushes_immediately_even_when_poll_is_throttled() {
    let mut ch = ClipboardChannel::new(ClipboardConfig::default());
    ch.set_min_poll_interval_us(50_000);
    let (mut cb, calls) = CountingClipboard::new();

    // t=0 首拍建立基线
    assert_eq!(ch.pump_local(&mut cb, 0).unwrap(), ClipboardAction::Idle);
    assert_eq!(calls.load(Ordering::Acquire), 1);

    // t=50_000 首个本地变更 leading-edge 立即发送（last_sent_us = 50_000, last_poll_us = 50_000）
    cb.simulate_local_copy(Some("first"));
    assert_eq!(
        ch.pump_local(&mut cb, 50_000).unwrap(),
        ClipboardAction::SendToPeer("first".to_string())
    );
    assert_eq!(calls.load(Ordering::Acquire), 2);

    // t=120_000 到达下一次允许轮询窗口（120_000 - 50_000 = 70_000 >= 50_000），
    // 但距上次发送 70_000 < 100_000，进入 pending（last_poll_us = 120_000）
    cb.simulate_local_copy(Some("pending-second"));
    assert_eq!(
        ch.pump_local(&mut cb, 120_000).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(calls.load(Ordering::Acquire), 3);

    // t=150_000：距上次轮询仅 30_000 < 50_000（必须跳过 change_count()），
    // 但距上次发送恰好 100_000 >= 100_000（必须当拍立刻冲刷 pending！）
    assert_eq!(
        ch.pump_local(&mut cb, 150_000).unwrap(),
        ClipboardAction::SendToPeer("pending-second".to_string())
    );
    assert_eq!(
        calls.load(Ordering::Acquire),
        3,
        "冲刷到期 pending 时本拍仍处于 50ms 轮询间隔内，不应额外调用 change_count()"
    );
    assert_eq!(ch.stats().sent, 2);
}

/// Issue #42 回归：`now_us` 32 位回绕/重锚与 `reset_epoch()` 均须立即放行 `change_count()`，
/// 绝不被 50ms 轮询间隔锁死。
#[test]
fn min_poll_interval_allows_immediate_poll_on_wraparound_and_reset_epoch() {
    let mut ch = ClipboardChannel::new(ClipboardConfig::default());
    ch.set_min_poll_interval_us(50_000);
    let (mut cb, calls) = CountingClipboard::new();

    // 1) 在 u32::MAX 附近建立基线与轮询时间戳
    let near_wrap = u64::from(u32::MAX) - 10_000;
    assert_eq!(
        ch.pump_local(&mut cb, near_wrap).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(calls.load(Ordering::Acquire), 1);

    // 同纪元内推进 10_000us（< 50_000）：正常被节流跳过
    assert_eq!(
        ch.pump_local(&mut cb, near_wrap + 10_000).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(calls.load(Ordering::Acquire), 1);

    // u32 时钟回绕至小值（now_us < last_poll_us）：必须立即放行而非卡死
    cb.simulate_local_copy(Some("after-wrap"));
    assert_eq!(
        ch.pump_local(&mut cb, 5_000).unwrap(),
        ClipboardAction::SendToPeer("after-wrap".to_string())
    );
    assert_eq!(calls.load(Ordering::Acquire), 2);

    // 回绕重锚后，5_000 + 20_000 = 25_000 仍在 50ms 内，继续按新锚点正常节流
    assert_eq!(
        ch.pump_local(&mut cb, 25_000).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(calls.load(Ordering::Acquire), 2);

    // 2) `reset_epoch()` 清空 `last_poll_us`（保留 `min_poll_interval_us`），
    //    即使仅隔 1us 也必须立即执行首拍重锚基线，不受 50ms 间隔阻挡
    cb.simulate_local_copy(Some("pre-reset-content"));
    ch.reset_epoch();
    assert_eq!(ch.min_poll_interval_us(), 50_000);

    assert_eq!(
        ch.pump_local(&mut cb, 25_001).unwrap(),
        ClipboardAction::Idle,
        "reset_epoch 后首拍应立即重锚基线而不外发既有内容"
    );
    assert_eq!(calls.load(Ordering::Acquire), 3);

    // 基线重锚后（last_poll_us = 25_001），10ms 后仍在 50ms 节流内，50ms 后放行
    cb.simulate_local_copy(Some("after-reset"));
    assert_eq!(
        ch.pump_local(&mut cb, 35_001).unwrap(),
        ClipboardAction::Idle
    );
    assert_eq!(calls.load(Ordering::Acquire), 3);
    assert_eq!(
        ch.pump_local(&mut cb, 75_001).unwrap(),
        ClipboardAction::SendToPeer("after-reset".to_string())
    );
    assert_eq!(calls.load(Ordering::Acquire), 4);
}
