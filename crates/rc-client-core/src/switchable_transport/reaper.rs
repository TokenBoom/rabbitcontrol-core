use std::sync::{mpsc, OnceLock};
use std::thread;

use rc_net::Transport;

const REAPER_QUEUE_CAP: usize = 32;

static TRANSPORT_REAPER_TX: OnceLock<mpsc::SyncSender<Box<dyn Transport>>> = OnceLock::new();

fn reaper_tx() -> &'static mpsc::SyncSender<Box<dyn Transport>> {
    TRANSPORT_REAPER_TX.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<Box<dyn Transport>>(REAPER_QUEUE_CAP);
        let _ = thread::Builder::new()
            .name("rc-transport-reaper".to_string())
            .spawn(move || {
                for transport in rx {
                    drop(transport);
                }
            });
        tx
    })
}

/// 将退役或被拒收的底层传输投递至后台单线程异步 `Drop`，避免在 120fps 媒体热路径上同步阻塞关闭套接字/线程。
///
/// 若有界队列满载或后台线程不可用，则退化为派发独立短命线程异步回收，仍严格保证调用线程非阻塞。
pub(crate) fn reap_transport_async(transport: Box<dyn Transport>) {
    if let Err(err) = reaper_tx().try_send(transport) {
        let transport = match err {
            mpsc::TrySendError::Full(t) | mpsc::TrySendError::Disconnected(t) => t,
        };
        let _ = thread::Builder::new()
            .name("rc-transport-reap-fb".to_string())
            .spawn(move || drop(transport));
    }
}
