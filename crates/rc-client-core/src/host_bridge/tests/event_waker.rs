use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::host_bridge::queues::BoundedHostUpdateQueue;
use crate::host_bridge::HostUpdate;

#[test]
fn host_update_queue_waker_notifies_compensates_and_allows_reentrant_pop() {
    let queue = Arc::new(BoundedHostUpdateQueue::new(8));
    let wake_count = Arc::new(AtomicUsize::new(0));

    // 先入队再挂载：验证原子 store-then-check 补偿唤醒且回调内可安全重入 `try_pop` 与 `set_event_waker`
    queue.push(HostUpdate::Stopped);
    let q_cb = Arc::clone(&queue);
    let count_cb = Arc::clone(&wake_count);
    queue.set_event_waker(Some(Arc::new(move || {
        count_cb.fetch_add(1, Ordering::SeqCst);
        let _ = q_cb.try_pop();
    })));
    assert_eq!(
        wake_count.load(Ordering::SeqCst),
        1,
        "队列非空时挂载 event_waker 必须补偿触发一次"
    );
    assert!(queue.try_pop().is_none(), "回调内重入 try_pop 应已消费条目");

    // 再次入队触发唤醒
    queue.push(HostUpdate::Stopped);
    assert_eq!(wake_count.load(Ordering::SeqCst), 2, "push 应触发唤醒");

    // 回调内重入清空 waker 不得死锁
    let q_clear = Arc::clone(&queue);
    queue.set_event_waker(Some(Arc::new(move || {
        q_clear.set_event_waker(None);
    })));
    queue.push(HostUpdate::Stopped);
    assert!(queue.try_pop().is_some());
}
