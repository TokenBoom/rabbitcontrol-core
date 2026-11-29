use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

static QOS_HOOK_CALLS: AtomicUsize = AtomicUsize::new(0);

fn test_qos_hook() {
    QOS_HOOK_CALLS.fetch_add(1, Ordering::Relaxed);
}

#[test]
fn register_thread_qos_hook_invokes_registered_fn() {
    let before = QOS_HOOK_CALLS.load(Ordering::Relaxed);
    register_thread_qos_hook(test_qos_hook);
    promote_current_thread_qos();
    assert_eq!(QOS_HOOK_CALLS.load(Ordering::Relaxed), before + 1);
}
