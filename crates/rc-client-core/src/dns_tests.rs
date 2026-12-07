use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::{
    resolve_addr_str_with_pool, resolve_host_port_with_pool, resolve_with_worker_fn,
    strip_paired_brackets, DnsResolveError,
};

fn wait_pool_drained(pool: &'static AtomicUsize) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while pool.load(Ordering::Acquire) != 0 {
        assert!(
            Instant::now() < deadline,
            "DNS worker slot failed to release within 2s"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn strip_paired_brackets_only_strips_matching_pair() {
    assert_eq!(strip_paired_brackets("[::1]"), "::1");
    assert_eq!(strip_paired_brackets("  [2001:db8::1]  "), "2001:db8::1");
    assert_eq!(strip_paired_brackets("::1"), "::1");
    assert_eq!(strip_paired_brackets("[fe80::1%en0]"), "fe80::1%en0");
    assert_eq!(strip_paired_brackets("[example.com"), "[example.com");
    assert_eq!(strip_paired_brackets("example.com]"), "example.com]");
}

#[test]
fn ip_literal_fast_path_succeeds_even_with_expired_deadline_and_zero_pool() {
    static POOL: AtomicUsize = AtomicUsize::new(0);
    let expired = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);

    let v4 = resolve_host_port_with_pool(&POOL, 0, "127.0.0.1", 21116, expired, &|| false)
        .expect("IPv4 literal must resolve without worker slot");
    assert_eq!(
        v4,
        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 21116)]
    );

    let bare_v6 = resolve_host_port_with_pool(&POOL, 0, "::1", 21116, expired, &|| false)
        .expect("bare IPv6 literal must resolve without worker slot");
    assert_eq!(
        bare_v6,
        vec![SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 21116)]
    );

    let bracketed_v6 =
        resolve_host_port_with_pool(&POOL, 0, " [2001:db8::1] ", 21117, expired, &|| false)
            .expect("bracketed IPv6 literal must resolve without worker slot");
    assert_eq!(
        bracketed_v6,
        vec!["[2001:db8::1]:21117".parse::<SocketAddr>().unwrap()]
    );

    let addr_v4 = resolve_addr_str_with_pool(&POOL, 0, " 198.51.100.10:21117 ", expired, &|| false)
        .expect("IPv4 SocketAddr literal must resolve without worker slot");
    assert_eq!(
        addr_v4,
        vec!["198.51.100.10:21117".parse::<SocketAddr>().unwrap()]
    );

    let addr_v6 = resolve_addr_str_with_pool(&POOL, 0, "[2001:db8::10]:21117", expired, &|| false)
        .expect("IPv6 SocketAddr literal must resolve without worker slot");
    assert_eq!(
        addr_v6,
        vec!["[2001:db8::10]:21117".parse::<SocketAddr>().unwrap()]
    );

    // 取消检查必须优先于 IP 字面量快路径。
    let cancelled = resolve_host_port_with_pool(&POOL, 0, "127.0.0.1", 21116, expired, &|| true);
    assert!(matches!(cancelled, Err(DnsResolveError::Cancelled)));

    // 非字面量且 deadline 已过期时必须在抢槽前返回 TimedOut（而非 ConcurrencyLimited）。
    let timed_out =
        resolve_host_port_with_pool(&POOL, 0, "non-literal.invalid", 21116, expired, &|| false);
    assert!(matches!(timed_out, Err(DnsResolveError::TimedOut)));
    assert_eq!(POOL.load(Ordering::Acquire), 0);
}

#[test]
fn blocked_lookup_cancels_promptly() {
    static POOL: AtomicUsize = AtomicUsize::new(0);
    let cancel = Arc::new(AtomicBool::new(false));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let (started_tx, started_rx) = mpsc::sync_channel::<()>(1);

    let cancel_bg = Arc::clone(&cancel);
    let flipper = thread::spawn(move || {
        started_rx.recv().expect("worker started");
        cancel_bg.store(true, Ordering::Release);
    });

    let gate_worker = Arc::clone(&gate);
    let started_at = Instant::now();
    let res = resolve_with_worker_fn(
        &POOL,
        2,
        Instant::now() + Duration::from_secs(10),
        &|| cancel.load(Ordering::Acquire),
        move || {
            let _ = started_tx.send(());
            let (lock, cvar) = &*gate_worker;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cvar.wait(released).unwrap();
            }
            Ok(vec!["127.0.0.1:21116".parse().unwrap()])
        },
    );
    let elapsed = started_at.elapsed();

    flipper.join().unwrap();
    assert!(
        matches!(res, Err(DnsResolveError::Cancelled)),
        "expected Cancelled, got {res:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "cancellation took too long: {elapsed:?}"
    );

    // 释放后台被阻塞的模拟查找并确认槽位归零。
    let (lock, cvar) = &*gate;
    *lock.lock().unwrap() = true;
    cvar.notify_all();
    wait_pool_drained(&POOL);
}

#[test]
fn blocked_lookup_times_out_at_deadline_without_waiting_for_hung_worker() {
    static POOL: AtomicUsize = AtomicUsize::new(0);
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let gate_worker = Arc::clone(&gate);

    let started_at = Instant::now();
    let res = resolve_with_worker_fn(
        &POOL,
        2,
        started_at + Duration::from_millis(80),
        &|| false,
        move || {
            let (lock, cvar) = &*gate_worker;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cvar.wait(released).unwrap();
            }
            Ok(vec!["127.0.0.1:21116".parse().unwrap()])
        },
    );
    let elapsed = started_at.elapsed();

    assert!(
        matches!(res, Err(DnsResolveError::TimedOut)),
        "expected TimedOut, got {res:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "timeout waited too long: {elapsed:?}"
    );

    let (lock, cvar) = &*gate;
    *lock.lock().unwrap() = true;
    cvar.notify_all();
    wait_pool_drained(&POOL);
}

#[test]
fn pool_saturation_returns_concurrency_limited_and_recovers_on_release() {
    static POOL: AtomicUsize = AtomicUsize::new(0);
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let (started_tx, started_rx) = mpsc::sync_channel::<()>(2);

    let mut holders = Vec::new();
    for _ in 0..2 {
        let gate_worker = Arc::clone(&gate);
        let tx = started_tx.clone();
        holders.push(thread::spawn(move || {
            resolve_with_worker_fn(
                &POOL,
                2,
                Instant::now() + Duration::from_secs(5),
                &|| false,
                move || {
                    let _ = tx.send(());
                    let (lock, cvar) = &*gate_worker;
                    let mut released = lock.lock().unwrap();
                    while !*released {
                        released = cvar.wait(released).unwrap();
                    }
                    Ok(vec!["127.0.0.1:21116".parse().unwrap()])
                },
            )
        }));
    }

    // 确定性等待两个在途槽位均已进入阻塞查找。
    started_rx.recv().unwrap();
    started_rx.recv().unwrap();
    assert_eq!(POOL.load(Ordering::Acquire), 2);

    let limited = resolve_with_worker_fn(
        &POOL,
        2,
        Instant::now() + Duration::from_secs(5),
        &|| false,
        || Ok(vec!["127.0.0.1:21116".parse().unwrap()]),
    );
    assert!(
        matches!(limited, Err(DnsResolveError::ConcurrencyLimited)),
        "expected ConcurrencyLimited, got {limited:?}"
    );

    // 释放两个阻塞查找，守卫析构后槽位立刻归零并可继续解析。
    let (lock, cvar) = &*gate;
    *lock.lock().unwrap() = true;
    cvar.notify_all();
    for h in holders {
        assert!(h.join().unwrap().is_ok());
    }
    assert_eq!(POOL.load(Ordering::Acquire), 0);

    let recovered = resolve_with_worker_fn(
        &POOL,
        2,
        Instant::now() + Duration::from_secs(5),
        &|| false,
        || Ok(vec!["127.0.0.1:21117".parse().unwrap()]),
    )
    .expect("pool should recover immediately after guards drop");
    assert_eq!(recovered, vec!["127.0.0.1:21117".parse().unwrap()]);
    assert_eq!(POOL.load(Ordering::Acquire), 0);
}

#[test]
fn empty_lookup_result_returns_empty_error() {
    static POOL: AtomicUsize = AtomicUsize::new(0);
    let res = resolve_with_worker_fn(
        &POOL,
        2,
        Instant::now() + Duration::from_secs(5),
        &|| false,
        || Ok(Vec::new()),
    );
    assert!(
        matches!(res, Err(DnsResolveError::Empty)),
        "expected Empty, got {res:?}"
    );
    assert_eq!(POOL.load(Ordering::Acquire), 0);
}

#[test]
fn relay_dns_timeout_error_preserves_dns_classification_invariant() {
    let err = rc_types::Error::Network(format!(
        "resolve relay addr {:?} failed: {}",
        "relay.example.com:21117",
        DnsResolveError::TimedOut
    ));
    let msg = crate::bridge_shared::classify_relay_connect_error(&err, true, true);
    assert!(
        msg.contains("无法解析中继服务器地址"),
        "expected DNS classification, got: {msg}"
    );
    assert!(
        !msg.contains("未响应中继配对"),
        "must never misclassify relay DNS timeout as peer pair timeout: {msg}"
    );
}
