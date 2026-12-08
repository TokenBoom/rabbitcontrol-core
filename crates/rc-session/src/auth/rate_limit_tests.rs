use std::net::SocketAddr;

use super::{
    derive_peer_rate_limit_key, AuthRateLimiter, AUTH_RATE_LIMIT_IDLE_EXPIRE_SECS,
    AUTH_RATE_LIMIT_MAX_BACKOFF_SECS, AUTH_RATE_LIMIT_MAX_ENTRIES,
};

#[test]
fn fewer_than_five_failures_never_lock_and_fifth_triggers_exponential_backoff() {
    let mut limiter = AuthRateLimiter::new();
    let key = "ip:192.168.1.42";
    let mut now = 1_000u64;

    // Failures 1..=4 must not trigger any lockout.
    for attempt in 1..=4u32 {
        assert_eq!(limiter.check(key, now), Ok(()));
        assert_eq!(
            limiter.record_failure(key, now),
            0,
            "attempt {attempt} (< 5) must not lock"
        );
        assert_eq!(limiter.failure_count(key), attempt);
        assert_eq!(limiter.check(key, now), Ok(()));
    }

    // Failures 5..=12: 2s -> 4s -> 8s -> 16s -> 32s -> 60s -> 60s -> 60s
    let expected_backoffs = [2u64, 4, 8, 16, 32, 60, 60, 60];
    for (idx, &expected) in expected_backoffs.iter().enumerate() {
        assert_eq!(limiter.check(key, now), Ok(()));
        let got = limiter.record_failure(key, now);
        assert_eq!(got, expected, "failure #{} backoff mismatch", 5 + idx);
        // Locked at t = now and t = now + expected - 1.
        assert_eq!(limiter.check(key, now), Err(expected));
        assert_eq!(limiter.check(key, now + expected - 1), Err(1));
        // Unlocked exactly at t = now + expected.
        now += expected;
        assert_eq!(limiter.check(key, now), Ok(()));
    }
    assert_eq!(
        limiter.record_failure(key, now),
        AUTH_RATE_LIMIT_MAX_BACKOFF_SECS
    );
}

#[test]
fn record_success_and_clear_reset_state_without_cross_key_interference() {
    let mut limiter = AuthRateLimiter::new();
    let now = 5_000u64;

    for _ in 0..5 {
        limiter.record_failure("ip:10.0.0.1", now);
    }
    for _ in 0..5 {
        limiter.record_failure("ip:10.0.0.2", now);
    }
    assert_eq!(limiter.check("ip:10.0.0.1", now), Err(2));
    assert_eq!(limiter.check("ip:10.0.0.2", now), Err(2));
    assert_eq!(limiter.check("ip:10.0.0.3", now), Ok(()));

    // Success for key 1 resets only key 1.
    limiter.record_success("ip:10.0.0.1");
    assert_eq!(limiter.failure_count("ip:10.0.0.1"), 0);
    assert_eq!(limiter.check("ip:10.0.0.1", now), Ok(()));
    assert_eq!(limiter.check("ip:10.0.0.2", now), Err(2));

    // Clear resets all entries.
    limiter.clear();
    assert!(limiter.is_empty());
    assert_eq!(limiter.check("ip:10.0.0.2", now), Ok(()));
}

#[test]
fn clock_unchanged_and_backward_jump_are_overflow_safe() {
    let mut limiter = AuthRateLimiter::new();
    let key = "device:dev-1";
    let t0 = 10_000u64;

    for _ in 0..5 {
        limiter.record_failure(key, t0);
    }
    // Same timestamp remains locked.
    assert_eq!(limiter.check(key, t0), Err(2));
    // Backward clock jump must not underflow or trap the peer in a multi-hour lockout.
    assert_eq!(limiter.check(key, t0 - 500), Ok(()));
    assert_eq!(limiter.check(key, 0), Ok(()));

    // A subsequent failure at the jumped-back clock re-anchors cleanly without overflow.
    assert_eq!(limiter.record_failure(key, t0 - 500), 4);
    assert_eq!(limiter.check(key, t0 - 500), Err(4));
    assert_eq!(limiter.check(key, t0 - 496), Ok(()));

    // Saturating upper boundary near u64::MAX must never panic.
    let near_max = u64::MAX - 1;
    assert_eq!(limiter.record_failure("device:max", near_max), 0);
    for _ in 0..4 {
        limiter.record_failure("device:max", near_max);
    }
    assert_eq!(limiter.check("device:max", near_max), Err(1));
    assert_eq!(limiter.check("device:max", u64::MAX), Ok(()));
}

#[test]
fn bounded_table_at_1024_evicts_stale_then_oldest_updated() {
    let mut limiter = AuthRateLimiter::new();
    let t0 = 1_000u64;

    // Fill to exact default capacity (1024) at t0.
    for i in 0..AUTH_RATE_LIMIT_MAX_ENTRIES {
        limiter.record_failure(&format!("ip:10.0.{}.{}", i / 256, i % 256), t0);
    }
    assert_eq!(limiter.len(), AUTH_RATE_LIMIT_MAX_ENTRIES);

    // Refresh entry #0 so entry #1 becomes the oldest-updated entry.
    limiter.record_failure("ip:10.0.0.0", t0);
    assert_eq!(limiter.len(), AUTH_RATE_LIMIT_MAX_ENTRIES);

    // Insert a brand-new key at the same timestamp t0 -> must evict oldest-updated ("ip:10.0.0.1"),
    // keep refreshed "ip:10.0.0.0", and stay strictly capped at 1024.
    limiter.record_failure("ip:172.16.0.1", t0);
    assert_eq!(limiter.len(), AUTH_RATE_LIMIT_MAX_ENTRIES);
    assert_eq!(limiter.failure_count("ip:10.0.0.1"), 0);
    assert_eq!(limiter.failure_count("ip:10.0.0.0"), 2);
    assert_eq!(limiter.failure_count("ip:172.16.0.1"), 1);

    // Advance clock past idle expiry, refresh one fresh key, then insert a new key:
    // expired idle entries must be pruned first while the fresh key is preserved.
    let t_later = t0 + AUTH_RATE_LIMIT_IDLE_EXPIRE_SECS + 10;
    limiter.record_failure("ip:172.16.0.1", t_later);
    limiter.record_failure("ip:172.16.0.2", t_later);
    assert_eq!(limiter.len(), 2);
    assert_eq!(limiter.failure_count("ip:172.16.0.1"), 2);
    assert_eq!(limiter.failure_count("ip:172.16.0.2"), 1);
}

#[test]
fn derive_peer_rate_limit_key_prioritizes_custom_key_and_strips_source_port() {
    let v4_a: SocketAddr = "192.168.1.50:40001".parse().unwrap();
    let v4_b: SocketAddr = "192.168.1.50:59999".parse().unwrap();
    let v4_mapped_v6: SocketAddr = "[::ffff:192.168.1.50]:51234".parse().unwrap();
    let v6: SocketAddr = "[2001:db8::42]:4433".parse().unwrap();

    assert_eq!(
        derive_peer_rate_limit_key(Some("device:123456789"), v4_a),
        "device:123456789"
    );
    assert_eq!(
        derive_peer_rate_limit_key(Some("  signal:peer-a  "), v4_a),
        "signal:peer-a"
    );
    assert_eq!(
        derive_peer_rate_limit_key(Some("   "), v4_a),
        "ip:192.168.1.50"
    );
    assert_eq!(derive_peer_rate_limit_key(None, v4_a), "ip:192.168.1.50");
    assert_eq!(derive_peer_rate_limit_key(None, v4_b), "ip:192.168.1.50");
    assert_eq!(
        derive_peer_rate_limit_key(None, v4_mapped_v6),
        "ip:192.168.1.50"
    );
    assert_eq!(derive_peer_rate_limit_key(None, v6), "ip:2001:db8::42");
}

#[test]
fn actively_locked_attacker_entry_survives_1024_unlocked_flood_evictions() {
    let mut limiter = AuthRateLimiter::new();
    let attacker = "ip:198.51.100.1";
    let mut now = 20_000u64;

    // 推动攻击者 A 连续失败 10 次达到 60s 封顶退避锁定。
    for attempt in 1..=10u32 {
        let backoff = limiter.record_failure(attacker, now);
        if attempt < 10 {
            now += backoff;
        } else {
            assert_eq!(backoff, AUTH_RATE_LIMIT_MAX_BACKOFF_SECS);
        }
    }
    assert_eq!(
        limiter.check(attacker, now),
        Err(AUTH_RATE_LIMIT_MAX_BACKOFF_SECS)
    );
    assert_eq!(limiter.failure_count(attacker), 10);

    // 攻击者用 1,024 个全新来源各失败 1 次（均未达到 5 次锁定门槛）试图刷爆 1024 容量表挤出 A。
    for i in 0..AUTH_RATE_LIMIT_MAX_ENTRIES {
        let flood_key = format!("ip:10.1.{}.{}", i / 256, i % 256);
        assert_eq!(limiter.record_failure(&flood_key, now), 0);
    }

    assert_eq!(limiter.len(), AUTH_RATE_LIMIT_MAX_ENTRIES);
    assert_eq!(
        limiter.check(attacker, now),
        Err(AUTH_RATE_LIMIT_MAX_BACKOFF_SECS),
        "actively locked attacker must NOT be evicted by unlocked flood entries"
    );
    assert_eq!(limiter.failure_count(attacker), 10);
}
