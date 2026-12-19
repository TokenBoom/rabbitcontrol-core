//! `KeyMap`、`HeldInputLeaseTracker`、`IdempotencyCache`、`validate_batch_steps` 与 `DeviceBook` 单测。

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rc_ctl_core::error::CtlErrorCode;
use rc_ctl_core::input_engine::{
    validate_batch_steps, ActionStep, ButtonName, HeldInputLeaseTracker, IdempotencyCache, KeyMap,
    HELD_INPUT_LEASE,
};
use rc_ctl_core::pool::{ConnectOptions, CredentialSource, DeviceBook, DeviceBookEntry};
use rc_input::{InputEvent, MouseButton};

#[test]
fn held_input_lease_releases_in_reverse_order_on_expiry() {
    let mut tracker = HeldInputLeaseTracker::new();
    let t0 = Instant::now();
    let ctrl = KeyMap::scancode("CTRL").unwrap();
    let a = KeyMap::scancode("A").unwrap();
    tracker.record_key_down(ctrl, t0);
    tracker.record_key_down(a, t0 + Duration::from_secs(1));
    tracker.record_button_down(MouseButton::Left, t0 + Duration::from_secs(2));

    assert!(tracker
        .poll_expired(t0 + Duration::from_secs(10))
        .is_empty());

    let released = tracker.poll_expired(t0 + Duration::from_secs(2) + HELD_INPUT_LEASE);
    assert_eq!(released.len(), 3);
    assert_eq!(
        released[0],
        InputEvent::MouseButton {
            button: MouseButton::Left,
            pressed: false
        }
    );
    assert!(matches!(
        released[1],
        InputEvent::Key {
            scancode,
            pressed: false,
            ..
        } if scancode == a
    ));
    assert!(matches!(
        released[2],
        InputEvent::Key {
            scancode,
            pressed: false,
            modifiers: 0,
        } if scancode == ctrl
    ));
    assert!(tracker.is_empty());
}

#[test]
fn idempotency_cache_dedups_same_params_rejects_conflict_and_reserves_in_flight() {
    let mut cache = IdempotencyCache::new();
    let now = Instant::now();
    let h1 = IdempotencyCache::hash_params(&serde_json::json!({"x": 10}));
    let h2 = IdempotencyCache::hash_params(&serde_json::json!({"x": 20}));

    assert!(cache.lookup("op-1", h1, now).unwrap().is_none());
    cache.insert("op-1".into(), h1, serde_json::json!({"ok": true}), now);

    assert_eq!(
        cache
            .lookup("op-1", h1, now + Duration::from_secs(5))
            .unwrap(),
        Some(serde_json::json!({"ok": true}))
    );
    assert_eq!(
        cache
            .lookup("op-1", h2, now + Duration::from_secs(5))
            .unwrap_err()
            .code,
        CtlErrorCode::OpIdConflict
    );

    // In-flight reservation prevents concurrent double-execution.
    let h3 = IdempotencyCache::hash_params(&serde_json::json!({"x": 30}));
    assert!(cache.lookup_or_reserve("op-2", h3, now).unwrap().is_none());
    let dup = cache
        .lookup_or_reserve("op-2", h3, now + Duration::from_secs(1))
        .unwrap_err();
    assert_eq!(dup.code, CtlErrorCode::OpIdConflict);
    assert!(dup.retryable);
    assert!(dup.side_effect_possible);
    cache.cancel_in_flight("op-2");
    assert!(cache
        .lookup_or_reserve("op-2", h3, now + Duration::from_secs(2))
        .unwrap()
        .is_none());
    cache.insert(
        "op-2".into(),
        h3,
        serde_json::json!({"done": true}),
        now + Duration::from_secs(3),
    );
    assert_eq!(
        cache
            .lookup_or_reserve("op-2", h3, now + Duration::from_secs(4))
            .unwrap(),
        Some(serde_json::json!({"done": true}))
    );
}

#[test]
fn batch_validator_rejects_held_actions_oob_and_duplicate_hotkey() {
    let good = vec![
        ActionStep::Click {
            x: 100,
            y: 100,
            button: ButtonName::Left,
            double: false,
            modifiers: vec![],
        },
        ActionStep::TypeText {
            text: "echo hi".into(),
        },
        ActionStep::KeyPress {
            key: "ENTER".into(),
            modifiers: vec![],
            duration_ms: 20,
        },
    ];
    assert!(validate_batch_steps(&good, 50, [1280, 720]).is_ok());

    let bad_held = vec![ActionStep::KeyDown { key: "CTRL".into() }];
    assert_eq!(
        validate_batch_steps(&bad_held, 50, [1280, 720])
            .unwrap_err()
            .code,
        CtlErrorCode::InvalidArgs
    );

    let bad_oob = vec![ActionStep::Move {
        x: 1280,
        y: 10,
        modifiers: vec![],
    }];
    assert_eq!(
        validate_batch_steps(&bad_oob, 50, [1280, 720])
            .unwrap_err()
            .code,
        CtlErrorCode::CoordOutOfBounds
    );

    let dup_hotkey = vec![ActionStep::Hotkey {
        keys: vec!["CTRL".into(), "CTRL".into()],
        duration_ms: 20,
    }];
    assert_eq!(
        validate_batch_steps(&dup_hotkey, 50, [1280, 720])
            .unwrap_err()
            .code,
        CtlErrorCode::InvalidArgs
    );
}

#[test]
fn device_book_persists_without_plaintext_secrets_and_redacts_connect_debug() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("rcctl-book-{}-{nanos}", std::process::id()));
    let mut book = DeviceBook::default();
    book.upsert(DeviceBookEntry {
        alias: "office-win".into(),
        target: "123456789".into(),
        default_mode: "control".into(),
        access_credential: CredentialSource::Keyring,
        unlock_credential: CredentialSource::Prompt,
    })
    .expect("upsert");

    for bad_alias in ["bad alias/..", ".", "..", "a..b"] {
        assert!(
            book.upsert(DeviceBookEntry {
                alias: bad_alias.into(),
                target: "123456789".into(),
                default_mode: "control".into(),
                access_credential: CredentialSource::AccountOrNone,
                unlock_credential: CredentialSource::Prompt,
            })
            .is_err(),
            "alias {bad_alias:?} must be rejected"
        );
    }

    let opts = ConnectOptions {
        target: "office-win".into(),
        mode: Some("control".into()),
        takeover: false,
        prefer_hardware: false,
        interactive_password: Some(zeroize::Zeroizing::new("super-secret-pw".into())),
        explicit_mtls: None,
    };
    let dbg = format!("{opts:?}");
    assert!(!dbg.contains("super-secret-pw"));
    assert!(dbg.contains("[REDACTED]"));

    book.save(&dir).expect("save");
    let loaded = DeviceBook::load(&dir).expect("load");
    assert_eq!(
        loaded.resolve("office-win").map(|e| e.target.as_str()),
        Some("123456789")
    );
    assert_eq!(
        loaded.resolve("123456789").map(|e| e.alias.as_str()),
        Some("office-win")
    );
    let _ = std::fs::remove_dir_all(&dir);
}
