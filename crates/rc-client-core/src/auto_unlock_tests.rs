use super::*;

fn locked_desktop_ctx() -> AutoDesktopUnlockContext {
    AutoDesktopUnlockContext {
        client_locked: false,
        authenticated: true,
        watch_only: false,
        surface: AutoDesktopUnlockSurface::Desktop,
        screen_state_confirmed: true,
        screen_locked: true,
        login_window: false,
        supports_desktop_unlock: true,
        auto_unlock_enabled: true,
        has_saved_password: true,
        manual_in_flight: false,
        cooldown_active: false,
    }
}

#[test]
fn canonical_device_cred_key_unifies_formatted_ids_and_lan_relay_id() {
    // 1. 局域网直连时若携带 9 位 relay_target_id，优先归一为规范 9 位设备码
    assert_eq!(
        canonical_device_cred_key("lan:abc-uuid", Some("604-928-235")).as_deref(),
        Some("604928235")
    );
    assert_eq!(
        canonical_device_cred_key("192.168.1.9:9901", Some("604 928 235")).as_deref(),
        Some("604928235")
    );
    // 2. 直接传格式化 9 位码
    assert_eq!(
        canonical_device_cred_key(" 604-928-235 ", None).as_deref(),
        Some("604928235")
    );
    // 3. 无 relay_target_id 的纯直连地址
    assert_eq!(
        canonical_device_cred_key("192.168.1.9:9901", None).as_deref(),
        Some("192.168.1.9:9901")
    );
    // 4. 非法键拒绝
    assert!(canonical_device_cred_key("", None).is_none());
    assert!(canonical_device_cred_key("bad\nkey", None).is_none());
    assert!(canonical_device_cred_key("bad\0key", None).is_none());
    assert!(canonical_device_cred_key(&"x".repeat(MAX_DEVICE_CRED_KEY_BYTES + 1), None).is_none());

    // 5. 兼容回查键仅在原键与规范键不同时返回
    assert_eq!(
        legacy_fallback_cred_key("lan:abc-uuid", "604928235").as_deref(),
        Some("lan:abc-uuid")
    );
    assert!(legacy_fallback_cred_key("604928235", "604928235").is_none());
}

#[test]
fn unconfirmed_initial_screen_state_does_not_latch_seen_unlocked() {
    let mut m = AutoDesktopUnlockMachine::new(1);

    // 刚收到 Negotiated 时尚未确认 screen_state：绝不能因为默认 screen_locked=false 误锁死自动解锁
    let mut pre_confirm = locked_desktop_ctx();
    pre_confirm.screen_state_confirmed = false;
    pre_confirm.screen_locked = false;
    assert_eq!(m.evaluate(&pre_confirm), AutoDesktopUnlockAction::None);

    // 随后首条 HostScreenState { locked: true } 到达：必须正常触发自动解锁
    let act = m.evaluate(&locked_desktop_ctx());
    assert!(matches!(
        act,
        AutoDesktopUnlockAction::StartAutoUnlock { handle_gen: 1, .. }
    ));
}

#[test]
fn triggers_once_on_locked_desktop_and_window_mode_but_not_tools_only() {
    let mut m = AutoDesktopUnlockMachine::new(1);

    // 纯工具无头态：绝不触发
    let mut tools_ctx = locked_desktop_ctx();
    tools_ctx.surface = AutoDesktopUnlockSurface::ToolsOnly;
    assert_eq!(m.evaluate(&tools_ctx), AutoDesktopUnlockAction::None);
    assert!(!m.is_auto_in_flight());

    // 即使在 ToolsOnly 下观察到未锁屏，也不应锁死桌面可见面的 seen_unlocked_on_desktop
    tools_ctx.screen_locked = false;
    assert_eq!(m.evaluate(&tools_ctx), AutoDesktopUnlockAction::None);

    // 用户随后点「进入桌面」或打开「应用窗口」且此时已锁屏：正常触发 1 次
    let mut wm_ctx = locked_desktop_ctx();
    wm_ctx.surface = AutoDesktopUnlockSurface::WindowMode;
    let act = m.evaluate(&wm_ctx);
    let AutoDesktopUnlockAction::StartAutoUnlock { handle_gen, seq } = act else {
        panic!("expected StartAutoUnlock, got {act:?}");
    };
    assert_eq!(handle_gen, 1);
    assert!(seq > 0);
    assert_eq!(m.phase(), AutoDesktopUnlockPhase::LoadingCredential);
    assert!(m.try_commit_dispatch(handle_gen, seq, &wm_ctx));
    assert_eq!(m.phase(), AutoDesktopUnlockPhase::AwaitingHostResult);

    // 同代次重复推送 HostScreenState 绝不重复触发
    assert_eq!(m.evaluate(&wm_ctx), AutoDesktopUnlockAction::None);
}

#[test]
fn manual_typo_during_credential_load_never_deletes_saved_password() {
    let mut m = AutoDesktopUnlockMachine::new(1);
    let ctx = locked_desktop_ctx();
    let AutoDesktopUnlockAction::StartAutoUnlock { handle_gen, seq } = m.evaluate(&ctx) else {
        panic!("expected StartAutoUnlock");
    };
    assert_eq!(m.phase(), AutoDesktopUnlockPhase::LoadingCredential);

    // 异步读钥匙串尚未返回时，用户手输错密收到 invalid_password 回执：绝不误删已保存密码
    let disp = m.on_unlock_result(false, false, true);
    assert!(!disp.was_auto);
    assert!(!disp.should_delete_saved_password);
    assert_eq!(m.phase(), AutoDesktopUnlockPhase::LoadingCredential);

    // 若用户随后手动输对了密码：自动作废旧的异步凭据读取，防后续 ABA 发包
    let ok_disp = m.on_unlock_result(true, false, false);
    assert!(!ok_disp.was_auto);
    assert!(!ok_disp.should_delete_saved_password);
    assert_eq!(m.phase(), AutoDesktopUnlockPhase::Idle);
    assert!(!m.try_commit_dispatch(handle_gen, seq, &ctx));
}

#[test]
fn never_reunlocks_after_mid_session_lock_or_explicit_lock_screen() {
    // 场景 A：初始已确认未锁屏，随后被控端中途自行锁屏（如 Win+L / 屏保超时）
    let mut m = AutoDesktopUnlockMachine::new(1);
    let mut ctx = locked_desktop_ctx();
    ctx.screen_locked = false;
    assert_eq!(m.evaluate(&ctx), AutoDesktopUnlockAction::None);

    ctx.screen_locked = true;
    assert_eq!(m.evaluate(&ctx), AutoDesktopUnlockAction::None);

    // 场景 B：用户在会话中显式点「立即锁屏」，即使网络闪断重连也不得自动解开
    let mut m2 = AutoDesktopUnlockMachine::new(1);
    m2.on_user_locked_remote_screen();
    assert_eq!(
        m2.evaluate(&locked_desktop_ctx()),
        AutoDesktopUnlockAction::None
    );
    m2.on_reconnected(2);
    assert_eq!(
        m2.evaluate(&locked_desktop_ctx()),
        AutoDesktopUnlockAction::None
    );

    // 场景 C：全新会话重置后恢复正常自动解锁
    m2.reset_for_new_session(3);
    assert!(matches!(
        m2.evaluate(&locked_desktop_ctx()),
        AutoDesktopUnlockAction::StartAutoUnlock { handle_gen: 3, .. }
    ));
}

#[test]
fn invalid_password_after_commit_deletes_saved_password_and_prevents_retry_loop() {
    let mut m = AutoDesktopUnlockMachine::new(7);
    let ctx = locked_desktop_ctx();
    let AutoDesktopUnlockAction::StartAutoUnlock { handle_gen, seq } = m.evaluate(&ctx) else {
        panic!("expected StartAutoUnlock");
    };
    assert!(m.try_commit_dispatch(handle_gen, seq, &ctx));

    let disp = m.on_unlock_result(false, false, true);
    assert!(disp.was_auto);
    assert!(disp.should_delete_saved_password);
    assert!(!m.is_auto_in_flight());

    // 同一代次内绝不再自动重试
    assert_eq!(m.evaluate(&ctx), AutoDesktopUnlockAction::None);
}

#[test]
fn non_password_failure_keeps_saved_password_intact() {
    let mut m = AutoDesktopUnlockMachine::new(1);
    let ctx = locked_desktop_ctx();
    let AutoDesktopUnlockAction::StartAutoUnlock { handle_gen, seq } = m.evaluate(&ctx) else {
        panic!("expected StartAutoUnlock");
    };
    assert!(m.try_commit_dispatch(handle_gen, seq, &ctx));
    let disp = m.on_unlock_result(false, false, false);
    assert!(disp.was_auto);
    assert!(!disp.should_delete_saved_password);
    assert!(!m.is_auto_in_flight());
    assert_eq!(m.evaluate(&ctx), AutoDesktopUnlockAction::None);
}

#[test]
fn cancel_distinguishes_pre_dispatch_and_wire_cancel_and_guards_aba() {
    let mut m = AutoDesktopUnlockMachine::new(1);
    let ctx = locked_desktop_ctx();
    let AutoDesktopUnlockAction::StartAutoUnlock { handle_gen, seq } = m.evaluate(&ctx) else {
        panic!("expected StartAutoUnlock");
    };

    // 异步读取钥匙串期间取消：无需发线协议 DesktopUnlockCancel
    let c1 = m.on_cancel_auto_unlock();
    assert!(c1.was_in_flight);
    assert!(!c1.should_send_wire_cancel);
    assert!(!m.is_auto_in_flight());
    assert!(!m.try_commit_dispatch(handle_gen, seq, &ctx));
    assert!(!m.on_dispatch_aborted(handle_gen, seq));

    // 重连后提交发包再取消：必须通知调用方补发线协议 DesktopUnlockCancel
    m.on_reconnected(2);
    let AutoDesktopUnlockAction::StartAutoUnlock {
        handle_gen: g2,
        seq: s2,
    } = m.evaluate(&ctx)
    else {
        panic!("expected StartAutoUnlock after reconnect");
    };
    assert_eq!(g2, 2);
    assert!(m.try_commit_dispatch(g2, s2, &ctx));
    let c2 = m.on_cancel_auto_unlock();
    assert!(c2.was_in_flight);
    assert!(c2.should_send_wire_cancel);
    assert!(!m.is_auto_in_flight());

    // 异步期间客户端应用锁锁住 -> try_commit_dispatch 必须拒绝
    m.on_reconnected(3);
    let AutoDesktopUnlockAction::StartAutoUnlock {
        handle_gen: g3,
        seq: s3,
    } = m.evaluate(&ctx)
    else {
        panic!("expected StartAutoUnlock");
    };
    let mut locked_client = ctx;
    locked_client.client_locked = true;
    assert!(!m.try_commit_dispatch(g3, s3, &locked_client));
    assert!(m.on_dispatch_aborted(g3, s3));
    assert!(!m.is_auto_in_flight());
}

#[test]
fn security_gates_block_login_window_watch_only_client_lock_and_cooldown() {
    type GateMutator = fn(&mut AutoDesktopUnlockContext);
    let cases: [(&str, GateMutator); 10] = [
        ("client_locked", |c| c.client_locked = true),
        ("unauthenticated", |c| c.authenticated = false),
        ("watch_only", |c| c.watch_only = true),
        ("unconfirmed", |c| c.screen_state_confirmed = false),
        ("login_window", |c| c.login_window = true),
        ("unsupported", |c| c.supports_desktop_unlock = false),
        ("disabled", |c| c.auto_unlock_enabled = false),
        ("no_saved_pw", |c| c.has_saved_password = false),
        ("manual_in_flight", |c| c.manual_in_flight = true),
        ("cooldown", |c| c.cooldown_active = true),
    ];
    for (name, mutate) in cases {
        let mut m = AutoDesktopUnlockMachine::new(1);
        let mut ctx = locked_desktop_ctx();
        mutate(&mut ctx);
        assert_eq!(
            m.evaluate(&ctx),
            AutoDesktopUnlockAction::None,
            "gate {name} must block auto-unlock"
        );
    }
}
