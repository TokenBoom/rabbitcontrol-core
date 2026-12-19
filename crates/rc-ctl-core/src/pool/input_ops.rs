//! 单会话结构化键鼠执行、动作批处理、可中断休眠、防卡键追踪与人类接管输入路由。

use std::time::{Duration, Instant};

use rc_input::InputEvent;

use crate::error::{CtlError, CtlErrorCode};
use crate::frame_sink::DEFAULT_MAX_EDGE;
use crate::hooks::CtlPlatformHooks;
use crate::input_engine::{
    validate_batch_steps, ActionStep, IdempotencyCache, KeyMap, MAX_BATCH_PLANNED_MS,
};
use crate::observation::PixelRect;

use super::session::{ManagedSession, SessionLifecycle};

struct OpReservationGuard<'a> {
    session: &'a ManagedSession,
    op_id: Option<String>,
    committed: bool,
}

impl<'a> OpReservationGuard<'a> {
    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for OpReservationGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            if let Some(ref id) = self.op_id {
                self.session
                    .state
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .idempotency
                    .cancel_in_flight(id);
            }
        }
    }
}

fn step_requires_frame(step: &ActionStep) -> bool {
    matches!(
        step,
        ActionStep::Move { .. }
            | ActionStep::Click { .. }
            | ActionStep::Drag { .. }
            | ActionStep::Scroll { .. }
            | ActionStep::MouseDown { .. }
    )
}

impl ManagedSession {
    /// 执行单步结构化动作（原子占位幂等 `op_id`、代次可中断休眠、坐标精确反算与动作后观察）。
    pub fn execute_action(
        &self,
        hooks: &dyn CtlPlatformHooks,
        obs_id: Option<&str>,
        op_id: Option<&str>,
        step: &ActionStep,
        observe_after: bool,
    ) -> Result<serde_json::Value, CtlError> {
        let params_val =
            serde_json::json!({ "obs_id": obs_id, "step": step, "observe_after": observe_after });
        let params_hash = IdempotencyCache::hash_params(&params_val);
        if let Some(id) = op_id {
            let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) =
                g.idempotency
                    .lookup_or_reserve(id, params_hash, Instant::now())?
            {
                return Ok(cached);
            }
        }
        let op_guard = OpReservationGuard {
            session: self,
            op_id: op_id.map(str::to_string),
            committed: false,
        };

        let expected_gen = if step_requires_frame(step) {
            self.ensure_frame_action_ready()?
        } else {
            self.ensure_control_plane_ready()?
        };
        let pre_obs_meta = obs_id.and_then(|id| self.snapshot_obs_compare_params(id));
        let pre_seq = self.frame_sink.snapshot_meta().0;

        self.dispatch_single_step(obs_id, step, expected_gen)?;

        let post_obs = if observe_after {
            self.capture_observe_after(hooks, pre_obs_meta, pre_seq, Duration::from_millis(1000))
        } else {
            None
        };

        let result = serde_json::json!({
            "ok": true,
            "session_id": self.session_id,
            "status": "submitted",
            "observation": post_obs,
        });
        if let Some(id) = op_id {
            let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
            g.idempotency
                .insert(id.to_string(), params_hash, result.clone(), Instant::now());
        }
        op_guard.commit();
        Ok(result)
    }

    /// 执行 1~8 步动作序列（执行前 100% 静态预检，中途人工暂停/接管/纪元变更立即中止）。
    pub fn execute_batch(
        &self,
        hooks: &dyn CtlPlatformHooks,
        obs_id: &str,
        op_id: Option<&str>,
        steps: &[ActionStep],
        interval_ms: u64,
        observe_after: bool,
    ) -> Result<serde_json::Value, CtlError> {
        let params_val = serde_json::json!({
            "obs_id": obs_id,
            "steps": steps,
            "interval_ms": interval_ms,
            "observe_after": observe_after,
        });
        let params_hash = IdempotencyCache::hash_params(&params_val);
        if let Some(id) = op_id {
            let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) =
                g.idempotency
                    .lookup_or_reserve(id, params_hash, Instant::now())?
            {
                return Ok(cached);
            }
        }
        let op_guard = OpReservationGuard {
            session: self,
            op_id: op_id.map(str::to_string),
            committed: false,
        };

        let expected_gen = self.ensure_frame_action_ready()?;
        let (image_size, start_epoch, obs_meta) = {
            let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
            self.sync_observation_epoch(&mut g);
            let rec = g.observations.get_valid(obs_id, self.now_ms())?;
            let is_full = rec.source_rect.x == 0
                && rec.source_rect.y == 0
                && rec.source_rect.width == rec.source_size[0]
                && rec.source_rect.height == rec.source_size[1];
            let region = (!is_full).then_some(rec.source_rect);
            let max_edge = rec.image_size[0].max(rec.image_size[1]);
            (
                rec.image_size,
                rec.geometry_epoch,
                (rec.tile_hashes.clone(), region, max_edge),
            )
        };
        validate_batch_steps(steps, interval_ms, image_size)?;

        let pre_seq = self.frame_sink.snapshot_meta().0;
        let mut finished = 0usize;
        for (idx, step) in steps.iter().enumerate() {
            if let Err(err) = self.check_generation_still_active(expected_gen) {
                self.release_all_inputs();
                return Err(err.with_side_effect_possible(finished > 0).with_detail(
                    serde_json::json!({
                        "finished_steps": finished,
                        "stopped_at": idx,
                    }),
                ));
            }
            if self.frame_sink.snapshot_meta().1 != start_epoch {
                self.release_all_inputs();
                return Err(CtlError::new(
                    CtlErrorCode::StaleObservation,
                    "batch 执行期间画面几何已变更，已中止后续步骤",
                )
                .with_side_effect_possible(finished > 0)
                .with_detail(serde_json::json!({
                    "finished_steps": finished,
                    "stopped_at": idx,
                })));
            }
            self.dispatch_single_step(Some(obs_id), step, expected_gen)
                .map_err(|e| {
                    self.release_all_inputs();
                    let side_effect = e.side_effect_possible || finished > 0;
                    e.with_side_effect_possible(side_effect)
                        .with_detail(serde_json::json!({
                            "finished_steps": finished,
                            "stopped_at": idx,
                        }))
                })?;
            finished += 1;
            if idx + 1 < steps.len() && interval_ms > 0 {
                if let Err(err) =
                    self.interruptible_sleep(expected_gen, Duration::from_millis(interval_ms))
                {
                    self.release_all_inputs();
                    return Err(err.with_side_effect_possible(true).with_detail(
                        serde_json::json!({
                            "finished_steps": finished,
                            "stopped_at": idx + 1,
                        }),
                    ));
                }
            }
        }

        let post_obs = if observe_after {
            self.capture_observe_after(hooks, Some(obs_meta), pre_seq, Duration::from_millis(1200))
        } else {
            None
        };

        let result = serde_json::json!({
            "ok": true,
            "session_id": self.session_id,
            "finished_steps": finished,
            "observation": post_obs,
        });
        if let Some(id) = op_id {
            let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
            g.idempotency
                .insert(id.to_string(), params_hash, result.clone(), Instant::now());
        }
        op_guard.commit();
        Ok(result)
    }

    fn snapshot_obs_compare_params(
        &self,
        obs_id: &str,
    ) -> Option<(Vec<u64>, Option<PixelRect>, u32)> {
        let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_observation_epoch(&mut g);
        let rec = g.observations.get_valid(obs_id, self.now_ms()).ok()?;
        let is_full = rec.source_rect.x == 0
            && rec.source_rect.y == 0
            && rec.source_rect.width == rec.source_size[0]
            && rec.source_rect.height == rec.source_size[1];
        let region = (!is_full).then_some(rec.source_rect);
        let max_edge = rec.image_size[0].max(rec.image_size[1]);
        Some((rec.tile_hashes.clone(), region, max_edge))
    }

    fn capture_observe_after(
        &self,
        hooks: &dyn CtlPlatformHooks,
        obs_meta: Option<(Vec<u64>, Option<PixelRect>, u32)>,
        pre_seq: u64,
        timeout: Duration,
    ) -> Option<crate::observation::ObservationRecord> {
        let cap = if let Some((base_hashes, region, max_edge)) = obs_meta {
            self.frame_sink
                .wait_until_changed(hooks, &base_hashes, region, max_edge, pre_seq, timeout)
                .map(|(c, _)| c)
                .ok()
        } else {
            self.frame_sink
                .capture_png(
                    hooks,
                    None,
                    DEFAULT_MAX_EDGE,
                    None,
                    Duration::from_millis(500),
                )
                .ok()
        };
        cap.and_then(|c| self.store_capture(c).ok())
    }

    fn check_generation_still_active(&self, expected_gen: u64) -> Result<(), CtlError> {
        let current_gen = self.ensure_control_plane_ready()?;
        if current_gen != expected_gen {
            return Err(CtlError::new(
                CtlErrorCode::HumanPaused,
                "动作执行期间控制权发生变更，已立即中止",
            )
            .with_side_effect_possible(true));
        }
        Ok(())
    }

    /// 可被人工暂停/接管即时打断的分片睡眠（每 15ms 复检 `control_generation`）。
    fn interruptible_sleep(&self, expected_gen: u64, dur: Duration) -> Result<(), CtlError> {
        let deadline = Instant::now() + dur;
        while Instant::now() < deadline {
            self.check_generation_still_active(expected_gen)
                .map_err(|e| e.with_side_effect_possible(true))?;
            let rem = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(rem.min(Duration::from_millis(15)));
        }
        self.check_generation_still_active(expected_gen)
            .map_err(|e| e.with_side_effect_possible(true))
    }

    fn map_point(&self, obs_id: Option<&str>, x: u32, y: u32) -> Result<(u16, u16), CtlError> {
        let id = obs_id.ok_or_else(|| {
            CtlError::new(
                CtlErrorCode::InvalidArgs,
                "坐标类动作必须提供 --obs <observation_id>",
            )
        })?;
        let now_ms = self.now_ms();
        let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_observation_epoch(&mut g);
        let (nx, ny, _) = g.observations.map_to_normalized(id, x, y, now_ms)?;
        Ok((nx, ny))
    }

    fn dispatch_single_step(
        &self,
        obs_id: Option<&str>,
        step: &ActionStep,
        expected_gen: u64,
    ) -> Result<(), CtlError> {
        match step {
            ActionStep::Move { x, y, modifiers } => {
                let (nx, ny) = self.map_point(obs_id, *x, *y)?;
                let mods = KeyMap::parse_modifiers(modifiers)?;
                self.with_temp_modifiers(&mods, |_| {
                    self.send_mouse_move(nx, ny);
                    Ok(())
                })?;
            }
            ActionStep::Click {
                x,
                y,
                button,
                double,
                modifiers,
            } => {
                let (nx, ny) = self.map_point(obs_id, *x, *y)?;
                let mods = KeyMap::parse_modifiers(modifiers)?;
                let btn = button.to_rc();
                self.with_temp_modifiers(&mods, |_| {
                    self.send_mouse_move(nx, ny);
                    self.press_and_release_button(btn, expected_gen, Duration::from_millis(12))?;
                    if *double {
                        self.interruptible_sleep(expected_gen, Duration::from_millis(35))?;
                        self.press_and_release_button(
                            btn,
                            expected_gen,
                            Duration::from_millis(12),
                        )?;
                    }
                    Ok(())
                })?;
            }
            ActionStep::Drag {
                from_x,
                from_y,
                to_x,
                to_y,
                button,
                duration_ms,
                modifiers,
            } => {
                if *duration_ms > MAX_BATCH_PLANNED_MS {
                    return Err(CtlError::new(
                        CtlErrorCode::InvalidArgs,
                        format!("drag duration_ms 不能超过 {MAX_BATCH_PLANNED_MS}ms"),
                    ));
                }
                let (sx, sy) = self.map_point(obs_id, *from_x, *from_y)?;
                let (ex, ey) = self.map_point(obs_id, *to_x, *to_y)?;
                let mods = KeyMap::parse_modifiers(modifiers)?;
                let btn = button.to_rc();
                let steps_n = ((*duration_ms / 16).clamp(2, 60)) as u32;
                let step_sleep = Duration::from_millis((*duration_ms / u64::from(steps_n)).max(4));
                self.with_temp_modifiers(&mods, |_| {
                    self.send_mouse_move(sx, sy);
                    let already_held = self
                        .state
                        .0
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .held
                        .contains_button(btn);
                    if !already_held {
                        self.state
                            .0
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .held
                            .record_button_down(btn, Instant::now());
                        self.input.send_input(InputEvent::MouseButton {
                            button: btn,
                            pressed: true,
                        });
                    }
                    let drag_res = (|| {
                        for i in 1..=steps_n {
                            self.check_generation_still_active(expected_gen)?;
                            let t = f64::from(i) / f64::from(steps_n);
                            let cx = (f64::from(sx) + (f64::from(ex) - f64::from(sx)) * t).round()
                                as u16;
                            let cy = (f64::from(sy) + (f64::from(ey) - f64::from(sy)) * t).round()
                                as u16;
                            self.send_mouse_move(cx, cy);
                            self.interruptible_sleep(expected_gen, step_sleep)?;
                        }
                        Ok(())
                    })();
                    if !already_held {
                        self.state
                            .0
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .held
                            .record_button_up(btn);
                        self.input.send_input(InputEvent::MouseButton {
                            button: btn,
                            pressed: false,
                        });
                    }
                    drag_res
                })?;
            }
            ActionStep::Scroll {
                x,
                y,
                dx,
                dy,
                modifiers,
            } => {
                let (nx, ny) = self.map_point(obs_id, *x, *y)?;
                let mods = KeyMap::parse_modifiers(modifiers)?;
                self.with_temp_modifiers(&mods, |_| {
                    self.send_mouse_move(nx, ny);
                    if *dy != 0 {
                        self.input.send_input(InputEvent::MouseWheel {
                            delta: *dy,
                            horizontal: false,
                        });
                    }
                    if *dx != 0 {
                        self.input.send_input(InputEvent::MouseWheel {
                            delta: *dx,
                            horizontal: true,
                        });
                    }
                    Ok(())
                })?;
            }
            ActionStep::KeyPress {
                key,
                modifiers,
                duration_ms,
            } => {
                let sc = KeyMap::scancode(key).ok_or_else(|| {
                    CtlError::new(CtlErrorCode::InvalidArgs, format!("未知按键名: {key}"))
                })?;
                if *duration_ms > 5_000 {
                    return Err(CtlError::new(
                        CtlErrorCode::InvalidArgs,
                        "key_press duration_ms 必须在 0..=5000 之间",
                    ));
                }
                let mods = KeyMap::parse_modifiers(modifiers)?;
                let hold = Duration::from_millis(*duration_ms);
                self.with_temp_modifiers(&mods, |active_mask| {
                    let down_mask = active_mask | KeyMap::modifier_bit(sc);
                    self.input.send_input(InputEvent::Key {
                        scancode: sc,
                        pressed: true,
                        modifiers: down_mask,
                    });
                    let wait_res = if hold.is_zero() {
                        Ok(())
                    } else {
                        self.interruptible_sleep(expected_gen, hold)
                    };
                    self.input.send_input(InputEvent::Key {
                        scancode: sc,
                        pressed: false,
                        modifiers: active_mask,
                    });
                    wait_res
                })?;
            }
            ActionStep::Hotkey { keys, duration_ms } => {
                if keys.is_empty() || keys.len() > 5 {
                    return Err(CtlError::new(
                        CtlErrorCode::InvalidArgs,
                        "hotkey keys 数量必须在 1..=5 之间",
                    ));
                }
                if *duration_ms > 5_000 {
                    return Err(CtlError::new(
                        CtlErrorCode::InvalidArgs,
                        "hotkey duration_ms 必须在 0..=5000 之间",
                    ));
                }
                let mut codes = Vec::with_capacity(keys.len());
                for k in keys {
                    let sc = KeyMap::scancode(k).ok_or_else(|| {
                        CtlError::new(CtlErrorCode::InvalidArgs, format!("未知快捷键名: {k}"))
                    })?;
                    if codes.contains(&sc) {
                        return Err(CtlError::new(
                            CtlErrorCode::InvalidArgs,
                            format!("hotkey 包含重复按键: {k}"),
                        ));
                    }
                    codes.push(sc);
                }
                let hold = Duration::from_millis(*duration_ms);
                let mut mask = self.current_modifier_mask();
                let mut pressed_here = Vec::new();
                for &sc in &codes {
                    let already_held = self
                        .state
                        .0
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .held
                        .contains_key(sc);
                    if !already_held {
                        mask |= KeyMap::modifier_bit(sc);
                        pressed_here.push(sc);
                        self.input.send_input(InputEvent::Key {
                            scancode: sc,
                            pressed: true,
                            modifiers: mask,
                        });
                    }
                }
                let wait_res = if hold.is_zero() {
                    Ok(())
                } else {
                    self.interruptible_sleep(expected_gen, hold)
                };
                for &sc in pressed_here.iter().rev() {
                    mask &= !KeyMap::modifier_bit(sc);
                    self.input.send_input(InputEvent::Key {
                        scancode: sc,
                        pressed: false,
                        modifiers: mask,
                    });
                }
                wait_res?;
            }
            ActionStep::KeyDown { key } => {
                let sc = KeyMap::scancode(key).ok_or_else(|| {
                    CtlError::new(CtlErrorCode::InvalidArgs, format!("未知按键名: {key}"))
                })?;
                let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
                g.held.record_key_down(sc, Instant::now());
                let mask = g.held.modifier_mask();
                drop(g);
                self.input.send_input(InputEvent::Key {
                    scancode: sc,
                    pressed: true,
                    modifiers: mask,
                });
            }
            ActionStep::KeyUp { key } => {
                let sc = KeyMap::scancode(key).ok_or_else(|| {
                    CtlError::new(CtlErrorCode::InvalidArgs, format!("未知按键名: {key}"))
                })?;
                let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
                g.held.record_key_up(sc);
                let mask = g.held.modifier_mask();
                drop(g);
                self.input.send_input(InputEvent::Key {
                    scancode: sc,
                    pressed: false,
                    modifiers: mask,
                });
            }
            ActionStep::MouseDown { x, y, button } => {
                let (nx, ny) = self.map_point(obs_id, *x, *y)?;
                let btn = button.to_rc();
                self.send_mouse_move(nx, ny);
                self.state
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .held
                    .record_button_down(btn, Instant::now());
                self.input.send_input(InputEvent::MouseButton {
                    button: btn,
                    pressed: true,
                });
            }
            ActionStep::MouseUp { button } => {
                let btn = button.to_rc();
                self.state
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .held
                    .record_button_up(btn);
                self.input.send_input(InputEvent::MouseButton {
                    button: btn,
                    pressed: false,
                });
            }
            ActionStep::TypeText { text } => {
                if text.len() > 16 * 1024 {
                    return Err(CtlError::new(
                        CtlErrorCode::InvalidArgs,
                        "单次文本输入上限为 16 KiB",
                    ));
                }
                self.release_all_inputs();
                self.handle.send_window_unicode_text(0, text.clone());
            }
            ActionStep::Sleep { ms } => {
                if *ms > 5_000 {
                    return Err(CtlError::new(
                        CtlErrorCode::InvalidArgs,
                        "sleep ms 必须在 0..=5000 之间",
                    ));
                }
                self.interruptible_sleep(expected_gen, Duration::from_millis(*ms))?;
            }
        }
        self.state
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .held
            .renew(Instant::now());
        Ok(())
    }

    fn press_and_release_button(
        &self,
        btn: rc_input::MouseButton,
        expected_gen: u64,
        hold: Duration,
    ) -> Result<(), CtlError> {
        self.input.send_input(InputEvent::MouseButton {
            button: btn,
            pressed: true,
        });
        let wait_res = self.interruptible_sleep(expected_gen, hold);
        self.input.send_input(InputEvent::MouseButton {
            button: btn,
            pressed: false,
        });
        wait_res
    }

    fn send_mouse_move(&self, nx: u16, ny: u16) {
        self.state
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .agent_cursor_norm = Some([nx, ny]);
        self.input
            .send_input(InputEvent::MouseMove { x: nx, y: ny });
    }

    fn current_modifier_mask(&self) -> u8 {
        self.state
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .held
            .modifier_mask()
    }

    /// 临时按下额外修饰键并将生效的完整修饰位图传给 `body`，退出前保证逆序释放。
    fn with_temp_modifiers(
        &self,
        mods: &[u16],
        body: impl FnOnce(u8) -> Result<(), CtlError>,
    ) -> Result<(), CtlError> {
        let mut mask = self.current_modifier_mask();
        let mut pressed_here = Vec::new();
        for &sc in mods {
            let bit = KeyMap::modifier_bit(sc);
            if (mask & bit) == 0 {
                mask |= bit;
                pressed_here.push(sc);
                self.input.send_input(InputEvent::Key {
                    scancode: sc,
                    pressed: true,
                    modifiers: mask,
                });
            }
        }
        let res = body(mask);
        for &sc in pressed_here.iter().rev() {
            mask &= !KeyMap::modifier_bit(sc);
            self.input.send_input(InputEvent::Key {
                scancode: sc,
                pressed: false,
                modifiers: mask,
            });
        }
        res
    }

    /// 立即释放该会话所有持有的按键与鼠标按钮（供内部生命周期与状态切换调用）。
    pub fn release_all_inputs(&self) {
        let events = self
            .state
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .held
            .release_all();
        for ev in events {
            self.input.send_input(ev);
        }
    }

    /// Agent CLI 主动释放按键：单锁原子校验控制权仲裁与生命周期后释放全部按键（`ObserveOnly` / `HumanTakeover` / `HumanPaused` 均拒绝）。
    pub fn agent_release_all_inputs(&self) -> Result<(), CtlError> {
        let events = {
            let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
            if g.lifecycle == SessionLifecycle::Reconnecting {
                return Err(CtlError::new(
                    CtlErrorCode::SessionReconnecting,
                    "会话正在自动重连中，请稍后重试",
                ));
            }
            if g.lifecycle == SessionLifecycle::Preempted {
                return Err(CtlError::new(
                    CtlErrorCode::SessionPreempted,
                    "会话已被其他控制端接管断开",
                ));
            }
            if g.lifecycle == SessionLifecycle::Closed {
                return Err(CtlError::new(CtlErrorCode::SessionNotFound, "会话已关闭"));
            }
            if g.lifecycle != SessionLifecycle::Ready {
                return Err(CtlError::new(
                    CtlErrorCode::SessionReconnecting,
                    "会话尚未完成握手，请先执行 status --wait-ready",
                ));
            }
            g.arbiter.check_agent_write()?;
            g.held.release_all()
        };
        for ev in events {
            self.input.send_input(ev);
        }
        Ok(())
    }

    /// 本地监看页人工接管失焦释放按键：强制校验 `HumanTakeover` 与世代号，防旧事件误打断 Agent。
    pub fn viewer_release_all_inputs(&self, expected_gen: Option<u64>) -> Result<(), CtlError> {
        let events = {
            let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
            let _ = g.arbiter.check_human_write(expected_gen)?;
            g.held.release_all()
        };
        for ev in events {
            self.input.send_input(ev);
        }
        Ok(())
    }

    /// 本地监看页：人工接管期间投递原生键鼠事件（同时记入 held 追踪器，防断连卡键）。
    pub fn viewer_send_human_input(
        &self,
        expected_gen: Option<u64>,
        ev: InputEvent,
    ) -> Result<(), CtlError> {
        const KEY_SCANCODE_CAPS_LOCK: u16 = 0x003A;
        {
            let mut g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
            let _ = g.arbiter.check_human_write(expected_gen)?;
            let now = Instant::now();
            match ev {
                InputEvent::Key {
                    scancode,
                    pressed: true,
                    ..
                } if scancode != KEY_SCANCODE_CAPS_LOCK => g.held.record_key_down(scancode, now),
                InputEvent::Key {
                    scancode,
                    pressed: false,
                    ..
                } if scancode != KEY_SCANCODE_CAPS_LOCK => g.held.record_key_up(scancode),
                InputEvent::MouseButton {
                    button,
                    pressed: true,
                } => g.held.record_button_down(button, now),
                InputEvent::MouseButton {
                    button,
                    pressed: false,
                } => g.held.record_button_up(button),
                _ => g.held.renew(now),
            }
        }
        self.input.send_input(ev);
        Ok(())
    }

    /// 本地监看页：人工接管期间投递 Unicode 文本。
    pub fn viewer_send_human_text(
        &self,
        expected_gen: Option<u64>,
        text: String,
    ) -> Result<(), CtlError> {
        let g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
        let _ = g.arbiter.check_human_write(expected_gen)?;
        drop(g);
        self.handle.send_window_unicode_text(0, text);
        Ok(())
    }
}
