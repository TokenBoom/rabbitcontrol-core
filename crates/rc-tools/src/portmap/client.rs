use std::collections::{BTreeMap, VecDeque};
use std::io::{ErrorKind, Read};
use std::net::Shutdown;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use super::listener::{
    spawn_listener, ClientConn, ClientConnEvent, ClientConnState, ClientListenerEvent, ClientRule,
    ListenerHandle, ReapedClientWorker,
};
use super::tunnel::{
    send_cancellable, tcp_writer_loop, validate_target_addr, SendWindow, CLIENT_PENDING_TIMEOUT,
    EVENT_CHANNEL_CAP, INITIAL_CONN_WINDOW_BYTES, IO_POLL_TIMEOUT, MAX_CLIENT_PENDING_CONNS,
    MAX_OUTGOING_FRAMES, TCP_WRITE_TIMEOUT, WRITE_CHANNEL_CAP,
};
use super::wire::{PortMapRuleSnapshot, PortMapStatus, PortMapWireMsg, PORTMAP_CHUNK_SIZE};

/// 控制端（Client）TCP 端口映射引擎。
///
/// 管理端口映射规则生命周期、本地 `127.0.0.1:<local_port>` 监听器、活跃连接及流量统计。
/// 析构时自动关闭全部监听线程与代理连接线程。
pub struct PortMapClientEngine {
    next_rule_id: u64,
    next_conn_id: u64,
    rules: BTreeMap<u64, ClientRule>,
    pub(super) conns: BTreeMap<u64, ClientConn>,
    pub(super) outgoing: VecDeque<Vec<u8>>,
    pub(super) pending_accepted: VecDeque<ClientListenerEvent>,
    reaper: Vec<ReapedClientWorker>,
    listener_tx: SyncSender<ClientListenerEvent>,
    pub(super) listener_rx: Option<Receiver<ClientListenerEvent>>,
    pub(super) listener_errors: Arc<Mutex<Vec<(u64, String)>>>,
    pub(super) conn_tx: SyncSender<ClientConnEvent>,
    conn_rx: Option<Receiver<ClientConnEvent>>,
}

impl Default for PortMapClientEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl PortMapClientEngine {
    /// 创建新的控制端 TCP 端口映射引擎。
    pub fn new() -> Self {
        let (listener_tx, listener_rx) = mpsc::sync_channel(128);
        let (conn_tx, conn_rx) = mpsc::sync_channel(EVENT_CHANNEL_CAP);
        Self {
            next_rule_id: 1,
            next_conn_id: 1,
            rules: BTreeMap::new(),
            conns: BTreeMap::new(),
            outgoing: VecDeque::new(),
            pending_accepted: VecDeque::new(),
            reaper: Vec::new(),
            listener_tx,
            listener_rx: Some(listener_rx),
            listener_errors: Arc::new(Mutex::new(Vec::new())),
            conn_tx,
            conn_rx: Some(conn_rx),
        }
    }

    fn prune_reaper(&mut self) {
        self.reaper.retain(|w| !w.handle.is_finished());
    }

    fn enqueue(&mut self, msg: &PortMapWireMsg) {
        if let Ok(frame) = msg.encode() {
            self.outgoing.push_back(frame);
        }
    }

    /// 添加一条端口映射规则并立即尝试绑定 `127.0.0.1:<local_port>`。
    ///
    /// 参数校验失败（含本地端口已被已有规则占用）返回 `Err`；若参数合法但本地端口被外部进程占用，
    /// 仍会记录该规则且状态置为 [`PortMapStatus::Fail`] 并写入具体 `error`。
    pub fn add_rule(
        &mut self,
        name: String,
        local_port: u16,
        target_addr: String,
        target_port: u16,
    ) -> Result<PortMapRuleSnapshot, String> {
        self.add_rule_with_enabled(name, local_port, target_addr, target_port, true)
    }

    /// 添加一条端口映射规则并指定初始启用状态；`enabled == false` 时仅登记规则而不绑定本地端口。
    pub fn add_rule_with_enabled(
        &mut self,
        name: String,
        local_port: u16,
        target_addr: String,
        target_port: u16,
        enabled: bool,
    ) -> Result<PortMapRuleSnapshot, String> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err("rule name must not be empty".to_string());
        }
        if local_port == 0 {
            return Err("local_port must be in 1..=65535".to_string());
        }
        if self
            .rules
            .values()
            .any(|r| r.snapshot.local_port == local_port)
        {
            return Err("本地端口已被其他规则占用".to_string());
        }
        if !validate_target_addr(&target_addr) {
            return Err("target_addr is invalid".to_string());
        }
        if target_port == 0 {
            return Err("target_port must be in 1..=65535".to_string());
        }

        let id = self.next_rule_id;
        self.next_rule_id = self.next_rule_id.saturating_add(1);

        let (listener, status, error) = if enabled {
            match self.spawn_listener(id, local_port) {
                Ok(handle) => (Some(handle), PortMapStatus::Ok, None),
                Err(err) => (None, PortMapStatus::Fail, Some(err)),
            }
        } else {
            (None, PortMapStatus::Pending, None)
        };

        let snapshot = PortMapRuleSnapshot {
            id,
            name: trimmed_name.to_string(),
            local_port,
            target_addr,
            target_port,
            enabled,
            status,
            active_conns: 0,
            bytes_tx: 0,
            bytes_rx: 0,
            error,
        };
        let ret = snapshot.clone();
        self.rules.insert(id, ClientRule { snapshot, listener });
        Ok(ret)
    }

    /// 启用或禁用指定规则；禁用时停止本地监听、丢弃该规则积压连接并关闭所有活跃连接。
    pub fn set_rule_enabled(
        &mut self,
        id: u64,
        enabled: bool,
    ) -> Result<PortMapRuleSnapshot, String> {
        if !self.rules.contains_key(&id) {
            return Err(format!("portmap rule {id} not found"));
        }

        if !enabled {
            if let Some(rule) = self.rules.get_mut(&id) {
                if let Some(mut l) = rule.listener.take() {
                    l.stop_and_join();
                }
                rule.snapshot.enabled = false;
                rule.snapshot.status = PortMapStatus::Pending;
                rule.snapshot.error = None;
            }
            self.discard_queued_accepted_for_rule(id);
            self.close_rule_connections(id);
            return Ok(self.rules[&id].snapshot.clone());
        }

        let (local_port, already_listening) = {
            let rule = &self.rules[&id];
            (rule.snapshot.local_port, rule.listener.is_some())
        };

        if !already_listening {
            match self.spawn_listener(id, local_port) {
                Ok(handle) => {
                    if let Some(rule) = self.rules.get_mut(&id) {
                        rule.listener = Some(handle);
                        rule.snapshot.enabled = true;
                        rule.snapshot.status = PortMapStatus::Ok;
                        rule.snapshot.error = None;
                    }
                }
                Err(err) => {
                    if let Some(rule) = self.rules.get_mut(&id) {
                        rule.snapshot.enabled = true;
                        rule.snapshot.status = PortMapStatus::Fail;
                        rule.snapshot.error = Some(err);
                    }
                }
            }
        } else if let Some(rule) = self.rules.get_mut(&id) {
            rule.snapshot.enabled = true;
            rule.snapshot.status = PortMapStatus::Ok;
            rule.snapshot.error = None;
        }

        Ok(self.rules[&id].snapshot.clone())
    }

    /// 删除指定规则，释放本地监听端口、丢弃积压连接并关闭所有关联连接。
    pub fn delete_rule(&mut self, id: u64) -> Result<(), String> {
        let Some(mut rule) = self.rules.remove(&id) else {
            return Err(format!("portmap rule {id} not found"));
        };
        if let Some(mut l) = rule.listener.take() {
            l.stop_and_join();
        }
        self.discard_queued_accepted_for_rule(id);
        self.close_rule_connections(id);
        Ok(())
    }

    /// 列出全部端口映射规则快照（按 ID 升序）。
    pub fn list_rules(&self) -> Vec<PortMapRuleSnapshot> {
        self.rules.values().map(|r| r.snapshot.clone()).collect()
    }

    fn discard_queued_accepted_for_rule(&mut self, rule_id: u64) {
        if let Some(rx) = &self.listener_rx {
            while let Ok(ev) = rx.try_recv() {
                self.pending_accepted.push_back(ev);
            }
        }
        let mut kept = VecDeque::with_capacity(self.pending_accepted.len());
        while let Some(ev) = self.pending_accepted.pop_front() {
            match ev {
                ClientListenerEvent::Accepted {
                    rule_id: rid,
                    stream,
                } if rid == rule_id => {
                    let _ = stream.shutdown(Shutdown::Both);
                }
                other => kept.push_back(other),
            }
        }
        self.pending_accepted = kept;
        let mut errors = self
            .listener_errors
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        errors.retain(|(rid, _)| *rid != rule_id);
    }

    fn spawn_listener(&self, rule_id: u64, local_port: u16) -> Result<ListenerHandle, String> {
        spawn_listener(
            self.listener_tx.clone(),
            Arc::clone(&self.listener_errors),
            rule_id,
            local_port,
        )
    }

    fn close_rule_connections(&mut self, rule_id: u64) {
        let ids: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, c)| c.rule_id == rule_id)
            .map(|(&cid, _)| cid)
            .collect();
        for cid in ids {
            if let Some(mut conn) = self.conns.remove(&cid) {
                conn.abort_and_reap(&mut self.reaper);
            }
            self.enqueue(&PortMapWireMsg::ConnClose { conn_id: cid });
        }
        if let Some(rule) = self.rules.get_mut(&rule_id) {
            rule.snapshot.active_conns = 0;
        }
    }

    fn expire_stale_pending_conns(&mut self) -> bool {
        let expired: Vec<u64> = self
            .conns
            .iter()
            .filter_map(|(&cid, conn)| match &conn.state {
                ClientConnState::Pending { created_at, .. }
                    if created_at.elapsed() >= CLIENT_PENDING_TIMEOUT =>
                {
                    Some(cid)
                }
                _ => None,
            })
            .collect();

        if expired.is_empty() {
            return false;
        }

        for cid in expired {
            if let Some(mut conn) = self.conns.remove(&cid) {
                let rule_id = conn.rule_id;
                conn.abort_and_reap(&mut self.reaper);
                if let Some(rule) = self.rules.get_mut(&rule_id) {
                    rule.snapshot.active_conns = rule.snapshot.active_conns.saturating_sub(1);
                }
                self.enqueue(&PortMapWireMsg::ConnClose { conn_id: cid });
            }
        }
        true
    }

    pub(super) fn drain_internal_events(&mut self) -> bool {
        self.prune_reaper();
        let mut changed = self.expire_stale_pending_conns();

        // 致命监听错误独立于 MAX_OUTGOING_FRAMES 背压队列，始终无条件排空并上报 Fail 状态。
        let fatal_errors: Vec<(u64, String)> = {
            let mut guard = self
                .listener_errors
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for (rule_id, err) in fatal_errors {
            if let Some(rule) = self.rules.get_mut(&rule_id) {
                if rule.snapshot.enabled {
                    if let Some(mut l) = rule.listener.take() {
                        l.stop_and_join();
                    }
                    rule.snapshot.status = PortMapStatus::Fail;
                    rule.snapshot.error = Some(err);
                    changed = true;
                }
            }
        }

        while self.outgoing.len() < MAX_OUTGOING_FRAMES {
            let ev = if let Some(ev) = self.pending_accepted.pop_front() {
                ev
            } else if let Some(rx) = &self.listener_rx {
                match rx.try_recv() {
                    Ok(ev) => ev,
                    Err(_) => break,
                }
            } else {
                break;
            };

            let ClientListenerEvent::Accepted { rule_id, stream } = ev;
            let pending_count = self
                .conns
                .values()
                .filter(|c| matches!(c.state, ClientConnState::Pending { .. }))
                .count();
            if pending_count >= MAX_CLIENT_PENDING_CONNS {
                let _ = stream.shutdown(Shutdown::Both);
                continue;
            }

            let target_info = self.rules.get_mut(&rule_id).and_then(|rule| {
                if !rule.snapshot.enabled {
                    return None;
                }
                rule.snapshot.active_conns = rule.snapshot.active_conns.saturating_add(1);
                Some((rule.snapshot.target_addr.clone(), rule.snapshot.target_port))
            });
            let Some((target_addr, target_port)) = target_info else {
                let _ = stream.shutdown(Shutdown::Both);
                continue;
            };

            let conn_id = self.next_conn_id;
            self.next_conn_id = self.next_conn_id.saturating_add(1);
            self.conns.insert(
                conn_id,
                ClientConn {
                    rule_id,
                    state: ClientConnState::Pending {
                        stream,
                        created_at: Instant::now(),
                    },
                },
            );
            self.enqueue(&PortMapWireMsg::ConnOpen {
                conn_id,
                rule_id,
                target_addr,
                target_port,
            });
            changed = true;
        }

        if let Some(rx) = self.conn_rx.take() {
            while self.outgoing.len() < MAX_OUTGOING_FRAMES {
                let Ok(ev) = rx.try_recv() else {
                    break;
                };
                match ev {
                    ClientConnEvent::Data { conn_id, data } => {
                        if let Some(conn) = self.conns.get(&conn_id) {
                            let rule_id = conn.rule_id;
                            if let Some(rule) = self.rules.get_mut(&rule_id) {
                                rule.snapshot.bytes_tx =
                                    rule.snapshot.bytes_tx.saturating_add(data.len() as u64);
                                changed = true;
                            }
                            self.enqueue(&PortMapWireMsg::ConnData { conn_id, data });
                        }
                    }
                    ClientConnEvent::HalfClose { conn_id } => {
                        let mut should_send = false;
                        let mut both_eof = false;
                        if let Some(conn) = self.conns.get_mut(&conn_id) {
                            if let ClientConnState::Active {
                                local_eof,
                                remote_eof,
                                ..
                            } = &mut conn.state
                            {
                                if !*local_eof {
                                    *local_eof = true;
                                    should_send = true;
                                    both_eof = *local_eof && *remote_eof;
                                }
                            }
                        }
                        if should_send {
                            self.enqueue(&PortMapWireMsg::ConnHalfClose { conn_id });
                        }
                        if both_eof {
                            if let Some(mut conn) = self.conns.remove(&conn_id) {
                                let rule_id = conn.rule_id;
                                conn.finish_graceful_and_reap(&mut self.reaper);
                                if let Some(rule) = self.rules.get_mut(&rule_id) {
                                    rule.snapshot.active_conns =
                                        rule.snapshot.active_conns.saturating_sub(1);
                                    changed = true;
                                }
                            }
                        }
                    }
                    ClientConnEvent::Window {
                        conn_id,
                        delta_bytes,
                    } => {
                        if self.conns.contains_key(&conn_id) {
                            self.enqueue(&PortMapWireMsg::ConnWindow {
                                conn_id,
                                delta_bytes,
                            });
                        }
                    }
                    ClientConnEvent::Closed { conn_id } => {
                        if let Some(mut conn) = self.conns.remove(&conn_id) {
                            let rule_id = conn.rule_id;
                            conn.abort_and_reap(&mut self.reaper);
                            if let Some(rule) = self.rules.get_mut(&rule_id) {
                                rule.snapshot.active_conns =
                                    rule.snapshot.active_conns.saturating_sub(1);
                                changed = true;
                            }
                            self.enqueue(&PortMapWireMsg::ConnClose { conn_id });
                        }
                    }
                }
            }
            self.conn_rx = Some(rx);
        }

        changed
    }

    /// 处理一条来自被控端的线帧；若任意规则状态、错误或流量计数变化则返回 `true`。
    pub fn handle_incoming(&mut self, frame: &[u8]) -> bool {
        let mut changed = self.drain_internal_events();
        let msg = match PortMapWireMsg::decode(frame) {
            Ok(m) => m,
            Err(_) => return changed,
        };

        match msg {
            PortMapWireMsg::ConnReady { conn_id, .. } => {
                // PM-5: 使用本地 conn.rule_id 作为权威规则 ID，不信任远端字段。
                if let Some(auth_rule_id) = self.activate_pending_conn(conn_id) {
                    if let Some(rule) = self.rules.get_mut(&auth_rule_id) {
                        if rule.listener.is_some() {
                            rule.snapshot.status = PortMapStatus::Ok;
                            rule.snapshot.error = None;
                        }
                    }
                    changed = true;
                }
            }
            PortMapWireMsg::ConnError {
                conn_id, message, ..
            } => {
                // PM-5: 忽略未知或已关闭 conn_id 的迟到 ConnError，防止污染规则错误状态。
                if let Some(mut conn) = self.conns.remove(&conn_id) {
                    conn.abort_and_reap(&mut self.reaper);
                    if let Some(rule) = self.rules.get_mut(&conn.rule_id) {
                        rule.snapshot.active_conns = rule.snapshot.active_conns.saturating_sub(1);
                        rule.snapshot.error = Some(message);
                        changed = true;
                    }
                }
            }
            PortMapWireMsg::ConnData { conn_id, data } => {
                let mut broken_rule: Option<(u64, Option<&'static str>)> = None;
                let data_len = data.len() as u64;
                if let Some(conn) = self.conns.get(&conn_id) {
                    let rule_id = conn.rule_id;
                    if let ClientConnState::Active {
                        write_tx: Some(tx), ..
                    } = &conn.state
                    {
                        match tx.try_send(data) {
                            Ok(()) => {
                                if let Some(rule) = self.rules.get_mut(&rule_id) {
                                    rule.snapshot.bytes_rx =
                                        rule.snapshot.bytes_rx.saturating_add(data_len);
                                    changed = true;
                                }
                            }
                            Err(TrySendError::Disconnected(_)) => {
                                broken_rule = Some((rule_id, None));
                            }
                            Err(TrySendError::Full(_)) => {
                                broken_rule = Some((rule_id, Some("local write queue full")));
                            }
                        }
                    }
                }
                if let Some((rule_id, err_msg)) = broken_rule {
                    if let Some(mut conn) = self.conns.remove(&conn_id) {
                        conn.abort_and_reap(&mut self.reaper);
                    }
                    if let Some(rule) = self.rules.get_mut(&rule_id) {
                        rule.snapshot.active_conns = rule.snapshot.active_conns.saturating_sub(1);
                        if let Some(msg) = err_msg {
                            rule.snapshot.error = Some(msg.to_string());
                        }
                        changed = true;
                    }
                    self.enqueue(&PortMapWireMsg::ConnClose { conn_id });
                }
            }
            PortMapWireMsg::ConnHalfClose { conn_id } => {
                let mut teardown_graceful = false;
                let mut teardown_pending = false;
                if let Some(conn) = self.conns.get_mut(&conn_id) {
                    match &mut conn.state {
                        ClientConnState::Active {
                            write_tx,
                            local_eof,
                            remote_eof,
                            ..
                        } => {
                            *remote_eof = true;
                            write_tx.take();
                            teardown_graceful = *local_eof && *remote_eof;
                        }
                        ClientConnState::Pending { .. } => {
                            teardown_pending = true;
                        }
                    }
                }
                if teardown_graceful {
                    if let Some(mut conn) = self.conns.remove(&conn_id) {
                        let rule_id = conn.rule_id;
                        conn.finish_graceful_and_reap(&mut self.reaper);
                        if let Some(rule) = self.rules.get_mut(&rule_id) {
                            rule.snapshot.active_conns =
                                rule.snapshot.active_conns.saturating_sub(1);
                            changed = true;
                        }
                    }
                } else if teardown_pending {
                    if let Some(mut conn) = self.conns.remove(&conn_id) {
                        let rule_id = conn.rule_id;
                        conn.abort_and_reap(&mut self.reaper);
                        if let Some(rule) = self.rules.get_mut(&rule_id) {
                            rule.snapshot.active_conns =
                                rule.snapshot.active_conns.saturating_sub(1);
                            changed = true;
                        }
                    }
                }
            }
            PortMapWireMsg::ConnWindow {
                conn_id,
                delta_bytes,
            } => {
                if delta_bytes > 0 {
                    if let Some(conn) = self.conns.get(&conn_id) {
                        if let ClientConnState::Active { send_window, .. } = &conn.state {
                            send_window.add_credit(delta_bytes);
                        }
                    }
                }
            }
            PortMapWireMsg::ConnClose { conn_id } => {
                if let Some(mut conn) = self.conns.remove(&conn_id) {
                    let rule_id = conn.rule_id;
                    conn.abort_and_reap(&mut self.reaper);
                    if let Some(rule) = self.rules.get_mut(&rule_id) {
                        rule.snapshot.active_conns = rule.snapshot.active_conns.saturating_sub(1);
                        changed = true;
                    }
                }
            }
            // Client 忽略主机侧专用上行帧。
            PortMapWireMsg::ConnOpen { .. } => {}
        }

        changed
    }

    fn activate_pending_conn(&mut self, conn_id: u64) -> Option<u64> {
        let conn = self.conns.remove(&conn_id)?;
        let rule_id = conn.rule_id;
        let stream = match conn.state {
            ClientConnState::Pending { stream, .. } => stream,
            active @ ClientConnState::Active { .. } => {
                self.conns.insert(
                    conn_id,
                    ClientConn {
                        rule_id,
                        state: active,
                    },
                );
                return None;
            }
        };

        let _ = stream.set_nonblocking(false);
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(IO_POLL_TIMEOUT));

        let Ok(writer_stream) = stream.try_clone() else {
            let _ = stream.shutdown(Shutdown::Both);
            if let Some(rule) = self.rules.get_mut(&rule_id) {
                rule.snapshot.active_conns = rule.snapshot.active_conns.saturating_sub(1);
            }
            self.enqueue(&PortMapWireMsg::ConnClose { conn_id });
            return None;
        };
        let _ = writer_stream.set_write_timeout(Some(TCP_WRITE_TIMEOUT));
        let Ok(shutdown_stream) = stream.try_clone() else {
            let _ = stream.shutdown(Shutdown::Both);
            if let Some(rule) = self.rules.get_mut(&rule_id) {
                rule.snapshot.active_conns = rule.snapshot.active_conns.saturating_sub(1);
            }
            self.enqueue(&PortMapWireMsg::ConnClose { conn_id });
            return None;
        };

        let abort = Arc::new(AtomicBool::new(false));
        let send_window = Arc::new(SendWindow::new(INITIAL_CONN_WINDOW_BYTES));
        let (write_tx, write_rx) = mpsc::sync_channel::<Vec<u8>>(WRITE_CHANNEL_CAP);

        let r_abort = Arc::clone(&abort);
        let r_window = Arc::clone(&send_window);
        let r_tx = self.conn_tx.clone();
        let reader_handle = match thread::Builder::new()
            .name(format!("rc-pm-cr-{conn_id}"))
            .spawn(move || {
                let mut read_stream = stream;
                let mut buf = vec![0u8; PORTMAP_CHUNK_SIZE];
                let mut clean_eof = false;
                while !r_abort.load(Ordering::Acquire) {
                    let budget = r_window.wait_for_budget(PORTMAP_CHUNK_SIZE, &r_abort);
                    if budget == 0 {
                        break;
                    }
                    match read_stream.read(&mut buf[..budget]) {
                        Ok(0) => {
                            clean_eof = true;
                            break;
                        }
                        Ok(n) => {
                            r_window.consume(n);
                            if !send_cancellable(
                                &r_tx,
                                ClientConnEvent::Data {
                                    conn_id,
                                    data: buf[..n].to_vec(),
                                },
                                &r_abort,
                            ) {
                                break;
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                ErrorKind::WouldBlock
                                    | ErrorKind::TimedOut
                                    | ErrorKind::Interrupted
                            ) => {}
                        Err(_) => break,
                    }
                }
                if !r_abort.load(Ordering::Acquire) {
                    if clean_eof {
                        let _ = send_cancellable(
                            &r_tx,
                            ClientConnEvent::HalfClose { conn_id },
                            &r_abort,
                        );
                    } else {
                        let _ =
                            send_cancellable(&r_tx, ClientConnEvent::Closed { conn_id }, &r_abort);
                    }
                }
            }) {
            Ok(h) => h,
            Err(e) => {
                let _ = shutdown_stream.shutdown(Shutdown::Both);
                if let Some(rule) = self.rules.get_mut(&rule_id) {
                    rule.snapshot.active_conns = rule.snapshot.active_conns.saturating_sub(1);
                    rule.snapshot.error = Some(format!("failed to spawn local reader thread: {e}"));
                }
                self.enqueue(&PortMapWireMsg::ConnClose { conn_id });
                return None;
            }
        };

        let w_abort = Arc::clone(&abort);
        let w_tx = self.conn_tx.clone();
        let writer_handle = match thread::Builder::new()
            .name(format!("rc-pm-cw-{conn_id}"))
            .spawn(move || {
                let w_abort_cb = Arc::clone(&w_abort);
                let clean = tcp_writer_loop(writer_stream, write_rx, w_abort, |delta_bytes| {
                    send_cancellable(
                        &w_tx,
                        ClientConnEvent::Window {
                            conn_id,
                            delta_bytes,
                        },
                        &w_abort_cb,
                    )
                });
                if !clean && !w_abort_cb.load(Ordering::Acquire) {
                    let _ =
                        send_cancellable(&w_tx, ClientConnEvent::Closed { conn_id }, &w_abort_cb);
                }
            }) {
            Ok(h) => h,
            Err(e) => {
                abort.store(true, Ordering::Release);
                send_window.notify_all();
                let _ = shutdown_stream.shutdown(Shutdown::Both);
                let _ = reader_handle.join();
                if let Some(rule) = self.rules.get_mut(&rule_id) {
                    rule.snapshot.active_conns = rule.snapshot.active_conns.saturating_sub(1);
                    rule.snapshot.error = Some(format!("failed to spawn local writer thread: {e}"));
                }
                self.enqueue(&PortMapWireMsg::ConnClose { conn_id });
                return None;
            }
        };

        self.conns.insert(
            conn_id,
            ClientConn {
                rule_id,
                state: ClientConnState::Active {
                    abort,
                    send_window,
                    shutdown_stream,
                    write_tx: Some(write_tx),
                    reader_thread: Some(reader_handle),
                    writer_thread: Some(writer_handle),
                    local_eof: false,
                    remote_eof: false,
                },
            },
        );
        Some(rule_id)
    }

    /// 轮询本地监听器与代理连接事件，最多返回 `max_frames` 个待发线帧。
    pub fn poll_outgoing(&mut self, max_frames: usize) -> Vec<Vec<u8>> {
        let _ = self.drain_internal_events();
        if max_frames == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(max_frames.min(self.outgoing.len()));
        while out.len() < max_frames {
            let Some(frame) = self.outgoing.pop_front() else {
                break;
            };
            out.push(frame);
        }
        out
    }
}

impl Drop for PortMapClientEngine {
    fn drop(&mut self) {
        // 先丢弃事件接收端，确保任何阻塞在 `send` 的监听/读取线程立刻返回。
        self.listener_rx.take();
        self.conn_rx.take();

        let rules = std::mem::take(&mut self.rules);
        for (_, mut rule) in rules {
            if let Some(mut l) = rule.listener.take() {
                l.stop_and_join();
            }
        }
        let conns = std::mem::take(&mut self.conns);
        for (_, mut conn) in conns {
            conn.abort_and_reap(&mut self.reaper);
        }
        for worker in std::mem::take(&mut self.reaper) {
            worker.force_abort_and_join();
        }
    }
}
