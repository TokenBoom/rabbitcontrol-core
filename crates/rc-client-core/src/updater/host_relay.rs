use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::display_ctrl::{self, DisplayControlMsg};

use super::host_worker::{HostWorkerEvent, RelayRxCmd};
use super::manifest::constant_time_eq_hex;
use super::queue::{
    HostUpdateGlobalLock, TempUpdateFileGuard, WorkerAliveGuard, RELAY_RX_IDLE_TIMEOUT,
};
use super::{
    encode_hex_lower, fail_status_msg, progress_to_msg, scaled_pct, UpdateProgress, UpdateStage,
    UPDATE_RELAY_CHUNK_BYTES,
};

#[allow(clippy::too_many_arguments)]
pub(super) fn run_host_relay_receiver_thread(
    cmd_rx: mpsc::Receiver<RelayRxCmd>,
    tx: mpsc::Sender<HostWorkerEvent>,
    path: PathBuf,
    target_version: String,
    expected_sha256: String,
    total_bytes: u64,
    task_gen: u64,
    request_id: u64,
    global_lock: Arc<HostUpdateGlobalLock>,
    mut alive_guard: WorkerAliveGuard,
) {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = match opts.open(&path) {
        Ok(f) => f,
        Err(err) => {
            let _ = tx.send(HostWorkerEvent::Outbound(fail_status_msg(
                request_id,
                &target_version,
                format!("创建中转临时文件失败：{err}"),
                format!("{err}"),
            )));
            alive_guard.release();
            let _ = tx.send(HostWorkerEvent::WorkerDone);
            return;
        }
    };

    let mut guard = TempUpdateFileGuard {
        file: Some(file),
        path,
    };
    let _ = tx.send(HostWorkerEvent::Outbound(
        DisplayControlMsg::UpdateChunkAck { next_offset: 0 },
    ));

    let mut received_bytes: u64 = 0;
    let mut hasher = Sha256::new();
    let mut last_status_at: Option<Instant> = None;
    let mut last_status_pct: u8 = 0;
    let mut last_activity = Instant::now();

    loop {
        if global_lock.is_cancelled(task_gen) {
            break;
        }
        let cmd = match cmd_rx.recv_timeout(Duration::from_millis(250)) {
            Ok(cmd) => {
                last_activity = Instant::now();
                cmd
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if last_activity.elapsed() >= RELAY_RX_IDLE_TIMEOUT {
                    let _ = tx.send(HostWorkerEvent::Outbound(fail_status_msg(
                        request_id,
                        &target_version,
                        "等待控制端中转安装包分块超时，已中止更新",
                        "等待控制端中转安装包分块超时",
                    )));
                    drop(guard);
                    alive_guard.release();
                    let _ = tx.send(HostWorkerEvent::WorkerDone);
                    return;
                }
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        match cmd {
            RelayRxCmd::Data {
                offset,
                data_base64,
            } => {
                if offset != received_bytes {
                    let msg = format!("中转分块偏移失序（期望 {received_bytes}，收到 {offset}）");
                    let _ = tx.send(HostWorkerEvent::Outbound(fail_status_msg(
                        request_id,
                        &target_version,
                        msg.clone(),
                        msg,
                    )));
                    drop(guard);
                    alive_guard.release();
                    let _ = tx.send(HostWorkerEvent::WorkerDone);
                    return;
                }
                let Some(bytes) = display_ctrl::base64_decode(&data_base64) else {
                    let _ = tx.send(HostWorkerEvent::Outbound(fail_status_msg(
                        request_id,
                        &target_version,
                        "中转分块 Base64 解码失败",
                        "中转分块 Base64 解码失败",
                    )));
                    drop(guard);
                    alive_guard.release();
                    let _ = tx.send(HostWorkerEvent::WorkerDone);
                    return;
                };
                if bytes.is_empty() || bytes.len() > UPDATE_RELAY_CHUNK_BYTES {
                    let _ = tx.send(HostWorkerEvent::Outbound(fail_status_msg(
                        request_id,
                        &target_version,
                        "中转分块大小超出限制",
                        "中转分块大小超出限制",
                    )));
                    drop(guard);
                    alive_guard.release();
                    let _ = tx.send(HostWorkerEvent::WorkerDone);
                    return;
                }
                if received_bytes.saturating_add(bytes.len() as u64) > total_bytes {
                    let _ = tx.send(HostWorkerEvent::Outbound(fail_status_msg(
                        request_id,
                        &target_version,
                        "中转分块总字节超出声明大小",
                        "中转分块总字节超出声明大小",
                    )));
                    drop(guard);
                    alive_guard.release();
                    let _ = tx.send(HostWorkerEvent::WorkerDone);
                    return;
                }
                if let Some(ref mut f) = guard.file {
                    if let Err(err) = f.write_all(&bytes) {
                        let _ = tx.send(HostWorkerEvent::Outbound(fail_status_msg(
                            request_id,
                            &target_version,
                            format!("写入中转安装包失败：{err}"),
                            format!("{err}"),
                        )));
                        drop(guard);
                        alive_guard.release();
                        let _ = tx.send(HostWorkerEvent::WorkerDone);
                        return;
                    }
                }
                hasher.update(&bytes);
                received_bytes = received_bytes.saturating_add(bytes.len() as u64);

                let _ = tx.send(HostWorkerEvent::Outbound(
                    DisplayControlMsg::UpdateChunkAck {
                        next_offset: received_bytes,
                    },
                ));

                let pct = scaled_pct(received_bytes, total_bytes, 90).max(last_status_pct);
                let due = last_status_at.is_none_or(|t| t.elapsed() >= Duration::from_millis(250));
                if due || pct >= last_status_pct.saturating_add(5) || received_bytes == total_bytes
                {
                    last_status_at = Some(Instant::now());
                    last_status_pct = pct;
                    let _ = tx.send(HostWorkerEvent::Outbound(progress_to_msg(
                        UpdateProgress {
                            stage: UpdateStage::Relaying,
                            progress_pct: pct,
                            downloaded_bytes: received_bytes,
                            total_bytes,
                            target_version: target_version.clone(),
                            message: format!("正在接收控制端中转安装包 v{target_version}…"),
                            need_controller_relay: false,
                            error: None,
                        },
                        request_id,
                    )));
                }
            }
            RelayRxCmd::End => {
                if received_bytes != total_bytes {
                    let _ = tx.send(HostWorkerEvent::Outbound(fail_status_msg(
                        request_id,
                        &target_version,
                        format!("中转安装包接收不完整（{received_bytes}/{total_bytes} 字节）"),
                        "中转安装包接收不完整",
                    )));
                    drop(guard);
                    alive_guard.release();
                    let _ = tx.send(HostWorkerEvent::WorkerDone);
                    return;
                }
                if let Some(ref mut f) = guard.file {
                    if let Err(err) = f.sync_all() {
                        let _ = tx.send(HostWorkerEvent::Outbound(fail_status_msg(
                            request_id,
                            &target_version,
                            format!("落盘中转安装包失败：{err}"),
                            format!("{err}"),
                        )));
                        drop(guard);
                        alive_guard.release();
                        let _ = tx.send(HostWorkerEvent::WorkerDone);
                        return;
                    }
                }
                // 先关闭文件句柄，再做最终哈希与安装（保证 Windows / APFS 安全打开和清理）。
                guard.close_file();
                let actual_hex = encode_hex_lower(&hasher.finalize());
                if !constant_time_eq_hex(&actual_hex, &expected_sha256) {
                    let _ = tx.send(HostWorkerEvent::Outbound(fail_status_msg(
                        request_id,
                        &target_version,
                        "中转安装包 SHA-256 校验失败，已自动清理",
                        "中转安装包 SHA-256 校验失败",
                    )));
                    drop(guard);
                    alive_guard.release();
                    let _ = tx.send(HostWorkerEvent::WorkerDone);
                    return;
                }
                if !global_lock.try_enter_installing(task_gen) {
                    drop(guard);
                    alive_guard.release();
                    let _ = tx.send(HostWorkerEvent::WorkerDone);
                    return;
                }
                run_host_install_and_report(
                    &tx,
                    &guard.path,
                    &expected_sha256,
                    &target_version,
                    request_id,
                );
                drop(guard);
                alive_guard.release();
                let _ = tx.send(HostWorkerEvent::WorkerDone);
                return;
            }
            RelayRxCmd::Abort => {
                // 控制端主动中止中转且已在本地发出 Failed，此处静默清理临时文件并释放锁，不回声冗余 Failed。
                drop(guard);
                alive_guard.release();
                let _ = tx.send(HostWorkerEvent::WorkerDone);
                return;
            }
        }
    }
    drop(guard);
    alive_guard.release();
    let _ = tx.send(HostWorkerEvent::WorkerDone);
}

pub(super) fn run_host_install_and_report(
    tx: &mpsc::Sender<HostWorkerEvent>,
    pkg_path: &Path,
    expected_sha256: &str,
    target_version: &str,
    request_id: u64,
) {
    let _ = tx.send(HostWorkerEvent::Outbound(progress_to_msg(
        UpdateProgress {
            stage: UpdateStage::Installing,
            progress_pct: 95,
            downloaded_bytes: 0,
            total_bytes: 0,
            target_version: target_version.to_string(),
            message: format!("SHA-256 与签名校验中，正在安装 v{target_version}…"),
            need_controller_relay: false,
            error: None,
        },
        request_id,
    )));
    if let Err(err) = super::verify::run_registered_update_package_verifier(
        pkg_path,
        expected_sha256,
        target_version,
    ) {
        let _ = fs::remove_file(pkg_path);
        let _ = tx.send(HostWorkerEvent::Outbound(fail_status_msg(
            request_id,
            target_version,
            format!("更新包签名校验失败：{err}"),
            err,
        )));
        return;
    }
    let res = crate::platform::install_verified_update(pkg_path, expected_sha256, true, true);
    let _ = fs::remove_file(pkg_path);
    match res {
        Ok(()) => {
            let _ = tx.send(HostWorkerEvent::Outbound(progress_to_msg(
                UpdateProgress {
                    stage: UpdateStage::Restarting,
                    progress_pct: 100,
                    downloaded_bytes: 0,
                    total_bytes: 0,
                    target_version: target_version.to_string(),
                    message: format!("v{target_version} 安装完成，被控端正在重启并准备自动重连…"),
                    need_controller_relay: false,
                    error: None,
                },
                request_id,
            )));
        }
        Err(err) => {
            let _ = tx.send(HostWorkerEvent::Outbound(fail_status_msg(
                request_id,
                target_version,
                format!("被控端安装更新失败：{err}"),
                err,
            )));
        }
    }
}
