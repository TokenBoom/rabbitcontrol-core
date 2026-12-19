//! 跨平台统一 CLI 调度执行器（自动拉起守护进程、JSON stdout、语义退出码）。

pub mod args;

pub use args::{Cli, CliButton, ClipboardCmd, Command, DaemonCmd, FilesCmd, SkillCmd};

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use zeroize::Zeroize;

use crate::daemon::DaemonRuntime;
use crate::error::{CtlError, CtlErrorCode};
use crate::hooks::{CredentialSlot, CtlPlatformHooks};
use crate::input_engine::ActionStep;
use crate::ipc::{
    load_or_create_ipc_secret, DaemonRequest, IpcEnvelope, IpcResponse, LocalIpcTransport,
};
use crate::observation::PixelRect;
use crate::pool::{validate_alias, CredentialSource, DeviceBook, DeviceBookEntry};
use crate::skill::{default_skill_dir, install_skill, BUILTIN_SKILL_MD};

/// 统一 CLI 主入口（供 macOS `rcctl` 与 Windows `rcctl.exe` 的 `main()` 直接调用）。
pub fn run_cli(
    hooks: Arc<dyn CtlPlatformHooks>,
    transport: Arc<dyn LocalIpcTransport>,
) -> ExitCode {
    let cli = Cli::parse();
    ExitCode::from(run_parsed_cli(cli, hooks, transport))
}

/// 解析显式参数迭代器并执行 CLI，返回语义化退出码（供自动化测试复用）。
pub fn run_cli_from<I, T>(
    args: I,
    hooks: Arc<dyn CtlPlatformHooks>,
    transport: Arc<dyn LocalIpcTransport>,
) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    match Cli::try_parse_from(args) {
        Ok(cli) => run_parsed_cli(cli, hooks, transport),
        Err(_) => CtlErrorCode::InvalidArgs.exit_code(),
    }
}

fn run_parsed_cli(
    cli: Cli,
    hooks: Arc<dyn CtlPlatformHooks>,
    transport: Arc<dyn LocalIpcTransport>,
) -> u8 {
    let config_dir = cli
        .config_dir
        .or_else(|| {
            std::env::var_os("RCCTL_CONFIG_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| hooks.default_config_dir());
    let resp = execute_command(cli.command, &config_dir, hooks, transport);
    match resp {
        CliOutcome::SilentOk => 0,
        CliOutcome::Json(r) => {
            if let Ok(line) = serde_json::to_string(&r) {
                println!("{line}");
            }
            r.exit_code
        }
    }
}

enum CliOutcome {
    SilentOk,
    Json(IpcResponse),
}

fn execute_command(
    cmd: Command,
    config_dir: &Path,
    hooks: Arc<dyn CtlPlatformHooks>,
    transport: Arc<dyn LocalIpcTransport>,
) -> CliOutcome {
    match cmd {
        Command::Skill { action } => match action {
            SkillCmd::Show => {
                print!("{BUILTIN_SKILL_MD}");
                CliOutcome::SilentOk
            }
            SkillCmd::Install { dir } => {
                let target = dir.unwrap_or_else(default_skill_dir);
                match install_skill(&target) {
                    Ok(path) => CliOutcome::Json(IpcResponse::ok(serde_json::json!({
                        "installed": path,
                    }))),
                    Err(e) => CliOutcome::Json(IpcResponse::err(e)),
                }
            }
        },
        Command::Setup {
            alias,
            target,
            mode,
            credential,
            password_env,
            password_stdin,
            unlock_credential,
            unlock_password_env,
            unlock_password_stdin,
        } => {
            let res = handle_setup(
                config_dir,
                hooks.as_ref(),
                alias,
                target,
                mode,
                credential,
                password_env,
                password_stdin,
                unlock_credential,
                unlock_password_env,
                unlock_password_stdin,
            );
            CliOutcome::Json(match res {
                Ok(v) => IpcResponse::ok(v),
                Err(e) => IpcResponse::err(e),
            })
        }
        Command::Remove { alias } => {
            let res = handle_remove_device(config_dir, hooks.as_ref(), alias);
            CliOutcome::Json(match res {
                Ok(v) => IpcResponse::ok(v),
                Err(e) => IpcResponse::err(e),
            })
        }
        Command::Daemon { action } => match action {
            DaemonCmd::Run { idle_secs } => {
                let idle = Duration::from_secs(idle_secs.max(10));
                match DaemonRuntime::start(config_dir.to_path_buf(), hooks, idle)
                    .and_then(|rt| rt.serve_until_stopped(transport.as_ref()))
                {
                    Ok(()) => CliOutcome::SilentOk,
                    Err(e) => {
                        eprintln!("rcctl daemon error: {e}");
                        CliOutcome::Json(IpcResponse::err(e))
                    }
                }
            }
            DaemonCmd::Stop => {
                let resp = send_ipc_no_spawn(config_dir, transport.as_ref(), DaemonRequest::Stop);
                CliOutcome::Json(resp)
            }
            DaemonCmd::Status => {
                let resp = send_ipc_no_spawn(config_dir, transport.as_ref(), DaemonRequest::Ping);
                CliOutcome::Json(resp)
            }
        },
        other => {
            let req = match build_daemon_request(other) {
                Ok(r) => r,
                Err(e) => return CliOutcome::Json(IpcResponse::err(e)),
            };
            let resp = send_ipc_with_autospawn(config_dir, hooks.as_ref(), transport.as_ref(), req);
            CliOutcome::Json(resp)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_setup(
    config_dir: &Path,
    hooks: &dyn CtlPlatformHooks,
    alias: String,
    target: String,
    mode: String,
    credential: String,
    password_env: Option<String>,
    password_stdin: bool,
    unlock_credential: String,
    unlock_password_env: Option<String>,
    unlock_password_stdin: bool,
) -> Result<serde_json::Value, CtlError> {
    validate_alias(&alias)?;
    if target.trim().is_empty() {
        return Err(CtlError::new(
            CtlErrorCode::InvalidArgs,
            "--target 不能为空",
        ));
    }
    if mode != "observe" && mode != "control" {
        return Err(CtlError::new(
            CtlErrorCode::InvalidArgs,
            format!("--mode 仅支持 observe 或 control，收到: {mode}"),
        ));
    }

    let cred = match credential.as_str() {
        "account" => CredentialSource::AccountOrNone,
        "keyring" => CredentialSource::Keyring,
        "env" => {
            let env_var = password_env
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CtlError::new(
                        CtlErrorCode::InvalidArgs,
                        "--credential env 必须指定非空 --password-env <VAR_NAME>",
                    )
                })?;
            CredentialSource::EnvVar { env_var }
        }
        "prompt" => CredentialSource::Prompt,
        other => {
            return Err(CtlError::new(
                CtlErrorCode::InvalidArgs,
                format!("未知 credential 类型: {other}（支持 account/keyring/env/prompt）"),
            ));
        }
    };

    let unlock_cred = match unlock_credential.as_str() {
        "prompt" => CredentialSource::Prompt,
        "keyring" => CredentialSource::Keyring,
        "env" => {
            let env_var = unlock_password_env
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CtlError::new(
                        CtlErrorCode::InvalidArgs,
                        "--unlock-credential env 必须指定非空 --unlock-password-env <VAR_NAME>",
                    )
                })?;
            CredentialSource::EnvVar { env_var }
        }
        other => {
            return Err(CtlError::new(
                CtlErrorCode::InvalidArgs,
                format!("未知 unlock-credential 类型: {other}（支持 prompt/keyring/env）"),
            ));
        }
    };

    // 全部参数校验通过后再读取 stdin 并写入系统凭据库，杜绝非法参数残留脏凭据。
    if matches!(cred, CredentialSource::Keyring) && password_stdin {
        let mut pw = read_bounded_stdin(4096)?;
        let trimmed = zeroize::Zeroizing::new(pw.trim_end_matches(['\r', '\n']).to_string());
        pw.zeroize();
        if trimmed.is_empty() {
            return Err(CtlError::new(
                CtlErrorCode::InvalidArgs,
                "从 stdin 读取的密码为空",
            ));
        }
        hooks.credential_set(&alias, CredentialSlot::AccessPassword, &trimmed)?;
    }
    if matches!(unlock_cred, CredentialSource::Keyring) && unlock_password_stdin {
        let mut pw = read_bounded_stdin(4096)?;
        let trimmed = zeroize::Zeroizing::new(pw.trim_end_matches(['\r', '\n']).to_string());
        pw.zeroize();
        if trimmed.is_empty() {
            return Err(CtlError::new(
                CtlErrorCode::InvalidArgs,
                "从 stdin 读取的锁屏解锁密码为空",
            ));
        }
        hooks.credential_set(&alias, CredentialSlot::UnlockPassword, &trimmed)?;
    }

    let mut book = DeviceBook::load(config_dir)?;
    book.upsert(DeviceBookEntry {
        alias: alias.clone(),
        target: target.clone(),
        default_mode: mode.clone(),
        access_credential: cred,
        unlock_credential: unlock_cred,
    })?;
    book.save(config_dir)?;
    Ok(serde_json::json!({
        "saved": true,
        "alias": alias,
        "target": target,
        "mode": mode,
        "unlock_credential": unlock_credential,
    }))
}

fn handle_remove_device(
    config_dir: &Path,
    hooks: &dyn CtlPlatformHooks,
    alias: String,
) -> Result<serde_json::Value, CtlError> {
    validate_alias(&alias)?;
    let mut book = DeviceBook::load(config_dir)?;
    let removed = book.remove(&alias);
    if !removed {
        return Err(CtlError::new(
            CtlErrorCode::InvalidArgs,
            format!("设备簿中不存在别名: {alias}"),
        ));
    }
    book.save(config_dir)?;
    let _ = hooks.credential_delete(&alias, CredentialSlot::AccessPassword);
    let _ = hooks.credential_delete(&alias, CredentialSlot::UnlockPassword);
    Ok(serde_json::json!({
        "removed": true,
        "alias": alias,
    }))
}

fn build_daemon_request(cmd: Command) -> Result<DaemonRequest, CtlError> {
    match cmd {
        Command::Doctor => Ok(DaemonRequest::Doctor),
        Command::Devices => Ok(DaemonRequest::Devices),
        Command::Connect {
            target,
            mode,
            takeover,
            no_viewer,
            no_hw,
        } => Ok(DaemonRequest::Connect {
            target,
            mode,
            takeover,
            open_viewer: !no_viewer,
            prefer_hardware: !no_hw,
        }),
        Command::Sessions => Ok(DaemonRequest::Sessions),
        Command::Status {
            session_id,
            wait_ready,
            wait_unlocked,
        } => Ok(DaemonRequest::Status {
            session_id,
            wait_ready_ms: wait_ready,
            wait_unlocked_ms: wait_unlocked,
        }),
        Command::Viewer { session_id } => Ok(DaemonRequest::OpenViewer { session_id }),
        Command::Disconnect { session_id, all } => {
            Ok(DaemonRequest::Disconnect { session_id, all })
        }
        Command::Screenshot {
            session_id,
            region,
            max_edge,
            timeout,
        } => {
            let parsed_region = match region {
                Some(s) => Some(parse_rect(&s)?),
                None => None,
            };
            Ok(DaemonRequest::Screenshot {
                session_id,
                region: parsed_region,
                max_edge,
                timeout_ms: timeout,
            })
        }
        Command::Wait {
            session_id,
            obs,
            changed,
            stable,
            stable_ms,
            timeout,
        } => {
            let want_changed = if !changed && !stable { true } else { changed };
            Ok(DaemonRequest::Wait {
                session_id,
                observation_id: obs,
                changed: want_changed,
                stable_ms,
                timeout_ms: timeout,
            })
        }
        Command::Click {
            session_id,
            obs,
            x,
            y,
            button,
            double,
            r#mod,
            op,
            observe_after,
        } => Ok(DaemonRequest::Action {
            session_id,
            observation_id: Some(obs),
            operation_id: op,
            step: ActionStep::Click {
                x,
                y,
                button: button.into(),
                double,
                modifiers: parse_mods(r#mod.as_deref()),
            },
            observe_after,
        }),
        Command::Move {
            session_id,
            obs,
            x,
            y,
            r#mod,
            op,
        } => Ok(DaemonRequest::Action {
            session_id,
            observation_id: Some(obs),
            operation_id: op,
            step: ActionStep::Move {
                x,
                y,
                modifiers: parse_mods(r#mod.as_deref()),
            },
            observe_after: false,
        }),
        Command::Drag {
            session_id,
            obs,
            from,
            to,
            button,
            duration_ms,
            r#mod,
            op,
            observe_after,
        } => {
            let (from_x, from_y) = parse_xy(&from)?;
            let (to_x, to_y) = parse_xy(&to)?;
            Ok(DaemonRequest::Action {
                session_id,
                observation_id: Some(obs),
                operation_id: op,
                step: ActionStep::Drag {
                    from_x,
                    from_y,
                    to_x,
                    to_y,
                    button: button.into(),
                    duration_ms,
                    modifiers: parse_mods(r#mod.as_deref()),
                },
                observe_after,
            })
        }
        Command::Scroll {
            session_id,
            obs,
            x,
            y,
            dx,
            dy,
            r#mod,
            op,
            observe_after,
        } => Ok(DaemonRequest::Action {
            session_id,
            observation_id: Some(obs),
            operation_id: op,
            step: ActionStep::Scroll {
                x,
                y,
                dx,
                dy,
                modifiers: parse_mods(r#mod.as_deref()),
            },
            observe_after,
        }),
        Command::Key {
            session_id,
            key,
            r#mod,
            duration_ms,
            op,
            observe_after,
        } => Ok(DaemonRequest::Action {
            session_id,
            observation_id: None,
            operation_id: op,
            step: ActionStep::KeyPress {
                key,
                modifiers: parse_mods(r#mod.as_deref()),
                duration_ms,
            },
            observe_after,
        }),
        Command::Hotkey {
            session_id,
            combo,
            duration_ms,
            op,
            observe_after,
        } => {
            let keys: Vec<String> = combo
                .split('+')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            Ok(DaemonRequest::Action {
                session_id,
                observation_id: None,
                operation_id: op,
                step: ActionStep::Hotkey { keys, duration_ms },
                observe_after,
            })
        }
        Command::Type {
            session_id,
            text,
            stdin,
            op,
            observe_after,
        } => {
            let content = read_text_arg(text, stdin)?;
            Ok(DaemonRequest::Action {
                session_id,
                observation_id: None,
                operation_id: op,
                step: ActionStep::TypeText { text: content },
                observe_after,
            })
        }
        Command::Batch {
            session_id,
            obs,
            stdin,
            interval_ms,
            op,
            observe_after,
        } => {
            if !stdin {
                return Err(CtlError::new(
                    CtlErrorCode::InvalidArgs,
                    "batch 需要 --stdin 从标准输入读取 JSON 动作数组",
                ));
            }
            let raw = read_bounded_stdin(256 * 1024)?;
            let steps: Vec<ActionStep> = serde_json::from_str(&raw).map_err(|e| {
                CtlError::new(
                    CtlErrorCode::InvalidArgs,
                    format!("解析 batch JSON 失败: {e}"),
                )
            })?;
            Ok(DaemonRequest::Batch {
                session_id,
                observation_id: obs,
                operation_id: op,
                steps,
                interval_ms,
                observe_after,
            })
        }
        Command::ReleaseInputs { session_id } => Ok(DaemonRequest::ReleaseInputs { session_id }),
        Command::Display {
            session_id,
            list,
            select,
        } => {
            if let Some(display_id) = select {
                Ok(DaemonRequest::DisplaySelect {
                    session_id,
                    display_id,
                })
            } else {
                let _ = list;
                Ok(DaemonRequest::DisplayList { session_id })
            }
        }
        Command::Clipboard { action } => match action {
            ClipboardCmd::Get { session_id } => Ok(DaemonRequest::ClipboardGet { session_id }),
            ClipboardCmd::Set {
                session_id,
                text,
                stdin,
            } => {
                let content = read_text_arg(text, stdin)?;
                Ok(DaemonRequest::ClipboardSet {
                    session_id,
                    text: content,
                })
            }
        },
        Command::Files { action } => match action {
            FilesCmd::Ls {
                session_id,
                path,
                offset,
            } => Ok(DaemonRequest::FilesLs {
                session_id,
                path,
                offset,
            }),
            FilesCmd::Upload {
                session_id,
                local_path,
                remote_dir,
                overwrite,
            } => Ok(DaemonRequest::FilesUpload {
                session_id,
                local_path,
                remote_dir,
                overwrite,
            }),
            FilesCmd::Download {
                session_id,
                remote_path,
                local_dir,
                overwrite,
            } => Ok(DaemonRequest::FilesDownload {
                session_id,
                remote_path,
                local_dir,
                overwrite,
            }),
            FilesCmd::Status {
                session_id,
                task_id,
            } => Ok(DaemonRequest::FilesStatus {
                session_id,
                task_id,
            }),
            FilesCmd::Cancel {
                session_id,
                task_id,
            } => Ok(DaemonRequest::FilesCancel {
                session_id,
                task_id,
            }),
        },
        Command::Control { session_id, mode } => {
            if mode.eq_ignore_ascii_case("off") {
                Ok(DaemonRequest::ControlYield { session_id })
            } else {
                Err(CtlError::new(
                    CtlErrorCode::ControlDenied,
                    "CLI 仅允许 `control <sid> off` 主动放弃控制权，恢复控制必须由用户在本地监看页点击",
                ))
            }
        }
        Command::UnlockRequest { session_id } => Ok(DaemonRequest::UnlockRequest { session_id }),
        Command::UnlockCancel { session_id } => Ok(DaemonRequest::UnlockCancel { session_id }),
        Command::Setup { .. }
        | Command::Remove { .. }
        | Command::Daemon { .. }
        | Command::Skill { .. } => unreachable!(),
    }
}

fn send_ipc_no_spawn(
    config_dir: &Path,
    transport: &dyn LocalIpcTransport,
    req: DaemonRequest,
) -> IpcResponse {
    let secret = match load_or_create_ipc_secret(config_dir) {
        Ok(s) => s,
        Err(e) => return IpcResponse::err(e),
    };
    let line = match serde_json::to_string(&IpcEnvelope {
        secret,
        request: req,
    }) {
        Ok(l) => l,
        Err(e) => {
            return IpcResponse::err(CtlError::new(
                CtlErrorCode::Internal,
                format!("序列化请求失败: {e}"),
            ));
        }
    };
    match transport.round_trip(config_dir, &line, Duration::from_secs(30)) {
        Ok(reply) => serde_json::from_str(&reply).unwrap_or_else(|e| {
            IpcResponse::err(CtlError::new(
                CtlErrorCode::Internal,
                format!("解析守护响应失败: {e}"),
            ))
        }),
        Err(e) => IpcResponse::err(e),
    }
}

fn ipc_timeout_for(req: &DaemonRequest) -> Duration {
    match req {
        DaemonRequest::Status { .. }
        | DaemonRequest::Wait { .. }
        | DaemonRequest::Batch { .. }
        | DaemonRequest::Screenshot { .. }
        | DaemonRequest::Connect { .. } => Duration::from_secs(65),
        _ => Duration::from_secs(30),
    }
}

fn send_ipc_with_autospawn(
    config_dir: &Path,
    hooks: &dyn CtlPlatformHooks,
    transport: &dyn LocalIpcTransport,
    req: DaemonRequest,
) -> IpcResponse {
    let secret = match load_or_create_ipc_secret(config_dir) {
        Ok(s) => s,
        Err(e) => return IpcResponse::err(e),
    };
    let timeout = ipc_timeout_for(&req);
    let line = match serde_json::to_string(&IpcEnvelope {
        secret: secret.clone(),
        request: req,
    }) {
        Ok(l) => l,
        Err(e) => {
            return IpcResponse::err(CtlError::new(
                CtlErrorCode::Internal,
                format!("序列化请求失败: {e}"),
            ));
        }
    };

    match transport.round_trip(config_dir, &line, timeout) {
        Ok(reply) => {
            return serde_json::from_str(&reply).unwrap_or_else(|e| {
                IpcResponse::err(CtlError::new(
                    CtlErrorCode::Internal,
                    format!("解析守护响应失败: {e}"),
                ))
            });
        }
        Err(err) if err.code == CtlErrorCode::DaemonNotRunning => {
            // 仅在建连前确认守护未运行时安全自动拉起；已写入请求后的读写/超时错误绝不重放。
        }
        Err(err) => return IpcResponse::err(err),
    }

    if let Err(e) = hooks.spawn_detached_daemon(config_dir) {
        return IpcResponse::err(CtlError::new(
            CtlErrorCode::IoError,
            format!("自动拉起 rcctl daemon 失败: {e}"),
        ));
    }

    let ping_line = serde_json::to_string(&IpcEnvelope {
        secret,
        request: DaemonRequest::Ping,
    })
    .unwrap_or_default();
    let deadline = Instant::now() + Duration::from_millis(2_500);
    while Instant::now() < deadline {
        if transport
            .round_trip(config_dir, &ping_line, Duration::from_millis(200))
            .is_ok()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    match transport.round_trip(config_dir, &line, timeout) {
        Ok(reply) => serde_json::from_str(&reply).unwrap_or_else(|e| {
            IpcResponse::err(CtlError::new(
                CtlErrorCode::Internal,
                format!("解析守护响应失败: {e}"),
            ))
        }),
        Err(e) => IpcResponse::err(e),
    }
}

fn parse_mods(raw: Option<&str>) -> Vec<String> {
    raw.map(|s| {
        s.split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

fn parse_xy(raw: &str) -> Result<(u32, u32), CtlError> {
    let (xs, ys) = raw.split_once(',').ok_or_else(|| {
        CtlError::new(
            CtlErrorCode::InvalidArgs,
            format!("无效坐标格式 '{raw}'，期望 x,y"),
        )
    })?;
    let x = xs
        .trim()
        .parse::<u32>()
        .map_err(|_| CtlError::new(CtlErrorCode::InvalidArgs, format!("无效 X 坐标: {xs}")))?;
    let y = ys
        .trim()
        .parse::<u32>()
        .map_err(|_| CtlError::new(CtlErrorCode::InvalidArgs, format!("无效 Y 坐标: {ys}")))?;
    Ok((x, y))
}

fn parse_rect(raw: &str) -> Result<PixelRect, CtlError> {
    let parts: Vec<&str> = raw.split(',').collect();
    if parts.len() != 4 {
        return Err(CtlError::new(
            CtlErrorCode::InvalidArgs,
            format!("无效裁剪区域 '{raw}'，期望 x,y,w,h"),
        ));
    }
    let parse_u = |s: &str| {
        s.trim()
            .parse::<u32>()
            .map_err(|_| CtlError::new(CtlErrorCode::InvalidArgs, format!("无效像素值: {s}")))
    };
    Ok(PixelRect {
        x: parse_u(parts[0])?,
        y: parse_u(parts[1])?,
        width: parse_u(parts[2])?,
        height: parse_u(parts[3])?,
    })
}

fn read_bounded_stdin(max_bytes: usize) -> Result<String, CtlError> {
    let mut buf = Vec::new();
    let mut limited = io::stdin().take((max_bytes + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| CtlError::new(CtlErrorCode::IoError, format!("读取 stdin 失败: {e}")))?;
    if buf.len() > max_bytes {
        return Err(CtlError::new(
            CtlErrorCode::InvalidArgs,
            format!("stdin 内容超过上限 {max_bytes} 字节"),
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| CtlError::new(CtlErrorCode::InvalidArgs, format!("stdin 非法 UTF-8: {e}")))
}

fn read_text_arg(text: Option<String>, stdin: bool) -> Result<String, CtlError> {
    if stdin {
        read_bounded_stdin(256 * 1024)
    } else if let Some(t) = text {
        Ok(t)
    } else {
        Err(CtlError::new(
            CtlErrorCode::InvalidArgs,
            "必须提供文本参数或 --stdin",
        ))
    }
}
