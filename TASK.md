# RabbitControl 任务书（AI 唯一入口）

> **你只需要读这一个文件。** 需要细节时按文中指出的路径去查 `docs/reference/`。
> 本文档是**权威**的；`docs/reference/` 是参考材料，与本文冲突时以本文为准。

---

## 0. 三十秒速览

| 项 | 内容 |
|---|---|
| 产品 | 低延迟远程桌面控制软件（类 RustDesk） |
| 语言 | **Rust**（已定，不再讨论） |
| 被控端优先级 | **macOS 为 P0**，Windows 为 P1，Linux 为 P2 |
| 核心命题 | 打赢 RustDesk 的**实际**帧率与延迟 |
| 当前状态 | **2026-12-17 · macOS/跨端控制 Windows 远程终端（`PTY is not supported on this platform`）根因修复与 Windows 原生 ConPTY 后端五仓正式发版（[Core v0.2.87](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.87) `d8c226d` / [Apple Media v0.2.78](https://github.com/TokenBoom/rabbitcontrol-apple-media/releases/tag/v0.2.78) `e7a841d` / `rabbitcontrol-android-media 0.2.84` `fec79a4` / [Windows v0.2.34](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.34) `b78f794` / [macOS v0.2.75](https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.2.75) `9d11aab`，逐项对抗评审 + 五仓发版前终审 0 遗留，零媒体热路径改动，全部 CI & Release 100% 绿灯，移动端已建跟踪单）**：① `rabbitcontrol-core v0.2.87` 在 `rc-tools` 新增零 `unsafe` 跨平台 PTY IoC 抽象（`pty.rs`：`PtySession`/`PtyProvider`/`PtyWriteError`/`register_pty_provider`/`is_pty_supported`）并重构 `TerminalHostEngine`/`HostPtySession` 去除 `#[cfg(not(unix))]` 硬编码拒返占位（Unix 默认零装箱回退内置 `pty_unix::PtyProcess`，未注册非 Unix 保持原错误文案），补齐跨平台 `FakePtyProvider` 确定性单测；`Core CI #50017138864` 7/7 绿（`ubuntu-latest` `nextest` **`2,051 passed, 0 failed, 2 skipped`** + `doc-test` 绿，`windows-latest`/`macos-latest`/`ios`/`android` 全绿），`Core Release Orchestrator #50025598405` + 双媒体联动 + `Finalize Core Release` 全绿（`isDraft=false`，9 份资产已发布并回填中文说明）；② `rabbitcontrol-apple-media v0.2.78`（`Apple Media CI #50026080824` 2/2 绿、`Release xcframework #50026094959` & `#50025658372` 双绿，2 份资产已发布并回填说明）与 `rabbitcontrol-android-media 0.2.84`（`CI #50026101300` **`171 passed, 0 failed`** + NDK `arm64-v8a` 16 KB ELF 校验绿、`Release Android Native Runtime #50025655310` 绿）对称同步锁定 `core v0.2.87`；③ `rabbitcontrol-win v0.2.34` 新增独立后端 crate `crates/rc-pty-win` 并在 `rc_platform_win::register_all()` 注册——`kernel32.dll` 动态解析 ConPTY 防旧系统启动崩、独立读（128 KiB）/写（4 MiB，4 KiB 分块，零忙等）线程不阻塞媒体热路径、`STARTUPINFOEXW` 置位 `STARTF_USESTDHANDLES` + 三路标准句柄清零斩断父进程重定向 stdio 泄漏、挂起创建 + `ChildJobGuard` 进程树清理 + 防死锁有界 `Drop`（先无条件终止 Job → 先 `ClosePseudoConsole` → 150 ms 有界线程回收）、`WaitForSingleObject(0)` 防 `exit 259 (STILL_ACTIVE)` 误判、`GetSystemDirectoryW` 钉死 Shell 绝对路径、`%USERPROFILE%` 优先初始 `cwd` 防落入 `System32`、`prelogin`/`LocalSystem` 双层 fail-closed 拦截；云端 `main` 预检 `#50027347835` 2/2 绿、正式标签 `Windows CI & Release #50029067546` 4/4 全绿（`fmt + clippy -D warnings`、**`935 passed, 0 failed, 44 ignored`** 含 3 项 `shell_tests` 与 5 项真实 ConPTY 集成测试，5 份资产已发布并回填中文说明）；④ `rabbitcontrol-macos v0.2.75` 同步锁定 `core v0.2.87` + `apple-media v0.2.78` 并更新 `MACOS_CLIENT_CAPABILITIES.md`，本地 `fmt`/JS/零 `.innerHTML`/`clippy -D warnings`/`nextest`/`4 doc-tests` 全绿，`macOS CI #50026673983` 绿，双架构 `macOS Release #50029212251` 3/3 全绿（5 份签名公证资产已发布并回填中文说明）；⑤ 下游移动端适配单已提交：`TokenBoom/rabbitcontrol-ios#34`（修复 `TerminalView.swift:719` 底部输入框 `\n`→`\r` 适配 Windows ConPTY + 同步 XCFramework）、`TokenBoom/rabbitcontrol-android#70`（同步 `core v0.2.87` `.so` + Windows ConPTY 回归验证）。双机安装 `macOS v0.2.75` + `Windows v0.2.34` 后实机复验终端交互与锁屏门禁。详见 §12、§13。<br>**2026-12-17 · macOS 控制 Windows 剪贴板不同步三仓正式发版并统一锁定最新 `core v0.2.86`（[Apple Media v0.2.77](https://github.com/TokenBoom/rabbitcontrol-apple-media/releases/tag/v0.2.77) `a0e1b7f` / [macOS v0.2.74](https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.2.74) `0406645` / [Windows v0.2.33](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.33) `0cc29e0`，零 Core / 媒体热路径改动，5 轮对抗 + 六维红队深审 0 遗留，CI & Release 100% 全绿）**：① `rabbitcontrol-apple-media v0.2.77` 升级锁定 `core v0.2.86`，本地 `nextest` **`109 passed, 0 failed`** + `1 doc-test`、云端 `Apple Media CI #50006715311` 2/2 绿与 `Release xcframework #50006726089` 绿（2 份资产已发布并回填中文说明）；② `rabbitcontrol-macos v0.2.74` 升级锁定 `core v0.2.86` + `apple-media v0.2.77`，合入全路径无头→桌面剪贴板恢复与 `clipboard_user_disabled` 用户显式关闭保护、`app.run_on_main_thread` 异步焦点兜底对齐、锁屏/应用锁/只读剪贴板门控零 TOCTOU 串行化及 `08958fa` 单应用物理屏只读徽标，同步更新 `MACOS_CLIENT_CAPABILITIES.md`；本地无补丁全仓 `fmt`/JS/`bash -n`/`<=1,186L`/`clippy -D warnings` 0 警告 + `nextest` **`781 passed, 0 failed, 35 skipped`** + `4 doc-tests`，云端 `macOS CI #50007383758` 绿与双架构 `macOS Release #50007607872` 3/3 全绿（5 份签名公证资产已发布并回填中文说明）；③ `rabbitcontrol-win v0.2.33` 锁定 `core v0.2.86`，`rc-clipboard-win` **100% 移除媒体线程 `std::thread::sleep`**（单次非阻塞 `OpenClipboard(None)`、读取占用与 `GlobalLock` 统一 6 拍止损与去重日志、写入单槽最新优先非阻塞延后冲刷且持剪贴板锁内精确采样 `GetClipboardSequenceNumber()` 重锚 `last_raw_seq` 并置位 `pending_invalidation`）；云端预检 `#50006956452` 2/2 绿与正式发布 `Windows CI & Release #50007432904` 4/4 全绿（`fmt + clippy -D warnings`、**`927 passed, 0 failed, 44 ignored`**，5 份资产已发布并回填中文说明）。双机安装 `macOS v0.2.74` + `Windows v0.2.33` 后实机复验双向剪贴板同步体验。详见 §12、§13。<br>**2026-12-17 · [Windows v0.2.32](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.32)（`3064cca`，锁定 `core v0.2.86`，含 `5cacd57` 原生 Markdown 更新说明，零 Core / IPC 线格式 / 媒体热路径改动）已正式发布**：根治 macOS 控制 Windows 时「先打开单应用窗口、再进入全屏远程桌面」后鼠标坐标错位并被限制在应用窗口矩形范围内的问题——`rc-daemon` `desktop-helper` 的唯一输入线程 `rc-helper-input` 此前在全进程仅持有 1 份全局 `ScreenBounds`，被全屏桌面 `InputBridge` 与单应用窗口 `WinWindowInputRouter` 两条独立管道连接共享；当提权窗口（如任务管理器）在前台或窗口桥已建连后覆写全局 `bounds` 为应用窗口矩形时，全屏桥因本地 `bounds_synced == true` 跳过重发 `SetScreenBounds`，导致切回远程桌面后的全屏归一化坐标被压缩映射到应用窗口矩形内（反向切换同样存在串台）。修复将 `ScreenBounds` 改为每条 `run_input_connection` 线程栈独占（16 字节 `Copy`，零 `HashMap` / 零新增锁 / 零 IPC 线格式改动 / 零热路径额外 RTT），通过显式 `InputReply` 与 `apply_input_reply` 仅在通过 `PreloginGate` 且校验尺寸非零后更新，并拆出纯函数 `build_injected_inputs` 补齐 4 项纯逻辑回归单测；Item 1 评审拦修 `run_capture_connection` 误插未用 `conn_bounds` 后复核 `APPROVED: 0 issues`，Item 2 + 全量终审 `APPROVED: 0 issues`（8/8 项全过，零锁竞争/死锁/风暴/阻塞/乱序）；`main` 预检 `Windows CI & Release #49981280834` 2/2 绿、正式标签 `#49981860707` 4/4 全绿（`fmt + clippy -D warnings`、**`925 passed, 0 failed, 44 ignored`** 含全部 5 项 `desktop_helper::input::tests`、`Build Setup & ZIP`、`Publish GitHub Release`，5 份正式资产已发布并补全中文说明）。Windows 真机装包升级（重启 `rc-daemon` 切换新版 `desktop-helper`）后实机复验单应用窗口↔远程桌面提权前台鼠标映射。详见 §12、§13。<br>**2026-12-17 · `rabbitcontrol-win` `main`（`5cacd57`，锁定 `core v0.2.86`，零 Core / 媒体热路径改动）已推送并 CI 全绿**（已随 `v0.2.32` 正式发布）：修复 Windows 更新弹窗更新说明不渲染 Markdown 且被 1,200 字符硬截断的问题——引入纯 Rust `pulldown-cmark 0.13`（`default-features = false`，零 WebView / 零 `unsafe`），新增解耦模块 `crates/rc-ui/src/ui/markdown/{mod,url,parse,xaml,tests}.rs` 实现有界安全解析（64 KiB UTF-8 截断 / 400 块 / 6 层容器配平 / 256 行内 / 6×40 表格）、`is_safe_https_url` 严格外链白名单与 `Action::OpenExternalUrl` 双层校验、原生 XAML `StackPanel` + `RichTextBlock` + 横向可滚代码块/表格（禁用 `ZoomMode` 与纵滚轮抢占）渲染、`MarkdownRenderCache` O(1) 缓存防 250 ms 下载进度刷新闪烁与滚动跳回、挂载失败原子回收句柄与纯文本降级、以及 `App::shutdown()` 显式注销 `Hyperlink.Click` 回调；Item 1–3 逐项对抗评审（累计拦修 2 P0 + 7 P1）与全量终审 **`FINAL PASS`（零锁竞争/死锁/风暴/阻塞/乱序）**，本机 `fmt` + `x86_64-pc-windows-gnu` `clippy --all-targets -D warnings` 0 警告，云端 `Windows CI & Release #49960846868` `fmt + clippy`（1m46s）与 `test`（5m47s，**`921 passed, 0 failed, 44 ignored`**，含新增 12 项 `ui::markdown::tests`）双绿。Windows 真机 XAML Islands 更新弹窗目视排版与外链点击待装包实测确认。详见 §12、§13。<br>**2026-12-16 · [Windows v0.2.31](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.31)（`74c6534`，锁定 `core v0.2.86`，零 Core/媒体热路径改动）已正式发布**：将 Windows 客户端远程终端（W3）100% 对齐 macOS 权威设计——独立暗色 Win32 + XAML Islands `TerminalWindow`（`960×640` / `680×460`、自定义 40px 标题栏、`shell.rs` 辅助 Island 借用安全 `PreTranslateMessage` 路由与逆序销毁）、双视图多会话管理器（`TerminalManager` 8 路后台 PTY、创建/附着/重命名/终止/关窗仅 `Detach` 保活）、无头纯工具生命周期（直开终端零桌面窗、关桌面窗平滑降级无头且保 `ui_panel_surface` 原地重绑与不覆写 `audio_muted`、热升级回桌面、代理关窗守卫纳入终端窗）、锁屏二次验证门禁 + `rc-win32core` Windows DPAPI 异步凭据（`CRYPTPROTECT_UI_FORBIDDEN` + `write_volatile` 清零 + 无 TOCTOU 读 + `(session_gen, unlock_seq, device_key)` 代次门禁 + `ClientLock` 联动）、本机/远端字体设置弹窗 + SHA-256 设备隔离磁盘缓存/LRU-16/GDI `FR_PRIVATE` 热加载（全后台探测零阻塞）、VT 5,000 行滚动历史 + `pending_wrap` + OSC 0/2/7 + 16 MiB / 16 KiB UTF-8 有界分块输入队列与 `Ctrl+C` 中止括号粘贴；Phase 1–4 逐项多轮对抗评审 + Phase 5 全量终审全部 `APPROVED: 0 issues`（零锁竞争/死锁/风暴/阻塞/乱序），`main` 预检 `Windows CI & Release #49855664107` 2/2 绿、正式标签 `#49856444687` 4/4 全绿（`fmt + clippy -D warnings`、**`909 passed, 0 failed, 44 ignored`**，`rc-ui` `265 passed` / `rc-win32core` `67 passed`、`Build Setup & ZIP`、`Publish GitHub Release`，5 份正式资产已发布并补全中文说明）。Windows 真机 XAML Islands 渲染/DPAPI/GDI 字体实测待装包验收。详见 §12、§13。<br>**2026-12-16 · Windows 单应用窗口「macOS 端不支持虚拟屏」与「被遮挡误击其他应用」三仓全链修复（Item 1–4 逐项独立评审 + 跨仓终审 `PASS`，零锁竞争/死锁/风暴/阻塞/乱序）并推送验证全绿**：① [Core v0.2.86](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.86)（`2b5daa1`，`WindowPlatformHooks::refresh_window_virtual_display_support()` 默认钩子 + `PlatformOpsWorker` `WindowListAppsReq` 后台异步无阻塞刷新 + 单调 `vd_cap_epoch` / 活跃虚拟屏防乱序降级 + `ensure_window_virtual_display()` 成功后即时回正重推 `Capabilities`；`Core CI #49809100098` 7/7 绿、`ubuntu-latest` `nextest` **`2,047 passed, 0 failed, 2 skipped`** + `doc-test` 绿，`Core Release Orchestrator #49814657009`、`android-media #49814724949`、`apple-media #49814723918` 与 `Finalize Core Release #49816382380` 全绿，`isDraft=false` 9 份资产正式发布并补全中文说明）；② `rabbitcontrol-win` `main`（`00438e2` / `e785e66` / `2e422a7` / `ee4e9d1`，锁定 `core v0.2.86`，零 `[patch]`，零触碰 `rc-input-win` 与媒体热路径：旧版 `rc-daemon` 严格精确 op 匹配兼容回退且安装/卸载驱动拒绝静默绕过、`rc-daemon` 未知子命令退出码 `2`、`rc-vdd-win` `STATUS_PROBE_SEQ` 单调防乱序与 1 s 错误缓存防风暴 + `refresh_available_fast()`；新建 `focus_guard.rs` + `cursor_restore.rs` 落地三层分级安全抬窗（Tier 1 异步 `HWND_TOP` + `SetForegroundWindow`、Tier 2 10 ms `SendMessageTimeoutW(WM_NULL)` 存活校验 + RAII `ThreadInputAttachGuard`、Tier 3 非置顶目标/遮挡源下同步 `HWND_TOPMOST` + RAII `TransientTopmostGuard`）、自顶向下 4096 步 fail-closed 遮挡探测（`GetWindowRect` 预过滤、惰性 `OpenProcess`、仅对 `Progman`/`WorkerW` 放行圆角边容差、0 ms 快速拦截置顶遮挡窗）、物理屏被遮挡跳过 `MouseMove`、点击/滚轮前缀光标对齐、配对松键跨窗清理且永不吞全局按住键、被抑制修饰键防半截组合键、冷启动按虚拟屏/物理屏分流；云端 `Windows CI & Release #49817471046` `fmt + clippy -D warnings` 与全量 `test` **`881 passed, 0 failed, 44 ignored`** 双绿）；③ `rabbitcontrol-macos` `main`（`08958fa`，锁定 `core v0.2.84`，零 `[patch]`：`WindowModeCache::auto_list_apps_requested_for_gen` 防二次 `Capabilities` 乒乓循环、应用窗口选择器新增只读「仅物理屏」状态徽标与可解释提示（保持切换组隐藏/拦截、`watchOnly`/`connecting` 下隐藏）、恢复 `supports_window_virtual_display !== false` 时自动清除 `vd_unavailable` 横幅并同步 `MACOS_CLIENT_CAPABILITIES.md`；本机 `fmt`/JS/1,200 行门禁/`clippy -D warnings`/`nextest` **`779 passed, 0 failed, 35 skipped`** + `4 doc-tests` 全绿，云端 `macOS CI #49809140555` 绿）。真机 Windows Parsec VDD 热安装/会话内自动恢复虚拟屏与任务管理器遮挡拦截交互待打包后实机复验。详见 §12、§13。<br>**2026-12-16 · [Windows v0.2.30](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.30)（`c860549`，锁定 `core v0.2.85`，零 Core 改动）已正式发布**：根治 Windows 被控端在未解锁（锁屏 / UAC 安全桌面 / `--prelogin` 登录前）开启物理防窥隐私幕布时误报「被控端系统暂不支持物理防窥幕布」且解锁后不展示的问题——`rc-win32core` 将 OS 版本门控（`>= 10.0.19041`）前移至最先、`--prelogin` 严守零窗口直通 `Ok(())`（登录后经 `SessionSwitching` 重连用户态代理自动补发拉起）、用户态锁屏/UAC/熄屏/无物理屏落地「`Default` 桌面预置（解锁 0 ms 零闪屏）+ 待激活态 250 ms 有界轮询（稳态 0 Hz）」双层状态机、监听 `WTS_SESSION_UNLOCK | WTS_CONSOLE_CONNECT | WTS_REMOTE_CONNECT` 与 `WM_DISPLAYCHANGE`、修复 `rects_match_existing` 空切片短路与 `GetWindowDisplayAffinity` 精确回读校验（亲和性丢失先销毁旧窗防 fail-open）、新增无锁微秒单调 CAS 的 `is_secure_desktop_or_locked_fresh()` 统一收口 `dxgi.rs` 4 处冷路径、修复 `GetMessageW(...).0 > 0` 与零容量会合通道防超时孤儿线程，并外拆 `privacy_curtain_{state,visual,paint}.rs` 与 `power_tests.rs`；Item 1–3 逐项 6 维并发安全评审 + 全新独立终审全部 `PASS: 0 P0 / 0 P1 / 0 P2`，云端 `Windows CI & Release #49749918075` 4/4 全绿（`fmt + clippy -D warnings`、**`869 passed, 0 failed, 44 ignored`**、`Build Setup & ZIP`、`Publish GitHub Release`，5 份正式资产已发布并补全中文说明）。真机锁屏/解锁/登录前体验待装包实测确认。详见 §12、§13。<br>**2026-12-16 · Windows 全链路卡键/失焦/系统快捷键钩子/沉浸全屏与单应用窗口输入修复（Item 0–Item 5 逐项对抗评审 + 全量跨项终审 `ZERO_ISSUES_FOUND`）并双仓正式发版**：① [Core v0.2.85](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.85)（`af566e5`，`HostSession` 在线切入 `watch_only` 自动调用 `injector.release_all_held()` + 新增单测，本机 `nextest` **`2,042 passed, 0 failed, 2 skipped`** + `doc-test` 绿，`Core CI #49690345267` 7/7 绿、`Core Release Orchestrator #49690937383` 与 `Finalize Core Release #49692198465` 全绿，`isDraft=false` 9 份资产正式发布并补全中文说明）；② [Windows v0.2.28](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.28)（`3083cce`，锁定 `core v0.2.85`，零 `[patch]`，覆盖被控端 `HeldInputState`/带外 `ReleaseAllHeld`/`WinWindowInputRouter`、主控端 `DesktopHeldInputState`/FIFO 失焦/WTS 锁屏 100ms 宽限自愈/防 `WM_TIMER` 饿死、无阻塞 `WH_KEYBOARD_LL` 系统快捷键钩子（延迟安全卸载+失败熔断）、沉浸全屏统一 FIFO/`WM_INPUT` 前台门控/`WM_SYSCHAR` 去蜂鸣与多屏防劫持、单应用 `WindowHeldTracker` 8-bit 修饰位与栈上 `CreateParams` 消除 `WM_NCDESTROY` 双重释放 UB；本机 23 crate `x86_64-pc-windows-gnu` `fmt + clippy -D warnings` 0 警告，云端预检 `#49706822424` 与正式发布 `Windows CI & Release #49707548287` 4/4 全绿、**`842 passed, 0 failed, 44 ignored`**，5 份资产已发布并补全中文说明，已闭环 `TokenBoom/rabbitcontrol-win#43` 并在 `#42` 留言说明）。Windows 真机物理键盘/多屏/锁屏交互体验待装包实测确认。详见 §12、§13。<br>**2026-12-16 · macOS 卡键根因与 14 项连锁缺陷全链修复（含被控端断流兜底松键契约）经逐项评审 + 跨仓终审闭环并跨 4 仓正式发版（Windows 下游已建单）**：① [Core v0.2.84](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.84)（`6f46451`，`InputInjector::release_all_held` 默认契约 + `HostSession` 全路径离流幂等释放，`Core CI #49593634651` 7/7 绿、`Finalize Core Release #495987…`/`#496001…` `isDraft=false` 9 份资产正式发布并补全中文说明）；② [Apple Media v0.2.76](https://github.com/TokenBoom/rabbitcontrol-apple-media/releases/tag/v0.2.76)（`6db2a32`，`Apple Media CI #49597679466` 2/2 + `Release xcframework #49597483315`/`#49599617155` 绿，2 份资产已发布并补全中文说明）；③ `rabbitcontrol-android-media` `0.2.83`（`4414316`，`CI #49597709045` + `Release Android Native Runtime #49597483031` 绿，16 KB 页对齐 `.so` 与签名清单已汇聚至 `core v0.2.84`）；④ [macOS v0.2.73](https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.2.73)（`b1ecc6f`，锁定 `core v0.2.84` + `apple-media v0.2.76`，零 `[patch]`，本机 `nextest` **`778 passed, 0 failed, 35 skipped`** + 4 doc-tests，`macOS CI #49601155539` 2/2 绿、双架构 `macOS Release #49609801234` 3/3 全绿发布 5 份资产并补全中文说明，已同步 `MACOS_CLIENT_CAPABILITIES.md`）；Windows 下游跟踪单 `TokenBoom/rabbitcontrol-win#43` 已由 `v0.2.28` 闭环。真机物理键盘 `SystemShortcutTap` 交互体验待安装 `v0.2.73` 后实机确认。详见 §12、§13。<br>**2026-12-15 · `rabbitcontrol-win` `main`（`a4df1cf`，0 行改 Core）已推送**：根治 Windows 设置页「编码显卡 / 解码显卡」下拉框在安装虚拟显示器驱动（IddCx，如 USB Mobile Monitor / GameViewer Virtual Display）时出现多条重复核显 `#1/#2/#3` 的问题——`rc-d3d11` 新增 `adapter_filter.rs`（`OnceLock` 无锁动态解析 `System32\gdi32.dll` `D3DKMT*`、RAII 关闭内核句柄、fail-open 降级、零 UMD 加载不唤醒休眠独显），经 `D3DKMTQueryAdapterInfo(KMTQAITYPE_ADAPTERTYPE)` 严格过滤 `IndirectDisplayDevice=1`、`RenderSupported=0` 与 `SoftwareDevice=1`，同步接线 `list_hardware_adapters()`（含非零 LUID 去重）、`probe_primary_adapter_info()`、`probe_adapter_info_by_luid()`、`SharedDevice::{find_primary_hardware_adapter, create_for_vendor, create_on_luid}`（保持 `open_isolated_device_by_luid*` 与 `rc-capture-win` 不过滤以确保虚拟屏采集无损）；4 项分步实现 + 逐项与全量终审（零锁竞争/死锁/风暴/阻塞/乱序）0 缺陷，macOS 交叉 `fmt + 15 crate clippy --all-targets -D warnings` 0 警告，Windows 测试机（Intel UHD + RTX 3080 Ti + 2 个 IddCx 虚拟屏）交叉编译运行 `rc-d3d11` 全量单测与实机活检 **`26 passed, 0 failed, 1 ignored`**（仅返回 2 张物理卡，无 `#1/#2/#3`，主卡 LUID 三路一致）。详见 §12、§13。<br>**2026-12-15 · 静止画面无损文字锐化 30 Mbps 码率阈值默认策略（`< 30 Mbps` 默认开启、`≥ 30 Mbps` 默认关闭 + 显式用户覆盖 `still_refinement_user_override` 永不被码率联动覆写）跨 6 仓逐项对抗评审 + 跨仓终审（`0 blockers, 0 warnings`）并全量正式发版（iOS 下游已建单）**：① [Core v0.2.83](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.83)（`7eadb54`，本机 `nextest` **`2,040 passed, 0 failed`** + `doc-test` 绿，`Core CI #49514058209` 7/7 绿，`Finalize Core Release #49518170924` `isDraft=false` 9 份资产正式发布并补全中文说明）；② [Apple Media v0.2.75](https://github.com/TokenBoom/rabbitcontrol-apple-media/releases/tag/v0.2.75)（`4f81136`，`Apple Media CI #49516093400` + `Release xcframework #49517426757`/`#49517493887` 绿，已补全中文说明）；③ `rabbitcontrol-android-media` `0.2.82`（`d6f6e8f`，`CI #49516111421` 绿，16 KB 页对齐 `.so` 与签名清单已汇聚至 `core v0.2.83`）；④ [macOS v0.2.72](https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.2.72)（`3d5f611`，锁定 `core v0.2.83` + `apple-media v0.2.75`，本机 `nextest` **`770 passed, 0 failed`** + 4 doc-tests，`macOS CI #49524884370` + 双架构 `macOS Release #49525076558` 3/3 全绿发布 5 份资产并补全中文说明）；⑤ [Windows v0.2.27](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.27)（`802925e`，锁定 `core v0.2.83` 且含 `5e76d00` 原厂硬解优先，`Windows CI & Release #49524893146` 4/4 全绿、**`819 passed, 0 failed, 44 ignored`**，5 份资产已发布并补全中文说明）；⑥ [Android v0.2.14](https://github.com/TokenBoom/rabbitcontrol-android/releases/tag/v0.2.14)（`4ecc33a`，内置 `core v0.2.83` / `android-media 0.2.82`，`Android CI #49525672661` + `Release Android APK #49525680786` 全绿发布 2 份资产并补全中文说明）。iOS 下游跟踪：`TokenBoom/rabbitcontrol-ios#33`。详见 §12、§13。<br>**2026-12-15 · `rabbitcontrol-win` `main`（`5e76d00`，锁定 `core v0.2.82`，零 Core 改动）已推送**（已随 `v0.2.27` 正式发布）：Windows 解码默认切换为三厂原厂硬解优先（NVIDIA NVDEC / Intel oneVPL / AMD AMF），补齐零锁运行期同设备单向 MF 兜底（`NativeWithMfFallbackDecoder`：先释放原厂并推进 `decoder_epoch`、首帧 IDR 原地重放、`flush()` 惰性释放、`InvalidConfig` 归一化 `Error::Decoder`）、单应用窗口模式接入统一解码工厂（`create_decoder_on_device` + 连续 3 错熔断 + `shutdown` 原子快速退出）、三厂对称探测且原厂命中短路跳过 MF、`win-caps-v6` 缓存代次与策略指纹隔离/Core 缓存自愈/`CAPS_GENERATION` 世代守卫、`GPU_PREFS_RELOAD_LOCK` 独立串行及 `rc-cli probe-caps` 退出码透传；4 项逐项评审 + 全量 diff 独立对抗终审 **`PASS (0 issues)`**，23 crate `fmt + x86_64-pc-windows-gnu clippy --all-targets -D warnings` 0 警告、Windows 测试二进制交叉链接通过、跨平台单测 **126/126** 全绿。详见 §12、§13。<br>**2026-12-15 · Windows 静止文字闪烁补充核验**　macOS 主控关闭无损文字锐化后闪烁消失。Windows v0.2.26 两个 15 秒窗口各编码 59 帧、发送 0 张 IDR，静止快照由 24 次降至 0 次。前次编码器回环未覆盖此场景。合成文档对照 1/1 通过无损还原校验，未改产品行为。<br>**2026-12-15 · [Windows v0.2.26](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.26)（`944a2fa`，锁定 `core v0.2.82`，零 Core 改动）已正式发布**：根治 Windows 被控端 DXGI `ACCESS_LOST` 670 ms 画面冻结与「远端屏幕已熄灭，正在唤醒…」误报（`DuplicationSource` 先释放旧 `IDXGIOutputDuplication`/中转纹理 + `IDXGIFactory1::IsCurrent()` 校验 + 先 `drop` 旧源整源重建、`SilentHealGate` 2 s 冷却静默自愈与 `ResolutionChanged` 快路径、`RecoveryBackoff` 1 s/3 帧病态抖动防风暴与 5 s 独立日志折叠、Windows 控制端中性文案 + `HostScreenHintTracker` 1 s 防抖与 500 ms 门控活跃 HUD 自愈）；独立对抗评审经 R1（1 P1 + 3 P2）→ R2 **`ZERO_ISSUES_FOUND`**，本机全仓 23 crate `x86_64-pc-windows-gnu` `fmt + clippy -D warnings` 0 警告，云端 `Windows CI & Release #49496561693` 4/4 全绿（**`805 passed, 0 failed, 44 ignored`**，5 份正式资产已发布）。详见 §12、§13。 |
| 此前状态 | **2026-12-15 · Windows 解码器 DLL 来源验证**（独立探针，系统扩展保留）18/18 组符合预期，HEVC、AV1 均从应用目录正确出帧。尚未集成正式客户端，未测无扩展机器。本次未改产品代码。<br>**2026-12-15 · Windows 被控端 HEVC / H.264 静止文字闪烁双仓全链修复与真机验证闭环（`rabbitcontrol-core` `main` + `rabbitcontrol-win` `main`，逐项评审 + 独立红队终审 `ALL CLEAR`）**：① Core 补齐分原因 IDR 1 Hz 观测日志、`DeliveryTracker` `wire_seq` 连续性闭环 + `IdrController` `InFlight` `WatchdogStall` 重试风暴冻结、已确认静屏尾帧 2 s 复探退避与 `HostSession::idr_requests_armed()` 去重（`fmt` + 严格 `clippy -D warnings` + 全量 `nextest` **`2,036 passed, 0 failed, 2 skipped`**，`rc-session + rc-client-core` 复跑 **`1,418 passed`**）；② Win Intel oneVPL 补齐多帧持续稀疏更新（66–250 ms）H.264 专用积分（严禁 6 fps 误触发 HEVC Reset），NVIDIA NVENC 落地单帧稀疏 RC Reset（160/224 KB VBV 硬上限 + 同 Level/Main Tier 码率上限锚定零改写 SPS/VPS/PPS + `wants_idle_drain_for_pending_update()` 完成后立即无重置还原 + 慢 Reset 双阈值熔断），RTX 3080 Ti 1440p@165Hz/30Mbps 下 H.264 最低文字 PSNR **`22.57 → 37.29 dB`**（RMS `16.872 → 1.658`）、HEVC **`22.44 → 38.29 dB`**（RMS `16.742 → 1.682`，500 ms 节拍 RMS `12.023 → 0.097`），参数集逐字节一致、240 帧 165 fps 滚屏与 2/4 Mbps 弱网门控全绿，Intel H.264 165fps `166 ms` `33.50 → 35.38 dB`、HEVC 保持 `43.52 dB`、`desktop_idr` 3/3 全绿；Win `x86_64-pc-windows-gnu` `fmt + clippy -D warnings` 0 警告、编码单测 **49/49** 全绿。详见 §12、§13。<br>**2026-12-15 · 跨 5 仓视频编解码机制重构（移除运行期性能跑分、严格双端硬编硬解 `AV1 > HEVC > H.264` 自动选路、无「自动」三项排序菜单、不支持禁用沉底与 H.264 软编软解末位兜底）已全量独立终审闭环并正式发版（移动端已提适配 Issue）**：① [Core v0.2.82](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.82)（`a2dcd91`，本机 `nextest` **`2,032 passed, 0 failed, 2 skipped`** + `doc-test` 绿，`Core CI #49480075481` 7/7 绿、`Finalize Core Release #49481185919` `isDraft=false` 9 份资产正式发布并回填中文说明）；② [Apple Media v0.2.74](https://github.com/TokenBoom/rabbitcontrol-apple-media/releases/tag/v0.2.74)（`d8ebd8b`，`nextest` 107 passed + 1 doc-test，`Apple Media CI #49480832392` + `Release xcframework #49480609719`/`#49481272659` 绿，已回填中文说明）；③ `rabbitcontrol-android-media` `0.2.81`（`cd413c3`，`nextest` 170 passed，`CI #49480865281` + `Release Android Native Runtime #49480610060` 绿）；④ [Windows v0.2.25](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.25)（`6866dfb`，锁定 `core v0.2.82`，`hardware-caps-win-v5` 零帧探测、MF→NVDEC/oneVPL 自动硬解路由、无「自动」三项排序菜单与原子合并 `ReloadMediaCaps`，预检 `#49481117331` 双绿、正式标签 `#49481607090` 4/4 全绿、**`796 passed, 0 failed, 41 ignored`**、5 份正式资产已发布并回填中文说明）；⑤ [macOS v0.2.71](https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.2.71)（`8ec7115`，锁定 `core v0.2.82` + `apple-media v0.2.74`，HEVC/H.264 双槽零帧 VT 探针、H.264 软编兜底、零 `.innerHTML` 动态重排三项菜单并同步 `MACOS_CLIENT_CAPABILITIES.md`，本机 `769 passed, 0 failed, 35 skipped` + 4 doc-tests，`macOS CI #49481735228` 与双架构 `macOS Release #49481828127` 3/3 全绿发布 5 份资产并回填中文说明）。移动端适配 Issue：`TokenBoom/rabbitcontrol-ios#32`、`TokenBoom/rabbitcontrol-android#69`。详见 §12、§13。<br>**2026-12-15 · Windows 被控端静止文字闪烁排查**　Intel oneVPL 和 NVIDIA NVENC 的 HEVC / H.264 均复现周期性恢复帧引起的文字亮度波动。两轮各 40 组，Windows 诊断 2/2、原硬件回归 3/3、编码单测 43/43、Core 定向测试 91/91。165 fps 下 NVIDIA HEVC 恢复时文字 PSNR 最低 22.44 dB。未改生产行为，现场逐次触发原因待核对。详见 §12、§13。<br>**2026-12-15 · [Windows v0.2.24](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.24)（`31c475a`，锁定 [Core v0.2.81](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.81) `c1fa62e`，零 Core / Server 改动）已正式发布**：在设置 → 常规 → 画质新增 **「编码显卡 / 解码显卡」独立物理显卡下拉选择**（无冗余「自动」项、直接选中当前生效物理卡、纯 DXGI 零休眠唤醒枚举、弱引用多卡 `DevicePool` + 会话级 `EncodeDevicePinGuard`/`DecodeDevicePinGuard` + 跨卡 `FrameRelay` + `win-caps-v4` 双方向多卡历史仓 0ms 瞬切 + 跨进程同步 + 安全锁防护，Phase 1–5 逐项独立复核与全仓终审闭环），预检 `Windows CI & Release #49448694492` 双绿、正式标签 `#49449070011` 4/4 全绿（`fmt + clippy -D warnings`、**`794 passed, 0 failed, 41 ignored`**、5 份正式资产已发布并回填中文 Release Notes）；多 GPU 真机跨卡采集/硬编与副卡硬解目视体验待安装正式包后实机验收。<br>**2026-12-14 · [Windows v0.2.23](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.23)（`622d57e`，锁定 [Core v0.2.81](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.81) `c1fa62e`，零 Core / Server / 媒体热路径改动）已正式发布**：完整落地 **Windows 重启/注销登录前无人值守被控 + 用户态常驻代理（托盘开/关/重启 GUI 0 断线 0 重连）** 统一架构（S1–S6 逐项独立对抗评审 + 全量跨模块并发/锁序/协议/安全终审 0 issues 闭环），`Windows CI & Release #49318866740` 预检双绿、正式标签发布 `#49319680662` 4/4 全绿（`fmt + clippy -D warnings`、**`781 passed, 0 failed, 41 ignored`**、5 份正式资产已发布并回填中文 Release Notes）；真机冷重启/登录交接与托盘开窗 0 重连待实机回归验收。<br>**2026-12-14 · 第一阶段硬件编解码选择、手动覆盖、能力/性能解耦与诚实硬件加速归属（`codec_choice_v1`）跨 6 仓已全部无补丁推送、云端 CI 全绿并完成核心与 macOS 正式发版（移动端已提适配 Issue）**：① [Core v0.2.81](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.81)（`c1fa62e`，`Core CI #49266775785` 7/7 绿、`Finalize Core Release #49270882063` 9 份资产正式发布并回填中文说明）；② [Apple Media v0.2.73](https://github.com/TokenBoom/rabbitcontrol-apple-media/releases/tag/v0.2.73)（`22b9fe3`，`Apple Media CI #49268005613` + `Release xcframework #49269467892`/`#49269520692` 绿，已回填中文说明）；③ `rabbitcontrol-android-media` `0.2.80`（`704a4fd`，`CI #49268071256` + `Release Android Native Runtime #49269523753` 绿）；④ [macOS v0.2.70](https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.2.70)（`48720f4`，锁定 `core v0.2.81` + `apple-media v0.2.73`，本机 `769 passed, 35 skipped` + `4 doc-tests`，`macOS CI #49277008316` 与双架构 `macOS Release #49277259341` 3/3 全绿发布 5 份资产并回填中文说明）；⑤ `rabbitcontrol-win` `main`（`7e0de72`，锁定 `core v0.2.81`，`Windows CI & Release #49268735802` `fmt+clippy` + `test` 双绿）；⑥ `rabbitcontrol-server` `950b199`（仅同步 `docs/02-protocol-and-api.md` §9，零服务端运行代码修改）。移动端适配 Issue：`TokenBoom/rabbitcontrol-android#66`、`TokenBoom/rabbitcontrol-ios#31`。详见 §12、§13。<br>**2026-12-14 · [Windows v0.2.22](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.22)（`8930687`，锁 [Core v0.2.80](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.80) `2419fe6`）已正式发布。** 完整合入并经逐项+跨项独立终审闭环：① Windows 120fps HEVC 能力修复与全系硬解恢复（Core 角色拆分 + 会话内实时刷新，本机 `2,010 passed`，`Core CI #49208969791` 7/7 绿，Release 9 资产已发布，下游跟踪 `android-media#11`；Win 解耦解码探测 + `hardware-caps-win-v3.json` + 跨进程双层文件锁 + `rc-host-agent` 接管提前探测 + `rc-decode-vpl` LUID 精确匹配，测试机 `rc-cli probe` 三系硬解 0/3→3/3）；② 采集纹理环全生命周期无锁占位守卫 `Nv12Ring`（DXGI + WGC，根治排队纹理覆写回跳与同步 MF 无护窗）与 Intel oneVPL 静屏清晰度加固（HEVC 224 KB / `39.47 dB`、`110 KB`，H.264 160 KB / `42.33 dB`、`134 KB`，弱网 `>=8 Mbps & >=75%` 门控将 2/4 Mbps 1s 节拍单帧峰值压至 `13.8–35.0 KB`，加剩余预算/冷却/双阈值慢 Reset 熔断与 `PARTIAL_ACCELERATION` 毒化，`rc-capture-win` 真机 29/29 + `desktop_idr` 3/3 全绿）；③ 像素滚轮动态主轴过滤修复。`Windows CI & Release #49227911367` 4/4 全绿（`fmt + clippy -D warnings`、**`750 passed, 0 failed, 41 ignored`**、5 份正式资产已发布）。<br>**2026-12-14 · [macOS v0.2.69](https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.2.69)（`5e047d6`）与 [Windows v0.2.21](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.21)（`f59a35b`，已闭环 `win#41`）双端均已对齐锁定 [Core v0.2.79](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.79)（`8e45fe8`）正式发布**；macOS `v0.2.69` 锁定 Core `v0.2.79` + Apple Media `v0.2.72` 并补齐远程检查/升级 Windows 被控端（本地 `766 passed + 4 doc-tests`，`macOS CI #49194072289` 与双架构 `macOS Release #49194157879` 全绿）。macOS→Windows 端到端真机滚轮 A/B、静默升级回连与前序双机弱网/长稳/高 DPI 目视体验仍待实机验收。详见 §12、§13。 |
| 上次发版验收（受控工况） | **已发版（`core v0.2.25` / `apple-media v0.2.22` / `android-media 0.2.25` / `macos v0.2.23` 四仓全绿正式发布，双仓真机 A/B 与独立对抗评审全闭环，未提下游 Issue）**：100% 实证并根治 3K@120Hz 拖动窗口掉帧/飙丢包/不跟手与稳态掉帧三大问题（并实证后台窗口被任意前景应用遮挡掉 60Hz 属 macOS WindowServer 后台合成降频机制）——① `rc-net` / `rc-session`：`MIN_PACING_RATE_BPS 24→36 Mbps`、`Pacer` 稳态窗口扩至 `40ms`（`>=24M` 底限 `192 KiB`、`<24M` 窄带保 `64 KiB`、上限 `384 KiB`）、编码前背压收紧至 `12ms`（`48–96 KiB`）、`effective_coalesce_horizon` 降至 `12M` 彻底消除 Apple AVE 3K@120 硬件码率下限（`26–32 Mbps`）撞爆 Pacer 引发的 `5–10%` 假丢包与 IDR 风暴；② `Transport::notify_fec_recovered` + `FrameAssembler::drain_fec_recovered_headers()` 回填 `ArrivalTracker`，杜绝 FEC 已恢复分片 500ms 后过期计为假 NACK；③ `quinn` 升级为角色非对称 `transport_config_for_role`（Host→Controller 视频 `pkt=32 / ack_eliciting=8 / 5ms`，Controller→Host 输入 `pkt=3 / ack_eliciting=0 / 1ms / reorder=2`），叠加 `input_window=1ms` + `InputBatcher::has_pending()` 1ms poll 上限 + `HostSession::run` 1ms 休眠 + `HostSession::tick` `Some(vec![])` 置 `busy=true` + `ClientSession` `net_stats_cache` 10ms 节流与 `ControllerPipeline` 90Hz+ 3/3 对齐；④ `macos`：`rc-input-macos` 置 `CGEventSourceSetLocalEventsSuppressionInterval(0.0)`、补全 `MOUSE_EVENT_DELTA_X/Y`（整点量化防亚像素漂移）、贯通 `MOUSE_EVENT_NUMBER` 与拖拽 `CLICK_STATE`；`rc-platform-macos` 将真机 `CGEventPost` 卸载至 `QOS_CLASS_USER_INTERACTIVE` 非阻塞 `rc-input-inject` 线程（队尾 Move 合并、释放事件零丢弃）；`rc-encode-vt` 上浮码率与 `set_bitrate` 均避开 `in_flight>0` 同步排空（12 帧/100ms 兜底）；`rc-capture-macos` 撤除 `Sparse120Pacer` 60fps 限帧并对齐 `SCK_SURFACE_POOL_DEPTH=8`；`rc-ui` 前端 Stage 补齐 `user-select:none / touch-action:none`、`.sn-hud-wrap { pointer-events:none }`、`setPointerCapture`、`pointercancel`/`lostpointercapture`/`blur` 安全松键与 `2ms` 移动合批。真机 A/B：`D1` 洁净 6ms LAN 拖动从 `54–68fps / 5.3–10.0% loss / 36–37ms frm / pDrop=178–267 / 46 IDR` 提升至 **`120fps / 0.00% loss / 24.4ms frm / pDrop=0 / 0 IDR / 输入 3.6–4.2ms`**；`D2` 2.5% Wi-Fi 丢包从 `50–65fps / 9–14%` 提升至 **`64–99fps / 0.18–0.50%`**；`V1a`（`120fps / 0 drops`）与 `deep3`（`R4 16.36ms / R5 18.42ms`）零回退；四仓 CI & Release 全绿，详参 §12–§13 |
| 你的第一个动作 | 读完 §1–§5，然后接 §8 的第一张任务卡 |

---

## 1. 必须理解的一件事：我们到底在解决什么问题

RustDesk 的参数上限是 120fps，但实际用起来很卡。**我们读过它的源码**，找到了精确原因（不是猜的）：

| # | RustDesk 的实际做法 | 源码位置 | 后果 |
|---|---|---|---|
| **Q3** | 接收端队列 **120 帧** | `src/client.rs:114` `VIDEO_QUEUE_SIZE` | **画面晚 2 秒** |
| **Q1** | `INIT_FPS = 15`，连接后前 1 秒强制 15fps | `src/server/video_qos.rs:54,828` | 起步只有 15fps |
| **Q4** | 帧率升 `+1`、降用除法（不对称） | `video_qos.rs:546` vs `:523` | 恢复要 9 秒+ |
| **Q5** | 静止时重复编码同一帧最多 10 次 | `video_service.rs:729,935` | 纯浪费 |
| **Q2** | 帧率判定依赖 **1Hz** 网络探针 | `connection.rs:510` | 感知慢 1 秒 |
| **Q6** | 延迟测量被队列污染（源码注释自认） | `video_qos.rs:43-44` | 数据失真 |

**这六条就是我们的产品定义。** Q1–Q6 每一条都必须在代码里有对应实现、在测试里有覆盖、在验收里有可测指标。

详细论证见 [`reference/adr/0004-rustdesk-fork-evaluation.md`](docs/reference/adr/0004-rustdesk-fork-evaluation.md)。

### 1.1 一句话记住

> **队列必须有界。默认按 2 帧控制，高刷、IDR 突发和预编码透传按铁律 1 分层验收。**

---

## 2. 六条不可违反的铁律

违反任一条，任务视为未完成（不论测试是否绿）。

### 铁律 1：按阶段限制积压，默认上限为 2 帧

2026-12-13 确认保留现有分档。原文按单一数字描述所有队列，无法区分等待解码、已经提交和仍在重组的帧。下表明确现有上限，本轮没有扩大容量。

| 阶段 | 现行上限 | 如何验证 |
|---|---|---|
| 采集与呈现 | 采集邮箱单槽，呈现队列 1 | 覆写、过期、取消均释放旧资源 |
| 主机调度在途 | 普通编码低于 120 FPS 为 2，120–240 为 3，高于 240 为 4。预编码透传为 4 | 分别检查 89、90、119、120、240、241 FPS 下已提交未结算数和预算拒绝 |
| 桌面控制管线重组 | 默认 2，≥90 FPS 为 3 | 降档后检查后续收包时的淘汰与交付顺序 |
| 异步解码 | 解码在途最多 2。低于 90 FPS 待解最多 2，合计 4。≥90 FPS 常态待解 4，合计 6。IDR 突发及其排空期可待解 6，合计 8 | IDR 不再活跃后，总占用降至 4 或尾段达到 80 ms 时恢复常态准入。降档不强制截断旧积压，新帧按新档准入 |

禁止通过扩大队列来掩盖丢帧。分档验收须分别记录待解、在途、字节峰值、降档后自然排空、遇新 IDR 冲刷以及实际时延。超过场景延迟预算仍阻断放行。默认回环原有 2 帧门槛不变。

### 铁律 2：静止画面零编码

捕获返回 `None`（无变化）→ **什么都不做**，继续循环。
禁止重复编码同一帧，禁止为了「保活」发送媒体帧。保活走控制通道心跳。

### 铁律 3：内循环用 `cargo check`，禁止 `cargo build`

| 目的 | 命令 | 耗时 |
|---|---|---|
| 检查类型 | `cargo check -p <crate>` | ~0.1s |
| 跑测试 | `cargo test -p <crate>` | ~1s |
| 全量（提交前） | `cargo test --workspace` | ~1.5s |

`cargo build` 慢 3–10 倍且无额外验值。

### 铁律 4：时间必须注入，禁止在可测逻辑里读时钟

```rust
// ❌ 无法测试，必然 flaky
fn decide(&self) -> bool { Instant::now() < self.deadline }

// ✅ 时间由调用方传入
fn decide(&self, now_us: u32) -> bool { now_us < self.deadline }
```

参考 `crates/rc-sched/src/lib.rs`：18 个测试全部精确、无 sleep。

### 铁律 5：`rc-types` 是稳定层，`#[cfg]` 只在工厂函数

- 改 `rc-types` 会触发全 workspace 重编 → 只放数据结构/错误/newtype，不放 trait
- `#[cfg(target_os)]` **只允许出现在工厂函数内**，业务层必须平台无关

### 铁律 6：不用 ffmpeg，热路径直调系统 API

- macOS：`ScreenCaptureKit` + `VideoToolbox`
- Windows：DXGI Desktop Duplication + NVENC
- **禁止**引入 `ffmpeg-next` / `ffmpeg-sys` / 任何 ffmpeg 绑定
- 软件编码兜底用 `openh264` crate（它不依赖 ffmpeg）

---

## 3. 技术栈与关键决策

| 项 | 决策 | 依据 |
|---|---|---|
| 语言 | **Rust** | [ADR-0003](docs/reference/adr/0003-final-rust-decision.md)：低延迟要求媒体管线 in-process |
| 传输 | **QUIC（`quinn`）**，媒体走 datagram，控制走 reliable stream | [03-protocol](docs/reference/design/03-protocol.md) |
| 不做 | fork RustDesk | [ADR-0004](docs/reference/adr/0004-rustdesk-fork-evaluation.md)：AGPL-3.0 + 190k 行 |
| 编码 | macOS `VideoToolbox`（P0）、Windows NVENC（P1）；**`RealTime=true` 必须设** | [04-platforms](docs/reference/design/04-platforms.md) |
| 采集 | macOS `ScreenCaptureKit`（P0）、DXGI（P1） | 同上 |
| 服务端 | 语言待定（Go/Rust 均可），接口先按 protobuf 定死 | 不阻塞 M1 |

### 3.1 延迟预算（必须逐项兑现）

1080p60 局域网，端到端 **22ms**，SLO 25ms：

| 阶段 | 预算 |
|---|---|
| 屏幕变化 → 采集返回 | 4ms |
| 脏区分析 | 1ms |
| 调度排队 | 0ms |
| 编码（VT/NVENC 最快档） | 5ms |
| 打包 + FEC | 1ms |
| 网络（局域网） | 5ms |
| 重组 + 抖动缓冲 | 1ms |
| 解码 | 3ms |
| 呈现 | 2ms |
| **合计** | **22ms** |

**回环模式（M1 Gate）不含网络段，门槛 = 18ms。**

---

## 4. 工程结构

```
rabbitControl/
├── TASK.md                    ← 你正在读的文件（唯一入口）
├── AGENTS.md                  ← 编排纪律（多 agent 时看）
├── Cargo.toml                 ← workspace + 编译提速 profile
├── crates/
│   ├── rc-types/          ✅ 27 测试        数据结构、错误、ID、像素格式
│   ├── rc-diff/           ✅ 13 测试        脏区检测、重复帧判定
│   ├── rc-sched/          ✅ 18 测试        帧调度器（核心）
│   ├── rc-fec/            ✅ 18 测试        XOR 块 FEC
│   ├── rc-proto/          ✅ 16 测试        媒体包头二进制编解码
│   ├── rc-trace/          ✅ 15 测试        帧时间线埋点
│   ├── rc-capture/        ✅  8 测试        采集抽象层（CaptureBackend + 假后端）
│   ├── rc-capture-macos/  ✅ 11 测试 (+2)   macOS ScreenCaptureKit 采集（+2 真机/权限 ignore，已全绿）
│   ├── rc-encode/         ✅  9 测试        编码抽象层（Encoder + 假编码器）
│   ├── rc-encode-vt/      ✅ 16 测试 (+3)   macOS VideoToolbox H.264 硬编（+3 真机 ignore，已全绿）
│   ├── rc-decode/         ✅  3 测试        解码抽象层（Decoder + 假解码器）
│   ├── rc-decode-vt/      ✅  8 测试 (+2)   macOS VideoToolbox H.264 硬解（+2 真机 ignore）
│   ├── rc-render/         ✅  8 测试        呈现抽象层（Renderer + 假渲染器）
│   ├── rc-render-macos/   ✅  8 测试 (+1)   macOS Metal 零拷贝呈现（+1 真机 ignore）
│   ├── rc-input-macos/    ✅  8 测试 (+1)   macOS CGEvent 输入注入（+1 权限 ignore）
│   ├── rc-loopback/       ✅ 58 测试        回环测量框架、Q1–Q6 验收与 Gate 报告
│   ├── rc-pipeline/       ✅ 13 测试        M1 端到端管线编排（延迟/拖动/静态 CPU 达标，60s FPS 与静屏零编码待收口，见 §12）
│   ├── rc-cli/            ✅ 17 测试        诊断/验收 CLI（loopback / probe）
│   └── (待建) rc-net/（QUIC）、Windows（DXGI/NVENC/输入）、Linux、rc-encode-sw/（软件兜底）
└── docs/reference/    参考材料（31 篇，不要求全读）
    ├── adr/           决策记录
    ├── design/        设计文档
    ├── impl/          实现规格（API 契约、线格式、测试规范）
    └── tickets/       原始任务卡（本文 §8 已重新排序）
```

### 4.1 依赖方向（只能向下）

```
rc-cli / rc-pipeline
     ↑
rc-net, rc-loopback
     ↑
rc-capture-*, rc-encode-*, rc-decode, rc-render, rc-sched
     ↑
rc-diff, rc-fec, rc-proto, rc-trace
     ↑
rc-types   ← 最稳定，几乎不改
```

---

## 5. 参考实现（照抄，不要自创）

写新代码前，**先找一个结构最接近的现成 crate 读一遍**。这是提高一次通过率最有效的方法。

| 你要写的 | 读这个 | 学什么 |
|---|---|---|
| 状态机 / 决策逻辑 | [`crates/rc-sched/src/lib.rs`](crates/rc-sched/src/lib.rs) | 枚举代替 bool、时间注入、边界测试 |
| 纯算法 / 数据处理 | [`crates/rc-diff/src/lib.rs`](crates/rc-diff/src/lib.rs) | 缓冲复用、越界处理、真实 bug 回归 |
| 编解码 / 线格式 | [`crates/rc-proto/src/lib.rs`](crates/rc-proto/src/lib.rs) | 逐字节固定向量、错误带偏移量 |
| 编解码对称性 | [`crates/rc-fec/src/lib.rs`](crates/rc-fec/src/lib.rs) | 穷举式验证（每个丢包位置都测） |
| 诊断 / 统计 | [`crates/rc-trace/src/lib.rs`](crates/rc-trace/src/lib.rs) | 零分配热路径、JSON 导出、百分位 |
| 数据结构 / newtype | [`crates/rc-types/src/lib.rs`](crates/rc-types/src/lib.rs) | lint 声明、不变量校验 |

**照抄风格。** 参考实现里没有的模式，先问，不要发明。

---

## 6. 平台优先级（2026-11-20 变更）

| 优先 | 平台 | 状态 | 说明 |
|---|---|---|---|
| **P0** | **macOS 13+ (Apple Silicon)** | 主线 | 用户主要远控目标；开发机即是 |
| P1 | Windows 10 2004+ / 11 | 次要 | 用户次要目标；需物理机验证 GPU |
| P2 | Linux (X11 / Wayland) | 后续 | 归档，暂不投入 |

**这意味着：**
- 主线任务 = **T12（macOS 采集）→ T08（M1 Gate）**
- Windows 任务（T03/T04/T05/T10）**降为 P1，可延后**
- Linux 任务（T11）**P2，暂不做**

### 6.1 macOS 特有约束（必须提前知道）

| 坑 | 后果 | 处理 |
|---|---|---|
| 三重授权（屏幕录制/辅助功能/输入监控） | 缺一则无法工作 | 启动即检测 + 引导到系统设置 |
| `kVTCompressionPropertyKey_RealTime` 未设 | **延迟 +20–40ms** | 必须设为 `true` |
| TCC 按「签名 + bundle id」记录 | 重编译后权限失效 | 开发期用固定签名 |
| `SCStream` 不可复用 | 停止后 restart 崩溃 | 必须重建实例 |
| Retina 2x | 带宽翻倍 | 按逻辑分辨率下采样 |

---

## 7. 工作流程（每个任务固定六步）

```
1. 读 §8 指定的任务卡（docs/reference/tickets/Txx-*.md）
2. 读 §5 指定的参考实现
3. 写实现 + 写测试
4. cargo check -p <crate>       ← 反复，每次 ~0.1s
5. cargo test -p <crate>        ← 反复
6. cargo test --workspace       ← 提交前
7. 按本文 §9 自检 + 任务卡「验收标准」逐项确认
```

### 7.1 提交前必跑

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

三条全绿才算完成。

---

## 8. 任务顺序（按此执行，不要跳）

### 阶段 A：立起测量骨架（当前阶段，全部可在 macOS 完成）

| 序 | 任务 | 卡 | 产出 | 前置 |
|---|---|---|---|---|
| **A1** | 回环框架骨架 | [T02](docs/reference/tickets/T02-loopback-skeleton.md) | `rc-loopback`，假后端跑通 Q1–Q6 指标 | 无 |
| **A2** | CLI 入口 | [T07](docs/reference/tickets/T07-cli.md) | `rc-cli loopback/probe`，可执行验收 | A1 |

**A 阶段出口指标（全部可在假后端上验证）：**

| 指标 | 门槛 |
|---|---|
| 报告 JSON 字段完整度 | 与 `impl/40-diagnostics.md` §4 schema 逐字段一致 |
| `static_content` 时 `fps.encoded` | **== 0**（Q5） |
| `convergence_ms` | **≤1000**（Q1/Q4） |
| 默认回环队列深度 | **≤2**（Q3，其他配置见铁律 1） |
| `seed` 固定后重跑 | 结果完全一致 |
| 报告中的一致性不变式 | 全部成立 |

```bash
cargo run -p rc-cli -- loopback --static-content --duration 30s --report /tmp/a.json
jq '.fps.encoded' /tmp/a.json          # 必须为 0
jq '.gate.passed' /tmp/a.json          # 必须 true
```

> **为什么先做这个**：没有它，后面所有延迟数字都无法验证，只能靠猜。
> 它是「让 AI 能自己判断改得对不对」的关键设施。

### 阶段 B：macOS 真实管线（P0 主线）

| 序 | 任务 | 卡 | 产出 | 前置 |
|---|---|---|---|---|
| **B1** | macOS 采集 + VideoToolbox 编码 | [T12](docs/reference/tickets/T12-capture-macos.md) | `rc-capture-macos` + `rc-encode-vt` | A1 |
| **B2** | 解码与呈现 | [T05](docs/reference/tickets/T05-decode-render.md)（**需改 macOS 版**） | `rc-decode` + `rc-render` | B1 |
| **B3** | **M1 Gate 端到端串联** | [T08](docs/reference/tickets/T08-m1-pipeline.md)（**需改 macOS 版**） | `rc-pipeline`，跑出真实延迟 | B1, B2 |

**B1 出口指标（先于 B2，因为它是产品成立的前提）：**

| 指标 | 门槛 | 不达标怎么办 |
|---|---|---|
| VideoToolbox 单帧编码 P50 | **≤5ms** | 5–8ms 可重分配预算；>8ms 必须调整目标 |
| 采集 1080p60 帧率 | ≥58 | 检查 `SCStream` 配置 |
| 零拷贝验证 | 无 CPU 往返 | GPU 采样器确认 |
| `RealTime=true` 已生效 | 是 | 验证延迟分布 |

**B3 是硬门槛**，必须全部通过才进入阶段 C：

| 指标 | 门槛 |
|---|---|
| 端到端延迟 P50（1080p60，回环，不含网络） | **≤18ms** |
| 端到端延迟 P99 | ≤35ms |
| Displayed FPS | **≥58** |
| 静态画面 CPU（单核） | **≤8%** |
| 拖动窗口时 FPS | ≥55 |
| `unfinished` 帧数 | == 0 |
| `convergence_ms` | ≤1000 |
| `static` 时编码帧数 | == 0 |
| 60 FPS 默认回环队列深度 | ≤2（其他配置见铁律 1） |
| `--encoder-slowdown 2.0` 时延迟 | 不增长 |

### 阶段 C：网络与输入

| 序 | 任务 | 卡 | 前置 |
|---|---|---|---|
| C1 | QUIC 传输 | [T09](docs/reference/tickets/T09-net-quic.md) | 可与 B 并行（无平台依赖） |
| C2 | 输入通道 | [T10](docs/reference/tickets/T10-input-channel.md) | C1 |

**C 阶段出口指标：**

| 指标 | 门槛 |
|---|---|
| 输入延迟（点击→对端响应） | **≤ RTT + 5ms** |
| 100KB 帧分片重组 | 逐字节一致 |
| 3% 丢包下重组成功率 | >95%（FEC 生效） |
| `DEFAULT_MAX_CONCURRENT_FRAMES` | **== 2** |

### 阶段 D：Windows 支持（P1，延后）

| 序 | 任务 | 卡 | 前置 |
|---|---|---|---|
| D1 | Windows DXGI 采集 | [T03](docs/reference/tickets/T03-capture-windows.md) | B3 完成 |
| D2 | NVENC 编码 | [T04](docs/reference/tickets/T04-encode-nvenc.md) | D1 |
| D3 | Windows 输入 | [T10](docs/reference/tickets/T10-input-channel.md)（Windows 部分） | C1 |

**D 阶段出口指标：** Windows 平台达到与 B3 同等的延迟与帧率（NVENC 单帧 P50 ≤6ms）。
弱网表现见 §9.1 的 3% 丢包场景。

#### Windows 统一测试与统一修复清单（2026-11-21 记账，用户裁决：后面统一测、统一修）

进入 D 阶段（拿到 Windows 真机）后**一次性**处理，不做零散补丁。当前全部处于「已记账、待真机」状态：

| # | 待办 | 现状（文件） | 真机上要做什么 |
|---|---|---|---|
| W1 | SendInput 注入实现 | `crates/rc-input-win/src/inject.rs` 骨架恒 `Err`（cfg(windows)，本机不参与编译故未盲写） | 实现 `SendInput` 注入 + `KEYEVENTF_SCANCODE`，补齐 `injector_failure_is_returned_not_panicked` 的 win 侧真跑 |
| W2 | I10 注入后 `GetCursorPos` 校准 | 同上，仅 extern 声明 + TODO（`inject.rs:134-138`） | 注入后读光标位置比对、超差重注/上报；按卡内硬性条目验收 |
| W3 | Windows 捕获器 | `crates/rc-input-win/src/capture.rs` 骨架（`WH_MOUSE_LL` 需专用消息循环线程） | RawInput / 底层钩子捕获 → `InputEvent`；坑 3/4/5（多显示器负坐标、布局差异用扫描码、钩子消息循环）见 T10 卡 |
| W4 | `cargo test -p rc-input-win` 真跑 | macOS 上编译为空、**0 假测试**（骨架里刻意不写空过测试） | 卡内 11 项测试名在 win 侧全量真跑 |
| W5 | T10 卡真机手动验收（Windows 部分） | 未执行（`T10-input-channel.md:157-171`） | 1000Hz 划动包数实测、Shift 大写、Win 键、连点 10 次、Ctrl+Alt+Del 特殊通道 |
| W6 | UAC 提权窗口注入 | T10 卡坑 2（需 SYSTEM） | 记 TODO 或按需实现 |

**纪律**：W1–W5 在 Windows 真机到位前**不写任何 cfg(windows) 实现代码**——本机编译不经过，写了就是未验证代码（先测后拆）；到机后按本清单开一轮 workflow 统一实现、统一测试、统一回写本表。

### 阶段 E：Linux（P2，暂不做）

[T11](docs/reference/tickets/T11-capture-linux.md) — 归档待命。

### 阶段 F：产品化

软件编码兜底 [T06](docs/reference/tickets/T06-encode-software.md)（CI 无 GPU 时需要）、
服务端、打包、自动更新。详见 [`reference/design/06-milestones.md`](docs/reference/design/06-milestones.md) 的 M5/M6。

**F 阶段（发布前）出口指标：**

| 指标 | 门槛 |
|---|---|
| 画面冻结（>500ms） | 30 分钟会话内 **0 次** |
| 8 小时长跑 | 无崩溃、内存增长 <5% |
| 点击连接到出画面 | <800ms |
| 盲测优于 RustDesk | **≥70% 选 RC**（5 人 × 3 场景） |
| 4K 局域网 | FPS ≥45、P50 ≤60ms |

---

## 9. 完成定义（每项都要有证据）

| # | 检查 | 验证命令 |
|---|---|---|
| D1 | 编译 | `cargo check -p <crate> --all-targets` |
| D2 | 该 crate 测试 | `cargo test -p <crate>` → `N passed; 0 failed` |
| D3 | 全仓不受影响 | `cargo test --workspace` → 数量 ≥ 107 + 新增 |
| D4 | clippy | `cargo clippy --workspace --all-targets -- -D warnings` |
| D5 | 格式 | `cargo fmt --all -- --check` |
| D6 | 无新增 unsafe（业务层） | `grep -rn "unsafe" crates/<crate>/src` |
| D7 | 无 `Box<dyn Error>` 跨 crate | `grep -rn "Box<dyn Error>" crates/<crate>/src` |
| D8 | 无 ffmpeg 依赖 | `grep -rn ffmpeg crates/` |
| D9 | 默认队列 ≤2，高刷等例外见铁律 1 | 检查实际占用、切档、排空和延迟 |

**报告格式（缺「验证证据」一节视为未完成）：**

```markdown
## 完成情况
### 改动文件
### 验证证据
$ cargo test -p rc-xxx
test result: ok. 12 passed; 0 failed
$ cargo test --workspace
合计 119 passed; 0 failed
### 实现说明（关键决策 1-3 句）
### 未完成 / 已知问题（若无则写「无」）
```

### 9.1 产品级验收指标（SLO 矩阵）

**这一节是产品能否成立的判据。** 上面的 D1–D9 是「代码质量」，这一节是「产品能力」。

权威定义见 [`reference/design/01-overview.md`](docs/reference/design/01-overview.md) §4；此处为必须随身携带的摘要。

| 场景 | 分辨率 | Displayed FPS | 延迟 P50 | 延迟 P99 | 画质策略 |
|---|---|---|---|---|---|
| **局域网千兆/有线** | 1080p60 | **60** | **≤25ms** | **≤40ms** | 高质量 |
| 同城 Wi-Fi 6（RTT 20ms） | 1080p60 | ≥50 | ≤50ms | ≤80ms | 平衡 |
| 跨地域（RTT 80ms, 1% 丢包） | 1080p60 | ≥40 | ≤110ms | ≤180ms | 平衡 |
| 弱网（RTT 80ms, **3% 丢包**） | 1080p | ≥30 | ≤150ms | ≤250ms | 降质保帧 |
| 4K 局域网 | 3840×2160 | ≥45 | ≤60ms | ≤100ms | 高质量 |
| **静态画面** | — | — | — | — | **CPU ≤8% 单核** |

#### 附加质量标准（不可协商）

| 指标 | 门槛 | 为什么关键 |
|---|---|---|
| 画面冻结（>500ms 无更新） | 30 分钟会话内 **0 次** | 用户抱怨「卡」的主要来源 |
| `Displayed FPS` 与 `Encoded FPS` 差值 | **<5%** | 差值大 = 帧在半路被丢，编码再快也没用 |
| 会话中断（非网络原因） | <0.5% | 稳定性 |
| 8 小时会话内存增长 | <5% | 长会话可用性 |
| 点击连接到出画面 | <800ms | 启动速度感知 |
| 主观盲测优于 RustDesk | **≥70% 选 RC** | 最终判据（5 人 × 3 场景） |

#### 各阶段负责验证哪些指标

**不要把全部指标堆到 M1——M1 只验证「本机能测的部分」。**

| 阶段 | 验证指标 | 本阶段不测 |
|---|---|---|
| **A**（T02/T07） | 报告 schema 完整、`static` 时编码帧数 ==0、`convergence_ms ≤1000`、队列 ≤2 | 真实延迟（假后端） |
| **B3**（T08） | 局域网 1080p60：**P50 ≤18ms（回环）、P99 ≤35ms、Displayed FPS ≥58、静态 CPU ≤8%、拖动 FPS ≥55** | 网络相关指标 |
| **C**（T09/T10） | 输入延迟 ≤ RTT+5ms | 弱网（需损伤注入） |
| **D**（M2/M3） | 3% 丢包：无冻结、FPS ≥30；连接迁移不断流 | 4K |
| **E**（M4） | 4K：FPS ≥45、P50 ≤60ms；跨平台互连 | — |
| **发布前** | 盲测 ≥70%、8h 长跑、冻结 0 次 | — |

#### 关键性能前提实测结论

VideoToolbox `RealTime=true` + `EnableLowLatencyRateControl=true` 单段编码与 B3 真机全链（`sck → videotoolbox → videotoolbox → metal`，隐私幕布，`max_in_flight=2`）均已完成深度调优与真机终验。**2026-11-21 M1 Gate 终验全项通过**（终验配置：回退 SCK PTS 节拍过滤 + `max_in_flight=2`，隐私幕布 72fps 低熵动画供给）：动态 60s **P50 = 11.283ms** / P99 = 21.203ms / **70.0fps** / 队列峰值 2 / 4201 帧全部上屏（budget=0、stale=1）/ `unfinished=0` / 不变式与账目全过；运动 15s P50 = 11.164ms / P99 = 20.431ms / 69.47fps / 1042 帧全上屏；静态 30s 单核 CPU 稳态均值 **1.51%**（全均值 2.13%、峰值 18.2% 仅启动段）/ `encoded=displayed=122`（全部为真实系统变化，`dropped_repeat=0`，Q5「静止画面重复编码」红线未破）。单段编码 P95 从 17.98ms 降至 10.72–11.29ms（P50 9.22–9.40ms）。详细数据、修正记录与幕布工具用法见 §12 表与 §13。

---

## 10. 绝对禁止

| 禁止 | 原因 |
|---|---|
| 引入 ffmpeg 依赖 | 用户明确要求；热路径必须直调系统 API |
| 任意扩大铁律 1 的分档上限或引入无界队列 | 积压会增加交互时延 |
| 静止画面重复编码 | 违反 Q5 |
| 为了让代码编译通过而删测试/放宽断言 | 等于删掉验证 |
| 用 `#[allow(...)]` 掩盖警告 | 掩盖真实问题 |
| 把 `unsafe` 放进业务层 crate | 业务层必须平台无关 |
| 在可测逻辑里读 `Instant::now()` | 测试会 flaky |
| 跨 crate 用 `Box<dyn Error>` | 调用方无法穷举分支 |
| 返回假数据让功能「看起来能用」 | 下一个人会以为已完成 |
| 修改 `rc-types` 现有字段语义 | 破坏所有下游 |
| 跳过 M1 Gate 直接做网络/Windows | 基线未验证，后续全是空中楼阁 |

---

## 11. 卡住时的处理顺序

1. 查 [`reference/impl/20-crate-contracts.md`](docs/reference/impl/20-crate-contracts.md) 有没有确切签名
2. 查 §5 的参考实现里有没有同类处理
3. 查 [`reference/design/04-platforms.md`](docs/reference/design/04-platforms.md) 的坑列表
4. 查 [`reference/impl/40-diagnostics.md`](docs/reference/impl/40-diagnostics.md) 的排查顺序
5. 都没有 → 在代码写 `// TODO(question): <具体问题>`，**停下并报告**

**禁止自己发明架构。** 契约不一致时报告，不要私自改接口。

---

## 12. 当前实测基线

> 2026-11-20 ~ 2026-11-28 历史实测明细归档于 [docs/archive/TASK-LOG-2026-11.md](docs/archive/TASK-LOG-2026-11.md)；2026-11-30 ~ 2026-12-08 的实测行归档于 [docs/archive/TASK-LOG-2026-12.md](docs/archive/TASK-LOG-2026-12.md)。下表仅保留 2026-12-09 起的近期基线。下表仅保留当前权威有效基线，每行保持精简。

| 指标 / 场景（所属仓库与配置） | 实测结果 | 门槛 / 结论 |
|---|---|---|
| Core v0.2.87（`rabbitcontrol-core` `d8c226d`）+ Apple Media v0.2.78（`e7a841d`）+ Android Media `0.2.84`（`fec79a4`），本机 macOS arm64 + GitHub Actions 多平台 CI/Release | Core 本机 `fmt` / `clippy --workspace --all-targets -- -D warnings` / 全量 `nextest` / `doc-test` 全绿；云端 `Core CI #50017138864` 7/7 绿（`ubuntu-latest` `nextest` **2,051 passed, 0 failed, 2 skipped**，含新增 4 项跨平台 `provider_tests`；`windows-latest` / `macos-latest` / `ios` / `android` 全绿），`Core Release Orchestrator #50025598405` + 双媒体回传 + `Finalize Core Release` 全绿；Apple Media 本机 `fmt` / `clippy -D warnings` / `nextest` / `1 doc-test` 绿，云端 `Apple Media CI #50026080824` 2/2 绿、`Release xcframework #50026094959` & `#50025658372` 双绿；Android Media 本机 `fmt` / `bash -n` / `clippy -D warnings` / `nextest --locked` / `doc-test --locked` 绿，云端 `CI #50026101300`（**171 passed, 0 failed** + NDK `arm64-v8a` 16 KB ELF 校验）与 `Release Android Native Runtime #50025655310` 绿 | [Core v0.2.87](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.87)（`isDraft=false`，9 份资产）与 [Apple Media v0.2.78](https://github.com/TokenBoom/rabbitcontrol-apple-media/releases/tag/v0.2.78)（2 份资产）正式发布并回填中文说明；核心仓独立评审 `APPROVED` |
| Windows v0.2.34（`rabbitcontrol-win` `b78f794`，锁定 `core v0.2.87`，零 `[patch]`，新增 `rc-pty-win` ConPTY 后端），macOS `x86_64-pc-windows-msvc` 交叉 `clippy` + GitHub Actions `windows-latest` | 本机 `cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy -p rc-pty-win --target x86_64-pc-windows-msvc --all-targets -- -D warnings` 0 警告；`main` 预检 `Windows CI & Release #50027347835` 2/2 绿；正式标签 `Windows CI & Release #50029067546`：`Windows Client (fmt + clippy)`、`Windows Client (test)`（**935 passed, 0 failed, 44 ignored**，较 `v0.2.33` +8 项新测试：3 项 `shell_tests` + 5 项真实 ConPTY 集成测试覆盖 UTF-8/resize/`exit 0`、`exit 259` 防 `STILL_ACTIVE` 误判、后台创建/附着/重命名/脱离/关闭、`ChildJobGuard` 孙进程树回收与 8 路并发 3s 预算内 Drop）、`Build Setup & ZIP (x86_64)`、`Publish GitHub Release` 4/4 全绿 | [Windows v0.2.34](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.34) 正式发布（`isDraft=false`，5 份资产齐全并回填中文说明）；方案预审 + 两轮 `rc-pty-win` 对抗评审 + 五仓发版终审全部 0 缺陷通过；Windows 测试机装包后待实机复验 macOS→Windows 终端交互与锁屏门禁 |
| macOS v0.2.75（`rabbitcontrol-macos` `9d11aab`，锁定 `core v0.2.87` + `apple-media v0.2.78`，零 `[patch]`），本机 Apple Silicon + GitHub Actions | 本机 `fmt` / 全量 JS `node --check` / `validate.js` / `terminal.js` 零 `.innerHTML` / `bash -n scripts/package-macos.sh` / `RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings` / 全仓 `nextest` / `4 doc-tests` 全绿；云端 `macOS CI #50026673983` 绿；双架构 `macOS Release #50029212251`：`Build DMG (arm64)`、`Build DMG (x86_64)`、`Publish GitHub Release` 3/3 全绿 | [macOS v0.2.75](https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.2.75) 正式发布（`isDraft=false`，5 份签名公证资产齐全并回填中文说明）；已同步 `MACOS_CLIENT_CAPABILITIES.md`；下游移动端跟踪单：`TokenBoom/rabbitcontrol-ios#34`、`TokenBoom/rabbitcontrol-android#70` |
| macOS 控制 Windows 剪贴板不同步双仓修复（`rabbitcontrol-macos` + `rabbitcontrol-win` 本地工作树，零 Core / 媒体热路径改动），本机 Apple Silicon + `x86_64-pc-windows-gnu` 交叉检查 | `rabbitcontrol-macos`：`cargo fmt --all -- --check`、`RUSTFLAGS="-D warnings" cargo clippy -p rc-ui --all-targets -- -D warnings` 0 警告、`cargo nextest run -p rc-ui --no-fail-fast` **303 passed, 0 failed, 6 skipped**（含新增 `os_unlock_and_fallback_focus_claim_restore_outbound_clipboard_gate`）+ `cargo test --doc -p rc-ui` 绿；`rabbitcontrol-win`：`cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --target x86_64-pc-windows-gnu -p rc-clipboard-win --all-targets -- -D warnings` 0 警告（新增 `busy_open_clipboard_returns_err_so_channel_retries_without_dropping_copy` 单测待 Windows CI 跑通） | 本地静态检查、单测与交叉编译均达标；尚未推送与发版，待确认推送后经云端 CI 及 macOS↔Windows 真机复验 |
| Windows v0.2.32（`rabbitcontrol-win` `3064cca`，锁定 `core v0.2.86`，零 `[patch]` / 零 Core、IPC 线格式与媒体热路径改动），GitHub Actions `windows-latest` | 本机 `cargo fmt --all -- --check` + `cargo metadata --locked --offline` 通过；`main` 预检 `Windows CI & Release #49981280834` 2/2 绿；正式标签 `Windows CI & Release #49981860707`：`Windows Client (fmt + clippy)`（`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`）、`Windows Client (test)`（**925 passed, 0 failed, 44 ignored**，较 `5cacd57` +4 项 `rc-daemon` `desktop_helper::input::tests` 回归单测，全部 5/5 绿）、`Build Setup & ZIP (x86_64)`、`Publish GitHub Release` 4/4 全绿 | [Windows v0.2.32](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.32) 正式发布（`isDraft=false`，5 份资产齐全并补全中文说明）；Item 1 复核 + 全量终审全部 `APPROVED: 0 issues`（零锁竞争/死锁/风暴/阻塞/乱序）；真机安装 `v0.2.32` 重启 `rc-daemon` 后待实机复验单应用窗口↔远程桌面提权前台鼠标映射 |
| Windows 更新说明原生 Markdown 渲染（`rabbitcontrol-win` `main` `5cacd57`，锁定 `core v0.2.86`，零 `[patch]` / 零 Core 与媒体热路径改动），macOS 交叉 `x86_64-pc-windows-gnu` + GitHub Actions `windows-latest` | 本机 `cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --target x86_64-pc-windows-gnu -p rc-ui --all-targets -- -D warnings` 0 警告；云端 `Windows CI & Release #49960846868`（`workflow_dispatch`）：`Windows Client (fmt + clippy)`（1m46s）与 `Windows Client (test)`（5m47s，**921 passed, 0 failed, 44 ignored**，较 `v0.2.31` +12 项 `ui::markdown::tests` 新单测，`names_test` / `types_test` / `update_check::tests` 全绿）双绿 | Item 1–3 逐项评审 + 全量终审 `FINAL PASS`（零锁竞争/死锁/风暴/阻塞/乱序）；零 WebView / 零 `unsafe`；Windows 真机更新弹窗排版、长说明无截断滚动与外链点击待装包实测确认 |
| Windows v0.2.31（`rabbitcontrol-win` `74c6534`，锁定 `core v0.2.86`，零 `[patch]` / 零 Core 与媒体热路径改动），macOS 交叉 `x86_64-pc-windows-gnu` + GitHub Actions `windows-latest` | 本机全仓 26 crate `cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --locked --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings` 0 警告；`main` 预检 `Windows CI & Release #49855664107` 2/2 绿；正式标签 `Windows CI & Release #49856444687`：`fmt + clippy`（1m32s）、`cargo test --workspace -- --test-threads=1` **909 passed, 0 failed, 44 ignored**（2m05s，较 `ee4e9d1` +28 项新单测，其中 `rc-ui` **265 passed** 含 `names_test`/`types_test`/`vt`/`terminal_*`、`rc-win32core` **67 passed** 含 DPAPI/`PrivateFontRegistry`）、`Build Setup & ZIP (x86_64)`（7m48s）、`Publish GitHub Release`（11s）4/4 全绿 | [Windows v0.2.31](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.31) 正式发布（`isDraft=false`，5 份资产齐全并补全中文说明）；Phase 1–4 逐项对抗评审 + Phase 5 全量终审全部 `APPROVED: 0 issues`；真机 XAML Islands 独立终端窗、DPAPI 静默解锁、GDI 私有字体与无头降级/热升级交互待装包实测确认 |
| Core v0.2.86（`rabbitcontrol-core` `2b5daa1`），本机 macOS arm64 + GitHub Actions 多平台 CI/Release | 本机 `fmt + clippy --workspace --all-targets -- -D warnings` + 全量 `nextest` + `doc-test` 全绿；云端 `Core CI #49809100098` 7/7 全绿（`ubuntu-latest` `nextest` **2,047 passed, 0 failed, 2 skipped**，含新增 6 项 `window_vd_refresh` 单测）；`Core Release Orchestrator #49814657009`、`android-media #49814724949`、`apple-media #49814723918`、`Finalize Core Release #49816382380` 全绿 | [Core v0.2.86](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.86) 正式发布（`isDraft=false`，9 份资产齐全并补全中文说明）；逐项 + 跨仓终审 `PASS` |
| Windows 单应用窗口虚拟屏与遮挡护栏（`rabbitcontrol-win` `main` `ee4e9d1`，锁定 `core v0.2.86`，零 `[patch]`），GitHub Actions `windows-latest` | `Windows CI & Release #49817471046`：`Windows Client (fmt + clippy)`（`RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`）与 `Windows Client (test)`（**881 passed, 0 failed, 44 ignored**，较 `v0.2.30` +12 项新单测，覆盖 `daemon_ipc_tests`、`rc-vdd-win/lib_tests`、`focus_guard_tests`、`input_router_tests`）双绿；`rc-input-win` 零改动 | 双项独立评审 + 跨仓终审 `PASS`；真机 Parsec VDD 会话内热就绪与任务管理器遮挡拦截交互待打包后实机复验 |
| macOS 应用窗口选择器只读物理屏徽标与防 `ListApps` 乒乓（`rabbitcontrol-macos` `main` `08958fa`，锁定 `core v0.2.84`，零 `[patch]`），本机 Apple Silicon + GitHub Actions | 本机 `fmt`、全量 JS `node --check` / `validate.js` / `terminal.js` 零 `.innerHTML` / `bash -n scripts/package-macos.sh` / 1,200 行门禁、`RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings`、全量 `nextest` **779 passed, 0 failed, 35 skipped**（含 `second_capabilities_in_same_gen_does_not_retrigger_auto_list_apps` 与 `window_picker_scheme_ui` 扩展断言）+ 4 doc-tests 全绿；云端 `macOS CI #49809140555` 绿 | 逐项 + 跨仓终审 `PASS`；已同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md` |
| Windows v0.2.30（`rabbitcontrol-win` `c860549`，锁定 `core v0.2.85`，零 Core 改动），macOS 交叉 `x86_64-pc-windows-{msvc,gnu}` + GitHub Actions `windows-latest` | 本机 `cargo fmt --all -- --check` + `rc-win32core`（`msvc --all-targets`）+ `rc-platform-win`/`rc-cli` 等 20 crate（`gnu`）`RUSTFLAGS="-D warnings" clippy -D warnings` 0 警告；云端正式发布 `Windows CI & Release #49749918075`：`fmt + clippy`（2m02s）、`cargo test --workspace -- --test-threads=1` **869 passed, 0 failed, 44 ignored**（3m31s）、`Build Setup & ZIP (x86_64)`、`Publish GitHub Release` 4/4 全绿 | [Windows v0.2.30](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.30) 正式发布（`isDraft=false`，5 份资产齐全并补全中文说明）；Item 1–3 逐项 6 维评审 + 全新独立全量终审均 `PASS: 0 P0 / 0 P1 / 0 P2`；真机锁屏/解锁/登录前隐私屏表现待装包实测确认 |
| Core v0.2.85（`rabbitcontrol-core` `af566e5`），本机 macOS arm64 + GitHub Actions 多平台 CI/Release | 本机 `fmt + clippy --workspace --all-targets -- -D warnings` + 全量 `nextest` **2,042 passed, 0 failed, 2 skipped**（含新增 `host_releases_held_inputs_on_watch_only_transition_once`）+ `doc-test` 全绿；云端 `Core CI #49690345267` 7/7 绿、`Core Release Orchestrator #49690937383` 与 `Finalize Core Release #49692198465` 全绿 | [Core v0.2.85](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.85) 正式发布（`isDraft=false`，9 份资产齐全并补全中文说明）；零警告零缺陷通过 Item 0 独立评审 |
| Windows v0.2.28（`rabbitcontrol-win` `3083cce`，锁定 `core v0.2.85`，零 `[patch]`），macOS 交叉 `x86_64-pc-windows-gnu` + GitHub Actions `windows-latest` | 本机 23 crate `cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings` 0 警告；云端预检 `#49706822424` 双绿、正式发布 `Windows CI & Release #49707548287`：`fmt + clippy`（1m19s）、`cargo test --workspace -- --test-threads=1` **842 passed, 0 failed, 44 ignored**（2m27s，较 `v0.2.27` +23 项新单测）、`Build Setup & ZIP (x86_64)`（7m23s，含零开发私钥检查）、`Publish GitHub Release`（10s）4/4 全绿 | [Windows v0.2.28](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.28) 正式发布（`isDraft=false`，5 份资产齐全并补全中文说明）；Item 1–5 逐项评审 + 跨项全量终审均 `ZERO_ISSUES_FOUND`；已闭环 `win#43` 并在 PR `win#42` 留言。真机物理键盘/多屏/锁屏交互待装包实测确认 |
| Core v0.2.84（`rabbitcontrol-core` `6f46451`）+ Apple Media v0.2.76（`6db2a32`）+ Android Media `0.2.83`（`4414316`），本机 macOS arm64 + GitHub Actions 多平台 CI/Release | Core 本机 `fmt + clippy --workspace --all-targets -- -D warnings` + 全量 `nextest`（含新增 `host_releases_held_inputs_on_detached_and_close_and_abrupt_drop`）+ `doc-test` 全绿；`Core CI #49593634651` 7/7 绿、`Core Release Orchestrator #49597426657` 全绿；Apple Media `CI #49597679466` 2/2 + `Release xcframework #49597483315`/`#49599617155` 绿；Android Media `CI #49597709045`（含 NDK arm64-v8a & 16 KB ELF）+ `Release Android Native Runtime #49597483031` 绿 | [Core v0.2.84](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.84)（`isDraft=false`，9 份资产齐全）与 [Apple Media v0.2.76](https://github.com/TokenBoom/rabbitcontrol-apple-media/releases/tag/v0.2.76)（2 份资产）正式发布并补全中文说明；Windows 下游已建单 `TokenBoom/rabbitcontrol-win#43` |
| macOS v0.2.73（`rabbitcontrol-macos` `b1ecc6f`，锁定远端 `core v0.2.84` + `apple-media v0.2.76`，零 `[patch]`），本机 Apple Silicon + GitHub Actions | 本机 `fmt`、JS 语法/`validate.js`/零 `.innerHTML`/1,200 行门禁、`bash -n scripts/package-macos.sh`、`RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings`、全仓 `nextest` **778 passed, 0 failed, 35 skipped**（连跑 2 轮全绿）+ 4 doc-tests 全绿；云端 `macOS CI #49601155539`（Static Checks + macOS Client clippy/test）2/2 全绿；`macOS Release #49609801234` `Build DMG (arm64)`（7m59s）+ `Build DMG (x86_64)`（9m19s）+ `Publish GitHub Release`（9s）3/3 全绿 | [macOS v0.2.73](https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.2.73) 正式发布（`isDraft=false`，5 份资产齐全并补全中文说明）；真机物理键盘拦截与焦点快速切换手感待装包实测确认 |
| Core v0.2.83（`rabbitcontrol-core` `7eadb54`）+ Apple Media v0.2.75（`4f81136`）+ Android Media `0.2.82`（`d6f6e8f`），本机 macOS arm64 + GitHub Actions 多平台 CI/Release | Core 本机 `fmt + clippy -D warnings` + `nextest` **2,040 passed, 0 failed** + `doc-test` 全绿；`Core CI #49514058209` 7/7 绿、`Core Release Orchestrator #49517429561` 与 `Finalize Core Release #49518170924` 全绿；Apple Media `CI #49516093400` + `Release xcframework #49517426757`/`#49517493887` 绿；Android Media `CI #49516111421`（含 NDK arm64-v8a Release `.so` & 16 KB ELF 检查）绿 | [Core v0.2.83](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.83)（`isDraft=false`，9 份资产含最新签名 `core-manifest.json`）与 [Apple Media v0.2.75](https://github.com/TokenBoom/rabbitcontrol-apple-media/releases/tag/v0.2.75) 正式发布并补全中文说明；iOS 下游已建单 `TokenBoom/rabbitcontrol-ios#33` |
| macOS v0.2.72（`rabbitcontrol-macos` `3d5f611`，锁定 `core v0.2.83` + `apple-media v0.2.75`，零 `[patch]`），本机 Apple Silicon + GitHub Actions | 本机 `fmt`、JS `node --check`/`validate.js`、`terminal.js` 零 `.innerHTML`、`bash -n scripts/package-macos.sh`、`clippy -D warnings`、全仓 `nextest` **770 passed, 0 failed** + 4 doc-tests 全绿；`macOS CI #49524884370` 全绿；`macOS Release #49525076558` `Build DMG (arm64)`（10m24s）+ `Build DMG (x86_64)`（7m42s）+ `Publish GitHub Release`（13s）3/3 全绿 | [macOS v0.2.72](https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.2.72) 正式发布（`isDraft=false`，5 份资产齐全并补全中文说明）；跨仓终审 `0 blockers, 0 warnings` |
| Windows v0.2.27（`rabbitcontrol-win` `802925e`，锁定 `core v0.2.83` 且含 `5e76d00` 原厂硬解优先，零 `[patch]`），macOS 交叉 `x86_64-pc-windows-gnu` + GitHub Actions `windows-latest` | 本机 24 crate `fmt + clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings` 0 告警；`Windows CI & Release #49524893146` `fmt + clippy`、`cargo test --workspace -- --test-threads=1` **819 passed, 0 failed, 44 ignored**、`Build Setup & ZIP (x86_64)`、`Publish GitHub Release` 4/4 全绿 | [Windows v0.2.27](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.27) 正式发布（`isDraft=false`，5 份资产齐全并补全中文说明）；跨仓终审 `0 blockers, 0 warnings` |
| Android v0.2.14（`rabbitcontrol-android` `4ecc33a`，`versionCode=38`，内置 `BUNDLED_CORE_TAG=v0.2.83` / `android-media 0.2.82`），GitHub Actions | `Android CI #49525672661`（含新增 `StillRefinementPolicyTest`、`AlignedModelsParsingTest`）全绿；`Release Android APK #49525680786` 签名构建与发布全绿 | [Android v0.2.14](https://github.com/TokenBoom/rabbitcontrol-android/releases/tag/v0.2.14) 正式发布（`isDraft=false`，2 份资产齐全并补全中文说明）；跨仓终审 `0 blockers, 0 warnings` |
| Windows v0.2.26（`rabbitcontrol-win` `944a2fa`，锁定 `rabbitcontrol-core v0.2.82`，零 Core 改动），macOS 交叉 `x86_64-pc-windows-gnu` + GitHub Actions `windows-latest`（`Windows CI & Release #49496561693`） | 本机 23 crate `cargo fmt --all -- --check` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings` 0 告警；独立逻辑单测 `dxgi_recovery` 5/5、`HostScreenHintTracker` 2/2 全绿；云端 `windows-latest` `fmt + clippy`（1m25s）、`cargo test --workspace -- --test-threads=1` **805 passed, 0 failed, 44 ignored**（1m40s）、`Build Setup & ZIP`（5m2s，含零开发私钥检查）、`Publish GitHub Release`（12s）4/4 全绿 | [Release v0.2.26](https://github.com/TokenBoom/rabbitcontrol-win/releases/tag/v0.2.26) 正式发布（`isDraft=false`，5 份资产齐全：`setup.exe` / `.zip` / `.sha256` / `SHA256SUMS.txt`）。用户现场 AMD 机器 5 秒周期 `ACCESS_LOST` 外部诱因待安装 `v0.2.26` 后结合新增诊断日志复测确认 |
| 2026-12-15 · Windows 独立诊断（复用 `rabbitcontrol-win` 的 `rc-win32core`、`rc-d3d11`），Windows 10.0.26300 x64，Intel UHD Graphics，已装 HEVC 2.5.55.0 和 AV1 2.0.35.0。各送 640×360 单关键帧，检查 NV12 左右两点 | 9 种组合 × 2 格式共 18 个进程。应用目录 4 次、WindowsApps 6 次，10 次输出均为 640×368 DXGI 纹理，亮度 48/192。缺 DLL 4 次为 0x8007007E，缺清单的显式激活 4 次为 0x80040154 | 18/18 符合预期。成功组输入输出方法所属模块路径一致，哈希匹配，亮度误差 ≤ 8，负对照未意外回退。不据此判定无扩展兼容性或 GPU 实际负载 |
| Windows v0.2.23（`rabbitcontrol-win` `622d57e`，锁定远端 `rabbitcontrol-core v0.2.81` `c1fa62e`，零 `[patch]` / 零 Core/Server/媒体热路径修改），GitHub Actions `windows-latest` + macOS `x86_64-pc-windows-gnu` 交叉检查 | 交叉 `cargo clippy --workspace --all-targets -- -D warnings` 0 告警；`windows-latest` `cargo fmt --all -- --check`、`clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace -- --test-threads=1` 全通过，计 **781 passed, 0 failed, 41 ignored**（较 `v0.2.22` +31 项新单测覆盖 8 并发管池、脱敏 IPC、`DaemonAuthService`、`ConsoleState` 状态机、`AgentProxyView`、`DaemonAuth`、8 次 25s `SessionSwitching` 退避重连） | [预检 CI #49318866740](https://github.com/TokenBoom/rabbitcontrol-win/actions/runs/49318866740) 2/2 绿、[正式 Release #49319680662](https://github.com/TokenBoom/rabbitcontrol-win/actions/runs/49319680662) 4/4 全绿发布 5 份正式资产（`setup.exe` / `.zip` / `.sha256` / `SHA256SUMS.txt`）。真机冷重启登录前上线、登录交接与托盘开窗 0 重连待测试机实测回归 |
| macOS v0.2.68（`5b71300`），Apple Silicon，离线锁定正式远端标签，无本地依赖覆盖 | 15 项 Core 直接依赖，锁文件 18 个 Core 包均取自 `8e45fe8`，`rc-decode-vt` 取自 `7aec055`。本机默认 762/762（另跳过 35），启用 `bench-metrics` 806/806（通过项含 24 项静屏、帧序与唤醒回归，另跳过 36），文档 4/4 | 两组严格 Clippy、格式、JS、脚本、版本一致性和[推送检查](https://github.com/TokenBoom/rabbitcontrol-macos/actions/runs/49111108042)通过。[完整 macOS CI](https://github.com/TokenBoom/rabbitcontrol-macos/actions/runs/49111151403) 两项均通过，含文档 766 项通过，35 项忽略。 |
| Core v0.2.79，macOS 下游发布前离线复核，虚拟时钟、可控收发和假解码器 | 静帧细化、快速重连、关键帧积压、延迟请求与丢帧恢复等 19/19。另在标签独立副本验证桌面批次 0/2、1/2、2/2 受理，以及仅窗口活动下的帧号隔离和判定器自检，共 7/7 | 仅完整受理的桌面批次产生桌面序号。尚未在双机和硬件链路复验全部场景 |
| Apple Media v0.2.72（`7aec055`）独立发布，下载核验 | XCFramework 及 SHA256SUMS.txt 两项齐全，SHA-256 匹配。iOS 真机 arm64，模拟器 arm64 和 x86_64 | [构建与发布](https://github.com/TokenBoom/rabbitcontrol-apple-media/actions/runs/49109924634)通过。此次独立打包的摘要与 Core 聚合发布分开核对 |
| macOS v0.2.68 正式版，下载两份 DMG 与三份摘要文件，在 Apple Silicon 主机只读挂载 | 5/5 个附件大小及 SHA-256 匹配。arm64 与 x86_64 的镜像完整性、0.2.68 版本、主程序与两个后台服务的架构、严格代码签名及强化运行时均通过，镜像均已卸载 | [双架构发布](https://github.com/TokenBoom/rabbitcontrol-macos/actions/runs/49112866015) 3/3。两份镜像使用项目自签名，Apple 公证步骤跳过，`stapler validate` 均无票据，`spctl` 打开评估均为 `rejected`。未验证实际安装启动 |
| Core v0.2.79 发布后，核对六个下游仓库主分支的默认取包脚本或 Cargo 依赖 | Apple Media 与 Android Media 已同步。Windows 默认 v0.2.76，macOS 和 Android 默认 v0.2.78，iOS 默认 v0.2.62 | 四个客户端均已建单并回读确认，当时升级与应用验收待完成。macOS 后续进展见 §13 |
| Apple Media `7aec055` 与 Android Media `e5c6b68`，macOS arm64、Rust 1.100.1、锁定远端 Core v0.2.79，无本地依赖覆盖 | 两仓格式、脚本语法和严格 Clippy 通过。本机与云端 nextest 均为 Apple 105/105、Android 168/168，均无跳过。文档测试分别 1/1、0 例，命令成功。远端主分支各 17 个 Core 包全部解析到 `8e45fe8` | [Apple CI](https://github.com/TokenBoom/rabbitcontrol-apple-media/actions/runs/49108929841) 2/2，含 iOS 真机及模拟器目标检查。[Android CI](https://github.com/TokenBoom/rabbitcontrol-android-media/actions/runs/49108928283) 1/1，含 NDK arm64-v8a Release 编译及 4 个 LOAD 段的 16 KB 对齐检查 |
| iOS 与 Android 应用取包脚本，独立空目录，显式指定 `RC_CORE_TAG=v0.2.79`，强制下载 | iOS XCFramework 摘要与解压校验通过，Android 签名、ABI v2、摘要与 ELF 对齐校验通过。两端下载摘要均与 Core 发布清单一致 | 2/2 取包通过。未重新发布应用，未验证设备安装 |
| Core v0.2.79（`8e45fe8`），macOS arm64 本机离线锁定依赖，GitHub Actions 原生及移动目标 | 本机 fmt、严格 Clippy、规范锁 v1.0.2、发布清单版本与自检通过。nextest 本机 2,005/2,005，Ubuntu 2,004/2,004，各另跳过既有 2 项。本机 18 个 crate 文档测试命令通过，实际 0 例 | [Core CI #169](https://github.com/TokenBoom/rabbitcontrol-core/actions/runs/49104618109) 7/7 通过，含 Linux、macOS、Windows、iOS、Android。Ubuntu 发布库开发私钥文本 0 命中 |
| Core v0.2.79 正式发布，Apple Media `a8b89e9` 与 Android Media `50dbe06` | 两份平台清单均指向 `8e45fe8`。下载复核 9/9 个附件的大小与 SHA-256，校验 SHA256SUMS。Android 清单 ECDSA 签名通过，arm64 库 4 个 LOAD 段均为 16 KB 对齐。iOS 真机 arm64，模拟器 arm64 与 x86_64 | 双平台清单齐全，正式版于北京时间 2026-12-13 19:47:08 发布。附件核验通过 |
| Core 独立复核，Rust 1.100.1，macOS arm64 与交叉目标 x86_64 Linux GNU | 规范锁 v1.0.2 一致，Linux 目标 dev-cert 检查通过。rc-session 与 rc-client-core 默认特性 Release 各两份库，按 CI 检查开发私钥文本共 0 命中。另将正式 v0.2.78 与候选 B 逐帧比较，54 组共 145,800 帧和全部报告完全一致 | 本机检查通过。相同的 36 组固定延迟超限保留。本机缺 iOS SDK 和 Android NDK，移动目标与远端原生 CI 已由本节首行的云端验证覆盖 |
| Core 工作树（基于 `25247d5`），macOS arm64，Rust 1.100.1，离线锁定依赖 | Debug 全工作区 nextest 默认与 4 线程各 2,005/2,005，各跳过原有 2 项。Release 的 rc-sched、rc-pipeline、rc-net、rc-session、rc-client-core 库合计 1,375/1,375，另跑专项 78/78。fmt、文档测试、三目标严格 Clippy 成功 | 本机离线通过。Linux GNU 和 Windows MSVC 为 x86_64 交叉检查，未在这两个系统原生运行。Cargo 清单仍有历史未使用依赖告警 |
| Core rc-loopback，Debug 假管线 128×128，单向每帧 64 B，60/120 FPS × RTT 0/20/80 ms × 丢失 0/1/3% × 3 种子，每组 30 秒 | A/B 各 54 组、145,800 帧，逐帧与报告字节一致。每版显示 144,075，随机丢失 1,725，未结 0。队列峰值 1，呈现间隔最大 49,998 µs | P50 分别 10/20/50 ms。原回环门槛 ≤18 ms，各档 18/18、0/18、0/18。只验证模拟回归，未覆盖双机 QUIC |
| Core #57，V1 已受理请求，虚拟时钟，恢复、恢复后跟拍与真实丢失各 10 轮 | 原零次判定下 5/6，新判定及故障注入 7/7。恢复组 0/1/≥2 个额外 IDR 的分布为 0/10/0。540 和 620 ms 跟拍均为 P，至 800 ms 无二次请求。真丢帧 10/10 均在 505.001 ms 转发、514 ms 编码、519 ms 呈现 | 每次在途事件允许最多 1 个额外 IDR，恢复后重复为 0，真实丢失不延迟。未发和提前恢复路径仍要求 0。通过 |
| Core #57，调度与主机邮箱，22/45 ms 虚拟时钟，P 与 IDR | 补测试后旧实现 25/32，修复及扩展后 33/33。采集于 MAX−10,000 µs，分别在 MAX−1、MAX、0 放行，年龄 9,999、10,000、10,001 µs 均交付。预算前 1 µs 放行，恰好到期及之后丢弃，过期不占容量 | 上轮恰在 MAX 误丢已闭环。兼容下游的饱和截止值仍保留 |
| Core #57，许可控制解码与主机调度，89/90/119/120/240/241 FPS | 容量专项 6/6。普通主机在途峰值依次 2/2/2/3/3/4。IDR 在途时，89 FPS 待解 2 帧共 64 B，≥90 FPS 待解 6 帧共 192 B，另有 2 帧解码在途。240→89 降档保留旧 6 帧，新 P 达限拒绝，下一 P 记断链，新 IDR 清旧；自然排空对照最终归零 | 32 B 合成负载，非显存峰值。分档不扩大，时延单独验收 |
| Core #57，单调实钟、本地许可解码器、假呈现，每格 12 轮 | 候选 120 FPS 下最早待解帧从接收到呈现，待解 2/6 帧中位 8.106/41.760 ms，最慢 12.544/45.037 ms。6 帧组首个在途帧中位 60.238 ms。降到 89 FPS 后解闸到第 8 帧呈现中位/最慢 0.167/1.266 ms，对照 0.216/3.771 ms | 人为停解造成约 33.65 ms 额外排队。解闸后耗时不含之前等待，不构成硬件链路或弱网达标证据 |
| Core 本机时序回归，窗口与 UDP 测试 | 窗口初跑全量 2,004/2,005，延迟模拟 A/B 同现过期，修后专项 30/30。UDP 第一例旧 Release 98/100，修后 Debug 200/200、Release 100/100。第二例旧 Release 240/300，独立观测 19 次早读均随后到齐 4/4 个来源，修后 Debug、Release 各 300/300 | 两轮 Release 五库首跑各 1,374/1,375，分别为上述两个 UDP 用例。只修测试同步，保留失败与原门槛 |
| macOS 工作树（基于 `e01140a`），固定 Core v0.2.78 与隔离联调版 | 固定标签默认 762/762，跳过 35；bench-metrics 806/806，跳过 36。隔离联调版 bench-metrics 806/806，跳过 36。手动工具枚举与参数对照 10/10。fmt、JS、脚本、严格 Clippy 与文档测试通过 | 基准全仓编译与枚举阻断已闭环。手动真机用例不计入自动测试通过数 |
| Apple Media 与 Android Media，macOS arm64 主机，隔离联调候选 Core | Apple 105/105，Android 168/168，两仓 fmt、严格 Clippy 与文档测试通过。Core 锁定 rustls 0.23.46，隔离上调至下游 0.23.48 的严格检查由失败转通过 | 未更换提供方、证书校验及已提交依赖。未验收移动设备、NDK 打包或新正式标签 |
| macOS 真机，M1 Pro、27.2.1、交流供电、主屏 ProMotion 120 Hz，1512×982。A 为本批前 Core，B 为候选。两版均用同一 macOS 工作树和签名 CLI。动画幕布 120 FPS，8 Mbps，30 秒各 3 轮 | A/B 各轮显示 FPS 为 116.40、114.70、114.83 / 111.37、112.03、112.03。P50 中位 7.684/7.492 ms，P99 中位 13.897/13.927 ms。收敛 1,430、1,120、1,130 / 1,530、1,130、1,170 ms。主机在途峰值 2、2、2 / 2、3、3。六轮采集、编码、显示数相等 | 原回环 Gate 各 0/3。首个满足 108 FPS 的整秒窗均晚于 1,000 ms。B 另有两轮触发旧回环 2 帧检查，仍在主机 120 FPS 分档上限 3 内。未放宽判据 |
| 同机黑幕静态回环，60 FPS，8 Mbps，30 秒各 3 轮 | A/B 编码数 112、112、114 / 100、112、112。B 首轮 101 次采集、1 次预算丢弃。签名 CLI 约第 4–28 秒旁路单核 CPU 中位 2.81%/2.84%，进程观测全段 3.33%/3.28%。P50 极差 4.859/3.910 ms | 未满足零编码，P50 噪声超界。原回环仍按动态显示率和收敛时间判定。未证明产生编码的具体像素来源 |
| macOS 同机独立 120 Hz 动画源，仅记录 Metal 实际上屏回报，预热 1 秒后固定 15 秒，A/B 各 3 次 | A2、B1、B2 观测跨度不足 16 秒。A3、B3 各有一对同刻回报。A1 观测 1,767 帧，117.80 FPS、1% Low 60.00 FPS、抖动 6.06 ms、锁定率 76.22%，有 31 个编号缺口 | 源供给不合格。无完整三轮对照，不将回报缺口直接算成丢帧或归因到编解码 |
| macOS 同机 S3，15 秒、120 FPS、20 Mbps，各 3 轮。旧 bench-metrics | A/B 平均帧率中位 108.45/103.65，1% Low 52.22/52.18 FPS，抖动 8.69/12.04 ms，卡顿 31.22/51.71 ms/s，锁定率 18.61%/17.63%。平均帧率极差 12.23/10.65 FPS。B 三次上屏 1,555/1,496/1,656，能配对源呈现的各 970/932/1,014 | 各 0/3 满足平均 ≥115、1% Low ≥95、抖动 ≤3 ms、卡顿 ≤15 ms/s、锁定 ≥95%。波动超 3 FPS，不比较收益。不可叠加跳号和覆写 |
| macOS 同机 S6 原 24 秒组，120 FPS、20 Mbps，A/B 每轮 6 次、各 3 轮 | 首帧 P50 三轮中位 A/B 为 92.37/90.45 ms，最慢 136.84/120.75 ms。爬坡 P50 三轮中位 130.34/135.55 ms，最慢 361.03/261.48 ms。B 首帧 P50 极差 11.57 ms | 旧判据已超过首帧 30、爬坡 200 ms 门槛。没有唯一首输入号、稳定静止 2.5 秒与连续 12 间隔的校准证据 |
| macOS 同机 S1，静态探针、停接收端呈现，60 FPS、10 Mbps，12 秒，候选 B 两轮 | 捕获和解码成功分别 97/86 帧，邮箱覆写 7/5 次，呈现 0。进程约第 4–12 秒单核 CPU 2.96%/2.83%，全程采样 3.04%/2.92% | 没有零编码证据，旁路观测高于 2%。因授权时间限定只完成两轮，无 A 组、无中位数，不签署 CPU 或产品收益。独占 849.66 秒，测试进程全部关闭 |
| Core #57/#58 第二阶段第三批，macOS arm64、Rust 1.100.1、离线锁定，Debug 工作区 | 注册 1,986→1,992，原忽略 2 不变。默认及四线程分别 1,989/1,990，相关用例 130/131。四库单测 Debug 与 Release 均 1,342/1,342，Release 首轮与编译有交叠，单独复跑仍全过。Release 七个集成目标 67/68 | 原在途看门狗请求甲组仍 10/10 额外转发及编码，目标 0/10，保留失败。三目标严格 Clippy 与 fmt 通过，Cargo 清单提示 4 条，18 个文档目标共 0 项。Linux / Windows 只做交叉检查 |
| Core #58 P1-4，仅旧传输，54,000 与 147,456 B 门槛，插入 1,200 B 外流 IDR | 新增 5 项，Debug 和 Release 父版各 3/5，修后各 56/56。撤销与重放 Debug 54/56→56/56、Release 新增组 3/5→5/5，独立见证 2/3→3/3。缩小门槛为 8，189 条单次插入误判 46→0，120,231 条单调排空中 19,340 条更早放行，留存与普通丢弃无互换 | 总量与 IDR 各最多读 2 次，首次留存候选多查一次总量。单桌面 1,000 拍查询 2,000 次，暂停桌面加 1/3/8 窗联合路径分别 3,000/9,000/24,000 次。仅确认单次插入和给定排空域，任意交错仍无原子保证 |
| Core #57 回环 UDP 应答器，第二次应答前插入 32 B 无关包 | 无干扰和干扰对照，父版、修复、撤销、重放通过数 1/2、2/2、1/2、2/2。原版与撤销均为 ApdmRandom 对 ApdmSeq | 每步 1 秒及原断言不变。修复测试干扰，无法倒推上一批失败的唯一原因 |
| Core #57 容量观察，原版 25247d5 与第三批父版，虚拟时钟和许可，89/90/119/120/240/241 FPS | 双方编码 6 条与控制端 25 条观测一致。编码在途峰值 2/2/2/3/3/4，超额首丢 1，排空后 0。5 个帧号各 1,200 B 首片，重组峰值 2/3/3/3/3/3。另有 IDR 与 P 各 1 帧在解码，89 FPS 待解 2 帧 64 B，较高档突发待解 6 帧 192 B，首次拒收序号 5 与 9 | 降至 89 后重组先保留 3，下一新帧淘汰 2 后回到 2。240 降至 89 时待解仍 6，下一 IDR 清旧积压。与任务书两帧上限的冲突仍在，未改变容量 |
| macOS 第三批，固定 Core v0.2.78，默认与 bench-metrics 离线测试 | 默认 762/762，跳过 35，10 个文档目标共 4/4。基准 CLI 父版与修订 Debug 各 80/80、跳过 3，Release 二进制各 61/61。基准 CLI 严格检查错误 9→0→9→0。基准全目标构建成功，手动工具枚举退出 104，单列两工具后 806/806、跳过 36 | 默认严格检查、fmt、JS 和脚本通过，Cargo 3 条清单提示。基准全工作区严格检查在原生采集处 1 错。未签署全工作区基准或真机结论 |
| macOS、Apple 与 Android 媒体仓，隔离副本临时联调本批 Core，macOS arm64 宿主机 | macOS 确认 18 个 Core crate 来源，CLI 默认 41/41、基准 80/80，原跳过 2、3。CLI 本包基准严格检查通过，依赖 13 条弃用警告。Apple 105/105、Android 168/168，原固定标签严格检查均过 | 两媒体仓本地 Core 配 rustls 0.23.48 时均在 rc-net 4 处弃用失败，仅在隔离副本对齐 0.23.46 后通过。未更改实际锁文件或 TLS 配置，未覆盖设备 ABI |
| Core #57 第二阶段第二批，macOS arm64、Rust 1.100.1、离线锁定，在首批基础上增加 20 测 | Debug 注册 1,966→1,986，原忽略 2 项不变。默认并行 1,982/1,984，四线程 1,983/1,984，定向 124/125。Release 四库单测 1,336/1,336，七个集成目标 67/68。新增 20 项逐名比对，两种构建全过 | 旧已发请求仍红。默认首轮另有 UDP 归类错误，父版和修订版逐次交替单跑各 10/10，原因未定。fmt、工作区严格 Clippy 退出 0，Cargo 清单未用依赖提示 4 处，18 库文档测试共 0 项。整体阻断 |
| Core #57 P0-1，单程 5 ms、虚拟时钟、同步单桌面，500.001 和 502 ms 两次发送均受阻，502 ms 连续 P 已呈现 | 503 ms 解除阻塞后，多余转发与额外 IDR 各 10/10→0/10，100 ms 重试不复活。真实丢 P 时 503 ms 发、508 ms 转发、514 ms 编码、519 ms 恢复 10/10。旧 ACK、附加意图及负对照合计 15/15，撤销 11/15，恢复 15/15 | 仅首次完全未受理且证据足够时撤回。独立异步在途、同步及异步解码失败、原因升级、断连恢复 5 项前后均通过。已受理的首发、重试及先发后收顺序不变 |
| Core #57 P0-1 × P0-2，同一四格各 10 次，Debug / Release。模拟 531–540 ms 的 160,000 B IDR 队列，旧请求正常到达或延后 | 修订版每种构建末图 40/40，保留 531 ms 捕获时刻，无压 531 ms、有压 540 ms 编码，545 ms 核验。正常到达两格仍各多转发及额外编码 10/10，严格目标仅 2/4 格通过 | 已发旧请求仍阻断。离线 1,008 条假设轨迹中，甲 504/504 仍转发，仅 6 条能省编码，乙 504/504 恢复，不可替代双端验证 |
| Core #57 P0-2，延迟 A 编码完成，B 脏区不相交，1920×1080 CPU 图像、真实 QOI/JSON 收发与测试合成器 | 出包切片中 B 过期或正常出队，两组 A 区各错 256 像素、通道差最大 32，按新快照水位后均为 0。静帧组合 35/35，撤销 25/35，恢复 35/35，Release 35/35。传输受理 0、1、2 个分片共 2/3→3/3→2/3→3/3 | 仅非空桌面整批受理、无编码在途时确认，累计脏区上限 64。未验证平台快照与发出帧同源。时钟边界仍 5/6，恰在 u32::MAX 的 10,000 µs 新鲜帧仍被拒 |
| Core #57/#58，隔离副本，受控编码器与真实 QUIC 主机包装、静屏虚拟时钟 | 89/90/119/120/240/241 FPS 普通与强制 IDR 峰值在途均 2/2/2/3/3/4，最终均 0。冻结 Pacer、开窗与关窗各 6 个混合门槛通过。静屏各 1,000 拍，1 ms 预算，首轮询 0 µs、尾轮询 500 µs 各 1,000 次。全暂停、桌面、桌面加 3 窗、仅 1/3/8 窗队列读取 0/2,000/11,000/3,000/9,000/24,000 | 未改容量。旧接口分读时并发入队，普通量 147,456 B 加 IDR 1,200 B 误留存，3 项仅过 2 项。活跃组丢包率和载荷提示各查 1,000 次，不能推断真实 CPU 或唤醒收益 |
| Core #58 P1-2/P1-3，O 对第一阶段 F，独立进程 Debug / Release，8 样本与 1,000 帧 × 4 片 × 1,000 B | 千次统计与换算分配次数分别 4,000→0、2,000→0。同步会话 FEC 开，15,177→11,177 次、12,519,980→8,391,980 B，相对峰值 45,012→43,980 B，净留 35,724 B。四片关 FEC 15,177 次，单片均 4,176 次 | 复核已有收益。回环 QUIC 桌面与窗口各 1,000 帧，开 FEC 各 3,000/3,000 可见槽直接移交，桌面关 FEC 0/3,000。回环 mTLS TCP 测试中继各流各 50 帧，关 FEC 各 0/150。单片无存槽，末片未采指针，不推算 RSS 或吞吐 |
| macOS e01140a 含首批诊断修复，隔离副本临时覆盖至本地 Core 18 库，rc-cli | Debug 全包默认 41/41、bench-metrics 80/80，原忽略各 2、3 项。二进制 Debug / Release 默认均 22/22、基准均 61/61，其中 bench:: 39 项。诊断与基准全目标 check 通过 | 默认二进制严格 Clippy 通过，基准仍有与原版同位置同类别的 9 项错误。临时组合有 13 条 rustls 弃用与 3 条清单提示。未变更平台工作树、固定标签或锁文件，未做签名真机验收 |
| Core 第二阶段首批，本机 macOS arm64、Rust 1.100.1、离线锁定。O 为 25247d5，F 为第一阶段组合，G1 仅新增 8 测 | Debug O 1,873/1,873，F 1,955/1,956，G1 1,962/1,964，均原忽略 2 项。G1 四线程 1,963/1,964（仅旧看门狗请求失败）。四库 Release 四线程 O 1,293/1,293、F 1,321/1,321。B5 原配置两库及集成 1,054/1,054，原忽略 1 项 | G1 fmt、工作区严格 Clippy 退出 0（清单仍有未用依赖提示），文档测试 0 项。旧已发看门狗请求仍多转发 10/10；G1 首跑另一项为终端退出码缺失，单跑 O/F/G1 各 10/10，仍阻断 |
| Core 历史波动，本机隔离 O/F，nextest 每例每组各 10 次，独立副本三作业 Release 编译负载 | 无主动编译的首组四例均 10/10，部分时段采到其他 rustc。受控组局域网拒绝回退 Release O/F 10/9 次通过，Wi-Fi 回环代理 Debug 9/8 次通过，副目标同址 Debug 与双轨预算 Release 各 10/10。三版交错追加，第 835 行 O、B5、F 各失败 2/40、3/40、1/40 | Wi-Fi 最低 FPS/最高每秒容量淘汰/迟到门槛 ≥60/≤2/≤20，受控 O 99/4/0，F 5/6/48。反序追加 O 1/10 失败（34/2/0，采到外部编译），F 10/10 通过。不能判定具体补丁的因果影响，历史四项不关闭 |
| Core #57 P0-2，虚拟时钟，真实 Pacer 120 FPS、30/45 Mbps、160 KB IDR，另用 60 FPS 受控管线测回绕 | Debug / Release 会话专项各 47/47，管线库各 52/52。29,110 µs 排空，压力末图 50/50，对照 30/30。回绕业务判据均 5/6，年龄 9,999 和 10,001 µs 交付，10,000 µs 恰在 u32::MAX 丢失。21,999 µs 交付，22,000/22,001 µs 按期拒绝 | 时钟上限仍失败，描述现状测试通过不等于交付。取消留存按实际唤醒代次、资源归还和待结算时间戳逐项核对 |
| Core #57 仓外错配回放，受控编码，TrustPlatform，独立 128×128 图块 | 两个构建的管线读数与 StillTileGrid 选区各 2/4。发出 A 时，B 正常或过期出队均读到 B 的脏区，漏选 (0,0)，选中 (1,0)。仅 A、B 仍留存均正确 | 阻断，未验证最终合成像素或平台纹理 |
| macOS e01140a 加离线校准及诊断修复，固定 Core v0.2.78，rc-cli | 诊断编译错误 6→0→6→0，诊断严格 Clippy 6→0，撤销 6、恢复 0。最终默认 41/41（原忽略 2），基准 80/80（原忽略 3），基准二进制 Debug 61/61，bench:: Debug / Release 各 39/39 | 两配置 all-targets 检查通过。基准二进制严格 Clippy 同位置 9 条未解。此前 F 默认整包两次各 40/41，输入中位 6.65 > 6.29 ms、重连 53.95517 < 54 FPS 分列保留。未运行真机 |
| macOS `e01140a`、固定 Core `v0.2.78`，`rc-cli --bin rc-cli --features bench-metrics` 离线 S1/S3/S6，Debug / Release 同清单撤销与恢复 | 首轮 9 种误判 34/36 → 36/36 → 34/36 → 36/36。窗前已呈现又记在途、后续输入先到且无条码两项 36/38 → 38/38 → 36/38 → 38/38。首帧同刻冲突 4 种 × 2 回调顺序，38/39 → 39/39 → 38/39 → 39/39 | 39 项仅为离线口径。S1 仍需独立实测编码计数，S3 需验证供帧，S6 需真实输入编号和光学帧号。无产品达标结论 |
| macOS 同配置，最终 `rc-cli` 二进制 Debug，未运行带权限用例 | 61/61。fmt 通过，`--profile test --bin rc-cli --no-deps` 严格 Clippy 的 9 处错误与干净原版位置一致 | 全目标诊断测试及严格 Clippy 仍受既有错误阻断。未改真机测量或原生媒体路径 |
| Core #57 P0-2，原版 `25247d5` 和最终组合，冻结首版夹具另输出逐次排空到呈现间隔，虚拟时钟、真实 Pacer、120 FPS、30/45 Mbps、160,000 B IDR、4,096 B P | Debug / Release 各 80 个同口径观测。排空 29,110 µs。10/20/25/28/29 ms 压力组 0/50 → 50/50，修订后排空到呈现 P50/P99/最大均为 1,000 µs。30/35/40 ms 对照均 30/30，两版 P50/P99/最大均为 6,890/11,890/11,890 µs | 受控回放达标，原版缺图无时延样本。对照含排空到末次变化的等待，未测物理屏幕延迟 |
| Core #57 P0-1 × P0-2，单程 5 ms，迟到 P 在 502 ms 呈现，旧请求于 505.001 ms 到达或延至观察窗外。每格 10 次，独立设置 531–540 ms 的 160,000 B 合成 IDR 队列 | Debug / Release，无积压两版各 10/10、10/10。有积压两格均 0/10 → 10/10，保留 531 ms 捕获时刻，540 ms 编码，545 ms 呈现。旧请求到达两格均在 514 ms 额外发 IDR 10/10，延后两格均 0/10。真实丢 P 对照恢复 10/10 | 组合版与只修 P0-2 的四行结果一致。旧请求目标 0/10 未达，未改变协议。队列读数和请求延后为独立实验变量 |
| Core #58 P1-3，`rc-net` 重组、FEC 和保序，`rc-pipeline` 借用与独占入口，`rc-session` 会话接线 | Debug / Release 重组各 46/48 → 48/48 → 46/48 → 48/48，失败仅两项指针未移交。管线前后各 2/2，原有跨组件 32/32，借用计量 16 组返回原摘要 | 直接移交限紧凑、规范、保存线字节的独占多片数据。错误、恢复、顺序、旧接口回归通过 |
| Core #58 P1-3，同一批 1,000 帧 × 4 片 × 1,000 B，脚本收包、真实会话、同步校验解码与呈现，Debug / Release 每版本各 3 个独立进程 | FEC 开累计分配 15,177 → 11,177 次，12,519,980 → 8,391,980 B，峰值增量 45,012 → 43,980 B，净留均 35,724 B。关时仍 15,177 次、12,391,980 B，峰值 44,884 → 43,852 B。单片两种配置均 4,176 次、2,100,680 B。四组均交付 1,000/1,000，内容摘要相同 | 开启 FEC 的四片组减少 4,128,000 B（32.97%），不外推 RSS、CPU 或真实 QUIC 吞吐。撤会话接线恢复原始日志，复接恢复新日志。最终组合仅会话结构 3,224 → 3,240 B，来自 P1-2 缓存 |
| Core #58 P1-1，撤回提前加锁后，冻结传输和会话专项清单 | Debug / Release 同名各 34/34，含回环 | 维持原丢包采样，未删 P0-2 发送队列联合读取 |
| Core #57 / #58，`25247d5` 加候选，Apple M1 Pro、macOS 27.2.1、Rust 1.100.1，核对 571 个 crate 文件摘要 | `cargo nextest run --workspace` 默认并行、4 线程各 1,955/1,956，同一项 P0-1 失败，原 2 项忽略。fmt、Clippy 全目标严格模式和 18 个 crate 的文档测试命令退出 0，文档用例 0，仍有 Cargo 清单警告 | 当前组合不全绿，未运行跨平台 CI |
| Core 相同机器，Release 分组。接入 P1-3 前四库 1,311/1,311，会话专项 48/49 | 最终四库编译负载重叠时 1,320/1,321，`tier_fallback.rs:835` 一次失败。停止并行编译后两次同清单 1,321/1,321。会话专项 52/53，控制端 2/2 | 会话失败为 P0-1。连接回退波动未归因，两次通过不能抹去首次失败。未声明全 workspace Release 通过 |
| Core #58 P1-4，`25247d5` 加默认空快照声明与 P0-2 修订版，24/36 Mbps，稀疏窗口 2、4、5，合读和拆读 | 两版 Debug、Release 各 3 轮，每轮 4/4，去掉查询计数后每轮 13 条记录一致。全局 147,455 ↔ 147,456 B、本流 54,000 B、冷却后 ACK 顺序和排空恢复不变，自检拒绝 11 种错误 | 静止联合读 1/3/8 窗每千拍 3,000/9,000/24,000 次已满足，归 P0-2 同一变更，不重复计收益 |
| Core #58 P1-1，QUIC 采样假时钟，200/500/1,000 ms 边界和重入 | Debug、Release 原等价提取 5/6 → 实验 6/6 → 撤销 5/6 → 恢复实验 6/6。唯一差异为 200 ms 前底层查询 201 → 0，恰好 200 ms 查询 1 次 | 行为专项通过，净成本另判 |
| Core #58 P1-1，Release 本机空闲 QUIC，联合读基线 / 等价提取 / 提前加锁候选，独立进程 | 短测 7 轮 × 50 万次，丢包率读取中位 47.36 / 47.48 / 34.48 ns，桌面空闲四项查询 68.94 / 69.08 / 54.44 ns。另 5 万次整次读取抽样 P50/P95/P99 中位为 83/84/84、83/84/84、42/84/84 ns。连续 3 轮 × 5,000 万次丢包查询分别 47.59/47.49/47.50、48.05/48.48/48.19、52.04/52.06/52.05 ns | 空闲长测相对联合读基线中位慢 9.6%，触发撤销。非锁等待或完整会话 CPU |
| Core #58 P1-3，A1 已校验数据报入口委托原逻辑，原重组套件新增 10 例 | Debug / Release 各 46/48，只有合格首片与续片指针移交未满足。实际同步会话计量两种构建各 3 次，原版与 A1 日志逐字节一致 | 反例成立，保存分配与内容对照 |
| macOS `e01140a`、固定 Core `v0.2.78`，`rc-cli --features bench-metrics` 离线 S1/S3/S6 | `--bin rc-cli` 的 `bench::` Debug / Release 各 34/34，新增 6 项 S6。干净合成 6 轮最差首帧 26,000 µs、爬坡 125,996 µs，拒绝静止不足 2,500,000 µs、首输入丢失后用第二次顶替及短暂 100 FPS。Debug 全二进制 56/56，默认功能 41/41、2 既有忽略。格式、55 个 JS 和脚本检查通过 | 仅验证判定器。完整特性下 `diag_3k120_11ms` 6 项编译错误在干净原版逐项相同，Clippy 另受既有采集与 CLI 代码阻断 |
| Core #57 / #58，刷新修订同一清单，未改代码和断言，Debug 全量复跑 | 默认并行另一次 1,938/1,940，尾丢这次 120 FPS、淘汰/迟到 0/0，`alt_target_matching_primary_skips_alt_probe_and_avoids_cone` 收到 2 包，期望 1 包，单跑 5/5 通过。并行 4 复跑 1,939/1,940，尾丢 120 FPS、0/0，均为原 2 项忽略 | 三轮均有 P0-1 失败。另两项波动尚未充分归因，不以重跑替代首次结果 |
| Core #57，原版 `25247d5` / 刷新修订加 P1-2，Debug 独立预编译真实回环 QUIC 加 Wi-Fi 代理，2816×1824 配置、120 FPS、30 Mbps、34 Mbps 空口、64 KiB、7 ms RTT，每 167 包丢 1 包 | 交替单跑首轮原版 4/4、修订 3/4，未过一轮最低 75 FPS 但淘汰 3、迟到 48。第二组各 4/4，最低 119 / 105 FPS。另加相同的 3 个并发回环测试，首轮 2/4 和 3/4，原版最低 13、0 FPS，修订最低 0 FPS。再反序配对且每 250 ms 抽检未见 rustc，双方各 4/4，最低均为 120 FPS，淘汰与迟到均为 0 | 观察到异常的配对轮次均有编译重叠。原版也会失败，证据不足以证明两版在重负载下等价 |
| Core #58 P1-1，Release 本机 QUIC，原版 / 联合读版，丢包率连续密集调用，3 轮各 5,000 万次 | 原版 47.56 / 47.69 / 47.56 ns，联合读版 47.54 / 48.01 / 47.49 ns。各轮超过 2 s，覆盖刷新与空闲时段，抽检无编译重叠 | 作为锁二次检查开销的对照，未代表会话唤醒成本 |
| Core #58 P1-3，独立未改 `25247d5`，按文件与测试名选择 | `rc-net` 重组、FEC、保序 Debug / Release 各 38/38。`rc-pipeline`、`rc-session` 控制端交付与窗口等各 32/32 | 原有测试对照已冻结 |
| Core #57 P0-2，`p0_2_reconnect_tail`，桌面同一管线快速恢复及虚拟刷新，实时 TrustPlatform 和阻塞 TileDiff | Debug / Release 分别为未取消 4/6 → 清拥塞首版 5/6 → 只取消留存 6/6 → 撤销修订 5/6 → 恢复修订 6/6。刷新拆除前 1 ms 注入普通帧，队列尚余 108,128 B IDR 时按原有语义丢 1 帧，已排空时正常发 1 帧。最终 10 条观测一致 | 旧连接留存帧不再污染恢复首帧。单槽以外的在途、尚未落槽以及窗口流重连未作该组实测 |
| Core #57 P0-2，同上修订，独立 `rc-session` / `rc-pipeline` | Debug、Release 生命周期 90/90、队列和末帧 37/37（64 条观测与修订前一致）、窗口 27/27。旧版加默认空快照声明的窗口对照也为 27/27 | 专项通过，含重叠测试，不能合计 |
| Core #57 / #58，含重连、刷新修订与 P1-2 的隔离组合 Debug，workspace | 清单 1,942，2 项既有忽略、1,938 通过，2 失败。旧请求 P0-1 保持失败，`repro_2_real_quic_wifi_ap_tail_drop_storm` 最低 51 FPS、每秒最多容量淘汰 6 和迟到 47。fmt、Clippy、18 个 crate 的 doc-test 命令退出 0，0 个文档用例 | 尾丢门槛依次 ≥60、≤2、≤20，三项均未达到。不能放行 |
| macOS `e01140a`，rc-cli 开启 `bench-metrics` 的 `bench::` 测试，S3 合成 120 Hz 逐帧归因 | Debug / Release 均 28/28，22 项在筛选外。新增 6 项，旧 22 项都在。同一 100 帧按 1 s、自动跨度、1.25 s 分别为 100、>121、80 FPS。120 个源帧里缺 5 个，原始覆写 10 次，按首次有证据的环节仅计 2/1/1/1（SCK、单槽、呈现、未知） | 3 次乱序回调按上屏时间重排后恢复 120 帧。仅离线测量反例，不能判定实际 S3 通过 |
| Core #58 P1-3，原版 Release / Debug 各 3 次独立进程，预热后按序一拍一包，真实 ClientSession 与同步 ControllerPipeline，脚本传输、标记解码呈现，1,000 帧 | 四片每片 1,000 B，FEC 关/开各 15,177 次分配，累计 12,391,980 / 12,519,980 B，相对峰值 44,884 / 45,012 B，净留 35,724 B。单片两配置 4,176 次、2,100,680 B、峰值 37,488 B、净留 35,424 B。各组解码、呈现 1,000/1,000；空会话 1,000、4,000 拍均无分配 | 与借用夹具输入帧摘要相同，6 份输出逐字节一致。含入队复制、会话跟踪与重组，不含真实 UDP 线程、硬解、丢包及校验片。累计分配非 RSS |
| Core #57 / #58，`25247d5` 加 P0-2 联合读、快速重连首版、P1-2 缓存及回归夹具，独立目录 Debug | nextest 清单 1,940，运行 1,938，通过 1,937。上一轮 1,901 项全部仍通过。原有 2 项忽略不变。18 个 crate 的 doc-test 共 0 例。fmt 和 Clippy 命令退出 0，Cargo 仍报 4 条既有清单依赖警告 | 仅 `p0_1_a1_group_a_late_p_recovered_zero_extra_idr` 失败，整体验收不通过 |
| Core #58 P1-4 / P1-1，P0-2 重连首版隔离目录，`rc-net` 和 `rc-session` 的多流、FEC、空闲、窗口与计数专项 | Debug、Release 各 34/34，含网络 10 项及会话 24 项，静止 1/3/8 窗每千拍支持联合读时为 3,000/9,000/24,000 次，旧实现 4,000/12,000/32,000 次 | P1-4 查询数达标，来自 P0-2 同一改动，不重复计算 |
| Core #58，Release 本机回环 QUIC 空队列，预热后 7 轮独立进程，每轮 1/3 窗各 30 万次、8 窗 10 万次，ns/组，中位数 | 原版四查每窗 1/3/8 窗为 34.64/104.61/277.14。联合读版同二进制旧组合 35.03/105.17/278.69，三查组合 26.43/79.88/210.69。三查组整次调用抽样 P50/P95/P99 为 42/42/84、84/125/125、209/250/292 ns | 仅静止 getter 组合。独立计时带计时器开销，不能当成锁等待，未测实际并发争用 |
| Core #58 P1-1，Release 回环 QUIC 无媒体，预热后每轮 50 万次，7 轮 | 原版每次空循环 1.41 ns、丢包率 47.63 ns、载荷上限 9.67 ns、积压总量 8.69 ns，桌面四项组合 68.83 ns。联合读版分别 1.41/47.36/9.73/8.66/68.79 ns。原版丢包率整次调用 P50/P95/P99 为 83/84/84 ns | 只测到首个 200 ms 窗内的密集调用，稳态空闲必须另看越过 200 ms 后的成本 |
| `rabbitcontrol-macos`，`e01140a`、固定 Core `v0.2.78`，`rc-cli --features bench-metrics --bin rc-cli`，Debug 与 Release，S1 12 s、60 FPS 合成事件 | `bench::` 从 15/15 到 22/22。同为解码 3 帧时编码成功 3 或 5 帧，旧报告均报 3。解码为 0 时实际编码 2 帧也报 0。12,000,000 µs 计窗内，晚 1 µs 和 40 ms 计窗外。2 个未完成不会按零放行，15 类无效记录被拒，36 帧全成与空白对照符合预期 | 证实解码计数不能证明零编码。仅离线测试，未改报告或测量产品效果。Cargo 提示的 3 个未使用 workspace 依赖与旧基线相同 |
| Core #58 P1-3，重建独立计量器，Debug 与 Release 各 3 个进程，1,000 帧，每帧 4 片，每片 1,000 B，顺序无丢包无校验片 | `FrameAssembler` 借用 `push` 与 `push_evicting` 各 6,001 次申请。FEC 关/开分别为 8,096,300/8,224,300 B，相对峰值 8,396/8,524 B。模拟入队复制加解析及重组为 10,001 次、12,224,300/12,352,300 B，峰值 9,428/9,556 B。留存的组装器净增 300 B | 单独复制加解析 4,000 次、4,128,000 B，峰值 1,032 B。交付 4,000,000 B 并逐帧校验。6 次进程 16 组输出相同。仅原版数据，未验证所有权转移的收益 |
| Core #58 P1-3，同上，单包 1,000 B 对照 | FEC 开关及两种借用口均为 1,000 次、1,000,000 B，峰值 1,000 B。模拟加上复制后 2,000 次、2,032,000 B，峰值 2,032 B。单独复制 1,032,000 B，净增均为 0 | 单包保留原快路径。未计入真实收包线程、会话及解码端 |
| Core #57 P0-2，联合读隔离版 `rc-session`，未叠加重连、探测改动 | Debug 415/416，Release 首次 414/416，无并行编译复跑 415/416。与先前 411/416 的用例名完全相同。未通过项为 P0-1 晚到 P 已恢复仍多发 IDR，首次 Release 另有真实 QUIC 尾丢测试低于门槛 | 联合读和回退独立复审通过，不代表包级全绿 |
| Core #57，`repro_wifi_idr_storm` 场景 2，Release，120 FPS、30 Mbps，真实本机 QUIC，34 Mbps FIFO 代理，64 KiB 队列，7 ms RTT，约 0.6% 丢包，6 s 真实时间 | 首次套件稳态最低 0 FPS，队列淘汰与迟到峰值均为 0。无 Rust 编译并行时，固定两份程序交替单跑，原版 119/120/120/119 FPS，联合读版 119/119/120/119 FPS，两边各 4/4 通过，两项峰值仍为 0 | 门槛 ≥60 FPS，淘汰 ≤2、迟到 ≤20。首轮异常未能复现，不能确认成因或排除回归 |
| Core #57 P0-2，桌面 120 FPS，30/45 Mbps，受控 Pacer，22 ms 内快速重连，实时平台标记和阻塞 TileDiff，Debug 与 Release | 留存旧帧 110 ms，断开 112 ms，恢复 114 ms。原候选 116 ms 误发旧 IDR，145.110 ms 只显示旧帧。取消留存后首张新 IDR 在 122 ms 捕获、编码、提交，151.110 ms 呈现，和无旧帧对照同为 37 ms 恢复。专项 2/4 → 4/4 → 2/4 → 4/4，判定器拒绝 7/7 类错误，生命周期各 90/90，原队列 37/37 | 断线前的留存内容不跨连接。定位到已留存单槽，普通帧、窗口和定时刷新另验 |
| Core #58 P1-2，`probe.rs` 第二版，Debug 与 Release，8 样本，撤销与恢复 | 36 项等价测试与 93 步观测各阶段一致，首版、第二版恢复后路由与带宽控制各 30/30。每构建每版本 3 次分配进程。每千次统计分配 4,000 → 0 → 4,000 → 0，时间换算 2,000 → 0 → 2,000 → 0，输出与对应版本逐字节一致。对象仍为 128 B | 同样本换算及中位数等价、稳定读 0 分配，独立评审通过 |
| Core #58 P1-2，独立 Release 进程交替 7 轮，原版 / 初版 / 第二版，单位 ns | 统计 123.920 / 4.115 / 4.148，换算 66.715 / 2.102 / 2.083，纯写 11.677 / 53.753 / 43.132，写后读二项 261.029 / 57.670 / 47.960，1 次统计加 60 次换算 4,082.259 / 134.999 / 134.077。进程 CPU 含启动摊销，原版至第二版依次为 128.918 → 9.130、69.583 → 5.073、12.424 → 43.692、275.622 → 63.180、4,282.825 → 318.050 | 第二版移除二次复制，写入仍增加约 31 ns。按测量区耗时取中位数，不外推整机或端到端收益 |
| Core #57 P0-2，`rc-session`，隔离副本，Debug 与 Release，`p0_2_tail_delivery` + `p0_2_queue_reads`，原会话逻辑 / 联合读 / 撤销 / 恢复 | 两种构建分别为 33/37 → 37/37 → 33/37 → 37/37，原 4 个失败同名复现，基线撤销及候选恢复各自 64 条记录一致。原会话整包各 411/416，含 P0-1 的 1 个失败 | 旧传输真实 Pacer 混合积压两项与联合读两项均修正。模拟传输 12/36 Mbps、24,000 B IDR 每步减 1,200 B，桌面 54,000 B、窗口 49,152 B 门槛各 ±1 B，正确分类从 0/4 到 4/4 |
| Core #57 P0-2，`rc-session`，实时 RTT 桩，静屏 1,000 轮，无新采集、无积压 | 支持联合读时，暂停桌面 1/3/8 窗从 4,000/12,000/32,000 到 3,000/9,000/24,000 次。桌面加 3 窗从 14,000 到 11,000 次。单桌面、末窗关闭归零后各 2,000 次，联合读 0 次。旧接口桩各组次数与基线一致 | 6/6 组通过，均无媒体、额外 IDR、诊断读取。按接口调用计，不等同实际锁等待或 CPU，也不再重复计入 P1-4 |
| Core #57 P0-2，`rc-pipeline`，macOS，Debug 与 Release，单槽资源及整包 | 7 项资源验证通过，整包各 103/103。虚拟 CPU、持有守卫及裸 GPU 占位句柄、64 次覆盖，常驻守卫 1，交接至多 2，最终 0。45 ms 档验证 44,999/45,000/45,001 µs 及回绕，脏区 64/65 项边界，阻塞源单次唤醒、锁外释放 | 邮箱层达标，未量原生平台缓冲池或实机 GPU 峰值 |
| Core #58 P1-2，隔离 `rc-session`，8 样本，Debug 与 Release，原版及首版缓存 | 探测及换算各 36/36，FIFO、极值、异常与重置共 23+37+33 步，12/12 个错误注入均被拒绝。两种构建各 3 个分配进程，11 组摘要同原版。每千次统计、时间换算、写后读节省 4,000/2,000/6,000 次，256,000/128,000/384,000 B。1 次统计加 60 次换算从 124 次、7,936 B 到 0 | 稳定读均零分配，纯写原本零分配。对象大小 112 → 128 B，非进程常驻内存变化 |
| Core #58 P1-2，独立 Release 进程，原版和首版交替 7 轮，单次操作中位耗时 | 统计 124.899 → 4.124 ns，换算 65.939 → 2.101 ns，写入 11.700 → 53.900 ns，写后读 261.041 → 57.628 ns，1 次统计加 60 次换算 4,101.125 → 135.297 ns | 计算移到有效样本到达时，纯写更慢。仅微基准，继续去除重复复制后复验 |
| Core #57 P0-2，rc-client-core 四层主机包装，回环 QUIC 与切换桩，隔离副本同一测试源码 | Debug 和 Release 四个同名用例分别在接入前 1/4、接入后 4/4、撤销后 1/4、恢复后 4/4。每次撤销后仅旧传输 None 对照通过 | 包装层透传达标，未改 TCP 或协议。定向筛选各排除 875 项，未据此判定会话层通过 |
| Core #58 P1-2 原版 25247d5，Release thin LTO，独立单线程进程，5 种负载各 7 轮，固定序列轮换顺序 | 计时区每轮 ns 的最小值、中位数、最大值依次为 stats（150 万）119.627 / 122.100 / 129.150，local（250 万）65.450 / 67.250 / 67.526，写（1,000 万）11.652 / 11.689 / 11.726，写并各读一次（50 万）255.684 / 261.735 / 262.397，1 次统计加 60 次换算（4 万）4,076.050 / 4,163.913 / 4,172.292 | 35 次独立进程同工况业务摘要相等。含启动的每轮进程 CPU 时间中位数依次为 123.743、68.100、11.899、267.184、4,236.900 ns。仅作原版噪声参考，不推算整机收益 |
| macOS #57 P0-3 至 P0-5，e01140a 的 rc-cli，固定 Core v0.2.78、Apple Media v0.2.71，bench-metrics 开启，离线筛选 bench:: | Debug、Release 分别 15/15，同名，另 22 项未选。默认 rc-cli 与 rc-ui 依赖树均无 bench-metrics。复核历史 M1 Pro、1512×982、120 Hz 的 89 份 JSON 及日志。S1 三轮解码为 36/35/37，调试组 157 次有效回调、48 次覆盖、109 次解码，152 次面积为 784。30 s 黑幕回环调度编码 114/118/118 | 本轮未重新采屏。旧 S1 报告以解码成功替代编码，无法据此验收静屏零编码。原 macOS 清单有 3 条未用工作区依赖警告 |
| macOS #57 P0-4 与 P0-5，历史签名基准的 S3 15 s、S6 24 s，离线重算 | S3 三轮中位平均 105.98 FPS、1% Low 50.01 FPS、抖动 12.20 ms、卡顿 57.28 ms/s。独立源 3 轮按上屏间隔算平均 114.80 FPS、1% Low 48.77 FPS，同屏源 6 轮 118.82 / 65.38 FPS。S6 原组及补测各 6 轮 36 次，首帧 P50 的中位数 99.276 / 111.266 ms，最小 64.927 / 60.038 ms。补测 30 个轮间源上屏空隙中位 1,357,210.5 µs，35/36 首条源坐标偏离起点 | 独立源 1% Low 未达到 95 FPS。旧 S6 未达到 30 ms，缺首事件唯一关联和满 2.5 s 静止证明，不能反推具体环节 |
| Core #58 P1-2，25247d5，独立单线程分配计量器，Rust 1.100.1，8 个有效样本，预热后 Debug、Release 各 3 轮 | 六份输出逐字节一致。1,000 次 stats 为 4,000 次 / 256,000 B，区间存活峰值增量 192 B。1,000 次 to_local_us 为 2,000 次 / 128,000 B，峰值增量 128 B。1 次统计加 60 次换算共 124 次 / 7,936 B。1,000 轮写入加两种读取共 6,000 次 / 384,000 B，峰值增量 192 B。各组净增均为 0 | 目标为两条稳定读路径各 0 分配、0 排序。预热后只写 1,000 次、仅读最新 RTT、空窗和重置后首次读取均 0 分配。引擎对象 112 B，对齐 8 B。空夹具 0，四个分配接口自检累计 448 B，峰值增量 384 B |
| Core #57 P0-2，rc-client-core 四层主机包装接入前，受控连接切换与本机 mTLS QUIC 空队列 | 定向 Debug 及 Release 均 1/4。旧传输对照返回 None。直接包装丢失 (67,501, 16,384) B。切换前、候选探测中和提交后均未查询 active。实际 QUIC 内层为 Some((0, 0))，P2P 连接、端口租约包装及四层叠套均为 None | 需逐层保留 Some 和 None，候选接管前仅查原连接，提交后仅查新连接。已复核四次运行的结果与断言一致 |
| Core #57 P0-2 联合读取底层实现，rc-net 本机 QUIC 回环，旧 Transport 对照，非零队列用例在初始化后停止出队线程并手动注入媒体片 | Debug、Release 各自从只提供默认值时的 1/3 变为 3/3，隔离副本撤销实现恢复 1/3，再次应用为 3/3。验证空队列 (0, 0)、普通帧 (232, 0)、混合 (664, 432)、排空 (0, 0)、纯 IDR (172, 172)，单位 B。旧实现返回 None，未调用旧 getter 或诊断 | 两种构建 rc-net 全量均 134/134，原 131 项全部保留。队列字节均按同一把锁读取，仅覆盖底层能力，尚未验证会话层选择或实际锁等待 |
| Core #58 P1-2 改动前对照，rc-session 库内 probe 与 clock_offset 筛选，rc-client-core 的 routing_and_rtt 测试 | 原版 Debug 的 32 项和 30 项通过，分别与原版 rc-session Release、B5 rc-client-core Release 逐名相同，B5 Debug 也全部保留。探测实现、换算和路由测试文件及锁文件摘要一致 | 已有测试基线通过。反复读取的分配和统计等价性仍需独立测量 |
| Core #57 P0-2 第五版混合积压，虚拟 120 FPS、30/45 Mbps、真实共享 Pacer，窗 1 的 16,000 B IDR 后接窗 2 的普通帧，目标桌面或第三窗在两次读取间放行一个 1,152 B IDR 分片 | 普通积压保持 67,688 / 147,728 B，旧值相减仅 66,536 / 146,576 B，分别低于 67,500 / 147,456 B 门槛。桌面和第三窗分别在采集后 3,088 / 16,618 µs 误补交且各呈现一次。无交错的相同积压均立即丢弃。四组均无 Pacer 丢包、解码错误或额外 IDR | 混合积压超过普通门槛时不得补发。Debug、Release 末图测试各 30/32，原 28 项与 41 条观测保持。第三版第三窗 2/2，第四版两种拓扑共 3/4，仅窗口交错失败。恢复第五版后完整复现两个失败 |
| Core #57 P0-2 与 #58 P1-4 查询基线，原版 25247d5、第五版 B5，虚拟时钟每工况 1,000 拍，实时 RTT 模拟、无积压、无新采集 | 两版 Debug 和 Release 均为纯桌面和关窗归零后各 2,000 次，桌面加 3 窗 14,000 次，暂停桌面加 1/3/8 窗分别 4,000/12,000/32,000 次。诊断快照、编码、发送及 IDR 转发均为 0。三项测试通过，判定器拒绝 7 类错误 | 仅为 Transport 查询调用计数，未测锁竞争与 CPU 时间。保持旧路径开销上界，联合读取需另验 |
| Core #57 P0-1 成对回放，原版 25247d5 与 B5，真实两端 Session、同步标记帧解码、虚拟单程 5 ms、四组各 10 次，时间相对上次收齐 | 两版 Debug 和 Release 均为 5/6。497 ms 发 P，500 ms 不触发，500.001 ms 发请求，505.001 ms 主机转发。甲在 502 ms 已呈现，仍有 10/10 多发 IDR。乙每次在途丢失 2 片，主机本地丢包 0，10/10 在 514 ms 编出恢复 IDR、519 ms 呈现。静屏及提前恢复各 0/10 多发。主机请求字节、到达时刻、最近帧及控制记录 10/10 相同 | 甲目标 0/10 未通过。乙与两个对照通过。两版的成对、静屏及负例自检一致。第五版合跑 32 项末图、3 项查询、6 项恢复，两种构建各 38/41 |
| Core #57 P0-2 联合读取改动前，B5 隔离副本，rc-net 和 rc-client-core 本机 nextest --release --lib --tests，离线锁定依赖 | 18 个测试程序，首轮 1,053 通过、1 失败、1 跳过。失败用例单独复跑 1/1 通过，同命令全组复跑 1,054 通过、1 跳过，与 Debug 同名 1,054 项一致。两轮均未运行需局域网真服的手动用例 | 首轮 P2P 黑洞测试返回 AuthOrSessionMismatch，预期 NoRxBlackhole，保留为基线波动，原因未确定。此时尚未修改网络接口及包装层 |
| Core #57 P0-2 队列读取顺序离线推演，桌面 67,500 B 和窗口 147,456 B 两个门槛，普通积压分别为门槛减 1、等于、加 1 B，队头 IDR 连续从 4 片降至 3 片再降至 2 片，每片 1,152 B | 6 组算例。每次先取总量再取较晚的 IDR，连续两轮均将普通积压高估 1,152 B，门槛减 1 B 的两组均误丢。反向读取连续低估 1,152 B，等于或超过门槛的四组均误保留。同一时刻读取的分类在每个场景的三个时刻均一致 | 证明仅靠重复两轮分开读取无法覆盖这两种交错。此处为算术反例，未测生产行为或性能 |
| Core #57 P0-1 既有恢复基线，原版 25247d5 与 P0-2 B5，rc-session 的 watchdog 和 idr_ 库测试 51 项、idr_escalation 1 项、idr_recovery 4 项、repro_wifi_idr_storm 2 项 | Debug 与 Release 各版本同名 58/58 通过。原版 Debug 从 1,523 项原始通过清单逐名核对，其余三组用 nextest 定向复跑，每组另有 227 项不在筛选范围内 | 既有测试无新增失败。包含本地 UDP 代理的 QUIC 恢复测试，未覆盖旧 WatchdogStall 与真实丢失的配对反例 |
| Core #57 P0-2 第五版 B5，B4 同一桌面加 1 窗、实时 RTT 模拟、30/45 Mbps、160,000 B IDR、虚拟时钟、共享 Pacer | 关窗前后注入的两组桌面变化均在采集后 16,220 µs 提交、29,110 µs 模拟呈现。查询间排空组在采集后 14,000 µs 提交、15,001 µs 模拟呈现。三组各显示一次正确内容，普通 P 帧拥塞对照仍丢弃 1 次。Debug、Release 隔离副本各为 28/28 → 撤销 25/28 → 恢复 28/28 | 22 ms 为调度预算，三组均在预算内首次可发时提交。41 条观测仅 3 条目标变化。Core 本地工作区 nextest 1,901 通过、2 跳过，B4 已通过的 1,897 项全部保留。fmt、Clippy、文档测试命令通过，18 个 crate 无文档用例。Cargo 清单 4 条既有未使用依赖警告与原版相同 |
| Core #57 P0-2 第四版 B4 桌面边界，1 窗、真实共享 Pacer、虚拟微秒时钟、30/45 Mbps、160,000 B 关键帧，桌面门槛 67,500 B | Debug、Release 各 25/28。关窗后更新、更新后关窗两种顺序在清理窗口后仍有 158,816 / 153,056 B 积压，恢复时末图年龄 16,220 µs，两组均未呈现。两次队列查询之间从 73,568 B 排空至 0 B 时，桌面更新年龄 14,000 µs，同样缺失。普通大 P 帧对照依旧直接丢弃 1 次 | 三项应在 22 ms 预算内提交且只交付一次，尚未达标。无关键帧的普通拥塞对照通过。原 24 项及 37 条观测不变 |
| Core #57 P0-2 第四版 B4，B3 同一共享 Pacer、模拟 RTT 2 ms、零丢包、30/45 Mbps、120 FPS、窗 1 的 160,000 B IDR，锁定 24 项 | Debug、Release 隔离复跑第四版、撤销至第三版、恢复第四版，各自通过 24、21、24 项。压力组桌面在采集后 16,220 µs、窗口 2 和窗口 8 各在 1,870 µs 编码提交一次。三组均在采集后 29,110 µs 模拟呈现，未丢包，未转发额外 IDR | 首次降至各自门槛以下即提交，均早于 22 ms 编码预算。37 条观测中仅 3 条压力组变更，原有对照不变。未测真实网络端到端延迟 |
| Core #57 P0-2 第四版 B4，aarch64 macOS，全工作区 Debug，锁定依赖 | nextest 1,897 项通过，含第三版 1,891 项，跳过 2 项。fmt、严格 Clippy 和文档测试命令通过（文档用例 0 项）。与原版同样的 4 条清单依赖警告 | 本机无新增失败或警告。未验证其他系统与真服 |
| Core #57 P0-2 跨流基线，原版 `25247d5` 与 B3，真实共享 Pacer、虚拟时钟、模拟 RTT 2 ms、零丢包、1080p120 会话、30/45 Mbps，窗 1 发送 160,000 B IDR | 两种构建原版和第三版均为压力 0/3、对照 3/3。入队后 1 ms，外流积压 158,816 B，本流 0 B。桌面加单窗在队列降至 66,656 B 时末图年龄 16,220 µs，3 窗和 8 窗降至 147,296 B 时均为 1,870 µs。2 s 内均未呈现末图。B3 全部回放 21/24，原 18 项全过 | 两种门槛分别为 67,500 B 和 147,456 B。需在首次低于门槛且预算和额度允许时发送一次。压力组未达标，门槛下对照当拍提交并呈现 |
| Core #57 P0-2 第三版 B3，锁定 18 项。60 FPS、22 ms、在途 2 的受控管线与 120 FPS、30/45 Mbps、160,000 B IDR 的合成会话 | Debug 与 Release 各自隔离复跑第三版、撤回第二版、恢复第三版，依次通过 18、12、18 项。压力组交付 50/50，对照 30/30。两种满载换帧各交付一次 7,000 µs 的 C。跨回绕后交付 20,001 µs 的 B、拒绝 22,001 µs 的 C。TileDiff 和异常重复帧保护通过 | 同版本各 31 条观测一致，版本间 25 条保持不变，仅预期的 6 项变更。预算内留存回放达标，覆盖范围限本流和受控后端 |
| Core #57 P0-2 第三版 B3，aarch64 macOS，本地全工作区 Debug，锁定依赖 | nextest 1,891 项通过（保留第二版 1,884 项），跳过 2 项，rc-input 超长批另用 Release 通过，真服手动用例未执行。fmt、严格 Clippy、文档测试命令通过（文档用例 0 项），清单仍有原版相同的 4 条依赖警告 | 本机未见新增失败或警告，未涵盖跨系统、真服及平台硬件 |
| Core #57 P0-2 留存生命周期，HostPipeline 注入背压，CPU 标记帧、虚拟时钟、受控串行编码器，60 FPS、22 ms、在途上限 2，实时覆盖 | 扩展 7 项后，Debug 和 Release 各自首版 13/18，第二版 12/18。第二版原 11 项与无覆盖对照通过。两种换帧次序均丢失 7,000 µs 的 C。回绕时误丢 10,000 µs 的 B、误编 22,001 µs 的 C。TileDiff 误丢后续合法画面。另 1 项为违反 C2 的重复帧刷新时间反例 | 要求首次有额度时交付最新有效帧、拒绝过期帧且不推进差分参考。第二版 5 项正常输入、1 项防御性输入未达标。仅覆盖管线局部行为 |
| Core #57 P0-2 第二版 B2，真实管线与 Pacer、虚拟时钟、合成编解码，120 FPS、30/45 Mbps、160,000 B IDR，锁定 11 项 | Debug、Release 各自按第二版、撤销至原版、恢复首版、恢复第二版依次通过 11、5、10、11 项。第二版压力组 50/50、对照 30/30、变速率压力与对照各 3/3，压力组排空至模拟呈现最大 1,000 µs。连续覆盖为背压丢弃 1 次（112,000 µs）、邮箱覆盖 2 次，末图 E 正确 | 两次第二版各 24 条观测一致，首版其余 23 条未变。该回放达标，不代表真机时延或过期后可恢复 |
| Core #57 P0-2 第二版 B2，aarch64 macOS，本地全工作区 Debug，锁定依赖 | nextest 1,884 项通过，含 A0 全部 1,523 项。跳过真服手动测试及仅适用于 Release 的 rc-input 超长批测试，后者单独跑 Release 通过。fmt 通过，文档测试命令成功（0 项）。严格 Clippy 退出 0，原版和第二版均报 rc-audio、rc-fec、rc-tools 共 4 条清单依赖警告 | 未见原有通过项丢失或新增警告。保留原警告，未验收真服和其他系统 |
| Core #57 P0-2 首版候选 B1 连续覆盖回放，120 FPS、30/45 Mbps、160,000 B IDR，实时采集桩、TrustPlatform | Debug 和 Release 均 10 项通过、1 项失败。仅新增反例失败。末帧 E 正确显示，背压丢弃 3 次、邮箱覆盖 0 次，3 条丢弃记录均为 118,000 µs | 预期背压丢弃 1 次且采集时刻为 112,000 µs，邮箱覆盖 2 次。总数正确，分类与时间戳未达标 |
| Core #57 P0-2 首版候选 B1，沿用原版 A1 的 10 项锁定回放，真实 Pacer、合成编解码、虚拟时钟，120 FPS、30/45 Mbps、160,000 B IDR | Debug 和 Release 各自按原版、候选、撤销、恢复的顺序通过 5、10、5、10 项。压力组交付依次为 0、50、0、50 次（每轮共 50 次），对照始终 30/30。候选变速率压力组 3/3，预算内实时覆盖及到期保护通过。四个相关 crate 的 Debug 回归 1,533 项全过，原有 1 项真服手动测试跳过 | 10 项回放达标。未验收过期重取、跨端和真机体验 |
| Core #57 P0-2，原版扩展回放，CPU 受控采集启用实时覆盖，1080p 会话、120 FPS、30/45 Mbps、160,000 B IDR、22 ms 预算 | 调试和优化构建各 10 项，5 通过、5 预期失败。TrustPlatform 和 TileDiff 下依次注入 B、C、重复 C，均停在旧 IDR。距排空 21,999 µs 的新内容丢失，22,000 / 22,001 µs 的过期保护通过。旧压力组和对照结果一致 | 预算内应在首次解除背压时提交最新内容，未达标。过期保护只验证未非法编码 |
| Core #57 P0-2，`25247d5`，aarch64 macOS，Rust 1.100.1，原生产代码 | A0 的 rc-session、rc-pipeline、rc-net、rc-client-core 共 1,523 项 Debug 测试通过，1 项手动真服测试跳过。另跑 rc-pipeline 既有背压、透传、停机、分档及 BWE 五个 Release 测试目标，21 项全部通过 | 现有覆盖通过，未进行外部真服验收 |
| Core #57 P0-2，A1 重建回放，真实会话、管线和 Pacer，CPU 标记帧、同步解码、TrustPlatform、无丢包，120 FPS，30 Mbps 目标、45 Mbps 发送、160,000 B IDR | Debug 与 Release 各 3 项通过、2 项预期失败。IDR 在 29,110 µs 排空，10/20/25/28/29 ms 组交付 0/50，30/35/40 ms 组 30/30。变速率和帧长组分别为 0/3 和 3/3 | 要求无后续输入时仍交付最新画面，压力组未达标。排空时刻只适用于该配置 |
| **`rabbitcontrol-android-media` 全量开放 Issue 清零闭环（`#8` `b7323e1` / `#7` `b427510` / `#2` `784601e` / `#1` / `#9` `82c9ca2`，`0.2.77` 锁 `core v0.2.77`，`2026-12-10`）** | **1) 三门禁对抗评审全闭环**：`#9`（Phase 2 NDK `AMediaCodec_createInputSurface` 硬编下沉）经 Gate ① 2 轮（清零 5 Blocker）+ Items 1–4 逐项 Gate ② 六维审（含 `aarch64-linux-android` 符号/死码/所有权检查）+ Gate ③ Fresh 全量终审收敛 **`CLEAN (0 P0 / 0 P1)`**；<br>**2) 本地全量离线门禁（`rabbitcontrol-android-media` `82c9ca2`）**：`cargo fmt --all -- --check` 绿 + `bash -n scripts/build-core-manifest.sh` 绿 + `RUSTFLAGS="-D warnings" cargo clippy --all-targets --locked -- -D warnings` 零警告 + `cargo nextest run --locked --no-fail-fast` **`89 passed, 0 failed`**（较 `784601e` 净增 `+14` 项，含双顺序析构、跨代 ABA、早期故障防丢、单调水位线折叠、VFR 码率控制与中段 HEVC→H.264 降级探测）+ 单进程 `cargo test --locked --lib` **`89 passed, 0 failed`** + `cargo test --doc --locked` **`0 failed`**；<br>**3) 云端 CI（`CI #48582669510`，59s 全绿）**：覆盖 `ubuntu-latest` 全量 Rust 门禁 + `cargo ndk -t arm64-v8a --platform 29 --release` 真机 NDK 链接 + `llvm-readelf` **16 KB ELF 页对齐**校验通过 | `android-media` 0 open issues、三门禁 0 缺陷、89/89 全绿、NDK `arm64-v8a` 16 KB 对齐一次过绿，下游适配登记 `android#55`/`#56` ✅ |
| **`#51` 静态审查全量收口后 macOS 真机基准验证（`rabbitcontrol-macos v0.2.65` `f520617` 锁 `core v0.2.77` `788c1ef` + `apple-media v0.2.70` `a3c2993`，Apple M1 Pro macOS 27.2.1，`1512×982`，AC Power，全 3 项 TCC，`2026-12-10`）** | **1) 生产构建零埋点确认**：`cargo tree -p rc-ui` / `rc-cli` 均无 `bench-metrics`；<br>**2) 合成高熵 QUIC 热路径（`./target/release/rc-cli bench synth --mode quic`，5s，`16 Mbps`，`rtt=0ms`）**：<br>- `1920×1080@120 H.264`：**`119.9 fps`**（`600/600`）、Enc `6.22/6.61 ms`、Dec `1.15/2.09 ms`、**E2E P50/95 = `7.89 / 10.91 ms`**（较历史 `8.11 / 14.38 ms` P95 **−24%**）、`MaxFreeze 12.36 ms`、`drops=0, lost=0`；<br>- `2026×1316@120 HEVC`：**`119.7 fps`**（`600/600`）、Enc `5.44/5.83 ms`、Dec `1.09/1.33 ms`、**E2E P50/95 = `7.09 / 7.87 ms`**（较历史 `7.33–7.41 / 13.54–13.56 ms` P95 **−42%**）、`MaxFreeze 10.73 ms`、`drops=0, lost=0`；<br>**3) S1–S16 全量光学条码硬件基准（`./scripts/macos-dev-run.sh cli --release --features bench-metrics -- bench run --suite all --runs 1 --report /tmp/rc-bench-v0.2.77.json`）**：<br>- `S1-static-idle`：`pres=0`（`0.0 fps, hitch=0.0 ms/s`）；`S2-motion-60`：**`59.1 fps`**、`hitch=6.4 ms/s`、`A1=3.37 / A2=0.00 / A3=0.03 / A4=2.34 ms`、`e2e_presented P50/95 = 23.76 / 28.10 ms`、`sustained_drop=0.0%`；`S3-motion-120`：**`e2e_presented P50/95/99 = 15.98 / 21.50 / 22.85 ms`**、`A4=1.55/8.10 ms`、`sustained_drop=3.6%`（单机同屏双窗 `avg=105.8fps / 1%Low=53.3fps / hitch=66.0ms/s`）；<br>- 鼠标/键鼠与 QUIC：`S4` `step_i2p P50=24.77 ms`；`S5` `126.1 fps` / `drag_equiv_lag P50=26.42 ms`；`S6` `wakeup_ramp P50=140.45 ms`（≤200ms）；`S7` 双击 **`100.0%`**、`click_i2p P50=30.06 ms`；`S8` `wheel_i2p P50=25.19 ms`（≤26ms）、**`delivered=100.0%`**；`S9` **`quic_input_oneway P50/99=0.19/0.38 ms`**、`step_i2p P50=24.66 ms`、**`pointer_accuracy_err P50/95=0.32/0.69 px`**、`131.3 fps / hitch=7.3 ms/s`；`S10` 1kHz 合并率 **`81.8%`**、`131.5 fps / 1%Low=82.0 fps / hitch=2.6 ms/s`；`S11` **`cursor_split_slow P50=3.66 px`**、**`cursor_settle P50=14.35 ms`**、`0.28/0.69 px`；`S12` **`key_i2p 26.15 ms / key_up 27.09 ms`**、`52/52` 零丢键零乱序零粘键；`S13` 组合键修饰准确 **`100.0%`（16/16）**、零粘键；<br>- 音频/剪贴板/混合高压：`S14` 音频 `192 cap / 185 play`、**`push_errors=0`**、`codec_quic P50=0.99 ms`；`S15` 剪贴板 18 组 **`100.0%` 保真**、`detect P50=0.52 ms`、**`roundtrip P50=1.68 ms`**；`S16` **TTFF P50=`150.21 ms`**（≤250ms）、并发高压 `235/235` 零丢键、`131.1 fps / hitch=10.0 ms/s` | 合成 QUIC 零丢帧且 P95 较历史降 24%–42%；S1–S16 核心跟手/精度/零丢键/音频/剪贴板/TTFF 全部优于历史基线并达标（注：本次 `rabbitcontrol-macos` 工作区含未提交本地改动且 `runs=1`；S3 单机双窗 1% Low/Hitch 维持已知单机同屏伪影水平） ✅ |
| **健壮性清单与安全加固全量落地（`rabbitcontrol-core v0.2.74`，闭环 `#46` / `#17` / `#19` / `#28` 遗留项，`2026-12-09`）** | **1) 逐批 + 全仓独立只读对抗评审**：Batch A1+A3、A2、A4、B1+B2、C1+C2、C3+C4、D-a（D1/D3/D4）、D2、D5 及全仓 77 文件跨批终审全部获 **`APPROVED (0 defects)`**（零锁竞争/死锁/重试风暴/阻塞/乱序、零媒体热路径改动、零新增 `unsafe`、全部修改生产文件 `<= 1,228` 行、零内联 `#[test]`）；<br>**2) `rabbitcontrol-core v0.2.74` 本地全量离线门禁**：`cargo fmt --all -- --check` 绿 + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` 零警告 + `cargo nextest run --workspace --no-fail-fast` **`1,846 passed, 0 failed, 2 skipped`**（较 `v0.2.73` 净增 `+24` 项确定性外置回归测试）+ `cargo test --doc --workspace` 18/18 crate 绿 + `RUSTFLAGS="-D warnings" cargo check -p rc-session --features dev-cert` 绿 | 全 15 项逐批与全仓跨批终审 `0 defects`，`1,846 passed` 全绿 ✅ |
|---|---|---|
|---|---|---|
|---|---|---|
| **VT `MinAllowedFrameQP` & `SpatialAdaptiveQPLevel` 真机运行态**（`macos` `rc-encode-vt`，`--ignored`） | `Hevc 3024x1964@120 llrc=false`：MinQP `14M=Some(0) → 60M=Some(0) → 14M=Some(0)`、`SAQP_dis=Some(0)`；`Hevc/H264 1920x1080@60 llrc=true`：MinQP 三态 `Some(0)`、`SAQP_dis=None` | 动态跨档 40M 生效，OSStatus 全 `0` ✅ |
| **已发版与当前基线版本**（`TokenBoom` 多仓） | `spec v1.0.1`、`server v0.1.12`、`core v0.2.16`（`18f06da`，手动码率直透 + 重连隔离重放 + UU 3 模光标 + `RequestIdr` + 软硬解解耦）、`apple-media v0.2.13`（`48e7ff5`，`CFNetwork` 代理 + `SPS+PPS` + FFI 媒体开关）、`android-media` 同步 `core v0.2.16`（`392ea34`，16 KB ELF CI 绿）、`macos v0.2.14`（`0bcdd8c`，5 档 QP + `4M` + UU 光标 CSS/DOM + 真自启/防休眠 + 双架构 DMG）、`android bc598b8` | 详见 §13 发布记录 |
| **SCK 60fps 真机采集**（`macos` `rc-capture-macos`，`macos-dev-run.sh`） | `FrameMailbox` 替换后 2s 采集 **149 帧 (74.5fps)**，`dt` p50=16.67ms；`sck_stream_rebuilds_after_stop` 通过 | ≥116 帧/2s ✅ |
| **VideoToolbox 1080p 硬件编解码**（`macos` `rc-encode-vt`/`rc-decode-vt` release） | 编码（300f, `LLRC=on`）：P50 **9.16ms** / P95 **10.79ms**，PSNR 56.18dB；解码：P50 **0.93ms** / P95 **1.74ms** | 编/解达标 ✅ |
| **Metal 真实窗口呈现**（`macos` `rc-render-macos` `window_present` 60s soak） | 3,600 帧 P50 **0.210–0.369ms** / P99 **1.128–1.812ms**，`late=0`、`unfinished=0` | ≤2ms ✅ |
| **M1 Gate 假后端基线**（`core` `--backend auto`，1080p60 60s / 静态 30s / 4×减速） | 60s P50 **9.20ms** / P99 **20.60ms** / **59.9fps** / conv 1000ms；静态 `encoded=0`；4× 减速队列峰值 1 有界不涨 | 全项 ✅ |
| **M1 Gate 真机终验**（`macos` `--backend real`，SCK→VT→VT→Metal 1080p60 60s） | **P50 11.283ms** / **P99 21.203ms** / **70.00fps**（4,201 帧零丢帧）/ conv 1000ms / 队列峰值 2；15s 持续运动 P50 11.164ms / 69.47fps；30s 静屏单核 CPU **1.51%** (`repeat=0`) | P50≤18 / P99≤35 / ≥58fps ✅ |
| **M2 localhost 双进程真机**（`macos` `rc-cli` release，60s 640×360 / 90s 1080p） | 60s 首帧 **630ms** / P50 **10.8ms** / P99 **18.5ms** / **68.3fps** / 输入单向 **1.29ms**；1080p90s 首帧 677ms / P50 17.2ms / P99 26.3ms / 零丢包 | Gate 全过 ✅ |
| **M2 2h localhost Soak**（`core`+`macos` fake 1080p60，7,211s） | **0 崩溃**，host/client 内存 **−38.5% / −20.2%**，P50 **3.98ms** / P99 **8.52ms**，70.5min 纪元刷新无感重建（179,975 帧零丢包） | 内存 <5% / 0 崩溃 ✅ |
| **QUIC 传输与输入通道**（`core` `rc-net`/`rc-input` + `macos` `rc-input-macos`） | 3% 丢包 297–300/300 帧重组（99–100%）；urgent 独立流 9µs 入队超越 ~118 控制消息；NAT rebind 存活；1000Hz 鼠标 ≤300 包/s；120Hz 微滚轮 `MouseWheelPixel` **100%** 交付（修前 0%） | 全项 ✅ |
| **音频与 W2/W3/W4 工具引擎**（`core` `rc-audio`/`rc-tools` + `macos` `rc-ui`） | IMA-ADPCM 4:1 + SCK 独立音频流；W2 64KiB 分块文件传输；W3 多 PTY（上限 8，256KiB 回放，Owner/Guest 严格隔离）；W4 非阻塞 TCP 端口转发 | 端到端全绿 ✅ |
| **ECC PKI / mTLS 与 Relay E2EE 延迟**（`core` `mtls_bench` / `mtls_loopback`） | 握手 P50 **0.57–0.61ms**；UDP mTLS P50 **1.33–1.44ms**；Relay E2EE P50 **1.04–1.06ms** / P99 **1.44ms**；datagram RTT 59–61µs | 全链 P-256 mTLS ✅ |
| **Retina HiDPI 1:1 直出 + `LLRC_MAX_PIXELS`**（`core v0.2.9` + `macos`，M1 Pro） | `3024×1964@60` HEVC `Pipe2` **54.7 → 113.9 fps**（`+108%`，P50 `36.09 → 17.07ms`）；`3456×2234@60` **91.3fps**；`1080p60` `LLRC=on` 零回退 | HiDPI 满帧 ✅ |
| **120Hz 3-deep 编码流水线**（`core` `rc-pipeline` + `macos` `rc-encode-vt`） | `>=120fps -> max_in_flight=3`：`2774×1802@120` HEVC `inproc` **119.5 fps** / `quic` **119.3 fps**（E2E P50 14.42ms，0 丢帧） | 突破 100fps 墙 ✅ |
| **重构 Stage-A：三大万行文件拆解**（`core v0.2.10` + `macos v0.2.9`） | `session_bridge.rs` (12.8kL→26 文件, ≤770L)、`host_bridge.rs` (16.9kL→27 文件, ≤954L) + `bridge_shared.rs`（交叉引用 0/0）、`commands.rs` (13.6kL→25 文件, ≤970L) | 评审 0 issues ✅ |
| **带宽/延迟/FPS/画质联合修复 A/B**（`core v0.2.12` + `macos v0.2.11`，M1 Pro 真机 QUIC+Pacer，3-run 中位） | `typing30_1080p60_hevc_14M`：**17.09→0.60 Mbps (−96.5%)**，E2E **86.18/119.29→9.32/10.68ms (−89%)**，丢帧 **44→0**；`motion_2040x1324_120_hevc_14M`：1% Low **70.1→79.0 (+13%)**，Enc P95 **20.56→12.34ms (−40%)**，E2E **−39%**；120fps HiDPI 默认（`2774×1802 30M`→`2040×1324 14M`）：**31.1→14.0M (−55%)**，`bench codec` Sync **106.1→185.2fps (+74.5%)**；`light15` Y-PSNR p10/p50 **52.7/55.3 dB**（+4.8 dB P10） | A/B 全面达标 & 评审 0 issues ✅ |
| **UDP P2P `34.8 Mbps`/`41 fps`/`52.3 ms` 修复与 16M 合成 QUIC 基准**（`core`+`macos` 本地 `[patch]`，`rc-cli --features bench-metrics` release，`2026×1316@120 HEVC 16M` 5s） | **119.6 fps**（`599/600`），实测 **15.3 Mbps**，Enc P50/P95 **5.36 / 11.69 ms**，Dec P50/P95 **1.17 / 1.29 ms**，E2E P50/P95 **7.33 / 13.56 ms**（`drops=0, h=0, c=0, decerr=0, lost=0`） | fps≥115 / ≤17M / E2E P50<12ms / 0 丢帧 ✅ |
| **大文件全面模块化拆分 + A/B 性能优化复核**（`core` + `macos` `[patch]`，release `--features bench-metrics`，3-run 中位） | **Before**：`codec` 5.20/5.69ms (`189.9fps`)；`inproc` 119.5fps E2E **6.72/13.42ms**；`quic` 119.5fps E2E **7.41/14.17ms**；`mTLS` 66/67µs。<br>**Final（全拆分 + 保留 Opt A，回退 Opt B）**：`codec` **5.16/5.35ms (`194.3fps`)**；`inproc` **119.6fps** E2E **6.61/12.95ms**；`quic` **119.5fps** E2E **7.41/13.54ms**（P95 −0.63ms，Opt A `7.34ms`）；`mTLS` **69/67µs**；零丢帧 (`drops=0, lost=0`) | 全红线零退化，P95/编解码稳中有进，双仓 `>1,200L` 生产文件 **0 个** ✅ |
| **评审 P0/P1/P2 修复后复核**（`core` + `macos` `[patch]`，`rc-cli --features bench-metrics` release 1080p@120 H.264 QUIC 3-run & `rc-net` `mtls_loopback`） | `quic`（3-run 中位）：**119.5 fps**（`599/600`），**13.5 Mbps**，Enc **6.14/12.35ms**、Dec **1.22/2.18ms**、E2E **8.11/14.38ms**（`drops=0, h=0, c=0, decerr=0, lost=0`）；`mtls_loopback`：handshake **0.68ms**，steady-state datagram/control RTT P50 **72µs / 63µs** | E2E P50≤12ms / ≥115fps / 0 丢帧 ✅ |

显著变差时先查 `Cargo.toml` 的 profile 与 `.cargo/config.toml` 是否被改。

| **闭环 `TokenBoom/rabbitcontrol-core` 剩余 5 项实质性 Issue 发版基线（`#16` `#22` `#27` `#45` `#52` + 含 `#49`，`rabbitcontrol-core v0.2.75`，`2026-12-09`）** | **1) 方案双路红队评审 + 7 批逐批独立只读对抗评审 + 全量 155 文件终审**：Batch 1（`#16`）、Batch 2（`#22`）、Batch 3（`#27`）、Batch 4A（`#45` #1–#2）、Batch 4B（`#45` #3–#9）、Batch 4C（`#45` #10 HTTPS）、Batch 5（`#52`）及全量终审全部 **`APPROVED (0 defects)`**；零新增 `unsafe`，`rc-sched` 与媒体低延迟热路径零改动，全仓生产 `.rs` 文件 `#[cfg(test)] <= 14` 行且内联 `#[test]` 为 `0`，`tests_*.rs` 为 `0`，生产引用 `rc_session::testkit` 为 `0`；<br>**2) `rabbitcontrol-core v0.2.75` 本地全量门禁**：`cargo fmt --all -- --check` + `python3 scripts/verify-spec-lock.py`（`TokenBoom/rabbitcontrol-spec v1.0.2`）+ `python3 scripts/build-release-manifest.py --repo-root . --verify-tag v0.2.75` + `RUSTFLAGS="-D warnings" cargo check -p rc-session --features dev-cert` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`（0 警告）+ `cargo nextest run --workspace --no-fail-fast` **`1,866 passed, 0 failed, 2 skipped`（33.765s，较 `v0.2.74`+`#49` 净增 18 项回归测试）** + `cargo test --doc --workspace`（18/18 crate 绿） | 逐批 + 全量终审 0 缺陷，锁竞争/死锁/风暴/阻塞/乱序全清零，`#16 #22 #27 #45 #52` 全闭环 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-core#54`（跨平台 CapsLock `0x3A` 协议语义对齐与可选锁定态同步，`rabbitcontrol-core v0.2.76`，`2026-12-09`）** | **1) 方案双路红队评审（2 轮拦修 13 项阻塞 + 5 项非阻塞）+ 逐批独立只读对抗评审（Batch A1/A2、Batch A3 3 轮）+ 全量终审（2 轮补齐 `Detached` 非 `Streaming` 拦截）**：全部 **`APPROVED (0 defects)`**；`InputEvent` / `HostFlags` / `SessionCommand` / `SessionUpdate` 零破坏，零新增 `unsafe`，媒体低延迟热路径零改动；<br>**2) `rabbitcontrol-core v0.2.76` 本地全量门禁**：`cargo fmt --all -- --check` + `python3 scripts/verify-spec-lock.py`（`v1.0.2`）+ `python3 scripts/build-release-manifest.py --repo-root . --verify-tag v0.2.76` + `RUSTFLAGS="-D warnings" cargo check -p rc-session --features dev-cert` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`（0 代码警告）+ `cargo nextest run --workspace --no-fail-fast` **`1,873 passed, 0 failed, 2 skipped`（33.041s，较 `v0.2.75` 净增 7 项回归测试）** + `cargo test --doc --workspace`（18/18 crate 绿） | 零锁竞争/死锁/风暴/阻塞/乱序/跨线程硬件写竞争，全下游零破坏性编译兼容 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-apple-media#6/#7/#8/#9/#10` 与四仓联合正式发版（`core v0.2.77` `788c1ef` / `apple-media v0.2.70` `a3c2993` / `android-media 0.2.77` `5a534b6` / `macos v0.2.65` `f520617`，`2026-12-10`）** | **1) `rabbitcontrol-apple-media` 5 项 Issue 逐项落地与并发/乱序/ABI Review**：`#6`（`7ff673f` 新增 push/PR CI + `rust-cache` + `concurrency` 并对称升级 `android-media` `fc7f3e1`）、`#8`（`1a33dee` `git rm -r build/` 清理 143 MiB 过期产物 + `.gitignore` + CI 产物防回流门禁）、`#7`（`b356752` 外拆 `proxy.rs`/`net_iface.rs` 8 个内联测试与 `decoder.rs` 17 行钩子 + CI §13.1/§13.2 门禁）、`#9`（`19d1512` `net_iface.rs` 接纳 ULA `fc00::/7`、跳过 `IN6_IFF_CLAT46` 并按稳定地址优先排序）、`#10`（`eae8ed7` 叶子锁 `DEBUG_LOG_DIR_EXPLICIT` 消除 TOCTOU，新增 `rc_debug_log_set_dir` C ABI 与 `rc_runtime_init` `logs_dir` 4 档向后兼容回落，保护老版 iOS `RC_CONFIG_DIR` 不发生路径分叉）；<br>**2) 四仓无补丁本地全量门禁与云端 CI/Release**：<br>- **`rabbitcontrol-core v0.2.77` (`788c1ef`)**：`fmt` + `verify-spec-lock.py` (`v1.0.2`) + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings` + `nextest` **`1,873 passed, 0 failed, 2 skipped`（33.58s）** + 18 crate `doc-tests`；`Core CI #48460678891`（7/7，3m3s）+ `Orchestrator #48461147277`（15s）+ `Finalize #48462276669` 全绿发布（`isDraft=false`，9 份资产齐全，`RabbitControlCore.xcframework.tar.gz` SHA-256 `58b25f41...cce130b`，已回填中文说明）；<br>- **`rabbitcontrol-apple-media v0.2.70` (`a3c2993`)**：无补丁锁 `core v0.2.77`，`fmt`/`bash -n`/`RUSTFLAGS="-D warnings" clippy --workspace --all-targets --locked -- -D warnings`/`nextest` **`105 passed, 0 failed`** + `1 doc-test`；云端 `Apple Media CI #48462456411`（2m43s）+ `Release xcframework #48461187798`（core dispatch 8m12s）& `#48462468335`（`v0.2.70` 缓存命中仅 **1m20s**）全绿发布并回填中文说明；<br>- **`rabbitcontrol-android-media 0.2.77` (`5a534b6`)**：无补丁锁 `core v0.2.77`，`fmt`/`bash -n`/`clippy --all-targets --locked -D warnings`/`nextest` **`60 passed, 0 failed`** + `doc-tests`；云端 `Release Android Native Runtime #48461187837`（4m46s）& `CI #48461949162`（2m46s，含 NDK `arm64-v8a` 16 KB 对齐）双绿；<br>- **`rabbitcontrol-macos v0.2.65` (`f520617`)**：无补丁锁 `core v0.2.77` + `apple-media v0.2.70`，同步 `tauri.conf.json` 与 `docs/MACOS_CLIENT_CAPABILITIES.md`；本地 `fmt`/JS `node --check`/`validate.js`/零 `.innerHTML`/`bash -n`/`RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings` + `nextest` **`711 passed, 0 failed, 35 skipped`** + **`4 doc-tests`**；云端 `macOS CI #48462909328` 与 `macOS Release #48462989688`（`arm64` 9m23s + `x86_64` 9m36s + `Publish` 8s）全绿发布 5 份双架构签名公证 DMG 并回填中文说明；已更新下游 `TokenBoom/rabbitcontrol-ios#29` 锁定 `v0.2.77` 与精确 SHA-256 | 四仓无补丁 CI/Release 100% 全绿，`apple-media#6–#10` 全闭环，`ios#29` 已对齐精确版本号与 SHA-256 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-macos#11`（`rc-host-agent` 快速用户切换并发双实例互斥交接、`9901` 自动重试恢复、事件驱动 `poll(2)` IPC 与 DAG 锁架构重构，`rabbitcontrol-macos` `main` `e3baebb`，`2026-12-10`）** | **1) 方案二轮对抗审查 + Items 1–4 逐项审查 + 全量 21 文件 3 轮只读红队终审**：全部 **`APPROVED — 100% CLEAN`**（零锁竞争、零死锁、零风暴、零阻塞、零乱序、媒体低延迟热路径零改动、`rc-ui` 零 `unsafe`、全部修改/新增生产文件 `<= 907` 行且 `#[cfg(test)] <= 14` 行）；<br>**2) `rabbitcontrol-macos` (`e3baebb`) 无补丁本地全量门禁与云端 CI**：`cargo fmt --all -- --check` + 全量 JS `node --check` / `validate.js` / `terminal.js` 零 `.innerHTML` + `bash -n scripts/package-macos.sh` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`（0 警告）+ `cargo nextest run --workspace --no-fail-fast` **`723 passed, 0 failed, 35 skipped`（13.13s，较 `v0.2.65` 净增 `+12` 项确定性并发/锁交接/自愈/停机回归测试）** + `cargo test --doc --workspace` **`4 passed, 0 failed`**；云端 `macOS CI #48472574552` 绿（13s）；同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md` | 逐项 + 3 轮终审 0 缺陷，本地 `723 passed + 4 doc-tests` 与云端 `macOS CI #48472574552` 全绿，`macos#11` 闭环 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-macos#12`（W2 文件传输：`ConflictPolicy` 冲突确认弹窗、`session_poller` 进度合并、`rAF` 增量队列、零强制布局、防抖刷新、勾选保留与 FIFO `mkdirTimers`，`rabbitcontrol-macos` `main` `f4583e5`，`2026-12-10`）** | **1) 方案二轮对抗审查（拦修 3 Blocker + 5 High + 5 Medium）+ Items 1–3 逐项六维评审（拦修 11 项）+ 全量 Diff 2 轮红队终审（拦修 `tool.forbidden` 跨端优先竞态）**：全部 **`APPROVED — 100% CLEAN`**（零锁竞争、零死锁、零风暴、零阻塞、零乱序、媒体热路径零改动、`rc-ui` 零 `unsafe`、零 `.innerHTML`、所有生产文件 `<= 1,177` 行）；<br>**2) `rabbitcontrol-macos` (`f4583e5`) 无补丁本地全量门禁与云端 CI**：`cargo fmt --all -- --check` + 全量 JS `node --check` / 零 `.innerHTML` + `bash -n` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`（0 警告）+ `cargo nextest run --workspace --no-fail-fast` **`727 passed, 0 failed, 35 skipped`（12.71s，较 `#11` 净增 `+4` 项 Rust/Node 回归测试含 `file_transfer_w2_ui.rs`）** + `cargo test --doc --workspace` **`4 passed, 0 failed`**；云端 `macOS CI #48479688386` 绿（17s）；同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md` | 逐项 + 全量终审 0 缺陷，本地 `727 passed + 4 doc-tests` 与云端 `macOS CI #48479688386` 全绿，`macos#12` 闭环 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-macos#13`（会话/窗口：清除真实会话 Mock 分辨率预设、拆分 `ScaleFactorChanged` 跨 DPI 同步、`session://fullscreen-changed` 每窗口去重与主线程零内联 `LayerLease` 析构，`rabbitcontrol-macos` `main` `3ab2465`，`2026-12-10`）** | **1) 方案二轮对抗审查（拦修 4 High + 2 Medium）+ Items 1–3 逐项六维评审（拦修 8 项）+ 全量 Diff 红队终审一次通过**：全部 **`APPROVED — 100% CLEAN`**（零锁竞争、零死锁、零风暴、零阻塞、零乱序、媒体热路径零改动、`rc-ui` 零 `unsafe`、零 `.innerHTML`、所有生产文件 `<= 1,196` 行）；<br>**2) `rabbitcontrol-macos` (`3ab2465`) 无补丁本地全量门禁与云端 CI**：`cargo fmt --all -- --check` + 全量 JS `node --check` / 零 `.innerHTML` + `bash -n` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`（0 警告）+ `cargo nextest run --workspace --no-fail-fast` **`732 passed, 0 failed, 35 skipped`（13.18s，较 `#12` 净增 `+5` 项 Rust/Node 回归测试含 `session_window_issue13_ui.rs`）** + `cargo test --doc --workspace` **`4 passed, 0 failed`**；云端 `macOS CI #48484352936` 绿；同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md` | 逐项 + 全量终审 0 缺陷，本地 `732 passed + 4 doc-tests` 与云端 `macOS CI #48484352936` 全绿，`macos#13` 闭环 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-macos#14`（被控端自定义验证码 `8..=64` 前后端强校验、4 处写路径拦截、3 处历史加载 fail-closed 与前端弹窗安全交互，`rabbitcontrol-macos` `main` `847400d`，`2026-12-10`）** | **1) 方案二轮对抗审查 + Items 1–2 逐项六维评审（Item 2 拦修过期快照 `pendingApproval=null` 误关抢占审批弹窗与不可字符串化异常卡死弹窗 2 项）+ 全量 Diff 终审一次通过**：全部 **`APPROVED — 100% CLEAN`**（零锁竞争、零死锁、零风暴、零阻塞、零乱序、媒体热路径零改动、`rc-ui` 零 `unsafe` + `#![deny(missing_docs)]`、零 `.innerHTML`、所有生产文件 `<= 1,062` 行）；<br>**2) `rabbitcontrol-macos` (`847400d`) 无补丁本地全量门禁与云端 CI**：`cargo fmt --all -- --check` + 全量 JS `node --check` / 零 `.innerHTML` + `bash -n` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`（0 警告）+ `cargo nextest run --workspace --no-fail-fast` **`740 passed, 0 failed, 35 skipped`（13.71s，较 `#13` 净增 `+8` 项 Rust/Node 回归测试含 `host_password_tests.rs` 与 `host_password_issue14_ui.rs`）** + `cargo test --doc --workspace` **`4 passed, 0 failed`**；云端 `macOS CI #48488456366` 绿；同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md` | 逐项 + 全量终审 0 缺陷，本地 `740 passed + 4 doc-tests` 与云端 `macOS CI #48488456366` 全绿，`macos#14` 闭环 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-macos#15`（全量 21 项审计总账：3 项已修复核实 + 17 项全面落地加固 + C1 拆至 `core#56`，`rabbitcontrol-macos` `main` `2412421`，`2026-12-10`）** | **1) 方案两轮红队评审 + Items 1–4 逐项六维评审 + 全量 52 文件 Diff 终审一次通过**：Item 1（A1–A6，拦修 `macos_host_mute` 订阅后默认设备 TOCTOU）、Item 2（A8–A10，拦修 `step==0` 空转与奇偶 MBP Retina 分辨率 `.to_even()` 对齐）、Item 3（B1–B5，拦修取消在途并发竞态与镜像 HTTP 200 HTML 回退）、Item 4（C2/C4/C5，拦修缺失 Root CA 指纹 fail-open、`tlsLeafFingerprintSha256` 混用、慢探测放弃卡死按钮与后台 `gate://status` 覆盖端口 3 项）及 Gate ③ 全量 Diff 终审全部 **`APPROVED — 100% CLEAN`**（零锁竞争/死锁/风暴/阻塞/乱序，媒体低延迟热路径零改动，`rc-ui` 零 `unsafe` + `#![deny(missing_docs)]`，零 `.innerHTML`，所有生产文件 `<= 1,198` 行，32 处原始 `acquire_file_lock` 全部清零）；<br>**2) `rabbitcontrol-macos` (`2412421`) 无补丁本地全量门禁与云端 CI**：`cargo fmt --all -- --check` + 全量 JS `node --check` / 零 `.innerHTML` / 零内联 `<script>` + `bash -n scripts/*.sh` + 全仓生产文件 `<= 1,200` 行与零内联 `#[test]` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`（0 警告）+ `cargo nextest run --workspace --no-fail-fast` **`762 passed, 0 failed, 35 skipped`（13.86s，较 `#14` 净增 `+22` 项确定性 Rust/Node 回归测试）** + `cargo test --doc --workspace` **`4 passed, 0 failed`**；云端 `macOS CI #48499974679` 绿；同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md` 并创建 `TokenBoom/rabbitcontrol-core#56` 跟踪 C1 跨平台加密存储 | 逐项 + 全量终审 0 缺陷，本地 `762 passed + 4 doc-tests` 与云端 `macOS CI #48499974679` 全绿，`macos#15` 闭环 ✅ |
| **`rabbitcontrol-macos v0.2.66` 正式发版（`6d055f0`，锁定 `core v0.2.77` + `apple-media v0.2.70`，集成闭环 `macos#11`–`#15`，`2026-12-10`）** | **1) 跨提交累计发版评审**：Fresh 独立评审员审计 `v0.2.65..HEAD` 全部 5 笔提交（99 文件、`+12,419 / -2,199`）跨提交交互、DAG 锁序、依赖/打包与六维并发安全，一次通过 **`RELEASE REVIEW APPROVED — READY FOR v0.2.66`**；<br>**2) 无补丁本地全量门禁与云端 CI/Release**：`Cargo.toml` / `tauri.conf.json` / `Cargo.lock` / `MACOS_CLIENT_CAPABILITIES.md` 同步升至 `0.2.66`，本地 `fmt` + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings`（0 警告）+ `nextest` **`762 passed, 0 failed, 35 skipped`（13.47s）** + **`4 doc-tests`** 全绿；云端 `macOS CI #48501491230` 绿；打标 `v0.2.66` 触发 `macOS Release #48501606821`（`Build DMG (x86_64)` 9m5s + `Build DMG (arm64)` 10m16s + `Publish GitHub Release` 10s）全绿发布 5 份双架构签名公证资产（`isDraft=false`，`publishedAt: 2026-12-10T08:17:38Z`，已回填中文 Release Notes） | 累计终审 0 缺陷，无补丁本地门禁 + 云端 CI & 双架构公证 Release 全绿发布 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-android-media#8`（`init_runtime` 接入 `core v0.2.74` `debug_log::set_debug_log_dir_override`、冷启动失败零污染与 ABI v2 增量调试日志 JNI，`rabbitcontrol-android-media` `main` `b7323e1`，`2026-12-10`）** | **1) 方案三轮红队评审（拦修 6 Blocker + 跨模块单测锁序）+ Items 1–2 逐项六维评审（Item 1 拦修 `INIT_LOCK` 并发冷启动与重入入参校验一致性）+ Gate ③ Fresh 全量 Diff 终审**：全部 **`APPROVED — 100% CLEAN`**（零锁竞争/死锁/风暴/阻塞/乱序，媒体低延迟热路径零改动，零新增 `unsafe`，全量新增 4 处 JNI 均经 `ffi_guard` 双层 `catch_unwind`，`CORE_ABI_VERSION = 2` 不变，零内联 `#[test]`，单文件 `<= 1,065` 行）；<br>**2) `rabbitcontrol-android-media` (`b7323e1`) 无补丁本地全量门禁与云端 CI**：`cargo fmt --all -- --check` + `bash -n scripts/build-core-manifest.sh` + `RUSTFLAGS="-D warnings" cargo clippy --all-targets --locked -- -D warnings`（0 警告）+ `cargo nextest run --locked --no-fail-fast` **`65 passed, 0 failed`（1.62s，净增 `+5` 项独立回归单测）** + 单进程 `cargo test --locked` **`65 passed, 0 failed`** + `cargo test --doc --locked`；云端 `CI #48508949378`（含 NDK `arm64-v8a` release `.so` 构建与 16 KB ELF 页对齐校验）全绿 | 逐项 + 全量终审 0 缺陷，本地 `65 passed` 与云端 `CI #48508949378` 全绿，`android-media#8` 闭环 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-android-media#7`（Android ULA/IPv6 网卡快照透传、LAN 外部节点双栈/zone 归一化、被控端 `[::]:9901` 双栈监听与 `displayAddr` 格式化，`rabbitcontrol-android-media` `main` `b427510`，`2026-12-10`）** | **1) 方案两轮红队评审（拦修 4 Blocker）+ Items 1–3 逐项六维评审（Item 2 拦修 `%zone` 含 `:`/`/` 与 Path B `+` 号端口、Item 3 拦修 `TempDirGuard` 与 `default_host_listen_addr` 回归断言）+ Gate ③ Fresh 全量 Diff 终审**：全部 **`APPROVED — 100% CLEAN`**（零锁竞争/死锁/风暴/阻塞/乱序，媒体热路径零改动，零新增 `unsafe`，`CORE_ABI_VERSION = 2` 不变，零新增内联 `#[test]`，单文件 `<= 1,054` 行）；<br>**2) `rabbitcontrol-android-media` (`b427510`) 无补丁本地全量门禁与云端 CI**：`cargo fmt --all -- --check` + `bash -n scripts/build-core-manifest.sh` + `RUSTFLAGS="-D warnings" cargo clippy --all-targets --locked -- -D warnings`（0 警告）+ `cargo nextest run --locked --no-fail-fast` **`68 passed, 0 failed`（1.64s，净增 `+3` 项独立 IPv6/ULA 回归单测 `src/runtime/ipv6_tests.rs`）** + 单进程 `cargo test --locked` **`68 passed, 0 failed`** + `cargo test --doc --locked`；云端 `CI #48513387203`（含 NDK `arm64-v8a` release `.so` 构建与 16 KB ELF 页对齐校验）全绿 | 逐项 + 全量终审 0 缺陷，本地 `68 passed` 与云端 `CI #48513387203` 全绿，`android-media#7` 闭环 ✅ |
| **闭环 `TokenBoom/rabbitcontrol-android-media#2`（Android NDK `AMediaCodec` 高分 HEVC 硬解输入出队预算加固、负值错误即时重建、零输入槽泄漏 + `max-input-size` 自愈、`CodecOutputDrainer` Condvar 丢唤醒死锁修复与同钟诊断观测，`rabbitcontrol-android-media` `main` `784601e`，`2026-12-10`）** | **1) 方案两轮红队评审（拦修 5 Blocker：移除 0-byte `queueInputBuffer` 风险、补齐 `flush_codec_internal` 防空指针解引用、`THROTTLE_UNSET = u64::MAX` 消哨兵碰撞、拆 `decoder_ops.rs` 控行数与无全局锁单测）+ Items 1–3 逐项六维评审（Item 2 拦修 Android `private_interfaces` / `unused_imports` 与 `CodecOutputDrainer::stop_and_join` Condvar 丢唤醒死锁、Item 3 补齐 15 字段 ABI v2 JSON 契约校验）+ Gate ③ Fresh 全量 Diff 终审**：全部 **`APPROVED — 100% CLEAN`**（零锁竞争/死锁/风暴/泄漏，P 帧 `12ms < 16.67ms` 不撑爆 60fps 异步队列，关闭调试日志热路径零分配，`CORE_ABI_VERSION = 2` 不变，单文件 `<= 999` 行）；<br>**2) `rabbitcontrol-android-media` (`784601e`) 无补丁本地全量门禁与云端真实 NDK CI**：`cargo fmt --all -- --check` + `bash -n scripts/build-core-manifest.sh` + `RUSTFLAGS="-D warnings" cargo clippy --all-targets --locked -- -D warnings`（0 警告）+ `cargo nextest run --locked --no-fail-fast` **`75 passed, 0 failed`（1.65s，净增 `+7` 项跨平台确定性回归单测）** + 单进程 `cargo test --locked` **`75 passed, 0 failed`** + `cargo test --doc --locked`；云端 `CI #48517684449`（含 Android NDK `28.2.13676358` `arm64-v8a` release `.so` 一次编译通过 + 16 KB ELF 页对齐校验）全绿 | 逐项 + 全量终审 0 缺陷，本地 `75 passed` 与云端真实 NDK `CI #48517684449` 全绿，`android-media#2` 闭环 ✅ |
| **四仓无补丁联合正式发版（`core v0.2.78` `b62169c` / `apple-media v0.2.71` `a8b89e9` / `android-media 0.2.78` `18a4570` / `macos v0.2.67` `e01140a`，`2026-12-11`）** | **1) `rabbitcontrol-core v0.2.78` (`b62169c`)**：本地 `fmt` + `verify-spec-lock.py` (`v1.0.2`) + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings`（0 代码警告）+ `nextest`（0 failed）+ 18 crate `doc-tests` 全绿；云端 `Core CI #48692358083`（7/7，3m21s）+ `Core Release Orchestrator #48692852108`（13s）+ `Finalize Core Release #48693357439/#48693810608` 全绿正式发布（`isDraft=false`，9 份资产齐全，含打包 `android-media #8/#7/#2/#9` 的 `librabbitcontrol_android-arm64-v8a.so` 9,268,544 B `sha256:1e0a1141...9da5b0e` 与 `RabbitControlCore.xcframework.tar.gz` `sha256:c9856af5...cc8a08e`，已回填中文 Release Notes）；<br>**2) `rabbitcontrol-apple-media v0.2.71` (`a8b89e9`)**：无补丁锁 `core v0.2.78`，本地 `fmt` + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets --locked -- -D warnings` + `nextest --locked` + `1 doc-test` 全绿；云端 `Release xcframework #48692886882`（core dispatch 6m34s + 17s）、`Apple Media CI #48693161254`（3m44s）与 `Release xcframework #48693729862`（`v0.2.71` 1m54s + 22s）全绿发布并回填中文说明；<br>**3) `rabbitcontrol-android-media 0.2.78` (`18a4570`)**：无补丁锁 `core v0.2.78`（仅保留 16 KB ELF 页对齐 `.cargo/config.toml`），本地 `fmt` + `bash -n` + `clippy --all-targets --locked -D warnings` + `nextest --locked` + `doc-tests --locked` 全绿；云端 `Release Android Native Runtime #48692888106`（core dispatch 3m18s + 10s，NDK `arm64-v8a` + 16 KB ELF 对齐 + 零私钥扫描 + ECDSA P-256 签名清单）& `CI #48693166508`（2m51s）双绿；已向 `TokenBoom/rabbitcontrol-android#55` & `#56` 同步评论 `v0.2.78` Release 链接与精确 SHA-256；<br>**4) `rabbitcontrol-macos v0.2.67` (`e01140a`)**：无补丁锁 `core v0.2.78` + `apple-media v0.2.71`，同步 `tauri.conf.json` 与 `docs/MACOS_CLIENT_CAPABILITIES.md`；本地 `fmt`/JS `node --check`/`validate.js`/零 `.innerHTML`/`bash -n`/`RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings` + `nextest`（0 failed）+ **`4 doc-tests`** 全绿；云端 `macOS CI #48694171106`（16s）与 `macOS Release #48694252472`（`arm64` 4m37s + `x86_64` 5m13s + `Publish` 8s）全绿发布 5 份双架构签名公证 DMG（`isDraft=false`，已回填中文 Release Notes） | 四仓无补丁本地门禁与云端 CI/Release 100% 全绿，`android-media #8/#7/#2/#9` 正式落入 `core v0.2.78` 签名产物并同步通知 `android#55/#56` ✅ |
| **Windows 三厂原厂 SDK 解码器与渲染器优化实机基准（`rabbitcontrol-win` `feat/win-native-decoders` @ `14716bd` / 终审 `49c7b44`，0 行改 core，`2026-12-13`）** | 测试机 `tUXSwrcZU7v2eL5q`（Intel UHD 770 主屏共享设备 + RTX 3080 Ti Laptop 副卡，CI 产物经 `termark` 部署，`rc-cli decode-selftest --backend all --encoder nvenc` 闭合 GOP 零 B 帧）：<br>**1) 2560×1440 公平 GPU 就绪耗时（600f → resize 720p 300f，`--no-readback` `D3D11_QUERY_EVENT`）**：HEVC — NVDEC `900/900/0` `decode 3.32/4.49ms` **`gpu_ready 3.57/4.80ms`**（p99 优于 MF）、oneVPL `900/900/0` `decode 3.21/4.81ms` **`gpu_ready 4.57/6.67ms`**（零 CPU 软解负载）、MF 软解 `decode 0.25/0.60ms` `gpu_ready 3.39/5.52ms`；H.264 — NVDEC `gpu_ready 4.35/5.90ms`、oneVPL `4.82/6.67ms`、MF 软解 `3.07/4.54ms`；AMF 非 AMD 机优雅跳过（`EXIT=0`）。<br>**2) 1920×1080 画质 + 渲染器双 SRV 校验（150f → resize 720p 75f，HEVC）**：NVDEC / oneVPL / MF 三后端 PSNR 逐位一致（Y 最小/平均 `50.31/59.20 dB`，UV `53.38/58.59 dB`），首帧与 resize 后首帧真实创建渲染器双 SRV（含 NVDEC `SetPrivateDataInterface` → `R8_UNORM + R8G8_UNORM`）全部 `0` 错。 | 逐项 + 全分支 89 文件终审 `PASS`（0 P0/P1），Windows CI 全绿，默认 `Auto` 维持 MF 零退化 ✅ |
| **Windows 控制窗口高 DPI 自适应缩放、指针落点对齐与标题栏拖动修复（`rabbitcontrol-win v0.2.19` `main` `eb11c35`，锁 `core v0.2.76`，0 行改 core，`2026-12-13`）** | **1) 纯几何与状态机验证**：144 组窗口/缩放（100%–200% 及非等比）/码流组合与 1,296 个指针点往返误差 `< 0.03` 视频像素（门槛 `≤ 1` 像素），10 维 R10 决策表 1,024 组合及 24 组重绑回执组合全过；<br>**2) 分阶段 + 全量跨阶段对抗评审**：S1（2 轮）、S2（2 轮）、S3（2 轮）、S4（3 轮）及最终全量跨阶段评审（2 轮，闭环 B1 并发嵌合快照竞态、B2 `ResizeBuffers`/`SetSwapChain` TOCTOU、B3 R05 `renderer_id` 单调提交、B4 静止补丁重画矩阵/RTV/状态隔离、B5 `HolderStatus` 三态防旧实例重填缓存、B6 渲染线程 HWND 失败自动恢复原窗）全部 **`APPROVED`**，新增生产文件均 `≤ 697` 行；<br>**3) Windows CI & Release（`windows-latest`，`#49128906359`）**：`fmt` + `clippy --workspace --all-targets -- -D warnings`（0 警告）+ `cargo test --workspace -- --test-threads=1` **`715 passed, 0 failed, 38 ignored`**（含 `title_drag` / `panel` / `panel_resize` G10 故障注入 / `session_geometry` / `session_pointer` / `immersive` 全套单测）+ `Build Setup & ZIP (x86_64)` + 零开发私钥校验 + `Publish GitHub Release` 4/4 全绿发布 5 份资产；<br>**4) 未测项声明**：真机多 DPI 屏幕目视裁切、真机远端 Mac 指针拖动落点、标题栏真实鼠标手感及独立全屏真机反复切换（G01–G11 真机项）未在本轮由代理操作交互桌面，待发布包真机验收。 | 逐项 + 终审 0 缺陷，CI/Release 4/4 全绿，`715 passed`；真机目视/交互项单列待验 ✅ |
| **macOS 主控端跨平台远程检查与静默升级 Windows 被控端双仓发版（`rabbitcontrol-macos v0.2.69` `5e047d6` + `rabbitcontrol-win v0.2.20` `0ba19d8`，0 行改 core / server，`2026-12-14`）** | **1) 方案评审 + 5 项逐项六维评审（锁竞争/死锁/风暴/阻塞/乱序/安全）+ 双仓全量终审**：全部 **`APPROVED`**，媒体低延迟热路径零改动，零新增外部依赖，Windows 零自签证书；<br>**2) `rabbitcontrol-macos v0.2.69`（`5e047d6`，锁 `core v0.2.79` + `apple-media v0.2.72`）**：本机 `cargo fmt --check` + 全量 JS `node --check`/`validate.js`/零 `.innerHTML` + `bash -n scripts/package-macos.sh` + `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings`（0 警告）+ `cargo nextest run --workspace --no-fail-fast` **`766 passed, 0 failed, 35 skipped`**（净增 `windows_remote_update_ui.rs` 及跨平台资产选择器单测）+ `cargo test --doc --workspace` **`4 passed, 0 failed`** + `cargo check --locked`；云端 `macOS CI #49194072289` 绿、`macOS Release #49194157879`（`arm64` 10m15s + `x86_64` 8m42s + `Publish` 12s）3/3 全绿发布 5 份双架构资产并回填中文说明；同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md`；<br>**3) `rabbitcontrol-win v0.2.20`（`0ba19d8`，锁 `core v0.2.76`）**：预检 `workflow_dispatch #49194077365`（3/3 绿）及正式 `Windows CI & Release #49195233306`（4/4 全绿，`fmt + clippy -D warnings` 59s、`cargo test --workspace -- --test-threads=1` **`722 passed, 0 failed, 38 ignored`** 1m37s、`Build Setup & ZIP (x86_64)` + 零开发私钥校验 4m55s、`Publish GitHub Release` 13s）发布 5 份资产并回填中文说明；<br>**4) 未测项声明**：macOS→Windows 真机端到端静默覆盖安装、Session 0 服务自动重启与 ~96s 窗口自动回连待安装双端正式包后实机验收。 | 逐项 + 双仓终审 0 缺陷，双仓 CI/Release 100% 全绿（macOS `766+4` / Win `722`），0 行改 core/server ✅ |
| **闭环 `TokenBoom/rabbitcontrol-win#41`（`rabbitcontrol-win v0.2.21` `f59a35b` 升级 12 项 Core 直接依赖至 `v0.2.79#8e45fe8`，`2026-12-14`）** | **1) 依赖与底层核对**：`Cargo.toml` 12 项 Core 直接依赖与 `Cargo.lock` 17 项 Core 包唯一锁定 `v0.2.79#8e45fe871e6f8f6eb54a642acfa5975e51f7e53a`（无本地路径/补丁、无无关第三方包变动）；确认 Windows 无自定义 `Transport` 包装（原生复用 `rc-client-core` 原子联合队列读数），`rc-capture-win`（DXGI/WGC）与 `rc-platform-win::host_clock_us()` 同源 QPC 时钟且 22/45 ms 预算不变；<br>**2) Windows CI & Release**：预检 `workflow_dispatch #49196819106`（3/3 绿，6m21s）及正式发布 `#49197597978`（4/4 全绿，5m17s：`fmt + clippy -D warnings` 1m25s、`cargo test --workspace -- --test-threads=1` **`722 passed, 0 failed, 38 ignored`** 1m20s、`Build Setup & ZIP (x86_64)` + 零开发私钥校验 5m10s、`Publish GitHub Release` 10s）发布 5 份资产并回填中文说明，关闭 `win#41`；<br>**3) 未测项声明**：双机 Windows 真机弱网关键帧积压末帧与快速重连目视验证留待实机复验（`win#41` 保留该项未勾选说明）。 | 双端桌面客户端均已锁定 `Core v0.2.79`，`win#41` 闭环，CI/Release 4/4 全绿（`722 passed`） ✅ |
| **Windows 被控端触控板像素滚轮回弹修复（`rabbitcontrol-win` `main` `8496f26` + `86f31ae`，0 行改 core/macos/server，`2026-12-14`）** | **1) 方案对抗 Review 与逐项六维 Review（锁竞争/死锁/风暴/阻塞/乱序/对称性）**：先拦修方案草案 4 项逻辑隐患（活跃单轴态孤立 `(±1,0)` 亚像素抖动直通与 2D 斜滚断链、满队列 64 驱逐清空候选引发切轴死锁、`Idle` 微小等值误锁粘滞斜向与按键连发/抬起误重置、斜向 `[1.5×,2.0×)` 退出死区），再分 Item 1（`wheel_axis.rs` 零 `unsafe`/零分配 O(1) 状态机 + `wheel_axis_tests.rs` T1–T6 8× 对称测试）、Item 2（`InputQueue::enqueue_batch` 锁外按需取钟 + `HeldKeyTracker` 8 槽防连发 + `SyncLockState` 不重置 + 满队列不死锁 + `handle_event` `(0,0)` 早退）、Item 3（`WinWindowInputRouter::WindowTargetTracker` 同矩形切窗与关窗隔离）逐项审查并终审通过；<br>**2) 本机纯算法门禁与云端 `Windows CI & Release #49200205377`（`windows-latest`）**：本机 `rustc --test -D warnings` 与 `clippy-driver -D warnings -D clippy::all` 6/6 全过；云端 `Windows Client (fmt + clippy)`（`fmt --all --check` + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings`，1m32s）与 `Windows Client (test)`（`cargo test --workspace -- --test-threads=1`，**`732 passed, 0 failed, 38 ignored`**，较 `v0.2.21` 净增 `+10` 项确定性单测，1m48s）双绿；<br>**3) 未测项声明**：成品 Windows 真机 XAML 控制中心画质列表、系统设置、浏览器及 Excel/2D 画布新旧 A/B 手感与回弹复验留待打包后实机验收。 | 逐项 + 终审 0 缺陷，Windows CI 2/2 全绿（`732 passed`，+10 单测），0 行改 core/macos/媒体热路径 ✅ |
| `rabbitcontrol-win`，2026-12-14，Intel UHD oneVPL 硬编与 MF 软解，2560×1440、120 fps、CBR 14 Mbps。中文文档仅光标闪动，采集时间戳每 500 ms 一帧，32 帧中有 10 次恢复 IDR | `f59a35b` 与本轮分别测得文字区 Y-PSNR。HEVC 首帧 18.97 → 39.47 dB，恢复帧最低 19.19 → 39.47 dB，最大帧 72,967 → 109,824 B。H.264 首帧 20.77 → 40.95 dB，恢复帧最低 21.17 → 39.65 dB，最大帧 18,858 → 155,434 B | 本次回归要求恢复帧最低 ≥35 dB、单帧 ≤224,000 B、32/32 帧解码且无额外 IDR。旧版两项画质测试均失败，修复后均通过 |
| `rabbitcontrol-win`，同机同分辨率，14 → 2 → 4 Mbps，每档 20 帧，每 250 ms 请求一次 IDR。恢复 14 Mbps 后以 8,333 µs 步长滚动文档 240 帧 | 本轮 HEVC 各阶段平均 1,113,377 / 1,148,300 / 13,776,172 bps，单帧峰值 35,017 / 53,053 / 111,021 B。H.264 平均 512,928 / 442,800 / 13,161,556 bps，峰值 47,459 / 13,843 / 17,004 B | 两档低码率各 5 秒逻辑时间平均不超目标，滚动 2 秒总量 ≤3,724,000 B，无额外 IDR，均通过。时间戳模拟供给，未测端到端延迟 |
| `rabbitcontrol-win`，同上 HEVC 热调码率后，用四张全屏随机亮度图循环替代滚动文档，xorshift32 种子 42，240 帧 | 旧版与修复版均为 147,833,404 bps，峰值均为 154,469 B | 超出 14 Mbps 目标和上述 2 秒预算。极端噪声压力场景仍未达标，单独记录 |
| `rabbitcontrol-win`，2026-12-14，锁定 Core v0.2.79，macOS 交叉检查 Windows x64 | 两个 Windows 目标 MSVC、GNU LLVM 均通过工作区全目标严格 Clippy，格式检查通过。仅 `rc-encode-vpl` 运行单测，macOS 与 Windows 各 15/15，文档测试 0 项，Windows 硬件回归 3/3 | 本轮目标通过。未替换正在运行的应用，未跑全仓 Windows 单测或双机远控验收 |
| **Windows `v0.2.22` 正式发布：oneVPL 静屏清晰度加固 + `Nv12Ring` 采集占位保护（`rabbitcontrol-win` `4da734a` / `8930687`，锁 `Core v0.2.80`，`2026-12-14`）** | **1) 逐项（Items 1–3）+ 全量跨项终审**：Item 1（`rc-capture-win` `Nv12Ring`）、Item 2（`desktop_brc` + `engine` 外置测试）、Item 3（`win_backend` 拆分 `params.rs` + `recovery.rs` 加固 + `desktop_idr`）与全量跨项终审全部 **`FINAL PASS (0 blockers)`**，零新增锁/零死锁/零风暴/零阻塞/零内联 `#[test]`；<br>**2) Intel UHD 真机实测（`tUXSwrcZU7v2eL5q`，macOS `x86_64-pc-windows-gnu` release 交叉构建上传运行，零 Windows 编译）**：<br>- 方案对比证实：Intel UHD HEVC VDENC 忽略 `MaxQPI`/`MaxFrameSize`（恢复帧仍掉至 `19.18 dB`），H.264 `MaxQPI=30` 在 2 Mbps 噪声下暴涨至 `1.76 MB/帧`（`56.3 Mbps`）；原 `StartNewSequence=ON` 实测 Reset 耗时 `0.50/0.85/1.50/1.50 ms`（min/P50/P95/max）、`alloc_churn=+0/-0`；<br>- VBV 扫档确立最优甜点：HEVC `224 KB`（`39.47 dB` / `109,824 B`）、H.264 `160 KB`（`42.33 dB` / `134,121 B`，较 `224 KB` 提升 `+2.68 dB` 且小 `21 KB`）；<br>- 最终 `GuardedEncoder<VplEncoder>` 回归 `desktop_idr` **3/3 通过**（`0` 卫兵拦截）：HEVC `39.47 dB / 110 KB`、H.264 `42.33 dB / 134 KB`；2/4 Mbps **250ms 与 1000ms 双节拍**全过弱网门控（HEVC `1.11M/280k` 峰值 `35.0–53.1 KB`，H.264 `477k/111k` 峰值 `13.8–30.0 KB`）；14 Mbps 240 帧文档滚动 HEVC `13.78 Mbps` / H.264 `13.42 Mbps`；<br>- `rc-capture-win` 真机单测 **29/29 通过**（含 5 项新 `nv12_ring` 并发/ABA/耗尽单测）；<br>**3) 云端 CI & Release**：预检 `#49227148033` 3/3 绿；打标 `v0.2.22` 正式 `Windows CI & Release #49227911367` **4/4 全绿**（`fmt + clippy -D warnings` 1m10s、全量单测 **`750 passed, 0 failed, 41 ignored`** 1m45s、`Build Setup & ZIP` + 零私钥校验 4m48s、`Publish GitHub Release` 16s，5 份资产已公开并回填中文说明） | 逐项 + 跨项终审 0 缺陷，真机实测与 CI/Release 4/4 全绿（`750 passed`），`v0.2.22` 正式发布 ✅ |
| **Windows 被控端 120fps HEVC 能力修复与全解码硬件探测收口（`rabbitcontrol-core v0.2.80` `48836a8`/`2419fe6` + `rabbitcontrol-win` `main` `00efb58`/`ff9ceba`，`2026-12-14`）** | **1) 逐项（Items 1–5）与跨仓终审**：5 项逐项独立六维评审（锁竞争/死锁/风暴/阻塞/乱序/架构红线）及全量跨仓终审全部 **`PASS (0 defects)`**，零新增内联 `#[test]`，新建与修改生产文件均满足单文件行数红线；<br>**2) `rabbitcontrol-core v0.2.80`（`2419fe6`）本地门禁与云端 CI/Release**：本机 `cargo fmt --check` + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings` + `cargo nextest run --workspace --no-fail-fast` **`2,010 passed, 0 failed, 2 skipped`**（较 `v0.2.79` 净增 `+5` 项）+ `cargo test --doc --workspace` 18/18 绿；云端 `Core CI #49208969791`（7/7 全绿）、`Core Release Orchestrator #49209386582`、`apple-media #49209417265`、`android-media #49209418303`、`Finalize Core Release #49209832816` 全绿，`v0.2.80` 正式发布（`isDraft=false`，9 份资产齐全，已回填中文说明并提 `android-media#11`）；<br>**3) `rabbitcontrol-win` `main`（`ff9ceba`，无补丁锁 `Core v0.2.80`）云端 CI**：`Windows CI & Release #49210093013` 3/3 全绿（`Windows Client (fmt + clippy)`、`Windows Client (test)` **`737 passed, 0 failed, 38 ignored`**、`Build Setup & ZIP (x86_64)`）；<br>**4) Windows 测试机真机硬件实测（`tUXSwrcZU7v2eL5q`，Intel UHD Graphics `0x8086:0x4688` + RTX 3080 Ti Laptop，CI `#49210093013` 预编译 `D:\rc-test\rc-cli.exe`，`RC_ENCODER=vpl D:\rc-test\rc-cli.exe probe`）**：<br>- 解码（修前全被误标为 `软件 1920×1080 62M`）：`Av1 硬件 5120×2880 400M px/s`（`DXGI 60/60`，`CPU 0.00 ms/帧`，`墙钟(含GPU) 1.79 ms/帧`）、`Hevc 硬件 5120×2880 750M px/s`（`DXGI 60/60`，`CPU 0.00 ms/帧`，`墙钟(含GPU) 1.39 ms/帧`）、`H264 硬件 4096×2304 280M px/s`（`DXGI 60/60`，`CPU 0.00 ms/帧`，`墙钟(含GPU) 1.76 ms/帧`）；<br>- 编码：`Hevc 硬件 3840×2160`、`H264 硬件 3840×2160 280M px/s`；<br>- `rc_decode_vpl=debug` 验证 OpenSSH 非交互会话下 `luid_valid=1 dev_luid=0x11d16 != target_luid=0x1ac7f → tier=Reject` 精确拒配（不误用跨卡）。未替换运行中 `rc-host-agent v0.2.21` 进程，未中断用户会话 | 逐项 + 跨仓终审 0 缺陷，Core Release 9 资产与 Win CI `737 passed` 全绿，实机三系硬解从 0/3 恢复 3/3 ✅ |
| **第一阶段硬件编解码选择、能力/性能解耦与诚实加速归属（`codec_choice_v1`，`core v0.2.81` + `apple-media v0.2.73` + `android-media 0.2.80` + `macos v0.2.70` + `win 7e0de72` + `server` 文档，`2026-12-14`）** | **1) 逐项多轮独立只读对抗评审 + 跨 6 仓终审**：Core（Batch 1–3 各 2–3 轮）、Apple Media（1 轮 + P2 清零）、Android Media（2 轮闭环 9 项含 `#[cfg(target_os = "android")]` 逐行审计）、macOS（2 轮闭环 13 项含晚挂载 `session_snapshot` 重放保护与 `rc-host-agent` 空闲门控）、Windows（2 轮闭环 16 项 + Core `incomplete_probe` 熔断防子进程风暴）及最终跨 6 仓终审全部 **`VERDICT: APPROVED`（0 P0 / 0 P1）**，零锁竞争/死锁/风暴/阻塞/乱序，媒体低延迟热路径零改动；<br>**2) 脱 `[patch]` 本地门禁与云端 CI / Release 全绿**：`rabbitcontrol-core v0.2.81`（`c1fa62e`，`Core CI #49266775785` 7/7 绿、`Finalize Core Release #49270882063` 9 份资产发布）、`rabbitcontrol-apple-media v0.2.73`（`22b9fe3`，`Apple Media CI #49268005613` + `Release xcframework #49269467892`/`#49269520692` 绿）、`rabbitcontrol-android-media 0.2.80`（`704a4fd`，`CI #49268071256` + `Release Android Native Runtime #49269523753` 绿）、`rabbitcontrol-macos v0.2.70`（`48720f4`，锁定 `core v0.2.81` + `apple-media v0.2.73`，本机无 `[patch]` `fmt`/JS/零 `.innerHTML`/`clippy -D warnings`/`nextest` **`769 passed, 0 failed, 35 skipped`** + `4 doc-tests` 全绿，`macOS CI #49277008316` 与双架构 `macOS Release #49277259341` 3/3 全绿发布 5 份资产并回填中文说明）、`rabbitcontrol-win` `7e0de72`（锁定 `core v0.2.81`，`Windows CI & Release #49268735802` `fmt+clippy` + `test` 绿）；已提移动端 Issue `rabbitcontrol-android#66`、`rabbitcontrol-ios#31`；<br>**3) 未测项声明**：双机 Mac↔Win 真机交叉切换/回退/120fps 基准（T13/T14）及移动端 App 适配留待实机与移动端跟进验收 | 逐项 + 跨 6 仓终审 0 缺陷，5 仓无补丁 CI 与 `Core v0.2.81` / `Apple Media v0.2.73` / `macOS v0.2.70` 正式 Release 全绿 ✅ |
| **Windows 设置页编码/解码独立显卡选择与多卡设备池（`rabbitcontrol-win v0.2.24` `31c475a`，锁定 `Core v0.2.81`，0 行改 core/server，`2026-12-15`）** | **1) Phase 1–5 逐项复核与全仓终审**：全叶子锁无嵌套、锁外执行所有 Win32/COM 创建与释放、弱引用 `DevicePool`（切离独显释设备恢复休眠）、`DecodeDevicePinGuard` / `EncodeDevicePinGuard` 单调代次防乱序、`FrameRelay` 同卡零拷贝与跨卡双 Staging 静屏零搬运、RAII `SelectionChanged` 抑制与快速连续切卡 `gpu_reprobe_pending` 合并防风暴；<br>**2) 本机交叉门禁与云端 `Windows CI & Release`（`windows-latest`）**：本机 `x86_64-pc-windows-gnu` `cargo fmt --check` + `RUSTFLAGS="-D warnings" cargo clippy --locked --workspace --all-targets -- -D warnings` 0 警告；预检 `#49448694492`（2m17s）与正式标签 `v0.2.24` `#49449070011`（6m17s）**4/4 全绿**：`fmt + clippy -D warnings`（1m0s）、`cargo test --workspace -- --test-threads=1` **`794 passed, 0 failed, 41 ignored`**（较 `v0.2.23` 净增 `+13` 项单测，1m55s）、`Build Setup & ZIP (x86_64)` + 零私钥校验（6m8s）、`Publish GitHub Release`（14s，5 份资产已公开并回填中文说明）；<br>**3) 未测项声明**：双 GPU 真机（如核显+独显）跨卡采集硬编、副卡硬解渲染及切回主卡后独显 D3cold 休眠功耗留待真机安装 `v0.2.24` 验收 | 逐项 + 全仓终审 0 缺陷，CI/Release 4/4 全绿（`794 passed`），`v0.2.24` 正式发布 ✅ |
| `rabbitcontrol-win` v0.2.24，被控端 2560×1440、165 fps、30 Mbps，2026-12-15 北京时间，`debug-host.log` 秒增量与 `agent.log` | Intel H.264、HEVC 和 NVIDIA H.264、HEVC 依次取 12、26、27、6 条样本。已发 IDR 10、11、11、5 帧，收到/转发请求 16/16、10/10、18/17、16/16，静止快照 0、34、0、7 条。仅 NVIDIA H.264 段出现 `enc_err` 19 和 QUIC 丢包增量 8，四段 `pacer_df` 均为 0 | 现场有重复请求，缺少请求原因及主控逐帧记录，不能单凭汇总判为看门狗误报 |
| `rabbitcontrol-win`，2026-12-15，`desktop_flicker`，Intel UHD Graphics oneVPL / RTX 3080 Ti Laptop NVENC → MF，1440p 中文文档、30 Mbps、标称 165 fps，约 6 次更新/秒，每秒一次恢复与无恢复配对 | 按 H.264 / HEVC 顺序，去掉首个转换后静止文字区相邻帧亮度差 RMS 峰值，NVIDIA 由 1.626 / 1.165 增至 16.872 / 16.742，Intel 由 0.652 / 0.566 增至 5.435 / 1.773。恢复组最低 PSNR 分别为 22.57 / 22.44、33.50 / 43.52 dB。改为 30 fps 后 NVIDIA 最低升至 39.33 / 37.19 dB | 另测 500 ms 输入间隔，每秒 1 或 2 次恢复。Intel HEVC 连续恢复时 165 fps 交替约 36.18 / 33.83 dB，30 fps 最低 32.72 dB。两轮各 40 组 × 32 帧，汇总结果一致，2/2 通过帧型与解码断言，无主观门槛。完整对照见 Windows 仓 `docs/desktop-text-flicker.md` |
| `rabbitcontrol-win`，2026-12-15，原 `desktop_idr`，Intel oneVPL 1440p、120 fps、14 Mbps，500 ms 更新、每秒一次恢复 | H.264 / HEVC 最低 IDR 文字 PSNR 42.33 / 39.47 dB，峰值 134121 / 109824 B。降至 2 / 4 Mbps 后，250 / 1000 ms 两档平均码率均在预算内，最大 53053 B。回到 14 Mbps 后滚动 2 秒，平均 13417556 / 13776176 bps | ≥35 dB、峰值 ≤160000 / 224000 B、弱网 ≤64000 B、滚动不超过两秒目标量加缓冲余量，3/3 通过 |
| `rabbitcontrol-win` 与 `rabbitcontrol-core`，2026-12-15，macOS 本机定向验证 | Windows 仓格式、x86_64-pc-windows-gnu 工作区全目标严格 Clippy 通过，macOS 下 `rc-encode-nvenc`、`rc-encode-vpl`、`rc-encode-win` nextest 43/43。Core `rc-session`、`rc-client-core` 中匹配 watchdog 或 still_refine 的 nextest 91/91 | 定向检查零失败。未执行双机远控体验验收，未调整生产参数 |
| **视频编解码机制重构与三端联动正式发布（`core v0.2.82` + `apple-media v0.2.74` + `android-media 0.2.81` + `win v0.2.25` + `macos v0.2.71`，`2026-12-15`）** | **1) 逐项多轮只读对抗评审 + 全仓终审**：Core（3 轮终审 `approved = true`）、Win Probe & Win UI（2 轮 + 终审修复 `notify_host_agent_reload_media_caps_async` 双原子丢唤醒 TOCTOU 后复核 `approved = true`）、macOS Probe & macOS UI（2 轮 + 终审 `approved = true`），全部 **0 Blocker / 0 Medium**，零锁竞争/死锁/风暴/阻塞/乱序，零新增生产内联 `#[test]`，单文件体量均合规，媒体低延迟热路径与 `rc-cli` 开发者测速命令完整保留；<br>**2) 脱 `[patch]` 门禁与云端 CI / Release 全绿**：<br>- `rabbitcontrol-core v0.2.82`（`a2dcd91`）：本机 `fmt` + `clippy -D warnings` + `nextest` **`2,032 passed, 0 failed, 2 skipped`** + `doc-test` 18/18 绿；云端 `Core CI #49480075481` 7/7 绿、`Core Release Orchestrator #49480572828`、`Release xcframework #49480609719`、`Release Android Native Runtime #49480610060`、`Finalize Core Release #49481185919` 全绿（`isDraft=false`，9 份资产已公开并回填中文说明）；<br>- `rabbitcontrol-apple-media v0.2.74`（`d8ebd8b`，锁 `core v0.2.82`）：本机 `fmt` + `clippy -D warnings` + `nextest` **`107 passed, 0 failed`** + 1 doc-test；云端 `Apple Media CI #49480832392` + `Release xcframework #49481272659` 绿并回填中文说明；<br>- `rabbitcontrol-android-media 0.2.81`（`cd413c3`，锁 `core v0.2.82`）：本机 `fmt` + `clippy -D warnings` + `nextest` **`170 passed, 0 failed`** + `bash -n`；云端 `CI #49480865281`（含 NDK `arm64-v8a` 16 KB 页对齐校验）绿；<br>- `rabbitcontrol-win v0.2.25`（`6866dfb`，锁 `core v0.2.82`）：本机 `x86_64-pc-windows-gnu` `fmt + clippy -D warnings` 0 警告；云端预检 `#49481117331` 双绿、正式标签 `#49481607090` **4/4 全绿**（`fmt + clippy` 1m15s、`cargo test --workspace -- --test-threads=1` **`796 passed, 0 failed, 41 ignored`** 1m52s、`Build Setup & ZIP` 8m5s、`Publish GitHub Release` 9s，5 份正式资产已公开并回填中文说明）；<br>- `rabbitcontrol-macos v0.2.71`（`8ec7115`，锁 `core v0.2.82` + `apple-media v0.2.74`）：本机无 `[patch]` `fmt`/JS/零 `.innerHTML`/`bash -n`/`clippy -D warnings`/`nextest` **`769 passed, 0 failed, 35 skipped`** + `4 doc-tests` 全绿；云端 `macOS CI #49481735228` 与双架构 `macOS Release #49481828127` **3/3 全绿**（`arm64` 4m16s、`x86_64` 9m51s、`Publish GitHub Release` 16s，5 份正式资产已公开并回填中文说明）；<br>**3) 未测项声明**：双机 Win↔macOS 真机跨端交互（含纯无 GPU VM H.264 软编软解兜底）与移动端 `ios#32` / `android#69` 适配留待安装正式包后实机/移动端跟进验收 | 5 仓逐项与全仓终审 0 缺陷，全线 CI/Release 绿灯公开，双端正式版与移动端 Issue 全闭环 ✅ |

| **Windows 被控端 HEVC / H.264 静止文字闪烁修复与双卡真机验收（`rabbitcontrol-core` `main` + `rabbitcontrol-win` `main`，`2026-12-15`）** | **1) 双卡真机硬件回环（Windows 测试机 RTX 3080 Ti Laptop NVENC & Intel UHD Graphics oneVPL → MF，macOS MinGW 交叉构建预编译测试程序运行 `--ignored --test-threads=1 --nocapture`，2560×1440、165 fps、30 Mbps）**：<br>- **NVIDIA NVENC（`nvenc_text_flicker` + `nvenc_sparse_recovery_preserves_parameter_sets_and_bounds_motion_and_weak_net`，2/2 通过）**：H.264 165fps `166 ms`（4 IDR）最低文字 PSNR **`22.57 → 37.29 dB`（+14.72 dB）**、后续 RMS `16.872 → 1.658`、`peak=76,649 B`；`500 ms`（10 IDR）RMS `14.015 → 0.690`；HEVC 165fps `166 ms`（4 IDR）最低 PSNR **`22.44 → 38.29 dB`（+15.85 dB）**、后续 RMS `16.742 → 1.682`、`peak=101,376 B`；`500 ms`（10 IDR）RMS **`12.023 → 0.097`**；HEVC 30fps `166 ms` `37.19 → 43.20 dB`；全程 **`param_sets_unchanged=true`**（SPS/VPS/PPS 逐字节一致）；稀疏恢复后立即 240 帧 165fps 滚屏 H.264 `2.08 Mbps / steady_peak 9,299 B`、HEVC `1.76 Mbps / steady_peak 6,901 B`（`<= 64 KB`）；2/4 Mbps 弱网双节拍 H.264 `peak 30,368 B`、HEVC `peak 32,705 B`（`<= 64 KB`，平均码率严守目标）；<br>- **Intel oneVPL（`onevpl_text_flicker` 1/1 + `desktop_idr` 3/3）**：H.264 165fps `166 ms` 最低 PSNR `33.50 → 35.38 dB`（前 3 次恢复 `38.91–39.65 dB`）、RMS `5.435 → 4.447`、`peak 90,989 B`；HEVC 165fps 保持 `43.52 dB` / 30fps 保持 `48.57 dB` 零回退；`desktop_idr` H.264 `42.33 dB` / HEVC `39.47 dB`、弱网峰值 `<= 53,053 B`；<br>**2) 本机门禁与独立对抗终审**：`rabbitcontrol-core` `fmt` + `clippy -D warnings` + 全量 `nextest` **`2,036 passed, 0 failed, 2 skipped`**（`rc-session + rc-client-core` 终审修复后二次复跑 **`1,418 passed, 0 failed, 1 skipped`**）；`rabbitcontrol-win` `fmt` + `x86_64-pc-windows-gnu` 全目标严格 `clippy -D warnings` 0 警告 + `rc-encode-{nvenc,vpl,win}` 单测 **49/49**；逐项评审与独立只读对抗终审（修清 1 Blocker + 5 Warning 后复核 **`ALL CLEAR`**）。双机实际远控目视体验留待发版后实机验收 | 双卡硬件门控（≥35 dB、≤160/224 KB、参数集逐字节一致、滚屏与弱网 ≤64 KB）与双仓门禁全绿，终审 0 缺陷 ✅ |
| `rabbitcontrol-win` v0.2.26（锁 Core v0.2.82）被控，macOS 主控，NVENC HEVC 2560×1440、165 fps、30 Mbps，2026-12-15 北京时间 | 取 `debug-host.log` 采样时刻 16:31:45–59 与 16:32:10–24，各 15 条，均为 enc_ok 59、enc_err 0、idr_s 0、idr_rx 15/0、QUIC 丢包增量 0。`agent.log` 同时段 DXGI 快照记录分别 24 / 0 | 用户关闭锐化后报告不闪。快照数不代表主控实际贴片数。前一轮回环通过不能推断叠加层稳定 |
| `rabbitcontrol-win` v0.2.26，2026-12-15，Windows 真机 RTX 3080 Ti Laptop NVENC → MF，1440p、165 fps、30 Mbps，17 px 内存中文文档。手工 BT.709 有限范围 4:2:0 转换，模拟 1:1 线性采样，文字区外每 250 ms 交替光标，只有首帧为 IDR | 第 32 帧黑字、蓝色代码、红字 3 个 288×32 区域 RGB 误差均方根依次为 HEVC 0.86 / 11.69 / 10.94，H.264 0.78 / 11.66 / 10.94。首帧为 HEVC 12.54 / 16.51 / 15.20，H.264 11.33 / 17.37 / 16.31。整张文档经 Core v0.2.82 拆成 240 块，QOI 共 169025 B，序列化控制消息共 262532 B | 逐字节还原断言 1/1 通过，误差仅用于样本对照。未测实际网络吞吐、macOS 窗口缩放或肉眼可见阈值 |
| `rabbitcontrol-win` `main`（`5e76d00`，锁定 `core v0.2.82`，2026-12-15），Windows 三厂原厂硬解优先（NVDEC/oneVPL/AMF）+ 运行期 MF 兜底 + `win-caps-v6` 缓存改造 | 1) macOS 本机交叉门禁：23 crate `cargo fmt --all -- --check` + `cargo clippy --workspace --target x86_64-pc-windows-gnu --all-targets -- -D warnings` 0 警告，`cargo test --target x86_64-pc-windows-gnu --no-run -p rc-platform-win -p rc-encode-win` 全部测试可执行文件链接通过；<br>2) 跨平台宿主单测：`rc-decode-amf` 30 + `rc-decode-nvdec` 29 + `rc-decode-sync` 10 + `rc-decode-vpl` 39 + `rc-encode-win` 15+3 = **126 passed, 0 failed**；<br>3) 独立对抗评审：Item 1–4 逐项复核 + 全量 22 文件 diff 终审 **`PASS (0 issues)`**（无锁竞争/死锁/风暴/阻塞/乱序） | 静态检查、交叉链接、跨平台单测与逐项/终审全绿 ✅；Windows 实机全量单测由 GitHub CI 运行，三厂真机桌面/窗口模式长稳与冷启动 `probe-caps` 耗时待实机验收 |
| `rabbitcontrol-win` `main`（`a4df1cf`，2026-12-15），`rc-d3d11` 物理 GPU 枚举剔除 IddCx 虚拟显示与无渲染适配器（macOS 交叉编译 + Windows 测试机 `tUXSwrcZU7v2eL5q` 实机验证） | 1) 静态与交叉门禁：`cargo fmt --all -- --check` 通过，`rc-d3d11` 及 14 个下游 Windows crate `cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings` 0 警告；<br>2) Windows 测试机实机运行交叉编译 `rc-d3d11` 测试二进制（`--test-threads=1 --nocapture`，主机含 Intel UHD `0x11D54` + RTX 3080 Ti `0x1208E` + USB Mobile Monitor `0x1AD4C` + GameViewer Virtual Display `0x1A8EE`）：**`26 passed, 0 failed, 1 ignored`**（0.89 s），`list_hardware_adapters()` 仅返回 `NVIDIA GeForce RTX 3080 Ti Laptop GPU`（`0x1208E`, `ordinal=0`）与 `Intel(R) UHD Graphics`（`0x11D54`, `ordinal=0`），`probe_primary_adapter_info()` 与 `SharedDevice::get()` 主卡 LUID 完全一致；<br>3) 逐项与终审：Item 1–4 逐项复核 + 全量 diff 终审 0 缺陷（零锁竞争/死锁/风暴/阻塞/乱序，虚拟屏采集 `open_isolated_device_by_luid*` 与 `rc-capture-win` 保持未过滤） | 单测、下游 Clippy 与双虚拟屏实机活检全绿 ✅（未重新安装正式 GUI 包点开设置页目视复核，待下个 Windows 发版顺带核验） |
| **macOS 控制 Windows 剪贴板不同步三仓正式发版并统一锁定最新 `core v0.2.86`（`apple-media v0.2.77` `a0e1b7f` + `macos v0.2.74` `0406645` + `win v0.2.33` `0cc29e0`，`2026-12-17`）** | 1) **`rabbitcontrol-apple-media v0.2.77`（`a0e1b7f`，锁 `core v0.2.86`）**：无补丁本地 `fmt` + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings`（0 警告）+ `cargo nextest run --workspace --locked` **`109 passed, 0 failed`** + `1 doc-test`；云端 `Apple Media CI #50006715311`（2/2 绿）与 `Release xcframework #50006726089`（绿，2 份资产已发布并回填中文说明）；<br>2) **`rabbitcontrol-macos v0.2.74`（`0406645`，锁 `core v0.2.86` + `apple-media v0.2.77`）**：无补丁本地 `fmt`/全量 JS `node --check`/`validate.js`/零 `.innerHTML`/`bash -n`/全部改动生产文件 `<= 1,186L` + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings`（0 警告）+ `cargo nextest run --workspace --locked --no-fail-fast` **`781 passed, 0 failed, 35 skipped`** + `cargo test --doc --workspace --locked` **`4 passed, 0 failed`**；云端 `macOS CI #50007383758` 绿、双架构 `macOS Release #50007607872` 3/3 全绿发布 5 份签名公证资产并回填中文说明，已同步 `MACOS_CLIENT_CAPABILITIES.md`；<br>3) **`rabbitcontrol-win v0.2.33`（`0cc29e0`，锁 `core v0.2.86`）**：`rc-clipboard-win/src/lib.rs` 547 行 + 零 `std::thread::sleep`；本机 `fmt` + 18 crate `x86_64-pc-windows-gnu` `clippy --locked --all-targets -D warnings` 0 警告；云端预检 `#50006956452` 2/2 绿与正式标签 `Windows CI & Release #50007432904` 4/4 全绿（`fmt + clippy -D warnings`、**`927 passed, 0 failed, 44 ignored`** 含 2 项 `rc-clipboard-win` 新单测、`Build Setup & ZIP`、`Publish GitHub Release`，5 份资产已发布并回填中文说明）；<br>4) **独立评审**：5 轮只读对抗 + 六维红队深审（锁竞争/死锁/风暴/阻塞/乱序/安全与资源）全部清零 | 三仓无补丁本地门禁、云端 CI/Release 与六维红队终审全绿发布 ✅（双机安装 `macOS v0.2.74` + `Windows v0.2.33` 后实机复验双向剪贴板） |

---

## 13. 过程记录（近期）

### 2026-12-17 · macOS/跨端控制 Windows 远程终端提示 `PTY is not supported on this platform` 根因修复与五仓正式发版（`core v0.2.87` / `apple-media v0.2.78` / `android-media 0.2.84` / `win v0.2.34` / `macos v0.2.75`）

- **根因定位**：`rabbitcontrol-core/crates/rc-tools/src/terminal/{host.rs, session.rs}` 此前直接强绑定 Unix 专属 `pty_unix::PtyProcess`，非 Unix 平台在 `handle_open`/`handle_attach`/`handle_rename` 全部落入 `#[cfg(not(unix))]` 硬编码分支直接回发 `"PTY is not supported on this platform"`；`rabbitcontrol-win` 仅实现控制端终端 UI（`v0.2.31`），未实现 Windows ConPTY 被控端后端。
- **跨仓方案与逐项对抗评审闭环（零锁竞争/死锁/风暴/阻塞/乱序）**：
  1. **方案级对抗评审拦截 6 P0 + 7 P1**：提前规避 ① 先 `join` 写线程再 `ClosePseudoConsole` 的 TOCTOU 死锁与跳过 `job.terminate(1)` 漏杀孙进程问题（改对齐 Windows Terminal 顺序：先排空读端 → 停写 → 无条件终止 `ChildJobGuard` → 先 `ClosePseudoConsole` → 单线程 150 ms 有界等待与 `CancelSynchronousIo` 补发，8 路并发退场严格落在 3 s `HostHandle::stop`/`WM_ENDSESSION` 预算内）；② 写线程异常退出须原子清零 `pending` 与 `in_flight_bytes` 防 4 MiB 驻留与 `has_pending_write()` 假真；③ `rc_tools::default_home_dir()` 优先 `HOME` 叠加 `rc-daemon` 继承目录会将 Shell 掉进 `C:\Windows\System32`（改为 Windows 原生 `%USERPROFILE%` 优先）；④ `try_wait()` 先调 `WaitForSingleObject(0)` 防 `exit 259 (STILL_ACTIVE)` 挂死；⑤ `GetSystemDirectoryW` 钉死 Shell 绝对路径、规范排序去重 `CREATE_UNICODE_ENVIRONMENT` 块与 `kernel32.dll` 动态解析 ConPTY 防 Win10 < 1809 启动崩。
  2. **`rabbitcontrol-core` `v0.2.87`（`d8c226d`）**：新增零 `unsafe` 的 `crates/rc-tools/src/pty.rs`（`PtySession`/`PtyProvider`/`PtyWriteError`/`register_pty_provider`/`is_pty_supported`）与跨平台 `terminal/provider_tests.rs`，重构 `terminal/{session.rs, host.rs}` 与 `pty_unix.rs`（保持 100% 公开 API 向后兼容与 Unix 零额外堆装箱）；独立评审 `APPROVED`，`Core CI #50017138864` 7/7 绿（`2,051 passed, 2 skipped`），`v0.2.87` 聚合 9 份资产正式发布并回填中文说明。
  3. **`rabbitcontrol-apple-media` `v0.2.78`（`e7a841d`）& `rabbitcontrol-android-media` `0.2.84`（`fec79a4`）**：对称同步锁定 `core v0.2.87`，零业务代码与 ABI 改动；`Apple Media CI #50026080824`、`Release xcframework #50026094959` & `#50025658372`、`Android Media CI #50026101300`（`171 passed` + 16 KB ELF 校验）与 `Release Android Native Runtime #50025655310` 全部绿灯。
  4. **`rabbitcontrol-win` `v0.2.34`（`3dbf0e6` + `b78f794`）**：新增 `crates/rc-pty-win`（`lib.rs`/`conpty_api.rs`/`shell.rs`/`shell_tests.rs`/`session.rs`/`tests/conpty_integration.rs`）并接入 `rc_platform_win::register_all()`，双层拦截 `prelogin`/`LocalSystem`；两轮独立评审拦修 `clippy::{let_and_return, for_kv_map}`、冗余依赖与 `PSReadLine` 冷启/孙进程树测试覆盖后 `APPROVED`；**首轮 Windows CI `#50026147039` 实测捕获经典 ConPTY 重定向 stdio 继承坑**（CI runner 重定向 `stdin=EOF/stdout=pipe` 导致未置 `STARTF_USESTDHANDLES` 时 `pwsh.exe` 隐式继承父进程重定向句柄秒退 0 且提示符漏打至父进程 stdout），`b78f794` 显式置 `STARTF_USESTDHANDLES` + 三路标准句柄清零 `NULL` 根治；预检 `#50027347835` 2/2 绿，正式发布 `Windows CI & Release #50029067546` 4/4 全绿（**`935 passed, 0 failed, 44 ignored`**，含 5 项真实 ConPTY 集成测试全过），5 份资产发布并回填中文说明。
  5. **`rabbitcontrol-macos` `v0.2.75`（`c5eb909` + `9d11aab`）与五仓终审**：升级锁定 `core v0.2.87` + `apple-media v0.2.78`，五仓发版前终审拦截并补齐 `MACOS_CLIENT_CAPABILITIES.md` 表格基线行（`9d11aab`）后 0 缺陷放行；`macOS CI #50026673983` 绿，双架构 `macOS Release #50029212251` 3/3 全绿发布 5 份签名公证资产并回填中文说明。
  6. **移动端评估与建单**：逐行核查 iOS 与 Android 终端源码——发现 `rabbitcontrol-ios` `RabbitControlIOS/Views/TerminalView.swift:719` 底部输入框发送 `input + "\n"`（Windows ConPTY 要求 `"\r"` 才提交执行），已建必改单 `TokenBoom/rabbitcontrol-ios#34`；Android `TerminalScreen.kt` 已正确发 `"\r"` 且 `AnsiTerminalBuffer.kt` 无阻断，已建同步与回归跟踪单 `TokenBoom/rabbitcontrol-android#70`。

### 2026-12-17 · macOS 控制 Windows 剪贴板不同步双仓排查与修复（`rabbitcontrol-macos` + `rabbitcontrol-win`，零 Core / 媒体热路径改动）

- **现场证据与 4 项根因**：核查 Windows 测试机 `agent.log`（`14:25:05` 无头建连 → `14:40:16` 升级桌面 → `14:41:06` `PrepareUpdateRestart` 远程更新重启 → `14:41:27`/`14:41:39` 回连）并逐层审计 macOS 与 Windows 剪贴板全链，定位 4 处根因：
  1. **无头远程更新会话升级桌面后 `clipboard_enabled` 永久停留 `false`（双向失效）**：`rabbitcontrol-macos/crates/rc-ui/ui/assets/js/app-remote-update.js:823` 以 `clipboardEnabled: false` 建立无头会话；后续升级为桌面会话或重连时，`commands/session.rs`（`UpgradeToDesktop`、`WakeReconnecting`、`is_connecting_current_epoch`、`upgraded_to_desktop_while_connecting`）、`commands/network_reconnect.rs` 与 `commands/session_modes.rs` 均仅翻转 `tools_only = false / media_active = true`，未恢复 `clipboard_enabled = true` 亦未补发 `SessionCommand::SetClipboardEnabled { enabled: true }`，导致 `ToggleableClipboardBackend` 双向静默关闭且被持久化进 `last_session_params`。
  2. **S1 窗口建窗/复用漏收 `WindowEvent::Focused(true)` 时出站门控永久为 `false`（macOS → Windows 失效）**：`commands/session_controls.rs` 的 `resolve_authoritative_tap_sid` 仅通过裸 `focused_session_id.compare_exchange` 回填焦点而绕过了 `clipboard_focus`/`clipboard_outbound_gate`，且 `activate_session_with_cfg`/`FocusExistingDesktop`/`UpgradeToDesktop` 未在窗口实际聚焦时兜底同步剪贴板焦点。
  3. **macOS 锁屏解锁后未恢复出站剪贴板门控**：`state/mod.rs` `set_os_screen_locked(true)` 调用 `clear_clipboard_focus()` 清空所有 `clipboard_outbound_gate`，但 `set_os_screen_locked(false)` 仅恢复 `shortcut_tap` 焦点而未恢复 `ClipboardFocusOwner::SessionWindow(target_sid)`。
  4. **Windows `WinClipboard::read_text()` 瞬态占用永久丢复制且错误不可观测（Windows → macOS 失效）**：`rabbitcontrol-win/crates/rc-clipboard-win/src/lib.rs` 在 `OpenClipboard` 有界重试（8×2ms）耗尽时返回 `Ok(None)`，导致 `ClipboardChannel::pump_local` 推进 `last_count` 并误计 `non_text_dropped` 而不再重试；且 `rc-host-agent.exe` 为 Windows GUI 子系统进程，`rc-session` 的 `eprintln!` 无法落入 `agent.log`。
- **修复与 5 轮独立对抗 / 六维红队深审闭环**：
  - `rabbitcontrol-macos`：在 `state/session_sync.rs` 新增 `ActiveSessionMeta::clipboard_user_disabled` 与统一升级入口 `upgrade_headless_to_desktop()`（`commands/session_dispatch.rs` 同步记录用户显式关闭意图），统一接入 `commands/{session.rs, network_reconnect.rs, session_modes.rs}` 与 `window/mod.rs`，仅对未显式关闭剪贴板的无头会话升级恢复 `clipboard_enabled = true` 与 `picker_owned = false`；在 `state/mod.rs`（1,183 行）严守 `Level 2(释放) → Level 5(input_targets.read) → Leaf(clipboard_focus)` 串行化全部焦点/锁屏/应用锁/新会话激活门控，`claim_fallback_focused_session` 递增 `focus_epoch` 并覆盖过期 `DockProxy` 归属防迟到 UDS 失焦误清；`commands/session_controls.rs` 将 `resolve_authoritative_tap_sid` 移出 `Level 4 shortcut_tap` 锁并将 `reconcile_session_window_clipboard_focus` 改为 `app.run_on_main_thread` 异步派发（零阻塞 Tokio 工作线程且 FIFO 排在 `win.set_focus()` 后采样 `focus_epoch`）；`commands/devices_security.rs` `lock_client` 双分支同步立即清零剪贴板归属；`state/multi_session_tests.rs` 覆盖锁屏/应用锁/迟到 UDS 失焦/用户显式关闭保护，`nextest -p rc-ui` **`304 passed, 0 failed, 6 skipped`** + `clippy -D warnings` 0 警告。
  - `rabbitcontrol-win`：`crates/rc-clipboard-win/src/lib.rs`（547 行）**100% 移除 `std::thread::sleep`**，读/写均仅做单次非阻塞 `OpenClipboard(None)`；`read_text` 将 `OpenClipboard` 占用与 `GlobalLock` 失败统一收口至 `handle_read_failure`（`MAX_READ_BUSY_RETRIES = 6` 拍止损 + `FirstBusy`/`GaveUp` 去重日志）；`write_text` 遇占用转入单槽最新优先 `pending_write` 由 `change_count` 非阻塞冲刷（最多 6 拍），立即写入与冲刷成功均在持剪贴板锁内（`CloseClipboard` 前）精确采样 `GetClipboardSequenceNumber()` 重锚 `last_raw_seq` 并清 `was_locked`，入队亦即刻锚定 `last_raw_seq`（遵循 CB5 后到权威且仅入队后本机新复制取消挂起），锁屏、超限或写入 API 报错统一置位 `pending_invalidation` 防 `last_written` 污染；`lib_tests.rs` 全覆盖 `GlobalLock` 止损与 Trigger A/B/C。
  - **统一锁定最新 `core v0.2.86` 并三仓正式发版**：
    - `rabbitcontrol-apple-media v0.2.77`（`a0e1b7f`，锁 `core v0.2.86`）：本地 `109 passed + 1 doc-test`；云端 `Release xcframework #50006726089` 与 `Apple Media CI #50006715311`（2/2）全绿发布 2 份资产并回填中文说明；
    - `rabbitcontrol-macos v0.2.74`（`0406645`，锁 `core v0.2.86` + `apple-media v0.2.77`）：同步 `tauri.conf.json` 与 `MACOS_CLIENT_CAPABILITIES.md`；本地全仓 `781 passed, 35 skipped + 4 doc-tests`；云端 `macOS CI #50007383758` 与双架构 `macOS Release #50007607872` 3/3 全绿发布 5 份签名公证资产并回填中文说明；
    - `rabbitcontrol-win v0.2.33`（`0cc29e0`，锁 `core v0.2.86`）：云端预检 `#50006956452` 2/2 绿与正式发布 `Windows CI & Release #50007432904` 4/4 全绿（**`927 passed, 0 failed, 44 ignored`**），5 份资产已发布并回填中文说明。

### 2026-12-17 · Windows v0.2.32 修复单应用窗口切回远程桌面鼠标被限缩在应用窗口范围（`rabbitcontrol-win` `3064cca`，零 Core / IPC 线格式 / 媒体热路径改动）

- **根因**：`rabbitcontrol-win/crates/rc-daemon/src/desktop_helper/input.rs:174` 的唯一常驻输入线程 `rc-helper-input` 仅维护一份进程全局 `bounds: ScreenBounds`，被并发 Named Pipe 的所有输入连接共享；而 `rc-host-agent` 内全屏桌面注入器（`rc-platform-win/src/lib.rs:793`）与单应用窗口注入器（`rc-platform-win/src/window_mode/input_router.rs:315,976`）各持独立 `rc_input_win::InputBridge`（各自持久化 `HelperInputClient` 连接）。当提权窗口（如任务管理器）在前台或窗口桥已建连后将全局 `bounds` 覆写为应用窗口物理矩形时，桌面桥因本地 `bounds_synced == true` 跳过重发 `SetScreenBounds`，切回远程桌面后经 `desktop-helper` 注入的全屏 `0..=65535` 鼠标坐标全部被压缩映射到应用窗口矩形内（反向切换同样存在串台）。
- **分步修复 + 每项独立对抗评审 + 全量终审 + 正式发版**：
  1. **方案预审**：提前拦截原草案 `pub(crate) struct ScreenBounds` 出现在 `pub fn HelperInputDispatcher::execute` 签名导致的 `private_interfaces`（CI `-D warnings` 硬报错），并确认三仓无二次根因与跨连接依赖。
  2. **Item 1（每连接隔离 `ScreenBounds`）**：修改 `crates/rc-daemon/src/desktop_helper/{input.rs, mod.rs}`——提升 `pub struct ScreenBounds`（派生 `PartialEq, Eq`），在 `run_input_connection` 线程栈上持有连接独占 `conn_bounds`，随 `InputCmd::Request` 按值传入 `rc-helper-input`，通过显式 `InputReply` + `apply_input_reply` 仅在通过 `PreloginGate`（`!should_close`）且尺寸非零后更新，并拆出纯函数 `build_injected_inputs`；独立评审拦修 `edit_file` 误匹配插入到 `run_capture_connection` 的未用 `conn_bounds` 后复核 `APPROVED: 0 issues`（零锁竞争/死锁/风暴/阻塞/乱序）。
  3. **Item 2（纯逻辑回归单测）与全量终审**：在 `crates/rc-daemon/src/desktop_helper/input_tests.rs` 新增 4 项纯逻辑单测（双连接双向隔离、非法零尺寸保持原边界、`PreloginGate` 拒绝 `should_close == true` 不篡改边界、负坐标多屏+主屏窗口隔离，零真实 OS `SendInput`/`OpenInputDesktop` 调用）；全新独立终审逐项核对 `windows 0.58` 类型/特征与 12 组 IEEE-754 坐标断言，结论 **`APPROVED: 0 issues`**。
  4. **CI 预检与正式发布**：升级至 `v0.2.32`（`Cargo.toml` + `Cargo.lock` 锁定校验通过），推送 `main`（`3064cca`）预检 `Windows CI & Release #49981280834` 2/2 绿（**`925 passed, 0 failed, 44 ignored`**，含全部 5 项 `desktop_helper::input::tests`）；推送标签 `v0.2.32` 触发 `#49981860707` 4/4 全绿发布 5 份正式资产（`isDraft=false`），已回填结构化中文 Release Notes（含 `5cacd57` 与 `3064cca` 及升级重启 `rc-daemon` 提示）。

### 2026-12-17 · Windows 更新弹窗原生 Markdown 渲染修复（`rabbitcontrol-win` `5cacd57`，零 WebView / 零 Core 与媒体热路径改动）

- **根因**：`crates/rc-ui/src/app/pages/chrome.rs:1524` 主动调用 `check.plain_notes()`（手写不完整符号剥离 + `NOTES_LIMIT = 1200` 字符硬截断）并写入普通 `<TextBlock x:Name="UpdateNotes"/>`（`view.xaml:1508`），导致 `**加粗**` / `` `行内代码` `` 符号残留、嵌套列表缩进与链接地址丢失、以及长更新说明（如 `v0.2.31` 1,951 字符）被腰斩。
- **3 项分步实现 + 每项独立对抗评审 + 全量终审（零锁竞争/死锁/风暴/阻塞/乱序）**：
  1. **Item 1（依赖与纯 Rust 有界解析器）**：在根 `Cargo.toml` / `crates/rc-ui/Cargo.toml` 引入 `pulldown-cmark = { version = "0.13", default-features = false }`（纯 Rust 零 `html`/`getopts`），新增 `crates/rc-ui/src/ui/markdown/{url.rs, parse.rs, tests.rs}`（零 `windows` 依赖、零 `unsafe`、测试严格外置）。首轮与二轮对抗评审先后拦修 `MAX_BLOCKS` 在列表/引用内触发时外层容器被 `push_block` 误丢弃（改用 `attach_block_to_parent` + `hit_block_limit`）、空正文任务项绕过 `MAX_BLOCKS` 与截断残留孤立复选框（统一 `push_list_item` 计数）、溢出嵌套任务标记篡改外层列表项、`is_safe_https_url` 百分号编码/非法数字主机/前导零端口/额外 BiDi 字符加固并拆出 `url.rs`、以及超宽表降级合并单 `Run`；11/11 纯 Rust 单测与 `clippy -D warnings` 全绿。
  2. **Item 2（原生 XAML 富文本渲染器与缓存）**：新增 `crates/rc-ui/src/ui/markdown/{mod.rs, xaml.rs}` 并注册 `ui/mod.rs`；采用 `StackPanel` 块容器 + `RichTextBlock` 文本块 + `Border`/`Grid`/横向 `ScrollViewer`（`VerticalScrollMode=Disabled` + `ZoomMode=Disabled`）原生控件树（零 `InlineUIContainer`、零 `SetNavigateUri`、零 `ToolTipService`），`MarkdownRenderCache` 按原文 O(1) 缓存防 250 ms 下载进度刷新闪烁与滚动跳回。独立评审拦修多余 `Block` 导入、挂载中途失败时 `staged_links` 回收与 `clear_handlers()` 同步清空 `rendered_notes`、表格 `ColumnDefinition::SetMaxWidth` 换行保护及表头连续 `Grid::SetColumnSpan` 分割线，经 `x86_64-pc-windows-gnu` 交叉编译零错误验证。
  3. **Item 3（更新弹窗接线与生命周期清理）**：更新 `view.xaml`（`UpdateNotesScroll` + 右内边距 `UpdateNotesHost` 避开浮层滚动条）、`actions.rs`（`Action::OpenExternalUrl(String)`）、`app/mod.rs`（二次 `is_safe_https_url` 纵深校验且不关闭弹窗）、`chrome.rs`（turbofish 查找满足 `types_test.rs`，`if let Err` 兜底绝不用 `?` 避免中断消息泵，净增 +16 行遵守 §13.3）、`session_view.rs`（`App::shutdown()` 显式 `clear_handlers()`）、`update_check.rs`/`update_check_tests.rs`（移除死方法 `UpdateCheck::plain_notes`，保留自由函数 `plain_notes` 供降级路径消费）。评审拦修 `cargo fmt` 格式差异并全量终审 **`FINAL PASS`**；推送 `5cacd57` 后触发云端 `Windows CI & Release #49960846868`（`fmt + clippy` 1m46s、`test` 5m47s **921 passed, 0 failed, 44 ignored**）双绿。

### 2026-12-16 · Windows v0.2.31 远程终端（W3）全面对齐 macOS 独立双视图架构（`74c6534`，零 Core / 媒体热路径改动）

- **背景与差距**：原 Windows 客户端将终端以单会话 Tab 强绑定内嵌在 `SessionWindow` 侧栏抽屉中（关闭即 `Close` 杀远端 PTY、无会话列表/重命名/8 路后台托管、无无头纯工具降级/热升级、无 DPAPI 记住密码与明文切换、无本机/远程字体设置与缓存、VT 滚动仅 500 行且缺 OSC 0/2/7 与有界分块队列），与 macOS 权威实现（`terminal.html` / `terminal.js` / `terminal_window.rs`）差异显著。
- **4 阶段分步落地 + 逐项对抗评审 + 第 5 阶段全量终审闭环（每阶段评审至 `APPROVED: 0 issues` 后推进下一阶段）**：
  1. **Phase 1（纯逻辑与 VT 拆模）**：`crates/rc-ui/src/biz/vt/{mod,style,osc,tests}.rs` 拆模并升级 `SCROLLBACK_CAP=5000`、`pending_wrap`、OSC 0/2/7（`osc_overflow` + `StringIgnore`）、备用屏退出 `reconcile_grid`、`cols==1` 宽字符归一与 `u32::MAX` 饱和；新增 `biz/{terminal_manager,terminal_input_queue,terminal_lock}.rs` 及外置 `*_tests.rs`（8 路双视图、`QueueFull` 200-tick 退避、16 KiB UTF-8 分块/16 MiB 限额/`Ctrl+C` `\x1b[201~` 中止括号粘贴、`Zeroizing<String>` 与 `(session_gen, unlock_seq, device_key)` 防串密）。2 轮评审清零 5 P1 + 8 P2 → `APPROVED: 0 issues`。
  2. **Phase 2（Windows DPAPI + GDI 私有字体 + 字体状态机）**：`crates/rc-win32core/src/{terminal_cred,terminal_font_win}.rs` + `*_tests.rs` 实现 DPAPI（`CRYPTPROTECT_UI_FORBIDDEN`、`write_volatile` + `compiler_fence(SeqCst)` 释放前清零、单 `File::open` + `.take(MAX+1)` 消除 TOCTOU、`rename_with_retry`）与 `PrivateFontRegistry`（`12..=20 MiB` 上限、大小写/斜杠归一去重、先加载后 LRU-16 淘汰）；`crates/rc-ui/src/biz/terminal_fonts.rs` + `terminal_fonts_tests.rs` 实现 SHA-256 `d_`/`u_` 隔离缓存、SFNT 魔数+扩展名匹配、XAML 字体栈净化与 `(seq, font_id)` 防乱序。2 轮评审清零 7 P1 + 3 P2 → `APPROVED: 0 issues`。
  3. **Phase 3（独立 `TerminalWindow` + `shell.rs` + `terminal_window.xaml`）**：`crates/rc-ui/src/ui/shell.rs` 新增线程本地 `AUX_XAML_ISLANDS`（快照迭代并在 `RefMut` 借用外释放 COM）与 `hwnd_belongs_to_host`；`crates/rc-ui/src/ui/terminal_window.rs`（497 行）实现 960×640 / 680×460 独立窗口、`CreateRollback`、`closed` 守卫、边沿合并 `WINDOW_STATE_DIRTY` 与逆序销毁；`crates/rc-ui/src/ui/assets/terminal_window.xaml`（383 行）实现暗色自定义标题栏、双视图、暗色「…」浮层、仅遮罩 Row 1 的锁屏门禁、重命名与响应式字体弹窗。2 轮评审清零 8 P1 + 4 P2 → `APPROVED: 0 issues`。
  4. **Phase 4（全链路接线、无头生命周期与多轮对抗评审）**：外拆 `crates/rc-ui/src/app/pages/terminal/{mod,sessions_ui,lock_ui,fonts_ui,lifecycle}.rs`（全部 ≤ 750 行），移除 `session_window.xaml` 旧终端 Tab 并升级 `names_test.rs`/`types_test.rs`、`terminal_view.rs`（动态字体度量重测与带 `(attempt_id, term_id)` 剪贴板粘贴）、`proxy_sync.rs`（`HIDE_INSTEAD_OF_CLOSE_UI` 纳入终端窗与在途无头连接）、`session_view.rs`/`reconnect_events.rs`/`app/mod.rs`（legacy >1,500 行文件净增均 ≤ +141 行）。连续 4 轮对抗评审依次拦修 15 项（4 P0 + 6 P1 + 5 P2）→ 9 项（3 P0 + 3 P1 + 3 P2）→ 2 P1 → 1 P2，彻底消除断线通知被锁屏层遮挡、跨会话复用旧 `ui_panel_surface` 黑屏、`tool_panel_visible` 残留致 `on_tick` 每 500ms 报错、常规 3×3s 重连破坏无头模式、僵尸 Live 视图、接管/取消连接卡在重连态及 UI 线程字体磁盘探测等问题。
  5. **Phase 5（全量端到端终审与发版）**：全量终审拦截 1 处 `terminal_lock_tests.rs` 冷却文案断言不匹配（避免 Windows CI 必挂）+ `fonts_ui.rs` 乱序前移守卫 + `trigger_terminal_reconnect` 活会话禁权/双击保护，复核 `APPROVED: 0 issues`。`main` 预检 `#49855664107` 一次全绿（`909 passed, 0 failed, 44 ignored`），推送 `v0.2.31` 标签后 `#49856444687` 4/4 全绿发布 5 份正式资产并补全中文 Release Notes。真机 Windows 装包后待实测 XAML Islands 独立终端窗、DPAPI 自动解锁、GDI 私有字体热加载与无头降级/热升级交互。

### 2026-12-16 · Windows 单应用窗口「macOS 端不支持虚拟屏」与「被遮挡误击其他应用」三仓全链修复（Core `v0.2.86` + Win `ee4e9d1` + macOS `08958fa`）

- **根因链路**：
  1. **问题一（虚拟屏不支持）**：① Windows 被控端 `rc-platform-win` 依赖 Parsec VDD 处于 `Ready` 才上报 `supports_window_virtual_display = Some(true)`，未装驱动、无权限或旧版 `rc-daemon` 不认识 `vdd-status` / 管道异常时 `rc-vdd-win` 直接返回 `Unavailable` 且无本地回退；② `rabbitcontrol-core` `HostWindowModeState::new` 仅在建连瞬间快照一次 `effective_caps`，会话中途驱动就绪后整条会话锁死 `Some(false)`；③ `rabbitcontrol-macos` 收到 `Some(false)` 后直接静默隐藏切换组，用户无从得知原因。
  2. **问题二（被遮挡点击穿透到其他 App）**：① WGC `CreateForWindow(hwnd)` 离屏采集被遮挡目标窗，而 `SendInput` 按全局 Z 序命中最顶层窗；② `focus_window` 与 `input_router` 仅调裸 `SetForegroundWindow(hwnd)` 且丢弃返回值，后台无窗代理 `rc-host-agent.exe` 受 Windows Foreground Lock 拦截静默失效；③ `WinWindowInputRouter` 缺失点击前遮挡检测与拦截防线；④ 遮挡窗为提权任务管理器时，`rc-input-win/src/worker.rs` 的 UIPI 探测自动经 `SYSTEM` `desktop-helper` 穿透注入，反向精准点击任务管理器。
- **4 项分步落地 + 逐项对抗评审 + 跨仓独立终审（零锁竞争/死锁/风暴/阻塞/乱序）**：
  1. **Item 1（`rabbitcontrol-core` `v0.2.86` `2b5daa1`）**：`crates/rc-client-core/src/{window_platform.rs, host_bridge/window_mode/{mod.rs, platform_ops.rs, poll_and_audio.rs, dispatch.rs}, host_bridge/tests/window_vd_refresh.rs}` 新增 `WindowPlatformHooks::refresh_window_virtual_display_support()` 默认钩子，在 `PlatformOpsWorker` `ListApps` 后台线程无阻塞探测（含 `catch_unwind` 与陈旧 `generation` 短路），以单调 `vd_cap_epoch` + `window_virtual_display_id.is_some()` 阻止旧探测覆写 `ensure_window_virtual_display()` 的 `Some(true)` 对账。评审拦截 T0/T1 乱序降级与活跃虚拟屏降级，复审 `PASS`。
  2. **Item 2（`rabbitcontrol-win` `00438e2` + `2e422a7`）**：`crates/rc-appcore/src/{daemon_ipc.rs, daemon_ipc_tests.rs}` 提升 `VDD_STATUS_TIMEOUT_MS=2500`，严格按 `unknown variant \`{op}\`` 区分旧版 `rc-daemon` 兼容回退，同时强制 `vdd-install-driver`/`vdd-uninstall-driver` 遇旧版守护服务拒绝回退并提示升级重启；`crates/rc-daemon/src/main.rs` 未知子命令改为退出码 `2`；`crates/rc-vdd-win/src/{lib.rs, lib_tests.rs}` 落地 `DaemonProbeResult`、`CachedStatusEntry`（错误结果 1 s 短 TTL 防风暴）、`STATUS_PROBE_SEQ` 防慢探针乱序覆写与锁外 `refresh_available_fast()`；`crates/rc-ui/src/app/pages/settings_page.rs` 修复 `PermissionDenied` 含升级提示时的文案冲突。评审拦截驱动安装旧守护回退与 `Denied`/超时风暴，复审 `PASS`。
  3. **Item 3（`rabbitcontrol-win` `e785e66` + `ee4e9d1`）**：新增 `crates/rc-platform-win/src/window_mode/{focus_guard.rs, focus_guard_tests.rs, cursor_restore.rs}` 并升级 `input_router.rs` / `mod.rs`（所有生产文件均 ≤ 1,100 行，`rc-input-win` 零改动）：实现边界精确映射（消除 1 px 邻窗溢出）、三层安全抬窗（Tier 1 异步 `HWND_TOP` + `SetForegroundWindow`；Tier 2 10 ms `SendMessageTimeoutW(WM_NULL)` 防死锁检查 + RAII `ThreadInputAttachGuard` + 异步 `HWND_TOP`；Tier 3 仅非置顶目标与非置顶遮挡源下同步 `HWND_TOPMOST` + RAII `TransientTopmostGuard`）、自顶向下 4096 步 fail-closed 遮挡探测（`GetWindowRect` 预过滤、惰性 `OpenProcess`、仅对 `Progman`/`WorkerW` 放行圆角容差、0 ms 拦截置顶遮挡窗）、物理屏被遮挡跳过 `MouseMove`、点击/滚轮前缀光标对齐、`note_pre_inject_cursor` 严格滞后至放行前、跨窗配对松键清理且永不吞全局按住键、被抑制修饰键防半截组合键、`VirtualDisplay` 冷启动 `SW_SHOWNOACTIVATE`。评审拦截 10 px 边缘误击、120 Hz `OpenProcess`/DWM 风暴、跨窗抑制修饰键卡死与冷却绕过，复审 `PASS`。
  4. **Item 4（`rabbitcontrol-macos` `08958fa`）**：`crates/rc-ui/src/window_mode/{mod.rs, events.rs, commands.rs, extra_tests.rs}` 新增 `auto_list_apps_requested_for_gen` 杜绝二次 `Capabilities` 触发 `ListApps` 乒乓循环；`crates/rc-ui/ui/assets/{js/app-window-picker*.js, css/app-window-picker.css}` 在 `supports_window_virtual_display === false` 时展示只读「仅物理屏」徽标与静默说明横幅（保持原切换组隐藏与拦截，`watchOnly`/`connecting` 隐藏），恢复支持时自动清除 `vd_unavailable` 横幅；同步补齐 `tests/window_picker_scheme_ui.rs` 与 `docs/MACOS_CLIENT_CAPABILITIES.md`。评审拦截未定义 CSS token 并修复为 `--fill-off`/`--stroke-hover`，复审 `PASS`。
- **CI 踩坑与验证闭环**：
  - `Core CI #49809100098` 首跑 `Core (macos-latest)` 在 GitHub 公共队列排队满 15 分钟零步骤取消，重跑 `--failed` 后 7/7 全绿；`v0.2.86` 双平台媒体联动与 `Finalize Core Release #49816382380` 全绿发布并补全中文说明。
  - `rabbitcontrol-win` 的 `ci.yml` 仅监听 `tags: v*`、`pull_request` 与 `workflow_dispatch`，主动触发 `workflow_dispatch` 捕获 2 处 `clippy::manual_inspect`（`2e422a7`）与 1 处 `clippy::type_complexity`（`ee4e9d1` 抽取 `ClickTargetReady`），最终 `#49817471046` `fmt + clippy -D warnings` 与 `test`（**881 passed, 0 failed, 44 ignored**）双绿。
  - `rabbitcontrol-macos` 本地全量 `nextest`（**779 passed, 0 failed, 35 skipped**）+ 4 doc-tests 与云端 `macOS CI #49809140555` 全绿。真机 Windows 装包后待复验 Parsec VDD 热就绪与任务管理器遮挡拦截交互。

### 2026-12-16 · Windows v0.2.30 修复未解锁（锁屏 / UAC / 登录前）开启隐私屏误报「被控端不支持」并实现解锁后自动展示（`c860549`）

- **根因链路**：
  1. `rabbitcontrol-win/crates/rc-win32core/src/privacy_curtain.rs` 的 `set_privacy_curtain()` 在 OS 构建号门控之前硬拦截 `is_prelogin_mode() || is_secure_desktop_or_locked()` 并直接 `clear_privacy_curtain()` + `return Err(...)`；
  2. `rabbitcontrol-core/crates/rc-client-core/src/host_bridge/session_loop/display_ctrl_features.rs` 将 `platform::set_privacy_curtain()` 返回的任何 `Err` 统一映射为 `PrivacyState { mode: "off", supported: false }`，控制端收到后弹出并显示「被控端系统暂不支持物理防窥幕布」（且连接时自动补发历史偏好会立刻触发）；
  3. 由于锁屏时提前报错退出，幕布线程未启动且 `st.visual` 未保存，既有 `WTS_SESSION_UNLOCK` 回调无法在解锁后展示隐私屏。
- **3 项分步落地 + 每项 6 维并发安全独立评审 + 全量终审（零锁竞争/死锁/风暴/阻塞/乱序）**：
  1. **Item 1（`rc-win32core/src/{power.rs, power_tests.rs, lib.rs}`、`rc-capture-win/src/dxgi.rs`）**：将 `SECURE_DESKTOP_CACHE` 高 62 位从 1 ms 粗粒度升级为 1 µs 单调时间戳（`SECURE_DESKTOP_CACHE_US = 50_000`），CAS 护栏收紧为 `now_us <= prev_ts_us` 杜绝同毫秒慢线程旧值回写污染缓存；新增并导出 `is_secure_desktop_or_locked_fresh()`，统一收口 `dxgi.rs` 4 处冷路径兜底复检；将 `power.rs` 原内联测试外拆至 `power_tests.rs` 并补全单调 CAS 防乱序单测（评审 R1 拦修 P1 同毫秒竞态 + 2 P2 → 复审 `PASS`）。
  2. **Item 2（`rc-win32core/src/{privacy_curtain_state.rs, privacy_curtain.rs, privacy_curtain_tests.rs}`）**：新增零 `unsafe` 纯逻辑模块 `privacy_curtain_state.rs`，固定入口顺序 `off → OS >= 10.0.19041 → --prelogin 零窗口 Ok(()) → UI 线程`；修复 `rects_match_existing(&[], &[])` 空切片短路漏洞（P0-1）；新增 `window_excludes_from_capture`（精确判等 `GetWindowDisplayAffinity == WDA_EXCLUDEFROMCAPTURE.0`，防 `WDA_MONITOR` 误判）覆盖新建回读与全路径复用校验，亲和性失效时先销毁旧窗防 fail-open（评审 R1 拦修 P1-1 + 2 P2 → 复审 `PASS`）。
  3. **Item 3（`rc-win32core/src/{privacy_curtain.rs, privacy_curtain_state.rs, privacy_curtain_visual.rs, privacy_curtain_paint.rs, privacy_curtain_tests.rs}`）**：外拆纯视觉模块 `privacy_curtain_visual.rs`（零 `unsafe`，185 行）与 GDI 绘制模块 `privacy_curtain_paint.rs`（231 行），将 `privacy_curtain.rs` 压至 1,096 行（≤ 1,200 行红线）；落地 `CurtainArmState` 双层状态机（锁屏+熄屏短路待激活，其余优先 `Default` 桌面预置实现解锁 0 ms 零闪屏，遇无物理屏或锁屏态瞬态失败平稳转入待激活态并返回 `Ok(())`；监听 `WTS_SESSION_UNLOCK | WTS_CONSOLE_CONNECT | WTS_REMOTE_CONNECT` 与 `WM_DISPLAYCHANGE` 及 250 ms 有界轮询，稳态 0 Hz 零唤醒，无物理屏 5 s 停表保 `visual`，已解锁恢复遇 `Win32` 错误 2 s 耗尽严格 fail-closed 清理）（评审 R1 拦修 2 P2 + 2 附注 → 复审 `PASS`）。
  4. **全新独立全量终审**：再拦截 3 处 1 行级 P2 边界缺陷（`GetMessageW(...).0 > 0` 防 `-1` 错误死循环、`ready` 改为零容量 `sync_channel(0)` 彻底杜绝初始化超时孤儿线程、`reconcile_background_on_ui_thread` 成功分支对齐 `locked ||`），修复后终审签核 **`PASS: 0 P0 / 0 P1 / 0 P2`**。
- **发版验证**：`rabbitcontrol-win` `v0.2.30`（`c860549`）推送后 `Windows CI & Release #49749918075` 4/4 全绿（`869 passed, 0 failed, 44 ignored`），5 份正式资产已发布并补全结构化中文 Release Notes；真机锁屏/解锁/登录前隐私屏表现待装包实测确认。

### 2026-12-16 · Windows 端卡键/失焦/系统快捷键钩子/沉浸全屏与单应用窗口全链路修复（Core `v0.2.85` + Windows `v0.2.28` 双仓正式发版）

- **背景与目标**：承接 `TokenBoom/rabbitcontrol-win#42`（按 `Win` 键后被控端键盘失灵）与 `TokenBoom/rabbitcontrol-win#43`（升级 Core 接入被控端 `release_all_held`），沿 Windows 被控端与主控端 6 条输入链路系统化排雷，采用「6 项分步实现 + 每项独立对抗评审至 `ZERO_ISSUES_FOUND` + 全量跨项终审至 `ZERO_ISSUES_FOUND`」后双仓正式发版。
- **逐项落地与对抗评审拦截闭环**：
  1. **Item 0 — `rabbitcontrol-core` `v0.2.85`（`af566e5`）**：`crates/rc-session/src/host_session/control.rs` 处理 `ControlMessage::ControllerMeta` 在 `SessionState::Streaming` 期间切入只读观看（`!was_watch_only && now_watch_only`）时调用 `self.cfg.injector.release_all_held()`；新增 `host_releases_held_inputs_on_watch_only_transition_once` 单测。
  2. **Item 1 — Windows 被控端（`rabbitcontrol-win` `rc-input-win` + `rc-platform-win`）**：新增零 Win32 纯逻辑 `crates/rc-input-win/src/held_state.rs`（`HeldInputState` / `MAX_HELD_KEYS=128` / 排除锁存键 / 单批 LIFO 释放 / `via_helper` 追踪）、`helper_client.rs` 短超时 `urgent` 通道（`Drop` 零重连阻塞）、`worker.rs` 带外高优先级 `ReleaseAllHeld` 槽 + `push_bounded` 保护队尾与溢出淘汰分级 + `SasKeyTracker::reset()`；`crates/rc-platform-win/src/window_mode/input_router.rs` 落地 `WindowHeldRouterState`（跨窗松键全表清账、空条目裁剪、目标窗关闭后仍放行松键、`release_all_held_inputs`、`remove_window_state`）。评审 2 轮修清 `SetScreenBounds` 尾合并/溢出清缓存、`protect_tail` 防自淘汰、跨窗幻影按压等缺陷。
  3. **Item 2 — 主控端常规会话窗口（`crates/rc-ui/src/{app/held_input.rs, ui/shell.rs, ui/session_window.rs, app/session_pointer/mod.rs, app/pages/session_view.rs, app/mod.rs}`）**：统一 `normalize_win_scancode` 与 `DesktopHeldInputState`（直接复用 `rc_input::batch::modifier_bits` 8-bit 线协议位序）；补齐 `WM_ACTIVATE(WA_INACTIVE/minimized)` / `WM_KILLFOCUS`（`IsChild` 排除 XAML `InputSite`）/ `WM_CANCELMODE` / `WM_ENTERSIZEMOVE` / `WM_ENTERMENULOOP` FIFO 释放、`MainWindow` `WM_WTSSESSION_CHANGE` 锁屏/解锁与 `UI_WAKE_PENDING` 模态自愈 + `WM_TIMER` 防饿死、全部 7 项浮层打开前松键、裸 `Esc` 退全屏零修饰键校验。首轮评审拦修 8 项缺陷（含修饰位线协议位序、孤立 `KeyUp` 反向条件、`from_hook` 放行、`WM_TIMER` 饿死与 `OsScreenLockChanged(true)` 保留捕获账本），复审 `ZERO_ISSUES_FOUND`。
  4. **Item 3 — 无阻塞系统快捷键钩子（`crates/rc-ui/src/ui/{shortcut_hook.rs, shortcut_hook_test.rs}`）**：实现全程零 `Mutex`、零跨 Win32 借用 `RefCell` 的 `WH_KEYBOARD_LL` 与纯逻辑 `ShortcutHookMachine`；评审 2 轮拦修 9 项深层边界（已吞键连发无条件续吞防先松修饰键导致本机 OS 卡键、`clear_remote_keys` 降级 `forward_up=false` 防弹本机开始菜单、异步 `ReleaseAll` 守卫防抹新按压、高频 `PointerMoved` 切至 `sync_pointer_context_only` 消除 28 COM/move 风暴、`HOOK_INSTALL_FAILED` 熔断 + `DEFERRED_UNINSTALL` 经 `Event::ShortcutHookSync` 回调外安全卸载、已吞修饰键折入 `mods` 及 `last_alt_vk` + `any_alt_release` 防快速 `RAlt` 卡 `LAlt`），终审 `ZERO_ISSUES_FOUND`。
  5. **Item 4 — 沉浸全屏统一 FIFO 重构（`crates/rc-ui/src/ui/{immersive_window.rs, cursor.rs}` + `session_view.rs` + `immersive.rs`）**：移除内联 `ll_keyboard_proc` 与分队列 `poll_events()`，统一经 `Event::Immersive { imm_gen, event }` 共享 FIFO 通道与 `shortcut_hook` 单一 `HOOK_RELATIVE_LOCK` 真值源；去除 `RI_MOUSE_WHEEL` 消除双倍滚轮、`WM_CAPTURECHANGED` 仅释鼠标键零 `(0,0)` 瞬移。评审 2 轮拦修 11 项缺陷（`WM_ACTIVATE`/`WM_SETFOCUS` 交回 `DefWindowProcW` 恢复普通键焦点、相对锁焦捕/竞态与 `ClipCursor` 失败校验、跳过隐藏 `SessionWindow` 浮层、多屏 `in_bounds` 防副屏劫持与 `MOUSE_MOVE_ABSOLUTE` 坐标/边界修正、`WM_INPUT` 校验 `GetForegroundWindow() == hwnd` 防同进程主窗被劫持 + `RIDEV_REMOVE` 注销、隐藏 `SessionWindow` 失焦与活跃沉浸窗隔离、`WTS_SESSION_LOCK` 复位光标隐藏与捕获、静止光标形态即时刷新），终审 `ZERO_ISSUES_FOUND`。
  6. **Item 5 — 单应用窗口按窗账本与内存安全（`crates/rc-ui/src/app/window_mode/{held_tracker.rs, held_tracker_test.rs, remote_window.rs, mod.rs}`）**：落地 `WindowHeldTracker`（真实 8-bit 修饰位 + 5 键鼠标 + 按窗 LIFO）、栈上 `CreateParams` 在 `DefWindowProcW(WM_NCCREATE)` 成功后转移 `Box<WindowUserData>` 消除双重释放与泄漏、短作用域 `with_user_data` 杜绝跨 `DefWindowProcW` 别名 UB、`stream_id` 切流热更新、`post_ui_event` 合并唤醒、5 键捕获、`WM_SYSCHAR` 拦截与 `MapVirtualKeyW` 回落；评审拦修 5 项缺陷（单应用窗获焦就地锁屏自愈 + `on_tick` 前台巡检、`WM_SYSCHAR` 去系统菜单劫持与蜂鸣、`Detach` 尾随动作过滤、`WM_NCCREATE` 失败零泄漏、`upgrade_current_session_to_desktop` 同步 `watch_only`），复审 `ZERO_ISSUES_FOUND`。
  7. **全量跨项终审**：再拦截 3 项跨模块联动缺陷（`os_screen_locked_at` 100 ms 自愈宽限期规避 `SECURE_DESKTOP_CACHE` 50 ms 陈旧 `false` 缓存反转及锁屏期拦截 `SetLockState`、`ImmersiveWindow` 补齐 `WM_SYSCHAR` 去蜂鸣、`focus_stage_keyboard` 同步 `KEY_HOST_FOCUSED`），终审签核 `ZERO_ISSUES_FOUND`。
- **发版与闭环**：`rabbitcontrol-core v0.2.85` 与 `rabbitcontrol-win v0.2.28` 双仓 CI & Release 全绿正式发布并补全中文说明；已关闭 `TokenBoom/rabbitcontrol-win#43` 并在 `TokenBoom/rabbitcontrol-win#42` 留言说明；Windows 实机物理键盘、多屏与锁屏交互体验待安装 `v0.2.28` 实测确认。

### 2026-12-16 · macOS 卡键根因与 14 项连锁缺陷全链修复（Core `v0.2.84` + Apple/Android Media + macOS `v0.2.73` 跨 4 仓正式发版）

- **根因定位（对照 `rabbitcontrol-win#42` 沿 macOS 全输入链路深挖）**：架构上 WebView DOM 输入追踪（`ActiveInputTarget`）与全局单例 `SystemShortcutTap`（`CGEventTap`）割裂：① `main.rs` 窗口失焦先清零 `focused_session_id`，随后 `SystemShortcutTap` 释放合成键时回调读到 `sid=0` 直接丢弃；② `SystemShortcutTap` 无会话所有权绑定、仅合成左修饰键且 `modifier_bits` 中 Ctrl/Shift 位序互换、右 Command 触发幻影左 Command；③ 异步 `sync_shortcut_tap_runtime` 读过期 `win.is_focused()` 形成焦点覆写黑洞；④ `HeldInputTracker` 缺原生 Set-1 扫描码记录且与发送存在跨锁 TOCTOU；⑤ OS 锁屏/应用锁/只读模式/断连重连/窗口销毁存在先关门控或先摘目标再释放的乱序；⑥ 前端存在漏 `Meta` 按下组合键残留、`sendKeyCombo` 并发 Promise 乱序及弹窗/菜单/输入框期间未挂起系统快捷键拦截；⑦ 被控端 `HostSession` 进入 `Detached`/超时/停机/`Drop` 时无 `InputInjector::release_all_held` 兜底，`CgPoster` 未追踪普通键与鼠标按键。
- **5 项分步落地 + 逐项无锁竞争/死锁/风暴/阻塞/乱序评审 + 跨仓终审闭环**：
  1. **`rabbitcontrol-core` `v0.2.84`（`6f46451`）**：`crates/rc-input/src/lib.rs` 为 `InputInjector` 新增默认方法 `release_all_held(&mut self) -> Result<()> { Ok(()) }`；`crates/rc-session/src/host_session/{lifecycle.rs, mod.rs}` 在所有离开 `SessionState::Streaming` 的路径（`on_disconnected`/`check_refresh`/`stop_with`/`Drop`）幂等调用一次 `release_all_held()`；新增确定性单测 `host_releases_held_inputs_on_detached_and_close_and_abrupt_drop`。
  2. **`rabbitcontrol-apple-media` `v0.2.76`（`6db2a32`）& `rabbitcontrol-android-media` `0.2.83`（`4414316`）**：同步锁定 `core v0.2.84` 刷新 `Cargo.lock`，两仓 CI 与 Core 聚合产物（`xcframework` + 16 KB 页对齐 `.so` + ECDSA 签名清单）全部绿灯汇聚至 `core v0.2.84` 正式版。
  3. **`rabbitcontrol-macos` `v0.2.73`（`96edead` + `b1ecc6f`）**：
     - 被控端 `crates/rc-input-macos/src/{plan.rs, injector.rs, bridge.rs, ffi/mod.rs, ffi/tests.rs}`：`CgPoster` 追踪鼠标键（`ClickTracker::held_buttons`）、普通键（上限 32，排除 `CapsLock`）与修饰键，按「鼠标 → 普通键 LIFO → 修饰键」顺序在 `release_all_held` 与 `Drop` 释放。
     - 控制端快捷键拦截 `crates/rc-input-macos/src/ffi/{shortcut_tap.rs, shortcut_tap_tests.rs}`：重构为单一叶子 `Mutex<TapState>`（`owner_sid`、`focused_sid`、`suspended_sid`、8 槽位左右独立修饰键对齐 `rc_input::batch::modifier_bits`、`Vec<u16>` 确定性吞键追踪），`InterceptedShortcutEvent.target_sid` 锁定按下/松开同源会话；新增 `Cmd+W` 拦截与父例外继承；新增含 200 轮并发压测在内的 7 项单测。
     - 控制端状态机与生命周期 `crates/rc-ui/src/state/{held_input.rs, mod.rs, session_sync.rs, tests.rs}`、`commands/{session_controls.rs, mod.rs, session_modes.rs, session.rs, session_dispatch.rs, network_reconnect.rs, devices_security.rs}`、`main.rs`、`permissions/default.toml`：拆出 `held_input.rs`（守住 1,200 行门禁，零 `unsafe`），锁序严格遵守 `Level 4 shortcut_tap → Level 5 input_targets → Leaf held → BoundedInputQueue`，Key/MouseButton 在叶子锁下原子发+记/排空、高频 `MouseMove`/`MouseWheel` 保持零锁；新增 `focus_epoch: AtomicU64` 守卫、`clear_shortcut_tap_focus_if_sid` 与 `set_session_shortcut_tap_suspended` IPC；全路径严格「先释放、后关门控/摘目标」。
     - 前端 `crates/rc-ui/ui/assets/js/{bridge.js, session-state.js, session-input.js, session-menus.js, session-security.js, session-remote-update.js, error-display.js}` + `tests/input_and_terminal_ui.rs`：补齐 `flushMetaChordKeys`、串行 `sendKeyCombo`、`SHORTCUT_CATALOG` 新增 `cmd+w`/`cmd+\``/`ctrl+down`、边沿去重 `syncShortcutTapSuspended`（`focusout` 读 `e.relatedTarget` 规避 WebKit 延迟），合并重复辅助函数将 `session-input.js` 压至 1,186 行通过 CI 1,200 行门禁；同步更新 `docs/MACOS_CLIENT_CAPABILITIES.md`。
- **CI 踩坑记录与下游同步**：首次推送 `96edead` 触发 `macOS CI #49600484267` 捕获 `session-input.js` 1,224 行超 1,200 行硬限，精简至 1,186 行（`b1ecc6f`）后全绿；全量 `macOS CI #49601155539` 首轮遇到既有无关用例 `window_router::hover_tests::cursor_restore_worker_generation_cas_prevents_stale_warp_during_popover_check`（`sleep(20ms)` 调度抖动）偶发失败，重跑后 2/2 全绿；三仓 Release Notes 均已补全中文说明，已为 Windows 下游建立跟踪单 `TokenBoom/rabbitcontrol-win#43`。真机物理键盘 `SystemShortcutTap` 交互仍待安装 `v0.2.73` 后实机复核。

### 2026-12-15 · `rabbitcontrol-win`（`a4df1cf`）根治设置页显卡列表出现多条重复核显 `#1/#2/#3`（IddCx 虚拟显示适配器过滤）

- **根因实证（Windows 测试机 `tUXSwrcZU7v2eL5q`）**：机内仅 1 张 Intel UHD 核显与 1 张 RTX 3080 Ti 独显，但安装了 USB Mobile Monitor（`usbmmidd`）与 GameViewer（`GameViewerIddDriver`）两个 IddCx 间接虚拟显示驱动；它们在 `IDXGIFactory1::EnumAdapters1` 中以 `Flags = 0`、借用 Intel PCI ID 与名称上报，仅靠 `DXGI_ADAPTER_FLAG_SOFTWARE` 过滤会全部漏网并被 `gpu_settings.rs` 编号为 `#1/#2/#3`。经 `D3DKMTQueryAdapterInfo(KMTQAITYPE_ADAPTERTYPE)` 实测：真实核显 `0x11D54` 为 `0x232B`（`RenderSupported=1, IndirectDisplayDevice=0`），两条虚拟显示 `0x1AD4C`/`0x1A8EE` 均为 `0x0342`（`RenderSupported=0, IndirectDisplayDevice=1`）。
- **分步落地与逐项审查（0 缺陷闭环）**：
  1. **新建 `crates/rc-d3d11/src/adapter_filter.rs`**：`OnceLock<Option<D3dkmtApi>>` 一次性从 `System32\gdi32.dll`（`LOAD_LIBRARY_SEARCH_SYSTEM32`）解析 `D3DKMTOpenAdapterFromLuid` / `D3DKMTQueryAdapterInfo` / `D3DKMTCloseAdapter`（零 `Cargo.toml`/`Cargo.lock` 改动、零 UMD 加载不唤醒 D3cold 独显）；编译期 `const _` 锁定 WDK 结构体 ABI 尺寸与对齐；RAII 守卫确保 `hAdapter` 零泄漏；任意异常/缺符号 fail-open 降级；纯函数校验 `RenderSupported=1 && !SoftwareDevice && !IndirectDisplayDevice`（刻意不要求 `DisplaySupported=1` 保留无头卡，不排除 `Paravirtualized=1` 保留 Hyper-V GPU-PV）。
  2. **接入 `crates/rc-d3d11/src/probe.rs`**：抽离纯逻辑 `build_hardware_adapter_descs()`，实现 IddCx/无渲染过滤 + 非零 LUID 去重（合并 `has_outputs`，保留同型号不同 LUID 双物理卡 `#1/#2`），并在 `list_hardware_adapters()`、`probe_adapter_info_by_luid()`、`probe_primary_adapter_info()` 统一接入。
  3. **接入 `crates/rc-d3d11/src/lib.rs`**：`SharedDevice::{find_primary_hardware_adapter, create_for_vendor, create_on_luid}` 统一接入过滤，且 `find_primary_hardware_adapter` 补齐无物理屏首卡回退使三路主卡选择 100% 一致；明确**不过滤** `open_isolated_device_by_luid*` 与 `rc-capture-win/src/displays.rs`，确保虚拟显示器采集（`DuplicateOutput`）完全不受影响。
  4. **单测与实机验证（`crates/rc-d3d11/src/probe_tests.rs`）**：补齐真机位掩码矩阵、IddCx 排首位带输出、旧版 `ui-prefs.json` `ordinal=2` 迁移无感兼容、双同型物理卡 + 同 LUID 去重、无头双卡/纯软件 VM 及实机活检单测；测试机实跑 **`26 passed, 0 failed, 1 ignored`**，仅剩 2 张物理卡。

### 2026-12-15 · 静止画面无损文字锐化 30 Mbps 码率阈值默认策略跨 6 仓全链落地与正式发版

- **根因与产品策略**：结合现场日志（macOS 控制 Windows v0.2.26，两段 15 s 窗口各 59 帧 0 IDR，关锐化后静止快照 24→0 且闪烁消失）与离线复现（2560×1440 / 30 Mbps 下仅 2×16 px 光标闪烁触发 13 次整层锐化清空重贴），落地统一默认阈值策略：目标码率 **`< 30 Mbps`**（严格 `< 30_000_000 bps`，不含 30 Mbps）默认**开启**无损文字锐化，**`≥ 30 Mbps`** 默认**关闭**；用户显式切换一次后持久化 `still_refinement_user_override = true`，后续任意码率/预设联动绝不覆写。
- **6 仓逐项实现与对抗评审拦截闭环（每项独立评审 + 跨 6 仓全量终审均 `0 blockers, 0 warnings`）**：
  1. **`rabbitcontrol-core` `v0.2.83`（`7eadb54`）**：新增 `STILL_REFINE_DEFAULT_OFF_BITRATE_BPS = 30_000_000`、`default_still_refinement_for_bitrate`、`AppPrefs.still_refinement_user_override`、`effective_target_bitrate_bps`、旧 `prefs.json` 迁移与 `sanitize_prefs`（`< 30M` 时 `override=false && enabled=false` 自动晋升为 `override=true` 防重启丢偏好）；评审拦修部分字段 `StreamPrefsPatch` 同步及 `session_bridge` `Resumed` 重连先武装 `pending_still_refine_sync = true` 覆盖在途 Stream A 丢弃与 `pending_desktop_upgrade` 绕过窗口。
  2. **`rabbitcontrol-apple-media` `v0.2.75`（`4f81136`） & `rabbitcontrol-android-media` `0.2.82`（`d6f6e8f`）**：锁定 `core v0.2.83`，分别在 `OpenRequest`/`ConnectReq` 与 `OpenSessionRequest` 暴露 `still_refinement_enabled: Option<bool>` 并回落 30M 默认策略，Android `set_still_refinement_enabled` 异常兜底改为 `unwrap_or(false)`；两仓构建验证后重触发 `Core Release Orchestrator #49517429561` 将最新 `.xcframework`/16 KB 页对齐 `.so` 与 ECDSA 签名 `core-manifest.json` 汇总至 `core v0.2.83`。
  3. **`rabbitcontrol-macos` `v0.2.72`（`07165f5` + `3d5f611`）**：拆分 `emit_still_refinement_pref_to_sessions` / `emit_still_refinement_pref_to_settings`，新增 `save_stream_prefs_to_path_with_prev`、`still_refinement_pref_snapshot`、`resolve_still_refinement_for_desktop_upgrade`；前端引入单调 `stillRefinementOpSeq` 与 `stillRefinementNeedsResync`（精准区分原地重连 `reconnecting → negotiated` 与新句柄 `connecting`/`ended`，以 `state.prefsLoaded` 门控），拆分 3 个辅助函数入 `session-quality.js` 守住 1,200 行 JS CI 门禁，更新 `settings.html` 与 `docs/MACOS_CLIENT_CAPABILITIES.md`，新增独立集成测试 `crates/rc-ui/tests/still_refinement_policy_ui.rs`。
  4. **`rabbitcontrol-win` `v0.2.27`（`802925e`，含 `5e76d00` 原厂硬解优先）**：锁定 `core v0.2.83`，新增 `ActiveSession.still_refinement_enabled` / `SessionLaunchOutcome.still_refinement_enabled` 与 `Chrome.{refine_toggle_suppress, quality_combo_suppress}` RAII 静默设值器 + 实时 `IsOn() != on` 纵深防误触发，拆分 `on_refine_toggled` 与 `apply_user_still_refinement_toggle`，补齐 `upgrade_current_session_to_desktop`、`sync_auto_bitrate`、`MediaResumed` 与 `connect_probe.rs` 的生效码率对齐，同步更新 `view.xaml` 文案。
  5. **`rabbitcontrol-android` `v0.2.14`（`cbd44f3` + `498daf4` + `4ecc33a`）**：新增 `Models.kt` 阈值函数、`InteractionPrefsStore.kt` 迁移与覆盖持久化、纯策略模块 `StillRefinementPolicy.kt` + 单元测试，`SessionManager.kt` 将 `setBitrate`/`setStillRefinementEnabled`（含 `prefsStore.update`）/`upgradeToDesktop`/`media_resumed` 全部串行在 `synchronized(lifecycleLock)` 下，`SessionControlPanel.kt` 绑定 `state.stillRefinementEnabled`，同步升级 `BUNDLED_CORE_TAG=v0.2.83` 与 `versionCode=38`。
  6. **下游同步**：为 `TokenBoom/rabbitcontrol-ios` 创建跟踪单 `#33`；全部 5 个 GitHub Release 均已补全结构化中文 Release Notes。

### 2026-12-15 · `rabbitcontrol-win`（`5e76d00`）默认启用三厂原厂硬解（NVDEC / oneVPL / AMF）+ 运行期 MF 兜底 + `win-caps-v6` 缓存体系重构

- **背景与决策**：基于用户提供的 AMD 真机 AMF 6 组自测结果（2,040 帧 H.264/HEVC/AV1 1080p/4K 与 MF→AMF 全过，0 丢帧 0 乱序 0 尺寸错，P50 `0.33–2.44 ms` / P99 `1.24–6.60 ms`），将 Windows 默认解码策略（`RC_DECODER` 未设 / `auto` / `native`）统一为三厂原厂硬解优先、MF 兜底，保留 `RC_DECODER=mf` 故障排查回退，零改动 `rabbitcontrol-core`。
- **4 项分步落地 + 逐项对抗评审 + 全量终审拦截的关键隐患**：
  1. **解码路由与运行期 MF 兜底（`crates/rc-platform-win/src/{decoder_factory.rs, decoder_factory_tests.rs, lib.rs}`）**：`Auto`/`Native` 统一路由 `[Nvdec/Vpl/Amf, MfHardware]`，新增零锁零 `unsafe` `NativeWithMfFallbackDecoder` 解决 NVDEC/oneVPL 延迟至首帧初始化与 AMF 表面异常期 `decode()` 报错无兜底的隐患；Item 1 评审拦修 4 处细节（MF `Error::InvalidConfig` 归一化 `Error::Decoder` 并在 IDR 重放报错时复位 `waiting_keyframe`、`flush()` 失败改为惰性释放避免关停/`codec_swap` 抢占 `mf::lock_transform_setup()`、`initial_frame_size()` 保护 `0×0`/`1×1`/`<64` 小窗、WARP 硬件加速证据前置守卫）。
  2. **单应用窗口模式统一路由（`crates/rc-ui/src/app/window_mode/pipeline.rs`、`crates/rc-ui/Cargo.toml`）**：移除硬编码 `MfDecoder` 接入 `rc_platform_win::create_decoder_on_device` 消除无微软商店扩展时窗口模式 HEVC/AV1 黑窗；Item 2 评审拦修 5 处隐患（建解码器失败与连续 3 次硬错熔断防 IDR 风暴、首帧 IDR 返回 `Nothing` 防 P 帧死锁、固定 1280×720 中性声明尺寸、`WindowStreamHub::drop` 原子 `shutdown` 快速中断防 UI 线程 join 阻塞与 DXGI 死锁）。
  3. **三厂对称探测与原厂命中短路 MF（`crates/rc-platform-win/src/{codec_evidence.rs, media_caps.rs, codec_evidence_tests.rs, media_caps_tests.rs}`）**：解除 AMD `Auto` 探测限制，原厂命中即按 `decode_ladder` 封顶直接入表并跳过 MF+DXVA 探测；Item 3 评审拦修 `0×0` 非法命中短路与 `codec_evidence.rs` 分支 2 尺寸封顶一致性。
  4. **缓存代次 `win-caps-v6`、策略隔离、自愈与跨进程并发加固（`crates/rc-encode-win/src/router.rs`、`crates/rc-platform-win/src/{media_caps.rs, probe_runner.rs}`、`crates/rc-cli/src/cmd/{probe_caps.rs, mod.rs}`、`crates/rc-host-win/src/{engine.rs, ipc_server.rs}`、`crates/rc-ui/src/{biz/session_codec_choice.rs, app/pages/gpu_settings.rs}`）**：`Auto`/`Native` 共享规范键 `{drv}|win-caps-v6`，诊断覆盖追加 `|enc=...|dec=...` 隔离键且不写 `v6*.json`/不发 `ReloadMediaCaps`，透传 `rc-cli probe-caps` 退出码；Item 4 与全量终审拦修 8 处并发/锁/乱序缺陷（双进程冷启动 12 s 被动等待 + 磁盘优先防误触 Core `permanently_fallback`、`has_valid_current_epoch_cache` 副卡与 `--prelogin` 迁移保护、DXGI 移出 `io.lock` + 交互式 150 ms 短锁、`sync_core_caps_after_win_cache_hit()` 竞态自愈重试 + `clear_forced_reprobe_pending()` 消双锁、`save_caps_to_core_cache()` 严格 fail-closed、`CAPS_GENERATION` 世代守卫根治旧卡探测/并发重载覆写 `CAPS` 与 `LAST_FAILED_PROBE_US`、以及释放 `ctx.engine` 锁后经独立 `GPU_PREFS_RELOAD_LOCK` 串行收敛连续切卡）。

### 2026-12-15 · 补充核验 Windows 静止无损锐化与文字闪烁

- 更正前次“全链修复”结论的范围。此前 `rabbitcontrol-win/crates/rc-platform-win/tests/desktop_flicker.rs` 验证的是编解码回环。已安装的 v0.2.26 包含编码器改动，锁定的 Core v0.2.82 未包含后续 `0e069a0`。本次实测出现闪烁的对照窗口没有发出关键帧。
- `rabbitcontrol-core/crates/rc-client-core/src/still_refine/receiver.rs` 按局部静止时间选择补丁，`session_bridge/session_loop/tick.rs` 在动态帧显示后清空整层。局部更新可造成反复叠加与清空。macOS 的 `crates/rc-render-macos/src/shader.rs` 对视频采用线性采样、补丁采用最近邻采样，缩放影响尚未量化。
- macOS 交叉构建独立探针，Windows 仅运行预编译测试。沿用 Windows 仓 `tests/support/sample_doc.txt`，前三行改为黑字、蓝色代码、红色批注，从 (172,144) 起按行取样。比较首帧、第 32 帧和同源 BGRA 图片经 QOI 分块还原的结果。稳定后彩色字的改善比黑字明显。产品开关和默认策略待定，未改应用代码。

### 2026-12-15 · `rabbitcontrol-win v0.2.26` 正式发版（DXGI `ACCESS_LOST` 670 ms 冻结与「远端屏幕已熄灭，正在唤醒…」误报根治，0 行改 Core）

- **用户现场根因定位**：分析用户 `v0.2.25`（AMD AMF H.264 2560×1440@60fps P2P）`agent.log` 发现每 ~4.96 s 出现一次 `DXGI_ERROR_ACCESS_LOST`，每次真实冻结 `664–669 ms` 后才经 `DuplicationSource::new()` 一次重建成功并出首帧（无 `WARN 重建 duplication 失败`）。根因在于 `crates/rc-capture-win/src/dxgi.rs::DuplicationSource::rebuild()` 未先释放旧 `IDXGIOutputDuplication` 即在同一 `output + device` 上调用 `DuplicateOutput`、未检验 `IDXGIFactory1::IsCurrent()`，且回退 `*self = Self::new(...)` 先建新再放旧；导致原地重建连续 3 次 0 帧即再次 `ACCESS_LOST`（白挨 `25 + 50 + 500 = 575 ms` 退避后才由 `HandoverToPipeline` 释放旧源触发整源重建），期间 `HostPipeline` 进入 `capture_suspended = true` 令 Windows 控制端 `biz/session.rs::host_screen_hint` 直接误报「远端屏幕已熄灭，正在唤醒…」。
- **三项纯 Windows 改造与两轮对抗评审（R1 1 P1 + 3 P2 → R2 `ZERO_ISSUES_FOUND`）**：
  1. `crates/rc-capture-win/src/dxgi.rs`：`DuplicationSource.duplication` 改为 `Option<IDXGIOutputDuplication>` 并调整字段顺序使子 COM（`duplication`/`relay`/`done_query`）早于父设备析构；`rebuild_in_place()` 先清 `duplication`/`relay` 并检查 `IDXGIFactory1::IsCurrent()`，失败时先 `drop` 旧源再调用 `DuplicationSource::new()`；`rebuild()` 遇 0 帧/不稳定失败或 `DisplayChanged`/`DeviceRemoved` 直接整源重建；修复 `CaptureSource::Suspended` 误判 `SessionLocked`。
  2. `crates/rc-capture-win/src/dxgi_recovery.rs` + `dxgi.rs`：新增 `SilentHealGate`（2 s 冷却 + 独立 5 s 日志折叠 + 排除熄屏/锁屏/安全桌面/登录前/0 帧）在正常桌面首轮 `ACCESS_LOST` 静默自愈（同分辨率不触发 `capture_suspended`；分辨率变化置 `silent_healed_resolution_pending` 避免 `rebuild()` 二次销毁重建）；R1 拦修「每出 1 帧就 `ACCESS_LOST`」病态抖动绕过退避风暴，加固 `RecoveryBackoff`（1 s 不稳定窗 + `>= 3` 帧稳定才归零失败计数 + 不重置 5 s 日志折叠窗 + `should_log_recovery_first_frame` 独立折叠），补充冷路径诊断字段（`power`/`factory_current`/`prev_frames`/`recovery_ms`/`path`/`attempts`）。
  3. `crates/rc-ui/src/{biz/session.rs, app/mod.rs, app/pages/session_view.rs}`：未锁屏挂起文案改为中性「远端画面已暂停，正在恢复…」；新增单线程无锁 `HostScreenHintTracker`（锁屏 0 ms 即显、未锁屏 1 s 防抖、锁屏切换 `true→false` 刷新自愈宽限、500 ms 门控连续 2 次活跃 HUD 自愈清除，覆盖重连/纯工具/热升级/取消连接/关闭会话全部清零路径）。
- **验证与发布**：本机 `x86_64-pc-windows-gnu` 全仓 23 crate `fmt + clippy -D warnings` 0 警告、`dxgi_recovery` 5/5 + `HostScreenHintTracker` 2/2 逻辑单测全绿；提交 `944a2fa` 并打标 `v0.2.26` 推送，`Windows CI & Release #49496561693` 4/4 全绿（**`805 passed, 0 failed, 44 ignored`**，含既有 `4e2a4ca` NVENC/oneVPL 稀疏文字恢复改进），正式发布 5 份资产。用户 AMD 机器 5 秒周期 `ACCESS_LOST` 外部诱因待安装 `v0.2.26` 后结合诊断日志进一步定位。

### 2026-12-15 · Windows HEVC / AV1 应用目录解码器来源实测

- 父工作区本地诊断 `codecs/origin-probe/`，macOS 交叉编译 x86_64-pc-windows-gnu，经 Termark 在指定 Windows 机器上分进程运行。两份系统解码器和对应应用文件的 SHA-256 分别相同，仅看哈希无法区分。探针在激活及出帧后读取同一 IMFTransform 的 ProcessInput、ProcessOutput 所属模块绝对路径，再验证哈希和测试图亮度。对照记录见本地 `results/{matrix,control,adjacent}.log`。
- `rabbitcontrol-win/crates/rc-win32core/src/mf.rs` 的系统枚举路径即使有同目录 DLL 和 WinRT 应用清单仍选中 WindowsApps。探针加清单后，MFCreateMediaExtensionActivate 或 RoActivateInstance 按类名显式激活均选中应用目录并正确解码。仅为独立验证，未改 `crates/rc-decode-mf/src/lib.rs` 或产品清单。若集成，需同时覆盖探测进程和会话进程。未安装扩展的系统、持续硬解及性能另验。

### 2026-12-15 · Windows 被控端 HEVC / H.264 静止文字闪烁修复（`rabbitcontrol-core` + `rabbitcontrol-win`）

- **Phase 0–1（`rabbitcontrol-core` `rc-session` / `rc-client-core`）**：
  - `HostSession` 与 `ClientSession` 补齐单线程零锁分原因 IDR 统计（`DecoderNeedKeyframe` / `WatchdogStall` / `ReconnectRecovery`、静屏抑制、实际武装与重试），1 Hz 调试日志 `[1S HOST]` / `[1S CLIENT]` 输出分桶字段。
  - `DeliveryTracker`（`crates/rc-session/src/watchdog.rs`）记录最近 8 帧的 `wire_seq: Option<u16>` 并提供 `verify_contiguous_tail_from(ack_seq, allow_seq_fallback)`，严防多窗口共享 `frame_seq` 跳号误判，同时兼容不带 `HAS_WIRE_SEQ` 的旧端；`IdrController` 新增 `suppress_watchdog_retries_on_contiguous_frame()`，收到严格连续健康 P 帧时冻结 `InFlight` `WatchdogStall` 的 100 ms 重试风暴（1 s 过期回 `Idle`，高优先级升级立即解冻），保留在途 `IdrAck` 正常消化（100% 守住 `p0_1_late_watchdog` 6/6 黄金契约）。
  - `ClientSession` 新增 `confirmed_static_tail: Option<(FrameSeq, u32)>`，首帧仍守 500 ms 门槛，静屏 `IdrAck` 确认后同一尾帧退避 2 s 复探（永不锁死），任意新帧/分片/用户输入（含 `flush_pending_urgent_tx_counting`）/`request_idr`/`request_idr_now`/重连立即清空；`HostSession` 拆出 `idr_requests_armed()`（守住 `p0_1_unsent_watchdog` 对 `idr_requests_forwarded()` 的语义契约，排除已武装的非透传重复 `WatchdogStall`，并同步纳入 `request_idr_on_path_switch()`）供 `io_pump.rs` 控制 `still_refine` 暂停窗口。
- **Phase 2A（`rabbitcontrol-win` `crates/rc-encode-vpl`）**：
  - `desktop_brc.rs` 新增纯时间间隔多帧稀疏累积（`66 ms..250 ms` 且 `>= 2×` 标称帧周期），且仅设置 `allow_hevc_reset = false` 喂给 H.264 `AvcCredit`（真机实测证实 6 fps 下对 HEVC 调用 `MFXVideoENCODE_Reset` 会反向拉低清晰度 7–15 dB）；`probe_vpl` 与 `initial_brc` 零改动。
- **Phase 2B（`rabbitcontrol-win` `crates/rc-encode-nvenc`）**：
  - 新增 `desktop_brc.rs` 与 `engine.rs` 双态调度：真机证实 NVENC `ULTRA_LOW_LATENCY` CBR 忽略 `initialRCQP` 与 `lowDelayKeyFrameScale`，而仅放大 VBV 时 165 fps 仅用 ~1/3 预算（`54/69 KB`，`31.7/31.3 dB`）；在单帧稀疏 `nvEncReconfigureEncoder(resetEncoder=true, forceIDR=true)` 期间以 H.264 160 KB / HEVC 224 KB 为 VBV 硬上限，并将临时码率锚定并裁剪在 ITU-T H.264 High Profile（`NV_ENC_H264_PROFILE_HIGH_GUID` 1.25×，含 L3.0）与 H.265 Main Tier（含 L3.0/L3.1 `33_177_600`）同 Level 码率上限内（若上行 BWE 已跨过初始 Level 上限则跳过 Reset），真机实证 VPS/SPS/PPS 逐字节零变化（成功拦截此前 HEVC 98.56M 超过 L5.2 Main Tier 60M 触发 `general_tier_flag` 翻高的隐患）。
  - 稀疏 IDR 提交后立即挂起 `pending_restore_single_vbv`，经 `wants_idle_drain_for_pending_update()` 配合 `recv_encoded()` / `flush()` 立即走标准 `ops.reconfigure` 无重置还原真实码率与单帧 VBV（防 2-deep 高刷异步流水线饿死还原，且还原失败时直接毒化会话重建，杜绝硬件卡死高码率）；保留 `probe_nvenc_with_device`、`WIN_ENCODER_CACHE_EPOCH` 与 `Codec::Av1` 零改动。
- **遗留闭环与临时清理**：上一轮排查记录中的「缺少请求原因分桶」「两卡低更新率恢复帧变糊」均已闭环；测试机上 `rc-fix-vpl-idr.exe` 与 `rc-fix-flicker.exe` 已按 SHA-256 校验清除。

### 2026-12-15 · 跨仓视频编解码机制重构与正式发布（`Core v0.2.82` / `Apple Media v0.2.74` / `Android Media 0.2.81` / `Win v0.2.25` / `macOS v0.2.71`）

- **核心产品与架构改造**：
  - **Core（`rabbitcontrol-core` `a2dcd91` / `v0.2.82`）**：移除自动编解码选路中的运行期性能评分耦合，严格按 **`AV1 > HEVC > H.264`** 从双端均具备硬件编码与硬件解码能力的候选中自动选取；画质模式（`CodecSelectionPref`）仅作用于静帧无损锐化与码率/延迟偏好，不再改变编解码顺序；`ClientCodecChoiceState::build_snapshot` 对 3 项编解码做稳定分区排序（双端硬编硬解可用项前置、不支持项 `selectable=false` 沉底，均按 `AV1 > HEVC > H.264`），移除 `LowPerformance` 输出；新增 `host_bridge/session_loop/codec_choice_auto.rs` 与 `session_bridge/codec_choice_legacy.rs`（守住单文件 ≤1,200 行红线），支持双端无任何硬编/硬解组合时以 **H.264 软编/软解（`require_hardware=false`、≤1080p）** 末位兜底并在硬能恢复后自动回升（`upgrading_from_sw`），同时修复 `RC_DISABLE_CODEC_CHOICE_V1=1` 永久 `Probing` 缺陷与 `StreamRebuildOutcome.actual_require_hardware` 去重键（`(codec, res, fps, require_hardware)`）。
  - **Windows（`rabbitcontrol-win` `6866dfb` / `v0.2.25`）**：移除运行期 12 帧噪声编码跑分、16 帧 MF 突发测速与 60 帧内嵌 `.rcps` 解码基准（删除 `probe_streams*` 与 3 个 `.rcps` 样本，保留 `rc-cli` `hw-loop`/`decode-selftest`/`conv-bench`），改为同卡 NVENC/oneVPL/AMF 驱动查询 + MF 零帧硬件 MFT 探针与 DXVA 档位上限查询；升级缓存至 `hardware-caps-win-v5` 并自动清理 `v2/v3/v4` 旧缓存，`is_default_auto_routing()` 同时校验 `RC_ENCODER == Auto && RC_DECODER == Auto` 防非 Auto/AMF 污染缓存；`decoder_factory.rs` 在 `Auto` 下 MF 硬解优先并支持同卡 NVDEC/oneVPL 回退（严禁 AMF 进入 `Auto`）；UI 菜单（`session_codec_choice.rs` / `session_chrome.rs`）移除「自动选择」，3 项支持前置/不支持禁用沉底并按活跃编码直接勾选，全部禁选时展示「当前使用 H.264（软件兼容模式）」；终审抓出并修复 `notify_host_agent_reload_media_caps_async` 双原子丢唤醒 TOCTOU，改为短临界区 `Mutex<ReloadCoalesceState>` + 原子撤防 `PanicResetGuard`。
  - **macOS（`rabbitcontrol-macos` `8ec7115` / `v0.2.71`）**：`rc-encode-vt` 推广零帧无锁代际硬编探针至 HEVC + H.264 双槽（支持 `LLRC=true→false` 回退），新增 `VtEncoder::new_with_hardware_policy` 允许仅 H.264 在 `require_hardware=false` 走 `videotoolbox-sw` 末位兜底（与全屏 E6 缓存及 `VT_AVE_BOOST_EXPECTED_FPS_LADDER` 严格隔离，`capabilities().hardware` 诚实报 `false`），`rc-host-agent/host_lifecycle.rs` 磁盘重载同步刷新双槽探针缓存；前端 `session.html` / `session-codec-choice.js` 移除 `#opt-codec-auto`，改用 `#codec-option-list` + `appendChild` 零 `.innerHTML` 动态重排并跨重排保持 WKWebView 焦点，同步对齐 `pending_frame` 空态、`unavailable` 空勾选、`fallback` 单一去重键与全禁用软件兼容提示；同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md`。
- **发版与下游联动记录**：严格按 `Core v0.2.82` → `Apple Media v0.2.74` & `Android Media 0.2.81` → `Windows v0.2.25` & `macOS v0.2.71` 顺序完成无 `[patch]` 验证与云端全绿发版，全部 Release 已回填结构化中文更新说明，并向移动端提适配 Issue：`TokenBoom/rabbitcontrol-ios#32`、`TokenBoom/rabbitcontrol-android#69`。

### 2026-12-15 · Windows 低更新率下静止文字闪烁排查

- `rabbitcontrol-win/crates/rc-platform-win/tests/desktop_flicker.rs` 复用 `tests/support/desktop_text.rs` 的内存中文文档，与 `crates/rc-encode-vpl/tests/desktop_idr.rs` 共用读回方法。macOS 用 MinGW 交叉构建，Windows 只运行预编译测试程序并传入 `--ignored --test-threads=1 --nocapture`。仅测量区外的光标变化，不走网络和无损补丁。仅切换恢复 IDR 即复现反复波动，第二次恢复前后 NVIDIA HEVC 从 30.84 降至 22.44 dB，Intel H.264 从 46.93 降至 33.50 dB，后续 P 帧又逐步恢复。
- `rabbitcontrol-win/crates/rc-encode-nvenc/src/abi.rs` 按标称帧率计算低延迟缓冲。试验中仅扩大缓冲未消除连续恢复劣化，临时调整帧率会改变码流参数集。`rc-encode-vpl/src/desktop_brc.rs` 有 250 ms 稀疏门槛和 950 ms HEVC Reset 冷却，输入节拍改变时效果不同。保留原有弱网和恢复行为。
- `rabbitcontrol-core/crates/rc-session/src/watchdog.rs` 完整帧间隔超过 500 ms 可触发恢复，`host_session/control.rs` 处理请求时若刚发送新画面，可能不满足 450 ms 的静屏抑制条件。`rc-client-core/src/session_bridge/session_loop/tick.rs` 清空静止叠加层及 `host_bridge/session_loop/io_pump.rs` 转发恢复后暂停补丁也可能加重观感。尚需对齐同一会话的请求原因、尾帧与补丁时间线，再决定如何减少多余恢复。本轮只增补诊断和记录。

### 2026-12-15 · `rabbitcontrol-win v0.2.24` 正式发布（设置页编码/解码独立显卡选择与多卡设备池）

- **产品决策与单仓收口边界**：用户确认在 Windows 设置 → 常规 → 画质拆分为 **「编码显卡」** 与 **「解码显卡」** 两个独立下拉框，**不显示「自动」冗余项**，未显式配置或目标卡离线时直接选中并显示当前生效的主显示物理显卡；全流程零改动 `rabbitcontrol-core`（锁定 `v0.2.81`）与 `rabbitcontrol-server`，仅在 `rabbitcontrol-win` 单仓落地。
- **Phase 1–5 逐项实现与并发/防乱序复核闭环**：
  - **Phase 1（`rc-appcore` / `rc-win32core` / `rc-d3d11` / `rc-encode-win`）**：`LocalPrefs` 新增跨重启持久 `GpuSelector`（`encode_gpu`/`decode_gpu`，无开机易变 LUID）与 `pid+time_us` 原子临时文件名；`rc-win32core/src/mf.rs` 新增 `enumerate_hardware_transforms_for_luid`（`MFT_ENUM_ADAPTER_LUID` 仅限硬件编码器，保留解码器通用枚举不滤除 Store 扩展）；`rc-d3d11` 新增纯 DXGI 零唤醒 `list_hardware_adapters`、弱引用 `DevicePool`（全叶子锁、COM 创建与 `Drop` 严格在锁外，切离独显可释放休眠）、单调代次 `DecodeDevicePinGuard` 与引用计数 `EncodeDevicePinGuard`、逐卡 `allow_tearing`；`SessionBudget::for_luid` 按卡隔离硬编并发预算。
  - **Phase 2（`rc-render-win` / `rc-decode-{mf,nvdec,vpl,amf}` / `rc-platform-win` / `rc-ui`）**：移除全局 `ALLOW_TEARING` `OnceLock`；`PanelSurfaceState` 与单应用 `StreamSlot` 显式持有 `Arc<SharedDevice>` 消除中途切卡 TOCTOU；`SessionSurfaceGuard` 持有 `DecodeDevicePinGuard` 并在副卡 SwapChain 失败时自动回退主卡并提示；解码工厂及四家解码器默认入口统一走 `SharedDevice::for_decode()`。
  - **Phase 3（`rc-capture-win` / `rc-encode-{nvenc,mf}` / `rc-platform-win`）**：新增 `FrameRelay`（同卡零拷贝共享纹理 + 跨卡双 Staging `MapGuard` 有界拷贝，静屏/仅光标移动零跨卡搬运）；`DxgiBackend` 与 `WgcWindowBackend` 绑定 `encode_device` + `EncodeDevicePinGuard`（字段置末保证 COM 安全释放顺序）；`rc-encode-mf` 按 `adapter+mft` 隔离拒绝与实测表并接入 LUID 定向硬编枚举，修正 `rebuild_for_bitrate` 保留 `self.shared`。
  - **Phase 4（`rc-encode-win` / `rc-platform-win` / `rc-cli` / `rc-host-win` / `rc-ui`）**：缓存纪元升至 `win-caps-v4`，新增双方向组合指纹（`enc=...|dec=...`）与最多 8 组多卡历史缓存仓（`hardware-caps-win-v4-store.json`）实现 0ms 瞬切；`rc-ui` / `rc-host-agent`（严格排除 `--prelogin`）/`rc-cli probe-caps` 启动与热重载统一应用偏好，并在命中缓存刷新 Core 后立即调用 `media_caps::reload_from_disk_if_present()` 清除 `FORCE_REPROBE_PENDING`。
  - **Phase 5（`rc-ui`）**：新增 `gpu_settings.rs` / `gpu_settings_test.rs` 与 `view.xaml` `EncodeGpuBox` / `DecodeGpuBox`；接入 `LOCKED_CONTROLS` 与 `Action::is_protected_by_lock()`（解锁时保留无硬件卡禁用态）、同步 RAII `gpu_combo_suppress` 杜绝回填回声与锁屏误弹、快速连续切卡 `gpu_reprobe_pending` 合并防丢重探与防风暴、副标题 1s 轻量巡检刷新硬编/硬解摘要与跨卡/离线提示。
- **发布记录**：`31c475a` 推送 `rabbitcontrol-win` `main`，预检 CI `#49448694492`（双绿）与正式标签 `v0.2.24` `Windows CI & Release #49449070011`（4/4 全绿，**`794 passed, 0 failed, 41 ignored`**，5 份正式资产已公开并回填中文 Release Notes）。

### 2026-12-14 · `rabbitcontrol-win v0.2.23` 正式发布（Windows 登录前无人值守被控 + 用户态常驻代理零重连架构）

- **问题根因与单仓收口边界**：`rabbitcontrol-win` 原 `rc-daemon/src/supervisor.rs` 强依赖 `WTSQueryUserToken`，导致重启停在登录界面或注销后无法拉起被控进程上线；同时旧版 `rc-ui` 打开时通过 `GuiOnline` 强制让位后台 `rc-host-agent`，造成托盘开窗必断线重连。本轮严格按 `docs/superpowers/plans/2026-12-14-windows-prelogin-host.md` 仅在 `rabbitcontrol-win` 单仓实施（保持 `rabbitcontrol-core v0.2.81`、`rabbitcontrol-server` 及所有编解码/渲染热路径零改动）。
- **S1–S6 逐项实现 + 独立对抗评审 + 跨模块终审闭环**：
  - **S1（`rc-win32core` / `rc-platform-win` / `rc-appcore`）**：新增 `PRELOGIN_MODE` 进程锁与电源短路、`ConsoleSessionProbe` 与免提权 SCM 探测、`media_caps::probed_or_probe()` 登录前短路、8 并发 `named_pipe_message_pool.rs`（512 KiB `ERROR_MORE_DATA` 分片 + `SQOS=IDENTIFICATION`）、`daemon_ipc_types.rs` / `agent_ipc_types.rs` 脱敏 `Debug` 契约与 `HostRuntime` 收到 `HostUpdate::Stopped` 清理句柄。
  - **S2（`rc-daemon`）**：拆分 `auth_storage.rs` / `auth_service.rs` / `auth_enroll.rs` / `auth_ops.rs` 实现受保护 `daemon-vault` / `service-config` DACL + 重解析点校验、无 AB-BA 死锁 `op_lock -> inner` 凭据单点托管（`op_lock` 绝不跨 `supervisor.stop_prelogin` / 远端登出）、120s 两阶段交还冻结窗与改密立即续证；新增 `desktop_helper/prelogin_gate.rs` 三重零泄露屏障（`PreloginRevoked` 事件 + 非 Default 桌面 + fail-closed `WTSQueryUserToken`）；`firewall.rs` 规则去重与 `teardown` 清理。
  - **S3（`rc-host-win` / `rc-capture-win` / `rc-input-win`）**：新增 `prelogin.rs` 与 `engine_events.rs`；彻底移除用户态 `GuiOnline` 自动让位与 `--gui-pid`，用户态代理永久独占信令与被控；8 并发 `ipc_server.rs`（`ImpersonateNamedPipeClient` + `MAX_CONCURRENT_CONNECTS=2`）与锁外 `run_activation_preflight`；开机断网 `2s→4s→8s→15s→30s` 快速退避 + 联网即醒；被控启动失败/意外停止自动重试与证书续签热刷 mTLS；`sync_host_enabled_to_daemon_async`（RAII `RunningGuard` 单工人合并同步托盘开关至守护）；`tray.rs` / `approval_window.rs` 安全锁定防护与 `dxgi.rs` / `worker.rs` 登录前强锁 `desktop-helper`。
  - **S4（`rc-daemon/src/supervisor*.rs` & `service.rs`）**：实现 `ConsoleState` 有界命令队列状态机、`WTS_REMOTE_CONNECT`/`DISCONNECT` 监听、最小特权 `SE_PRIVILEGE_REMOVED` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 进程派生与 PreLogin→User `SessionSwitching` 平滑交接。
  - **S5（`rc-ui`）**：新增 `biz/daemon_auth.rs` / `daemon_auth_watcher.rs` / `biz/agent_proxy.rs` / `app/pages/proxy_sync.rs` / `reconnect_events.rs`；`Local\RabbitControlGui-s{S}` 单实例互斥、3 模式凭据路由、后台工作线程预取首帧代理快照消除 `open_main()` UI 线程阻塞、500ms 增量同步 + `ProxyQuitWatchdog`、12 项在途关窗守卫、`WM_ENDSESSION` `ENDSESSION_LOGOFF` 分流防注销误写 `ManualStop`，以及两阶段 `auth.json.handoff` 崩溃自愈（4 轮评审修复 18 项问题）。
  - **S6（`rc-ui/src/biz/reconnect.rs` & `installer/rabbitcontrol.iss`）**：落地 8 次 25s `SessionSwitching` 退避重连，并在终审复核中修复接管确认框（`open_takeover_prompt` 经 `stage_close_action(false)` 完整收尾并保留 `pending_tool_tab`）与 `Action::SessionRetryNow` / `pending_reconnect_tick` 残留竞态；修正卸载脚本顺序（`net stop` → `taskkill` → `teardown --purge`）。
- **发布记录**：`622d57e` 推送 `rabbitcontrol-win` `main`，预检 CI `#49318866740`（`fmt+clippy` + `test` 双绿）与正式标签 `v0.2.23` `Windows CI & Release #49319680662`（4/4 全绿，**`781 passed, 0 failed, 41 ignored`**，5 份正式资产 `isDraft=false`）已正式发布并回填中文 Release Notes；所有新建非测试源码均 `<= 700` 行、`app/mod.rs` 净增 `+140` 行（合乎 `AGENTS.md` §13）。

### 2026-12-14 · 第一阶段硬件编解码选择、手动覆盖与诚实加速归属（`codec_choice_v1`，跨 6 仓施工与终审闭环）

- **核心根因与产品约束**：旧版将性能探测阈值与硬件支持强耦合，并由 UI/被控端提前隐藏或静默忽略手动切换，且把通用 `videotoolbox`/`d3d11`/`mf` 标签直接伪报为「硬解」。本轮严格按 `docs/superpowers/plans/2026-12-14-hardware-codec-selection.md` 实施第一阶段（不新增软件编解码库，不改媒体热路径）。
- **逐仓施工与评审拦修的关键隐患**：
  - **`rabbitcontrol-core` (`v0.2.81`)**：新增 `rc-pipeline/src/codec_evidence.rs`、`rc-client-core/src/codec_selector/manual.rs`、`display_ctrl/codec_choice*.rs`、`host_bridge/codec_choice_state*.rs`、`session_bridge/codec_choice_client*.rs` 与 `rc-session/src/host_session/codec_reconfig.rs`；实现两阶段确认（Host 权威 `Capabilities` → 本地桌面 IDR `(conn_epoch, seq >= start_seq, codec)` 确认出画）、防复活 `Option<Box<dyn Decoder>>` + `DecodeRetryPermit` 单次解锁，以及 `cache.rs` `incomplete_probe` 归入 `MAX_CONSECUTIVE_PROBE_TIMEOUTS` 熔断闭环（防止 Windows 17s 子进程失败触发 2s 重启风暴且不向磁盘写入空表）。
  - **`rabbitcontrol-apple-media` (`v0.2.73`)**：`rc-decode-vt` 暴露 `supports_hardware_decode(Codec)`；`rc-media-apple` 区分模拟器与真机、如实上报 AV1 `VerifiedHardware` 与 H.264/HEVC `DeclaredHardware`；`rc-mobile-ffi` 与 `rabbitcontrol_core.h` 增量新增 `RC_HAS_CODEC_CHOICE_V1` 与锁外序列化的 `rc_session_codec_choice_snapshot_json`。
  - **`rabbitcontrol-android-media` (`0.2.80`)**：拆出 `src/ndk_media/capabilities.rs`；二轮评审闭环 9 项缺陷（将 `wait_for_render_or_error` 严限于主桌面冷启首张 IDR 25ms、引入 `rendered_baseline` + `Acquire/Release`、前置 surface 卸载检查与连续错误升级阈值、无名编码器回落 `Unverified`、叶子锁 `WARM_CAPS_LOCK` 串行化预热）；ABI v2 增量新增 `codecChoiceV1`、`Core.codecChoiceSnapshotJson`、`set_codec_choice`/`trigger_codec_reprobe`。
  - **`rabbitcontrol-macos`**：`rc-encode-vt/src/probe.rs` 用代次打包 `AtomicU64` CAS 取代 `OnceLock` 防并发覆盖；`rc-platform-macos` 如实将未强制硬解的 VT H.264/HEVC 解码标为 `Unverified`（保留 AV1 `VerifiedHardware`）；拆出 `session-codec-choice.js` 固定展示 4 项、移除调帧率/分辨率乐观篡改 HEVC、修复晚挂载 `session_snapshot` 重放覆盖与 `rc-host-agent` `ReloadHardwareCaps` 活跃期门控；同步更新 `docs/MACOS_CLIENT_CAPABILITIES.md`。
  - **`rabbitcontrol-win`**：`rc-d3d11` 仅对主选卡查一次 DXGI UMD 版本；`rc-win32core/src/job.rs` 提供 `KILL_ON_JOB_CLOSE` Job Object；`rc-platform-win` 拆分 `probe_runner.rs`（`CREATE_NO_WINDOW` + 17s 预算 + 三态结果禁止主进程重测）与 `codec_evidence.rs`（保持旧 `caps.decode` 与默认 Auto MF 路由一致，同时把同卡 NVDEC/oneVPL 持久化进 `CodecEvidenceSnapshot` 供手动路径使用）；`rc-encode-mf/src/reject_policy.rs` 区分 `Correctness`（跨进程持久化 `hardware-caps-win-v3-mft.json`）与 `TransientOrPerf`；`rc-encode-vpl` 修复 LUID 强制后回落 `MFXInitEx` 跨卡隐患；`rc-host-win` 空闲锁外处理 `ReloadMediaCaps`；`rc-ui` 新增 `session_codec_choice.rs` 固定 4 项稳定 ID 菜单与诚实加速标签。
  - **`rabbitcontrol-server`**：仅更新 `docs/02-protocol-and-api.md` §9（`950b199`，零服务端运行代码修改）；`rabbitcontrol-android` / `rabbitcontrol-ios` 按要求仅提 Issue（`TokenBoom/rabbitcontrol-android#66`、`TokenBoom/rabbitcontrol-ios#31`）。
- **无补丁发版与云端流水线记录**：
  - `Core v0.2.81`（`c1fa62e`）：`Core CI #49266775785` 7/7 绿、`Core Release Orchestrator #49269469272` → `Apple Media #49269520692` & `Android Media #49269523753` → `Finalize Core Release #49270882063` 全绿发布 9 份正式资产（`isDraft=false`），已回填中文 Release Notes；
  - `Apple Media v0.2.73`（`22b9fe3`）：`Apple Media CI #49268005613` 与 `Release xcframework #49269467892` 绿，已回填中文 Release Notes；`Android Media 0.2.80`（`704a4fd`）：`CI #49268071256` 绿（保留 16 KB ELF 页对齐）；
  - `macOS v0.2.70`（`7b7896f` → `7566287` 抽离 `session-lifecycle.js` 降至 1,192 行过 1,200 行 CI 红线 → `48720f4` 升版 `0.2.70`）：本机无 `[patch]` `nextest` **`769 passed, 0 failed, 35 skipped`** + `4 doc-tests` 全绿，`macOS CI #49277008316` 与双架构 `macOS Release #49277259341`（`arm64` + `x86_64` DMG 与校验清单 5 份资产）全绿正式发布（`isDraft=false`），已回填中文 Release Notes；
  - `Windows main`（`7e0de72`，锁定 `core v0.2.81`）：`Windows CI & Release #49268735802`（`windows-latest` `fmt+clippy` + `test`）绿灯通过。

### 2026-12-14 · `rabbitcontrol-win v0.2.22` 正式发布（`Nv12Ring` 采集占位保护 + Intel oneVPL 静屏清晰度加固）

- **对抗审查与硬件证伪闭环**：
  - 核实外部评审 6 项发现并额外挖出 6 项隐藏缺陷（含 `rc-capture-win` `Nv12Guard` 缺占位导致邮箱/队列中纹理可被覆写且同步 `rc-encode-mf` 全程无护窗、2/4 Mbps 1s 间隔 HEVC Reset 复用 14 Mbps `168 KB` 初始 VBV 导致 `121.8 KB / 487ms` 线速爆冲、`reset_bitrate` 与 `prepare_sparse_idr` 对 `MFX_WRN_PARTIAL_ACCELERATION` 返回 `Unsupported` 未毒化会话、`VplParamPack::init` 遇 `PARTIAL_ACCELERATION` 误把 `LowPower=ON` 踢到 `LowPower=OFF`、`SparseIdr::on_input` 在 `Locked`/`Busy` 前破坏性消费状态、`u32` 半环 > 35.8 分钟静屏误判时钟倒退）。
  - 在 Intel UHD 测试机 `tUXSwrcZU7v2eL5q` 交叉实测证伪了零 Reset 的 `MaxQPI`/`MaxFrameSize` 方案（HEVC VDENC 忽略 `MaxQPI` 仍 `19.18 dB`，H.264 `MaxQPI=30` 在 2 Mbps 噪声下冲至 `1.76 MB/帧`），并实测证实 `StartNewSequence=ON` 开销极低（P50 `0.85 ms` / Max `1.50 ms`、`alloc_churn=+0/-0`、`GuardedEncoder` `guard_errs=0`）且 VBV 甜点为 HEVC `224 KB` / H.264 `160 KB`。
- **3 项逐项修复 + 独立六维评审 + 跨项终审**：
  - **Item 1（`rc-capture-win`）**：新增 `nv12_ring.rs` / `nv12_ring_tests.rs` 封装无锁 `Nv12Ring` + `Nv12Guard`（`SlotLease`），接入 DXGI 与 WGC 双路径，严格保证先 `Acquire(in_use)` 再 `Acquire(in_flight)`、提前 `?` 自动 RAII 清位、`ensure_pools` 整组重建防 ABA、全 8 槽忙返回 `Ok(None)` 限频 debug 日志不覆写活跃 GPU 纹理。
  - **Item 2（`rc-encode-vpl`）**：加固 `desktop_brc.rs` / `tests.rs`（HEVC `224 KB` / H.264 `160 KB` 封顶、弱网 `>= 8 Mbps && >= 75%` 门控、非破坏 `peek/commit`、30 分钟 `WALL_LONG_IDLE` 防 `u32` 回绕、`950ms` HEVC Reset 冷却、`SlowResetGuard` 双阈值熔断与 `>= 20ms` 预算门控）；`engine.rs` 外拆 `engine_tests.rs` 并向 `VplOps::encode_frame_async` 透传 `remaining_budget_us`。
  - **Item 3（`rc-encode-vpl`）**：从 `win_backend.rs` 拆出 `win_backend/params.rs`（`win_backend.rs` 减至 1,231 行）；`recovery.rs` 与 `win_backend.rs` 补齐 `Locked` 前置校验、`MFX_WRN_PARTIAL_ACCELERATION -> VplErr::Fatal` 双点毒化、`VplParamPack::init` `encode_close` 后同档重试、动态 `NumExtParam` 拼接与 `update_bitrate` 保留静屏时间戳；`desktop_idr.rs` 改用生产 `GuardedEncoder`、自持中文样文并补齐 2/4 Mbps `250ms + 1000ms` 双节拍低码率回归。
- **发布记录**：`4da734a` + `8930687` 推送 `main`，预检 `#49227148033`（3/3 绿）与正式标签 `v0.2.22` `Windows CI & Release #49227911367`（4/4 全绿，`750 passed, 0 failed, 41 ignored`，5 份资产）已正式发布并回填中文说明。

### 2026-12-14 · Windows 被控端 120 帧无法选 H.265 与全系硬解误判根治（Core `v0.2.80` + Win `ff9ceba`）

- **全量根因定位（`termark` 只读排查 `tUXSwrcZU7v2eL5q` + 双仓源码核对）**：
  1. **角色能力混用**：`PlatformMediaProvider::supports_hevc()` 只有单一布尔值，而 Windows `media_caps::has_hardware_hevc()` 强制求 `encode && decode` 交集，导致本机解码探测异常时连被控端 HEVC 硬编也被一并禁用，控制端画质菜单 H.265 变灰（2560×1440@120 触发 H.264 高刷甜点提示）。
  2. **冷启动探测竞态与无会话内刷新**：Windows `rc-host-agent` 仅在建连时触发能力探测，探测晚于建连（`10:31:34` 建连 vs `10:31:41` 探测完成）后，Core `HostSessionLoop` 未在会话内刷新能力快照与重协商；同时活跃 2K@120 推流期间跑探测还会拉低编码吞吐测值。
  3. **Intel 12 代 UHD（`0x8086:0x4688`）三系 MF 硬解全军覆没**：① HEVC 硬解异步提交极快，`measure_decode` 未等待 GPU 完成导致 `cpu ≈ wall` 被误判为软件解码；② H.264 / AV1 解码探测错误依赖本地 `rc_encode_mf::encode_test_stream`，在 Intel MF H.264（`0x8000FFFF`）与 MF AV1（损坏 OBU）编码失败时直接将解码降级为软件档。
  4. **次生问题**：`rc-decode-vpl` 在多显卡 LUID 失配时缺少调试诊断，且未区分老驱动 `LUIDValid == 0` 安全回退与 `LUIDValid == 1` 精确 LUID 校验。
- **5 项改造与独立评审闭环**：
  - **Item 1（`rabbitcontrol-core` `48836a8`）**：`crates/rc-pipeline/src/lib.rs` 为 `PlatformMediaProvider` 新增 `supports_hevc_encode()` / `supports_hevc_decode()`（默认委托 `supports_hevc()`，下游零破坏）与顶层查询函数；`rc-client-core` 统一通过 `caps_have_hardware_hevc()` 分角色读取 `host_encode_caps` / `client_decode_caps`，并收紧 `HostCodecNegotiator::is_codec_selectable()` 要求非 H.264 为硬件档。
  - **Item 2（`rabbitcontrol-core` `48836a8`）**：拆出 `codec_selector/cache.rs` 与 `host_bridge/session_loop/hw_caps_refresh.rs`，为 `HardwareCapsStore` 增加单调 `AtomicU64` 版本号（仅实际变更时递增），被控端/控制端会话循环实时感知探测完成并重推能力、同步 `HostStillRefineController::set_host_supported()`。首轮评审拦修 4 项阻塞（空缓存表反复探测风暴、`run_desktop_upgrade` 覆盖版本号、刷新覆盖 30 分钟 `compute_ceiling_memory`、双端遗漏 `refinement_caps` 同步），复审 100% 通过。
  - **Item 3（`rabbitcontrol-win` `00efb58`/`ff9ceba`）**：在 `crates/rc-platform-win/assets/` 嵌入 3 份 720p 30 帧闭合零 B 帧 `.rcps` 测试码流及 `probe_streams.rs`，彻底解耦解码探测与本地 MF 编码器；`rc-decode-mf` 以 `VecDeque<(DecodeOutput, bool)>` 逐帧携带 `is_dxgi`、`HighResTimerGuard::new(1)` 精准计时、单批末 `End(D3D11_QUERY_EVENT) + Flush + wait_gpu_query(500ms)` 消除 60 次逐帧空睡与自旋 CPU 污染；缓存升代至 `win-caps-v3`（`hardware-caps-win-v3.json`）并在迁移时清理旧缓存。
  - **Item 4（`rabbitcontrol-win` `00efb58`）**：`WinMediaProvider` 按角色实现 `supports_hevc_encode` / `supports_hevc_decode`；`media_caps.rs` 引入严格双层跨进程文件锁（外层 `probe.lock` 14s → 内层 `io.lock` 2s，子进程不持锁、DCL 防双 `rc-cli` 争抢 GPU 与迁移 TOCTOU 删新缓存）；`rc-host-win/src/engine.rs` 首次进入 `RunState::Active` 接管时提前异步探测一次。
  - **Item 5（`rabbitcontrol-win` `00efb58`）**：`rc-decode-vpl` 引入 `AdapterMatch::{ExactLuid, IntelFallback, Reject}` 与 `probe_vpl_on_adapter` / `open_d3d11_session_for_adapter`，严格限定 Intel 厂商并仅对 `luid_valid == 0 && adapter_device_id != 0` 允许回退，补齐 `tracing::debug!` 诊断并完整导出避开非 Windows 死码。
- **发布、验证与工作区说明**：
  - `Core v0.2.80`（`2419fe6`）已正式发布（`Core CI #49208969791` 7/7、联动 `apple-media` / `android-media` 与 `Finalize` 全绿，9 份资产，已回填中文说明并提 [`android-media#11`](https://github.com/TokenBoom/rabbitcontrol-android-media/issues/11)）；`rabbitcontrol-win` `main`（`ff9ceba`）通过独立 worktree 推送（完整保留本地工作区未提交的 `rc-encode-vpl` 静屏清晰度改动），`Windows CI & Release #49210093013` 3/3 全绿（`737 passed, 0 failed, 38 ignored`），并将 CI 预编译 `rc-cli.exe` 部署到 `tUXSwrcZU7v2eL5q` `D:\rc-test\` 实测三系硬解全部恢复硬件档（详见 §12）。注：`rabbitcontrol-core/TASK.md` 含本地既有未提交静屏清晰度记录，本次同步就地回写未覆盖或提交该未发布记录。

### 2026-12-14 · Windows 被控端静屏后文字发糊（Intel oneVPL）

- Windows 测试机的 `gui.log` 显示 DXGI 输入和编码均为 2560×1440，Intel UHD 使用 HEVC 120 fps、14 Mbps。北京时间 10:30:00–10:30:39 的 `debug-host.log` 共记录 75 帧，其中 14 帧为 IDR。日志只能确认低频更新时仍有关键帧请求，无法区分每次请求的触发原因。
- 用相同采集时间戳和请求序列复现。旧版按标称帧率给码控缓冲预留约 1.5 帧，反复恢复时一张 HEVC 全屏关键帧可低至 13,369 B。新视频帧会清除已有的局部细化图层，低质量帧便会停留到下次更新。单独扩大缓冲仍会耗尽，单独重启编码序列也无法补足首帧码量。
- `rabbitcontrol-win/crates/rc-encode-vpl/src/desktop_brc.rs` 为 H.264 / HEVC 预留最多 160 ms 目标码量，新增预留上限 224 KB，不缩小原缓冲。仅当已有 IDR 请求且采集间隔达到 250 ms 和当前码率回填要求时使用空闲余量，允许紧接的下一帧使用一次。调码率后重新计算。完全静止时仍零编码，无定时补帧。
- `src/win_backend.rs` 和 `src/win_backend/recovery.rs` 在驱动支持且没有在途任务或锁定表面时按原 HEVC IDR 请求开启新序列。H.264 在查询、初始化和回读确认后仅补记码控周期，驱动拒绝可选参数时退回普通 IDR。AV1、其他编码后端、恢复请求策略和传输队列不变。
- 在 macOS 上使用 LLVM-MinGW 交叉执行 `cargo test --locked --target x86_64-pc-windows-gnullvm -p rc-encode-vpl --test desktop_idr --no-run`，通过 termark 上传到 Windows 测试机临时目录，仅运行预编译程序 `--ignored --test-threads=1 --nocapture`。对照组使用 `f59a35b` 编码器与同一测试逻辑。`tests/desktop_idr.rs` 以内存位图绘制 17 px 微软雅黑中文样文，仅切换 3×20 px 光标，首帧后从第 12 号帧起每秒一次恢复请求。解码后在 (180, 150) 起的 800×900 区域计算亮度 PSNR，实测结果见 §12。

### 2026-12-13 · macOS v0.2.68 与 Apple Media v0.2.72 同轮发布

- Apple Media 主分支已经同步，但 macOS 通过固定标签引入 `rc-decode-vt`。先在已通过 CI 的 `7aec055` 发布 [Apple Media v0.2.72](https://github.com/TokenBoom/rabbitcontrol-apple-media/releases/tag/v0.2.72)，再将 macOS 的 `Cargo.toml`、`Cargo.lock` 与 `crates/rc-ui/tauri.conf.json` 同步升级。移除未使用的三项工作区声明后，当前平台解析的 376 个包及依赖关系不变，锁文件字节一致。
- macOS [5b71300](https://github.com/TokenBoom/rabbitcontrol-macos/commit/5b71300d90eeb81788305c4ffdb6dd7190f58be5) 同步更新 `docs/MACOS_CLIENT_CAPABILITIES.md`。诊断目标 `crates/rc-cli/tests/diag_3k120_11ms.rs` 对齐现行帧号与回执接口，缺失的重试值明确标为不可用。静屏计数、帧序和唤醒校准测试归入 `crates/rc-cli/src/bench/runner/tests/`。两项手动工具只在 nextest 枚举时直接退出。上轮联调留下的真机性能数据未替换，受控回放不代表硬件体验达标。
- 主分支静态检查通过后，另用 `full_rust_checks=true` 对同一提交运行完整 CI。两项均通过后推送标签。[macOS v0.2.68](https://github.com/TokenBoom/rabbitcontrol-macos/releases/tag/v0.2.68) 于北京时间 21:12:46 正式发布，下载核验后关闭 [macOS #24](https://github.com/TokenBoom/rabbitcontrol-macos/issues/24)。`.github/workflows/release.yml` 只在签名身份为 Developer ID Application 时执行 Apple 公证。本轮为 RabbitControl Release 自签名，首次打开可能被系统拦截，发布页已明确说明。

### 2026-12-13 · Core v0.2.79 下游升级跟踪

- 发布时只在 Core 提交中引用了 #57、#58，遗漏客户端升级跟踪。核对六个下游仓库并查重后，补提 [Windows #41](https://github.com/TokenBoom/rabbitcontrol-win/issues/41)、[macOS #24](https://github.com/TokenBoom/rabbitcontrol-macos/issues/24)、[iOS #30](https://github.com/TokenBoom/rabbitcontrol-ios/issues/30) 和 [Android #65](https://github.com/TokenBoom/rabbitcontrol-android/issues/65)。提单时四项均为开放状态，已逐项核对正式版链接、适配范围及验收清单。
- 两个媒体仓已完成主分支同步。当时 macOS 的 `rc-decode-vt` 仍需配套的 Apple Media 正式标签，提单时最新标签 v0.2.71 仍依赖旧 Core。后续 Apple Media v0.2.72 和 macOS v0.2.68 已发布，macOS #24 已关闭。两个移动应用还需更新默认取包版本，分别验证首次构建与运行表现。

### 2026-12-13 · 同步两个媒体仓的 Core v0.2.79 依赖

- Core 发布工作流只在构建目录里切换依赖，发布附件已使用 `8e45fe8`，两个媒体仓的主分支仍锁定 v0.2.78。补交 Apple Media `7aec055`（包版本 0.2.72）和 Android Media `e5c6b68`（包版本 0.2.79），各仓只更新 `Cargo.toml` 与 `Cargo.lock`。复核远端清单的 10 项和 11 项直接引用，以及两份锁文件中的全部 Core 来源。未改动已发布的 Core 标签或附件。
- 应用构建单独选择内核。复核时 iOS 的 `scripts/fetch-core-xcframework.sh` 默认 v0.2.62，Android 的 `scripts/fetch-core-android.sh` 默认 v0.2.78。分别指定新标签执行两个脚本的 `--force` 模式后校验通过。Android 应用内的 `CoreUpdateManager.kt` 另从 Core 最新正式版检查更新。本次同步仅覆盖媒体仓，应用默认版本未改。

### 2026-12-13 · Core v0.2.79 正式发布

- Core `a97737b` 汇总 #57、#58 的修复与回归，`8e45fe8` 同步更新 `Cargo.toml` 和 `Cargo.lock` 的工作区版本。确认 [Core CI](https://github.com/TokenBoom/rabbitcontrol-core/actions/runs/49104618109) 全部通过后，将不可变标签 `v0.2.79` 指向同一提交。会话协议 V1、移动 ABI v2 和规范锁 v1.0.2 保持不变。
- [发布工作流](https://github.com/TokenBoom/rabbitcontrol-core/actions/runs/49104952487) 建立草稿并触发 [Android](https://github.com/TokenBoom/rabbitcontrol-android-media/actions/runs/49104973490) 与 [Apple](https://github.com/TokenBoom/rabbitcontrol-apple-media/actions/runs/49104973979) 构建。[首次核验](https://github.com/TokenBoom/rabbitcontrol-core/actions/runs/49105354302) 仅收到 Android 产物，继续保留草稿。两端回传后[最终核验](https://github.com/TokenBoom/rabbitcontrol-core/actions/runs/49105632192)通过并公开[正式版](https://github.com/TokenBoom/rabbitcontrol-core/releases/tag/v0.2.79)。随后独立复核全部附件、平台清单、签名、对齐与架构，结果见 §12。
- 本次发布范围为 Core。上轮模拟中两版相同的 36 组超限仍保留，macOS S1、S3、S6 诊断及双机弱网和长稳体验单列，未据本次构建结果判为通过。

### 2026-12-13 · 发版前复核，V1、回绕、容量与平台联调

- 按 Core `.github/workflows/ci.yml` 补验规范锁、Linux 目标 dev-cert 及默认特性发布库。为避免把本批前工作树当成正式版，另从 v0.2.78 提取基线，弃用未重编 rc-sched 的首份结果，重编所有本地回环依赖后比较逐帧时间与结局。macOS 下游体验问题单列，现有证据不支持归因到 Core。
- Core `crates/rc-loopback/src/{fake,damage,report}.rs` 以种子 42、20261213、71427 在两个隔离副本对照。原模拟固定编码、解码、呈现共 10 ms，叠加 RTT 一半后两档超限，两版失败相同，保留原判据。单包模拟未走会话控制与硬件编解码。另复核真机归档的单轮明细，补标对照组 S3 的 1% Low 波动，保留所有原始值。
- Core #57 上批“已发 10/10 多一次”按确认为在途的 V1 单次事件处理。接口、触发与恢复时序不变，`crates/rc-session/tests/p0_1_late_watchdog/{harness,verify}.rs` 同时核对请求、转发、回执帧号、线帧、呈现与 800 ms 尾窗。历史零次判定保留作对照。新自检覆盖零次成功、转发后取消、错帧及晚重试；未发可撤路径仍严格零次。
- Core #57 上批末帧恰在 `u32::MAX` 误过期的原因是使用饱和截止时刻判陈旧。`crates/rc-sched/src/lib.rs` 与 `crates/rc-pipeline/src/host/{cap_mailbox,mod}.rs` 改用同一帧龄判断。时钟正向时保留长静止过期，反向时按半环区分短回绕和略早的读取。跨回绕年龄须小于半环，反向跨零的未来采样仍有 32 位歧义。未改 VT/MF 收到的饱和截止值，临近上限其剩余预算仍可能缩短。
- Core #57 的容量复核见 `crates/rc-pipeline/src/controller/{capacity_observations,assembly_capacity}.rs` 与 `crates/rc-session/tests/p0_2_tail_delivery/host_capacity.rs`。按铁律 1 保留现行分档，测试分别记录待解和已提交。许可式假解码器可以验证排空和丢弃策略，不能由它推断真实解码耗时。
- Core 测试 `crates/rc-session/tests/window_streams_audit_regressions.rs` 先前让采集与虚拟钟自由竞跑，跨两拍会将 22 ms 预算内预期帧变成陈旧帧。测试改为逐帧许可与媒体唤醒，保留 2 秒保护与原业务断言。另两处 `crates/rc-client-core/src/p2p/tests/{budget_and_telemetry,loopback_delivery}.rs` 将首次非阻塞空读当成回环阶段结束。分别以同源结束标记和双接收端共享 1 秒限时收包修正，虚拟发包、生产网络逻辑和每端至少三个来源的要求不变。
- Core `crates/rc-net/src/mtls.rs` 将显式选择 ring 的 30 处调用收口到唯一提供方函数。仅对函数内的弃用表达式豁免，保留 rustls 0.23.46/0.23.48 与现有证书校验。ring 缺少后量子密钥交换，后续迁移需单独作兼容验证。macOS `crates/rc-capture-macos/src/ffi/stream_handler.rs` 仅调整日志条件。`crates/rc-render-macos/tests/{curtain,bench_target}.rs` 仅对两个精确的 nextest 枚举参数组合无界面退出，错误参数仍返回 2。未提交本地依赖覆盖或更换标签。
- macOS 真机经已授权的 `com.rabbitcontrol.localdev`，用 `scripts/macos-dev-run.sh check-cert` 与 `cli --release --features bench-metrics -- probe --json` 核实三项权限。相同入口跑 `loopback --backend real --resolution 1512x982 --fps 120 --duration 30s`，静态改为 60 FPS 并加 `--static-content`。用 `curtain --mode anim|static --fps 120|60` 覆盖主屏。另跑独立动画源与 `bench run --suite s3|s6|s1 --runs 1 --bench-target <本地探针>`。没有保存屏幕图像或修改系统权限。CPU 以每半秒左右采样进程累计时间估算，没有绑定到单帧时钟。
- Core `crates/rc-loopback/src/lib.rs` 在创建 SCK 采集前取主机时钟原点，按完整一秒滑窗统计首次达标时刻，单凭报告不能从中分离首帧启动与后续供给。这里的队列峰值读取主机调度在途数；`report.rs` 对静态画面仍套用动态 FPS 和收敛条件。保留这两处原判定，另列实际编码数与时序，不以某个门槛单独替代发版验收。
- macOS `crates/rc-cli/src/bench/runner/report_helpers.rs` 的 S1 统计使用解码成功数，S6 首帧缺少唯一输入关联，爬坡只查连续三个间隔。独立源已有不完整回报，S3 的源到上屏样本只覆盖部分呈现。暂不据此调整排队深度或丢帧策略。需要可交叉核对的编码完成、采集存活、源帧号、唤醒首输入和真实上屏时刻。正式标签与原生 CI 已在本日发布记录中验证。仍缺双机 RTT 0/20/80 ms × 丢包 0/1/3% 对照、30 分钟冻结和 8 小时稳定性记录。

### 2026-12-13 · 第二阶段第三批，旧传输混合积压、回环测试与基准兼容

- Core #58 上批分读反例中的单次新增 IDR 已修复。`crates/rc-session/src/host_session/tx_backpressure.rs` 先以第二次总量复核，歧义时才取第二次 IDR，增量不用于证明应留存。新测试在同目录 `tx_backpressure/tests.rs`。独立复核认可，撤销仅重现两条插入反例。普通量 7 加恒定 IDR 1 与普通量 8 加反复入队、排空的 IDR 仍可能给出相同分读序列，任意并发只凭分读无法证明。QUIC 联合读取未变。
- Core #57 上批 UDP 偶发错误在 `crates/rc-client-core/src/signal_client/tests/addr_and_port_hold.rs` 以无关包稳定复现。仅测试应答器按协议前缀区分，截断 RCSP 仍报错。复核指出首版依赖干扰发送者的身份，终版在应答前只确认非协议包已排队，复核通过。保留历史未归因记录。高帧率队列取证限定仓外，未改限额、调度器或测试预算。
- macOS `crates/rc-cli/src/bench/` 下 codec、synth、mouse、system、runner/mod 与 runner/codec_and_render 的九处等价写法已通过复核，闭环上批 CLI 检查错误。基准全仓仍受 `rc-capture-macos/src/ffi/stream_handler.rs` 原告警及 `rc-render-macos/tests/{bench_target,curtain}.rs` 不支持自动枚举影响。三个文件与 HEAD 一致。S1 异步跨窗完成、S3 全程帧序、S6 首输入匹配均缺足够的独立观测，未改旧报告和原生热路径。
- Core 的旧请求失败仍位于 `crates/rc-session/tests/p0_1_late_watchdog.rs` 第 21 行，父版与本批完整失败摘要相同。单桌面零积压未进入本轮分读分支。保留已发协议、时钟上限、平台资源、历史波动、原生 CI、双机与长稳阻断。临时消费仓检查将 rustls 版本差异与本批功能分开记录，未提交、推送或发版。

### 2026-12-13 · 第二阶段第二批，未发请求与桌面静帧配准

- Core #57 在 `crates/rc-session/src/client_session/unsent_watchdog.rs` 验证同步上屏、同一管线代际、连续非 IDR 帧及收齐水位。只有自动首请完全未受理、无其他意图且参考链已恢复，才同时撤掉待发槽与重试。独立审读先后抓到旧回执提前闭环、撤回失格后仍可能误吞重试。最终 `watchdog.rs` 分开记录传输未受理与允许撤回两种状态，`crates/rc-net/src/lib.rs` 明确 WouldBlock 时无部分受理。旧回执、解码、重连和重试对照复核通过。未改线格式或收发顺序。
- 已发分支保留原失败。甲乙在 505.001 ms 的主机输入相同，迟到 P 的确认最快 507 ms 抵达，无法同时保证甲零转发和乙不推迟。未引入协议或经验性抑制。内容时钟 C2 的 240 条离线重取轨迹也未给出有界交付证明。未改时间戳、`rc-sched`、帧预算或容量。
- Core #57 在 `crates/rc-session/src/host_session/mod.rs` 增加 `desktop_batch_seq()`，只记录本拍主桌面非空整批被本地传输受理的最高线上序号，不表示远端确认。`crates/rc-client-core/src/host_bridge/session_loop/io_pump.rs` 分开处理提交与发布，窗口包不再推进桌面。`still_refine/desktop.rs` 和 `receiver.rs` 合并待确认脏区，空列表或超上限按全屏处理，动态事件清除旧包及缓存，按本代最新水位编码新快照。末批丢失或被截断时可能暂停细化直到下一次整批受理。独立审读通过，平台真实像素、纹理守卫、跨代及热切仍待验证。
- Core #58 只复核已有优化。`rc-session/src/host_session/tx_backpressure.rs` 真实联合读取与仅分读的兼容实现分开记账。分读期间若允许入队，不能凭错时数据判断普通量。旧实现只排空的前提、全链线程 CPU 和锁等待未证，保留 P1-1 撤销结论。新观察代码只在隔离副本，未改正式传输与重组路径。
- 首轮 Debug 另见 `crates/rc-client-core/src/signal_client/tests/addr_and_port_hold.rs:1066` 期望 ApdmSeq、实得 ApdmRandom。两版各单跑 10 次未复现，保持未归因。首批的局域网回退、Wi-Fi、终端退出码等波动也未核销。原测试断言及忽略项不变，未改 macOS 生产测量，未签署跨平台、长稳或发布验收。

### 2026-12-13 · 第二阶段首批复现与诊断兼容修复

- macOS 在 `crates/rc-cli/tests/diag_3k120_11ms.rs` 使用现行包头辅助、64 位帧号和低延迟无 B 帧配置。协议无请求重试次数字段，打印 unavailable，按旧交集推算的恢复数标明 approx。首补丁检查 10 项不变量、7 项兼容项。另 6 处 Clippy 写法违反首补丁的两项字面冻结，保留检查失败，逐字核对独立等价替换并通过复审。未改生产测量、阈值或手动运行要求。
- Core `crates/rc-pipeline/src/host/held_cancel_tests.rs` 根据独立审查，移除依赖调度时机的通道早读和手动唤醒。改用静态捕获后端核对真实取消入口的唤醒代次。未留存不发，持许可及继承态各发一次，重复取消不重发。复审通过。`crates/rc-session/tests/p0_2_tail_delivery/release_edge.rs` 记录饱和截止与真实年龄冲突，不调时钟或放宽调度预算。
- `rc-pipeline/src/host/mod.rs` 最新采集脏区与已输出 A 的帧号可错位。`rc-client-core/src/host_bridge/session_loop/io_pump.rs` 使用此读数，仓外实测传给选块器后出现偏差。先补最终像素证据，再评审按出包帧关联有界元数据的方案。未改产品代码。 第二批追加结论见上，受控 CPU 合成已复现并修正，平台纹理证据仍缺。
- 保留 `rc-client-core/src/session_bridge/tests/tier_fallback.rs` 第 493、835 行两类异常，两版均可见。Wi-Fi 和认证回退须继续分离测试时序与业务路径。另记 `rc-client-core/tests/relay_session.rs:1581` 退出码 None，未改原断言。此前已发请求不可区分、过期重取、硬件与跨平台验证仍未放行。

### 2026-12-13 · macOS 离线校准反例与复审

- `crates/rc-cli/src/bench/runner/p0_4_frame_ledger.rs` 先查互斥的在途和完成记录，再按源时刻分组。空账本、源序颠倒和缺口不能通过。`p0_5_wakeup_match.rs` 校验静止段和首帧前的记录，爬坡遇缺码不得跨缺口拼接。不同记录在同一秒级观察窗中上屏时刻相同，无法确定先后，先报 `AmbiguousPresent`。三轮独立审读发现的反例均已复现，最后一项复审通过。
- 第一轮隔离恢复时归档时间早于构建产物，Cargo 复用撤销版可执行文件。该次不计为恢复成功。核验文件摘要后强制刷新隔离测试源码时间，并逐轮核对实际重新编译和同名测试。没有修改原始测量函数、门槛或固定标签。本阶段没有重新全屏采集、移动鼠标或改动原生后端。

### 2026-12-13 · Core #57、#58 合并候选复核

- `rc-session/tests/p0_1_late_watchdog.rs` 旧请求与真实丢失成对输入仍相同。仓外四格试验只改变测试端投递和队列读数。额外 IDR 与背压丢末帧可以分别复现。保留失败断言，不通过拖延真实丢帧恢复来抑制旧请求。P0-2 保证范围限可安全持有且仍在预算内的帧，过期重取、无守卫 GPU、实际平台池上界和细化合成尚未验收。
- `rc-net/src/reassemble/packet.rs` 用已解析数据报封装借用切片或独占缓冲。`rc-pipeline/src/controller/mod.rs` 和 `rc-session/src/client_session/{media_and_probes,window_streams}.rs` 共用原校验顺序。仅本帧创建时允许保存线字节、头部重建一致、长度等于容量、非校验且多分片时复用。单包、恢复片和超容量沿用旧路径。保留最终连续帧拼接与停机排空的借用入口。独立审读未发现阻断。
- 只接通控制管线时会话计量无变化。接通会话后两种四片组均提前释放一包，峰值减少 1,032 B。初次逐行比较还要求 FEC 关闭组峰值完全相同，发现差异后保留原始日志，单独核对峰值不增和其他所有字段相等。对照与恢复再次逐字节复核。合并组额外核对了探测缓存带来的 16 B 固定开销。
- `rc-client-core/src/session_bridge/tests/tier_fallback.rs` 在四库 Release 首轮出现中继连接重置，未改该路径或判据。两次四线程复跑与原 1,321 项同名。保留首轮结果，尚不能排除时序回归。

### 2026-12-13 · Core #58 队列与采样成本，macOS 首输入对照

- Core `rc-session/tests/p1_4_queue_interleaving.rs` 用窗口间受控入队、排空和恢复帧核对顺序。测试自检需复制用作变异输入的元组，避免移动仍被借用的期望值。沿用每窗单次联合读取，不跨窗口复用旧状态。
- Core `rc-net/src/quic/mod.rs` 200 ms 前直接返回实验未保留。低包率会长时间走超过 200 ms 的分支，两次加锁和取时的综合开销抵消了收益。在隔离目录做撤销与恢复验证后，工作树按施工前摘要还原 QUIC 采样和测试挂载，实验代码与专用测试另存仓外，不影响已验证的队列联合读取。未改变 FEC、轮询、MTU 和唤醒策略。
- Core `rc-net/src/reassemble/packet.rs` 试验用已验证的数据报持有字节，保持协议库不变。计量用脚本传输与真实会话路径，原版夹具已核对。四组件组合 Release 首次限时 420 s，编译未完成，不计为测试结果。
- macOS `rc-cli/src/bench/runner/p0_5_wakeup_match.rs` 将首输入、首次可见变化和稳定刷新分开。无编号旧记录不能归因。原版与本轮的 `rc-cli/tests/diag_3k120_11ms.rs` 均出现依赖、控制消息字段、编码配置和序号类型不匹配。保留旧失败，不动原生采集或正式测量入口。 **第二阶段更新**，诊断目标兼容编译已闭环，基准二进制严格检查和真机验证仍待完成。

### 2026-12-13 · Core #57 尾丢与本机网络测试的波动

`rc-session/tests/repro_wifi_idr_storm.rs` 的真实回环代理有独立线程及有限队列，墙钟负责发包、排空和按秒统计。复核用预编译二进制交替运行，第一批单跑仅前后查编译进程，之后改为每 250 ms 检查。并发组同时运行网络丢包、FEC 和刷新回环用例。正常轮次与失速轮次全部保留，未修改测试并行配置或门槛。`rc-client-core/src/signal_client/tests/nat_classification.rs` 在一次默认并发复测碰到包数不符，其余两轮通过，未改探测策略。

### 2026-12-13 · 复核刷新停机、S3 帧账本与多片接收基线

Core `crates/rc-pipeline/src/host/mod.rs` 原先在取消留存时顺带清了发送队列拥塞标志。`rc-session/src/host_session/lifecycle.rs` 刷新发出 Bye 后仍会排空普通单槽，造成 111 ms 落槽的普通画面在 112 ms 被误发。现在仅取消旧 IDR 留存，恢复首拍重新读新连接队列。断线和刷新各自与原正常对照一致，独立复审通过。完整组合测试中出现的尾丢失败仍需单独归因。

macOS `crates/rc-cli/src/bench/runner/p0_4_frame_ledger.rs` 只增加离线测试，原依赖清单仍报 3 项未使用。S3 不能依靠不同跨度的 FPS 或缺失编号的节拍锁定去定位实际漏帧。早期夹具在校验期间有格式整理，刷新和 S3 均重新锁定最终版本、重新运行。没有调用真机或修改 macOS 功能。

Core 仓外 `p13-session-meter.rs` 计入每包 `wire.to_vec()`，收到桌面包时按 `is_reliable_media` 控制 FEC，空会话未实际设置 FEC。目标仅限与规范包头等价且容量恰好的多片普通数据包，独占入口的实际收益与回退仍需逐项验证。

### 2026-12-13 · Core #57／#58 首次组合回归与空队列查询基线

组合副本按源文件摘要冻结。`rc-client-core::relay_session` 的在线用例和 `rc-input` 超限编码用例在原有清单已忽略，本轮没有新增忽略。旧协议请求已在途的红例继续保留，不通过改变重试或恢复时点消除。

仓外 `tx-query-meter.rs` 使用本机测试端点，分批量计时和每种模式每轮 50,000 次独立抽样，原版与联合读版交错。首批计时检测到 rustc 重叠，已作废并全量重测。旧组合仅模拟四个 getter，未运行实际会话调度。联合读改善不能外推成整机 CPU、帧率或节电幅度。`rc-net/src/quic/mod.rs` 在空闲且不发包时可能经过 1 s 才刷新采样，评估应覆盖快路径外的锁成本。

### 2026-12-13 · rabbitcontrol-macos 静屏报告的离线核查与 rabbitcontrol-core #58 重组分配基线

`rabbitcontrol-macos/crates/rc-cli/src/bench/runner/p0_3_static_counts.rs` 仅由 `runner/tests.rs` 加载。直接调用 `report_helpers.rs` 原统计入口核对异步编码事件。区分提交失败、编码失败、成功输出、窗口外完成、尚未完成和解码成功。未启动真机采集，未改变 S1 产品逻辑。原 36/35/37 仍按解码计数记录，不能由此推算实际编码数。

`rabbitcontrol-core/crates/rc-net/src/quic/workers.rs` 入队前复制数据，`rc-session/src/client_session/mod.rs` 持有数据报后借给分发路径，`rc-net/src/reassemble.rs` 在 FEC 开启时按 32 B 包头和负载重建存槽缓冲区。仓外计量器摘要 `8685e7452e18`，以原版库重建测量，运行摘要 `fac008af13de`。两种 FEC 借用路径相差 128,000 B，和 4,000 个包头相符。模拟入队组有意包括一次线字节复制，尚未量完整接收链。

### 2026-12-13 · rabbitcontrol-core #57 背压留存与连接生命周期，#58 探测缓存复验

`rc-session/src/host_session/lifecycle.rs` 的快速恢复复用管线，原先仅重置会话计数并要求下一帧为 IDR，旧单槽因而抢占新内容的恢复机会。`rc-pipeline/src/host/cap_mailbox.rs`、`host/mod.rs` 增加取消旧留存的入口，锁外释放和唤醒。新测试 `p0_2_reconnect_tail.rs` 验证真实命中恢复而非重建，并核对编码、发送和呈现。撤销后两条失败及全部 6 条观测复现，恢复后原来的 64 条队列与末图记录也未变。定时刷新另有停机排空，仍需验证是否提前解除普通积压保护。

`rc-session/tests/repro_wifi_idr_storm.rs` 首轮 Release 第 4、5 秒显示数为 49、0，且当时还有另一个构建。原版和候选随后交替测了 8 轮，前后核对没有 rustc 活跃，整包也单独复跑。没有改断言或测试，首次异常保留。队列联合读仅覆盖实传输读数、包装转发与受控会话的分段验证，尚缺真实 QUIC 混合积压关窗全链路证据。

`rc-session/src/probe.rs` 第二版从窗口直接填充有界栈数组，去掉了再次复制与长切片堆回退。只在接受有效样本时更新。签名和采样间隔均未改。时钟偏移保持 i128 加宽后向零截断，RTT 使用无溢出的整数中点。撤销和恢复均在隔离副本仅替换本文件。第一次三版本交替测量遇到编译进程后停止，未纳入统计。完整重跑为 105 个进程，输出摘要按工作负载逐项一致。

### 2026-12-13 · rabbitcontrol-core #57 会话联合读取与 #58 统计首版

`crates/rc-session/src/host_session/tx_backpressure.rs` 与 `mod.rs`、`window_streams.rs` 在实时 RTT 的共享积压判断中优先使用同一把锁下的总量与 IDR 字节数。旧接口按先总量、后 IDR 的顺序判断，最多两轮，避免把较新总量与较旧 IDR 拼成留存依据。自定义旧实现若持续跨越两轮读数，仍可能保守丢弃。去掉初版额外的窗口查表，暂不改变旧接口静屏查询次数。50 条非目标观测中 49 条逐字一致，另 1 条仅末两次零值队列读取顺序互换，帧时间、内容、丢弃和呈现均一致。旧混合积压误补发在上述台架已闭环，真实跨线程竞争和过期重取未签收。

`tests/p0_2_queue_reads.rs` 按 Clippy 警告改为结构体初始化后，用旧会话重跑，原有 64 条记录未变。恢复候选时归档文件时间早于先前构建，Cargo 首次未重编译，复用了撤销版，故保留该轮日志并作废。仅在隔离副本刷新源文件时间，核对内容摘要、两种构建的编译记录和全部观测。另在 `rc-pipeline/src/host/held_resource_tests.rs` 验证资源交接与锁外释放。

`rc-session/src/probe.rs` 初版把排序移到有效 Pong 写入并用样本窗口的空状态标记缓存失效。先以 `p1_2_probe_equivalence.rs` 锁定原行为。纯写耗时上升，复查发现中位数辅助函数重复拷贝并保留了实际窗口无法触发的堆回退，单独修订后再测。

### 2026-12-13 · rabbitcontrol-core #57 传输包装撤销验证与 #58 耗时基线

`rc-client-core/src/host_bridge/pipeline_factory.rs`、`switchable_transport/mod.rs`、`p2p/types.rs`、`signal_client/port_hold.rs` 各增加一个直接转发，切换层只读 active。仅在隔离目录撤销这四处，未切换用户工作区。实际 QUIC 空队列、非零桩、切换中和旧传输 None 的四个测试原样复跑，测试名和摘要一致。会话消费接口另验。会话查询与探测等价性测试在初次预跑时仍有编辑，校验未通过，预跑结果不计入基线。

`rc-session/src/probe.rs` 的耗时测量和分配测量分开执行，耗时程序摘要 `ca29f444f992`，读路径预热 8 个样本，写路径预热 16 个后固定窗口，计时区包含输入计算和结果累加。每个进程只测一种负载，在同机无编译任务时建立原版七轮对照。

macOS 只离线核查 `rc-cli/src/bench/runner/report_helpers.rs`、`codec_and_render.rs` 与 `rc-render-macos/tests/bench_target.rs` 现有口径和原签名脚本 `scripts/macos-dev-run.sh cli --release --features bench-metrics -- bench run` 的历史输出。对 S6 源上屏按大于 500 ms 的间隔分组，仅用于定位静止不足和首条坐标偏移。报告缺逐输入、逐上屏的关联记录，无法从旧数据还原首次输入。未更改 macOS 功能或起动真机测试。

### 2026-12-13 · rabbitcontrol-core #58 P1-2 读路径分配基线

`crates/rc-session/src/probe.rs` 的统计快照先分别收集 RTT、偏移，两个中位数函数再复制并排序。换算时间时只做偏移那一组。单独进程复用相同样本和预热输入，在计量区外构造输入与格式化输出。锁定仓外测量源码摘要 `3361ceec6fbc` 和原版输出摘要 `0feb32ece523`，原版中位 RTT 为 18,500 µs，偏移为 −200 µs。累计申请量衡量分配流量，不能据此推算 RSS、耗电或帧率。后续保持输出、换算及路径切换语义，单列写入成本与对象大小。

### 2026-12-13 · rabbitcontrol-core #57 P0-2 主机传输包装基线

[四层转发测试](crates/rc-client-core/src/host_bridge/tests/p0_2_snapshot_forwarding.rs)确认默认可选接口不会自动透过包装。使用受控候选安装、切换提交和旧连接排空来验证活动路径，另以本机 QUIC 验证实际 P2P 叠套。旧接口与诊断读取在测试替身中直接报错，不能用两次分开读取代替转发。底层与包装层的结果分开验收。

### 2026-12-13 · rabbitcontrol-core #57 P0-2 QUIC 读取能力与 P0-1 旧协议限制

[可选接口](crates/rc-net/src/lib.rs)默认返回 `None`。[QUIC 实现](crates/rc-net/src/quic/mod.rs)只在同一个 Pacer 锁守卫下读取两个计数，不访问连接统计。[测试](crates/rc-net/src/quic/tests/p0_2_queue_snapshot.rs)区分缺少能力与队列为空。仅撤销五行实现时，默认兼容用例仍通过，另两项按预期返回 `None` 而失败。未改网络协议、重试或调度策略。

P0-1 独立评审通过了在途反例的证据，未放行产品修改。按回放单程 5 ms 计算，502 ms 呈现后即使立即发送新的确认，最早也要在 507 ms 抵达主机，晚于 505.001 ms 转发。这条轨迹到 514 ms 才编码，不能据此假定所有采集都留有撤回窗口。若后续另行评审协议，须拆分转发、编码和呈现判定，同时保护其他恢复原因。现有真实失败继续记录。

### 2026-12-13 · rabbitcontrol-core #57 P0-1 旧请求与 P0-2 混合拥塞的对照复核

[成对回放](crates/rc-session/tests/p0_1_late_watchdog.rs)核对了两条轨迹送抵主机的请求字节 `03 01`、整帧发送记录以及其他控制消息。手头证据无法让主机在原转发时点区分已恢复与真正丢失，保留甲组失败记录，不延迟乙组的恢复，不改协议或时限。此结论限定于已在途请求，未覆盖本地发送受阻的待发请求。

[混合积压回放](crates/rc-session/tests/p0_2_tail_delivery/mixed_queue.rs)补上了先前评审指出的反例。在隔离副本仅撤回生产补丁，第三窗在 B3 通过、B4 失败，桌面在 B4 通过、B5 失败。B3 桌面未读取全局 IDR，未对其强行套用依赖该读取的交错测试。恢复 B5 后 45 条末图观测与最初一致。[查询计数](crates/rc-session/tests/p0_2_queue_reads.rs)与恢复回放在原版和 B5 上的每组结果一致。上述均为受控回放，不能推导真实网络发生概率。

### 2026-12-13 · rabbitcontrol-core #57 P0-2 队列一致性方案复核

联合读取改动前的 Release 首轮，[P2P 本地黑洞用例](crates/rc-client-core/src/p2p/tests/budget_and_telemetry.rs)第 130 行的失败类型与预期不同。未改代码、测试或并行度，单例及全组复跑通过。没有足够数据确认是否有并发端口干扰，后续若重现需单独定位。

评审同意进入测试阶段，拟为 [Transport](crates/rc-net/src/lib.rs) 增加默认返回 `None` 的可选方法 `tx_queued_bytes_and_idr`，由 [QUIC](crates/rc-net/src/quic/mod.rs) 在同一次 Pacer 加锁内读取总积压与 IDR 积压，避免在调度路径调用还会读取连接统计的诊断快照。主机局域网直连与 P2P 都经过 [CancellableHostTransport](crates/rc-client-core/src/host_bridge/pipeline_factory.rs) 和 [SwitchableTransport](crates/rc-client-core/src/switchable_transport/mod.rs)，[P2P 拨号](crates/rc-client-core/src/session_bridge/dual_track.rs)还经过 [P2pHeldTransport](crates/rc-client-core/src/signal_client/port_hold.rs) 和 [P2pQuicConnection](crates/rc-client-core/src/p2p/types.rs)。须验证四层正确转发、旧传输兼容、静屏和单桌面开销不增加。未提供联合读取的第三方并发实现仍可能出现不确定读数。原版与第五版 Debug 中 rc-net 131 项和 rc-client-core 923 项逐名一致。

### 2026-12-13 · rabbitcontrol-core #57 P0-2 第四、五版独立审查未通过

[桌面补读](crates/rc-session/src/host_session/mod.rs)和[窗口判断](crates/rc-session/src/host_session/window_streams.rs)都可能从较晚的总字节数扣掉较早的 IDR 字节数。[发送线程](crates/rc-net/src/quic/workers.rs)可在两次加锁之间弹出队头 IDR，导致普通帧积压被低估。如果下次调度前积压降到门槛以下，原应丢弃的帧可能被实际补发。已有 28 项中的纯普通帧对照无法覆盖这种混合队列，需在桌面和窗口两条路径分别做交错与不交错回放。暂不放行。

### 2026-12-13 · rabbitcontrol-core #57 P0-1 恢复基线

[看门狗](crates/rc-session/src/watchdog.rs)按最近收齐时刻计时，[主机处理器](crates/rc-session/src/host_session/control.rs)按最近发出时刻及本地丢包判断。现有测试要求近期发帧时保留恢复请求。下一步要在主机收到相同请求的条件下分别让控制端收到或丢失最后一个 P 帧，记录第一次有效恢复动作与呈现时刻。未修改看门狗、恢复时限或协议。

### 2026-12-13 · rabbitcontrol-core #57 P0-2 第五版桌面末图复测

[开窗成功](crates/rc-session/src/host_session/window_streams.rs)后记录共享队列可能仍有窗口媒体。[桌面背压判断](crates/rc-session/src/host_session/mod.rs)在无活跃窗口且观测到队列归零时清除标记。仅在有窗口媒体可能、实时 RTT、桌面本流无 IDR 且总量超门槛时查询全局 IDR，如将按普通拥塞丢帧，至多再读取一次总量。未改变窗口和可靠 TCP 的判断。多次查询仍非原子快照，混合拥塞时可能短暂保留本应丢弃的帧。未实测查询耗时或真实 QUIC 竞争。

锁定 11 份测试文件，在隔离源码副本中只撤销和恢复 B5 的两处文件改动。两个构建下三轮观测分别逐条匹配工作区 B5、B4 和 B5。以上只验证调度预算内的可控回放，超期后合法重取、原生资源生命周期及真实网络仍须另验。

### 2026-12-13 · rabbitcontrol-core #57 P0-2 桌面关窗及查询交错反例

[边界测试](crates/rc-session/tests/p0_2_tail_delivery/desktop_queue_edges.rs)在真实发送队列中确认，最后一窗关闭并不意味着其在途 IDR 已经排空。[桌面判断](crates/rc-session/src/host_session/mod.rs)按活跃窗口数决定是否查询全局 IDR，导致已留存或新到达的末图被误丢。另一次用例在读取队列总量后驱动 Pacer 排空，旧的总量配上新的 IDR 字节数会误判为普通拥塞。两个构建的 41 条观测一致，已锁定 11 份测试文件。 上述三个反例已在第五版回放中闭环，原始结果保留于 §12。

### 2026-12-13 · rabbitcontrol-core #57 P0-2 第四版共享队列复测

[桌面](crates/rc-session/src/host_session/mod.rs)和[窗口](crates/rc-session/src/host_session/window_streams.rs)沿用原有实时 RTT 拥塞门槛。其他流关键帧令全局积压越过门槛，且目标窗口本流未独立触发普通拥塞时，允许原地保留末次更新。桌面只在有活跃窗口、本流无在途 IDR 且全局已拥塞时补查总 IDR 字节数。窗口复用已有查询。未改可靠 TCP 的跨流判定。

主控锁定十份测试文件，在隔离副本撤销和恢复第四版，逐项及逐条观测均与同版本工作区一致。尚需检查 [Pacer 的 reset_layer](crates/rc-net/src/pacer/mod.rs) 在关闭窗口后保留待发分片的情形，以及读取总量与 IDR 字节之间队列发生变化时的行为。饱和减法只防算术下溢，不能提供一致快照。 后续桌面边界测试已复现这两种风险。

### 2026-12-13 · rabbitcontrol-core #57 P0-2 共享队列跨流基线

[跨流回放](crates/rc-session/tests/p0_2_tail_delivery/cross_stream.rs)只让窗口 1 发送大 IDR，目标为桌面、窗口 2 或窗口 8。目标流仅在压力组或门槛下对照各注入一次新画面。[桌面判定](crates/rc-session/src/host_session/mod.rs)和[窗口判定](crates/rc-session/src/host_session/window_streams.rs)按共享积压触发拥塞，却只按本流 IDR 判断是否允许留存，导致该画面在编码前丢失。压力组在 101,000 µs 即消耗序号，桌面在 117,220 µs、两组窗口在 102,870 µs 已可发送，均早于外流 IDR 排空的 129,110 µs。

原版隔离副本仅运行新增的 6 项，测试入口不挂载依赖新版背压接口的单槽测试。第三版运行全部 24 项。原版与第三版两种构建的 6 条跨流观测完全一致。测试入口只调整模块声明顺序以符合 rustfmt，原有 31 条观测未变。此项尚未验证真实 QUIC、可靠 TCP 或混合积压。 本轮三项压力反例已在第四版通过。

### 2026-12-13 · rabbitcontrol-core #57 P0-2 第三版留存保护复测

[采集邮箱](crates/rc-pipeline/src/host/cap_mailbox.rs)用 `Inherited` 标识安全新内容已接替待发送画面，原帧仅在确实被调度循环观察到 IDR 背压时计入背压丢弃。等待中按回绕年龄判断到期。[主机管线](crates/rc-pipeline/src/host/mod.rs)出队时还保留调度器饱和截止值的检查，避免未编码的过期内容推进差分参考。未改 `rc-sched`。若解除背压并出队的时刻恰为 `u32::MAX` 且截止值饱和，调度器仍按原规则拒绝。

主控以七份锁定测试文件、五份生产文件摘要核对隔离撤销及恢复。两种编译模式撤回时都复现第二版的同六项失败，恢复后与工作区一致。跨流共享队列、过期后合法重取及真实平台资源上界尚未签收。 跨流共享队列的失败已在后一轮回放复现。

独立复审通过本流 IDR 背压下已留存画面的换帧、等待编码额度、重复时间戳与过期保护。复审确认上轮六项反例已闭环。阻塞采集源的换帧后唤醒顺序经代码审查，尚未在该组实时覆盖测试中单独实测。

### 2026-12-13 · rabbitcontrol-core #57 P0-2 覆盖后留存与时钟边界复现

[新增用例](crates/rc-session/tests/p0_2_tail_delivery/held_slot.rs)和[受控编码器](crates/rc-session/tests/p0_2_tail_delivery/held_slot_harness.rs)复用已有采集确认与像素标记，锁定七份测试文件。主控在隔离副本复跑首版，对照工作区第二版。每版两种构建的 31 条观测一致，原 24 条与该版此前记录一致。首版能交付两种满载覆盖下的 C，但存在归因错误。第二版清空旧内容的留存标志时也丢掉了新内容的保护，导致 C 被提前弹出，过期后还可能推进差分参考。两版均在仍有背压且时钟等于 `u32::MAX` 时提前丢弃有效帧。跨流拥塞另测。 第三版已修复并复核此组反例。

### 2026-12-13 · rabbitcontrol-core #57 P0-2 第二版连续覆盖记账

**独立评审未通过。** 代码审查发现，单槽被新内容覆盖后，`slot_hold` 清零既结清旧帧的背压归因，也会让新帧失去等待编码额度和过期保护的资格。需分别复现先换帧与先释放背压两种次序，并核查回绕过期、饱和边界及软件差分参考。重复帧带新采样时间属于违反采集契约 C2 的防御性输入，单列验证。跨流场景需按全局队列实际越过各自阈值的时刻判断，不能只看其他流是否有 IDR。上述场景尚无本轮实测结论。 上述单槽及回绕问题已由新增用例复现，跨流项仍待实测。

[采集邮箱](crates/rc-pipeline/src/host/cap_mailbox.rs)把留存原因绑定到具体画面，阻塞源的一次覆盖许可单独管理。新内容取代已留存的 B 时只交接一次 B 的原始采集时刻，C、D 在下次调度前被取代仍计入邮箱覆盖。[主机管线](crates/rc-pipeline/src/host/mod.rs)只为此前留存且已过期的帧跳过软件差分，维持调度器原预算。未增加图像槽。

在独立源码副本按五份测试文件摘要复核原版、首版和第二版，两种构建的逐项结果及同版本观测一致。首版的连续覆盖归因问题已闭环。仍需验证额度满时换帧、时钟回绕、资源释放和多流隔离。过期后未实现合法重取，无资源守卫的裸 GPU 句柄不参与留存。未变更调度器、协议或平台仓。

### 2026-12-13 · rabbitcontrol-core #57 P0-2 首版候选复测

[连续覆盖反例](crates/rc-session/tests/p0_2_tail_delivery/burst.rs)中，B 被管线留存，C、D、E 在下一次调度前依次到达。首版未清除 B 对应的已观察标记，把 C、D 的邮箱覆盖也算成了背压丢弃。主控在两种构建均复现，原 10 项的 23 条观测未变。已锁定 11 项测试供下一版对照。

[桌面会话](crates/rc-session/src/host_session/mod.rs)和[窗口会话](crates/rc-session/src/host_session/window_streams.rs)把本流 IDR 积压传给主机管线，复用采集邮箱单槽。主控在隔离副本撤销并恢复生产补丁，分别核对四份生产文件及四份测试文件摘要。两种构建的撤销与恢复各自重现对应版本的全部 23 条观测。四个 crate 保留基线的全部 1,523 个通过项。审查发现 [邮箱](crates/rc-pipeline/src/host/encode_loop.rs) 仅保存被覆盖帧的最后时间戳，[管线](crates/rc-pipeline/src/host/mod.rs) 按次数补写相同时间戳。须补同一次调度之间的连续覆盖反例，收敛非目标行为和模块体量后再验收。 第二版已补齐该反例并拆分邮箱，记账复测通过。

### 2026-12-13 · rabbitcontrol-core #57 P0-2 末帧交付基线

扩展回放使用独立的采集落槽确认，记录编码、传输提交与接收端呈现的内容及虚拟时刻。由同配置对照实测排空时间构造预算两侧的样本。原版实时覆盖模式中，B 和 C 分别在背压下丢弃，重复 C 被过滤，两种差分策略均未送出新内容。现有测试不涉及实际硬件编解码或跨设备链路。

原仓外回放未找到，在 [p0_2_tail_delivery.rs](crates/rc-session/tests/p0_2_tail_delivery.rs) 及同名测试目录重建。使用虚拟时钟、受控采集及内容标记。预热后送大 IDR 和唯一末次变化，随后静止 2 秒，排空时再次驱动会话。原版压力组 50 次均在 [主机管线](crates/rc-pipeline/src/host/mod.rs) 编码前因背压丢弃，最终仍显示旧标记。复跑使用 `cargo nextest run --locked -p rc-session --test p0_2_tail_delivery --no-tests=fail --no-fail-fast` 和同命令加 `--release`。保留修复后的期望断言。首批覆盖阻塞型采集桩，实时覆盖、截止时间和跨流等情况另验。

> 2026-11-20 ~ 2026-11-28 完整历史过程记录与排错日志已无损归档至 [docs/archive/TASK-LOG-2026-11.md](docs/archive/TASK-LOG-2026-11.md)。
> 2026-11-28 ~ 2026-12-08 过程记录已无损归档至 [docs/archive/TASK-LOG-2026-12.md](docs/archive/TASK-LOG-2026-12.md)。

### 已归档里程碑速览（2026-11-20 ~ 2026-11-28）
- **Phase A–C / T01–T12 / M1 Gate**：完成基础协议与 `rc-sched`（`max_in_flight=2`）、macOS SCK `FrameMailbox` + VT 编解码 + Metal 零拷贝呈现，真实 1080p60 60s 环回达 P50 11.28ms / 70fps 全项通过。
- **M2 / T13–T22（会话、鉴权、输入、剪贴板、托盘与 Tauri UI）**：落地 `rc-session`、`rc-net` urgent 输入独立流与 NAT rebind、`rc-host-macos`、PBKDF2 鉴权与审批、剪贴板同步、`rc-ui` 一体端及 2h soak 0 崩溃闭环。
- **全功能与 ECC PKI/mTLS（M3–M9）**：补齐 `rc-audio`、W2 文件传输 / W3 多 PTY 终端（Owner/Guest 隔离）/ W4 端口转发、P2P v2.1 + `Relay-first 400ms` + Make-Before-Break，以及全链 ECDSA P-256 PKI、Ed25519 PoP 自控与 `:21117` 强制 mTLS。
- **多仓解耦与统一错误规范**：拆分 `TokenBoom` 独立仓库（`rabbitcontrol-spec v1.0.1` / `core` / `apple-media` / `macos` / `server` / `android`），通过 4 个 IoC 注册口保持 `core` 零平台依赖。
- **流畅度与多端协作专项（2026-11-28）**：根治 120Hz 微增量像素滚轮（`0% → 100%` 交付）、整体流畅度、`#6` 硬件上报、`#7/#8` 多控制端「被控中」全端同步与弹窗接管、`#11` 原生分辨率保护。

### 近期记录（2026-11-28 ~ 2026-11-29）

- **2026-12-09 — 健壮性清单与安全加固（`rabbitcontrol-core v0.2.74`，闭环 `#46`、`#17`、`#19` 及 `#28` 遗留项）**：
  - **1) Batch A（停机、时钟与背压）**：统一 `SessionLoopState`（`ReturnErr` 收口至 `shutdown(false)` 跳过断连锁屏）与 `ClientSession::tick`（`post_poll_tick` 错误走 `stop_with`）；`ReconnectPhase::AwaitingVerdict` 增 10s 应用层超时及旧时钟回拨重锚；拆立三域无饱和时钟（`clock32` 自然回绕媒体钟 + `SessionClock64` 控制面单调钟 + `probe_clock64` 无饱和跨端探测钟），彻底根治 71.58 分钟 `u32::MAX` 饱和停表与重连/探活/HUD 失灵；`relay_transport::RxQueue::push_reliable` 改 15s `wait_timeout` + `guard.closed` 即刻返回，超时先入队 `RELAY_RX_STALLED_REASON` 再调 `shutdown_handle.shutdown()` 双向拆链。
  - **2) Batch B（除零与零生产 spawn panic）**：`RuntimePathMonitor` 夹紧 `min_samples.max(1)` 并保护空样本；`rc-net` `QuicTransport` 改 `try_spawn_named` + `shutdown_quic_workers` 7 步防死锁回滚；`rc-client-core` 新增 RAII `CancelBridgeGuard` 替换 4 处裸 `thread::spawn`，6 处生产 `scope.spawn` 改 `Builder::spawn_scoped`（显式 `drop(tx)` 防止 `dual_track` 悬挂），`HostHandle` 线程派生返回 `Err`。
  - **3) Batch C（`#19` 加固、有界采样、更新中转与口令快照）**：`rc-session::generate_session_id()` 用 `OsRng` 生成高熵非零 `u64`；`ConnectionApprover::requires_user_approval()` fail-closed 默认 `true`（仅 `AutoApprover` 覆写 `false`）；`HostSession` 校验规范化 `last_peer_ip`（`(Some, None)` fail-closed）并在同候选第 2 次失败 `ReconnectRequest` 时踢出候选；`input_one_way_samples` 4096 环形覆写；`HostUpdateWorker` `awaiting_relay` 增 300s 超时与统一字段清理，`ControllerUpdateRelay` 在未启用兜底/非法镜像早退时排队发 `UpdateChunkAbort` + 本地 `Failed`（未武装仍静默）；`PasswordState` / `AuthRuntimeState` 锁内维护 `version` 并同锁更新外部 `AtomicU64`，读写原子配对零撕裂。
  - **4) Batch D（终端/信令/抖动/探测与 `#17` §2/§4）**：`TerminalClientEngine` 单一 FIFO 保因果序 + 独立 64 帧控制配额 + 队尾同 `term_id` `Resize` 合并；`signal_client` 按 `session_id` / `wol_*` / 建连类 wire 码（含 `peer_not_found`/`peer_busy`/`relay_capacity_exceeded`/`relay_token_error`）+ 最小 `enqueued_seq` 精确路由，非踢线瞬断且剩余预算 `>=3s` 时经 `status_cv` + `connected_epoch` 等待重连单次重发（遇停机/`auth.*`/`account.*`/`device.*`/`pki.cert_revoked` 即刻退出）；`Backoff::delay_before_with_jitter` 提供 ±20% `u128` 安全夹紧抖动；`HardwareCapsStore` 20s 租约 + `generation` 围栏 + 2 次超时仅内存降级；`debug_log::set_debug_log_dir_override`、`lan_discovery` 平台 mDNS 失败降级内置后端、`BoundedInputQueue` 键鼠抬起释放保护（+64 弹性上限）与 `HostHandle::spawn_cancelable`（25×100ms 9901 绑定重试）。
  - **5) 下游三仓联动与评审闭环**：
    - `rabbitcontrol-android-media`（`1d037fd` + `8d15941`，`0.2.74`，60 unit tests + doc-tests 绿）：`[profile.release]` 改 `panic = "unwind"`，新增 `src/ffi_guard.rs` 对全部 44 个 `pub extern "system"` JNI 入口实施双层 `catch_unwind`（提取/日志/Drop 全入内层保护、`writeln!` 替 `eprintln!`、256 字符截断与敏感词脱敏、固定 `UiError.detail`、先查 `exception_check()`、非空 JSON 查询入口安全降级 `"{}"`/`"[]"`），`src/runtime/session.rs` 切换 `SessionHandle::try_spawn_with_surface`；独立复审 2 轮收敛至 `APPROVED (0 defects)`；在 `core v0.2.74` 发版前合入 `main`，确保随 `v0.2.74` 产出的 `librabbitcontrol_android-arm64-v8a.so` 首次即携带 `ffi_guard` + `panic = "unwind"`。
    - `rabbitcontrol-apple-media`（`233424e`，`v0.2.67`）：锁 `core v0.2.74`，`fmt` / `clippy -D warnings` / `nextest` / `doc-tests` 全绿，`Release xcframework`（`#48225992132` 与 `#48226141154`）均绿并正式发布 `v0.2.67`（`isDraft=false`）。
    - `rabbitcontrol-macos`（`1470fc6` + `9c08a0e` + `19a4ede`，`v0.2.64`）：锁 `core v0.2.74` + `apple-media v0.2.67`（零菱形依赖）；`activate_session_with_cfg` 在变更 `slot` 前通过 `try_spawn_with_surface` 原子启动并清理 `connecting_epoch`；6 处生产裸 `std::thread::spawn` 全改命名 `Builder::spawn` + 安全回退/上抛；`rc-cli` 接入 `rc_session::generate_session_id()`、三域无饱和时钟、`backoff_jitter_seed` 与 `allow_passwordless_resume = !approver.requires_user_approval()`；同步 `tauri.conf.json` 版本与 `docs/MACOS_CLIENT_CAPABILITIES.md` 并拆出 `preallocate_metal_layer_for_session` 至 `session_teardown.rs` 满足 1200 行门禁；独立复审 `APPROVED (0 defects)`，本地 `fmt` / JS / `clippy -D warnings` / `nextest` / `doc-tests` 全绿。
  - **6) 全仓评审、云端 CI/Release 与 Issue 闭环**：10 轮 `core` + 2 轮 `android-media` + 1 轮 `macos`（共 13 轮独立只读对抗评审）全部收敛至 `0 defects`；云端流水线全绿：`Core CI #48224542159`、`Core Release Orchestrator #48225950701`、`Finalize Core Release #48226460429/#48226817724`（`v0.2.74` Release `isDraft=false`，9 份资产齐备）、`apple-media #48225992132/#48226141154`（`v0.2.67` Release `isDraft=false`）、`android-media CI #48225928165/#48226159388` & `Release #48225994480`、`macOS CI #48227445245`；已关闭 `TokenBoom/rabbitcontrol-core#46`、`#17`、`#19` 并在 `#28` 补充收尾记录。

- **2026-12-09 — 闭环 `TokenBoom/rabbitcontrol-core#49`（死代码清理、文档对齐与防御校验 6 项，合入 `core main`，暂不单独打 tag）**：
  - **1) `rc-sched`（`crates/rc-sched/src/{lib,tests}.rs`、`crates/rc-pipeline/src/host/mod.rs`、`crates/rc-loopback/src/fake.rs`、`docs/reference/impl/20-crate-contracts.md`）**：移除永不累加的 `consecutive_drops`、恒为 `false` 的 `Scheduler::take_keyframe_request()`、`SchedulerConfig.idr_request_threshold` 与 `SchedulerStats.keyframe_requests`（同步清理 `HostPipeline` 与 `fake.rs` 死调用，保留 `ControllerPipeline::take_keyframe_request` 与全部调度决策逻辑 100% 不变），全面对齐 R1/R5/Decision::Drop 及契约文档，并补齐 `Budget` 分支丢弃 IDR `needs_keyframe == true` 单测。（注：后续 `rabbitcontrol-win` 升级至下一 `core` tag 时同步删去 `rc-cli/src/cmd/loopback.rs:181` 的 `stats.keyframe_requests` 打印。）
  - **2) `rc-client-core/src/codec_selector/mod.rs`**：删除私有只写不读字段 `HostCodecNegotiator.last_plan` 及其 3 处冗余 `CodecPlan::clone()`。
  - **3) `rc-client-core/src/auth_client/tls_wire.rs` + `tests/http_and_wire.rs`**：`resolve_cert_expiry_unix_sec` 入口无条件复用 `Identity::certs_from_pem(&issued.cert_pem)` 校验非空且无空 DER 块（非法返回 `AuthClientError::Tls`，杜绝损坏响应覆写本地合法设备证书），移除无用 `BufReader` 导入，新增 7 类非法 PEM + 3 条合法过期路径单测。
  - **4) `rc-loopback/src/lib.rs`**：删除 `:477-481` 死变量 `displayed_full` 及错位注释，保留报告统计口径不变。
  - **5) `rc-types/src/{pixel,pixel_tests}.rs`**：`PixelFormat::min_buffer_size` `Nv12`/`I420` 改为 `w*h + 2*ceil(w/2)*ceil(h/2)`（全程 `saturating_*` 零溢出，偶数宽高与原 `w*h*3/2` 等价，奇数宽高匹配真实 4:2:0 平面字节数），修复 `:28` 悬空 `[PixelFormat::plane_dims]` 文档链接，新增奇数/零维/`u32::MAX` 单测。
  - **6) `rc-render/src/{cursor,cursor_tests}.rs`**：`CursorShape::validate` 改为 `checked_mul` 防止 32/64 位尺寸乘法溢出/回绕，新增 `u32::MAX × u32::MAX` 溢出拒绝单测。
  - **7) 评审与验收**：6 项逐项独立评审 + 1 轮全量终审均 `APPROVED (0 defects)`；本地 `fmt` + `RUSTFLAGS="-D warnings" clippy --workspace --all-targets -- -D warnings` + `nextest`（**`1,848 passed, 0 failed, 2 skipped`**）+ `doc-tests` 18/18 + `dev-cert` 全绿。

- **2026-12-09 — 闭环 `TokenBoom/rabbitcontrol-core` 剩余 5 项实质性 Issue（`#16` `#22` `#27` `#45` `#52`，发版 `v0.2.75`，`#54` CapsLock 延后）**：
  - **1) Batch 1（`#16` 文件传输安全与体验闭环）**：`rc-tools` 新增 `ConflictPolicy`（默认 `Fail`，支持 `Fail`/`Overwrite`/`AutoRename`，向后兼容 serde wire 格式）；落盘前关闭临时文件句柄并用原子 `fs::hard_link`（及不支持硬链文件系统安全回退）防止覆写竞态；UTF-8 安全 255 字节 `NAME_MAX` 自动重命名；错误/取消立即清理 `.rcpart`；`FileClientEngine` 上传/下载统一纯时间门控 `<= 10 Hz` 进度回报（终态立即上报）且 `FileClientWorker` 在 `poll_outgoing` 后即刻排空 `local_events`；独立评审 `APPROVED (0 defects)`。
  - **2) Batch 2（`#22` 局域网防伪造与 `fatal_mtls` 防 DoS）**：`MdnsPeerCache` 增源 IP 归属校验（IPv4/IPv6 防跨族/跨源伪造、阻断跨族 `fe80::` 投毒、仅授权 Goodbye 可淘汰、容量上限）与 `PeerTable` 遗留多播冲突拦截；`dial_lan_direct_quic` 通过 `is_local_mtls_config = matches!(e, rc_types::Error::InvalidConfig(_))` 区分本地 mTLS 配置错误与不可信局域网对端证书/SAN 错配，局域网伪造被拒时不毒化 `fatal_mtls` 以保留回退权威 P2P/Relay 能力，而直连权威 P2P/TCP-P2P/Relay 证书错配仍严格 fail-closed；同步对齐 `owner_mtls_routing.rs` 集成测试；独立评审 2 轮收敛 `APPROVED (0 defects)`。
  - **3) Batch 3（`#27` P2P 严格鉴权与移除 UDP P2P v1）**：彻底移除 UDP P2P v1 无鉴权回退，强制 32-hex `punch_secret` 校验（先于冷却/建 socket/延迟）与 RCP2 v2；`p2p/rx.rs` 将 Host 非 RCP2 分包交接严格收窄至 `from_confirmed`；独立评审 `APPROVED (0 defects)`。
  - **4) Batch 4A–4C（`#45` 全套 10 项安全加固）**：
    - **4A（#1 Zeroize + #2 脱敏 `Debug`）**：`rc-session` 引入 `zeroize = "1"`，覆盖全量密钥/口令/Token DTO 与运行时持有者（`AuthSessionManager`/`CertManager`/`RcOwnerTicketSigner`/`ClientSession`/`HostSession`/`ClientAuthenticator`/`HostAuthenticator`/`PunchAuthMode`/`ArbitrationShared`/`PasswordState`/`AuthRuntimeState`/`SharedState`）的 `Zeroize`/`Zeroizing`/`Drop` 清零；全量敏感类型实现脱敏 `Debug`（含 `try_lock()` 防嵌套日志死锁，`DisplayControlMsg` 用 `RedactedSecret`）；独立评审 2 轮 `APPROVED (0 defects)`。
    - **4B（#3–#9 加固）**：控制端（`commands.rs`）与被控端（`host_worker.rs`）双端 `is_newer_version` 防降级 + 可注入 `UpdatePackageVerifier` IoC 与基于 `ring` 的 `verify_file_sha256_and_ecdsa_p256`（在唯一安装出口 `host_relay.rs` `install_verified_update` 前强制校验）；`StillTileRefine` QOI RLE 内存放大守卫与 `StillRefineReceiver` 网格上限 fail-closed；`OwnerTicket` / `AuthSessionManager` 时钟回拨 `u64::MAX` fail-closed（拒绝持久化永不过期凭据）；`HostAuthenticator` 改为只读预查 `OwnerReplayCache::contains`、PoP 验签通过后再原子 `insert_if_new`；`proxy::is_loopback_target` 防遗留八/十六进制 IPv4、IPv4-compatible IPv6、`%zone` 与尾根点绕过；`ui_error::sanitize_untrusted_text` 剥离 ANSI CSI/OSC 与 Unicode BiDi 控制符并按字符边界截断；独立评审 3 轮 `APPROVED (0 defects)`。
    - **4C（#10 全路径强制 HTTPS / TLS 1.3）**：`ServerConfig` 强制 `deserialize_forced_true`、`load_from_path`/`save_to_path` 归一化 `use_https = true`、`is_configured()` 要求 `use_https && ca_cert_pem`、`api_base_url()` 恒 `https://`；`AuthHttpClient`、`signal_client`（移除 `SignalReader/Writer::Plain`，静态 TLS 校验前置至 `token_refresher`/`token_provider` 与 DNS 之前并返回 `TerminalError` 防刷新令牌耗损与重试风暴）及 `tcp_p2p/probe.rs`（移除死明文分支，建 socket 前校验 `tls_config.is_some()`）全面禁止明文 HTTP；15+ 测试套件全面迁移至临时 ECDSA P-256 TLS 1.3 并补全零 TCP 拨号/零令牌拉取负向断言；独立评审 2 轮 `APPROVED (0 defects)`。
  - **5) Batch 5（`#52` `testkit` 解耦、命名与 `#[cfg(test)]` 收口）**：`rc-input` 新增 `NoopInjector` 与 `batch_is_key`（保留 `rc-session::testkit` 重导出与 `fake` 模块兼容下游），生产代码零引用 `testkit`；4 个 `tests_*.rs` 统一更名为 `*_tests.rs`；全仓 20 个生产文件 `#[cfg(test)]` 钩子收敛至 `<= 14` 行（含属性与 `mod tests;`）且 `0` 内联 `#[test]`；独立评审 2 轮 `APPROVED (0 defects)`。
  - **6) 全量终审与本地门禁**：155 文件全量终审 2 轮收敛 `APPROVED (0 defects)`（收口 `platform.rs` 至 14 行），`fmt` / `verify-spec-lock` (`v1.0.2`) / `verify-tag v0.2.75` / `dev-cert` / `clippy -D warnings`（0 警告）/ `nextest`（**`1,866 passed, 0 failed, 2 skipped`**）/ `doc-tests`（18/18）全绿。

- **2026-12-09 — 闭环 `TokenBoom/rabbitcontrol-core#54`（跨平台 CapsLock `0x3A` 协议语义对齐与可选锁定态同步，发版 `v0.2.76`）**：
  - **1) Batch A1/A2（`rc-input` & `rc-session`）**：`rc-input` 导出 `KEY_SCANCODE_CAPS_LOCK = 0x003A`（明确跨平台边沿触发脉冲语义：`pressed = true` + `pressed = false`，被控端仅在 `pressed == true` 翻转）、`KeyboardLockState`（低 3 位 `to_u8/from_u8` 不触碰高位）及 `InputInjector::sync_lock_state` 默认方法；`rc-session` 新增 `HostSession::sync_lock_state`（强校验 `SessionState::Streaming && !is_watch_only()`）；独立评审 `APPROVED (0 defects)`。
  - **2) Batch A3（`rc-client-core`）**：
    - `DisplayControlMsg` 新增向后兼容 JSON 变体 `SetLockState` / `HostLockState`（旧端 `decode_display_ctrl` 静默忽略，零改动 `InputEvent`/`HostFlags`/`SessionCommand`/`SessionUpdate`）；
    - 控制端新增无锁 `LockStateSyncShared`（`pending_lock_state_sync` 每键 2-bit 按字段 CAS 合并 + 瞬时失败下层回填 + `watch_only` 并发非复活守卫，`host_lock_state_bits` 只读无回声缓存并在 `Reconnecting`/`Rebuilt`/`Closed`/线程退出时清零）及 `BoundedInputQueue::wake_transport()`，在 `SessionLoopState::tick_streaming()` 中**先于 `client.tick()`（泵 Stream B）**优先冲刷 `SetLockState`，不经过共享 `display_ctrl_tx`/`pending_display_tx`（杜绝挤占与 Stream B 抢跑双翻）；
    - 被控端新增 `HostDisplayCtrlOutbox::sticky_lock_state` 独立覆盖槽、`WindowSilentInputRouter::sync_lock_state(..., apply_hardware: bool)` 默认方法与 `HostWindowModeState::sync_lock_state`；`display_ctrl_features.rs` 强校验 `!watch_only && host.state() == SessionState::Streaming`，桌面注入器返回 `Ok(Some(lock))` 时单窗路由器仅以 `apply_hardware = false` 同步内存缓存，彻底消除跨线程异步写硬件竞态；独立评审（3 轮）+ 全量终审（2 轮）均 `APPROVED (0 defects)`。
  - **3) 本地全量门禁**：`fmt` / `verify-spec-lock` (`v1.0.2`) / `verify-tag v0.2.76` / `dev-cert` / `clippy --workspace --all-targets -- -D warnings`（0 警告）/ `nextest`（**`1,873 passed, 0 failed, 2 skipped`**）/ `doc-tests`（18/18）全绿。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-apple-media#6/#7/#8/#9/#10` 与四仓联合发版（`core v0.2.77` / `apple-media v0.2.70` / `android-media 0.2.77` / `macos v0.2.65`）**：
  - **1) `apple-media` CI/工程治理闭环（`#6/#7/#8`）**：新增 `.github/workflows/ci.yml`（`ubuntu-latest` 静态/manifest/产物/§13 门禁 + `macos-latest` `clippy`/`nextest`/`doc-test`/iOS 双目标 `cargo check`/`RCMetalRenderer.m` 校验）、在 `release-xcframework.yml` 补齐 `concurrency` 与 `Swatinem/rust-cache@v2`（发版构建由 8m12s 降至 1m20s），并对称升级 `android-media` 工作流；常规 `git rm -r build/` 移除 143 MiB 过期产物（遵守 Tag 不可变红线不洗历史）；外拆 `proxy.rs`/`net_iface.rs` 8 个内联测试（避开内联 `mod apple` 下 `#[path]` 路径解析陷阱）与 `decoder.rs` 17 行测试钩子至 `decoder_test_hooks.rs`。
  - **2) `apple-media#9`（IPv6 ULA 与 Darwin `IN6_IFF_*` 优选，`19d1512`）**：`crates/rc-media-apple/src/net_iface.rs` 接纳 ULA（`fc00::/7`），通过 `SIOCGIFAFLAG_IN6` 跳过 `TENTATIVE | DUPLICATED | DETACHED | DEPRECATED | CLAT46`（根治 iOS 蜂窝 464XLAT 保留地址污染首选 IPv6），并按 `稳定 (0) < TEMPORARY (1) < OPTIMISTIC / ioctl 失败 (2)` 稳定排序与去重；同步修正 `net_iface_tests.rs` 断言并补齐无全局锁竞态单测。
  - **3) `apple-media#10`（线程安全调试日志目录注入，`eae8ed7`）**：实查 `rabbitcontrol-ios` 发现 `RuntimeService` 传入 `data_dir=<AppSupport>/runtime` 而 `DebugLogStore` 读写 `<AppSupport>/rc-core/logs`（且 `rc_debug_log_set_enabled(true)` 早于 `rc_runtime_init` 调用、`hardware-caps-cache.json` 仍读 `RC_CONFIG_DIR`）；因此新增独立 C ABI `rc_debug_log_set_dir`（`RC_HAS_DEBUG_LOG_SET_DIR = 1`）+ 叶子锁 `DEBUG_LOG_DIR_EXPLICIT` 消除并发 TOCTOU，并在 `rc_runtime_init` 支持可选 `logs_dir` 与 4 档向后兼容策略（`显式 logs_dir > 宿主已调 rc_debug_log_set_dir > 存量 RC_CONFIG_DIR > 默认 data_dir/logs`），确保老版 iOS App 升包零路径分叉。
  - **4) 四仓联合发版与下游对齐**：按 §11.3 顺序完成 `core v0.2.77`（`788c1ef`，`isDraft=false`）→ `apple-media v0.2.70`（`a3c2993`）& `android-media 0.2.77`（`5a534b6`）→ `macos v0.2.65`（`f520617`，双架构签名公证 DMG）全绿发版与中文 Release Notes 回填，并更新 `TokenBoom/rabbitcontrol-ios#29` 指向 `v0.2.77` / `apple-media v0.2.70` 及精确 SHA-256。

- **2026-12-10 — `#51` 静态审查全量收口后 macOS 真机基准验证（`core v0.2.77` `788c1ef` + `macos v0.2.65` `f520617`）**：
  - 针对 `TokenBoom/rabbitcontrol-core#51` 全部 33 条子 Issue（`#18`–`#50`）及关联 Issue（`#9`/`#16`/`#17`/`#52`/`#53`/`#54`）均已闭环关闭，在解锁亮屏 + AC Power + 全 3 项 TCC（`RabbitControlDev.app` `com.rabbitcontrol.localdev`）环境下完成生产隔离校验（`rc-ui`/`rc-cli` 默认构建零 `bench-metrics`）、`rc-cli bench run --suite all --runs 1`（S1–S16 全套，报告 `/tmp/rc-bench-v0.2.77.json`）与 `rc-cli bench synth --mode quic`（1080p120 H.264 & 2026×1316@120 HEVC）实测。
  - 关键验证结果：合成 QUIC 零丢帧，1080p120 H.264 E2E P50/95 达 `7.89/10.91 ms`（历史 `8.11/14.38 ms`），2026×1316@120 HEVC E2E P50/95 达 `7.09/7.87 ms`（历史 `7.33/13.56 ms`）；S8 滚轮（`25.19 ms / 100%`）、S9 QUIC 输入（`0.19 ms / 24.66 ms`）、S11 光标收敛（`14.35 ms / 3.66 px`）、S12 键盘（`26.15 ms / 0% drop`）、S13 组合键（`100%`）、S14 音频（`0.99 ms / 0 err`）、S15 剪贴板（`1.68 ms / 100%`）与 S16 TTFF（`150.21 ms / 235/235 0% drop`）全面优于历史基线，确认 `#41`–`#44`/`#47`/`#48` 性能优化零退化。
  - 注：当前 `rabbitcontrol-macos` 本地工作区存在 `rc-platform-macos`/`rc-ui`/`scripts/package-macos.sh` 未提交改动；`TASK.md` 本次回写仅落盘本地尚未提交推送。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-macos#11`（`rc-host-agent` 快速用户切换双实例抢占、`9901` 绑定失败不重试与 6 项连锁隐患根治，`rabbitcontrol-macos` `main` `e3baebb`）**：
  - **1) 根因与连锁问题**：macOS 快速用户切换至 LoginWindow 时 `gui/U`（`euid == U`）的 `rc-host-agent` 仍存活而 LoginWindow 拉起 `euid == 0` 的第二授权实例，双实例同时争抢 `agent.sock`、UDP `9901` 与信令连接（触发 `replaced_by_new_connection` 风暴）；同时旧 `rc-host-agent` 调用阻塞版 `HostHandle::spawn` 且 `9901` 绑定失败置 `None` 后永不重试、`IpcServer` 以 `4ms`（`250Hz`）忙轮询接收连接、`agent` 单大锁覆盖磁盘/子进程/阻塞 `spawn`/`stop`、且停机顺序未先断新连接与排空后台线程。
  - **2) 4 项分层修复（均在 `rabbitcontrol-macos` 单仓闭环，锁定 `core v0.2.77`）**：
    - **Item 1（事件驱动 `IpcServer`）**：`crates/rc-platform-macos/src/unix_cred.rs` 新增安全封装 `PollAcceptEvent` / `poll_two_fds_readable`（macOS `libc::poll`，唤醒 fd 优先于 listener fd，妥善处理 `EINTR`/`POLLERR`/`POLLNVAL`/`POLLHUP`）；`crates/rc-ui/src/service_ipc/{mod,transport}.rs` 拆分为 590/678 行并用 `UnixStream::pair()` 唤醒管道 + `poll(2)` 替代 `4ms` 轮询（空闲唤醒 `250Hz → 0.2Hz`，响应与停机唤醒 `< 0.1ms`）。
    - **Item 2（Agent 启动护栏与 `ThrottleInterval = 10`）**：`crates/rc-ui/src/service_manager/daemon_guard.rs` 新增 `validate_agent_launch_guard`；`plist.rs` 与 `scripts/package-macos.sh` 为 Daemon/Agent plist 与模板显式补充 `ThrottleInterval = 10`（保持 `is_plist_security_outdated` 零误报）。
    - **Item 3（`agent.lock` 三态互斥交接）**：`crates/rc-ui/src/bin/rc-host-agent/instance_lock.rs` 实现 `AgentUserAuth`（支持旧 plist 经 `resolve_service_owner_uid()` 回退）、永不 `unlink` 的 `O_NOFOLLOW | O_NONBLOCK` `flock` `agent.lock`（前 `5s` 每 `100ms` 快速交接、后续 `1s` 分片可取消待机、`EACCES` `5s` 有界瞬态宽限 + 兼容探测无锁旧版 `agent.sock`），并在启动期接入可取消 `should_run_at_startup` 与 `15s` 致命错误冷却防重启风暴。
    - **Item 4（DAG 锁重构、9901 自动重试与 9 步有序停机）**：新增 `host_lifecycle.rs`（`AgentCoordinator` 2 层 DAG：`{config_io_lock, host_spawn_lock, quit_notify_handle} -> agent` 叶子锁；`ipc_server` 置于外部零 `Arc` 循环引用）与 `event_pump.rs`（从 `agent_state.rs` 外拆使单文件降至 860 行、`#[cfg(test)]` 14 行）；先完成 `< 1ms` `start_lan`/`start_signal` 与 `IpcServer::bind_exclusive`（确保不触发 `rc-ui` `2.25s` 建连超时降级单进程），再异步执行 `HostHandle::spawn_cancelable`（内含 `25×100ms` 9901 重试）并按 `state_epoch` 回写漂移字段；绑定失败/`HostUpdate::Stopped`/降级权限态下每 `5s` 节流自动重试恢复；`reject_mtls` 惰性构建；后台 `5s` `Condvar` `SocketWatchdogHandle` 巡检 `agent.sock` `(dev, ino)` 完整性；9 步有序停机最后释放 `agent.lock`。
  - **3) 对抗评审拦截与修复**：方案 2 轮 + 逐项评审 + 3 轮全量终审共拦截并根治：AppKit 主线程持锁执行 `wipe_local_credentials` 改为 `spawn_revoked_wipe_async` 异步擦除并经 `revoked_wipe_pending` + `last_offline_disk_check` 根除与 `rc-agent-offline-auth` 的 Tick-2 竞态；移出锁内 `caffeinate`/`scutil` 子进程与 4 处同步 `stop()`/`stop_all()`（改由 `rc-agent-retire` 卸载）；补齐 `SetRemoteAssist(true)` 并发登出二次校验与 `assist_toggle_seq` 防乱序回滚。最终 `FINAL REVIEW APPROVED — 100% CLEAN`，本地 `fmt`/JS/`bash -n`/`clippy -D warnings`/`nextest` **`723 passed, 0 failed, 35 skipped`** + **`4 doc-tests`** 与云端 `macOS CI #48472574552` 全绿，已同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md`。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-macos#12`（W2 文件传输 `ConflictPolicy` 冲突确认弹窗、`rAF` 增量队列修补、零强制布局、防抖刷新、勾选保留与 FIFO `mkdirTimers`，`rabbitcontrol-macos` `main` `f4583e5`）**：
  - **1) 核查与分层实施（锁定 `core v0.2.77`，单仓闭环）**：确认 8 项中上传进度事件（`core v0.2.77`）与 `tools_portmap.rs` 异步阻塞池（`053d375`）已修，其余 6 项按 3 个 Item 落地：
    - **Item 1（Rust 后端）**：`tools_file.rs` `file_upload`/`file_download` 接入可选 `conflict_policy: Option<ConflictPolicy>`；`error.rs` 锚定 `file.already_exists` 前缀透出可读冲突文案且保证 `!allow_file_transfer` 与 `tool.forbidden` 严格优先；`session_poller.rs` 新增 `coalesce_file_events` 合并同 tick 同 ID 冗余 `Active` 进度并严格保序终态与非传输事件。
    - **Item 2（前端性能与状态）**：移除 `transfer-render.js` `middleTruncate`/`truncateAll` 强制布局（同步清理 `transfer.js` 预览残留引用），改用纯 CSS 省略号；实现按 ID `rAF` 增量修补队列（活跃进度零 DOM 重建、`[data-cancel]` 节点稳态、`AutoRename` 终态文件名/路径及跨会话同 ID 方向同步）；新增 `schedulePaneRefresh`（`150ms` 防抖 + `pane.targetDir` 在途导航保护）、同目录 `selectedKeys`/`scrollTop` 保留与 FIFO + basename 匹配 `mkdirTimers`。
    - **Item 3（冲突弹窗状态机）**：`bridge.js`（1,175 行）接线可选 `conflictPolicy`；新增 `transfer-conflict.js`、`#tr-conflict-backdrop` 弹窗与 `file_transfer_w2_ui.rs` 集成测试，覆盖同步下载冲突与早于 Promise 返回的异步上传冲突（`earlyTerminalById` + `conflictSessionEpoch`）、`applyAll` 同批批量策略、串行先 `fileRemoveTransfer` 再重试、捕获阶段 `Escape` 隔离与 `tool.forbidden` 优先拦截。
  - **2) 验证闭环**：方案 2 轮 + 逐项六维评审 + 全量 Diff 2 轮终审均 `APPROVED — 100% CLEAN`；本地 `fmt`/JS/`bash -n`/`clippy -D warnings`/`nextest` **`727 passed, 0 failed, 35 skipped`** + **`4 doc-tests`** 与云端 `macOS CI #48479688386` 全绿，已同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md`。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-macos#13`（会话/窗口三类修复与附带项收口，`rabbitcontrol-macos` `main` `3ab2465`）**：
  - **1) 核查与分层实施（锁定 `core v0.2.77`，单仓闭环）**：确认跨设备 headless 升级劫持（1-to-N `session-{sid}`）与最小化工具窗恢复（`window/mod.rs` `unminimize()`）已修，其余 4 项按 3 个 Item 闭环：
    - **Item 1（主线程零内联 `LayerLease` 析构）**：`layer_attach.rs` 新增跨平台常驻后台释放线程 `"rc-lease-dropper"`（macOS 每次释放包裹安全 `objc2::rc::autoreleasepool`）与 `MainThreadLeaseGuard`（构造于 `run_on_main_thread` 之前），全量收口 `layer_attach.rs`（含非 macOS 分支）、`session_dispatch.rs`（`NeedsMainThreadDetach` / `stage_rect`）、`session_poller.rs`、`session_teardown.rs`（`teardown_session` 移出 `ActiveSession` / `and_wait` / `blocking` / `parallel_blocking`）与 `main.rs` 全部主线程 `drop(lease)` 点。
    - **Item 2（独立 `ScaleFactorChanged` 跨 DPI 同步 + `fullscreen-changed` 每窗口去重）**：`AppState` 新增叶子锁 `session_window_fullscreen`（`Destroyed` 时清理）；`main.rs` 拆分 `Resized` 与 `ScaleFactorChanged`，后者实时读取 `win.scale_factor()`（对齐 `backingScaleFactor`）调 `handle_session_scale_factor_changed` 即时同步 `drawableSize`/`contentsScale` 并派发 `session://scale-factor-changed` 触发 `session-input.js` 防抖合批 `__rcScheduleStageRectSync()`。
    - **Item 3（真实会话清除 Mock 预设与协商前门禁）**：`session-state.js`/`session-lifecycle.js`/`session-resolution.js` 三处 `DEFAULT_MOCK_PRESETS` 全部限制于 `!IS_TAURI`；`isResolutionControlReady()` 联合校验 `realSessionActive && sessionLifecycleState === 'active' && (seenNegotiated || hasDisplayConfig || width*height > 0)`（兼容晚开 `Hud` 窗口），在 `connecting`/`session_switching`/`reconnecting`/`ended`/`switchConnectionMode`/`triggerStageReconnectNow` 全路径展示禁用占位并关闭「更多」二级菜单；后端 `forward_session_command_inner` 增 `SetStreamParams` 结构校验（拒绝 `(0,0,0)` 与半残维度，放行纯切帧率 `(0,0,fps)`）。
  - **2) 验证闭环**：方案 2 轮 + Items 1–3 逐项评审 + 全量 Diff 终审一次 `APPROVED — 100% CLEAN`；本地 `fmt`/JS/`bash -n`/`clippy -D warnings`/`nextest` **`732 passed, 0 failed, 35 skipped`** + **`4 doc-tests`** 与云端 `macOS CI #48484352936` 全绿，已同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md`。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-macos#14`（被控端自定义验证码强度校验、历史弱口令 fail-closed 与前端弹窗安全交互，`rabbitcontrol-macos` `main` `847400d`）**：
  - **1) 现状核实与分层实施（锁定 `core v0.2.77`，单仓闭环）**：核实 `core v0.2.77` `rc-session/src/auth/rate_limit.rs`（`AuthRateLimiter`）已在全传输链路落地暴力破解指数退避（`<5` 次免锁、第 5–10+ 次 `2s..60s`、1024 槽位防刷表、PBKDF2 10k 次双门控、`OwnerTicket` 豁免），`auto_accept_with_password = true` 属有意识产品设计；按 2 个 Item 根治弱口令漏洞与弹窗交互缺陷：
    - **Item 1（Rust 后端全路径收口）**：新建 `crates/rc-ui/src/host_password.rs`（与外置 `host_password_tests.rs`，全项 `///` 满足 `#![deny(missing_docs)]`），定义 `MIN_CUSTOM_HOST_PASSWORD_LEN = 8`、`MAX_CUSTOM_HOST_PASSWORD_LEN = 64`、4 态 `LoadedHostPassword`、`validate_custom_host_password`（控制字符 → 空白 → 可打印 ASCII → `8..=64`，显式空串/None 表示无密码、纯空格拒绝、日志与报错零明文回显）与 `sanitize_loaded_custom_host_password`；全量接入全部 4 处写路径（`set_host_password_inner`、`persist_custom_host_password_to_path`、`AgentCoordinator::handle_set_password`、`UiSecurityPrefsPatch::apply_to`）及全部 3 处历史加载路径（`AppState::with_initial_configs_and_paths`、`rebind_storage_to_active_paths` 卸载回迁时重建 8 位临时码、`resolve_host_password_mode` 含 `LoginWindow` fail-closed）。
    - **Item 2（前端弹窗校验与抢占安全）**：`app-state.js` `showModal` 新增可选 `canDismiss` 钩子；`app-p2-host.js` 新增与 Rust 100% 同序 `validateCustomHostPassword`，`openCodeSettingsModal` 挂载独立外层 `bodyWrap` + `<p class="rc-modal__error rc-modal__error--spaced" role="alert">`（不偏移 `.rc-modal__input-eye`）、移除 `input.value.trim()` 防止纯空格误转无密码、提交期 `canDismiss: () => !submitting` 拦截 `Escape`/遮罩并禁用按钮、修复 `handleCancel` 双重 `onCancel`；Item 2 对抗评审拦修两项隐蔽缺陷——`applyHostStatus` 新增 `preserveActiveApproval: !wasOpen` 杜绝过期快照（`pendingApproval: null`）误关抢占中的 `openApprovalModal`，以及 `.catch` 先 `setSubmitting(false)` + `extractModalErrorMessage` `try/catch` 兜底防止不可字符串化异常卡死弹窗；新增 `tests/host_password_issue14_ui.rs` 覆盖全场景。
  - **2) 验证闭环**：方案 2 轮 + Items 1–2 逐项六维评审 + 全量 Diff 终审一次 `APPROVED — 100% CLEAN`；本地 `fmt`/JS/`bash -n`/`clippy -D warnings`/`nextest` **`740 passed, 0 failed, 35 skipped`** + **`4 doc-tests`** 与云端 `macOS CI #48488456366` 全绿，已同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md`。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-macos#15`（可靠性、更新器与凭据安全 21 项全量清账，`rabbitcontrol-macos` `main` `2412421` + `TokenBoom/rabbitcontrol-core#56`）**：
  - **1) 全量 21 项审计核实与分层实施（3 项已修复核实：A7 `rc-ui` `server_io_lock` / A11 `status_bar.rs` 主线程派发 / C3 `core` `ConnectGrant` 脱敏；17 项分 4 批落地；C1 跨平台加密存储因 macOS `rc-daemon`/`LoginWindow` 约束透明分拆至 `TokenBoom/rabbitcontrol-core#56`）**：
    - **Item 1（A1–A6 核心可靠性）**：新增 `rc-ui/src/file_lock.rs`（`acquire_file_lock_or_err`）全量迁移 32 处无锁降级写盘点；`rc-clipboard-macos` 修复写失败清 `last_written` / 刷 `raw_last_count` / 禁明文日志与 `<= 1 MiB` 原子回滚；`commands/devices_security.rs` 改 `renew_device_cert_atomic` 移除 `clear_device_cert()` 先删后签并保持 `rc-daemon` 令牌轮换与登出/切号复检；`rc-platform-macos/src/mdns_macos.rs` 用 `Mutex<Option<Arc<WorkerHandle>>>` + `AliveDropGuard` 替换 `OnceLock<Option<...>>` 实现自愈重建；`rc-audio-macos/src/macos_host_mute.rs` 新增 CoreAudio 默认输出切换属性监听 + 非阻塞 self-pipe 跟随线程 + `MUTE_OP_LOCK` 订阅后复检闭环热插拔静音与全设备恢复。
    - **Item 2（A8–A10 显示控制面，零热路径触碰）**：外拆纯安全 `rc-capture-macos/src/ffi/display_power_helpers.rs`，统一壁纸重编阈值 `MAX_WALLPAPER_JPEG_BYTES = 60 KiB`、替换 120ms 盲等为 `wait_for_logical_resolution_with`（`200ms`/`10ms` `.to_even()` 对齐）并移除误导性 `pmset displaysleepnow` 锁屏回退。
    - **Item 3（B1–B5 更新器全链）**：`session-remote-update.js` 严格等待 `cancelRemoteUpdate()` Promise 并加 `cancelInFlight`/`remoteUpdateOpGen` 防竞态；`app-remote-update.js` 先调用 `complete()` 再置 `stage` 并丢弃 `succeeded` 后迟到事件；`service_ipc` + `rc-daemon` + `install_and_verify.rs` 补齐 `WouldBlock`/`TimedOut` 显式超时前缀与 `GetInstallUpdateStatus` 60s 状态对账；`StageDirGuard.keep_dir()` 与 `osascript` `KEEP_STAGE=1` 仅在替换与回滚双重失败时保留 `.bak`；`fetch_latest_release_with` 镜像优先并在 JSON 解析失败/HTML 时回退直连 GitHub。
    - **Item 4（C2/C4/C5 凭据与安全加固）**：抽离 `commands/session_types.rs` 并为全部 13 个含密 Rust 类型实现手写脱敏 `fmt::Debug`；前后端（`commands/auth.rs` + `app-gate.js`）实现严格 fail-closed 两步显式 TOFU Root CA 指纹确认（拒绝空/缺失/仅叶子指纹、慢探测编辑立即恢复按钮、`save: true` 禁用输入防丢提交、`applyGateStatus` 不覆盖在编端口与离页清空探测）；`sanitize_app_prefs_for_ui` 同步剥离 `proxy.password`、`custom_host_password`、`client_lock_salt_hex`、`client_lock_hash_hex`。
  - **2) 验证闭环**：方案 2 轮 + Items 1–4 逐项六维评审 + Gate ③ 52 文件全量 Diff 终审一次 `APPROVED — 100% CLEAN`；本地 `fmt`/JS/`bash -n`/CI 护栏/`clippy -D warnings`/`nextest` **`762 passed, 0 failed, 35 skipped`** + **`4 doc-tests`** 与云端 `macOS CI #48499974679` 全绿，已同步回写 `docs/MACOS_CLIENT_CAPABILITIES.md` 并关闭 `macos#15`；同时更新 `macos#8` 进度评论（Checkbox 1 已随 `core v0.2.77` 完成，仅余真机第二本地账号手工验证）。

- **2026-12-10 — `rabbitcontrol-macos v0.2.66` 正式发版（`6d055f0`，`macOS CI #48501491230` / `macOS Release #48501606821`）**：
  - 对 `v0.2.65..HEAD` 累计 5 笔提交（`#11`–`#15`）执行 Fresh 跨提交整合与发版就绪度终审，一次获 `RELEASE REVIEW APPROVED — READY FOR v0.2.66`；升版 `0.2.66` 并通过本地无补丁全仓门禁（`clippy -D warnings` 0 警告 + `762 passed, 35 skipped` + `4 doc-tests`）与 `macOS CI #48501491230` 后打标推送 `v0.2.66`；`macOS Release #48501606821` 三 job 全绿发布 5 份双架构签名公证 DMG 资产（`isDraft=false`），已回填结构化中文 Release Notes。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-android-media#8`（`init_runtime` 接入 `core v0.2.74` `debug_log::set_debug_log_dir_override` 与 ABI v2 增量调试日志 JNI，`rabbitcontrol-android-media` `main` `b7323e1`）**：
  - **1) 根因与方案落地**：`src/runtime/mod.rs` 引入叶子锁 `DEBUG_LOG_DIR_EXPLICIT` 与生命周期串行锁 `INIT_LOCK`，抽离可测冷启动构造器 `build_android_runtime`（先执行 `CertManager::load_or_init`，成功后才更新 `CODEC_CANDIDATES` / `RC_CONFIG_DIR` / `set_debug_log_dir_override(Some(files_dir.join("logs")))` 再启动 `LanDiscoveryHandle`，杜绝冷启动失败污染目录状态与双线程并发冷启动竞态），同时保真非 UTF-8 路径并拦截空/空白/含 `\0` 路径；`src/lib.rs` 增量暴露 4 个 `ffi_guard` 双层捕获 ABI v2 JNI（`Core_setDebugLogEnabled` / `Core_isDebugLogEnabled` / `Core_debugLogDir` / `Core_setDebugLogDir`）；新增独立测试 `src/runtime/debug_log_tests.rs`（4 项含异步落盘排空验证）与 `src/lib_tests.rs` 1 项，并共享 `GLOBAL_TEST_LOCK` 保障 `cargo test` 单进程并发安全。
  - **2) 门禁与 CI**：方案 3 轮 + Items 1–2 逐项六维评审 + Gate ③ 终审全绿；本地 `fmt` / `bash -n` / `clippy -D warnings` / `nextest`（**`65 passed, 0 failed`**）/ 单进程 `cargo test --locked`（**`65 passed, 0 failed`**）/ `doc-tests` 与云端 `CI #48508949378`（NDK `arm64-v8a` release `.so` + 16 KB ELF 页对齐）全绿，已附证据链关闭 `android-media#8`。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-android-media#7`（Android ULA/IPv6 网卡快照透传、LAN 外部节点归一化与被控端双栈监听/展示格式化，`rabbitcontrol-android-media` `main` `b427510`）**：
  - **1) 根因与方案落地**：`src/platform_android.rs` 新增 `merge_optional_ula_ipv6s_into_json` 无损兼容合并 `"ulaIpv6s"`/`"ula_ipv6s"` 至 `"globalIpv6s"`（保留非法 schema 报错），并由 `core` 自动分流 GUA（`2000::/3`）与 ULA（`fc00::/7`）；`src/runtime/mod.rs` 新增严格 `parse_ipv6_with_optional_zone` + `normalize_external_lan_addr` + `parse_optional_lan_port` 规范化 `[ipv6%zone]:port`、Java 前导 `/`、IPv4-mapped 解包及带 `port`/同节点推断端口的裸/方括号 IPv6（严拒方括号 IPv4、IPv4 `%zone`、畸形 zone、显式 `:0` 与符号端口），并将 `ensure_signal_started` 切换至 `collect_signal_lan_addrs`（`detect_local_interface_ips_for_targets` 输出 IPv4 → GUA → ULA 双栈候选）；`src/runtime/host.rs` 默认监听切换至 `default_host_listen_addr()`（`[::]:9901`）并在 `start_host` 增量返回双栈格式化 `"displayAddr"`；新增独立测试文件 `src/runtime/ipv6_tests.rs`（3 项全场景回归，零新增内联 `#[test]`）。
  - **2) 门禁与 CI**：方案 2 轮 + Items 1–3 逐项六维评审 + Gate ③ 终审全绿；本地 `fmt` / `bash -n` / `clippy -D warnings` / `nextest`（**`68 passed, 0 failed`**）/ 单进程 `cargo test --locked`（**`68 passed, 0 failed`**）/ `doc-tests` 与云端 `CI #48513387203`（NDK `arm64-v8a` release `.so` + 16 KB ELF 页对齐）全绿，已附证据链关闭 `android-media#7`。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-android-media#2`（Android NDK `AMediaCodec` 高分 HEVC 硬解防 IDR 风暴、零输入槽泄漏、Drainer 死锁修复与同钟诊断观测，`rabbitcontrol-android-media` `main` `784601e`）**：
  - **1) 根因与方案落地**：新增跨平台可测 `src/ndk_media/input_policy.rs`（283 行）与 Android NDK 专属 `src/ndk_media/decoder_ops.rs`（354 行），同时将 `src/ndk_media/mod.rs` 精简至 999 行：① P 帧输入出队采用 `12ms` 有界切片（`[1.5, 3.5, 3.5, 3.5]ms < 16.67ms @ 60fps`）吸收 6–11ms 高分 HEVC 硬件瞬时忙而不撕裂参考链且不压爆 `core` `cap=2` 队列，IDR 采用 `20ms` + 至多一次安全 `flush_codec_internal()` + `6ms` 恢复重试；② 严格区分 `AMEDIACODEC_INFO_TRY_AGAIN_LATER (-1)` 与负值错误（`< -1` 立即中止并 `release_codec()`）；③ 彻底堵死 `buf_ptr.is_null() || cap < data.len()` 永久泄漏 `in_idx` 问题（零 0-byte `queueInputBuffer`，按 256 KiB 向上对齐至 4 MiB 单调递增 `min_input_buffer_bytes`，IDR 非致命内联 `configure_with_csd`、P 帧即时 `release_codec()`、超限 `flush_codec_internal()`）；④ 修复 `src/ndk_media/stream.rs::CodecOutputDrainer::stop_and_join()` 未锁 `wake.0` 的 Condvar 丢唤醒死锁；⑤ `MediaDiagnostics` 增量暴露 7 项无锁原子计数/峰值（保留全部 8 项既有 `camelCase` 字段），并在 `is_debug_log_enabled()` 开启时输出 500ms 冷却 `[EVT CLIENT] ndk_decode ...` 对齐事件（关闭态零分配）。
  - **2) 门禁与 CI**：方案 2 轮 + Items 1–3 逐项六维评审 + Gate ③ 终审全绿；本地 `fmt` / `bash -n` / `clippy -D warnings` / `nextest`（**`75 passed, 0 failed`**）/ 单进程 `cargo test --locked`（**`75 passed, 0 failed`**）/ `doc-tests` 与云端 `CI #48517684449`（真实 Android NDK `arm64-v8a` release `.so` 构建 + 16 KB ELF 页对齐）全绿，已附证据链关闭 `android-media#2`。

- **2026-12-10 — 独立核验闭环 `TokenBoom/rabbitcontrol-android-media#1`（拆分 Phase 2 至 `android-media#9`）**：
  - 在 `HEAD`（`784601e`）对 `src/host_android.rs`、`src/host_android_tests.rs`、`src/platform_android.rs` 与 `src/lib.rs` 执行独立只读验收与 6 维缺陷审计，确认原定三项验收标准（`3fe8bf4` GOP 原子队 + `350ms` `RequestIdr` 冷却去重 + `is_pre_encoded_passthrough()`；`87c3eb3` HEVC 硬编协商 + `CodecMismatchSentinel` 回退 + PTS 透传 JNI + `setHostWallpaperJpeg` / `capture_wallpaper_jpeg`）100% 生效且零 P0/P1 缺陷（关联 `android#9/#10/#11` 亦全部关闭）；将需跨仓重写 Kotlin `HostScreenEncoder` 的远期 Phase 2（NDK `AMediaCodec_createInputSurface` 下沉）拆分为独立增强 Issue `TokenBoom/rabbitcontrol-android-media#9` 并附完整证据链关闭 `#1`。

- **2026-12-10 — 闭环 `TokenBoom/rabbitcontrol-android-media#9`（Phase 2 NDK `AMediaCodec_createInputSurface` 零拷贝硬编下沉至 Rust + 透传中段 HEVC→H.264 降级加固，`rabbitcontrol-android-media` `main` `82c9ca2`）**：
  - **1) 架构与四阶段落地**：新增模块化子系统 `src/host_encoder/`（`mod.rs` / `config.rs` / `surface.rs` / `ndk.rs` / `tests.rs`）并扩展 `src/ndk_media/mod.rs::sys`（API 26+/29+ `AMediaCodec_createEncoderByType` / `AMediaCodec_createInputSurface` / `AMediaCodec_setParameters` / `AMediaCodec_getOutputBuffer` / `ANativeWindow_toSurface` / `android_get_device_api_level` / `clock_gettime`）、`src/ffi_guard.rs`（`catch_unwind_jobject`）、`src/host_android.rs`、`src/platform_android.rs` 与 `src/lib.rs`：① `config.rs` 1:1 落地 5 级去重 SoC 降级梯队（API 30/31 门控 `low-latency` / `video-qp-*`）、严格硬件 HEVC 筛选（上限 2 候选、永不回退软件 HEVC/通用 MIME）、VFR 闭环码率控制（`HostBitrateController`）、VPS 感知 Annex-B CSD 补齐与 `CLOCK_MONOTONIC` PTS 夹紧；② `surface.rs` 实现叶锁 `NATIVE_HOST_SURFACE` 移交槽、`AcquiredWindow` RAII（`ANativeWindow_toSurface` 与 `ANativeWindow_release` 严守锁外）、无锁 `NdkEncoderControl`（含 `failed: AtomicBool` 消除 `create_encoder`→`create_capture` 早期故障丢信号窗口）与 350ms `IdrThrottleState`；③ `ndk.rs` 实现单线程独占 `OwnedMediaCodec` RAII + `rc-host-ndk-enc` 8ms 定时出队线程（零每帧 JNI `ByteArray` 拷贝、零 `pollHostEvents()` 码率/IDR 轮询往返、严格先 `AMediaCodec_stop`/`delete` 后 `ANativeWindow_release`），HEVC 故障返回非致命 `Error::Timeout(16ms)` 15 拍熔断回退 H.264、H.264 故障返回致命 `Error::Encoder` 避免永久黑屏与 CPU 空转；④ `host_android.rs` 新增单调水位线 `AttachSurface` / `DetachSurface` 折叠、跨代 ABA 帧隔离及透传模式活跃会话中段 OEM HEVC→H.264 1 次节流 `RequestIdr` 探测与宽限回退；⑤ `platform_android.rs` 与 `lib.rs` 增量导出 3 个默认关闭（100% 兼容旧 APK）的 ABI v2 JNI（`Core.setNativeHostEncoderEnabled` / `Core.acquireHostInputSurface` / `Core.hostEncoderDiagnostics`），极端 ROM H.264 NDK 全败自动回退 Kotlin 透传防退化为彩条假帧。
  - **2) 三门禁、全量验证、CI 与下游适配**：Gate ① 2 轮（清零 5 Blocker）+ Items 1–4 逐项 Gate ②（含清零 `log_host_event` 签名与 `ANativeWindow_toSurface` 等跨目标问题）+ Gate ③ 2 轮收敛 **`CLEAN (0 P0 / 0 P1)`**；本地 `fmt` / `bash -n` / `clippy -D warnings` / `nextest`（**`89 passed, 0 failed`**）/ 单进程 `cargo test --locked --lib`（**`89 passed, 0 failed`**）/ `doc-tests` 全绿；云端 `CI #48582669510`（59s，真实 `cargo ndk -t arm64-v8a --platform 29 --release` + 16 KB ELF 页对齐）一次全绿；已附完整证据链关闭 `TokenBoom/rabbitcontrol-android-media#9` 并向 `TokenBoom/rabbitcontrol-android` 提交专项 Kotlin 适配 Issue `#56`（联动既有 `#55`）。

- **2026-12-11 — 四仓无补丁联合正式发版（`core v0.2.78` `b62169c` / `apple-media v0.2.71` `a8b89e9` / `android-media 0.2.78` `18a4570` / `macos v0.2.67` `e01140a`）**：
  - 按 §11.3 严格串行完成 `rabbitcontrol-core v0.2.78`（`Core CI #48692358083` → `Orchestrator #48692852108` → `apple-media #48692886882` & `android-media #48692888106` → `Finalize #48693357439/#48693810608`，`isDraft=false`，9 份双平台产物齐全，正式发布含 `android-media #8/#7/#2/#9` 的 `librabbitcontrol_android-arm64-v8a.so` 与签名清单）→ 对称升级 `apple-media v0.2.71`（`CI #48693161254` & `Release #48693729862`）与 `android-media 0.2.78`（`CI #48693166508`）→ `rabbitcontrol-macos v0.2.67` 脱补丁锁定 `core v0.2.78` + `apple-media v0.2.71`（`macOS CI #48694171106` & `macOS Release #48694252472` 双架构签名公证 DMG）；三仓 GitHub Release 均已回填结构化中文更新说明，并向 `TokenBoom/rabbitcontrol-android#55` / `#56` 同步评论 `v0.2.78` 链接与精确 SHA-256。
- **2026-12-11 — `rabbitcontrol-win v0.2.17` 正式发版（Windows 锁屏 / UAC 安全桌面 / 管理员窗口 / Ctrl+Alt+Del 远控 + 鼠标落点修复，`rabbitcontrol-win` `main` `7a1a3f6`，**0 行改 `rabbitcontrol-core`**，`2026-12-11`）**
  - **1) 架构**：被控主进程与 `rc-host-agent` 保持普通用户；新增 Session N `LocalSystem` 极简 `rc-daemon desktop-helper`（仅采集+输入，不调 `register_all()`，单句柄四重鉴权，白名单仅 `rabbitcontrol-win.exe`/`rc-host-agent.exe`），Session 0 `rc-daemon` 事件驱动监管并唯一执行 `SendSAS`（`SoftwareSASGeneration = existing | 1`，2s 限流）；画面经 D3D11 `SHARED|SHARED_NTHANDLE` 3 槽只读 NT 纹理零拷贝直通既有 oneVPL/NVENC/AMF，跨 GPU 降级匿名 `FILE_MAP_READ` 共享内存。
  - **2) 流程**：方案 v7 + M1–M5 共 5 个里程碑，每个里程碑独立只读对抗评审至 `VERDICT: PASS`（0 P0/P1/P2）后才推进（M5 第一轮拦修 4 P1 + 2 P2：剪贴板连接时锁屏解锁重放旧板、便携模式提权窗口无本地 SendInput 兜底、`Drop` 排空队列阻塞、窗口模式重复 `SetScreenBounds` 破坏合并）；全仓终审 `PASS`（抽查式）。
  - **3) CI（`windows-latest`，`TokenBoom/rabbitcontrol-win`）**：`fmt` + `clippy --workspace --all-targets -D warnings` + `cargo test --workspace -- --test-threads=1` + `Build Setup & ZIP` 全绿（途中修 `private_interfaces`、`useless_vec`、NPFS `BrokenPipe` 测试竞态、`GetMonitorInfoW` 指针来源）。
  - **4) 真机（`tUXSwrcZU7v2eL5q`，Intel UHD 2560×1440@165Hz + RTX 3080 Ti，经 `termark` 部署 CI 产物，**未在 Windows 编译**）**：覆盖安装 `v0.2.16` 后 `RabbitControlDaemon` 自启，`rc-daemon`(S0, SYSTEM) + `desktop-helper`(S1, SYSTEM) + `rc-host-agent`(S1, 普通用户)；`SoftwareSASGeneration=1`；普通 PowerShell 连 `\\.\pipe\rabbitcontrol-desktop-s1` 被拒（T1/T8 通过）。锁屏/UAC/SAS 交互项（T2–T7）需人工，未在本轮由代理验证。
  - **5) 鼠标错位根因**：`rc-input-win` 注入器默认 `0,0,1920×1080`，core 仅在切屏/切分辨率时下发真实边界，首连主屏时 2560×1440 只能到 75%（右下角够不到，已由用户现象验证）；修复为 `display_probe.rs` 按 `EnumDisplaySettingsW` 探测主屏物理边界（隐式、1s 节流），core 显式下发后以 core 为准，并同步 `desktop-helper` 客户端。
  - **6) 遗留**：冷重启登录前（Winlogon）与 WoL 见 `rabbitcontrol-win#39`；全仓终审为抽查式，IPC 线协议/NT 句柄生命周期以各里程碑评审为准。
- **2026-12-13 — `rabbitcontrol-win v0.2.18` 正式发版（`main` `c780e14`，0 行改 core，4 个新 crate + 渲染器 R-a/b/c + 公平 A/B 压测 + 文件传输同名冲突确认，Release CI `#49055513109` 4/4 全绿发布）**：
  - **1) 架构与核心坑点闭环**：
    - `rc-d3d11` 抽出共享 `TextureRing`（含重建前钩子、重建清旧环与 `DECODER_EPOCH`）及 `PlanarTextureRing`（Y `R8_UNORM` + UV `R8G8_UNORM`，用 D3D11 `SetPrivateDataInterface(PLANAR_UV_GUID)` 直接把 UV 纹理挂在 Y 纹理上，零全局表、零锁、自动绑定生命周期）。
    - `rc-decode-sync` 抽出跨平台无锁同步后端状态机（`SyncGate`/`OutputQueue`/`log_due`），供三原厂解码器共用。
    - `rc-decode-nvdec`（`decoder.rs` 482L + `callbacks.rs` 481L）：真机（RTX 3080 Ti）证实两处关键事实——① CUDA 仅暴露 D3D11 NV12 纹理的 Y 平面，改为 Y/UV 分平面双纹理拷贝后一次打通；② 首 IDR 包打 `CUVID_PKT_DISCONTINUITY` 会被 cuvid parser 丢弃，改为永不对 IDR 置该标志后 HEVC/H.264 均 100% 零丢帧、首帧立即产出、PSNR 与 MF 逐位一致。
    - `rc-decode-vpl`：真机（Intel UHD 770）定位 `MFXVideoDECODE_Query` 内部按 `out->mfx.CodecId` 分发（初始化 `output = input` 后一次打通）；按 LUID + 硬件 + VIA_D3D11 精确选卡并发现编码侧 `rc-encode-vpl` LUID 过滤属性名缺陷，登记为 `TokenBoom/rabbitcontrol-win#40`（本分支未改编码代码）。
    - `rc-decode-amf`：7 个接口 MSVC x64 VFTable 经 `clang++ -fdump-vtable-layouts` 对照 AMD 官方 AMF 头文件核实；严格有界无 `sleep` 退避（50/100ms 墙钟 + 250k/500k 熔断保险丝 + 48×`spin_loop`）、超时必 `Flush` + `NeedKeyframe`、`ArraySize > 1` 缺 `TextureArrayIndex` fail-fast `Fatal(Unsupported)`；无 AMD 实机，仅 `RC_DECODER=native` opt-in，严禁入 `Auto`。
    - `rc-render-win`：`planar_srv.rs`（`GetPrivateData` 仅缓存未命中调用、按 `decoder_epoch` 清 `srv_cache`、先取视图再提交 `video_size`/`still`）与 `stage_timing.rs`（无锁零分配 128 样本 3 点阶段打点，每 300 帧限频日志）。
    - `rc-platform-win/src/decoder_factory.rs`：`Auto`（未设 `RC_DECODER`）100% 维持 MF 零加载原厂 DLL；`RC_DECODER=native` 按适配器厂商启用原厂并自动降级 MF。
  - **2) 评审与 CI**：D1a / D1b / D2a / D2b / D2c / D2d-1 / D2d-2 / D2f / D3a / D3b / D3c / D4a / D4b / R-c 及最终全分支 89 文件对抗评审全部通过（`VERDICT: PASS`，0 P0 / 0 P1），新增生产文件全部 ≤ 800 行，测试全外置 `*_tests.rs`，全链路零 `thread::sleep`，零新增外部 crate 依赖；实机基准见 §12 与 `rabbitcontrol-win/docs/perf-baseline.md`。
  - **3) 遗留**：AMD GPU 实机验证、30 min 长稳与真实 1440p 桌面端到端 A/B（决定是否将 NVDEC/oneVPL 切入 `Auto` 并并入 `media_caps.rs`）留待后续 D5；编码侧 LUID 选卡缺陷追踪在 `rabbitcontrol-win#40`。

- **2026-12-13 — `rabbitcontrol-win v0.2.19` 正式发版（Windows 控制窗口高 DPI 画面自适应、指针坐标对齐与标题栏拖动修复，`rabbitcontrol-win` `main` `eb11c35`，0 行改 core，Release CI `#49128906359` 4/4 全绿发布）**：
  - **1) 根因实证**：① XAML `SwapChainPanel` 在 `session_view.rs` 将逻辑尺寸乘 DPI 转物理像素后，`graphics.rs` 缺少 `IDXGISwapChain2::SetMatrixTransform(1 / CompositionScale)` 逆缩放补偿且未监听 `CompositionScaleChanged`，XAML 合成层二次按系统缩放（如 125%）放大，导致右/底部 ~20% 画面被裁切且鼠标点击偏移（实测截图 1534×904 承载 1648×1072 左侧黑边 90px = 1.25×72px，与推算逐像素吻合）；② `crates/rc-ui/src/ui/assets/session_window.xaml` 的 `SessionDragRegion` 缺少 `Background="Transparent"`，导致标题栏空白区无法命中鼠标按下事件。
  - **2) 四阶段独立施工与评审闭环（均限定 `rabbitcontrol-win`）**：
    - **S1（`b1247d9`，可独立撤回）**：`session_window.xaml` 补 `Background="Transparent"` 并把边距移至左侧 `StackPanel`；抽离 `crates/rc-ui/src/ui/title_drag/{mod.rs, machine.rs, state_test.rs}` 实现锁外 Win32/XAML、零 COM 引用环、`(hwnd, window_gen, pointer_id, press_seq)` 身份守卫、最大化 4 px 抖动阈值与 `SW_RESTORE` 后实时主键复核，统一接管主窗口、登录浮层与会话窗口。
    - **S2（`8fd024f`）**：新增 `crates/rc-render-win/src/panel/{mod.rs, geometry.rs, state.rs, retry.rs, tests.rs}` 与 `crates/rc-ui/src/app/session_geometry/{mod.rs, geometry_test.rs}`，落地统一双精度几何/逆矩阵/letterbox 视口/与 core 比特一致指针归一化、逐链弱引用 `SURFACE_REGISTRY` 与 `PanelSurfaceState`（`buffer_epoch`/`bound_epoch`、R05 唯一持有者移交）、R10 10 布尔快速恢复与单调退避调度器。
    - **S3（`6f22cfa`）**：`crates/rc-ui/src/media/graphics.rs` 初次绑定即设逆矩阵并注册受管表面；新增 `session_geometry/sync.rs` 与 `session_pointer/{mod.rs, ledger.rs, pointer_test.rs}` 监听 `SizeChanged`/`CompositionScaleChanged`/`Loaded`（绕过 `busy`/`client_lock`）、驱动有界 UI `SetSwapChain` 重绑与静屏退避重发，并落实 R06 捕获先于按下、释放先记账再解捕获、`LostFocus` 显式松开远端按住鼠标键及 R10 静屏同尺寸复核。
    - **S4（`1c2df8a`）+ 跨阶段加固（`5448ff5`）**：新增 `crates/rc-render-win/src/panel_resize/{mod.rs, runtime.rs, tests.rs}` 与 `crates/rc-ui/src/app/session_geometry/{immersive.rs, immersive_test.rs}`，经 `rc-platform-win` 显式走 `D3d11Renderer::from_registered_panel`（逐表面独立 `RenderControl`、R05 三态 `HolderStatus` 与延迟锁外 `flush_ui_wake`、`ResizeBuffers` 与 `SetSwapChain` `resizing` 原子互斥、`Present` 前锁定待提交快照防嵌合提交、静止补丁重画矩阵/RTV/状态隔离、`DECODER_EPOCH` 不作废 `last_frame`、G10 全阶段故障注入单测）；`immersive_window.rs` 与 `shell.rs` 拆分两阶段退役、500 ms 有界异步退出及渲染线程 `Hwnd` 失败自动恢复原窗口。
  - **3) 发版与待验说明**：升版 `0.2.19`（`eb11c35`）合入 `main` 并打标 `v0.2.19`，Release CI `#49128906359` 4/4 全绿（`fmt + clippy -D warnings`、`715 passed, 0 failed, 38 ignored`、`Build Setup & ZIP` + 零开发私钥检查、发布 5 份资产并回填中文 Release Notes）；真机高 DPI 多屏目视、远端拖动落点与标题栏实操手感留待真机安装验收。

- **2026-12-14 — `rabbitcontrol-macos v0.2.69` & `rabbitcontrol-win v0.2.20` 双仓正式发版（macOS 主控端跨平台远程检查与静默升级 Windows 被控端，0 行改 core / server）**：
  - **1) 根因定位与零 Core 改动确认**：定位 4 处阻断——① `rabbitcontrol-macos/crates/rc-ui/ui/assets/js/app-p3-devices.js` 右键菜单与 `app-remote-update.js` 静默检查硬编码 `os === "macos"`；② `rabbitcontrol-macos` 后端固定拉取 macOS Release 且 `select_asset_for_target` 仅选 `.dmg`、缓存未按平台隔离；③ `rabbitcontrol-win` 未向 `rc-client-core` 注册 `ClientUpdateHooks`，沿用 `can_self_update() == false` 导致会话窗升级入口隐藏；④ 复核 `rabbitcontrol-core` `v0.2.76..v0.2.79` 既有 `HostVersionInfo`、`RemoteUpdateRequest`、`ClientUpdateHooks`、`HostUpdateWorker`（已动态保留 `.exe` 扩展名）与 `ControllerUpdateRelay`，确认完全跨平台无需改动 Core 或 Server。明确 Windows 不引入自签证书（用户若自行配置 GitHub 镜像站则自担下载源风险），以本地权限与反降级护栏闭环。
  - **2) `rabbitcontrol-macos v0.2.69`（`5e047d6`）三项改造与评审**：
    - 后端：新增 `crates/rc-ui/src/updater_macos/platform_target.rs`（`UpdateTargetPlatform::{Macos, Windows}`、分平台仓库 API 映射、Windows `x86_64` `.exe` 严格匹配拒 `.zip`/错架构）；`updater_macos/mod.rs` 参数化 `.dmg`/`.exe` sidecar `.sha256` 回退；`state/mod.rs` 改为按平台 `HashMap` 隔离缓存；`commands/updater.rs` 为 `check_for_updates`/`get_cached_release` 增可选 `target_os` 并支持多 OS `trigger_remote_update`。
    - 前端主界面与会话窗：`bridge.js`、`app-state.js`、`app-remote-update.js`、`app-nav.js`、`app-p3-devices.js` 隔离 `latestReleasesByOs`（修复 `app-nav.js` 标题栏角标防串版本），向 Windows 开放右键升级入口（Android/iOS/Linux 维持不支持），仅在存在可远控 Windows 设备时按冷却节流触发 Windows 静默检查；`session-state.js`、`session-remote-update.js`、`session-lifecycle.js` 移除会话打开盲拉 macOS 缓存竞态、引入 `releaseOs` + `releaseLookupGen` 防乱序，并仅在 `restarting` 阶段将重连退避扩至 ~96s（普通重连维持 15s）。同步新增 `tests/windows_remote_update_ui.rs` 并回写 `docs/MACOS_CLIENT_CAPABILITIES.md`。
  - **3) `rabbitcontrol-win v0.2.20`（`0ba19d8`）两项改造与评审**：
    - 共享更新内核与 PE 工具：新增 `crates/rc-win32core/src/pe_version.rs`（重解析点检测、`FileVersion`/`ProductVersion` + `VS_FIXEDFILEINFO` 读取、`CreateProcessW` `CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW` 脱离拉起）与 `token::is_current_process_elevated()`；抽离 `crates/rc-appcore/src/updater.rs`（`normalize_pe_semver` 适配 Inno Setup 4 段 `0.2.20.0` 版本号、`check_pe_version_upgrade`、`WinUpdateHooks`、`PRE_RESTART_HOOK` 650ms 前置发送 `ByeReason::SessionSwitching`、`can_self_update()` 按 x86_64 + 300ms `daemon_ipc::reachable_fast()` 或已提权判定），收敛 `rc-ui/src/biz/update_check.rs` 为薄封装并在 `rc-host-win` 与 `rc-ui` 双入口注册钩子。
    - `rc-daemon` 静默安装与安装包：`daemon_ipc` 与 `rc-daemon` 新增 `Request::InstallUpdate`（`INSTALL_IN_FLIGHT` CAS 防重入、同安装目录调用方白名单禁 `rc-cli.exe` + Integrity ≥ Medium、拒绝重解析点、复制至仅 `SYSTEM+BA` 可写 `C:\ProgramData\RabbitControl\UpdateStage\` 后复核 SHA-256 与 PE 反降级、900ms 延迟脱离拉起 `/RC_REMOTE_UPDATE`、启动清理旧暂存）；`installer/rabbitcontrol.iss` 补全 PE 版本资源、支持 `/RC_REMOTE_UPDATE` 跳过 Session 0 GUI 并以 `KillProcessNoTree('rc-daemon.exe')` 消除 `/T` 误杀安装程序风险；`.github/workflows/ci.yml` 传入数值化 `/DMyAppNumericVersion` 避免 `0.0.0-dev-<sha>` 破坏 Inno Setup 版本段。
  - **4) 发版与待验说明**：`rabbitcontrol-macos v0.2.69`（`macOS CI #49194072289`、`macOS Release #49194157879` 3/3 全绿，5 份资产）与 `rabbitcontrol-win v0.2.20`（预检 `#49194077365` 3/3 绿、正式 `Windows CI & Release #49195233306` 4/4 全绿，`722 passed`，5 份资产）均已正式发布并回填中文 Release Notes；macOS→Windows 真机端到端静默覆盖安装与回连待实机验收。

- **2026-12-14 — `rabbitcontrol-win v0.2.21` 正式发版并闭环 `TokenBoom/rabbitcontrol-win#41`（升级 Core 至 `v0.2.79`）**：
  - 将 `rabbitcontrol-win/Cargo.toml` 12 项 Core 直接依赖及 `Cargo.lock` 17 项 Core 包唯一锁定至 `v0.2.79#8e45fe871e6f8f6eb54a642acfa5975e51f7e53a`（提交 `f59a35b`，无本地路径/补丁覆盖，无其他依赖变动）；核对 Windows 工作区无自定义 `Transport` 包装、`rc-capture-win`（DXGI/WGC）与 `rc-platform-win::host_clock_us()` 同源 QPC 单调时钟且 22/45 ms 预算不变。
  - 打标前全量 Windows CI `#49196819106`（3/3 绿）与正式 `Windows CI & Release #49197597978`（4/4 全绿，`fmt + clippy -D warnings`、`722 passed, 0 failed, 38 ignored`、`Build Setup & ZIP` + 零开发私钥校验及 5 份资产发布）均已通过；已回填中文 Release Notes 并参照 `macos#24` 闭环关闭 `TokenBoom/rabbitcontrol-win#41`（真机双端目视场景保留未勾选透明说明）。

- **2026-12-14 — `rabbitcontrol-win` 像素滚轮动态主轴过滤落地（修复 macOS 触控板快滚触发 Windows XAML/Direct Manipulation 单向列表回弹，`8496f26` + `86f31ae`，0 行改 core / macos）**：
  - **1) 方案 Review 拦修 4 项边界漏洞**：审查 `docs/superpowers/plans/2026-12-14-windows-pixel-wheel.md` 并核对 `rc-client-core/src/input_bridge.rs` 与 `rc-dock-proxy-macos/src/ime_view_appkit.rs`，发现：① 活跃单轴态若对纯跨轴 `(±1,0)` 无条件放行并立即切轴，会被 `WheelAccumulator` 亚像素步进击穿回弹保护并劫持主轴，且 `Diagonal` 遇到单条 `(0,-1)` 会立即退回单轴引发 2D 斜滚顿挫；② `push_bounded` 满载 64 淘汰队头旧指令时若清空候选，在 `desktop-helper` 背压期会永久锁死切轴；③ `Idle` 对 `M<4` 等值 `(±1,±1)` 直接锁入 `Diagonal` 以及按键自动连发/抬起重置会打穿保护；④ `Diagonal` 退出 `2.0×` 与单轴 `1.5×` 间存在 `[1.5×,2.0×)` 粘滞死区。已全部在施工前修订方案并落地。
  - **2) 两笔原子提交与逐项六维 Review**：
    - `8496f26`：新增 `crates/rc-input-win/src/wheel_axis.rs`（292 行，零 `unsafe`、零堆分配、X/Y 及四象限完全对称、先扩 `i32` 防 `i16::MIN` 溢出、活跃单轴微量跨轴 2 帧防抖、斜向 6 分制强/软退出、`Idle` `M<4` 等值不锁粘滞斜向）与外置 `wheel_axis_tests.rs`（T1–T6 全量对称性及边界单测）。
    - `86f31ae`：接入 `crates/rc-input-win/src/{lib.rs, worker.rs}`（锁外仅对像素滚轮批取 `Instant::now()`、无有效入队不 `notify_one()`、`HeldKeyTracker` 8 槽仅新键按下边沿重置、`SyncLockState` 不重置、`InjectUnicode` 与变化 `SetScreenBounds` 重置、满队列不清空候选、`handle_event` 对 `(0,0)` 早退、新增带文档注释的 `InputBridge::reset_wheel_axis`）与 `crates/rc-platform-win/src/window_mode/input_router.rs`（`WindowTargetTracker` 同矩形不同窗口及关窗隔离，外置 `input_router_tests.rs`），同步补齐 `worker_tests.rs` / `helper_client_tests.rs`（T7–T9）与 `README.md`。
  - **3) 验证与待验**：`Windows CI & Release #49200205377`（`windows-latest`）`fmt + clippy -D warnings` 与全量工作区单测 **`732 passed, 0 failed, 38 ignored`**（含全部 10 项新增单测）双绿；真机成品新旧 A/B（控制中心画质、系统设置、浏览器与 Excel/2D 画布）待打包后实机复验。

---


## 14. 快速索引

| 我需要 | 文件 |
|---|---|
| 为什么这么设计 | [`reference/design/02-architecture.md`](docs/reference/design/02-architecture.md)（**开头 §0 是 Q1–Q6**） |
| 确切 API 签名 | [`reference/impl/20-crate-contracts.md`](docs/reference/impl/20-crate-contracts.md) |
| 线格式逐字节 | [`reference/impl/10-wire-format.md`](docs/reference/impl/10-wire-format.md) |
| 测试怎么写 | [`reference/impl/30-testing.md`](docs/reference/impl/30-testing.md) |
| 延迟怎么测 | [`reference/impl/40-diagnostics.md`](docs/reference/impl/40-diagnostics.md) |
| 平台坑 | [`reference/design/04-platforms.md`](docs/reference/design/04-platforms.md) |
| 完整里程碑 | [`reference/design/06-milestones.md`](docs/reference/design/06-milestones.md) |
| 为什么不用 Go / 不 fork | [`reference/adr/`](docs/reference/adr/) |
| 原始任务卡全集 | [`reference/tickets/`](docs/reference/tickets/) |
| 历史实测基线与过程日志（2026-11） | [`archive/TASK-LOG-2026-11.md`](docs/archive/TASK-LOG-2026-11.md) |
| 历史实测基线与过程日志（2026-11-28 ~ 2026-12-08） | [`archive/TASK-LOG-2026-12.md`](docs/archive/TASK-LOG-2026-12.md) |
