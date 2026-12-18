use super::*;

pub(crate) type DisplayMaxRefreshHzProvider = Arc<dyn Fn(Option<u32>) -> Option<u32> + Send + Sync>;

thread_local! {
    static TEST_OUTBOUND_INTERFACE_BINDER: std::cell::RefCell<Option<OutboundInterfaceBinder>> =
        const { std::cell::RefCell::new(None) };
    static TEST_INTERFACE_DISCOVERER: std::cell::RefCell<Option<InterfaceDiscoverer>> =
        const { std::cell::RefCell::new(None) };
    static TEST_DISPLAY_MAX_REFRESH_HZ: std::cell::RefCell<Option<DisplayMaxRefreshHzProvider>> =
        const { std::cell::RefCell::new(None) };
}

pub(crate) struct TestDisplayMaxRefreshHzGuard {
    prev: Option<DisplayMaxRefreshHzProvider>,
}

impl Drop for TestDisplayMaxRefreshHzGuard {
    fn drop(&mut self) {
        TEST_DISPLAY_MAX_REFRESH_HZ.with(|slot| {
            *slot.borrow_mut() = self.prev.take();
        });
    }
}

pub(crate) fn set_test_display_max_refresh_hz(hz: Option<u32>) -> TestDisplayMaxRefreshHzGuard {
    set_test_display_max_refresh_hz_fn(Arc::new(move |_| hz))
}

pub(crate) fn set_test_display_max_refresh_hz_fn(
    provider: DisplayMaxRefreshHzProvider,
) -> TestDisplayMaxRefreshHzGuard {
    let prev = TEST_DISPLAY_MAX_REFRESH_HZ.with(|slot| slot.borrow_mut().replace(provider));
    TestDisplayMaxRefreshHzGuard { prev }
}

pub(super) fn try_get_test_display_max_refresh_hz(display_id: Option<u32>) -> Option<Option<u32>> {
    TEST_DISPLAY_MAX_REFRESH_HZ
        .with(|slot| slot.borrow().clone())
        .map(|provider| provider(display_id))
}

pub(super) fn fill_outbound_binder(
    out: &mut Option<std::io::Result<()>>,
    sock: &socket2::Socket,
    iface: &crate::net_iface::LocalInterface,
    is_ipv6: bool,
) {
    *out = try_invoke_test_outbound_interface_binder(sock, iface, is_ipv6);
}

pub(super) fn fill_interface_discoverer(
    out: &mut Option<Vec<crate::net_iface::RawNetworkInterface>>,
) {
    *out = try_invoke_test_interface_discoverer();
}

pub(super) fn fill_device_hardware_info(out: &mut Option<DeviceHardwareInfo>) {
    *out = get_test_device_hardware_info();
}

pub(super) fn fill_display_max_refresh_hz(out: &mut Option<Option<u32>>, display_id: Option<u32>) {
    *out = try_get_test_display_max_refresh_hz(display_id);
}

pub(crate) struct TestOutboundBinderGuard;

impl Drop for TestOutboundBinderGuard {
    fn drop(&mut self) {
        TEST_OUTBOUND_INTERFACE_BINDER.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

pub(crate) fn set_test_outbound_interface_binder(
    binder: OutboundInterfaceBinder,
) -> TestOutboundBinderGuard {
    TEST_OUTBOUND_INTERFACE_BINDER.with(|slot| {
        *slot.borrow_mut() = Some(binder);
    });
    TestOutboundBinderGuard
}

pub(crate) type ScopedOutboundInterfaceBinder = Arc<
    dyn Fn(&socket2::Socket, &crate::net_iface::LocalInterface, bool) -> Option<std::io::Result<()>>
        + Send
        + Sync,
>;

static GLOBAL_TEST_OUTBOUND_BINDER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static GLOBAL_TEST_OUTBOUND_BINDER: std::sync::Mutex<Option<ScopedOutboundInterfaceBinder>> =
    std::sync::Mutex::new(None);

pub(crate) struct GlobalTestOutboundBinderGuard {
    _serial_guard: std::sync::MutexGuard<'static, ()>,
}

impl Drop for GlobalTestOutboundBinderGuard {
    fn drop(&mut self) {
        *GLOBAL_TEST_OUTBOUND_BINDER
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }
}

pub(crate) fn set_global_test_outbound_interface_binder(
    binder: ScopedOutboundInterfaceBinder,
) -> GlobalTestOutboundBinderGuard {
    let serial_guard = GLOBAL_TEST_OUTBOUND_BINDER_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *GLOBAL_TEST_OUTBOUND_BINDER
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(binder);
    GlobalTestOutboundBinderGuard {
        _serial_guard: serial_guard,
    }
}

pub(super) fn try_invoke_test_outbound_interface_binder(
    sock: &socket2::Socket,
    iface: &crate::net_iface::LocalInterface,
    is_ipv6: bool,
) -> Option<std::io::Result<()>> {
    if let Some(res) = TEST_OUTBOUND_INTERFACE_BINDER
        .with(|slot| slot.borrow().clone())
        .map(|binder| binder(sock, iface, is_ipv6))
    {
        return Some(res);
    }
    let global = GLOBAL_TEST_OUTBOUND_BINDER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    global.and_then(|binder| binder(sock, iface, is_ipv6))
}

pub(crate) struct TestInterfaceDiscovererGuard;

impl Drop for TestInterfaceDiscovererGuard {
    fn drop(&mut self) {
        TEST_INTERFACE_DISCOVERER.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

pub(crate) fn set_test_interface_discoverer(
    discoverer: InterfaceDiscoverer,
) -> TestInterfaceDiscovererGuard {
    TEST_INTERFACE_DISCOVERER.with(|slot| {
        *slot.borrow_mut() = Some(discoverer);
    });
    TestInterfaceDiscovererGuard
}

pub(super) fn try_invoke_test_interface_discoverer(
) -> Option<Vec<crate::net_iface::RawNetworkInterface>> {
    TEST_INTERFACE_DISCOVERER
        .with(|slot| slot.borrow().clone())
        .map(|discoverer| discoverer())
}

static TEST_DEVICE_HARDWARE_INFO_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

static TEST_DEVICE_HARDWARE_INFO: std::sync::Mutex<Option<DeviceHardwareInfo>> =
    std::sync::Mutex::new(None);

pub(crate) struct TestDeviceHardwareInfoGuard {
    _serial_guard: std::sync::MutexGuard<'static, ()>,
}

impl TestDeviceHardwareInfoGuard {
    pub(crate) fn set(&self, info: Option<DeviceHardwareInfo>) {
        *TEST_DEVICE_HARDWARE_INFO
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = info;
    }
}

impl Drop for TestDeviceHardwareInfoGuard {
    fn drop(&mut self) {
        *TEST_DEVICE_HARDWARE_INFO
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }
}

pub(crate) fn lock_test_device_hardware_info() -> TestDeviceHardwareInfoGuard {
    let serial_guard = TEST_DEVICE_HARDWARE_INFO_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *TEST_DEVICE_HARDWARE_INFO
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
    TestDeviceHardwareInfoGuard {
        _serial_guard: serial_guard,
    }
}

pub(super) fn get_test_device_hardware_info() -> Option<DeviceHardwareInfo> {
    TEST_DEVICE_HARDWARE_INFO
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

struct DefaultHooks;
impl ClientPlatformHooks for DefaultHooks {}

struct CustomHooks;
impl ClientPlatformHooks for CustomHooks {
    fn device_hardware_info(&self) -> DeviceHardwareInfo {
        DeviceHardwareInfo {
            cpu_model: "Apple M3 Max".to_string(),
            mac_address: "aa:bb:cc:dd:ee:ff".to_string(),
            total_memory_mb: 32768,
            os_version: "macOS 15.1".to_string(),
            gpu_model: "Apple M3 Max".to_string(),
        }
    }

    fn display_max_refresh_hz(&self, display_id: Option<u32>) -> Option<u32> {
        match display_id {
            None => Some(120),
            Some(2) => Some(240),
            Some(_) => None,
        }
    }

    fn display_native_resolution(&self, display_id: Option<u32>) -> Option<Resolution> {
        match display_id {
            None => Some(Resolution::new(3024, 1964)),
            Some(2) => Some(Resolution::new(2561, 1441)),
            Some(3) => Some(Resolution::new(1, 1080)),
            Some(_) => None,
        }
    }
}

#[test]
fn device_hardware_info_serde_and_default_hooks() {
    let guard = lock_test_device_hardware_info();
    let empty = DeviceHardwareInfo::default();
    assert!(empty.is_empty());
    assert_eq!(DefaultHooks.device_hardware_info(), empty);
    assert_eq!(device_hardware_info(), empty);
    assert_eq!(
        DefaultHooks.virtual_display_capability(),
        VirtualDisplayCapability::Unsupported
    );
    assert_eq!(
        virtual_display_capability(),
        VirtualDisplayCapability::Unsupported
    );

    // 缺省字段与 null 值均可安全反序列化
    let from_empty_obj: DeviceHardwareInfo = serde_json::from_str("{}").unwrap();
    assert_eq!(from_empty_obj, empty);

    let from_nulls: DeviceHardwareInfo = serde_json::from_str(
        r#"{
            "cpu_model": null,
            "mac_address": null,
            "total_memory_mb": null,
            "os_version": null,
            "gpu_model": null
        }"#,
    )
    .unwrap();
    assert_eq!(from_nulls, empty);

    // 全字段 roundtrip
    let full = CustomHooks.device_hardware_info();
    assert!(!full.is_empty());
    let json = serde_json::to_string(&full).unwrap();
    let parsed: DeviceHardwareInfo = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, full);

    // 同一串行守卫作用域内测试覆写与清理，避免并行单测竞争
    guard.set(Some(full.clone()));
    assert_eq!(device_hardware_info(), full);
    guard.set(None);
    assert_eq!(device_hardware_info(), empty);

    // 脏控制字符、NUL、首尾空白、多字节 UTF-8 越界截断与 total_memory_mb 上限钳制
    let dirty = DeviceHardwareInfo {
        cpu_model: format!("  Apple\0 M3\r\n {}", "芯".repeat(50)),
        mac_address: format!(" aa:bb:cc:dd:ee:ff\n\t{}", "x".repeat(80)),
        total_memory_mb: u64::MAX,
        os_version: format!("macOS 15.2\0\r\n {}", "a".repeat(200)),
        gpu_model: format!("  GPU\t\0Model {}  ", "中".repeat(50)),
    };
    guard.set(Some(dirty));
    let sanitized = device_hardware_info();
    assert!(!sanitized.cpu_model.contains('\0'));
    assert!(!sanitized.cpu_model.chars().any(char::is_control));
    assert!(sanitized.cpu_model.len() <= MAX_CPU_MODEL_BYTES);
    assert!(sanitized.cpu_model.starts_with("Apple M3 "));
    assert!(!sanitized.mac_address.chars().any(char::is_control));
    assert!(sanitized.mac_address.len() <= MAX_MAC_ADDRESS_BYTES);
    assert_eq!(sanitized.total_memory_mb, MAX_TOTAL_MEMORY_MB);
    assert!(!sanitized.os_version.contains('\0'));
    assert!(!sanitized.os_version.chars().any(char::is_control));
    assert!(sanitized.os_version.len() <= MAX_OS_VERSION_BYTES);
    assert!(!sanitized.gpu_model.contains('\0'));
    assert!(!sanitized.gpu_model.chars().any(char::is_control));
    assert!(sanitized.gpu_model.len() <= MAX_GPU_MODEL_BYTES);
    guard.set(None);
    assert_eq!(device_hardware_info(), empty);
}

#[test]
fn display_max_refresh_hz_default_and_scoped_thread_local_override() {
    // 默认 trait 实现与未注册钩子均返回 None
    assert_eq!(DefaultHooks.display_max_refresh_hz(None), None);
    assert_eq!(DefaultHooks.display_max_refresh_hz(Some(42)), None);
    assert_eq!(display_max_refresh_hz(None), None);
    assert_eq!(display_max_refresh_hz(Some(1)), None);

    // 自定义 trait 实现可按 display_id 返回真实物理刷新率
    assert_eq!(CustomHooks.display_max_refresh_hz(None), Some(120));
    assert_eq!(CustomHooks.display_max_refresh_hz(Some(2)), Some(240));
    assert_eq!(CustomHooks.display_max_refresh_hz(Some(99)), None);

    // 线程局部守卫：固定值覆写、嵌套恢复与 Drop 自动清零
    {
        let _outer = set_test_display_max_refresh_hz(Some(120));
        assert_eq!(display_max_refresh_hz(None), Some(120));
        assert_eq!(display_max_refresh_hz(Some(7)), Some(120));
        {
            let _inner = set_test_display_max_refresh_hz(Some(240));
            assert_eq!(display_max_refresh_hz(None), Some(240));
            assert_eq!(display_max_refresh_hz(Some(7)), Some(240));
        }
        assert_eq!(display_max_refresh_hz(None), Some(120));
    }
    assert_eq!(display_max_refresh_hz(None), None);

    // 线程局部守卫：按显示器 ID 映射覆写，并支持显式覆写为 None 及非法 Some(0) 清洗为 None
    {
        let _zero_guard = set_test_display_max_refresh_hz(Some(0));
        assert_eq!(display_max_refresh_hz(None), None);
        assert_eq!(display_max_refresh_hz(Some(1)), None);
    }
    {
        let _fn_guard = set_test_display_max_refresh_hz_fn(Arc::new(|id| match id {
            None => Some(60),
            Some(0) => Some(0),
            Some(10) => Some(360),
            Some(_) => None,
        }));
        assert_eq!(display_max_refresh_hz(None), Some(60));
        assert_eq!(display_max_refresh_hz(Some(0)), None);
        assert_eq!(display_max_refresh_hz(Some(10)), Some(360));
        assert_eq!(display_max_refresh_hz(Some(11)), None);
    }
    assert_eq!(display_max_refresh_hz(None), None);
    assert_eq!(display_max_refresh_hz(Some(10)), None);
}

#[test]
fn placeholder_mac_is_rejected_in_wol_and_cleared_in_hardware_info() {
    use crate::wol::{normalize_mac_addr, parse_mac_addr_bytes};

    // 精确拦截 Android/iOS/macOS 隐私占位假 MAC 02:00:00:00:00:00（冒号与短横线形式）
    assert_eq!(normalize_mac_addr("02:00:00:00:00:00"), None);
    assert_eq!(normalize_mac_addr("02-00-00-00-00-00"), None);
    assert_eq!(parse_mac_addr_bytes("  02:00:00:00:00:00  "), None);
    assert_eq!(parse_mac_addr_bytes("02-00-00-00-00-00"), None);

    // 其他 02:xx:... 合法本地管理单播 MAC 必须继续放行
    assert_eq!(
        normalize_mac_addr("02:11:22:33:44:55"),
        Some("02:11:22:33:44:55".to_string())
    );
    assert_eq!(
        normalize_mac_addr("02-11-22-33-44-55"),
        Some("02:11:22:33:44:55".to_string())
    );

    // DeviceHardwareInfo::sanitized() 清空占位假 MAC，保留合法本地管理 MAC
    for fake in [
        "02:00:00:00:00:00",
        "02-00-00-00-00-00",
        "  02:00:00:00:00:00\r\n",
    ] {
        let info = DeviceHardwareInfo {
            mac_address: fake.to_string(),
            ..Default::default()
        };
        assert_eq!(info.sanitized().mac_address, "");
    }

    let valid_laa = DeviceHardwareInfo {
        mac_address: "02:11:22:33:44:55".to_string(),
        ..Default::default()
    };
    assert_eq!(valid_laa.sanitized().mac_address, "02:11:22:33:44:55");
}

#[test]
fn display_native_resolution_defaults_and_sanitization() {
    // 默认 trait 实现与未注册全局钩子均返回 None
    assert_eq!(DefaultHooks.display_native_resolution(None), None);
    assert_eq!(DefaultHooks.display_native_resolution(Some(2)), None);
    assert_eq!(display_native_resolution(None), None);
    assert_eq!(display_native_resolution(Some(2)), None);
    assert_eq!(main_display_native_resolution(), None);

    // 自定义 trait 实现按 display_id 返回对应面板原生分辨率
    assert_eq!(
        CustomHooks.display_native_resolution(None),
        Some(Resolution::new(3024, 1964))
    );
    assert_eq!(
        CustomHooks.display_native_resolution(Some(2)),
        Some(Resolution::new(2561, 1441))
    );
    assert_eq!(CustomHooks.display_native_resolution(Some(99)), None);

    // 验证与自由函数一致的偶数归一化及 < 2 退化过滤语义
    let sanitize = |r: Option<Resolution>| {
        r.map(|res| res.to_even())
            .filter(|res| res.width >= 2 && res.height >= 2)
    };
    assert_eq!(
        sanitize(CustomHooks.display_native_resolution(Some(2))),
        Some(Resolution::new(2560, 1440))
    );
    assert_eq!(
        sanitize(CustomHooks.display_native_resolution(Some(3))),
        None
    );
}
