//! `StillSnapshotSource` 与 `FakeBackend` 快照绑定外置集成测试。

use std::sync::Arc;
use std::time::Duration;

use rc_capture::{
    CaptureBackend, CpuFrame, FakeBackend, FakeBackendConfig, FakeContent, StillSnapshotSource,
};
use rc_types::PixelFormat;

#[test]
fn still_snapshot_source_defaults_to_none_and_attaches_to_fake_backend() {
    struct StaticSource(CpuFrame);
    impl StillSnapshotSource for StaticSource {
        fn snapshot_still_frame(&self) -> Option<CpuFrame> {
            Some(self.0.clone())
        }
    }

    let default_backend = FakeBackend::new(FakeBackendConfig {
        content: FakeContent::Static,
        ..FakeBackendConfig::default()
    })
    .expect("default config ok");
    assert!(default_backend.still_snapshot_source().is_none());

    let expected = CpuFrame {
        width: 4,
        height: 4,
        format: PixelFormat::Bgra8,
        stride: 16,
        data: vec![0x42; 64],
    };
    let mut with_src = FakeBackend::new(FakeBackendConfig {
        content: FakeContent::Static,
        ..FakeBackendConfig::default()
    })
    .expect("config ok")
    .with_still_snapshot_source(Arc::new(StaticSource(expected.clone())));

    assert!(
        with_src
            .next_frame(Duration::from_millis(16))
            .expect("static ok")
            .is_none(),
        "绑定快照源不得改变静止采集语义"
    );
    let src = with_src
        .still_snapshot_source()
        .expect("should expose still_snapshot_source");
    let snap = src.snapshot_still_frame().expect("should capture snapshot");
    assert_eq!(snap.width, expected.width);
    assert_eq!(snap.height, expected.height);
    assert_eq!(snap.data, expected.data);
}
