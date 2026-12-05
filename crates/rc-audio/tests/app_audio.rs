use std::sync::Arc;

use rc_audio::{
    create_app_audio_capture, register_audio_provider, AppAudioFilter, AudioBackendProvider,
    AudioCapture, AudioPlayer, FakeAudioCapture, NullAudioPlayer, PcmFrame, DEFAULT_CHANNELS,
    DEFAULT_SAMPLE_RATE,
};

struct LegacyProvider;

impl AudioBackendProvider for LegacyProvider {
    fn create_system_audio_capture(&self) -> Result<Box<dyn AudioCapture>, String> {
        Ok(Box::new(FakeAudioCapture::new()))
    }

    fn create_audio_player(
        &self,
        _sample_rate: u32,
        _channels: u8,
    ) -> Result<Box<dyn AudioPlayer>, String> {
        Ok(Box::new(NullAudioPlayer::new()))
    }
}

struct TapMutingCapture {
    inner: FakeAudioCapture,
    tap_muting: bool,
}

impl AudioCapture for TapMutingCapture {
    fn try_recv_frame(&mut self) -> Option<PcmFrame> {
        self.inner.try_recv_frame()
    }
    fn sample_rate(&self) -> u32 {
        self.inner.sample_rate()
    }
    fn channels(&self) -> u8 {
        self.inner.channels()
    }
    fn stop(&mut self) {
        self.inner.stop();
    }
    fn is_stopped(&self) -> bool {
        self.inner.is_stopped()
    }
    fn is_hardware_tap_muting(&self) -> bool {
        self.tap_muting
    }
}

struct AppAudioProvider;

impl AudioBackendProvider for AppAudioProvider {
    fn create_system_audio_capture(&self) -> Result<Box<dyn AudioCapture>, String> {
        Ok(Box::new(FakeAudioCapture::new()))
    }

    fn create_audio_player(
        &self,
        _sample_rate: u32,
        _channels: u8,
    ) -> Result<Box<dyn AudioPlayer>, String> {
        Ok(Box::new(NullAudioPlayer::new()))
    }

    fn create_app_audio_capture(
        &self,
        filter: &AppAudioFilter,
    ) -> Result<Box<dyn AudioCapture>, String> {
        if filter.pids.is_empty() && filter.app_ids.is_empty() {
            return Err("empty app audio filter".into());
        }
        Ok(Box::new(TapMutingCapture {
            inner: FakeAudioCapture::with_params(DEFAULT_SAMPLE_RATE, DEFAULT_CHANNELS, 440.0),
            tap_muting: filter.mute_host,
        }))
    }
}

#[test]
fn audio_capture_hardware_tap_muting_defaults_false_and_provider_default_returns_unsupported() {
    let fake = FakeAudioCapture::new();
    assert!(!fake.is_hardware_tap_muting());

    let filter = AppAudioFilter {
        pids: vec![1234, 5678],
        app_ids: vec!["com.example.chat".to_string()],
        mute_host: true,
    };
    let legacy = LegacyProvider;
    let err = legacy
        .create_app_audio_capture(&filter)
        .err()
        .expect("legacy provider default must return unsupported error");
    assert!(err.contains("not supported"), "{err}");
}

#[test]
fn registered_provider_dispatches_create_app_audio_capture_and_reports_tap_muting() {
    let filter = AppAudioFilter {
        pids: vec![4242],
        app_ids: vec!["com.apple.TextEdit".into()],
        mute_host: true,
    };
    // Before registration, global helper returns a readable error.
    let pre_err = create_app_audio_capture(&filter)
        .err()
        .expect("unregistered provider must error");
    assert!(pre_err.contains("registered"), "{pre_err}");

    assert!(register_audio_provider(Arc::new(AppAudioProvider)));
    let mut cap = create_app_audio_capture(&filter).expect("registered app audio capture");
    assert!(cap.is_hardware_tap_muting());
    assert!(cap.try_recv_frame().is_some());
    cap.stop();
    assert!(cap.is_stopped());

    let unmuted_filter = AppAudioFilter {
        mute_host: false,
        ..filter
    };
    let cap2 = create_app_audio_capture(&unmuted_filter).expect("unmuted app audio capture");
    assert!(!cap2.is_hardware_tap_muting());
}
