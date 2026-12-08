use super::*;

#[test]
fn fake_audio_capture_produces_deterministic_20ms_stereo_frames() {
    let mut cap = FakeAudioCapture::new();
    assert_eq!(cap.sample_rate(), DEFAULT_SAMPLE_RATE);
    assert_eq!(cap.channels(), DEFAULT_CHANNELS);

    let f0 = cap.try_recv_frame().expect("frame 0");
    let f1 = cap.try_recv_frame().expect("frame 1");
    assert_eq!(f0.sample_rate, 48_000);
    assert_eq!(f0.channels, 2);
    assert_eq!(f0.timestamp_us, 0);
    assert_eq!(f0.samples.len(), SAMPLES_PER_CHANNEL_20MS * 2);

    assert_eq!(f1.timestamp_us, 20_000);
    assert_eq!(f1.samples.len(), SAMPLES_PER_CHANNEL_20MS * 2);
    assert_ne!(f0.samples, f1.samples);

    // Determinism check: a second instance produces bit-identical frame 0.
    let mut cap2 = FakeAudioCapture::new();
    assert_eq!(cap2.try_recv_frame().expect("frame 0 repeat"), f0);

    assert!(!cap.is_stopped());
    cap.stop();
    assert!(cap.is_stopped());
    assert!(cap.try_recv_frame().is_none());
}

#[test]
fn audio_capture_is_stopped_defaults_to_false() {
    struct MinimalCapture;
    impl AudioCapture for MinimalCapture {
        fn try_recv_frame(&mut self) -> Option<PcmFrame> {
            None
        }
        fn sample_rate(&self) -> u32 {
            DEFAULT_SAMPLE_RATE
        }
        fn channels(&self) -> u8 {
            DEFAULT_CHANNELS
        }
        fn stop(&mut self) {}
    }

    let mut cap = MinimalCapture;
    assert!(!cap.is_stopped());
    cap.stop();
    assert!(!cap.is_stopped());
}

#[test]
fn null_audio_player_counts_and_respects_mute_and_stop() {
    let mut player = NullAudioPlayer::new();
    assert!(!player.is_muted());
    assert!(!player.is_stopped());

    let frame = PcmFrame {
        sample_rate: DEFAULT_SAMPLE_RATE,
        channels: DEFAULT_CHANNELS,
        timestamp_us: 0,
        samples: vec![1000, -1000, 2000, -2000],
    };

    player.push_frame(&frame).expect("push audible");
    assert_eq!(player.played_frames(), 1);
    assert_eq!(player.played_samples(), 4);
    assert_eq!(player.muted_frames(), 0);
    assert_eq!(player.last_samples(), &[1000, -1000, 2000, -2000]);

    player.set_muted(true);
    assert!(player.is_muted());
    player.push_frame(&frame).expect("push muted");
    assert_eq!(player.played_frames(), 1);
    assert_eq!(player.played_samples(), 4);
    assert_eq!(player.muted_frames(), 1);
    assert_eq!(player.total_frames(), 2);
    assert_eq!(player.last_samples(), &[0, 0, 0, 0]);

    player.set_muted(false);
    assert!(!player.is_muted());
    player.push_frame(&frame).expect("push unmuted");
    assert_eq!(player.played_frames(), 2);
    assert_eq!(player.played_samples(), 8);

    player.stop();
    assert!(player.is_stopped());
    assert!(player.push_frame(&frame).is_err());
}

#[test]
fn full_capture_encode_decode_play_round_trip() {
    let mut capture = FakeAudioCapture::new();
    let mut player = NullAudioPlayer::new();

    for idx in 0..5u64 {
        let captured = capture.try_recv_frame().expect("captured frame");
        let encoded = encode_ima_adpcm(&captured.samples, captured.channels);
        assert_eq!(encoded.len(), 968);

        let decoded_samples = decode_ima_adpcm(&encoded, captured.channels).expect("decode packet");
        assert_eq!(decoded_samples.len(), captured.samples.len());

        // Verify high audio fidelity per frame (SNR > 25 dB).
        let mut sig = 0.0_f64;
        let mut err = 0.0_f64;
        for (&orig, &dec) in captured.samples.iter().zip(decoded_samples.iter()) {
            let o = f64::from(orig);
            let d = o - f64::from(dec);
            sig += o * o;
            err += d * d;
        }
        let snr_db = 10.0 * (sig / err.max(1e-9)).log10();
        assert!(
            snr_db > 25.0,
            "round-trip frame {idx} SNR too low: {snr_db:.2} dB"
        );

        let decoded_frame = PcmFrame {
            sample_rate: captured.sample_rate,
            channels: captured.channels,
            timestamp_us: captured.timestamp_us,
            samples: decoded_samples,
        };
        player.push_frame(&decoded_frame).expect("play frame");
    }

    assert_eq!(player.played_frames(), 5);
    assert_eq!(
        player.played_samples(),
        5 * (SAMPLES_PER_CHANNEL_20MS * 2) as u64
    );
    capture.stop();
    player.stop();
}

#[test]
fn audio_silence_gate_suppresses_idle_after_hangover_and_wakes_immediately() {
    assert!(is_pcm_silent(&[], DEFAULT_SILENCE_THRESHOLD));
    assert!(is_pcm_silent(&[0, 1, -2, 2, -1], DEFAULT_SILENCE_THRESHOLD));
    assert!(!is_pcm_silent(&[0, 3, 0], DEFAULT_SILENCE_THRESHOLD));
    assert!(!is_pcm_silent(&[i16::MIN], DEFAULT_SILENCE_THRESHOLD));

    let mut gate = AudioSilenceGate::new(2, 3);
    // 初始即为静音：立即抑制，不发送任何零静音包
    assert!(!gate.should_transmit(&[0, 0, 1, -1]));
    assert!(!gate.should_transmit(&[]));

    // 首帧有声信号：零延迟立即放行并装填 3 帧拖尾
    assert!(gate.should_transmit(&[0, 250, -180, 0]));
    // 随后 3 帧静音拖尾保护淡出
    assert!(gate.should_transmit(&[0, 0, 0, 0]));
    assert!(gate.should_transmit(&[1, -1, 0, 0]));
    assert!(gate.should_transmit(&[2, -2, 0, 0]));
    // 第 4 帧起进入 DTX 静音抑制
    assert!(!gate.should_transmit(&[0, 0, 0, 0]));
    assert!(!gate.should_transmit(&[0, 0, 0, 0]));

    // 再次出现声响立即唤醒；reset 立即清空拖尾
    assert!(gate.should_transmit(&[0, -100]));
    gate.reset();
    assert!(!gate.should_transmit(&[0, 0]));
}
