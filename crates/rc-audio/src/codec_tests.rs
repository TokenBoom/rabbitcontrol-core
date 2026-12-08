use super::*;
use std::f64::consts::TAU;

fn sine_wave_pcm(
    sample_rate: u32,
    channels: u8,
    frames: usize,
    freq_l: f64,
    freq_r: f64,
    amplitude: f64,
    phase_offset_frames: usize,
) -> Vec<i16> {
    let mut out = Vec::with_capacity(frames * usize::from(channels));
    for i in 0..frames {
        let t = (phase_offset_frames + i) as f64 / f64::from(sample_rate);
        let l = ((TAU * freq_l * t).sin() * amplitude).round() as i16;
        out.push(l);
        if channels == 2 {
            let r = ((TAU * freq_r * t).sin() * amplitude).round() as i16;
            out.push(r);
        }
    }
    out
}

fn compute_snr_db(reference: &[i16], decoded: &[i16]) -> f64 {
    assert_eq!(reference.len(), decoded.len());
    let mut signal_power = 0.0_f64;
    let mut noise_power = 0.0_f64;
    for (&r, &d) in reference.iter().zip(decoded.iter()) {
        let rf = f64::from(r);
        let err = rf - f64::from(d);
        signal_power += rf * rf;
        noise_power += err * err;
    }
    assert!(signal_power > 0.0, "reference signal must be non-zero");
    if noise_power == 0.0 {
        return f64::INFINITY;
    }
    10.0 * (signal_power / noise_power).log10()
}

#[test]
fn stereo_20ms_packet_size_and_snr() {
    let pcm = sine_wave_pcm(
        DEFAULT_SAMPLE_RATE,
        DEFAULT_CHANNELS,
        SAMPLES_PER_CHANNEL_20MS,
        440.0,
        660.0,
        20_000.0,
        0,
    );
    assert_eq!(pcm.len(), 1920);

    let encoded = encode_ima_adpcm(&pcm, 2);
    // 8-byte header + 960 bytes nibbles = 968 bytes
    assert_eq!(encoded.len(), 968);

    let decoded = decode_ima_adpcm(&encoded, 2).expect("stereo decode should succeed");
    assert_eq!(decoded.len(), pcm.len());

    let snr = compute_snr_db(&pcm, &decoded);
    assert!(
        snr > 25.0,
        "stereo 440Hz/660Hz sine SNR expected > 25 dB, got {snr:.2} dB"
    );
}

#[test]
fn mono_even_and_odd_round_trip_snr() {
    let pcm = sine_wave_pcm(
        DEFAULT_SAMPLE_RATE,
        1,
        SAMPLES_PER_CHANNEL_20MS,
        440.0,
        440.0,
        22_000.0,
        0,
    );
    let encoded = encode_ima_adpcm(&pcm, 1);
    assert_eq!(encoded.len(), 4 + 480);

    let decoded = decode_ima_adpcm(&encoded, 1).expect("mono decode should succeed");
    assert_eq!(decoded.len(), pcm.len());
    let snr = compute_snr_db(&pcm, &decoded);
    assert!(
        snr > 25.0,
        "mono 440Hz sine SNR expected > 25 dB, got {snr:.2} dB"
    );

    // Odd sample count preserves exact length via odd-tail flag.
    let odd_pcm = &pcm[..333];
    let odd_encoded = encode_ima_adpcm(odd_pcm, 1);
    let odd_decoded = decode_ima_adpcm(&odd_encoded, 1).expect("odd mono decode should work");
    assert_eq!(odd_decoded.len(), 333);
    let odd_snr = compute_snr_db(odd_pcm, &odd_decoded);
    assert!(odd_snr > 25.0, "odd mono SNR {odd_snr:.2} dB");
}

#[test]
fn silence_stays_at_zero() {
    let stereo_silence = vec![0i16; SAMPLES_PER_CHANNEL_20MS * 2];
    let enc_s = encode_ima_adpcm(&stereo_silence, 2);
    let dec_s = decode_ima_adpcm(&enc_s, 2).expect("stereo silence decode");
    assert_eq!(dec_s.len(), stereo_silence.len());
    assert!(dec_s.iter().all(|&s| s.abs() <= 1));

    let mono_silence = vec![0i16; SAMPLES_PER_CHANNEL_20MS];
    let enc_m = encode_ima_adpcm(&mono_silence, 1);
    let dec_m = decode_ima_adpcm(&enc_m, 1).expect("mono silence decode");
    assert_eq!(dec_m.len(), mono_silence.len());
    assert!(dec_m.iter().all(|&s| s.abs() <= 1));
}

#[test]
fn self_contained_packets_survive_dropped_frames() {
    // Encode 5 consecutive 20ms stereo frames, drop frames 1 and 3,
    // and verify frame 2 and frame 4 decode independently with SNR > 25 dB.
    let mut packets = Vec::new();
    let mut originals = Vec::new();
    for idx in 0..5 {
        let pcm = sine_wave_pcm(
            DEFAULT_SAMPLE_RATE,
            2,
            SAMPLES_PER_CHANNEL_20MS,
            440.0,
            440.0,
            18_000.0,
            idx * SAMPLES_PER_CHANNEL_20MS,
        );
        packets.push(encode_ima_adpcm(&pcm, 2));
        originals.push(pcm);
    }

    // Only decode frames 0, 2, 4 (frames 1 and 3 dropped).
    for idx in [0, 2, 4] {
        let decoded = decode_ima_adpcm(&packets[idx], 2).expect("independent frame decode");
        let snr = compute_snr_db(&originals[idx], &decoded);
        assert!(
            snr > 25.0,
            "frame {idx} after dropped neighbor expected SNR > 25 dB, got {snr:.2} dB"
        );
    }
}

#[test]
fn rejects_truncated_and_corrupt_inputs() {
    assert!(decode_ima_adpcm(&[], 1).is_err());
    assert!(decode_ima_adpcm(&[0, 1, 2], 1).is_err());
    assert!(decode_ima_adpcm(&[0; 7], 2).is_err());

    // Invalid channel count.
    assert!(decode_ima_adpcm(&[0; 16], 0).is_err());
    assert!(decode_ima_adpcm(&[0; 16], 3).is_err());
    assert!(encode_ima_adpcm(&[1, 2, 3], 3).is_empty());

    // step_index out of bounds (> 88).
    assert!(decode_ima_adpcm(&[0, 0, 89, 0, 0x12], 1).is_err());
    assert!(decode_ima_adpcm(&[0, 0, 10, 0, 0, 0, 200, 0, 0x12], 2).is_err());

    // Corrupt reserved byte.
    assert!(decode_ima_adpcm(&[0, 0, 0, 0x02, 0x12], 1).is_err());
    assert!(decode_ima_adpcm(&[0, 0, 0, 0x01], 1).is_err());
    assert!(decode_ima_adpcm(&[0, 0, 0, 0x01, 0, 0, 0, 0, 0x12], 2).is_err());
}

#[test]
fn apply_mute_or_gain_behaves_correctly() {
    let mut buf = vec![1000i16, -2000, 20_000, -25_000];
    apply_mute_or_gain(&mut buf, false, 1.0);
    assert_eq!(buf, vec![1000, -2000, 20_000, -25_000]);

    apply_mute_or_gain(&mut buf, false, 0.5);
    assert_eq!(buf, vec![500, -1000, 10_000, -12_500]);

    // Clamping on high gain.
    apply_mute_or_gain(&mut buf, false, 5.0);
    assert_eq!(buf, vec![2500, -5000, i16::MAX, i16::MIN]);

    // Mute zeroes buffer regardless of gain.
    apply_mute_or_gain(&mut buf, true, 1.0);
    assert_eq!(buf, vec![0, 0, 0, 0]);

    // NaN / negative gain also silences cleanly.
    let mut buf2 = vec![1234, -5678];
    apply_mute_or_gain(&mut buf2, false, f32::NAN);
    assert_eq!(buf2, vec![0, 0]);
}
