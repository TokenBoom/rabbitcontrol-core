use super::{compute_pacing_rate_bps, compute_pacing_rate_bps_for_loss};

#[test]
fn loss_adaptive_pacing_preserves_clean_lan_and_backs_off_under_wifi_loss() {
    // Clean LAN (< 0.5% loss or NaN): identical to legacy 1.5x min 36M.
    assert_eq!(
        compute_pacing_rate_bps_for_loss(20_000_000, 0.0),
        compute_pacing_rate_bps(20_000_000)
    );
    assert_eq!(
        compute_pacing_rate_bps_for_loss(20_000_000, 0.0),
        36_000_000
    );
    assert_eq!(
        compute_pacing_rate_bps_for_loss(30_000_000, 0.004),
        45_000_000
    );
    assert_eq!(
        compute_pacing_rate_bps_for_loss(30_000_000, f32::NAN),
        45_000_000
    );

    // Mild Wi-Fi loss (0.5%..2%): 1.25x min 24M.
    assert_eq!(
        compute_pacing_rate_bps_for_loss(19_200_000, 0.01),
        24_000_000
    );
    assert_eq!(
        compute_pacing_rate_bps_for_loss(30_000_000, 0.015),
        37_500_000
    );

    // Moderate Wi-Fi loss (2%..4%): 1.05x min 16M.
    assert_eq!(
        compute_pacing_rate_bps_for_loss(19_200_000, 0.03),
        20_160_000
    );
    assert_eq!(
        compute_pacing_rate_bps_for_loss(12_000_000, 0.03),
        16_000_000
    );

    // Heavy burst tail-drop (>= 4%): 0.85x min 12M.
    assert_eq!(
        compute_pacing_rate_bps_for_loss(20_000_000, 0.05),
        17_000_000
    );
    assert_eq!(
        compute_pacing_rate_bps_for_loss(10_000_000, 0.08),
        12_000_000
    );
}
