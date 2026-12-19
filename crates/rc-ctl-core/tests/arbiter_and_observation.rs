//! `ControlArbiter` 四态安全不变量与 `ObservationStore` 精确坐标反算/淘汰单测。

use std::time::{SystemTime, UNIX_EPOCH};

use rc_ctl_core::arbiter::{ControlArbiter, ControlState};
use rc_ctl_core::error::CtlErrorCode;
use rc_ctl_core::observation::{
    ObservationRecord, ObservationStore, PixelRect, MAX_OBSERVATIONS_PER_SESSION,
    OBSERVATION_TTL_MS,
};

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("rcctl-test-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn arbiter_enforces_observe_only_human_pause_and_safe_takeover_disconnect() {
    // 1) ObserveOnly cannot be upgraded by viewer or agent.
    let mut obs = ControlArbiter::new(false);
    assert_eq!(obs.state(), ControlState::ObserveOnly);
    assert_eq!(
        obs.check_agent_write().unwrap_err().code,
        CtlErrorCode::ControlDenied
    );
    assert_eq!(
        obs.viewer_resume().unwrap_err().code,
        CtlErrorCode::ControlDenied
    );
    assert_eq!(
        obs.viewer_takeover().unwrap_err().code,
        CtlErrorCode::ControlDenied
    );

    // 2) Control session: pause -> HumanPaused (exit code 10), Agent yield cannot resume.
    let mut ctl = ControlArbiter::new(true);
    assert_eq!(ctl.state(), ControlState::AgentControl);
    let gen1 = ctl.check_agent_write().expect("agent allowed");

    let tr = ctl.viewer_pause().expect("pause");
    assert_eq!(tr.state, ControlState::HumanPaused);
    assert!(tr.release_held_inputs);
    assert!(tr.control_generation > gen1);

    let err = ctl.check_agent_write().unwrap_err();
    assert_eq!(err.code, CtlErrorCode::HumanPaused);
    assert_eq!(err.exit_code(), 10);

    // 3) Takeover -> HumanTakeover (exit code 11), generation mismatch rejected.
    let tr_take = ctl.viewer_takeover().expect("takeover");
    assert_eq!(tr_take.state, ControlState::HumanTakeover);
    assert!(tr_take.release_held_inputs);
    assert_eq!(
        ctl.check_agent_write().unwrap_err().code,
        CtlErrorCode::HumanTakeover
    );
    assert_eq!(ctl.check_agent_write().unwrap_err().exit_code(), 11);
    assert!(ctl
        .check_human_write(Some(tr_take.control_generation))
        .is_ok());
    assert!(ctl
        .check_human_write(Some(tr_take.control_generation - 1))
        .is_err());

    // 4) Closing browser tab during HumanTakeover MUST fall back to HumanPaused, NEVER AgentControl!
    let tr_disc = ctl.on_takeover_viewer_disconnected();
    assert_eq!(tr_disc.state, ControlState::HumanPaused);
    assert!(tr_disc.release_held_inputs);
    assert_eq!(
        ctl.check_agent_write().unwrap_err().code,
        CtlErrorCode::HumanPaused
    );

    // 5) Only viewer_resume unlocks back to AgentControl.
    let tr_res = ctl.viewer_resume().expect("resume");
    assert_eq!(tr_res.state, ControlState::AgentControl);
    assert!(ctl.check_agent_write().is_ok());
}

#[test]
fn observation_store_maps_cropped_pixel_centers_evicts_ring_and_cleans_png_files() {
    let dir = unique_temp_dir("obs");
    let mut store = ObservationStore::new("s1");

    // Full-screen downscaled 2560x1440 -> 1280x720, cropped region (640, 360, 1280x720) -> 640x360.
    let p0 = dir.join("obs_1.png");
    std::fs::write(&p0, b"png").unwrap();
    let id = store.allocate_id();
    assert_eq!(id, "s1:obs_1");
    store.insert(ObservationRecord {
        observation_id: id.clone(),
        session_id: "s1".to_string(),
        geometry_epoch: 1,
        frame_seq: 10,
        source_size: [2560, 1440],
        source_rect: PixelRect {
            x: 640,
            y: 360,
            width: 1280,
            height: 720,
        },
        image_size: [640, 360],
        image_path: p0.clone(),
        created_at_ms: 1_000,
        tile_hashes: vec![1; 64],
    });

    // Center of cropped image (320, 180) maps to ~center of 2560x1440 -> ~32768.
    let (nx, ny, _) = store.map_to_normalized(&id, 320, 180, 2_000).expect("map");
    assert!((i32::from(nx) - 32768).abs() <= 60, "nx={nx}");
    assert!((i32::from(ny) - 32768).abs() <= 120, "ny={ny}");

    // Out of bounds returns CoordOutOfBounds (exit code 2).
    let oob = store.map_to_normalized(&id, 640, 10, 2_000).unwrap_err();
    assert_eq!(oob.code, CtlErrorCode::CoordOutOfBounds);
    assert_eq!(oob.exit_code(), 2);

    // Expired TTL returns StaleObservation (exit code 12).
    let expired = store
        .map_to_normalized(&id, 10, 10, 1_000 + OBSERVATION_TTL_MS + 1)
        .unwrap_err();
    assert_eq!(expired.code, CtlErrorCode::StaleObservation);
    assert_eq!(expired.exit_code(), 12);

    // Ring eviction deletes evicted PNG file on disk.
    for i in 0..MAX_OBSERVATIONS_PER_SESSION {
        let oid = store.allocate_id();
        let path = dir.join(format!("ring_{i}.png"));
        std::fs::write(&path, b"png").unwrap();
        store.insert(ObservationRecord {
            observation_id: oid,
            session_id: "s1".to_string(),
            geometry_epoch: 1,
            frame_seq: i as u64 + 20,
            source_size: [1280, 720],
            source_rect: PixelRect {
                x: 0,
                y: 0,
                width: 1280,
                height: 720,
            },
            image_size: [1280, 720],
            image_path: path,
            created_at_ms: 2_000,
            tile_hashes: vec![],
        });
    }
    assert_eq!(store.len(), MAX_OBSERVATIONS_PER_SESSION);
    assert!(!p0.exists(), "evicted observation PNG must be deleted");

    // Epoch advance invalidates & cleans remaining files.
    let new_epoch = store.advance_epoch();
    assert_eq!(new_epoch, 2);
    assert!(store.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
