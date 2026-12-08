use super::*;

fn build_minimal_sfnt(family: &str, subfamily: &str, fixed_pitch: bool) -> Vec<u8> {
    let mut family_u16 = Vec::new();
    for u in family.encode_utf16() {
        family_u16.extend_from_slice(&u.to_be_bytes());
    }
    let mut sub_u16 = Vec::new();
    for u in subfamily.encode_utf16() {
        sub_u16.extend_from_slice(&u.to_be_bytes());
    }

    // `name` table: header(6) + 2*12(24) + strings
    let str_off = 30usize;
    let mut name_tbl = Vec::new();
    name_tbl.extend_from_slice(&0u16.to_be_bytes()); // format
    name_tbl.extend_from_slice(&2u16.to_be_bytes()); // count
    name_tbl.extend_from_slice(&(str_off as u16).to_be_bytes());
    // NameRecord 1 (Family)
    name_tbl.extend_from_slice(&3u16.to_be_bytes());
    name_tbl.extend_from_slice(&1u16.to_be_bytes());
    name_tbl.extend_from_slice(&0x0409u16.to_be_bytes());
    name_tbl.extend_from_slice(&1u16.to_be_bytes());
    name_tbl.extend_from_slice(&(family_u16.len() as u16).to_be_bytes());
    name_tbl.extend_from_slice(&0u16.to_be_bytes());
    // NameRecord 2 (Subfamily)
    name_tbl.extend_from_slice(&3u16.to_be_bytes());
    name_tbl.extend_from_slice(&1u16.to_be_bytes());
    name_tbl.extend_from_slice(&0x0409u16.to_be_bytes());
    name_tbl.extend_from_slice(&2u16.to_be_bytes());
    name_tbl.extend_from_slice(&(sub_u16.len() as u16).to_be_bytes());
    name_tbl.extend_from_slice(&(family_u16.len() as u16).to_be_bytes());
    name_tbl.extend_from_slice(&family_u16);
    name_tbl.extend_from_slice(&sub_u16);

    let mut post_tbl = vec![0u8; 32];
    post_tbl[12..16].copy_from_slice(&(u32::from(fixed_pitch)).to_be_bytes());

    let header_len = 12 + 2 * 16;
    let name_offset = header_len;
    let name_padded = (name_tbl.len() + 3) & !3;
    let post_offset = name_offset + name_padded;

    let mut sfnt = Vec::new();
    sfnt.extend_from_slice(&0x0001_0000u32.to_be_bytes());
    sfnt.extend_from_slice(&2u16.to_be_bytes());
    sfnt.extend_from_slice(&32u16.to_be_bytes());
    sfnt.extend_from_slice(&1u16.to_be_bytes());
    sfnt.extend_from_slice(&0u16.to_be_bytes());

    // Table directory: `name`, `post`
    sfnt.extend_from_slice(b"name");
    sfnt.extend_from_slice(&0u32.to_be_bytes());
    sfnt.extend_from_slice(&(name_offset as u32).to_be_bytes());
    sfnt.extend_from_slice(&(name_tbl.len() as u32).to_be_bytes());

    sfnt.extend_from_slice(b"post");
    sfnt.extend_from_slice(&0u32.to_be_bytes());
    sfnt.extend_from_slice(&(post_offset as u32).to_be_bytes());
    sfnt.extend_from_slice(&(post_tbl.len() as u32).to_be_bytes());

    sfnt.extend_from_slice(&name_tbl);
    sfnt.resize(post_offset, 0);
    sfnt.extend_from_slice(&post_tbl);
    sfnt
}

#[test]
fn scan_roots_parses_sfnt_ttc_and_rejects_outside_symlink() {
    let base = std::env::temp_dir().join(format!("rc-fonts-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let font_root = base.join("fonts");
    let outside_dir = base.join("outside");
    fs::create_dir_all(&font_root).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let mono_ttf = build_minimal_sfnt("TestMono", "Regular", true);
    let prop_ttf = build_minimal_sfnt("TestSans", "Regular", false);
    fs::write(font_root.join("TestMono.ttf"), &mono_ttf).unwrap();
    fs::write(outside_dir.join("SecretProp.ttf"), &prop_ttf).unwrap();

    let ttc_face_base = build_minimal_sfnt("CollMono", "Regular", true);
    // Build minimal 1-face TTC wrapper around `ttc_face_base` with adjusted table offsets.
    let ttc_face_offset = 16u32;
    let face_shifted = {
        let mut f = ttc_face_base;
        // Shift table offsets in directory (at bytes 12+8 and 28+8) by +16
        let off1 = be_u32(&f, 20).unwrap() + ttc_face_offset;
        let off2 = be_u32(&f, 36).unwrap() + ttc_face_offset;
        f[20..24].copy_from_slice(&off1.to_be_bytes());
        f[36..40].copy_from_slice(&off2.to_be_bytes());
        f
    };
    let mut ttc = Vec::new();
    ttc.extend_from_slice(b"ttcf");
    ttc.extend_from_slice(&0x0001_0000u32.to_be_bytes());
    ttc.extend_from_slice(&1u32.to_be_bytes());
    ttc.extend_from_slice(&ttc_face_offset.to_be_bytes());
    ttc.extend_from_slice(&face_shifted);
    let mono2 = ttc;
    fs::write(font_root.join("CollectionFont.ttc"), &mono2).unwrap();

    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(
            outside_dir.join("SecretProp.ttf"),
            font_root.join("Escape.ttf"),
        );
    }

    let catalog = FontCatalog::scan_roots(&[font_root]);
    let listed = catalog.list();
    assert_eq!(listed.len(), 2, "only in-root fonts allowed: {listed:?}");
    assert_eq!(listed[0].family, "CollMono");
    assert_eq!(listed[1].family, "TestMono");
    assert!(listed[0].monospace);

    // Verify TTC extraction via FontCatalog produces standalone SFNT with offset=44 for first table
    let (_, fmt, extracted) = catalog
        .load_font_bytes(&listed[0].id)
        .expect("load ttc face via catalog");
    assert_eq!(fmt, "ttf");
    assert_eq!(&extracted[..4], &[0, 1, 0, 0]);
    assert_eq!(be_u32(&extracted, 20), Some(44));

    let err = catalog.load_font_bytes("nonexistent").unwrap_err();
    assert!(err.contains("未找到字体索引"));

    let _ = fs::remove_dir_all(&base);
}
