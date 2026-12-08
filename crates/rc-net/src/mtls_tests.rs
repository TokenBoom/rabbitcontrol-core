use super::*;

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(tag);
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() <= 0xff {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.push((body.len() >> 8) as u8);
        out.push((body.len() & 0xff) as u8);
    }
    out.extend_from_slice(body);
    out
}

fn synthetic_cert_with_san(san_entries: &[Vec<u8>]) -> Vec<u8> {
    let gn_seq = der_tlv(0x30, &san_entries.concat());
    let san_ext = [
        der_tlv(0x06, OID_SUBJECT_ALT_NAME),
        der_tlv(0x01, &[0x00]), // critical = FALSE
        der_tlv(0x04, &gn_seq),
    ]
    .concat();
    let exts = der_tlv(0x30, &der_tlv(0x30, &san_ext));
    let tbs = [
        der_tlv(0xA0, &der_tlv(0x02, &[0x02])), // v3
        der_tlv(0x02, &[0x01]),                 // serial
        der_tlv(0x30, &[]),                     // sig alg
        der_tlv(0x30, &[]),                     // issuer
        der_tlv(0x30, &[]),                     // validity
        der_tlv(0x30, &[]),                     // subject
        der_tlv(0x30, &[]),                     // spki
        der_tlv(0xA3, &exts),                   // extensions [3]
    ]
    .concat();
    let cert = [
        der_tlv(0x30, &tbs),
        der_tlv(0x30, &[]),
        der_tlv(0x03, &[0x00]),
    ]
    .concat();
    der_tlv(0x30, &cert)
}

#[test]
fn parse_rc_san_uri_extracts_user_and_device() {
    let san_dns = der_tlv(0x82, b"device-dev000001.rc.internal");
    let san_uri = der_tlv(0x86, b"urn:rabbitcontrol:user:usr-42:device:dev000001");
    let cert = synthetic_cert_with_san(&[san_dns, san_uri]);

    assert_eq!(
        parse_rc_san_uri(&cert),
        Some(("usr-42".to_string(), "dev000001".to_string()))
    );
}

#[test]
fn parse_rc_san_uri_rejects_missing_or_malformed_or_duplicate() {
    let only_dns = synthetic_cert_with_san(&[der_tlv(0x82, b"device-dev1.rc.internal")]);
    assert_eq!(parse_rc_san_uri(&only_dns), None);

    let empty_uid =
        synthetic_cert_with_san(&[der_tlv(0x86, b"urn:rabbitcontrol:user::device:dev1")]);
    assert_eq!(parse_rc_san_uri(&empty_uid), None);

    let extra_colon =
        synthetic_cert_with_san(&[der_tlv(0x86, b"urn:rabbitcontrol:user:u1:device:d1:extra")]);
    assert_eq!(parse_rc_san_uri(&extra_colon), None);

    let duplicate = synthetic_cert_with_san(&[
        der_tlv(0x86, b"urn:rabbitcontrol:user:u1:device:d1"),
        der_tlv(0x86, b"urn:rabbitcontrol:user:u2:device:d2"),
    ]);
    assert_eq!(parse_rc_san_uri(&duplicate), None);

    // 非 RabbitControl URI 不干扰合法 URI 提取
    let with_other_uri = synthetic_cert_with_san(&[
        der_tlv(0x86, b"https://example.com/device"),
        der_tlv(0x86, b"urn:rabbitcontrol:user:u9:device:d9"),
    ]);
    assert_eq!(
        parse_rc_san_uri(&with_other_uri),
        Some(("u9".to_string(), "d9".to_string()))
    );

    // 截断 DER 必须安全返回 None
    assert_eq!(parse_rc_san_uri(&with_other_uri[..10]), None);
}

#[test]
fn cert_sha256_hex_is_64_lowercase_hex_chars() {
    let hex = cert_sha256_hex(b"abc");
    assert_eq!(hex.len(), 64);
    assert!(hex
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    // FIPS 180-4 标准向量 SHA-256("abc")
    assert_eq!(
        hex,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        cert_sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}
