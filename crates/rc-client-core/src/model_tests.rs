use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

#[test]
fn parse_connect_target_accepts_ip_port() {
    assert_eq!(
        parse_connect_target("127.0.0.1:9901").unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9901)
    );
    assert_eq!(
        parse_connect_target("  192.168.1.20:65535  ").unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 65535)
    );
    assert_eq!(
        parse_connect_target("[::1]:9901").unwrap(),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9901)
    );

    // 拒绝端口 0 / >65535 / 非数字 / 空端口
    assert!(parse_connect_target("127.0.0.1:0").is_err());
    assert!(parse_connect_target("127.0.0.1:70000").is_err());
    assert!(parse_connect_target("127.0.0.1:abc").is_err());
    assert!(parse_connect_target("127.0.0.1:").is_err());

    // 拒绝空串 / 无端口 / 多余字段 / 方括号内非 IPv6
    assert!(parse_connect_target("").is_err());
    assert!(parse_connect_target("   ").is_err());
    assert!(parse_connect_target("127.0.0.1").is_err());
    assert!(parse_connect_target("127.0.0.1:9901 extra").is_err());
    assert!(parse_connect_target("127.0.0.1:9901:123").is_err());
    assert!(parse_connect_target("[127.0.0.1]:9901").is_err());
    assert!(parse_connect_target("[not-ipv6]:9901").is_err());

    // 域名 / 设备 ID 必须返回明确区分文案
    for bad in ["example.com:9901", "example.com", "RC-8492-3310"] {
        let err = parse_connect_target(bad).unwrap_err();
        assert!(
            err.contains("暂仅支持 IP:端口直连"),
            "输入 {bad:?} 错误文案应包含「暂仅支持 IP:端口直连」，实际：{err:?}"
        );
    }
}

#[test]
fn validate_map_form_rejects_bad_ports() {
    // 端口校验
    assert_eq!(validate_port("1"), Ok(1));
    assert_eq!(validate_port("8080"), Ok(8080));
    assert_eq!(validate_port("65535"), Ok(65535));
    for bad in [
        "0", "70000", "999999", "abc", "-1", "+80", "", "   ", "80.5",
    ] {
        assert!(validate_port(bad).is_err(), "非法端口 {bad:?} 应被拒绝");
    }

    // 名称校验：非空且 ≤64 字符
    assert!(validate_map_name("").is_err());
    assert!(validate_map_name("   ").is_err());
    let name_64 = "a".repeat(64);
    let name_65 = "a".repeat(65);
    assert!(validate_map_name(&name_64).is_ok());
    assert!(validate_map_name(&name_65).is_err());
    let cjk_64 = "映".repeat(64);
    let cjk_65 = "映".repeat(65);
    assert!(validate_map_name(&cjk_64).is_ok());
    assert!(validate_map_name(&cjk_65).is_err());

    // 目标地址校验
    assert!(validate_target_addr("").is_err());
    assert!(validate_target_addr("   ").is_err());
    assert!(validate_target_addr("127.0.0.1").is_ok());
    assert!(validate_target_addr("  127.0.0.1  ").is_ok());
    assert!(validate_target_addr("127.0.0.1 bad").is_err());
    assert!(validate_target_addr("127.0.0.1\n").is_ok());
    assert!(validate_target_addr("127.0.0.\x001").is_err());
}

#[test]
fn parse_connect_input_accepts_device_id_and_direct_addr() {
    assert_eq!(
        parse_connect_input("604928235").unwrap(),
        ConnectTarget::DeviceId("604928235".to_string())
    );
    assert_eq!(
        parse_connect_input("  604 928 235  ").unwrap(),
        ConnectTarget::DeviceId("604928235".to_string())
    );
    assert_eq!(
        parse_connect_input("604-928-235").unwrap(),
        ConnectTarget::DeviceId("604928235".to_string())
    );
    assert_eq!(
        parse_connect_input("604\u{00A0}928\t235").unwrap(),
        ConnectTarget::DeviceId("604928235".to_string())
    );
    assert_eq!(
        parse_connect_input("604\u{3000}928\u{3000}235").unwrap(),
        ConnectTarget::DeviceId("604928235".to_string())
    );
    assert_eq!(
        parse_connect_input("192.168.1.20:9901").unwrap(),
        ConnectTarget::Direct(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            9901
        ))
    );
    assert_eq!(
        parse_connect_input("[::1]:9901").unwrap(),
        ConnectTarget::Direct(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9901))
    );

    for bad in [
        "",
        "   ",
        "000000000",
        "000 000 000",
        "012345678",
        "012 345 678",
        "12345678",
        "1234567890",
        "127.0.0.1",
        "127.0.0.1:0",
        "127.0.0.1:70000",
        "[127.0.0.1]:9901",
        "example.com:9901",
        "RC-8492-3310",
    ] {
        assert!(
            parse_connect_input(bad).is_err(),
            "expected error for {bad:?}"
        );
    }
}
