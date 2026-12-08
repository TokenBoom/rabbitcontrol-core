use super::*;

/// S3：内嵌材料可直接构造 Identity（文件头注释不破坏 PEM 解析），
/// client 固定信任证书可解析出证书链。
#[test]
fn dev_cert_material_is_parseable() {
    dev_identity().expect("内嵌开发证书 + 私钥必须能构造 Identity");
    let certs = rc_net::quic::Identity::certs_from_pem(dev_server_cert_pem())
        .expect("内嵌开发证书必须能解析出证书链");
    assert!(!certs.is_empty(), "证书链不能为空");
}
