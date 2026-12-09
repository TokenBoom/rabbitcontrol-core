//! 更新安装包可注入密码学验签契约与通用 SHA-256 + ECDSA P-256 验签工具。
//!
//! 本模块保持 100% 跨平台纯 Rust（基于已有 `ring` 与 `sha2` 依赖，零平台原生依赖、零 `unsafe`），
//! 供平台仓（macOS / Windows / Android / iOS）通过 [`register_update_package_verifier`]
//! 注入签名与证书锚定校验逻辑，并在安装前由 [`super::host_relay::run_host_install_and_report`] 强制调用。

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use sha2::{Digest, Sha256};

use super::manifest::{constant_time_eq_hex, is_valid_sha256_hex};
use super::{encode_hex_lower, MAX_UPDATE_PACKAGE_BYTES};

/// 签名域分离前缀（签验 `b"rc-update-pkg-v1:" || expected_sha256_hex_lower`）。
pub const UPDATE_PACKAGE_SIGNATURE_DOMAIN: &[u8] = b"rc-update-pkg-v1:";

/// 平台可注入的更新安装包验签器契约（控制反转接口）。
///
/// 实现方在安装前对已落盘的更新包执行额外签名/公证/代码签名检查（例如 macOS `codesign` /
/// Windows Authenticode / 固定发布方 ECDSA P-256 签名）；返回 `Err` 时核心层会立即删除安装包并终止安装。
pub trait UpdatePackageVerifier: Send + Sync {
    /// 校验已下载/中转落盘的更新安装包。
    fn verify_package(
        &self,
        pkg_path: &Path,
        expected_sha256: &str,
        target_version: &str,
    ) -> Result<(), String>;
}

static REGISTERED_VERIFIER: OnceLock<Arc<dyn UpdatePackageVerifier>> = OnceLock::new();

#[cfg(test)]
pub(super) static TEST_VERIFIER_OVERRIDE: std::sync::Mutex<Option<Arc<dyn UpdatePackageVerifier>>> =
    std::sync::Mutex::new(None);

/// 注册进程级更新安装包验签器（仅首次调用生效，返回 `true` 表示注册成功）。
pub fn register_update_package_verifier(verifier: Arc<dyn UpdatePackageVerifier>) -> bool {
    REGISTERED_VERIFIER.set(verifier).is_ok()
}

pub(super) fn run_registered_update_package_verifier(
    pkg_path: &Path,
    expected_sha256: &str,
    target_version: &str,
) -> Result<(), String> {
    #[cfg(test)]
    if let Some(v) = TEST_VERIFIER_OVERRIDE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        return v.verify_package(pkg_path, expected_sha256, target_version);
    }
    if let Some(verifier) = REGISTERED_VERIFIER.get() {
        return verifier.verify_package(pkg_path, expected_sha256, target_version);
    }
    Ok(())
}

/// 流式校验更新包文件的 SHA-256 摘要，并使用固定 ECDSA P-256 公钥验证 ASN.1 DER 签名。
///
/// - `expected_sha256`：64 位十六进制 SHA-256 摘要（大小写不敏感，常量时间比对）；
/// - `signature_asn1_der`：对 `UPDATE_PACKAGE_SIGNATURE_DOMAIN || sha256_hex_lower` 计算的 ECDSA-P256-SHA256 ASN.1 DER 签名；
/// - `pubkey_uncompressed_bytes`：发布方 65 字节未压缩 ECDSA P-256 公钥（首字节 `0x04`）。
pub fn verify_file_sha256_and_ecdsa_p256(
    pkg_path: &Path,
    expected_sha256: &str,
    signature_asn1_der: &[u8],
    pubkey_uncompressed_bytes: &[u8],
) -> Result<(), String> {
    if !is_valid_sha256_hex(expected_sha256) {
        return Err("expected_sha256 不是合法的 64 位十六进制摘要".to_string());
    }
    if pubkey_uncompressed_bytes.len() != 65 || pubkey_uncompressed_bytes[0] != 0x04 {
        return Err("ECDSA P-256 公钥格式无效（期望 65 字节 0x04 未压缩点）".to_string());
    }
    if signature_asn1_der.is_empty() || signature_asn1_der.len() > 128 {
        return Err("ECDSA P-256 签名长度无效".to_string());
    }

    let mut file =
        File::open(pkg_path).map_err(|e| format!("打开更新包 {} 失败：{e}", pkg_path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total_read: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("读取更新包 {} 失败：{e}", pkg_path.display()))?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > MAX_UPDATE_PACKAGE_BYTES {
            return Err(format!(
                "更新包体积超出硬上限（{} > {} 字节）",
                total_read, MAX_UPDATE_PACKAGE_BYTES
            ));
        }
        hasher.update(&buf[..n]);
    }
    if total_read == 0 {
        return Err("更新包文件为空".to_string());
    }

    let actual_hex = encode_hex_lower(&hasher.finalize());
    let expected_lower = expected_sha256.trim().to_ascii_lowercase();
    if !constant_time_eq_hex(&actual_hex, &expected_lower) {
        return Err("更新包 SHA-256 摘要校验不匹配".to_string());
    }

    let mut signed_msg =
        Vec::with_capacity(UPDATE_PACKAGE_SIGNATURE_DOMAIN.len() + actual_hex.len());
    signed_msg.extend_from_slice(UPDATE_PACKAGE_SIGNATURE_DOMAIN);
    signed_msg.extend_from_slice(actual_hex.as_bytes());

    let pubkey = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, pubkey_uncompressed_bytes);
    pubkey
        .verify(&signed_msg, signature_asn1_der)
        .map_err(|_| "更新包 ECDSA P-256 签名校验失败".to_string())
}
