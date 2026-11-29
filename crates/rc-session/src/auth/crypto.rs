// ─────────────────────────────────────────────────────────────────
// 纯 Rust SHA-256（FIPS 180-4）/ HMAC-SHA256（RFC 4231）/
// PBKDF2-HMAC-SHA256（RFC 2898 / RFC 8018）
// ─────────────────────────────────────────────────────────────────

use crate::proto::{AUTH_PROOF_LEN, AUTH_SALT_LEN};

/// SHA-256 输出字节数。
const SHA256_LEN: usize = 32;
/// SHA-256 分组字节数。
const SHA256_BLOCK_LEN: usize = 64;

/// FIPS 180-4 §5.3.3 初始哈希值。
const SHA256_H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// FIPS 180-4 §4.2.2 64 轮常量。
const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// 流式 SHA-256 状态（零堆分配，便于 HMAC 预吸收 ipad/opad 后克隆复用）。
#[derive(Clone)]
struct Sha256 {
    state: [u32; 8],
    buf: [u8; SHA256_BLOCK_LEN],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: SHA256_H0,
            buf: [0u8; SHA256_BLOCK_LEN],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let take = (SHA256_BLOCK_LEN - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == SHA256_BLOCK_LEN {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }

        while data.len() >= SHA256_BLOCK_LEN {
            let mut block = [0u8; SHA256_BLOCK_LEN];
            block.copy_from_slice(&data[..SHA256_BLOCK_LEN]);
            self.compress(&block);
            data = &data[SHA256_BLOCK_LEN..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; SHA256_LEN] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > SHA256_BLOCK_LEN - 8 {
            for b in &mut self.buf[self.buf_len..] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf = [0u8; SHA256_BLOCK_LEN];
            self.buf_len = 0;
        } else {
            for b in &mut self.buf[self.buf_len..SHA256_BLOCK_LEN - 8] {
                *b = 0;
            }
        }

        self.buf[SHA256_BLOCK_LEN - 8..].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; SHA256_LEN];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; SHA256_BLOCK_LEN]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

/// 一次性计算 SHA-256。
pub(super) fn sha256(data: &[u8]) -> [u8; SHA256_LEN] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// 预吸收了 ipad/opad 的 HMAC-SHA256，供 PBKDF2 迭代复用。
pub(super) struct HmacSha256 {
    inner_init: Sha256,
    outer_init: Sha256,
}

impl HmacSha256 {
    pub(super) fn new(key: &[u8]) -> Self {
        let mut key_block = [0u8; SHA256_BLOCK_LEN];
        if key.len() > SHA256_BLOCK_LEN {
            let digest = sha256(key);
            key_block[..SHA256_LEN].copy_from_slice(&digest);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }

        let mut ipad = [0x36u8; SHA256_BLOCK_LEN];
        let mut opad = [0x5cu8; SHA256_BLOCK_LEN];
        for i in 0..SHA256_BLOCK_LEN {
            ipad[i] ^= key_block[i];
            opad[i] ^= key_block[i];
        }

        let mut inner_init = Sha256::new();
        inner_init.update(&ipad);
        let mut outer_init = Sha256::new();
        outer_init.update(&opad);

        Self {
            inner_init,
            outer_init,
        }
    }

    pub(super) fn mac(&self, data: &[u8]) -> [u8; SHA256_LEN] {
        let mut inner = self.inner_init.clone();
        inner.update(data);
        let inner_hash = inner.finalize();

        let mut outer = self.outer_init.clone();
        outer.update(&inner_hash);
        outer.finalize()
    }

    fn mac_two(&self, part1: &[u8], part2: &[u8]) -> [u8; SHA256_LEN] {
        let mut inner = self.inner_init.clone();
        inner.update(part1);
        inner.update(part2);
        let inner_hash = inner.finalize();

        let mut outer = self.outer_init.clone();
        outer.update(&inner_hash);
        outer.finalize()
    }
}

/// PBKDF2-HMAC-SHA256（固定输出 32 字节 = 单块 `INT_32_BE(1)`）。
pub(super) fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> [u8; AUTH_PROOF_LEN] {
    if iterations == 0 {
        return [0u8; AUTH_PROOF_LEN];
    }
    let hmac = HmacSha256::new(password);
    let mut u = hmac.mac_two(salt, &1u32.to_be_bytes());
    let mut out = u;
    for _ in 1..iterations {
        u = hmac.mac(&u);
        for (o, &ui) in out.iter_mut().zip(u.iter()) {
            *o ^= ui;
        }
    }
    out
}

/// 常数时间定长字节数组比较（无短路，防时序侧信道，A10）。
fn ct_eq(a: &[u8; AUTH_PROOF_LEN], b: &[u8; AUTH_PROOF_LEN]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// client 侧证明计算（纯函数、确定性——测试可固定盐逐字节断言）。
pub fn compute_proof(
    password: &[u8],
    salt: &[u8; AUTH_SALT_LEN],
    iterations: u32,
) -> [u8; AUTH_PROOF_LEN] {
    pbkdf2_hmac_sha256(password, salt, iterations)
}

/// host 侧校验：同参重算 + **常数时间比较**（不泄比较结果的时间信息）。
pub fn verify_proof(
    password: &[u8],
    salt: &[u8; AUTH_SALT_LEN],
    iterations: u32,
    proof: &[u8; AUTH_PROOF_LEN],
) -> bool {
    if iterations == 0 {
        return false;
    }
    let expected = compute_proof(password, salt, iterations);
    ct_eq(&expected, proof)
}
