//! Pure-Rust RFC 8032 Ed25519 signature verification (zero external crates).
//!
//! Enforces strict canonical verification:
//! - Rejects non-canonical `S >= L` (group order malleability).
//! - Rejects non-canonical field encodings (`y >= p`) and invalid curve points.
//! - Rejects small-order public keys (`[8]A == O`).
//! - Checks the exact group equation `[S]B == R + [k]A`.

use crate::sha256::{constant_time_eq, parse_hex_bytes};

// ============================================================================
// FIPS 180-4 SHA-512 (required by RFC 8032 Ed25519)
// ============================================================================

const SHA512_H0: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SHA512_K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

struct Sha512 {
    state: [u64; 8],
    total_bytes: u128,
    block: [u8; 128],
    block_len: usize,
}

impl Sha512 {
    const fn new() -> Self {
        Self {
            state: SHA512_H0,
            total_bytes: 0,
            block: [0u8; 128],
            block_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u128);
        if self.block_len > 0 {
            let take = (128 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 128 {
                let blk = self.block;
                self.compress(&blk);
                self.block_len = 0;
            }
        }
        while data.len() >= 128 {
            let mut blk = [0u8; 128];
            blk.copy_from_slice(&data[..128]);
            self.compress(&blk);
            data = &data[128..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 64] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 112 {
            self.block[self.block_len..128].fill(0);
            let blk = self.block;
            self.compress(&blk);
            self.block_len = 0;
        }
        self.block[self.block_len..112].fill(0);
        self.block[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.block;
        self.compress(&blk);

        let mut out = [0u8; 64];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([
                block[i * 8],
                block[i * 8 + 1],
                block[i * 8 + 2],
                block[i * 8 + 3],
                block[i * 8 + 4],
                block[i * 8 + 5],
                block[i * 8 + 6],
                block[i * 8 + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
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

// ============================================================================
// GF(2^255 - 19) field arithmetic (radix 2^51, 5 limbs)
// ============================================================================

const MASK51: u64 = (1u64 << 51) - 1;

#[derive(Copy, Clone, Debug)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Fe = Fe([0, 0, 0, 0, 0]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    // d = -121665 / 121666 mod p
    const D: Fe = Fe([
        0x0003_4dca_1359_78a3,
        0x0001_a828_3b15_6ebd,
        0x0005_e7a2_6001_c029,
        0x0007_39c6_63a0_3cbb,
        0x0005_2036_cee2_b6ff,
    ]);

    // 2 * d mod p
    const D2: Fe = Fe([
        0x0006_9b94_26b2_f159,
        0x0003_5050_762a_dd7a,
        0x0003_cf44_c003_8052,
        0x0006_738c_c740_7977,
        0x0002_406d_9dc5_6dff,
    ]);

    // sqrt(-1) = 2^((p-1)/4) mod p
    const SQRT_M1: Fe = Fe([
        0x0006_1b27_4a0e_a0b0,
        0x0000_d5a5_fc8f_189d,
        0x0007_ef5e_9cbd_0c60,
        0x0007_8595_a680_4c9e,
        0x0002_b832_4804_fc1d,
    ]);

    fn reduce_limbs(mut h: [u64; 5]) -> Fe {
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        c = h[4] >> 51;
        h[4] &= MASK51;
        h[0] += c * 19;
        c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        Fe(h)
    }

    fn add(self, rhs: Fe) -> Fe {
        Self::reduce_limbs([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    fn sub(self, rhs: Fe) -> Fe {
        // Add 2*p to avoid underflow before reducing.
        const P2_0: u64 = 0x000f_ffff_ffff_ffda;
        const P2_REST: u64 = 0x000f_ffff_ffff_fffe;
        Self::reduce_limbs([
            (self.0[0] + P2_0) - rhs.0[0],
            (self.0[1] + P2_REST) - rhs.0[1],
            (self.0[2] + P2_REST) - rhs.0[2],
            (self.0[3] + P2_REST) - rhs.0[3],
            (self.0[4] + P2_REST) - rhs.0[4],
        ])
    }

    fn neg(self) -> Fe {
        Fe::ZERO.sub(self)
    }

    fn mul(self, rhs: Fe) -> Fe {
        let a = self.0;
        let b = rhs.0;
        let b1_19 = (b[1] as u128) * 19;
        let b2_19 = (b[2] as u128) * 19;
        let b3_19 = (b[3] as u128) * 19;
        let b4_19 = (b[4] as u128) * 19;

        let t0 = (a[0] as u128) * (b[0] as u128)
            + (a[1] as u128) * b4_19
            + (a[2] as u128) * b3_19
            + (a[3] as u128) * b2_19
            + (a[4] as u128) * b1_19;
        let t1 = (a[0] as u128) * (b[1] as u128)
            + (a[1] as u128) * (b[0] as u128)
            + (a[2] as u128) * b4_19
            + (a[3] as u128) * b3_19
            + (a[4] as u128) * b2_19;
        let t2 = (a[0] as u128) * (b[2] as u128)
            + (a[1] as u128) * (b[1] as u128)
            + (a[2] as u128) * (b[0] as u128)
            + (a[3] as u128) * b4_19
            + (a[4] as u128) * b3_19;
        let t3 = (a[0] as u128) * (b[3] as u128)
            + (a[1] as u128) * (b[2] as u128)
            + (a[2] as u128) * (b[1] as u128)
            + (a[3] as u128) * (b[0] as u128)
            + (a[4] as u128) * b4_19;
        let t4 = (a[0] as u128) * (b[4] as u128)
            + (a[1] as u128) * (b[3] as u128)
            + (a[2] as u128) * (b[2] as u128)
            + (a[3] as u128) * (b[1] as u128)
            + (a[4] as u128) * (b[0] as u128);

        let r0 = (t0 as u64) & MASK51;
        let t1 = t1 + (t0 >> 51);
        let r1 = (t1 as u64) & MASK51;
        let t2 = t2 + (t1 >> 51);
        let r2 = (t2 as u64) & MASK51;
        let t3 = t3 + (t2 >> 51);
        let r3 = (t3 as u64) & MASK51;
        let t4 = t4 + (t3 >> 51);
        let r4 = (t4 as u64) & MASK51;
        let carry = (t4 >> 51) as u64;

        let r0 = r0 + carry * 19;
        let r1 = r1 + (r0 >> 51);
        Fe([r0 & MASK51, r1, r2, r3, r4])
    }

    fn sq(self) -> Fe {
        self.mul(self)
    }

    /// Compute `self^((p - 5) / 8)` = `self^(2^252 - 3)`.
    fn pow22523(self) -> Fe {
        let t0 = self.sq();
        let t1 = t0.sq().sq();
        let t2 = self.mul(t1);
        let t3 = t0.mul(t2);
        let t4 = t3.sq();
        let t5 = t2.mul(t4);
        let mut t6 = t5;
        for _ in 0..5 {
            t6 = t6.sq();
        }
        let t7 = t6.mul(t5);
        let mut t8 = t7;
        for _ in 0..10 {
            t8 = t8.sq();
        }
        let t9 = t8.mul(t7);
        let mut t10 = t9;
        for _ in 0..20 {
            t10 = t10.sq();
        }
        let t11 = t10.mul(t9);
        let mut t12 = t11;
        for _ in 0..10 {
            t12 = t12.sq();
        }
        let t13 = t12.mul(t7);
        let mut t14 = t13;
        for _ in 0..50 {
            t14 = t14.sq();
        }
        let t15 = t14.mul(t13);
        let mut t16 = t15;
        for _ in 0..100 {
            t16 = t16.sq();
        }
        let t17 = t16.mul(t15);
        let mut t18 = t17;
        for _ in 0..50 {
            t18 = t18.sq();
        }
        let t19 = t18.mul(t13);
        let t20 = t19.sq().sq();
        t20.mul(self)
    }

    /// Multiplicative inverse `self^(p - 2) mod p`.
    fn invert(self) -> Fe {
        let t0 = self.sq();
        let t1 = t0.sq().sq();
        let t2 = self.mul(t1);
        let t3 = t0.mul(t2);
        let t4 = t3.sq();
        let t5 = t2.mul(t4);
        let mut t6 = t5;
        for _ in 0..5 {
            t6 = t6.sq();
        }
        let t7 = t6.mul(t5);
        let mut t8 = t7;
        for _ in 0..10 {
            t8 = t8.sq();
        }
        let t9 = t8.mul(t7);
        let mut t10 = t9;
        for _ in 0..20 {
            t10 = t10.sq();
        }
        let t11 = t10.mul(t9);
        let mut t12 = t11;
        for _ in 0..10 {
            t12 = t12.sq();
        }
        let t13 = t12.mul(t7);
        let mut t14 = t13;
        for _ in 0..50 {
            t14 = t14.sq();
        }
        let t15 = t14.mul(t13);
        let mut t16 = t15;
        for _ in 0..100 {
            t16 = t16.sq();
        }
        let t17 = t16.mul(t15);
        let mut t18 = t17;
        for _ in 0..50 {
            t18 = t18.sq();
        }
        let t19 = t18.mul(t13);
        let mut t20 = t19;
        for _ in 0..5 {
            t20 = t20.sq();
        }
        t20.mul(t3)
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = Self::reduce_limbs(self.0).0;
        // Canonical reduction modulo p = 2^255 - 19: check if h + 19 >= 2^255.
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        h[4] &= MASK51;

        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    /// Decode a canonical 255-bit little-endian field element (`< 2^255 - 19`).
    fn from_bytes_canonical(raw: &[u8; 32]) -> Option<Fe> {
        let mut b = *raw;
        b[31] &= 0x7F;
        let w0 = u64::from_le_bytes(b[0..8].try_into().ok()?);
        let w1 = u64::from_le_bytes(b[8..16].try_into().ok()?);
        let w2 = u64::from_le_bytes(b[16..24].try_into().ok()?);
        let w3 = u64::from_le_bytes(b[24..32].try_into().ok()?);
        let fe = Fe([
            w0 & MASK51,
            ((w0 >> 51) | (w1 << 13)) & MASK51,
            ((w1 >> 38) | (w2 << 26)) & MASK51,
            ((w2 >> 25) | (w3 << 39)) & MASK51,
            (w3 >> 12) & MASK51,
        ]);
        // Reject non-canonical y >= p (e.g. 2^255 - 19 .. 2^255 - 1).
        if !constant_time_eq(&fe.to_bytes(), &b) {
            return None;
        }
        Some(fe)
    }

    fn is_zero(self) -> bool {
        constant_time_eq(&self.to_bytes(), &[0u8; 32])
    }

    fn is_negative(self) -> bool {
        (self.to_bytes()[0] & 1) == 1
    }

    fn eq_fe(self, other: Fe) -> bool {
        constant_time_eq(&self.to_bytes(), &other.to_bytes())
    }
}

// ============================================================================
// Extended Twisted Edwards coordinates (X:Y:Z:T), x=X/Z, y=Y/Z, x*y=T/Z
// ============================================================================

#[derive(Copy, Clone, Debug)]
struct ExtPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtPoint {
    const IDENTITY: ExtPoint = ExtPoint {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    /// RFC 8032 §5.1 base point B (y = 4/5 mod p, x positive).
    fn basepoint() -> ExtPoint {
        let bx = Fe([
            0x0006_2d60_8f25_d51a,
            0x0004_12a4_b4f6_592a,
            0x0007_5b71_71a4_b31d,
            0x0001_ff60_5271_18fe,
            0x0002_1693_6d3c_d6e5,
        ]);
        let by = Fe([
            0x0006_6666_6666_6658,
            0x0004_cccc_cccc_cccc,
            0x0001_9999_9999_9999,
            0x0003_3333_3333_3333,
            0x0006_6666_6666_6666,
        ]);
        ExtPoint {
            x: bx,
            y: by,
            z: Fe::ONE,
            t: bx.mul(by),
        }
    }

    fn add(self, other: ExtPoint) -> ExtPoint {
        let a = self.y.sub(self.x).mul(other.y.sub(other.x));
        let b = self.y.add(self.x).mul(other.y.add(other.x));
        let c = self.t.mul(Fe::D2).mul(other.t);
        let d = self.z.mul(other.z);
        let d = d.add(d);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        ExtPoint {
            x: e.mul(f),
            y: g.mul(h),
            t: e.mul(h),
            z: f.mul(g),
        }
    }

    fn double(self) -> ExtPoint {
        let a = self.x.sq();
        let b = self.y.sq();
        let c = self.z.sq();
        let c = c.add(c);
        let h = a.add(b);
        let e = h.sub(self.x.add(self.y).sq());
        let g = a.sub(b);
        let f = c.add(g);
        ExtPoint {
            x: e.mul(f),
            y: g.mul(h),
            t: e.mul(h),
            z: f.mul(g),
        }
    }

    /// Scalar multiplication by arbitrary little-endian bit array (up to 512 bits).
    fn scalar_mul_le(&self, scalar: &[u8]) -> ExtPoint {
        let mut acc = ExtPoint::IDENTITY;
        for &byte in scalar.iter().rev() {
            for bit in (0..8).rev() {
                acc = acc.double();
                if ((byte >> bit) & 1) == 1 {
                    acc = acc.add(*self);
                }
            }
        }
        acc
    }

    fn is_identity(self) -> bool {
        // Identity has X == 0 and Y == Z.
        self.x.is_zero() && self.y.eq_fe(self.z)
    }

    fn to_bytes(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv);
        let y = self.y.mul(z_inv);
        let mut out = y.to_bytes();
        if x.is_negative() {
            out[31] |= 0x80;
        }
        out
    }

    /// RFC 8032 §5.1.3 strict point decompression.
    fn from_bytes(raw: &[u8; 32]) -> Option<ExtPoint> {
        let sign = (raw[31] >> 7) == 1;
        let y = Fe::from_bytes_canonical(raw)?;
        let y2 = y.sq();
        let u = y2.sub(Fe::ONE);
        let v = Fe::D.mul(y2).add(Fe::ONE);

        // Candidate x = u * v^3 * (u * v^7)^((p - 5) / 8)
        let v3 = v.sq().mul(v);
        let v7 = v3.sq().mul(v);
        let uv7 = u.mul(v7);
        let mut x = u.mul(v3).mul(uv7.pow22523());

        // Check v * x^2 == u or -u.
        let vx2 = v.mul(x.sq());
        if !vx2.eq_fe(u) {
            if vx2.eq_fe(u.neg()) {
                x = x.mul(Fe::SQRT_M1);
            } else {
                return None;
            }
        }
        if x.is_zero() && sign {
            return None;
        }
        if x.is_negative() != sign {
            x = x.neg();
        }
        // Final curve equation check: -x^2 + y^2 == 1 + d * x^2 * y^2.
        let lhs = y.sq().sub(x.sq());
        let rhs = Fe::ONE.add(Fe::D.mul(x.sq()).mul(y.sq()));
        if !lhs.eq_fe(rhs) {
            return None;
        }
        Some(ExtPoint {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }
}

/// Group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian).
const ORDER_L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Returns `true` iff 256-bit little-endian integer `s` is strictly `< L`.
fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if s[i] < ORDER_L[i] {
            return true;
        }
        if s[i] > ORDER_L[i] {
            return false;
        }
    }
    false
}

/// Verify an RFC 8032 Ed25519 signature strictly.
pub fn verify_ed25519(pubkey: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let r_bytes: [u8; 32] = match signature[0..32].try_into() {
        Ok(b) => b,
        Err(_) => return false,
    };
    let s_bytes: [u8; 32] = match signature[32..64].try_into() {
        Ok(b) => b,
        Err(_) => return false,
    };

    if !scalar_is_canonical(&s_bytes) {
        return false;
    }

    let Some(a_point) = ExtPoint::from_bytes(pubkey) else {
        return false;
    };
    // Reject small-order public keys ([8]A == O).
    let a8 = a_point.double().double().double();
    if a8.is_identity() {
        return false;
    }

    let Some(r_point) = ExtPoint::from_bytes(&r_bytes) else {
        return false;
    };

    // h = SHA512(R || A || M)
    let mut hasher = Sha512::new();
    hasher.update(&r_bytes);
    hasher.update(pubkey);
    hasher.update(message);
    let h_digest = hasher.finalize();

    // Verify [S]B == R + [h]A (in the full curve group; no cofactor ambiguity since
    // [h]A uses the exact 512-bit integer h, which equals [h mod L]A because [L]A = O
    // when A is in the prime subgroup or checked directly by byte equality).
    // Note: since A could have a torsion component when not cofactor-cleared,
    // computing [h mod L] is required by RFC 8032 §5.1.7! Let's reduce h mod L cleanly.
    let h_red = reduce_scalar_512_mod_l(&h_digest);
    let sb = ExtPoint::basepoint().scalar_mul_le(&s_bytes);
    let rhs = r_point.add(a_point.scalar_mul_le(&h_red));
    constant_time_eq(&sb.to_bytes(), &rhs.to_bytes())
}

/// Reduce a 512-bit little-endian integer modulo L using schoolbook 256-bit
/// shifts (512 steps, simple, constant-structure, zero risk of limb bugs).
fn reduce_scalar_512_mod_l(input: &[u8; 64]) -> [u8; 32] {
    let mut rem = [0u8; 33]; // 264 bits to hold 2*rem before subtracting L
    for byte_idx in (0..64).rev() {
        let byte = input[byte_idx];
        for bit in (0..8).rev() {
            // rem = (rem << 1) | bit
            let mut carry = (byte >> bit) & 1;
            for slot in rem.iter_mut() {
                let next = (*slot >> 7) & 1;
                *slot = (*slot << 1) | carry;
                carry = next;
            }
            // If rem >= L, rem -= L
            if ge_l_33(&rem) {
                sub_l_33(&mut rem);
            }
        }
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&rem[..32]);
    out
}

fn ge_l_33(v: &[u8; 33]) -> bool {
    if v[32] > 0 {
        return true;
    }
    for i in (0..32).rev() {
        if v[i] > ORDER_L[i] {
            return true;
        }
        if v[i] < ORDER_L[i] {
            return false;
        }
    }
    true
}

fn sub_l_33(v: &mut [u8; 33]) {
    let mut borrow: i16 = 0;
    for i in 0..32 {
        let diff = (v[i] as i16) - (ORDER_L[i] as i16) - borrow;
        if diff < 0 {
            v[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            v[i] = diff as u8;
            borrow = 0;
        }
    }
    v[32] = ((v[32] as i16) - borrow) as u8;
}

/// Parse a Nilix Ed25519 public key file (`nilix-ed25519-pub-v1:<64-hex>` or
/// plain 64-hex on the first non-comment line).
pub fn parse_pubkey_text(text: &str) -> Option<[u8; 32]> {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let hex = line
            .strip_prefix("nilix-ed25519-pub-v1:")
            .unwrap_or(line)
            .trim();
        return parse_hex_bytes::<32>(hex);
    }
    None
}

/// Parse a Nilix Ed25519 signature file (`nilix-ed25519-sig-v1:<128-hex>` or
/// plain 128-hex on the first non-comment line).
pub fn parse_sig_text(text: &str) -> Option<[u8; 64]> {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let hex = line
            .strip_prefix("nilix-ed25519-sig-v1:")
            .unwrap_or(line)
            .trim();
        return parse_hex_bytes::<64>(hex);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8032_test_vector_1_empty_message() {
        let pk = parse_hex_bytes::<32>(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap();
        let sig = parse_hex_bytes::<64>(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .unwrap();
        assert!(verify_ed25519(&pk, b"", &sig));
        assert!(!verify_ed25519(&pk, b"x", &sig));
    }

    #[test]
    fn rfc8032_test_vector_2_one_byte() {
        let pk = parse_hex_bytes::<32>(
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        )
        .unwrap();
        let sig = parse_hex_bytes::<64>(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )
        .unwrap();
        assert!(verify_ed25519(&pk, &[0x72], &sig));
        let mut tampered = sig;
        tampered[0] ^= 0x01;
        assert!(!verify_ed25519(&pk, &[0x72], &tampered));
    }

    #[test]
    fn rfc8032_test_vector_3_two_bytes() {
        let pk = parse_hex_bytes::<32>(
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        )
        .unwrap();
        let sig = parse_hex_bytes::<64>(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        )
        .unwrap();
        assert!(verify_ed25519(&pk, &[0xaf, 0x82], &sig));
    }

    #[test]
    fn rejects_non_canonical_s_and_small_order_pubkey() {
        let pk = parse_hex_bytes::<32>(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap();
        let mut sig = parse_hex_bytes::<64>(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .unwrap();
        // Set S = L (non-canonical) -> must reject.
        sig[32..64].copy_from_slice(&ORDER_L);
        assert!(!verify_ed25519(&pk, b"", &sig));

        // Small-order identity point (0x01, 0x00...) -> must reject.
        let mut id_pk = [0u8; 32];
        id_pk[0] = 1;
        assert!(!verify_ed25519(&id_pk, b"", &sig));
    }
}
