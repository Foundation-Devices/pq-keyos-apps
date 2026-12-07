// SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: MIT

//! SHRINCS (Shrunken SPHINCS) post-quantum hash-based signature scheme.
//!
//! Spec-faithful implementation of the draft SHRINCS BIP
//! (`SHRINCS/shrincs-bip`, `SHRINCS.md` / `impl/shrincs.py`, Dec 2026).
//!
//! Combines:
//! - Stateful path: FXMSS (unbalanced UXMSS or balanced BXMSS) + WOTS+C
//!   (compact signatures starting at 548 bytes, up to 4,619 bytes).
//! - Stateless fallback path: SLH-DSA-SHA2 custom 2^40 budget parameter set
//!   (fixed 5,777 bytes, safe when state is lost or exhausted).
//!
//! Research implementation using SHA-256.

#![allow(dead_code)]

// ---------------------------------------------------------------------------
// Normative SHRINCS BIP parameters & derived constants
// ---------------------------------------------------------------------------

pub const N: usize = 16;

pub const WOTS_C_CHAIN_BITS: usize = 4;
pub const WOTS_TW_CHAIN_BITS: usize = 4;
pub const SPHX_LAYER_COUNT: usize = 5;
pub const SPHX_XMSS_HEIGHT: usize = 9;
pub const SPHX_FORS_HEIGHT: usize = 13;
pub const SPHX_FORS_COUNT: usize = 10;
pub const FXMSS_HEIGHT: u8 = 255;
pub const BXMSS_MAX_DEPTH: u8 = 64;
pub const FXMSS_INDEX_BITS: usize = 64;

pub const WOTS_TW_CHAIN_COUNT1: usize = 32; // ceildiv(128, 4)
pub const WOTS_TW_CHECKSUM_MAX: u32 = 480; // 32 * 15
pub const WOTS_TW_CHAIN_COUNT2: usize = 3; // ceildiv(9, 4)
pub const WOTS_TW_CHAIN_COUNT: usize = WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2; // 35
pub const WOTS_TW_CHAINS_SIZE: usize = WOTS_TW_CHAIN_COUNT * N; // 560

pub const WOTS_C_CHAIN_COUNT: usize = 32; // ceildiv(128, 4)
pub const WOTS_C_CHAINS_SIZE: usize = WOTS_C_CHAIN_COUNT * N; // 512
pub const WOTS_C_CONSTANT_SUM: u32 = 240;

pub const SPHX_XMSS_SIGNATURE_SIZE: usize = WOTS_TW_CHAINS_SIZE + N * SPHX_XMSS_HEIGHT; // 704
pub const HYPERTREE_SIGNATURE_SIZE: usize = SPHX_LAYER_COUNT * SPHX_XMSS_SIGNATURE_SIZE; // 3520

pub const FXMSS_SIGNATURE_SIZE_MIN: usize = 2 + WOTS_C_CHAINS_SIZE + N; // 530
pub const FXMSS_SIGNATURE_SIZE_MAX: usize = 2 + WOTS_C_CHAINS_SIZE + N * (FXMSS_HEIGHT as usize); // 4594
pub const SHRINCS_SF_SIGNATURE_SIZE_MIN: usize = 1 + N + 1 + FXMSS_SIGNATURE_SIZE_MIN; // 548
pub const SHRINCS_SF_SIGNATURE_SIZE_MAX: usize = 1 + N + 8 + FXMSS_SIGNATURE_SIZE_MAX; // 4619

pub const FORS_DIGEST_SIZE: usize = 17; // ceildiv(10 * 13, 8)
pub const FORS_SIGNATURE_SIZE: usize = N * SPHX_FORS_COUNT * (SPHX_FORS_HEIGHT + 1); // 2240
pub const SPHX_TREE_INDEX_BITS: usize = SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT - 1); // 36
pub const SPHX_DIGEST_TREE_INDEX_SIZE: usize = 5; // ceildiv(36, 8)
pub const SPHX_DIGEST_LEAF_INDEX_SIZE: usize = 2; // ceildiv(9, 8)
pub const SPHX_DIGEST_PREFIX_SIZE: usize =
    FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE + SPHX_DIGEST_LEAF_INDEX_SIZE; // 24
pub const SPHX_SIGNATURE_SIZE: usize = N + FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE; // 5776
pub const SHRINCS_SL_SIGNATURE_SIZE: usize = 1 + SPHX_SIGNATURE_SIZE; // 5777

pub const SHRINCS_SEED_SIZE: usize = 48;
pub const SHRINCS_PUBKEY_SIZE: usize = 48;
pub const SHRINCS_SECKEY_SIZE: usize = 82;

pub const FXMSS_SHAPE_UNBALANCED: u8 = 0;
pub const FXMSS_SHAPE_BALANCED: u8 = 1;

// ADRS type flags
const SL_WOTS_TW_HASH: u8 = 0;
const SL_WOTS_TW_PK: u8 = 1;
const SL_XMSS_TREE: u8 = 2;
const SL_FORS_TREE: u8 = 3;
const SL_FORS_ROOTS: u8 = 4;
const SL_WOTS_TW_PRF: u8 = 5;
const SL_FORS_PRF: u8 = 6;
const SF_WOTS_C_HASH: u8 = 16;
const SF_WOTS_C_PK: u8 = 17;
const SF_FXMSS_TREE: u8 = 18;
const SF_WOTS_C_PRF: u8 = 21;
const SF_WOTS_C_GRIND: u8 = 22;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShrincsError {
    InvalidFxmssStructure,
    WotsCGrindExhausted,
    ContextTooLong,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TreeShape {
    Unbalanced,
    Balanced,
}

impl TreeShape {
    pub fn to_byte(self) -> u8 {
        match self {
            Self::Unbalanced => FXMSS_SHAPE_UNBALANCED,
            Self::Balanced => FXMSS_SHAPE_BALANCED,
        }
    }

    pub fn from_byte(b: u8) -> Result<Self, ShrincsError> {
        match b {
            FXMSS_SHAPE_UNBALANCED => Ok(Self::Unbalanced),
            FXMSS_SHAPE_BALANCED => Ok(Self::Balanced),
            _ => Err(ShrincsError::InvalidFxmssStructure),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Unbalanced => "UXMSS",
            Self::Balanced => "BXMSS",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FxmssStructure {
    pub shape: TreeShape,
    pub depth: u8,
}

impl FxmssStructure {
    pub fn new(shape: TreeShape, depth: u8) -> Result<Self, ShrincsError> {
        if shape == TreeShape::Balanced && depth > BXMSS_MAX_DEPTH {
            return Err(ShrincsError::InvalidFxmssStructure);
        }
        Ok(Self { shape, depth })
    }

    pub fn from_bytes(bytes: [u8; 2]) -> Result<Self, ShrincsError> {
        let shape = TreeShape::from_byte(bytes[0])?;
        Self::new(shape, bytes[1])
    }

    pub fn to_bytes(self) -> [u8; 2] {
        [self.shape.to_byte(), self.depth]
    }

    /// Total number of stateful one-time signature slots in this FXMSS tree.
    pub fn stateful_budget(self) -> u64 {
        if self.depth == 0 {
            return 0;
        }
        match self.shape {
            TreeShape::Unbalanced => (self.depth as u64) + 1,
            TreeShape::Balanced => {
                if self.depth >= 64 {
                    u64::MAX
                } else {
                    1u64 << self.depth
                }
            }
        }
    }

    pub fn is_balanced(self) -> bool {
        self.shape == TreeShape::Balanced
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignaturePath {
    Stateful {
        leaf_height: u8,
        leaf_index: u64,
        leaf_depth: u8,
    },
    Stateless,
}

// ---------------------------------------------------------------------------
// Self-contained FIPS 180-4 SHA-256 with midstate support
// ---------------------------------------------------------------------------

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[inline(always)]
fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        let j = i * 4;
        w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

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

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[derive(Clone)]
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    #[inline]
    fn new() -> Self {
        Self {
            state: SHA256_IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    #[inline]
    fn from_midstate(state: [u32; 8], total_len: u64) -> Self {
        Self {
            state,
            buf: [0u8; 64],
            buf_len: 0,
            total_len,
        }
    }

    #[inline]
    fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;

        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                sha256_compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }

        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            sha256_compress(&mut self.state, block);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    #[inline]
    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len * 8;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            sha256_compress(&mut self.state, &block);
            self.buf = [0u8; 64];
            self.buf_len = 0;
        } else {
            self.buf[self.buf_len..56].fill(0);
        }

        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        sha256_compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    #[inline]
    fn finalize_16(self) -> [u8; 16] {
        let full = self.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }
}

/// Precomputed SHA-256 midstate after absorbing `pk_seed || [0u8; 48]`.
#[derive(Clone, Copy)]
pub(crate) struct PkSeedMidstate {
    state: [u32; 8],
}

impl PkSeedMidstate {
    pub(crate) fn new(pk_seed: &[u8; N]) -> Self {
        let mut state = SHA256_IV;
        let mut block = [0u8; 64];
        block[..N].copy_from_slice(pk_seed);
        sha256_compress(&mut state, &block);
        Self { state }
    }

    /// Fast single-block hash for `adrs[22] || payload[<=33]` (total <= 55 bytes).
    #[inline(always)]
    pub(crate) fn hash_adrs_short(&self, adrs: &[u8; 22], payload: &[u8]) -> [u8; N] {
        debug_assert!(payload.len() <= 33);
        let mut state = self.state;
        let mut block = [0u8; 64];
        block[..22].copy_from_slice(adrs);
        block[22..22 + payload.len()].copy_from_slice(payload);
        let tail_len = 22 + payload.len();
        block[tail_len] = 0x80;
        let bit_len = ((64 + tail_len) as u64) * 8;
        block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut state, &block);
        let mut out = [0u8; N];
        for i in 0..4 {
            out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_be_bytes());
        }
        out
    }

    /// Streaming hash for `adrs[22] || payload` of arbitrary length.
    #[inline]
    pub(crate) fn hash_adrs_slice(&self, adrs: &[u8; 22], payload: &[u8]) -> [u8; N] {
        let mut h = Sha256::from_midstate(self.state, 64);
        h.update(adrs);
        h.update(payload);
        h.finalize_16()
    }

    /// Fast single-block hash for `H_grind`:
    /// `pk_seed || zeros(48) || adrs[..10] || digest[32] || zeros(8) || counter[2]`.
    #[inline(always)]
    fn hash_grind(&self, adrs_prefix: &[u8; 10], digest: &[u8; 32], counter: u16) -> [u8; N] {
        let mut state = self.state;
        let mut block = [0u8; 64];
        block[..10].copy_from_slice(adrs_prefix);
        block[10..42].copy_from_slice(digest);
        // bytes 42..50 are already 0
        block[50..52].copy_from_slice(&counter.to_be_bytes());
        block[52] = 0x80;
        let bit_len: u64 = (64 + 52) * 8;
        block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut state, &block);
        let mut out = [0u8; N];
        for i in 0..4 {
            out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_be_bytes());
        }
        out
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    debug_assert!(key.len() <= 64);
    let mut padded = [0u8; 64];
    padded[..key.len()].copy_from_slice(key);

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= padded[i];
        opad[i] ^= padded[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

// ---------------------------------------------------------------------------
// Utilities & ADRS serialization
// ---------------------------------------------------------------------------

#[inline]
const fn ceildiv(a: usize, b: usize) -> usize {
    (a + b - 1) / b
}

/// Normative `base_2b` decomposition (handles 4-bit WOTS & 13-bit FORS).
fn base_2b(x: &[u8], b: usize, out_len: usize) -> Vec<u32> {
    let mut out = vec![0u32; out_len];
    let mut j: usize = 0;
    let mut bits: usize = 0;
    let mut total: u64 = 0;

    for slot in &mut out {
        let refills = if b > bits { ceildiv(b - bits, 8) } else { 0 };
        for _ in 0..refills {
            let byte = if j < x.len() { x[j] as u64 } else { 0 };
            total = (total << 8) + byte;
            j += 1;
            bits += 8;
        }
        bits -= b;
        *slot = (total >> bits) as u32;
        if bits == 0 {
            total = 0;
        } else {
            total &= (1u64 << bits) - 1;
        }
    }
    out
}

/// Fast specialized `base_2b` for `b = 4`, `out_len = 32` (16 bytes -> 32 nibbles).
#[inline(always)]
fn base_16_nibbles(x: &[u8; 16]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[i * 2] = x[i] >> 4;
        out[i * 2 + 1] = x[i] & 0x0f;
    }
    out
}

#[inline(always)]
fn pack_adrs(height: u8, index: u64, adrs_type: u8, w1: u32, w2: u32, w3: u32) -> [u8; 22] {
    let mut buf = [0u8; 22];
    buf[0] = height;
    buf[1..9].copy_from_slice(&index.to_be_bytes());
    buf[9] = adrs_type;
    buf[10..14].copy_from_slice(&w1.to_be_bytes());
    buf[14..18].copy_from_slice(&w2.to_be_bytes());
    buf[18..22].copy_from_slice(&w3.to_be_bytes());
    buf
}

#[inline(always)]
fn pack_adrs_prefix(height: u8, index: u64, adrs_type: u8) -> [u8; 10] {
    let mut buf = [0u8; 10];
    buf[0] = height;
    buf[1..9].copy_from_slice(&index.to_be_bytes());
    buf[9] = adrs_type;
    buf
}

// ---------------------------------------------------------------------------
// Message digest & PRF_msg functions
// ---------------------------------------------------------------------------

fn h_msg_sl(
    r: &[u8; N],
    pk_seed: &[u8; N],
    sl_root: &[u8; N],
    ctx: &[u8],
    sf_root: &[u8; N],
    msg: &[u8],
) -> [u8; 32] {
    let prefix = [0u8, ctx.len() as u8];
    let mut inner = Sha256::new();
    inner.update(r);
    inner.update(pk_seed);
    inner.update(sl_root);
    inner.update(&prefix);
    inner.update(ctx);
    inner.update(sf_root);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(r);
    outer.update(pk_seed);
    outer.update(&inner_hash);
    outer.update(&[0u8; 4]);
    outer.finalize()
}

fn prf_msg_sl(
    sk_prf: &[u8; N],
    opt_rand: &[u8; N],
    ctx: &[u8],
    sf_root: &[u8; N],
    msg: &[u8],
) -> [u8; N] {
    let prefix = [0u8, ctx.len() as u8];
    let mac = hmac_sha256(sk_prf, &[opt_rand, &prefix, ctx, sf_root, msg]);
    let mut out = [0u8; N];
    out.copy_from_slice(&mac[..N]);
    out
}

fn h_msg_sf(
    r: &[u8; N],
    pk_seed: &[u8; N],
    sf_root: &[u8; N],
    leaf_height: u8,
    leaf_index: u64,
    ctx: &[u8],
    sl_root: &[u8; N],
    msg: &[u8],
) -> [u8; 32] {
    let mut leaf = [0u8; 9];
    leaf[0] = leaf_height;
    leaf[1..9].copy_from_slice(&leaf_index.to_be_bytes());
    let prefix = [0u8, ctx.len() as u8];

    let mut inner = Sha256::new();
    inner.update(r);
    inner.update(pk_seed);
    inner.update(sf_root);
    inner.update(&leaf);
    inner.update(&prefix);
    inner.update(ctx);
    inner.update(sl_root);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(r);
    outer.update(pk_seed);
    outer.update(&inner_hash);
    outer.update(&leaf);
    outer.finalize()
}

fn prf_msg_sf(
    sk_prf: &[u8; N],
    pk_seed: &[u8; N],
    leaf_height: u8,
    leaf_index: u64,
    ctx: &[u8],
    sl_root: &[u8; N],
    msg: &[u8],
) -> [u8; N] {
    let mut key = [0xffu8; 64];
    key[..N].copy_from_slice(sk_prf);
    let mut leaf = [0u8; 9];
    leaf[0] = leaf_height;
    leaf[1..9].copy_from_slice(&leaf_index.to_be_bytes());
    let prefix = [0u8, ctx.len() as u8];

    let mac = hmac_sha256(&key, &[pk_seed, &leaf, &prefix, ctx, sl_root, msg]);
    let mut out = [0u8; N];
    out.copy_from_slice(&mac[..N]);
    out
}

// ---------------------------------------------------------------------------
// WOTS-TW (Stateless SLH-DSA path)
// ---------------------------------------------------------------------------

#[inline]
fn wots_tw_chain_iter(
    mut node: [u8; N],
    start: u32,
    stop: u32,
    mid: &PkSeedMidstate,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
    chain_index: u32,
) -> [u8; N] {
    for j in start..stop {
        let adrs = pack_adrs(
            layer,
            tree_address,
            SL_WOTS_TW_HASH,
            keypair_index,
            chain_index,
            j,
        );
        node = mid.hash_adrs_short(&adrs, &node);
    }
    node
}

fn wots_tw_message_to_indexes(message: &[u8; N]) -> [u8; WOTS_TW_CHAIN_COUNT] {
    let nibbles = base_16_nibbles(message);
    let sum: u32 = nibbles.iter().map(|&v| v as u32).sum();
    let checksum = WOTS_TW_CHECKSUM_MAX - sum;

    let mut out = [0u8; WOTS_TW_CHAIN_COUNT];
    out[..WOTS_TW_CHAIN_COUNT1].copy_from_slice(&nibbles);
    for i in 0..WOTS_TW_CHAIN_COUNT2 {
        out[WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2 - 1 - i] =
            ((checksum >> (WOTS_TW_CHAIN_BITS * i)) & 0x0f) as u8;
    }
    out
}

fn wots_tw_pubkey_gen(
    sk_seed: &[u8; N],
    mid: &PkSeedMidstate,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> [u8; N] {
    let mut wots_pk = [0u8; WOTS_TW_CHAINS_SIZE];
    for i in 0..WOTS_TW_CHAIN_COUNT {
        let prf_adrs = pack_adrs(
            layer,
            tree_address,
            SL_WOTS_TW_PRF,
            keypair_index,
            i as u32,
            0,
        );
        let sk = mid.hash_adrs_short(&prf_adrs, sk_seed);
        let tip = wots_tw_chain_iter(sk, 0, 15, mid, layer, tree_address, keypair_index, i as u32);
        wots_pk[i * N..(i + 1) * N].copy_from_slice(&tip);
    }
    let pk_adrs = pack_adrs(layer, tree_address, SL_WOTS_TW_PK, keypair_index, 0, 0);
    mid.hash_adrs_slice(&pk_adrs, &wots_pk)
}

fn wots_tw_sign(
    message: &[u8; N],
    sk_seed: &[u8; N],
    mid: &PkSeedMidstate,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> [u8; WOTS_TW_CHAINS_SIZE] {
    let indexes = wots_tw_message_to_indexes(message);
    let mut sig = [0u8; WOTS_TW_CHAINS_SIZE];
    for i in 0..WOTS_TW_CHAIN_COUNT {
        let prf_adrs = pack_adrs(
            layer,
            tree_address,
            SL_WOTS_TW_PRF,
            keypair_index,
            i as u32,
            0,
        );
        let sk = mid.hash_adrs_short(&prf_adrs, sk_seed);
        let val = wots_tw_chain_iter(
            sk,
            0,
            indexes[i] as u32,
            mid,
            layer,
            tree_address,
            keypair_index,
            i as u32,
        );
        sig[i * N..(i + 1) * N].copy_from_slice(&val);
    }
    sig
}

fn wots_tw_pubkey_from_sig(
    signature: &[u8],
    message: &[u8; N],
    mid: &PkSeedMidstate,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> [u8; N] {
    let indexes = wots_tw_message_to_indexes(message);
    let mut wots_pk = [0u8; WOTS_TW_CHAINS_SIZE];
    for i in 0..WOTS_TW_CHAIN_COUNT {
        let mut node = [0u8; N];
        node.copy_from_slice(&signature[i * N..(i + 1) * N]);
        let tip = wots_tw_chain_iter(
            node,
            indexes[i] as u32,
            15,
            mid,
            layer,
            tree_address,
            keypair_index,
            i as u32,
        );
        wots_pk[i * N..(i + 1) * N].copy_from_slice(&tip);
    }
    let pk_adrs = pack_adrs(layer, tree_address, SL_WOTS_TW_PK, keypair_index, 0, 0);
    mid.hash_adrs_slice(&pk_adrs, &wots_pk)
}

// ---------------------------------------------------------------------------
// WOTS+C (Stateful FXMSS path)
// ---------------------------------------------------------------------------

#[inline]
fn wots_c_chain_iter(
    mut node: [u8; N],
    start: u32,
    stop: u32,
    mid: &PkSeedMidstate,
    node_height: u8,
    node_index: u64,
    chain_index: u32,
) -> [u8; N] {
    for j in start..stop {
        let adrs = pack_adrs(node_height, node_index, SF_WOTS_C_HASH, 0, chain_index, j);
        node = mid.hash_adrs_short(&adrs, &node);
    }
    node
}

fn wots_c_grind_to_constant_sum(
    mid: &PkSeedMidstate,
    message_digest: &[u8; 32],
    node_height: u8,
    node_index: u64,
) -> Result<(u16, [u8; WOTS_C_CHAIN_COUNT]), ShrincsError> {
    let prefix = pack_adrs_prefix(node_height, node_index, SF_WOTS_C_GRIND);
    for i in 0u32..65536 {
        let counter = i as u16;
        let hashed = mid.hash_grind(&prefix, message_digest, counter);
        let indexes = base_16_nibbles(&hashed);
        let sum: u32 = indexes.iter().map(|&v| v as u32).sum();
        if sum == WOTS_C_CONSTANT_SUM {
            return Ok((counter, indexes));
        }
    }
    Err(ShrincsError::WotsCGrindExhausted)
}

fn wots_c_map_digest(
    mid: &PkSeedMidstate,
    message_digest: &[u8; 32],
    node_height: u8,
    node_index: u64,
    counter: u16,
) -> Option<[u8; WOTS_C_CHAIN_COUNT]> {
    let prefix = pack_adrs_prefix(node_height, node_index, SF_WOTS_C_GRIND);
    let hashed = mid.hash_grind(&prefix, message_digest, counter);
    let indexes = base_16_nibbles(&hashed);
    let sum: u32 = indexes.iter().map(|&v| v as u32).sum();
    if sum == WOTS_C_CONSTANT_SUM {
        Some(indexes)
    } else {
        None
    }
}

fn wots_c_pubkey_gen(
    sk_seed: &[u8; N],
    mid: &PkSeedMidstate,
    node_height: u8,
    node_index: u64,
    tree_balanced: bool,
    tree_depth: u8,
) -> [u8; N] {
    let word1 = ((tree_balanced as u32) << 24) | ((tree_depth as u32) << 16);
    let mut wots_pk = [0u8; WOTS_C_CHAINS_SIZE];
    for i in 0..WOTS_C_CHAIN_COUNT {
        let prf_adrs = pack_adrs(node_height, node_index, SF_WOTS_C_PRF, word1, i as u32, 0);
        let sk = mid.hash_adrs_short(&prf_adrs, sk_seed);
        let tip = wots_c_chain_iter(sk, 0, 15, mid, node_height, node_index, i as u32);
        wots_pk[i * N..(i + 1) * N].copy_from_slice(&tip);
    }
    let pk_adrs = pack_adrs(node_height, node_index, SF_WOTS_C_PK, 0, 0, 0);
    mid.hash_adrs_slice(&pk_adrs, &wots_pk)
}

fn wots_c_sign(
    message_digest: &[u8; 32],
    sk_seed: &[u8; N],
    mid: &PkSeedMidstate,
    node_height: u8,
    node_index: u64,
    tree_balanced: bool,
    tree_depth: u8,
) -> Result<[u8; 2 + WOTS_C_CHAINS_SIZE], ShrincsError> {
    let (counter, indexes) =
        wots_c_grind_to_constant_sum(mid, message_digest, node_height, node_index)?;
    let word1 = ((tree_balanced as u32) << 24) | ((tree_depth as u32) << 16);
    let mut sig = [0u8; 2 + WOTS_C_CHAINS_SIZE];
    sig[0..2].copy_from_slice(&counter.to_be_bytes());
    for i in 0..WOTS_C_CHAIN_COUNT {
        let prf_adrs = pack_adrs(node_height, node_index, SF_WOTS_C_PRF, word1, i as u32, 0);
        let sk = mid.hash_adrs_short(&prf_adrs, sk_seed);
        let val = wots_c_chain_iter(
            sk,
            0,
            indexes[i] as u32,
            mid,
            node_height,
            node_index,
            i as u32,
        );
        sig[2 + i * N..2 + (i + 1) * N].copy_from_slice(&val);
    }
    Ok(sig)
}

fn wots_c_pubkey_from_sig(
    signature: &[u8],
    message_digest: &[u8; 32],
    mid: &PkSeedMidstate,
    node_height: u8,
    node_index: u64,
) -> Option<[u8; N]> {
    let counter = u16::from_be_bytes([signature[0], signature[1]]);
    let indexes = wots_c_map_digest(mid, message_digest, node_height, node_index, counter)?;
    let mut wots_pk = [0u8; WOTS_C_CHAINS_SIZE];
    for i in 0..WOTS_C_CHAIN_COUNT {
        let mut node = [0u8; N];
        node.copy_from_slice(&signature[2 + i * N..2 + (i + 1) * N]);
        let tip = wots_c_chain_iter(
            node,
            indexes[i] as u32,
            15,
            mid,
            node_height,
            node_index,
            i as u32,
        );
        wots_pk[i * N..(i + 1) * N].copy_from_slice(&tip);
    }
    let pk_adrs = pack_adrs(node_height, node_index, SF_WOTS_C_PK, 0, 0, 0);
    Some(mid.hash_adrs_slice(&pk_adrs, &wots_pk))
}

// ---------------------------------------------------------------------------
// XMSS & Hypertree (Stateless path) — stack-safe single-pass treehash
// ---------------------------------------------------------------------------

/// Computes the root of a full XMSS tree (height `SPHX_XMSS_HEIGHT = 9`, 512 leaves),
/// optionally capturing the authentication path for `auth_leaf_idx`.
fn xmss_treehash(
    sk_seed: &[u8; N],
    mid: &PkSeedMidstate,
    layer: u8,
    tree_address: u64,
    auth_leaf_idx: Option<u32>,
) -> ([u8; N], [[u8; N]; SPHX_XMSS_HEIGHT]) {
    let leaf_count = 1u32 << SPHX_XMSS_HEIGHT;
    let mut stack: [([u8; N], u32); SPHX_XMSS_HEIGHT + 1] = [([0u8; N], 0); SPHX_XMSS_HEIGHT + 1];
    let mut sp: usize = 0;
    let mut auth = [[0u8; N]; SPHX_XMSS_HEIGHT];

    for idx in 0..leaf_count {
        // On Passport, periodically block this CPU-bound worker so the UI can paint.
        #[cfg(target_os = "xous")]
        if idx % 8 == 0 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let mut node = wots_tw_pubkey_gen(sk_seed, mid, layer, tree_address, idx);
        let mut h: u32 = 0;
        let mut cur_idx = idx;

        if let Some(target) = auth_leaf_idx {
            if cur_idx == (target ^ 1) {
                auth[0] = node;
            }
        }

        while sp > 0 && stack[sp - 1].1 == h {
            sp -= 1;
            let left = stack[sp].0;
            let parent_idx = cur_idx >> 1;
            let parent_h = h + 1;
            let mut combined = [0u8; 32];
            combined[..N].copy_from_slice(&left);
            combined[N..].copy_from_slice(&node);
            let adrs = pack_adrs(layer, tree_address, SL_XMSS_TREE, 0, parent_h, parent_idx);
            node = mid.hash_adrs_short(&adrs, &combined);
            cur_idx = parent_idx;
            h = parent_h;

            if let Some(target) = auth_leaf_idx {
                if (h as usize) < SPHX_XMSS_HEIGHT && cur_idx == ((target >> h) ^ 1) {
                    auth[h as usize] = node;
                }
            }
        }

        stack[sp] = (node, h);
        sp += 1;
    }

    (stack[0].0, auth)
}

fn xmss_sign_and_root(
    message: &[u8; N],
    sk_seed: &[u8; N],
    keypair_index: u32,
    mid: &PkSeedMidstate,
    layer: u8,
    tree_address: u64,
) -> ([u8; SPHX_XMSS_SIGNATURE_SIZE], [u8; N]) {
    let wots_sig = wots_tw_sign(message, sk_seed, mid, layer, tree_address, keypair_index);
    let (root, auth) = xmss_treehash(sk_seed, mid, layer, tree_address, Some(keypair_index));

    let mut sig = [0u8; SPHX_XMSS_SIGNATURE_SIZE];
    sig[..WOTS_TW_CHAINS_SIZE].copy_from_slice(&wots_sig);
    for j in 0..SPHX_XMSS_HEIGHT {
        sig[WOTS_TW_CHAINS_SIZE + j * N..WOTS_TW_CHAINS_SIZE + (j + 1) * N]
            .copy_from_slice(&auth[j]);
    }
    (sig, root)
}

fn xmss_pubkey_from_sig(
    keypair_index: u32,
    signature: &[u8],
    message: &[u8; N],
    mid: &PkSeedMidstate,
    layer: u8,
    tree_address: u64,
) -> [u8; N] {
    let wots_sig = &signature[..WOTS_TW_CHAINS_SIZE];
    let xmss_auth = &signature[WOTS_TW_CHAINS_SIZE..SPHX_XMSS_SIGNATURE_SIZE];
    let mut node =
        wots_tw_pubkey_from_sig(wots_sig, message, mid, layer, tree_address, keypair_index);

    for k in 0..SPHX_XMSS_HEIGHT {
        let parent_adrs = pack_adrs(
            layer,
            tree_address,
            SL_XMSS_TREE,
            0,
            (k + 1) as u32,
            keypair_index >> (k + 1),
        );
        let sibling = &xmss_auth[k * N..(k + 1) * N];
        let mut combined = [0u8; 32];
        if ((keypair_index >> k) & 1) == 1 {
            combined[..N].copy_from_slice(sibling);
            combined[N..].copy_from_slice(&node);
        } else {
            combined[..N].copy_from_slice(&node);
            combined[N..].copy_from_slice(sibling);
        }
        node = mid.hash_adrs_short(&parent_adrs, &combined);
    }
    node
}

fn hypertree_sign(
    mut message: [u8; N],
    sk_seed: &[u8; N],
    mid: &PkSeedMidstate,
    mut tree_index: u64,
    mut leaf_index: u32,
) -> Vec<u8> {
    let mut sig = Vec::with_capacity(HYPERTREE_SIGNATURE_SIZE);
    for j in 0..SPHX_LAYER_COUNT {
        let (layer_sig, root) =
            xmss_sign_and_root(&message, sk_seed, leaf_index, mid, j as u8, tree_index);
        message = root;
        leaf_index = (tree_index & ((1u64 << SPHX_XMSS_HEIGHT) - 1)) as u32;
        tree_index >>= SPHX_XMSS_HEIGHT;
        sig.extend_from_slice(&layer_sig);
    }
    sig
}

fn hypertree_verify(
    mut message: [u8; N],
    signature: &[u8],
    mid: &PkSeedMidstate,
    mut tree_index: u64,
    mut leaf_index: u32,
    sl_root: &[u8; N],
) -> bool {
    for j in 0..SPHX_LAYER_COUNT {
        let layer_sig =
            &signature[j * SPHX_XMSS_SIGNATURE_SIZE..(j + 1) * SPHX_XMSS_SIGNATURE_SIZE];
        message = xmss_pubkey_from_sig(leaf_index, layer_sig, &message, mid, j as u8, tree_index);
        leaf_index = (tree_index & ((1u64 << SPHX_XMSS_HEIGHT) - 1)) as u32;
        tree_index >>= SPHX_XMSS_HEIGHT;
    }
    &message == sl_root
}

// ---------------------------------------------------------------------------
// FXMSS (Stateful path) — stack-safe iterative implementation
// ---------------------------------------------------------------------------

/// Iterative FXMSS node computation (handles both unbalanced UXMSS up to depth 255
/// and balanced BXMSS trees without recursion stack overflow).
fn fxmss_node(
    sk_seed: &[u8; N],
    node_index: u64,
    node_height: u8,
    mid: &PkSeedMidstate,
    tree_balanced: bool,
    tree_depth: u8,
) -> [u8; N] {
    let node_depth = FXMSS_HEIGHT - node_height;

    if node_depth == tree_depth || (!tree_balanced && node_index == 1) {
        return wots_c_pubkey_gen(
            sk_seed,
            mid,
            node_height,
            node_index,
            tree_balanced,
            tree_depth,
        );
    }

    if !tree_balanced {
        // Unbalanced spine: node_index == 0 at node_depth < tree_depth.
        // Build bottom-up from depth `tree_depth` up to `node_depth`.
        let bottom_h = FXMSS_HEIGHT - tree_depth;
        let mut acc = wots_c_pubkey_gen(sk_seed, mid, bottom_h, 0, false, tree_depth);
        for d in (node_depth..tree_depth).rev() {
            let child_h = FXMSS_HEIGHT - (d + 1);
            let parent_h = FXMSS_HEIGHT - d;
            let right_leaf = wots_c_pubkey_gen(sk_seed, mid, child_h, 1, false, tree_depth);
            let mut combined = [0u8; 32];
            combined[..N].copy_from_slice(&acc);
            combined[N..].copy_from_slice(&right_leaf);
            let adrs = pack_adrs(parent_h, 0, SF_FXMSS_TREE, 0, 0, 0);
            acc = mid.hash_adrs_short(&adrs, &combined);
        }
        return acc;
    }

    // Balanced subtree of height `sub_h = tree_depth - node_depth` rooted at `(node_index, node_height)`.
    let sub_h = (tree_depth - node_depth) as usize;
    let leaf_h = FXMSS_HEIGHT - tree_depth;
    let leaf_base = node_index << sub_h;
    let leaf_count = 1u64 << sub_h;

    let mut stack: Vec<([u8; N], usize)> = Vec::with_capacity(sub_h + 1);
    for offset in 0..leaf_count {
        let leaf_idx = leaf_base + offset;
        let mut cur = wots_c_pubkey_gen(sk_seed, mid, leaf_h, leaf_idx, true, tree_depth);
        let mut cur_sub_h: usize = 0;
        let mut cur_idx = leaf_idx;

        while let Some(&(_, top_h)) = stack.last() {
            if top_h != cur_sub_h {
                break;
            }
            let (left, _) = stack.pop().unwrap();
            let parent_idx = cur_idx >> 1;
            let parent_sub_h = cur_sub_h + 1;
            let parent_fxmss_h = leaf_h + (parent_sub_h as u8);
            let mut combined = [0u8; 32];
            combined[..N].copy_from_slice(&left);
            combined[N..].copy_from_slice(&cur);
            let adrs = pack_adrs(parent_fxmss_h, parent_idx, SF_FXMSS_TREE, 0, 0, 0);
            cur = mid.hash_adrs_short(&adrs, &combined);
            cur_idx = parent_idx;
            cur_sub_h = parent_sub_h;
        }
        stack.push((cur, cur_sub_h));
    }

    stack[0].0
}

fn fxmss_sign(
    message_digest: &[u8; 32],
    sk_seed: &[u8; N],
    leaf_index: u64,
    leaf_height: u8,
    mid: &PkSeedMidstate,
    tree_balanced: bool,
    tree_depth: u8,
) -> Result<Vec<u8>, ShrincsError> {
    let leaf_depth = (FXMSS_HEIGHT - leaf_height) as usize;
    let wots_sig = wots_c_sign(
        message_digest,
        sk_seed,
        mid,
        leaf_height,
        leaf_index,
        tree_balanced,
        tree_depth,
    )?;

    let mut sig = Vec::with_capacity(2 + WOTS_C_CHAINS_SIZE + leaf_depth * N);
    sig.extend_from_slice(&wots_sig);

    for level in 0..leaf_depth {
        let sibling_index = (leaf_index >> level) ^ 1;
        let sibling_height = leaf_height + (level as u8);
        let node = fxmss_node(
            sk_seed,
            sibling_index,
            sibling_height,
            mid,
            tree_balanced,
            tree_depth,
        );
        sig.extend_from_slice(&node);
    }

    Ok(sig)
}

fn fxmss_pubkey_from_sig(
    leaf_index: u64,
    leaf_height: u8,
    signature: &[u8],
    message_digest: &[u8; 32],
    mid: &PkSeedMidstate,
) -> Option<[u8; N]> {
    let leaf_depth = (FXMSS_HEIGHT - leaf_height) as usize;
    if signature.len() != 2 + WOTS_C_CHAINS_SIZE + leaf_depth * N {
        return None;
    }

    let wots_sig = &signature[..2 + WOTS_C_CHAINS_SIZE];
    let xmss_auth = &signature[2 + WOTS_C_CHAINS_SIZE..];

    let mut node = wots_c_pubkey_from_sig(wots_sig, message_digest, mid, leaf_height, leaf_index)?;

    for level in 0..leaf_depth {
        let ancestor_index = leaf_index >> level;
        let parent_adrs = pack_adrs(
            leaf_height + (level as u8) + 1,
            ancestor_index >> 1,
            SF_FXMSS_TREE,
            0,
            0,
            0,
        );
        let sibling = &xmss_auth[level * N..(level + 1) * N];
        let mut combined = [0u8; 32];
        if (ancestor_index & 1) == 0 {
            combined[..N].copy_from_slice(&node);
            combined[N..].copy_from_slice(sibling);
        } else {
            combined[..N].copy_from_slice(sibling);
            combined[N..].copy_from_slice(&node);
        }
        node = mid.hash_adrs_short(&parent_adrs, &combined);
    }

    Some(node)
}

// ---------------------------------------------------------------------------
// FORS (Stateless SLH-DSA path) — stack-safe single-pass treehash
// ---------------------------------------------------------------------------

#[inline]
fn fors_sk_gen(
    sk_seed: &[u8; N],
    mid: &PkSeedMidstate,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
    node_index: u32,
) -> [u8; N] {
    let adrs = pack_adrs(
        layer,
        tree_address,
        SL_FORS_PRF,
        keypair_index,
        0,
        node_index,
    );
    mid.hash_adrs_short(&adrs, sk_seed)
}

/// Computes one FORS tree root + auth path + secret preimage for `target_leaf` in a single pass.
fn fors_tree_sign_and_root(
    sk_seed: &[u8; N],
    mid: &PkSeedMidstate,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
    tree_i: u32,
    target_local_leaf: u32,
) -> ([u8; N], [[u8; N]; SPHX_FORS_HEIGHT], [u8; N]) {
    let leaves_per_tree = 1u32 << SPHX_FORS_HEIGHT;
    let base_leaf = tree_i * leaves_per_tree;
    let target_global = base_leaf + target_local_leaf;

    let mut stack: [([u8; N], u32); SPHX_FORS_HEIGHT + 1] = [([0u8; N], 0); SPHX_FORS_HEIGHT + 1];
    let mut sp: usize = 0;
    let mut auth = [[0u8; N]; SPHX_FORS_HEIGHT];
    let mut secret_preimage = [0u8; N];

    for local_idx in 0..leaves_per_tree {
        // FORS leaves are cheaper than XMSS leaves, so yield in larger batches.
        #[cfg(target_os = "xous")]
        if local_idx % 256 == 0 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let global_idx = base_leaf + local_idx;
        let preimage = fors_sk_gen(sk_seed, mid, layer, tree_address, keypair_index, global_idx);
        if local_idx == target_local_leaf {
            secret_preimage = preimage;
        }
        let leaf_adrs = pack_adrs(
            layer,
            tree_address,
            SL_FORS_TREE,
            keypair_index,
            0,
            global_idx,
        );
        let mut node = mid.hash_adrs_short(&leaf_adrs, &preimage);
        let mut h: u32 = 0;
        let mut cur_idx = global_idx;

        if cur_idx == (target_global ^ 1) {
            auth[0] = node;
        }

        while sp > 0 && stack[sp - 1].1 == h {
            sp -= 1;
            let left = stack[sp].0;
            let parent_idx = cur_idx >> 1;
            let parent_h = h + 1;
            let mut combined = [0u8; 32];
            combined[..N].copy_from_slice(&left);
            combined[N..].copy_from_slice(&node);
            let adrs = pack_adrs(
                layer,
                tree_address,
                SL_FORS_TREE,
                keypair_index,
                parent_h,
                parent_idx,
            );
            node = mid.hash_adrs_short(&adrs, &combined);
            cur_idx = parent_idx;
            h = parent_h;

            if (h as usize) < SPHX_FORS_HEIGHT && cur_idx == ((target_global >> h) ^ 1) {
                auth[h as usize] = node;
            }
        }

        stack[sp] = (node, h);
        sp += 1;
    }

    (secret_preimage, auth, stack[0].0)
}

fn fors_sign_and_pk(
    message_digest: &[u8],
    sk_seed: &[u8; N],
    mid: &PkSeedMidstate,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> (Vec<u8>, [u8; N]) {
    let index_set = base_2b(message_digest, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT);
    let mut sig = Vec::with_capacity(FORS_SIGNATURE_SIZE);
    let mut roots = [0u8; SPHX_FORS_COUNT * N];

    for i in 0..SPHX_FORS_COUNT {
        let (preimage, auth, root) = fors_tree_sign_and_root(
            sk_seed,
            mid,
            layer,
            tree_address,
            keypair_index,
            i as u32,
            index_set[i],
        );
        sig.extend_from_slice(&preimage);
        for level in 0..SPHX_FORS_HEIGHT {
            sig.extend_from_slice(&auth[level]);
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&root);
    }

    let roots_adrs = pack_adrs(layer, tree_address, SL_FORS_ROOTS, keypair_index, 0, 0);
    let fors_pk = mid.hash_adrs_slice(&roots_adrs, &roots);
    (sig, fors_pk)
}

fn fors_pubkey_from_sig(
    signature: &[u8],
    message_digest: &[u8],
    mid: &PkSeedMidstate,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> [u8; N] {
    let index_set = base_2b(message_digest, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT);
    let mut roots = [0u8; SPHX_FORS_COUNT * N];
    let stride = N * (SPHX_FORS_HEIGHT + 1);

    for i in 0..SPHX_FORS_COUNT {
        let offset = i * stride;
        let preimage = &signature[offset..offset + N];
        let tree_index = (i as u32) * (1u32 << SPHX_FORS_HEIGHT) + index_set[i];

        let leaf_adrs = pack_adrs(
            layer,
            tree_address,
            SL_FORS_TREE,
            keypair_index,
            0,
            tree_index,
        );
        let mut node = mid.hash_adrs_short(&leaf_adrs, preimage);

        for j in 0..SPHX_FORS_HEIGHT {
            let parent_adrs = pack_adrs(
                layer,
                tree_address,
                SL_FORS_TREE,
                keypair_index,
                (j + 1) as u32,
                tree_index >> (j + 1),
            );
            let sib_off = offset + N * (j + 1);
            let sibling = &signature[sib_off..sib_off + N];
            let mut combined = [0u8; 32];
            if ((tree_index >> j) & 1) == 1 {
                combined[..N].copy_from_slice(sibling);
                combined[N..].copy_from_slice(&node);
            } else {
                combined[..N].copy_from_slice(&node);
                combined[N..].copy_from_slice(sibling);
            }
            node = mid.hash_adrs_short(&parent_adrs, &combined);
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&node);
    }

    let roots_adrs = pack_adrs(layer, tree_address, SL_FORS_ROOTS, keypair_index, 0, 0);
    mid.hash_adrs_slice(&roots_adrs, &roots)
}

// ---------------------------------------------------------------------------
// SLH-DSA stateless component
// ---------------------------------------------------------------------------

fn slh_dsa_digest_message(
    r: &[u8; N],
    pk_seed: &[u8; N],
    sl_root: &[u8; N],
    ctx: &[u8],
    sf_root: &[u8; N],
    message: &[u8],
) -> ([u8; FORS_DIGEST_SIZE], u64, u32) {
    let digest = h_msg_sl(r, pk_seed, sl_root, ctx, sf_root, message);

    let mut fors_digest = [0u8; FORS_DIGEST_SIZE];
    fors_digest.copy_from_slice(&digest[..FORS_DIGEST_SIZE]);

    let tree_slice = &digest[FORS_DIGEST_SIZE..FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE];
    let mut tree_val: u64 = 0;
    for &b in tree_slice {
        tree_val = (tree_val << 8) | (b as u64);
    }
    let tree_index = tree_val & ((1u64 << SPHX_TREE_INDEX_BITS) - 1);

    let leaf_slice =
        &digest[FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE..SPHX_DIGEST_PREFIX_SIZE];
    let mut leaf_val: u32 = 0;
    for &b in leaf_slice {
        leaf_val = (leaf_val << 8) | (b as u32);
    }
    let leaf_index = leaf_val & ((1u32 << SPHX_XMSS_HEIGHT) - 1);

    (fors_digest, tree_index, leaf_index)
}

fn slh_dsa_sign(
    message: &[u8],
    ctx: &[u8],
    sk_seed: &[u8; N],
    sk_prf: &[u8; N],
    pk_seed: &[u8; N],
    sl_root: &[u8; N],
    sf_root: &[u8; N],
    opt_rand: Option<&[u8; N]>,
) -> Vec<u8> {
    let mid = PkSeedMidstate::new(pk_seed);
    let rand_in = opt_rand.unwrap_or(pk_seed);
    let r = prf_msg_sl(sk_prf, rand_in, ctx, sf_root, message);
    let (fors_digest, tree_index, leaf_index) =
        slh_dsa_digest_message(&r, pk_seed, sl_root, ctx, sf_root, message);

    let (fors_sig, fors_pk) =
        fors_sign_and_pk(&fors_digest, sk_seed, &mid, 0, tree_index, leaf_index);
    let ht_sig = hypertree_sign(fors_pk, sk_seed, &mid, tree_index, leaf_index);

    let mut out = Vec::with_capacity(SPHX_SIGNATURE_SIZE);
    out.extend_from_slice(&r);
    out.extend_from_slice(&fors_sig);
    out.extend_from_slice(&ht_sig);
    out
}

fn slh_dsa_verify(
    message: &[u8],
    signature: &[u8],
    ctx: &[u8],
    pk_seed: &[u8; N],
    sl_root: &[u8; N],
    sf_root: &[u8; N],
) -> bool {
    if signature.len() != SPHX_SIGNATURE_SIZE {
        return false;
    }
    let mid = PkSeedMidstate::new(pk_seed);
    let mut r = [0u8; N];
    r.copy_from_slice(&signature[..N]);
    let fors_sig = &signature[N..N + FORS_SIGNATURE_SIZE];
    let ht_sig = &signature[N + FORS_SIGNATURE_SIZE..SPHX_SIGNATURE_SIZE];

    let (fors_digest, tree_index, leaf_index) =
        slh_dsa_digest_message(&r, pk_seed, sl_root, ctx, sf_root, message);
    let fors_pk = fors_pubkey_from_sig(fors_sig, &fors_digest, &mid, 0, tree_index, leaf_index);
    hypertree_verify(fors_pk, ht_sig, &mid, tree_index, leaf_index, sl_root)
}

// ---------------------------------------------------------------------------
// Top-level SHRINCS API (matches `SHRINCS/shrincs-bip` exactly)
// ---------------------------------------------------------------------------

/// `shrincs_keygen(seed, sf_structure) -> (seckey[82], pubkey[48])`.
pub fn shrincs_keygen(
    seed: &[u8; SHRINCS_SEED_SIZE],
    sf_structure: FxmssStructure,
) -> Result<([u8; SHRINCS_SECKEY_SIZE], [u8; SHRINCS_PUBKEY_SIZE]), ShrincsError> {
    let mut sk_seed = [0u8; N];
    let mut sk_prf = [0u8; N];
    let mut pk_seed = [0u8; N];
    sk_seed.copy_from_slice(&seed[0..16]);
    sk_prf.copy_from_slice(&seed[16..32]);
    pk_seed.copy_from_slice(&seed[32..48]);

    let mid = PkSeedMidstate::new(&pk_seed);
    let (sl_root, _) = xmss_treehash(&sk_seed, &mid, (SPHX_LAYER_COUNT - 1) as u8, 0, None);
    let sf_root = fxmss_node(
        &sk_seed,
        0,
        FXMSS_HEIGHT,
        &mid,
        sf_structure.is_balanced(),
        sf_structure.depth,
    );

    let mut seckey = [0u8; SHRINCS_SECKEY_SIZE];
    seckey[0..16].copy_from_slice(&sk_seed);
    seckey[16..32].copy_from_slice(&sk_prf);
    seckey[32..48].copy_from_slice(&pk_seed);
    seckey[48..64].copy_from_slice(&sl_root);
    seckey[64..66].copy_from_slice(&sf_structure.to_bytes());
    seckey[66..82].copy_from_slice(&sf_root);

    let mut pubkey = [0u8; SHRINCS_PUBKEY_SIZE];
    pubkey[0..16].copy_from_slice(&pk_seed);
    pubkey[16..32].copy_from_slice(&sl_root);
    pubkey[32..48].copy_from_slice(&sf_root);

    Ok((seckey, pubkey))
}

/// `shrincs_pubkey_from_seckey(shrincs_seckey) -> pubkey[48]`.
pub fn shrincs_pubkey_from_seckey(seckey: &[u8; SHRINCS_SECKEY_SIZE]) -> [u8; SHRINCS_PUBKEY_SIZE] {
    let mut pk = [0u8; SHRINCS_PUBKEY_SIZE];
    pk[0..32].copy_from_slice(&seckey[32..64]);
    pk[32..48].copy_from_slice(&seckey[66..82]);
    pk
}

/// `shrincs_sf_leaf_select(sf_structure, state_ctr) -> Option<(leaf_index, leaf_height)>`.
pub fn shrincs_sf_leaf_select(
    sf_structure: FxmssStructure,
    state_ctr: Option<u64>,
) -> Option<(u64, u8)> {
    let ctr = state_ctr?;
    if sf_structure.depth == 0 {
        return None;
    }

    match sf_structure.shape {
        TreeShape::Unbalanced => {
            let depth = sf_structure.depth as u64;
            if ctr == depth {
                Some((0, FXMSS_HEIGHT - sf_structure.depth))
            } else if ctr < depth {
                Some((1, FXMSS_HEIGHT - 1 - (ctr as u8)))
            } else {
                None
            }
        }
        TreeShape::Balanced => {
            if (sf_structure.depth as usize) >= FXMSS_INDEX_BITS
                || ctr < (1u64 << sf_structure.depth)
            {
                Some((ctr, FXMSS_HEIGHT - sf_structure.depth))
            } else {
                None
            }
        }
    }
}

/// Predicts the exact signature byte length for a given structure & state counter.
pub fn expected_signature_size(sf_structure: FxmssStructure, state_ctr: Option<u64>) -> usize {
    match shrincs_sf_leaf_select(sf_structure, state_ctr) {
        None => SHRINCS_SL_SIGNATURE_SIZE,
        Some((_, leaf_height)) => {
            let leaf_depth = (FXMSS_HEIGHT - leaf_height) as usize;
            let leaf_index_size = ceildiv(leaf_depth.min(FXMSS_INDEX_BITS), 8);
            1 + N + leaf_index_size + 2 + WOTS_C_CHAINS_SIZE + leaf_depth * N
        }
    }
}

/// `shrincs_sign(message, ctx, seckey, state_ctr, opt_rand)`.
///
/// Caller MUST durably persist the incremented `state_ctr` BEFORE exposing the
/// returned stateful signature to any external party.
pub fn shrincs_sign(
    message: &[u8],
    ctx: &[u8],
    seckey: &[u8; SHRINCS_SECKEY_SIZE],
    state_ctr: Option<u64>,
    opt_rand: Option<&[u8; N]>,
) -> Result<(Vec<u8>, SignaturePath), ShrincsError> {
    if ctx.len() > 255 {
        return Err(ShrincsError::ContextTooLong);
    }

    let mut sk_seed = [0u8; N];
    let mut sk_prf = [0u8; N];
    let mut pk_seed = [0u8; N];
    let mut sl_root = [0u8; N];
    let mut sf_root = [0u8; N];
    sk_seed.copy_from_slice(&seckey[0..16]);
    sk_prf.copy_from_slice(&seckey[16..32]);
    pk_seed.copy_from_slice(&seckey[32..48]);
    sl_root.copy_from_slice(&seckey[48..64]);
    let sf_structure = FxmssStructure::from_bytes([seckey[64], seckey[65]])?;
    sf_root.copy_from_slice(&seckey[66..82]);

    let leaf_position = shrincs_sf_leaf_select(sf_structure, state_ctr);

    let Some((leaf_index, leaf_height)) = leaf_position else {
        // Stateless fallback path
        let slh_sig = slh_dsa_sign(
            message, ctx, &sk_seed, &sk_prf, &pk_seed, &sl_root, &sf_root, opt_rand,
        );
        let mut sig = Vec::with_capacity(SHRINCS_SL_SIGNATURE_SIZE);
        sig.push(FXMSS_HEIGHT);
        sig.extend_from_slice(&slh_sig);
        return Ok((sig, SignaturePath::Stateless));
    };

    // Stateful FXMSS path
    let mid = PkSeedMidstate::new(&pk_seed);
    let r = prf_msg_sf(
        &sk_prf,
        &pk_seed,
        leaf_height,
        leaf_index,
        ctx,
        &sl_root,
        message,
    );
    let message_digest = h_msg_sf(
        &r,
        &pk_seed,
        &sf_root,
        leaf_height,
        leaf_index,
        ctx,
        &sl_root,
        message,
    );
    let fxmss_sig = fxmss_sign(
        &message_digest,
        &sk_seed,
        leaf_index,
        leaf_height,
        &mid,
        sf_structure.is_balanced(),
        sf_structure.depth,
    )?;

    let leaf_depth = FXMSS_HEIGHT - leaf_height;
    let leaf_index_size = ceildiv((leaf_depth as usize).min(FXMSS_INDEX_BITS), 8);
    let leaf_index_be = leaf_index.to_be_bytes();

    let mut sig = Vec::with_capacity(1 + N + leaf_index_size + fxmss_sig.len());
    sig.push(leaf_height);
    sig.extend_from_slice(&r);
    sig.extend_from_slice(&leaf_index_be[8 - leaf_index_size..]);
    sig.extend_from_slice(&fxmss_sig);

    Ok((
        sig,
        SignaturePath::Stateful {
            leaf_height,
            leaf_index,
            leaf_depth,
        },
    ))
}

/// `shrincs_verify(message, signature, ctx, pubkey) -> bool`.
pub fn shrincs_verify(
    message: &[u8],
    signature: &[u8],
    ctx: &[u8],
    pubkey: &[u8; SHRINCS_PUBKEY_SIZE],
) -> bool {
    if ctx.len() > 255 || signature.is_empty() {
        return false;
    }

    let mut pk_seed = [0u8; N];
    let mut sl_root = [0u8; N];
    let mut sf_root = [0u8; N];
    pk_seed.copy_from_slice(&pubkey[0..16]);
    sl_root.copy_from_slice(&pubkey[16..32]);
    sf_root.copy_from_slice(&pubkey[32..48]);

    let indicator = signature[0];

    if indicator == FXMSS_HEIGHT {
        return slh_dsa_verify(message, &signature[1..], ctx, &pk_seed, &sl_root, &sf_root);
    }

    if !(SHRINCS_SF_SIGNATURE_SIZE_MIN..=SHRINCS_SF_SIGNATURE_SIZE_MAX).contains(&signature.len()) {
        return false;
    }

    let mut r = [0u8; N];
    r.copy_from_slice(&signature[1..17]);
    let leaf_height = indicator;
    let leaf_depth = (FXMSS_HEIGHT - leaf_height) as usize;
    let leaf_index_size = ceildiv(leaf_depth.min(FXMSS_INDEX_BITS), 8);
    if signature.len() < 17 + leaf_index_size {
        return false;
    }

    let mut leaf_index: u64 = 0;
    for &b in &signature[17..17 + leaf_index_size] {
        leaf_index = (leaf_index << 8) | (b as u64);
    }

    if leaf_depth < FXMSS_INDEX_BITS && leaf_index >= (1u64 << leaf_depth) {
        return false;
    }

    let fxmss_sig = &signature[17 + leaf_index_size..];
    if fxmss_sig.len() != 2 + WOTS_C_CHAINS_SIZE + leaf_depth * N {
        return false;
    }

    let message_digest = h_msg_sf(
        &r,
        &pk_seed,
        &sf_root,
        leaf_height,
        leaf_index,
        ctx,
        &sl_root,
        message,
    );
    let mid = PkSeedMidstate::new(&pk_seed);
    match fxmss_pubkey_from_sig(leaf_index, leaf_height, fxmss_sig, &message_digest, &mid) {
        Some(root) => root == sf_root,
        None => false,
    }
}

/// Inspects a signature's indicator byte to identify its path without needing the secret key.
pub fn inspect_signature_path(signature: &[u8]) -> Option<SignaturePath> {
    let &indicator = signature.first()?;
    if indicator == FXMSS_HEIGHT {
        if signature.len() == SHRINCS_SL_SIGNATURE_SIZE {
            Some(SignaturePath::Stateless)
        } else {
            None
        }
    } else if (SHRINCS_SF_SIGNATURE_SIZE_MIN..=SHRINCS_SF_SIGNATURE_SIZE_MAX)
        .contains(&signature.len())
    {
        let leaf_height = indicator;
        let leaf_depth = FXMSS_HEIGHT - leaf_height;
        let leaf_index_size = ceildiv((leaf_depth as usize).min(FXMSS_INDEX_BITS), 8);
        if signature.len() < 17 + leaf_index_size {
            return None;
        }
        let mut leaf_index: u64 = 0;
        for &b in &signature[17..17 + leaf_index_size] {
            leaf_index = (leaf_index << 8) | (b as u64);
        }
        Some(SignaturePath::Stateful {
            leaf_height,
            leaf_index,
            leaf_depth,
        })
    } else {
        None
    }
}

/// Helper SHA-256 for computing sighashes / fingerprints in the app.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut s, "{:02x}", b);
        }
        s
    }

    #[test]
    fn demo_profiles_match_the_setup_screen() {
        for (shape, depth, budget, first, last) in [
            (TreeShape::Unbalanced, 15, 16, 548, 773),
            (TreeShape::Unbalanced, 31, 32, 548, 1031),
            (TreeShape::Balanced, 5, 32, 612, 612),
        ] {
            let tree = FxmssStructure::new(shape, depth).unwrap();
            assert_eq!(tree.stateful_budget(), budget);
            assert_eq!(expected_signature_size(tree, Some(0)), first);
            assert_eq!(expected_signature_size(tree, Some(budget - 1)), last);
            assert_eq!(expected_signature_size(tree, Some(budget)), 5777);
            assert_eq!(expected_signature_size(tree, None), 5777);
        }
    }

    #[test]
    fn sha256_nist_vectors() {
        assert_eq!(
            to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            to_hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn roundtrip_uxmss_and_stateless_fallback() {
        let mut seed = [0u8; 48];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = i as u8;
        }
        let structure = FxmssStructure::new(TreeShape::Unbalanced, 4).unwrap();
        let (sk, pk) = shrincs_keygen(&seed, structure).unwrap();
        assert_eq!(shrincs_pubkey_from_seckey(&sk), pk);

        let msg = sha256(b"passport-prime-tx-0");
        let ctx = b"bitcoin-tx";

        // Test all 5 stateful slots (0..=4)
        for ctr in 0u64..=4 {
            let (sig, path) = shrincs_sign(&msg, ctx, &sk, Some(ctr), None).unwrap();
            assert_eq!(sig.len(), expected_signature_size(structure, Some(ctr)));
            assert!(matches!(path, SignaturePath::Stateful { .. }));
            assert!(shrincs_verify(&msg, &sig, ctx, &pk));
            assert!(!shrincs_verify(&msg, &sig, b"wrong-ctx", &pk));
            let mut tampered = sig.clone();
            tampered[30] ^= 0x01;
            assert!(!shrincs_verify(&msg, &tampered, ctx, &pk));
        }

        // Counter 5 is exhausted -> automatic stateless fallback (5,777 bytes)
        let (sl_sig, sl_path) = shrincs_sign(&msg, ctx, &sk, Some(5), None).unwrap();
        assert_eq!(sl_sig.len(), SHRINCS_SL_SIGNATURE_SIZE);
        assert_eq!(sl_path, SignaturePath::Stateless);
        assert!(shrincs_verify(&msg, &sl_sig, ctx, &pk));
        assert!(!shrincs_verify(&msg, &sl_sig, b"wrong-ctx", &pk));

        // Explicit None (lost state / seed recovery) -> identical deterministic stateless sig
        let (sl_sig_none, _) = shrincs_sign(&msg, ctx, &sk, None, None).unwrap();
        assert_eq!(sl_sig, sl_sig_none);
    }

    #[test]
    fn roundtrip_bxmss() {
        let seed = [0x42u8; 48];
        let structure = FxmssStructure::new(TreeShape::Balanced, 3).unwrap();
        let (sk, pk) = shrincs_keygen(&seed, structure).unwrap();
        let msg = b"anchorwatch-shrincs-test";
        let ctx = b"bitcoin-tx";

        for ctr in [0u64, 3, 7] {
            let (sig, _) = shrincs_sign(msg, ctx, &sk, Some(ctr), None).unwrap();
            assert_eq!(sig.len(), 548 + 2 * 16);
            assert!(shrincs_verify(msg, &sig, ctx, &pk));
        }
    }

    #[test]
    fn bip_reference_kat_byte_exact() {
        // Golden KATs generated directly from SHRINCS/shrincs-bip/impl/shrincs.py (Dec 2, 2026).
        let mut seed_u = [0u8; 48];
        for (i, b) in seed_u.iter_mut().enumerate() {
            *b = i as u8;
        }
        let (sk_u, pk_u) = shrincs_keygen(
            &seed_u,
            FxmssStructure::new(TreeShape::Unbalanced, 4).unwrap(),
        )
        .unwrap();
        assert_eq!(
            to_hex(&pk_u),
            "202122232425262728292a2b2c2d2e2f017bd5a63a0ec4689a6e7ab02a58182b6626cd09bee2dc43dc0cdad10c2f911c"
        );
        assert_eq!(
            to_hex(&sk_u),
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f017bd5a63a0ec4689a6e7ab02a58182b00046626cd09bee2dc43dc0cdad10c2f911c"
        );

        let msg = sha256(b"passport-prime-tx-0");
        let ctx = b"bitcoin-tx";

        let (sig_sf0, _) = shrincs_sign(&msg, ctx, &sk_u, Some(0), None).unwrap();
        assert_eq!(sig_sf0.len(), 548);
        assert_eq!(
            to_hex(&sha256(&sig_sf0)),
            "d3b53e5c2035499b6de7995621a2edaf53399ed93d2884d758c224b29d29610e"
        );
        assert!(shrincs_verify(&msg, &sig_sf0, ctx, &pk_u));

        let (sig_sf4, _) = shrincs_sign(&msg, ctx, &sk_u, Some(4), None).unwrap();
        assert_eq!(sig_sf4.len(), 596);
        assert_eq!(
            to_hex(&sha256(&sig_sf4)),
            "794bc18d15a27e2f9fae939f75a5b1b5384f92e5fbff17982e5be7fdf8269c96"
        );
        assert!(shrincs_verify(&msg, &sig_sf4, ctx, &pk_u));

        let (sig_sl, _) = shrincs_sign(&msg, ctx, &sk_u, None, None).unwrap();
        assert_eq!(sig_sl.len(), 5777);
        assert_eq!(
            to_hex(&sha256(&sig_sl)),
            "ec2b7eae45c24ceb53be116100d5dc42a5cc8ba9624f8367995f5930716526b7"
        );
        assert!(shrincs_verify(&msg, &sig_sl, ctx, &pk_u));

        let seed_b = [0x42u8; 48];
        let (sk_b, pk_b) = shrincs_keygen(
            &seed_b,
            FxmssStructure::new(TreeShape::Balanced, 3).unwrap(),
        )
        .unwrap();
        assert_eq!(
            to_hex(&pk_b),
            "42424242424242424242424242424242f5ede8f0e21198a1a01d7ebd251ecb0931d6c7732c541c9cadadba796baf382e"
        );
        let (sig_b3, _) =
            shrincs_sign(b"anchorwatch-shrincs-test", ctx, &sk_b, Some(3), None).unwrap();
        assert_eq!(sig_b3.len(), 580);
        assert_eq!(
            to_hex(&sha256(&sig_b3)),
            "8c4af1ec788c7b9d8499eb4b5f8ea6c16339cdd63c4c428f8d91e72422cd410c"
        );
        assert!(shrincs_verify(
            b"anchorwatch-shrincs-test",
            &sig_b3,
            ctx,
            &pk_b
        ));
    }
}
