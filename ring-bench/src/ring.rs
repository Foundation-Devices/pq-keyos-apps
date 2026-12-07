// Experimental byte encoding for Bram Cohen's December 2026 cost-model profiles.
// Fixed, public benchmark inputs. This module has no wallet key interface.
use crate::shrincs::{sha256, PkSeedMidstate};
use std::time::Instant;
#[path = "bgs.rs"]
mod bgs;

pub type Node = [u8; 16];
pub type Result<T> = std::result::Result<T, &'static str>;
const DEPTH: usize = 44;
pub const SEED: Node = [0x42; 16];
const SECRET: Node = [0x71; 16];
pub type Checkpoint<'a> = dyn FnMut(&'static str) -> Result<()> + 'a;

#[derive(Clone, Copy)]
pub struct Profile {
    bgs: bool,
    pub width: usize,
    chain: usize,
    sum: usize,
    tries: u64,
    heights: &'static [usize],
    word_bits: usize,
    zero_digits: usize,
    target: usize,
    pub bytes: usize,
}
pub const BALANCED: Profile = Profile {
    bgs: false,
    width: 1019,
    chain: 6,
    sum: 12,
    tries: 43141,
    heights: &[10, 9, 9, 9],
    word_bits: 4,
    zero_digits: 2,
    target: 225,
    bytes: 3429,
};
pub const BGS: Profile = Profile {
    bgs: true,
    bytes: 3605,
    ..BALANCED
};
pub const COMPACT: Profile = Profile {
    bgs: false,
    width: 16381,
    chain: 4,
    sum: 8,
    tries: 707843,
    heights: &[11, 11, 11],
    word_bits: 6,
    zero_digits: 0,
    target: 985,
    bytes: 2561,
};

type Address = [u8; 22];
fn addr(role: u8, layer: usize, tree: u64, node: usize, chain: usize, step: usize) -> Address {
    let mut a = [0; 22];
    a[0] = role;
    a[1] = layer as u8;
    a[2..10].copy_from_slice(&tree.to_be_bytes());
    for (at, v) in [(10, node), (14, chain), (18, step)] {
        a[at..at + 4].copy_from_slice(&(v as u32).to_be_bytes());
    }
    a
}
fn pair(hash: &PkSeedMidstate, a: Address, left: Node, right: Node) -> Node {
    let mut data = [0; 32];
    data[..16].copy_from_slice(&left);
    data[16..].copy_from_slice(&right);
    hash.hash_adrs_short(&a, &data)
}
fn chain(hash: &PkSeedMidstate, mut a: Address, mut v: Node, from: usize, to: usize) -> Node {
    for step in from..to {
        a[18..].copy_from_slice(&(step as u32).to_be_bytes());
        v = hash.hash_adrs_short(&a, &v);
    }
    v
}
fn tree_root(
    hash: &PkSeedMidstate,
    role: u8,
    layer: usize,
    tree: u64,
    leaves: &mut [Node],
    mut index: usize,
    proof: &mut Vec<Node>,
) -> Node {
    let mut n = leaves.len();
    for level in 0..n.trailing_zeros() as usize {
        proof.push(leaves[index ^ 1]);
        index >>= 1;
        n /= 2;
        for i in 0..n {
            leaves[i] = pair(
                hash,
                addr(role, layer, tree, i, level, 0),
                leaves[2 * i],
                leaves[2 * i + 1],
            );
        }
    }
    leaves[0]
}
fn climb(
    hash: &PkSeedMidstate,
    role: u8,
    layer: usize,
    tree: u64,
    mut index: usize,
    mut v: Node,
    path: &[Node],
) -> Node {
    for (level, &s) in path.iter().enumerate() {
        let (l, r) = if index % 2 == 0 { (v, s) } else { (s, v) };
        index /= 2;
        v = pair(hash, addr(role, layer, tree, index, level, 0), l, r);
    }
    v
}
fn offset(layer: usize, m: usize) -> usize {
    let mut x = 1;
    for _ in 0..layer {
        x = if x % 2 == 0 { x / 2 } else { (x + m) / 2 };
    }
    x
}
fn patterns(c: usize, sum: usize) -> Vec<[u8; 5]> {
    fn visit(c: usize, left: usize, i: usize, a: &mut [u8; 5], out: &mut Vec<[u8; 5]>) {
        if i == 5 {
            if left == 0 {
                out.push(*a)
            }
            return;
        }
        for v in 0..=c.min(left) {
            a[i] = v as u8;
            visit(c, left - v, i + 1, a, out);
        }
    }
    let mut out = Vec::new();
    visit(c, sum, 0, &mut [0; 5], &mut out);
    out
}
struct Route {
    key: u64,
    indices: [usize; 45],
    siblings: [usize; 44],
    right: [bool; 44],
    depths: [usize; 45],
}
fn message_hash(msg: &[u8], randomizer: Node, counter: u32) -> [u8; 32] {
    // Benchmark messages are always exactly 32 bytes.
    let mut b = [0; 53];
    b[0] = 0x80;
    b[1..17].copy_from_slice(&randomizer);
    b[17..49].copy_from_slice(msg);
    b[49..].copy_from_slice(&counter.to_be_bytes());
    sha256(&b)
}
fn route(p: Profile, digest: [u8; 32], codes: &[[u8; 5]]) -> Option<Route> {
    if u32::from_be_bytes(digest[..4].try_into().unwrap()) as u64 >= (1u64 << 32) / p.tries {
        return None;
    }
    let key = u64::from_be_bytes(digest[4..12].try_into().unwrap())
        & ((1u64 << p.heights.iter().sum::<usize>()) - 1);
    let bits = u64::from_be_bytes(digest[12..20].try_into().unwrap());
    // Expanding only accepted digests avoids bias when sampling non-power-of-two ranges.
    let mut block = [0; 32];
    let mut word = 16;
    let mut round = 0u32;
    let mut uniform = |limit: usize| loop {
        if word == 16 {
            let mut b = [0; 37];
            b[0] = 0x81;
            b[1..33].copy_from_slice(&digest);
            b[33..].copy_from_slice(&round.to_be_bytes());
            block = sha256(&b);
            word = 0;
            round += 1;
        }
        let n = u16::from_be_bytes([block[word * 2], block[word * 2 + 1]]) as usize;
        word += 1;
        if n < 65536 / limit * limit {
            break n % limit;
        }
    };
    let mut r = Route {
        key,
        indices: [0; 45],
        siblings: [0; 44],
        right: [false; 44],
        depths: [0; 45],
    };
    r.indices[0] = uniform(p.width);
    for i in 0..DEPTH {
        let left = r.indices[i];
        let right = (left + offset(i, p.width)) % p.width;
        r.right[i] = (bits >> i) & 1 == 1;
        (r.indices[i + 1], r.siblings[i]) = if r.right[i] {
            (right, left)
        } else {
            (left, right)
        };
    }
    for chunk in r.depths.chunks_exact_mut(5) {
        for (e, d) in chunk.iter_mut().zip(codes[uniform(codes.len())]) {
            *e = d as usize;
        }
    }
    Some(r)
}
fn ring_sign(
    p: Profile,
    h: &PkSeedMidstate,
    r: &Route,
    proof: &mut Vec<u8>,
    progress: &mut Checkpoint,
) -> Result<Node> {
    let m = p.width;
    let mut nodes = vec![[0; 16]; m.next_power_of_two()];
    let mut ends = vec![[0; 16]; m];
    let mut openings = [[0; 16]; 45];
    for (j, node) in nodes[..m].iter_mut().enumerate() {
        if j % 256 == 0 {
            progress("Building ring")?;
        }
        let sk = h.hash_adrs_short(&addr(1, DEPTH, r.key, j, 0, 0), &SECRET);
        let a = addr(2, DEPTH, r.key, j, 0, 0);
        let split = if j == r.indices[DEPTH] {
            p.chain - r.depths[DEPTH]
        } else {
            0
        };
        let partial = chain(h, a, sk, 0, split);
        if j == r.indices[DEPTH] {
            openings[DEPTH] = partial;
        }
        *node = h.hash_adrs_short(
            &addr(3, DEPTH, r.key, j, 0, 0),
            &chain(h, a, partial, split, p.chain),
        );
    }
    for i in (0..DEPTH).rev() {
        progress("Building ring")?;
        for (j, e) in ends.iter_mut().enumerate() {
            if j % 256 == 0 {
                progress("Building ring")?;
            }
            let a = addr(4, i + 1, r.key, j, 0, 0);
            let split = if j == r.siblings[i] {
                p.chain - r.depths[i]
            } else {
                0
            };
            let partial = chain(h, a, nodes[j], 0, split);
            if j == r.siblings[i] {
                openings[i] = partial;
            }
            *e = chain(h, a, partial, split, p.chain);
        }
        let x = offset(i, m);
        for j in 0..m {
            if j % 1024 == 0 {
                progress("Building ring")?;
            }
            nodes[j] = pair(h, addr(5, i, r.key, j, 0, 0), ends[j], ends[(j + x) % m]);
        }
    }
    let mut path = Vec::new();
    let root = tree_root(h, 6, 0, r.key, &mut nodes, r.indices[0], &mut path);
    for n in path.iter().chain(&openings) {
        proof.extend(n);
    }
    Ok(root)
}
fn ring_verify(p: Profile, h: &PkSeedMidstate, r: &Route, path: &[Node], o: &[Node]) -> Node {
    let j = r.indices[DEPTH];
    let mut v = h.hash_adrs_short(
        &addr(3, DEPTH, r.key, j, 0, 0),
        &chain(
            h,
            addr(2, DEPTH, r.key, j, 0, 0),
            o[DEPTH],
            p.chain - r.depths[DEPTH],
            p.chain,
        ),
    );
    for i in (0..DEPTH).rev() {
        let current = chain(
            h,
            addr(4, i + 1, r.key, r.indices[i + 1], 0, 0),
            v,
            0,
            p.chain,
        );
        let sibling = chain(
            h,
            addr(4, i + 1, r.key, r.siblings[i], 0, 0),
            o[i],
            p.chain - r.depths[i],
            p.chain,
        );
        let (l, u) = if r.right[i] {
            (sibling, current)
        } else {
            (current, sibling)
        };
        v = pair(h, addr(5, i, r.key, r.indices[i], 0, 0), l, u);
    }
    climb(h, 6, 0, r.key, r.indices[0], v, path)
}
fn digits(
    p: Profile,
    h: &PkSeedMidstate,
    mut a: Address,
    root: Node,
    counter: u32,
) -> Option<[u8; 32]> {
    a[18..].copy_from_slice(&counter.to_be_bytes());
    let d = h.hash_adrs_short(&a, &root);
    let mut out = [0; 32];
    let mut sum = 0;
    for i in 0..128usize.div_ceil(p.word_bits) {
        let mut v = 0;
        for j in i * p.word_bits..(i + 1) * p.word_bits {
            v = (v << 1)
                | if j < 128 {
                    (d[j / 8] >> (7 - j % 8)) & 1
                } else {
                    0
                };
        }
        if i < p.zero_digits {
            if v != 0 {
                return None;
            }
        } else {
            out[i - p.zero_digits] = v;
            sum += v as usize;
        }
    }
    (sum == p.target).then_some(out)
}
fn wots_leaf(
    p: Profile,
    h: &PkSeedMidstate,
    layer: usize,
    tree: u64,
    idx: usize,
    mut capture: Option<(&[u8; 32], &mut Vec<u8>)>,
) -> Node {
    let count = 128usize.div_ceil(p.word_bits) - p.zero_digits;
    let max = (1 << p.word_bits) - 1;
    let mut ends = [0; 512];
    for i in 0..count {
        let sk = h.hash_adrs_short(&addr(7, layer, tree, idx, i, 0), &SECRET);
        let a = addr(8, layer, tree, idx, i, 0);
        let n = capture.as_ref().map_or(0, |(d, _)| d[i] as usize);
        let part = chain(h, a, sk, 0, n);
        if let Some((_, out)) = capture.as_mut() {
            out.extend(part);
        }
        ends[16 * i..16 * i + 16].copy_from_slice(&chain(h, a, part, n, max));
    }
    h.hash_adrs_slice(&addr(9, layer, tree, idx, 0, 0), &ends[..16 * count])
}
fn find_counter<T>(
    mut f: impl FnMut(u32) -> Option<T>,
    phase: &'static str,
    progress: &mut Checkpoint,
) -> Result<(u32, T)> {
    for n in 0..=u32::MAX {
        if n % 1024 == 0 {
            progress(phase)?
        }
        if let Some(v) = f(n) {
            return Ok((n, v));
        }
    }
    Err("Counter exhausted")
}
pub struct Signed {
    pub bytes: Vec<u8>,
    pub root: Node,
    pub bottom_seconds: f64,
    pub counter: u32,
}
pub fn sign(p: Profile, msg: &[u8; 32], progress: &mut Checkpoint) -> Result<Signed> {
    let h = PkSeedMidstate::new(if p.bgs { &bgs::SEED } else { &SEED });
    let mut buf = [0; 49];
    buf[0] = 0x82;
    buf[1..17].copy_from_slice(&SECRET);
    buf[17..].copy_from_slice(msg);
    let randomizer = sha256(&buf)[..16].try_into().unwrap();
    let mut proof = Vec::with_capacity(p.bytes);
    proof.push(if p.bgs { 2 } else { 1 });
    proof.extend(randomizer);
    let start = Instant::now();
    let (counter, mut key, mut root) = if p.bgs {
        let enc = bgs::Encoder::new(msg, randomizer);
        let (n, r) = find_counter(|n| enc.at(n), "Searching message counter", progress)?;
        proof.extend(n.to_be_bytes());
        (n, r.key, bgs::sign(&h, &r, &mut proof, progress)?)
    } else {
        let codes = patterns(p.chain, p.sum);
        let (n, r) = find_counter(
            |n| route(p, message_hash(msg, randomizer, n), &codes),
            "Searching message counter",
            progress,
        )?;
        proof.extend(n.to_be_bytes());
        (n, r.key, ring_sign(p, &h, &r, &mut proof, progress)?)
    };
    let bottom_seconds = start.elapsed().as_secs_f64();
    for (level, &height) in p.heights.iter().enumerate() {
        let idx = key as usize & ((1 << height) - 1);
        key >>= height;
        let (ctr, d) = find_counter(
            |n| digits(p, &h, addr(10, level, key, idx, 0, 0), root, n),
            "Searching WOTS counter",
            progress,
        )?;
        proof.extend(ctr.to_be_bytes());
        let mut leaves = vec![[0; 16]; 1 << height];
        for (j, v) in leaves.iter_mut().enumerate() {
            if j % 4 == 0 {
                progress("Signing hypertree")?
            }
            *v = wots_leaf(
                p,
                &h,
                level,
                key,
                j,
                if j == idx {
                    Some((&d, &mut proof))
                } else {
                    None
                },
            );
        }
        let mut path = Vec::new();
        root = tree_root(&h, 11, level, key, &mut leaves, idx, &mut path);
        for n in path {
            proof.extend(n);
        }
    }
    if proof.len() != p.bytes {
        return Err("Profile size mismatch");
    }
    Ok(Signed {
        bytes: proof,
        root,
        bottom_seconds,
        counter,
    })
}
pub fn verify(p: Profile, msg: &[u8; 32], sig: &[u8], expected: Node) -> bool {
    if sig.len() != p.bytes || sig[0] != if p.bgs { 2 } else { 1 } {
        return false;
    }
    let h = PkSeedMidstate::new(if p.bgs { &bgs::SEED } else { &SEED });
    let rnd = sig[1..17].try_into().unwrap();
    let counter = u32::from_be_bytes(sig[17..21].try_into().unwrap());
    let mut bytes = &sig[21..];
    let take = |b: &mut &[u8]| {
        let n: Node = b[..16].try_into().unwrap();
        *b = &b[16..];
        n
    };
    let (mut key, mut root) = if p.bgs {
        let Some(r) = bgs::Encoder::new(msg, rnd).at(counter) else {
            return false;
        };
        let (opening, rest) = bytes.split_at(bgs::OPENING_BYTES);
        bytes = rest;
        (r.key, bgs::verify(&h, &r, opening))
    } else {
        let Some(r) = route(
            p,
            message_hash(msg, rnd, counter),
            &patterns(p.chain, p.sum),
        ) else {
            return false;
        };
        let k = p.width.next_power_of_two().trailing_zeros() as usize;
        let path: Vec<_> = (0..k).map(|_| take(&mut bytes)).collect();
        let openings: Vec<_> = (0..45).map(|_| take(&mut bytes)).collect();
        (r.key, ring_verify(p, &h, &r, &path, &openings))
    };
    let count = 128usize.div_ceil(p.word_bits) - p.zero_digits;
    let max = (1 << p.word_bits) - 1;
    for (level, &height) in p.heights.iter().enumerate() {
        let idx = key as usize & ((1 << height) - 1);
        key >>= height;
        let ctr = u32::from_be_bytes(bytes[..4].try_into().unwrap());
        bytes = &bytes[4..];
        let Some(d) = digits(p, &h, addr(10, level, key, idx, 0, 0), root, ctr) else {
            return false;
        };
        let mut ends = [0; 512];
        for i in 0..count {
            ends[16 * i..16 * i + 16].copy_from_slice(&chain(
                &h,
                addr(8, level, key, idx, i, 0),
                take(&mut bytes),
                d[i] as usize,
                max,
            ));
        }
        root = h.hash_adrs_slice(&addr(9, level, key, idx, 0, 0), &ends[..16 * count]);
        let path: Vec<_> = (0..height).map(|_| take(&mut bytes)).collect();
        root = climb(&h, 11, level, key, idx, root, &path);
    }
    bytes.is_empty() && root == expected
}

#[cfg(test)]
mod ring_tests {
    use super::*;

    #[test]
    fn fixed_sum_code_sizes_and_halving_offsets_match_paper() {
        for (p, count) in [(BALANCED, 1190), (COMPACT, 320)] {
            let codes = patterns(p.chain, p.sum);
            assert_eq!(codes.len(), count);
            assert!(codes
                .iter()
                .all(|row| row.iter().map(|&v| v as usize).sum::<usize>() == p.sum));
            for i in 1..DEPTH {
                assert_eq!(2 * offset(i, p.width) % p.width, offset(i - 1, p.width));
            }
        }
    }
    #[test]
    fn stop_during_retry_and_reject_empty_signature() {
        for p in [BALANCED, COMPACT] {
            assert!(matches!(
                sign(p, &[0; 32], &mut |_| Err("Run stopped")),
                Err("Run stopped")
            ));
            assert!(!verify(p, &[0; 32], &[], [0; 16]));
        }
    }
}
