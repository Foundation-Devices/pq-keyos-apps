// Ren–Yu BGS-CC bottom key for the 3,605-byte comparison in Cohen, section 6.
// Fixed fixture and address encoding for Ring Bench.
use super::{
    addr, chain, climb, pair, tree_root, Checkpoint, Node, PkSeedMidstate, Result, SECRET,
};
use crate::shrincs::sha256;
const CAPS: [usize; 6] = [2, 4, 4, 5, 4, 4]; // From the root edge down to the guard
const LAYERS: usize = 10;
const OWNERS: usize = 32;
const CODES: usize = 1173;
const DELTA: u32 = 141312;
pub(super) const SEED: Node = [0x43; 16];
pub(super) const OPENING_BYTES: usize = 66 * 16;

pub(super) struct Choice {
    pub(super) key: u64,
    bucket: usize,
    first: usize,
    leaves: [usize; LAYERS],
    depths: [[u8; 6]; LAYERS],
}
fn codes() -> Vec<[u8; 6]> {
    fn visit(i: usize, remaining: usize, word: &mut [u8; 6], out: &mut Vec<[u8; 6]>) {
        if i == 6 {
            if remaining == 0 {
                out.push(*word)
            }
            return;
        }
        for d in 0..=CAPS[i].min(remaining) {
            word[i] = d as u8;
            visit(i + 1, remaining - d, word, out);
        }
    }
    let mut out = Vec::with_capacity(CODES);
    visit(0, 10, &mut [0; 6], &mut out);
    out
}
pub(super) struct Encoder {
    template: [u8; 41],
    words: Vec<[u8; 6]>,
}
impl Encoder {
    pub(super) fn new(msg: &[u8; 32], rnd: Node) -> Self {
        let mut b = [0; 49];
        b[0] = 0x91;
        b[1..17].copy_from_slice(&rnd);
        b[17..].copy_from_slice(msg);
        let mut template = [0u8; 41];
        template[0] = 0x92;
        template[1..33].copy_from_slice(&sha256(&b));
        Self {
            template,
            words: codes(),
        }
    }
    pub(super) fn at(&self, ctr: u32) -> Option<Choice> {
        let mut b = self.template;
        b[33..37].copy_from_slice(&ctr.to_be_bytes());
        let first = sha256(&b);
        if u32::from_be_bytes(first[..4].try_into().unwrap()) >= DELTA {
            return None;
        }
        b[40] = 1;
        let second = sha256(&b);
        let mut bits = [0u8; 32];
        bits[..16].copy_from_slice(&first[..16]);
        bits[16..].copy_from_slice(&second[..16]);
        let mut cursor = 32;
        let mut take = |n| {
            let mut out = 0u128;
            for _ in 0..n {
                out = (out << 1) | u128::from((bits[cursor / 8] >> (7 - cursor % 8)) & 1u8);
                cursor += 1;
            }
            out
        };
        let key = take(37) as u64;
        let bucket = take(1) as usize;
        let first = take(5) as usize;
        let leaves = std::array::from_fn(|_| take(5) as usize);
        let mut rank = take(102);
        if rank >= (CODES as u128).pow(LAYERS as u32) {
            return None;
        }
        let depths = std::array::from_fn(|_| {
            let i = (rank % CODES as u128) as usize;
            rank /= CODES as u128;
            self.words[i]
        });
        Some(Choice {
            key,
            bucket,
            first,
            leaves,
            depths,
        })
    }
}
impl Choice {
    fn owner(&self, l: usize) -> usize {
        if l == 0 {
            self.first
        } else {
            self.leaves[l - 1]
        }
    }
}
// Binary heap indexing distinguishes every edge in an owner's complete tree.
fn owner_root(
    h: &PkSeedMidstate,
    r: &Choice,
    bucket: usize,
    level: usize,
    owner: usize,
    child: &[Node; 32],
    opening: &mut [[Node; 6]; LAYERS],
) -> Node {
    let id = bucket * 32 + owner;
    let chosen = bucket == r.bucket && owner == r.owner(level);
    let leaf = r.leaves[level];
    let mut nodes = [[0u8; 16]; 64];
    for j in 0..32 {
        let raw = h.hash_adrs_short(&addr(20, level, r.key, id, j, 0), &SECRET);
        let a = addr(21, level, r.key, id, j, 0);
        let split = if chosen && j == leaf {
            CAPS[5] - r.depths[level][5] as usize
        } else {
            0
        };
        let point = chain(h, a, raw, 0, split);
        if chosen && j == leaf {
            opening[level][5] = point;
        }
        let tip = chain(h, a, point, split, CAPS[5]);
        nodes[32 + j] = pair(h, addr(22, level, r.key, id, j, 0), tip, child[j]);
    }
    for d in (0..5).rev() {
        let base = 1usize << (d + 1);
        let sibling = (base + (leaf >> (4 - d))) ^ 1;
        for n in base..base * 2 {
            let split = if chosen && n == sibling {
                CAPS[d] - r.depths[level][d] as usize
            } else {
                0
            };
            let a = addr(23, level, r.key, id, n, 0);
            let point = chain(h, a, nodes[n], 0, split);
            if chosen && n == sibling {
                opening[level][d] = point;
            }
            nodes[n] = chain(h, a, point, split, CAPS[d]);
        }
        for n in base / 2..base {
            nodes[n] = pair(
                h,
                addr(24, level, r.key, id, n, 0),
                nodes[2 * n],
                nodes[2 * n + 1],
            );
        }
    }
    nodes[1]
}
pub(super) fn sign(
    h: &PkSeedMidstate,
    r: &Choice,
    proof: &mut Vec<u8>,
    progress: &mut Checkpoint,
) -> Result<Node> {
    let mut tops = [[0; 16]; 64];
    let mut opening = [[[0; 16]; 6]; LAYERS];
    for b in 0..2 {
        // All terminal leaves reference the public empty child.
        let mut child = [[0; 16]; OWNERS];
        let mut parents = child;
        for l in (0..LAYERS).rev() {
            for (o, v) in parents.iter_mut().enumerate() {
                progress("Building BGS-CC trees")?;
                *v = owner_root(h, r, b, l, o, &child, &mut opening);
            }
            std::mem::swap(&mut child, &mut parents);
        }
        tops[b * 32..(b + 1) * 32].copy_from_slice(&child);
    }
    let mut path = Vec::new();
    let root = tree_root(
        h,
        25,
        0,
        r.key,
        &mut tops,
        r.bucket * 32 + r.first,
        &mut path,
    );
    for v in path.iter().chain(opening.iter().flatten()) {
        proof.extend(v);
    }
    Ok(root)
}
pub(super) fn verify(h: &PkSeedMidstate, r: &Choice, proof: &[u8]) -> Node {
    let nodes: Vec<Node> = proof
        .chunks_exact(16)
        .map(|v| v.try_into().unwrap())
        .collect();
    let mut cur = [0; 16];
    for l in (0..LAYERS).rev() {
        let id = r.bucket * 32 + r.owner(l);
        let j = r.leaves[l];
        let e = &r.depths[l];
        let op = &nodes[6 + l * 6..][..6];
        let tip = chain(
            h,
            addr(21, l, r.key, id, j, 0),
            op[5],
            CAPS[5] - e[5] as usize,
            CAPS[5],
        );
        cur = pair(h, addr(22, l, r.key, id, j, 0), tip, cur);
        let mut idx = 32 + j;
        for d in (0..5).rev() {
            let a = chain(h, addr(23, l, r.key, id, idx, 0), cur, 0, CAPS[d]);
            let s = chain(
                h,
                addr(23, l, r.key, id, idx ^ 1, 0),
                op[d],
                CAPS[d] - e[d] as usize,
                CAPS[d],
            );
            let (left, right) = if idx % 2 == 0 { (a, s) } else { (s, a) };
            idx /= 2;
            cur = pair(h, addr(24, l, r.key, id, idx, 0), left, right);
        }
    }
    climb(h, 25, 0, r.key, r.bucket * 32 + r.first, cur, &nodes[..6])
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn code_space() {
        let words = codes();
        assert_eq!(words.len(), CODES);
        assert_eq!(128 - ((CODES as u128).pow(10) - 1).leading_zeros(), 102);
        assert!(words.windows(2).all(|w| w[0] < w[1]));
    }
}
