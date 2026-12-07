// Compile the fixed 79-commitment, 9-gate, 4-pin test layout. The depths
// are computed from the witness items still beneath the commitment pool.
pub const N: usize = 79;
pub const H: usize = 9;
pub const PINS: usize = 4;

fn number(s: &mut Vec<u8>, n: usize) {
    match n {
        0 => s.push(0),
        1..=16 => s.push(0x50 + n as u8),
        17..=127 => s.extend([1, n as u8]),
        _ => unreachable!("fixed script stack depth"),
    }
}

pub fn compile(commitments: &[[u8; 20]], public: &[u8], limits: &[u8; H]) -> (Vec<u8>, Vec<usize>) {
    // Each gate consumes [tag if pinned, T, A, opening, B, index].
    let mut below = Vec::new();
    for i in (0..H).rev() {
        for field in (if i < PINS { 0 } else { 1 })..6 {
            below.push((i, field));
        }
    }
    let mut s = Vec::new();
    for c in commitments.iter().rev() {
        s.push(20);
        s.extend(c);
    }
    let mut pool = N;
    let depth = |s: &mut Vec<u8>,
                 below: &mut Vec<(usize, usize)>,
                 pool: usize,
                 above: usize,
                 label,
                 roll| {
        let p = below.iter().position(|v| *v == label).unwrap();
        number(s, above + pool + below.len() - 1 - p);
        s.push(if roll { 0x7a } else { 0x79 }); // ROLL or PICK
        if roll {
            below.remove(p);
        }
    };
    for i in 0..H {
        depth(&mut s, &mut below, pool, 0, (i, 5), i >= PINS);
        s.push(0x7a);
        pool -= 1;
        depth(&mut s, &mut below, pool, 1, (i, 3), false);
        s.extend([0xa9, 0x88]); // HASH160 EQUALVERIFY
        if i < PINS {
            depth(&mut s, &mut below, pool, 0, (i, 5), true);
            if i > 0 {
                number(&mut s, i);
                s.push(0x93);
            }
            s.push(0x7a);
            pool -= 1;
            depth(&mut s, &mut below, pool, 1, (i, 0), true);
            s.extend([0xa6, 0x88]); // RIPEMD160 EQUALVERIFY
        }
    }
    s.extend(std::iter::repeat(0x6d).take(pool / 2));
    if pool % 2 != 0 {
        s.push(0x75);
    }
    let mut starts = vec![0];
    for &length in limits {
        // Four ECDSA checks on either side of CODESEPARATOR. Require the configured length of T.
        s.extend([
            0x78, 0x53, 0x79, 0xad, 0x53, 0x79, 0x82, 1, length, 0x88, 0x78, 0xad, 0xab,
        ]);
        starts.push(s.len());
        s.extend([0xad, 0xad]);
    }
    s.push(33);
    s.extend(public);
    s.push(0xac);
    (s, starts)
}

pub struct Picks {
    pub depths: Vec<usize>,
    pub tags: Vec<usize>,
}

pub fn picks(entries: &[usize]) -> Option<Picks> {
    let mut pool: Vec<_> = (0..N).collect();
    let mut result = Picks {
        depths: Vec::new(),
        tags: Vec::new(),
    };
    for (i, entry) in entries.iter().enumerate() {
        let d = pool.iter().position(|v| v == entry)?;
        pool.remove(d);
        result.depths.push(d);
        if i < PINS {
            if d + i >= pool.len() {
                return None;
            }
            result.tags.push(pool.remove(d + i));
        }
    }
    Some(result)
}

// The minimum cutoff is (H-PINS)!. This is met when exactly one ordering
// of the first four gates can consume the disclosed tags.
pub fn unique_prefix(pool: &[usize], entries: &[usize], tags: &[usize], pin: usize) -> usize {
    if pin == PINS {
        return 1;
    }
    let mut count = 0;
    for &e in entries {
        let Some(d) = pool.iter().position(|v| *v == e) else {
            continue;
        };
        let Some(&tag) = pool.get(d + 1 + pin) else {
            continue;
        };
        if !tags.contains(&tag) {
            continue;
        }
        let mut next = pool.to_vec();
        next.remove(d + 1 + pin);
        next.remove(d);
        count += unique_prefix(&next, entries, tags, pin + 1);
        if count > 1 {
            break;
        }
    }
    count
}
