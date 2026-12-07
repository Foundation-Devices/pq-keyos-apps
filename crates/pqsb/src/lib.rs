//! Disposable signer for Espresso's pinned SegWit layouts.
mod script;
mod transaction;
pub use transaction::{Payment, INPUT_SATS, PAYMENT_SATS, RECIPIENT};

use bitcoin_hashes::{hash160, Hash};
use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use num_bigint::BigUint;
use rand_chacha::{
    rand_core::{RngCore, SeedableRng},
    ChaCha20Rng,
};
use script::{H, N, PINS};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Instant;
use transaction::{demo_outpoint, digest, digest_prefix, script_pubkey, serialize};

const NONCE_START: u32 = 500_000_000;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Profile {
    Walkthrough,
    #[default]
    Level64,
    Level80,
}

impl Profile {
    fn limits(self) -> [u8; H] {
        let mut limits = [59; H];
        limits[0] = match self {
            Self::Walkthrough => 59,
            Self::Level64 => 58,
            Self::Level80 => 56,
        };
        limits
    }
    fn trial_cap(self) -> u64 {
        match self {
            Self::Walkthrough => 100_000,
            Self::Level64 => 2_000_000,
            Self::Level80 => (1u64 << 29) * 0x7fff_fffd,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Walkthrough => "Walkthrough",
            Self::Level64 => "Level 64",
            Self::Level80 => "Level 80",
        }
    }
}
const ORDER: &[u8] = b"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
const SHORT_R: &[u8] = b"3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63";

fn random_bytes() -> Result<[u8; 32], &'static str> {
    let mut b = [0; 32];
    getrandom::getrandom(&mut b).map_err(|_| "Randomness unavailable")?;
    Ok(b)
}

fn random_below(limit: &BigUint, rng: &mut ChaCha20Rng) -> Result<BigUint, &'static str> {
    let bits = limit.bits() as usize;
    loop {
        let mut b = [0; 32];
        rng.fill_bytes(&mut b);
        let start = (256 - bits) / 8;
        b[start] &= 0xff >> ((256 - bits) % 8);
        let n = BigUint::from_bytes_be(&b[start..]);
        if &n < limit {
            return Ok(n);
        }
    }
}

fn scalar_bytes(n: &BigUint) -> [u8; 32] {
    let b = n.to_bytes_be();
    let mut out = [0; 32];
    out[32 - b.len()..].copy_from_slice(&b);
    out
}

fn der(r: &BigUint, s: &BigUint) -> Vec<u8> {
    let sig = Signature::from_scalars(scalar_bytes(r), scalar_bytes(s)).expect("nonzero scalars");
    let mut out = sig.to_der().as_bytes().to_vec();
    out.push(1);
    out
}

fn pubkey(s: &BigUint) -> Option<Vec<u8>> {
    let key = SigningKey::from_slice(&scalar_bytes(s)).ok()?;
    Some(
        key.verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec(),
    )
}

struct Entry {
    s: BigUint,
    opening: Vec<u8>,
}

pub struct Vault {
    profile: Profile,
    order: BigUint,
    entries: Vec<Entry>,
    key: SigningKey,
    script: Vec<u8>,
    starts: Vec<usize>,
}

#[derive(Serialize)]
pub struct Proof {
    pub format: &'static str,
    pub profile: &'static str,
    pub prevout_script: String,
    pub prevout_sats: u64,
    pub transaction: String,
    pub txid: String,
    pub trials: u64,
    pub solve_ms: u64,
    pub vbytes: usize,
}

impl Vault {
    pub fn fresh(profile: Profile) -> Result<Self, &'static str> {
        Self::from_seed(profile, random_bytes()?)
    }

    /// Reconstruct a disposable lock from private app storage. The caller
    /// must reserve one immutable payment before releasing a witness.
    pub fn from_seed(profile: Profile, seed: [u8; 32]) -> Result<Self, &'static str> {
        let mut rng = ChaCha20Rng::from_seed(seed);
        let order = BigUint::parse_bytes(ORDER, 16).unwrap();
        let r = BigUint::parse_bytes(SHORT_R, 16).unwrap();
        let one = BigUint::from(1u8);
        let max_distance = (&one << 247usize) - &one;
        let lo = &max_distance + &one;
        let hi = ((&order - &one) >> 1usize) - &max_distance;
        let width = (&hi - &lo + &one) / N;
        let spread = &width - (&max_distance << 1usize) - &one;
        let mut entries = Vec::with_capacity(N);
        for cell in 0..N {
            let s = &lo + cell * &width + random_below(&spread, &mut rng)?;
            entries.push(Entry {
                opening: der(&r, &s),
                s,
            });
        }
        for i in (1..N).rev() {
            let j = random_below(&BigUint::from(i + 1), &mut rng)?
                .to_u32_digits()
                .first()
                .copied()
                .unwrap_or(0);
            entries.swap(i, j as usize);
        }
        let key = loop {
            let mut b = [0; 32];
            rng.fill_bytes(&mut b);
            if let Ok(k) = SigningKey::from_slice(&b) {
                break k;
            }
        };
        let coms: Vec<_> = entries
            .iter()
            .map(|e| hash160::Hash::hash(&e.opening).to_byte_array())
            .collect();
        let (script, starts) = script::compile(
            &coms,
            key.verifying_key().to_encoded_point(true).as_bytes(),
            &profile.limits(),
        );
        Ok(Self {
            profile,
            order,
            entries,
            key,
            script,
            starts,
        })
    }

    pub fn lock_scriptpubkey(&self) -> String {
        hex::encode(script_pubkey(&self.script))
    }

    // Ownership is consumed even on failure. Only one witness can leave a vault.
    pub fn sign_sample(self) -> Result<Proof, &'static str> {
        self.sign_sample_with_progress(|_| {})
    }

    pub fn sign_sample_with_progress(
        self,
        progress: impl FnMut(u64),
    ) -> Result<Proof, &'static str> {
        let outpoint = demo_outpoint(&self.script);
        self.sign(&outpoint, &Payment::sample(), 0, progress, || false)
    }

    #[cfg(feature = "regtest")]
    pub fn sign_regtest(self, mut txid: [u8; 32], vout: u32) -> Result<Proof, &'static str> {
        txid.reverse();
        let mut outpoint = txid.to_vec();
        outpoint.extend(vout.to_le_bytes());
        self.sign(&outpoint, &Payment::sample(), 0, |_| {}, || false)
    }

    pub fn sign_payment(
        self,
        txid: [u8; 32],
        index: u32,
        payment: &Payment,
        progress: impl FnMut(u64),
    ) -> Result<Proof, &'static str> {
        self.sign_payment_from(txid, index, payment, 0, progress, || false)
    }
    pub fn sign_payment_from(
        self,
        mut txid: [u8; 32],
        index: u32,
        payment: &Payment,
        completed: u64,
        progress: impl FnMut(u64),
        cancelled: impl Fn() -> bool,
    ) -> Result<Proof, &'static str> {
        txid.reverse();
        let mut outpoint = txid.to_vec();
        outpoint.extend(index.to_le_bytes());
        self.sign(&outpoint, payment, completed, progress, cancelled)
    }
    fn sign(
        self,
        outpoint: &[u8],
        payment: &Payment,
        completed: u64,
        mut progress: impl FnMut(u64),
        cancelled: impl Fn() -> bool,
    ) -> Result<Proof, &'static str> {
        let start = Instant::now();
        let q = &self.order;
        let r = BigUint::parse_bytes(SHORT_R, 16).unwrap();
        let r_inv = r.modpow(&(q - 2u8), q);
        let half = (q + 1u8) >> 1usize;
        let bounds = self.profile.limits().map(|len| {
            let bits = 8 * (len as usize - 28);
            (
                BigUint::from(1u8) << (bits - 9),
                (BigUint::from(1u8) << (bits - 1)) - 1u8,
            )
        });
        let make_prefixes = |sequence| {
            self.starts
                .iter()
                .map(|at| digest_prefix(outpoint, &self.script[*at..], payment, sequence))
                .collect::<Vec<_>>()
        };
        let pool: Vec<_> = (0..N).collect();
        // Signed scalar windows are disjoint by construction. Only the two
        // neighbours of -delta (including wraparound) can be matches.
        let mut table = Vec::with_capacity(2 * N);
        for (j, e) in self.entries.iter().enumerate() {
            table.push((e.s.clone(), j));
            table.push((q - &e.s, j));
        }
        table.sort_unstable();
        let mut sequence = 0;
        let mut prefixes = Vec::new();
        for offset in completed..self.profile.trial_cap() {
            let trial = offset + 1;
            let (next_sequence, locktime) = search_coordinates(offset);
            if next_sequence != sequence {
                sequence = next_sequence;
                prefixes = make_prefixes(sequence);
            }
            if (trial - 1) % 128 == 0 {
                progress(trial - 1);
                if cancelled() {
                    return Err("Signing paused.");
                }
            }
            let mut z1 = BigUint::from_bytes_be(&digest(&prefixes[0], locktime)) % q;
            let mut gates = Vec::with_capacity(H);
            let mut entries = Vec::with_capacity(H);
            for (prefix, (low, high)) in prefixes[1..].iter().zip(&bounds) {
                let z0 = BigUint::from_bytes_be(&digest(prefix, locktime)) % q;
                let delta = ((q + &z0 - &z1) << 1usize) % q;
                let target = (q - &delta) % q;
                let i = table.partition_point(|(s, _)| s < &target);
                let mut hit = None;
                for pos in [(i + table.len() - 1) % table.len(), i % table.len()] {
                    let (s, j) = &table[pos];
                    let t = (&delta + s) % q;
                    let u = t.clone().min(q - &t);
                    if &u >= low && &u <= high && !entries.contains(j) {
                        hit = Some((*j, s.clone(), u));
                        break;
                    }
                }
                let Some((entry, s, u)) = hit else { break };
                entries.push(entry);
                gates.push((z1, s, u, z0.clone()));
                z1 = z0;
            }
            if gates.len() != H {
                continue;
            }
            let Some(picks) = script::picks(&entries) else {
                continue;
            };
            if script::unique_prefix(&pool, &entries, &picks.tags, 0) != 1 {
                continue;
            }
            let last_digest = digest(prefixes.last().unwrap(), locktime);
            let sig: Signature = self
                .key
                .sign_prehash(&last_digest)
                .map_err(|_| "Could not sign transaction")?;
            let mut ordinary = sig.to_der().as_bytes().to_vec();
            ordinary.push(1);
            let mut witness = vec![ordinary];
            for i in (0..H).rev() {
                let (z1, s, u, z0) = &gates[i];
                let c = s * &half % q;
                let a = (q + &c - z1) * &r_inv % q;
                let b = ((q - &c) + (q - z0)) * &r_inv % q;
                let (Some(pk_a), Some(pk_b)) = (pubkey(&a), pubkey(&b)) else {
                    break;
                };
                if i < PINS {
                    witness.push(Sha256::digest(&self.entries[picks.tags[i]].opening).to_vec());
                }
                witness.extend([
                    der(&r, u),
                    pk_a,
                    self.entries[entries[i]].opening.clone(),
                    pk_b,
                ]);
                let depth = picks.depths[i];
                witness.push(if depth == 0 {
                    vec![]
                } else {
                    vec![depth as u8]
                });
            }
            if witness.len() != 1 + 5 * H + PINS {
                continue;
            }
            witness.push(self.script.clone());
            let tx = serialize(outpoint, locktime, sequence, &witness, payment);
            let stripped = serialize(outpoint, locktime, sequence, &[], payment);
            let mut txid = transaction::double_hash(&stripped);
            txid.reverse();
            let base = stripped.len();
            return Ok(Proof {
                format: "passport-pqsb-test-v1",
                profile: self.profile.label(),
                prevout_script: self.lock_scriptpubkey(),
                prevout_sats: payment.input_sats,
                txid: hex::encode(txid),
                trials: trial,
                solve_ms: start.elapsed().as_millis() as u64,
                vbytes: (3 * base + tx.len() + 3) / 4,
                transaction: hex::encode(tx),
            });
        }
        Err("Search limit reached. Start again with a fresh lock.")
    }
}

// Match the reference solver's sequence windows. All locktimes are historical timestamps.
fn search_coordinates(offset: u64) -> (u32, u32) {
    const WINDOW: u64 = 1 << 29;
    (
        0x8000_0000 | ((offset / WINDOW) as u32 + 1),
        NONCE_START + (offset % WINDOW) as u32,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn upstream_profiles_and_search_windows() {
        assert_eq!(
            Profile::Level80.limits(),
            [56, 59, 59, 59, 59, 59, 59, 59, 59]
        );
        assert_eq!(
            Profile::Level64.limits(),
            [58, 59, 59, 59, 59, 59, 59, 59, 59]
        );
        assert_eq!(search_coordinates(1 << 29), (0x8000_0002, NONCE_START));
        assert_eq!(search_coordinates(1 << 32), (0x8000_0009, NONCE_START));
    }
}
