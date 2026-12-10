// SHRINCSnet-only one-input transfer. The device constructs the transaction and sighash.
use crate::shrincs::{
    sha256, shrincs_keygen, shrincs_pubkey_from_seckey, shrincs_sign, shrincs_verify,
    FxmssStructure, TreeShape,
};
use bech32::{u5, ToBase32, Variant};
use p521::{
    elliptic_curve::{
        sec1::ToEncodedPoint,
        subtle::{Choice, ConditionallySelectable},
        Field, PrimeField,
    },
    ProjectivePoint, Scalar,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

pub const FEE: u64 = 2_000;
pub const PATHS: [&str; 5] = [
    "SHRINCS",
    "P-521 + SHRINCS",
    "secp256k1 + P-521 + SHRINCS",
    "P-521",
    "secp256k1 + P-521",
];
const SEQ: u32 = 0xfffffffd;
type Hash = [u8; 32];
pub type Result<T> = std::result::Result<T, String>;

fn tag(name: &str, bytes: &[u8]) -> Hash {
    let h = sha256(name.as_bytes());
    sha256(&[&h[..], &h, bytes].concat())
}
fn tag512(name: &str, parts: &[&[u8]]) -> [u8; 64] {
    let t = Sha512::digest(name.as_bytes());
    let mut h = Sha512::new();
    h.update(t);
    h.update(t);
    for p in parts {
        h.update(p)
    }
    h.finalize().into()
}
fn reduce(wide: &[u8]) -> Scalar {
    let mut s = Scalar::ZERO;
    for b in wide {
        for n in (0..8).rev() {
            s = s + s;
            let plus = s + Scalar::ONE;
            s = Scalar::conditional_select(&s, &plus, Choice::from((b >> n) & 1));
        }
    }
    s
}
fn p521_point(s: Scalar) -> (Vec<u8>, Scalar) {
    let p = (ProjectivePoint::GENERATOR * s)
        .to_affine()
        .to_encoded_point(true);
    (
        p.as_bytes()[1..].to_vec(),
        Scalar::conditional_select(&s, &-s, Choice::from(p.as_bytes()[0] & 1)),
    )
}
fn p521_sign(secret: Scalar, msg: &[u8], aux: &[u8; 32]) -> Result<Vec<u8>> {
    let (pk, d) = p521_point(secret);
    let t = tag512("P521Schnorr/aux", &[&d.to_repr(), aux]);
    let hi = tag512("P521Schnorr/nonce", &[&[0], &t, &pk, msg]);
    let lo = tag512("P521Schnorr/nonce", &[&[1], &t, &pk, msg]);
    let k = reduce(&[hi, lo].concat());
    if bool::from(k.is_zero()) {
        return Err("Invalid nonce".into());
    }
    let (r, k) = p521_point(k);
    let e = reduce(&tag512("P521Schnorr/challenge", &[&r, &pk, msg]));
    Ok([&r[..], &(k + e * d).to_repr()].concat())
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Keyset {
    shr: String,
    curve: String,
    secp: String,
    pub_shr: String,
    pub_curve: String,
    pub_secp: String,
}
impl Keyset {
    pub fn from_seed(seed: &[u8; 48], role: u8) -> Result<Self> {
        let derive = |kind: u8| {
            Sha512::digest([b"Passport SHRINCSnet v1".as_slice(), &[role, kind], seed].concat())
        };
        let (sk, pk) = shrincs_keygen(
            derive(0)[..48].try_into().unwrap(),
            FxmssStructure::new(TreeShape::Unbalanced, 16).unwrap(),
        )
        .map_err(|_| "SHRINCS keygen failed")?;
        let d = reduce(&derive(1));
        if bool::from(d.is_zero()) {
            return Err("Invalid P-521 key".into());
        }
        let secp = k256::schnorr::SigningKey::from_bytes(&derive(2)[..32])
            .map_err(|_| "Invalid secp256k1 key")?;
        Ok(Self {
            shr: hex::encode(sk),
            curve: hex::encode(d.to_repr()),
            secp: hex::encode(secp.to_bytes()),
            pub_shr: hex::encode(pk),
            pub_curve: hex::encode(p521_point(d).0),
            pub_secp: hex::encode(secp.verifying_key().to_bytes()),
        })
    }
    fn parts(&self) -> Result<[Vec<u8>; 3]> {
        Ok([
            decode(&self.pub_shr, 48)?,
            decode(&self.pub_curve, 66)?,
            decode(&self.pub_secp, 32)?,
        ])
    }
    pub fn tree(&self) -> Result<Tree> {
        let [s, p, k] = self.parts()?;
        let keys = [
            [&[1][..], &s].concat(),
            [&[3][..], &s, &p].concat(),
            [&[7][..], &s, &p, &k].concat(),
            p.clone(),
            [p, k].concat(),
        ];
        let mut scripts = Vec::new();
        let mut hashes = Vec::new();
        for (i, key) in keys.iter().enumerate() {
            let mut script = Vec::new();
            if key.len() > 75 {
                script.push(0x4c);
            }
            script.push(key.len() as u8);
            script.extend(key);
            script.push(0xac);
            hashes.push(tag(
                "TapLeaf",
                &[&[version(i)][..], &compact_blob(&script)].concat(),
            ));
            scripts.push(script);
        }
        let mut paths = vec![Vec::new(); 5];
        let root = branch(&hashes, &mut paths);
        Ok(Tree {
            scripts,
            hashes,
            paths,
            root,
        })
    }
}
fn decode(s: &str, n: usize) -> Result<Vec<u8>> {
    let v = hex::decode(s).map_err(|_| "Invalid hex")?;
    if v.len() != n {
        return Err("Invalid length".into());
    }
    Ok(v)
}
fn version(i: usize) -> u8 {
    if i < 3 {
        0xc2
    } else {
        0xc4
    }
}
fn branch(h: &[Hash], paths: &mut [Vec<Hash>]) -> Hash {
    if h.len() == 1 {
        return h[0];
    }
    let n = h.len() / 2;
    let (lp, rp) = paths.split_at_mut(n);
    let a = branch(&h[..n], lp);
    let b = branch(&h[n..], rp);
    for p in lp {
        p.push(b)
    }
    for p in rp {
        p.push(a)
    }
    let mut children = [a, b];
    children.sort();
    tag("TapBranch", &children.concat())
}
fn compact_blob(s: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    if s.len() < 253 {
        b.push(s.len() as u8)
    } else {
        b.push(253);
        b.extend(
            u16::try_from(s.len())
                .expect("bounded script or signature")
                .to_le_bytes(),
        )
    }
    b.extend(s);
    b
}
pub struct Tree {
    scripts: Vec<Vec<u8>>,
    hashes: Vec<Hash>,
    paths: Vec<Vec<Hash>>,
    root: Hash,
}
impl Tree {
    fn spk(&self) -> Vec<u8> {
        [&[0x52, 32][..], &self.root].concat()
    }
    pub fn addr(&self) -> String {
        let mut words = vec![u5::try_from_u8(2).unwrap()];
        words.extend(self.root.to_base32());
        bech32::encode("tb", words, Variant::Bech32m).unwrap()
    }
}
#[derive(Clone)]
pub struct Coin {
    pub txid: String,
    pub vout: u32,
    pub sats: u64,
    pub role: usize,
}
impl Coin {
    pub fn parse(s: &str) -> Result<Self> {
        let v: Vec<_> = s.split('|').collect();
        if v.len() != 5 || v[0] != "UTXO" {
            return Err("Invalid funding packet".into());
        }
        decode(v[1], 32)?;
        let sats = v[3].parse().map_err(|_| "Invalid value")?;
        let role = v[4].parse().map_err(|_| "Invalid account")?;
        if role > 1 || !(FEE + 1000..=100_000_000).contains(&sats) {
            return Err("Unsupported deposit amount or account".into());
        }
        Ok(Self {
            txid: v[1].into(),
            vout: v[2].parse().map_err(|_| "Invalid output index")?,
            sats,
            role,
        })
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Signed {
    pub txid: String,
    pub raw: String,
    pub amount: u64,
    pub path: usize,
    pub ms: u64,
}
pub fn spend(
    keys: &[Keyset; 2],
    coin: &Coin,
    path: usize,
    counter: Option<u64>,
    aux: [u8; 32],
) -> Result<Signed> {
    let clock = std::time::Instant::now();
    if path >= 5 || coin.role > 1 || coin.sats < FEE + 1000 {
        return Err("Invalid spend".into());
    }
    let key = &keys[coin.role];
    let source = key.tree()?;
    let dest = keys[1 - coin.role].tree()?;
    let mut outpoint = decode(&coin.txid, 32)?;
    outpoint.reverse();
    outpoint.extend(coin.vout.to_le_bytes());
    let amount = coin.sats - FEE;
    let output = [&amount.to_le_bytes()[..], &compact_blob(&dest.spk())].concat();
    let mut body = vec![1];
    body.extend(&outpoint);
    body.push(0);
    body.extend(SEQ.to_le_bytes());
    body.push(1);
    body.extend(&output);
    let mut pre = vec![0, 1];
    pre.extend(2i32.to_le_bytes());
    pre.extend(0u32.to_le_bytes());
    for h in [
        sha256(&outpoint),
        sha256(&coin.sats.to_le_bytes()),
        sha256(&compact_blob(&source.spk())),
        sha256(&SEQ.to_le_bytes()),
        sha256(&output),
    ] {
        pre.extend(h)
    }
    pre.push(2);
    pre.extend(0u32.to_le_bytes());
    pre.extend(source.hashes[path]);
    pre.push([1, 3, 7, 0, 6][path]);
    pre.extend(u32::MAX.to_le_bytes());
    let hash = tag("TapSighash", &pre);
    let mut sig = Vec::new();
    if matches!(path, 2 | 4) {
        let sec = k256::schnorr::SigningKey::from_bytes(&decode(&key.secp, 32)?)
            .map_err(|_| "Bad secp key")?;
        sig.extend(
            sec.sign_raw(&hash, &aux)
                .map_err(|_| "secp signing failed")?
                .to_bytes(),
        );
    }
    if path != 0 {
        let mut field = p521::FieldBytes::default();
        field.copy_from_slice(&decode(&key.curve, 66)?);
        let d = Option::<Scalar>::from(Scalar::from_repr(field)).ok_or("Bad P-521 key")?;
        sig.extend(p521_sign(d, &[&hash[..], &sig].concat(), &aux)?);
    }
    if path < 3 {
        let sk: [u8; 82] = decode(&key.shr, 82)?.try_into().unwrap();
        let msg = [&hash[..], &sig].concat();
        let (s, _) =
            shrincs_sign(&msg, b"", &sk, counter, None).map_err(|_| "SHRINCS signing failed")?;
        if !shrincs_verify(&msg, &s, b"", &shrincs_pubkey_from_seckey(&sk)) {
            return Err("SHRINCS self-check failed".into());
        }
        sig.extend(s);
    }
    sig.push(1);
    let mut control = vec![version(path) | 1];
    for h in &source.paths[path] {
        control.extend(h)
    }
    let mut witness = vec![3];
    for item in [&sig, &source.scripts[path], &control] {
        witness.extend(compact_blob(item))
    }
    let base = [&2i32.to_le_bytes()[..], &body, &[0; 4]].concat();
    let raw = [&2i32.to_le_bytes()[..], &[0, 1], &body, &witness, &[0; 4]].concat();
    let mut id = sha256(&sha256(&base));
    id.reverse();
    Ok(Signed {
        txid: hex::encode(id),
        raw: hex::encode(raw),
        amount,
        path,
        ms: clock.elapsed().as_millis() as u64,
    })
}
