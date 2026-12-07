// SPDX-License-Identifier: MIT
//! Offline research network. Outputs and signatures here are for the b2demo network only.
use crate::shrincs::{
    expected_signature_size, sha256, shrincs_keygen, shrincs_sign, shrincs_verify, FxmssStructure,
    TreeShape,
};
use bech32::{FromBase32, ToBase32, Variant};
use bip39::Mnemonic;
use chacha20poly1305::{aead::Aead, KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

pub type Result<T> = std::result::Result<T, String>;
pub const BUDGET: u8 = 32;
const CTX: &[u8] = b"bitcoin-2.0-demo";
fn tree() -> FxmssStructure {
    FxmssStructure::new(TreeShape::Unbalanced, 31).unwrap()
}
fn rand_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut x = [0; N];
    getrandom::getrandom(&mut x).map_err(|_| "Random generator unavailable")?;
    Ok(x)
}
pub fn new_words() -> Result<String> {
    Ok(Mnemonic::from_entropy(&rand_bytes::<16>()?)
        .map_err(|e| e.to_string())?
        .to_string())
}
fn expand<const N: usize>(master: &[u8], ctx: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    Hkdf::<Sha256>::new(Some(b"Foundation Bitcoin 2.0 research wallet v1"), master)
        .expand(ctx, &mut out)
        .unwrap();
    out
}
pub fn format_sats(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',')
        }
        out.push(c)
    }
    out
}
pub fn demo_address(pubkey: &[u8]) -> String {
    bech32::encode("b2demo", sha256(pubkey).to_base32(), Variant::Bech32m).unwrap()
}
pub fn program(s: &str) -> Result<Vec<u8>> {
    let (hrp, data, variant) =
        bech32::decode(s).map_err(|_| "Check the demo address and checksum.")?;
    let raw = Vec::<u8>::from_base32(&data).map_err(|_| "Invalid address encoding")?;
    if hrp != "b2demo" || variant != Variant::Bech32m || raw.len() != 32 {
        return Err("Use a Shrinks demo address.".into());
    }
    Ok(raw)
}
pub fn merchant() -> String {
    demo_address(b"Foundation demo merchant")
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub struct PublicKey {
    pub path: String,
    pub name: String,
    #[serde(deserialize_with = "read_public_key")]
    pub pk: String,
}
fn read_public_key<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<String, D::Error> {
    let key = String::deserialize(d)?;
    if key.len() != 96 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(serde::de::Error::custom("invalid SHRINCS public key"));
    }
    Ok(key)
}
impl PublicKey {
    pub fn address(&self) -> String {
        demo_address(&hex::decode(&self.pk).expect("validated public key"))
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Key {
    pub public: PublicKey,
    pub used: Option<u8>,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
pub struct Coin {
    pub id: String,
    pub index: u32,
    pub sats: u64,
    pub addr: String,
}
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Node {
    pub descriptors: Vec<PublicKey>,
    pub coins: Vec<Coin>,
    pub accepted: Vec<String>,
    pub deposits: Vec<String>,
    #[serde(default)]
    pub activity: Vec<PaymentRecord>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct PaymentRecord {
    pub label: String,
    pub amount: u64,
    pub fee: u64,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Wallet {
    master: String,
    pub keys: Vec<Key>,
    pub pending: Option<Pending>,
    pub branch: String,
    pub revision: u64,
    pub backup_ready: bool,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Plan {
    pub coins: Vec<Coin>,
    pub to: String,
    pub amount: u64,
    pub fee: u64,
    pub change: u64,
    pub next: PublicKey,
    pub sweep: bool,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Proof {
    pubkey_hex: String,
    message_hex: String,
    signature_hex: String,
    pub slot: Option<u8>,
    pub micros: u64,
}
impl Proof {
    /// Release only the public verifier artifact after the wallet records its backup receipt.
    pub fn publish_demo_proof(&self, plan: &Plan, input: usize) -> Result<()> {
        let proof = serde_json::json!({
            "spec": "SHRINCS/shrincs-bip",
            "pubkey_hex": self.pubkey_hex, "message_hex": self.message_hex,
            "signature_hex": self.signature_hex,
            "ctx": std::str::from_utf8(CTX).unwrap(),
            "path": if self.slot.is_some() { "stateful" } else { "stateless" },
            "sig_bytes": self.signature_bytes(),
            "sign_us": self.micros,
            "payment": {
                "base_hex": hex::encode(plan.base(plan.change > 0)?),
                "coins": plan.coins, "input": input
            }
        });
        let json = proof.to_string();
        let id = hex::encode(sha256(json.as_bytes()));
        // Hex keeps each SDK log record ASCII and unambiguous.
        let encoded = hex::encode(json);
        for _ in 0..2 {
            let chunks = encoded.as_bytes().chunks(240);
            let total = chunks.len();
            for (i, chunk) in chunks.enumerate() {
                log::info!(
                    "SHRUSB|{}|{}|{}|{};",
                    id,
                    i,
                    total,
                    std::str::from_utf8(chunk).unwrap()
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        Ok(())
    }
    pub fn signature_bytes(&self) -> usize {
        self.signature_hex.len() / 2
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Pending {
    pub plan: Plan,
    pub proofs: Vec<Proof>,
    pub acknowledged: usize,
    pub reserved: bool,
    reserved_slot: Option<u8>,
}
fn material(master: &[u8], path: &str) -> Result<([u8; 82], [u8; 48])> {
    shrincs_keygen(&expand(master, path.as_bytes()), tree())
        .map_err(|_| "Could not derive signing key".into())
}
fn public(master: &[u8], path: String, name: String) -> Result<PublicKey> {
    let (_, pk) = material(master, &path)?;
    Ok(PublicKey {
        path,
        name,
        pk: hex::encode(pk),
    })
}
impl Wallet {
    pub fn from_words(words: &str, node: &Node, recover: bool) -> Result<Self> {
        let m = Mnemonic::parse_normalized(&words.split_whitespace().collect::<Vec<_>>().join(" "))
            .map_err(|_| "Check the recovery words and their order.")?;
        let seed = m.to_seed_normalized("");
        let first = public(&seed, "receive/0".into(), "Receive 1".into())?;
        if recover
            && !node
                .descriptors
                .iter()
                .any(|d| d.path == first.path && d.pk == first.pk)
        {
            return Err("These words do not match this demo account.".into());
        }
        if !recover && !node.descriptors.is_empty() {
            return Err("Restore the existing demo account with its words.".into());
        }
        let mut keys = vec![Key {
            public: first,
            used: if recover { None } else { Some(0) },
        }];
        if recover {
            for desc in &node.descriptors {
                if keys.iter().any(|k| k.public.path == desc.path) {
                    continue;
                }
                let check = public(&seed, desc.path.clone(), desc.name.clone())?;
                if check.pk == desc.pk {
                    keys.push(Key {
                        public: check,
                        used: None,
                    })
                }
            }
        }
        Ok(Self {
            master: hex::encode(seed),
            keys,
            pending: None,
            branch: hex::encode(rand_bytes::<16>()?),
            revision: 0,
            backup_ready: !recover,
        })
    }
    fn next_public(&self, kind: &str) -> Result<PublicKey> {
        let n = self
            .keys
            .iter()
            .filter(|k| k.public.path.starts_with(kind))
            .count()
            + 1;
        public(
            &hex::decode(&self.master).map_err(|_| "Invalid account data")?,
            format!("{kind}/{}/{n}", self.branch),
            format!(
                "{} {n}",
                if kind == "change" {
                    "Change"
                } else {
                    "Receive"
                }
            ),
        )
    }
    pub fn add_receive(&mut self) -> Result<PublicKey> {
        let p = self.next_public("receive")?;
        self.keys.push(Key {
            public: p.clone(),
            used: Some(0),
        });
        Ok(p)
    }
    pub fn key(&self, addr: &str) -> Result<&Key> {
        self.keys
            .iter()
            .find(|k| k.public.address() == addr)
            .ok_or_else(|| "Address does not belong to this account".into())
    }
    pub fn balance(&self, node: &Node) -> u64 {
        node.coins
            .iter()
            .filter(|c| self.key(&c.addr).is_ok())
            .map(|c| c.sats)
            .sum()
    }
    pub fn cleanup(&self, node: &Node) -> Option<String> {
        self.keys.iter().find_map(|k| {
            let a = k.public.address();
            let c: Vec<_> = node.coins.iter().filter(|c| c.addr == a).collect();
            let left = BUDGET.checked_sub(k.used?)?;
            (left > 0
                && left <= 2
                && c.len() >= 2
                && c.len() <= usize::from(left)
                && c.iter().map(|v| v.sats).sum::<u64>() > 20_000)
                .then_some(a)
        })
    }
    pub fn plan(&self, node: &Node, to: &str, amount: u64, sweep: bool) -> Result<Plan> {
        if self.pending.is_some() {
            return Err("Finish the pending payment first.".into());
        }
        if !self.backup_ready {
            return Err("Set up the replacement demo backup first.".into());
        }
        if !sweep {
            program(to)?;
            if amount == 0 {
                return Err("Enter a positive amount.".into());
            }
        }
        let next = self.next_public("change")?;
        let mut p = Plan {
            coins: vec![],
            to: if sweep {
                next.address()
            } else {
                to.to_lowercase()
            },
            amount,
            fee: 0,
            change: 0,
            next,
            sweep,
        };
        let ca = if sweep {
            Some(
                self.cleanup(node)
                    .ok_or("No economical cleanup suggested.")?,
            )
        } else {
            None
        };
        let mut chosen: Vec<_> = node
            .coins
            .iter()
            .filter(|c| self.key(&c.addr).is_ok() && ca.as_ref().is_none_or(|a| *a == c.addr))
            .collect();
        chosen.sort_by_key(|c| {
            (
                self.key(&c.addr).unwrap().used.is_none(),
                std::cmp::Reverse(c.sats),
            )
        });
        let mut total = 0u64;
        for c in chosen {
            total = total.checked_add(c.sats).ok_or("Amount too large")?;
            p.coins.push(c.clone());
            if !sweep {
                let fee = self.fee(&p, true)?;
                if let Some(change) = total.checked_sub(amount).and_then(|n| n.checked_sub(fee)) {
                    p.fee = fee;
                    p.change = change;
                    if change > 0 {
                        return Ok(p);
                    }
                }
                let one = self.fee(&p, false)?;
                if total.checked_sub(amount) == Some(one) {
                    p.fee = one;
                    return Ok(p);
                }
            }
        }
        if sweep {
            p.fee = self.fee(&p, false)?;
            p.amount = total
                .checked_sub(p.fee)
                .filter(|x| *x > 0)
                .ok_or("Fee exceeds balance")?;
            return Ok(p);
        }
        Err("Insufficient funds for this amount and network fee.".into())
    }
    fn fee(&self, p: &Plan, change: bool) -> Result<u64> {
        let mut witness = 2usize;
        for (i, c) in p.coins.iter().enumerate() {
            let prev = p.coins[..i].iter().filter(|v| v.addr == c.addr).count();
            let ctr = self
                .key(&c.addr)?
                .used
                .map(|x| u64::from(x) + prev as u64)
                .filter(|x| *x < 32);
            witness += 1 + 3 + expected_signature_size(tree(), ctr) + 1 + 48;
        }
        let base = p.base(change)?.len();
        Ok(2 * ((base * 4 + witness).div_ceil(4) as u64))
    }
    pub fn begin(&mut self, p: Plan) -> Result<()> {
        if self.pending.is_some() {
            return Err("Payment already pending".into());
        }
        self.pending = Some(Pending {
            plan: p,
            proofs: vec![],
            acknowledged: 0,
            reserved: false,
            reserved_slot: None,
        });
        Ok(())
    }
    // Persist this mutation BEFORE calling sign_reserved. If interrupted, burn the slot and discard the incomplete proposal.
    pub fn reserve(&mut self) -> Result<Option<u8>> {
        let pending = self.pending.as_ref().ok_or("No payment")?;
        let i = pending.proofs.len();
        if pending.reserved || pending.acknowledged != i {
            return Err("Backup or signing already in progress".into());
        }
        let c = pending.plan.coins.get(i).ok_or("No unsigned input")?;
        let k = self
            .keys
            .iter_mut()
            .find(|k| k.public.address() == c.addr)
            .ok_or("Unknown signer")?;
        let slot = k.used.filter(|v| *v < BUDGET);
        if let Some(v) = slot {
            k.used = Some(v + 1)
        }
        self.revision += 1;
        let pending = self.pending.as_mut().unwrap();
        pending.reserved = true;
        pending.reserved_slot = slot;
        Ok(slot)
    }
    pub fn sign_reserved(&mut self) -> Result<()> {
        let p = self.pending.as_ref().ok_or("No payment")?;
        if !p.reserved {
            return Err("Slot was not reserved".into());
        }
        let i = p.proofs.len();
        let slot = p.reserved_slot;
        let k = self.key(&p.plan.coins.get(i).ok_or("No input reserved")?.addr)?;
        let (sk, pk) = material(
            &hex::decode(&self.master).map_err(|_| "Invalid account")?,
            &k.public.path,
        )?;
        let msg = p.plan.digest(i)?;
        let t = std::time::Instant::now();
        let (sig, _) = shrincs_sign(&msg, CTX, &sk, slot.map(u64::from), None)
            .map_err(|_| "Signing failed")?;
        let micros = t.elapsed().as_micros() as u64;
        if !shrincs_verify(&msg, &sig, CTX, &pk) {
            return Err("Signature verification failed".into());
        }
        let p = self.pending.as_mut().unwrap();
        p.proofs.push(Proof {
            pubkey_hex: hex::encode(pk),
            message_hex: hex::encode(msg),
            signature_hex: hex::encode(sig),
            slot,
            micros,
        });
        p.reserved = false;
        p.reserved_slot = None;
        Ok(())
    }
    pub fn backup(&self) -> Result<Vec<u8>> {
        let p = self.pending.as_ref().ok_or("No payment")?;
        if p.reserved || p.proofs.len() != p.acknowledged + 1 {
            return Err("No signature awaiting backup".into());
        }
        let master = hex::decode(&self.master).map_err(|_| "Invalid account")?;
        let cipher = XChaCha20Poly1305::new((&expand::<32>(&master, b"backup encryption")).into());
        let nonce = rand_bytes::<24>()?;
        let plain = self.snapshot()?;
        let mut out = nonce.to_vec();
        out.extend(
            cipher
                .encrypt(XNonce::from_slice(&nonce), plain.as_slice())
                .map_err(|_| "Encryption failed")?,
        );
        Ok(out)
    }
    fn snapshot(&self) -> Result<Vec<u8>> {
        let p = self.pending.as_ref().ok_or("No payment")?;
        serde_json::to_vec(&(
            self.branch.as_str(),
            self.revision,
            &self.keys,
            &p.plan.next,
            p.plan.id()?,
            p.proofs.len(),
        ))
        .map_err(|e| e.to_string())
    }
    pub fn ack(&mut self, stored: &[u8]) -> Result<()> {
        if stored.len() < 40 {
            return Err("Incomplete backup".into());
        }
        let master = hex::decode(&self.master).map_err(|_| "Invalid account")?;
        let c = XChaCha20Poly1305::new((&expand::<32>(&master, b"backup encryption")).into());
        let plain = c
            .decrypt(XNonce::from_slice(&stored[..24]), &stored[24..])
            .map_err(|_| "Backup authentication failed")?;
        if self
            .pending
            .as_ref()
            .is_none_or(|p| p.reserved || p.proofs.len() != p.acknowledged + 1)
        {
            return Err("No signature awaiting backup".into());
        }
        if self.snapshot()? != plain {
            return Err("Backup receipt belongs to a different revision".into());
        }
        let p = self.pending.as_mut().unwrap();
        p.acknowledged = p.proofs.len();
        Ok(())
    }
    pub fn apply_receipt(&mut self, node: &Node) -> Result<()> {
        let p = self.pending.as_ref().ok_or("No signed payment")?;
        if !node.accepted.contains(&p.plan.id()?) {
            return Err("Missing node receipt".into());
        }
        if p.plan.change > 0 || p.plan.sweep {
            self.keys.push(Key {
                public: p.plan.next.clone(),
                used: Some(0),
            })
        }
        self.pending = None;
        Ok(())
    }
}
fn serial<T: Serialize>(x: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(x).map_err(|e| e.to_string())
}
fn varint(n: usize, out: &mut Vec<u8>) -> Result<()> {
    if n < 253 {
        out.push(n as u8)
    } else {
        out.push(253);
        out.extend(
            u16::try_from(n)
                .map_err(|_| "Too many items")?
                .to_le_bytes(),
        )
    }
    Ok(())
}
impl Plan {
    fn base(&self, has_change: bool) -> Result<Vec<u8>> {
        let mut b = 2u32.to_le_bytes().to_vec();
        varint(self.coins.len(), &mut b)?;
        for c in &self.coins {
            let id = hex::decode(&c.id).map_err(|_| "Invalid outpoint")?;
            if id.len() != 32 {
                return Err("Invalid outpoint".into());
            }
            b.extend(id);
            b.extend(c.index.to_le_bytes());
            b.push(0);
            b.extend(0xfffffffdu32.to_le_bytes());
        }
        b.push(if has_change { 2 } else { 1 });
        let mut output = |val: u64, addr: &str| -> Result<()> {
            b.extend(val.to_le_bytes());
            b.extend([34, 0x52, 32]);
            b.extend(program(addr)?);
            Ok(())
        };
        output(self.amount, &self.to)?;
        if has_change {
            output(self.change, &self.next.address())?
        }
        b.extend(0u32.to_le_bytes());
        Ok(b)
    }
    pub fn id(&self) -> Result<String> {
        Ok(hex::encode(sha256(&sha256(&self.base(self.change > 0)?))))
    }
    fn digest(&self, i: usize) -> Result<[u8; 32]> {
        Ok(sha256(&serial(&(CTX, self.id()?, &self.coins, i))?))
    }
}
impl Node {
    pub fn register(&mut self, p: &PublicKey) {
        if !self.descriptors.contains(p) {
            self.descriptors.push(p.clone())
        }
    }
    pub fn deposit(&mut self, p: &PublicKey, amount: u64, tag: &str) -> Result<()> {
        let id = hex::encode(sha256(&serial(&(p.address(), tag))?));
        if !self.deposits.contains(&id) {
            self.coins.push(Coin {
                id: id.clone(),
                index: 0,
                sats: amount,
                addr: p.address(),
            });
            self.deposits.push(id);
            self.activity.push(PaymentRecord {
                label: "Received".into(),
                amount,
                fee: 0,
            });
        }
        self.register(p);
        Ok(())
    }
    pub fn submit(&mut self, p: &Pending) -> Result<()> {
        let id = p.plan.id()?;
        if self.accepted.contains(&id) {
            return Ok(());
        }
        if p.reserved
            || p.plan.coins.is_empty()
            || p.proofs.len() != p.plan.coins.len()
            || p.acknowledged != p.proofs.len()
        {
            return Err("All signatures need backup receipts".into());
        }
        let mut total = 0u64;
        for (i, (coin, proof)) in p.plan.coins.iter().zip(&p.proofs).enumerate() {
            if !self.coins.contains(coin) || p.plan.coins[..i].contains(coin) {
                return Err("Input spent or missing".into());
            }
            let pk: [u8; 48] = hex::decode(&proof.pubkey_hex)
                .map_err(|_| "Invalid public key")?
                .try_into()
                .map_err(|_| "Wrong public key size")?;
            let msg = p.plan.digest(i)?;
            let sig =
                hex::decode(&proof.signature_hex).map_err(|_| "Invalid signature encoding")?;
            if demo_address(&pk) != coin.addr
                || msg.as_slice()
                    != hex::decode(&proof.message_hex).map_err(|_| "Invalid digest")?
                || !shrincs_verify(&msg, &sig, CTX, &pk)
            {
                return Err("Node rejected signature".into());
            }
            total = total.checked_add(coin.sats).ok_or("Input overflow")?;
        }
        if p.plan.amount == 0
            || p.plan
                .amount
                .checked_add(p.plan.change)
                .and_then(|v| v.checked_add(p.plan.fee))
                != Some(total)
        {
            return Err("Amounts do not balance".into());
        }
        self.coins.retain(|c| !p.plan.coins.contains(c));
        self.coins.push(Coin {
            id: id.clone(),
            index: 0,
            sats: p.plan.amount,
            addr: p.plan.to.clone(),
        });
        if p.plan.change > 0 {
            self.coins.push(Coin {
                id: id.clone(),
                index: 1,
                sats: p.plan.change,
                addr: p.plan.next.address(),
            })
        }
        if p.plan.change > 0 || p.plan.sweep {
            self.register(&p.plan.next)
        }
        self.activity.push(PaymentRecord {
            label: if p.plan.sweep {
                "Moved to a fresh address"
            } else {
                "Sent"
            }
            .into(),
            amount: p.plan.amount,
            fee: p.plan.fee,
        });
        self.accepted.push(id);
        Ok(())
    }
}

#[cfg(test)]
mod wallet_tests {
    use super::*;
    const WORDS:&str="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    fn funded() -> (Wallet, Node) {
        let mut node = Node::default();
        let w = Wallet::from_words(WORDS, &node, false).unwrap();
        node.deposit(&w.keys[0].public, 250_000, "test-deposit")
            .unwrap();
        (w, node)
    }
    fn check_backup(w: &mut Wallet, node: &mut Node) -> Vec<u8> {
        let pending = w.pending.as_ref().unwrap();
        assert!(node.submit(pending).is_err());
        assert!(w.reserve().is_err());
        let blob = w.backup().unwrap();
        let mut bad = blob.clone();
        bad[24] ^= 1;
        assert!(w.ack(&bad).is_err());
        w.ack(&blob).unwrap();
        assert!(w.ack(&blob).is_err());
        blob
    }
    #[test]
    fn clean_restore_real_payments() {
        let (mut w, mut node) = funded();
        let pay = w.plan(&node, &merchant(), 75_000, false).unwrap();
        let ordinary_fee = pay.fee;
        w.begin(pay).unwrap();
        assert_eq!(w.reserve().unwrap(), Some(0));
        w.sign_reserved().unwrap();
        assert_eq!(
            w.pending.as_ref().unwrap().proofs[0].signature_hex.len() / 2,
            548
        );
        check_backup(&mut w, &mut node);
        let mut altered = w.pending.clone().unwrap();
        altered.plan.amount += 1;
        assert!(node.submit(&altered).is_err());
        node.submit(w.pending.as_ref().unwrap()).unwrap();
        node.submit(w.pending.as_ref().unwrap()).unwrap();
        w.apply_receipt(&node).unwrap();
        let balance = w.balance(&node);
        assert_eq!(balance, 175_000 - ordinary_fee);
        assert_eq!(w.keys[0].used, Some(1));
        assert_eq!(w.keys[1].used, Some(0));
        let funded_change = w.keys[1].public.clone();
        drop(w);
        let node_json = serde_json::to_string(&node).unwrap();
        assert!(!node_json.contains("master"));
        assert!(!node_json.contains("used"));
        let mut node: Node = serde_json::from_str(&node_json).unwrap();
        let mut restored = Wallet::from_words(WORDS, &node, true).unwrap();
        assert_eq!(restored.balance(&node), balance);
        assert_eq!(restored.keys[1].public, funded_change);
        assert!(restored.keys.iter().all(|k| k.used.is_none()));
        assert!(restored.plan(&node, &merchant(), 75_000, false).is_err());
        restored.backup_ready = true;
        let pay = restored.plan(&node, &merchant(), 75_000, false).unwrap();
        let fallback_fee = pay.fee;
        assert!(fallback_fee > ordinary_fee);
        assert_eq!(pay.coins[0].addr, funded_change.address());
        restored.begin(pay).unwrap();
        assert_eq!(restored.reserve().unwrap(), None);
        restored.sign_reserved().unwrap();
        assert_eq!(
            restored.pending.as_ref().unwrap().proofs[0]
                .signature_hex
                .len()
                / 2,
            5777
        );
        check_backup(&mut restored, &mut node);
        node.submit(restored.pending.as_ref().unwrap()).unwrap();
        restored.apply_receipt(&node).unwrap();
        assert_eq!(restored.keys[2].used, Some(0));
        assert_eq!(restored.balance(&node), balance - 75_000 - fallback_fee);
        println!("ordinary fee {ordinary_fee} sats, recovery fee {fallback_fee} sats, final balance {} sats",restored.balance(&node));
    }
    #[test]
    fn two_input_cleanup_and_interrupted_reservation() {
        let (mut w, mut node) = funded();
        let pay = w.plan(&node, &merchant(), 75_000, false).unwrap();
        w.begin(pay).unwrap();
        assert_eq!(w.reserve().unwrap(), Some(0));
        let mut w: Wallet = serde_json::from_slice(&serde_json::to_vec(&w).unwrap()).unwrap();
        assert!(w.reserve().is_err());
        w.pending = None;
        assert_eq!(w.keys[0].used, Some(1));
        w.keys[0].used = Some(30);
        node.deposit(&w.keys[0].public, 50_000, "second").unwrap();
        let cleanup = w.plan(&node, "", 0, true).unwrap();
        let net = cleanup.amount;
        w.begin(cleanup).unwrap();
        assert_eq!(w.reserve().unwrap(), Some(30));
        w.sign_reserved().unwrap();
        let old = check_backup(&mut w, &mut node);
        assert!(node.submit(w.pending.as_ref().unwrap()).is_err());
        assert_eq!(w.reserve().unwrap(), Some(31));
        w.sign_reserved().unwrap();
        assert!(w.ack(&old).is_err());
        check_backup(&mut w, &mut node);
        node.submit(w.pending.as_ref().unwrap()).unwrap();
        w.apply_receipt(&node).unwrap();
        assert_eq!(w.keys[0].used, Some(32));
        assert_eq!(w.keys[1].used, Some(0));
        assert_eq!(w.balance(&node), net);
        assert!(w.cleanup(&node).is_none());
    }
}
