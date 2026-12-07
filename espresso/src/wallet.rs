//! Durable state for the single-input regtest walkthrough.
use bech32::{u5, FromBase32, ToBase32, Variant};
use pqsb_demo::{Payment, Profile, Vault};
use serde::{Deserialize, Serialize};

pub const DEPOSIT: u64 = 250_000;
pub const FEE: u64 = 2_220;
pub const EXAMPLE: u64 = 75_000;
pub type Result<T> = std::result::Result<T, String>;

pub fn format_sats(n: u64) -> String {
    if n < 1000 {
        n.to_string()
    } else {
        format!("{},{:03}", format_sats(n / 1000), n % 1000)
    }
}
pub fn script(addr: &str) -> Result<Vec<u8>> {
    let (hrp, data, variant) =
        bech32::decode(addr).map_err(|_| "Check the recipient address and its checksum.")?;
    if hrp != "bcrt" || variant != Variant::Bech32 || data.first().map(|x| x.to_u8()) != Some(0) {
        return Err("Choose a SegWit v0 regtest address (bcrt1q).".into());
    }
    let program = Vec::<u8>::from_base32(&data[1..]).map_err(|_| "Invalid witness program.")?;
    if !matches!(program.len(), 20 | 32) {
        return Err("Unsupported address length.".into());
    }
    let mut s = vec![0, program.len() as u8];
    s.extend(program);
    Ok(s)
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Lock {
    pub seed: Option<[u8; 32]>,
    pub address: String,
}
impl Lock {
    pub fn new(profile: Profile) -> Result<Self> {
        let mut seed = [0; 32];
        getrandom::getrandom(&mut seed).map_err(|_| "Device randomness unavailable.")?;
        let lock = Vault::from_seed(profile, seed)?;
        let spk = hex::decode(lock.lock_scriptpubkey()).map_err(|_| "Invalid lock.")?;
        let mut data = vec![u5::try_from_u8(0).unwrap()];
        data.extend((&spk[2..]).to_base32());
        let address = bech32::encode("bcrt", data, Variant::Bech32)
            .map_err(|_| "Could not encode address.")?;
        Ok(Self {
            seed: Some(seed),
            address,
        })
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Coin {
    pub txid: String,
    pub index: u32,
    pub value: u64,
    pub height: u32,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Draft {
    pub recipient: String,
    pub amount: u64,
    pub change: Lock,
    #[serde(default)]
    pub completed: u64,
    #[serde(default)]
    pub elapsed_ms: u64,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Signed {
    pub txid: String,
    pub raw: String,
    pub ms: u64,
    pub trials: u64,
    pub vbytes: usize,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Record {
    pub txid: String,
    pub amount: u64,
    pub change: u64,
    pub height: u32,
    pub address: String,
    pub trials: u64,
    pub ms: u64,
}
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Wallet {
    #[serde(default)]
    pub profile: Profile,
    pub active: Option<Lock>,
    pub coin: Option<Coin>,
    pub draft: Option<Draft>,
    pub signed: Option<Signed>,
    pub history: Vec<Record>,
    pub funding_requested: bool,
}
impl Wallet {
    pub fn balance(&self) -> u64 {
        self.coin.as_ref().map_or(0, |c| c.value)
    }
    pub fn lock(&self) -> Result<&Lock> {
        self.active
            .as_ref()
            .ok_or_else(|| "Create an account first.".into())
    }
    pub fn reserve(&mut self, recipient: &str, amount: u64) -> Result<()> {
        if self.draft.is_some() || self.signed.is_some() {
            return Err("This lock already has a reserved payment.".into());
        }
        let recipient = recipient.trim();
        let dest = script(recipient)?;
        if script(&self.lock()?.address)? == dest {
            return Err("Choose a different recipient. Each lock is used once.".into());
        }
        let change = Lock::new(self.profile)?;
        Payment::with_change(
            self.balance(),
            amount,
            &dest,
            FEE,
            &script(&change.address)?,
        )?;
        self.draft = Some(Draft {
            recipient: recipient.into(),
            amount,
            change,
            completed: 0,
            elapsed_ms: 0,
        });
        Ok(())
    }
    pub fn solve(&self, progress: impl FnMut(u64), cancelled: impl Fn() -> bool) -> Result<Signed> {
        let c = self.coin.as_ref().ok_or("Missing deposit.")?;
        let d = self.draft.as_ref().ok_or("Review a payment first.")?;
        let seed = self.lock()?.seed.ok_or("This lock has been retired.")?;
        let vault = Vault::from_seed(self.profile, seed)?;
        if vault.lock_scriptpubkey() != hex::encode(script(&self.lock()?.address)?) {
            return Err("Stored lock failed its address check.".into());
        }
        let pay = Payment::with_change(
            c.value,
            d.amount,
            &script(&d.recipient)?,
            FEE,
            &script(&d.change.address)?,
        )?;
        let mut txid = [0; 32];
        hex::decode_to_slice(&c.txid, &mut txid).map_err(|_| "Invalid previous transaction.")?;
        let p = vault.sign_payment_from(txid, c.index, &pay, d.completed, progress, cancelled)?;
        Ok(Signed {
            txid: p.txid,
            raw: p.transaction,
            ms: d.elapsed_ms + p.solve_ms,
            trials: p.trials,
            vbytes: p.vbytes,
        })
    }
    pub fn receipt(&mut self, msg: &str) -> Result<()> {
        let parts: Vec<_> = msg.split('|').collect();
        match parts.as_slice() {
            ["F", address, txid, index, height]
                if self.funding_requested
                    && self.coin.is_none()
                    && *address == self.lock()?.address =>
            {
                let mut id = [0; 32];
                hex::decode_to_slice(txid, &mut id).map_err(|_| "Invalid funding ID.")?;
                let height = height.parse().map_err(|_| "Invalid block height.")?;
                if height == 0 {
                    return Err("Deposit is unconfirmed.".into());
                }
                self.coin = Some(Coin {
                    txid: txid.to_string(),
                    index: index.parse().map_err(|_| "Invalid output.")?,
                    height,
                    value: DEPOSIT,
                });
                self.funding_requested = false;
            }
            ["C", id, height] if self.signed.as_ref().map(|s| s.txid.as_str()) == Some(*id) => {
                let height: u32 = height.parse().map_err(|_| "Invalid block height.")?;
                let coin = self.coin.as_ref().ok_or("Missing deposit.")?;
                if height <= coin.height {
                    return Err("Invalid confirmation height.".into());
                }
                let d = self.draft.as_ref().ok_or("Missing payment.")?;
                let s = self.signed.as_ref().unwrap();
                let change = coin.value - d.amount - FEE;
                self.history.push(Record {
                    txid: id.to_string(),
                    amount: d.amount,
                    change,
                    height,
                    address: d.change.address.clone(),
                    trials: s.trials,
                    ms: s.ms,
                });
                self.active = Some(d.change.clone());
                self.coin = Some(Coin {
                    txid: id.to_string(),
                    index: 1,
                    value: change,
                    height,
                });
                self.signed = None;
                self.draft = None;
            }
            _ => return Err("Receipt does not match the pending operation.".into()),
        }
        Ok(())
    }
}
