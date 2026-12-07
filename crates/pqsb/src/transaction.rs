// BIP143 SIGHASH_ALL for a single SegWit v0 input.
use sha2::{Digest, Sha256};

pub const INPUT_SATS: u64 = 100_000;
pub const PAYMENT_SATS: u64 = 98_000;
pub const RECIPIENT: &str = "bcrt1qzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3lgth6c";

fn compact(buf: &mut Vec<u8>, n: usize) {
    if n < 253 {
        buf.push(n as u8);
    } else {
        buf.push(253);
        buf.extend(
            u16::try_from(n)
                .expect("bounded witness size")
                .to_le_bytes(),
        );
    }
}

pub fn push_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    compact(buf, bytes.len());
    buf.extend(bytes);
}

pub fn double_hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(bytes)).into()
}

fn sample_output() -> Vec<u8> {
    let mut buf = PAYMENT_SATS.to_le_bytes().to_vec();
    buf.extend([22, 0, 20]);
    buf.extend([0x11; 20]);
    buf
}

// The sample previous txid commits to the fresh lock, so each run has a distinct outpoint.
pub fn demo_outpoint(script: &[u8]) -> Vec<u8> {
    let mut data = b"Passport PQSB unfunded example/v1".to_vec();
    data.extend(script);
    let mut out = double_hash(&data).to_vec();
    out.extend(0u32.to_le_bytes());
    out
}

pub fn script_pubkey(script: &[u8]) -> Vec<u8> {
    let mut result = vec![0, 32];
    result.extend(Sha256::digest(script));
    result
}

pub struct Payment {
    pub(crate) input_sats: u64,
    count: u8,
    outputs: Vec<u8>,
}

impl Payment {
    pub(crate) fn sample() -> Self {
        Self {
            input_sats: INPUT_SATS,
            count: 1,
            outputs: sample_output(),
        }
    }
    pub fn with_change(
        input_sats: u64,
        amount: u64,
        recipient: &[u8],
        fee: u64,
        change: &[u8],
    ) -> Result<Self, &'static str> {
        let remainder = input_sats
            .checked_sub(amount)
            .and_then(|n| n.checked_sub(fee))
            .ok_or("Insufficient balance")?;
        if amount < 546 || remainder < 546 || fee == 0 {
            return Err("Payment must leave spendable change");
        }
        let valid =
            |s: &[u8]| matches!(s.len(), 22 | 34) && s[0] == 0 && s[1] as usize + 2 == s.len();
        if !valid(recipient) || change.len() != 34 || !valid(change) {
            return Err("Expected SegWit payment and P2WSH change");
        }
        let mut outputs = Vec::new();
        for (value, script) in [(amount, recipient), (remainder, change)] {
            outputs.extend(value.to_le_bytes());
            push_bytes(&mut outputs, script);
        }
        Ok(Self {
            input_sats,
            count: 2,
            outputs,
        })
    }
}
pub fn digest_prefix(
    outpoint: &[u8],
    script_code: &[u8],
    payment: &Payment,
    sequence: u32,
) -> Sha256 {
    let mut preimage = 2i32.to_le_bytes().to_vec();
    preimage.extend(double_hash(outpoint));
    preimage.extend(double_hash(&sequence.to_le_bytes()));
    preimage.extend(outpoint);
    push_bytes(&mut preimage, script_code);
    preimage.extend(payment.input_sats.to_le_bytes());
    preimage.extend(sequence.to_le_bytes());
    preimage.extend(double_hash(&payment.outputs));
    let mut sha = Sha256::new();
    sha.update(preimage);
    sha
}

pub fn digest(prefix: &Sha256, locktime: u32) -> [u8; 32] {
    let mut sha = prefix.clone();
    sha.update(locktime.to_le_bytes());
    sha.update(1u32.to_le_bytes()); // SIGHASH_ALL
    Sha256::digest(sha.finalize()).into()
}

pub fn serialize(
    outpoint: &[u8],
    locktime: u32,
    sequence: u32,
    witness: &[Vec<u8>],
    payment: &Payment,
) -> Vec<u8> {
    let mut tx = 2i32.to_le_bytes().to_vec();
    if !witness.is_empty() {
        tx.extend([0, 1]);
    }
    tx.push(1);
    tx.extend(outpoint);
    tx.push(0);
    tx.extend(sequence.to_le_bytes());
    tx.push(payment.count);
    tx.extend(&payment.outputs);
    if !witness.is_empty() {
        compact(&mut tx, witness.len());
        for item in witness {
            push_bytes(&mut tx, item);
        }
    }
    tx.extend(locktime.to_le_bytes());
    tx
}
