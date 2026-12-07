// Host-only handshake used by tools/regtest.py. The key stays in this process.
use pqsb_demo::{Profile, Vault};
use std::io::{self, Write};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::fresh(Profile::Level64)?;
    println!("{}", vault.lock_scriptpubkey());
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let (txid, vout) = line.trim().split_once(':').ok_or("Expected txid:vout")?;
    let mut id = [0; 32];
    hex::decode_to_slice(txid, &mut id)?;
    let proof = vault.sign_regtest(id, vout.parse()?)?;
    println!("{}", serde_json::to_string(&proof)?);
    Ok(())
}
