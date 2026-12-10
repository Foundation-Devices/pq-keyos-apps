#[path = "../../../src/protocol.rs"]
mod protocol;
#[path = "../../../../SHRINCS/src/shrincs.rs"]
mod shrincs;
use protocol::{spend, Coin, Keyset};
fn main() {
    let keys = [0, 1].map(|role| Keyset::from_seed(&[42; 48], role).unwrap());
    let addresses = keys.each_ref().map(|k| k.tree().unwrap().addr());
    let txid = "29".repeat(32);
    let coin = Coin::parse(&format!("UTXO|{txid}|1|100000|0")).unwrap();
    for (path, slot) in [
        (0, Some(0)),
        (1, Some(1)),
        (2, Some(2)),
        (3, None),
        (4, None),
        (0, None),
        (1, None),
        (2, None),
    ] {
        let signed = spend(&keys, &coin, path, slot, [6; 32]).unwrap();
        println!(
            "{}",
            serde_json::json!({"signed":signed,"addresses":addresses,
            "coin":{"txid":txid,"vout":1,"role":0,"value":100000}})
        );
    }
}
