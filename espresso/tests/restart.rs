#[allow(dead_code)]
#[path = "../src/wallet.rs"]
mod wallet;
use wallet::{Lock, Wallet, DEPOSIT, EXAMPLE, FEE};
fn restart(w: &Wallet) -> Wallet {
    serde_json::from_slice(&serde_json::to_vec(w).unwrap()).unwrap()
}

#[test]
fn reserved_payment_and_change_survive_restart() {
    let mut w = Wallet::default();
    w.active = Some(Lock::new().unwrap());
    w.funding_requested = true;
    let address = w.lock().unwrap().address.clone();
    let funding = format!("F|{}|{}|2|55", address, "11".repeat(32));
    assert!(w
        .receipt(&funding.replace(&address, pqsb_demo::RECIPIENT))
        .is_err());
    w.receipt(&funding).unwrap();
    assert!(w.receipt(&funding).is_err());
    w.reserve(pqsb_demo::RECIPIENT, EXAMPLE).unwrap();
    let mut resumed = restart(&w);
    assert!(resumed.reserve(pqsb_demo::RECIPIENT, EXAMPLE + 1).is_err());
    let first = w.solve(|_| {}).unwrap();
    assert_eq!(first.raw, resumed.solve(|_| {}).unwrap().raw);
    let txid = first.txid.clone();
    resumed.signed = Some(first);
    resumed.active.as_mut().unwrap().seed = None;
    let mut submitted = restart(&resumed);
    assert!(submitted.solve(|_| {}).is_err());
    assert!(submitted
        .receipt(&format!("C|{}|56", "22".repeat(32)))
        .is_err());
    submitted.receipt(&format!("C|{txid}|56")).unwrap();
    assert!(submitted.receipt(&format!("C|{txid}|56")).is_err());
    let mut restored = restart(&submitted);
    assert_eq!(restored.balance(), DEPOSIT - EXAMPLE - FEE);
    assert_ne!(restored.lock().unwrap().address, address);
    assert_eq!(restored.coin.as_ref().unwrap().index, 1);
    restored.reserve(pqsb_demo::RECIPIENT, EXAMPLE).unwrap();
    assert!(restored.solve(|_| {}).is_ok());
}
