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
    w.active = Some(Lock::new(w.profile).unwrap());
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
    let first = w.solve(|_| {}, || false).unwrap();
    assert_eq!(first.raw, resumed.solve(|_| {}, || false).unwrap().raw);
    let txid = first.txid.clone();
    resumed.signed = Some(first);
    resumed.active.as_mut().unwrap().seed = None;
    let mut submitted = restart(&resumed);
    assert!(submitted.solve(|_| {}, || false).is_err());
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
    assert!(restored.solve(|_| {}, || false).is_ok());
}

#[test]
fn level_80_reservation_can_pause_beyond_four_billion_and_survive_a_restart() {
    use pqsb_demo::Profile;
    let mut w = Wallet {
        profile: Profile::Level80,
        ..Default::default()
    };
    w.active = Some(Lock::new(w.profile).unwrap());
    w.funding_requested = true;
    w.receipt(&format!(
        "F|{}|{}|0|55",
        w.lock().unwrap().address,
        "12".repeat(32)
    ))
    .unwrap();
    w.reserve(pqsb_demo::RECIPIENT, EXAMPLE).unwrap();
    let offset = (1u64 << 32) + 128;
    w.draft.as_mut().unwrap().completed = offset;
    let resumed = restart(&w);
    let mut last = 0;
    assert_eq!(
        resumed.solve(|n| last = n, || true).err().as_deref(),
        Some("Signing paused.")
    );
    assert_eq!(last, offset);
    assert_eq!(resumed.profile, Profile::Level80);
}

#[test]
fn legacy_wallet_defaults_to_level_64() {
    let mut json = serde_json::to_value(Wallet::default()).unwrap();
    json.as_object_mut().unwrap().remove("profile");
    let wallet: Wallet = serde_json::from_value(json).unwrap();
    assert_eq!(wallet.profile, pqsb_demo::Profile::Level64);
}

#[test]
fn level_80_spend_matches_the_reference_gpu_vector() {
    // The upstream Metal solver found this candidate in the third sequence window.
    // Start just before it so this regression runs quickly on a CPU.
    let vault = pqsb_demo::Vault::from_seed(pqsb_demo::Profile::Level80, [42; 32]).unwrap();
    let mut recipient = vec![0, 20];
    recipient.extend([0x11; 20]);
    let mut change = vec![0, 32];
    change.extend([0x22; 32]);
    let pay = pqsb_demo::Payment::with_change(DEPOSIT, EXAMPLE, &recipient, FEE, &change).unwrap();
    let proof = vault
        .sign_payment_from([0x11; 32], 0, &pay, 1_467_378_560, |_| {}, || false)
        .unwrap();
    assert_eq!(proof.trials, 1_467_378_585);
    assert_eq!(
        proof.txid,
        "8d96bdbfa89c22b314de36237a32c0c6a9fb98d4afcd4d5d4521c2b956a34730"
    );
}
