# SHRINCSnet for Passport Prime

Receive public SHRINCSnet signet coins and sweep them between a receive address and a reserve address. Passport creates both key sets and constructs and signs the transfer. The USB companion reads the public UTXO, independently checks the signatures and Merkle proof with the SHRINCSnet Bitcoin Core fork's Python reference code, and submits the signed bytes to the signet explorer. A self-transfer costs 2,000 signet sats.

## The 14.72-second triple-signature spend

On a physical Passport Prime, our KeyOS app signed a 96,000-sat SHRINCSnet transfer using stateless SHRINCS, P-521, and secp256k1. Passport measured 14.722 seconds, including its local SHRINCS self-check. The three signatures totaled 5,973 bytes. The [Mac companion](../studio/shrincsnet_live.py) verified all three, broadcast the transaction, and retrieved the exact signed bytes from the public explorer.

[View the transaction](https://mempool.shrincsnet.com/tx/27b253591682a15b349aba850b92a6b7d2badf6728ee174068b966dafa0f7a84?showDetails=true) · [Passport screen](evidence/passport-triple-submission.png) · [Device timing and witness details](evidence/passport-triple-payment.json)

## Run the demo

1. Follow the [SDK setup in the repository README](../README.md#build-for-passport-prime). In the Foundation SDK shell, run `foundation sideload --release` in this directory with your dev Passport connected and unlocked. To build the installer separately, use `foundation pack --release --out target/keyos/SHRINCSnet.app`.
2. Close any other Passport USB companion. Open [Run SHRINCSnet.command](../studio/Run%20SHRINCSnet.command). It fetches a pinned copy of the upstream reference library on first launch. Open <http://127.0.0.1:8766/> and optionally select a camera. The companion uses the public explorer and faucet. No node sync is needed.
3. On Passport, choose **Create test account**, then **Request 100,000 test sats**. For subsequent sweeps, choose **Find spendable coins**.
4. Review the destination, amount, fee, and spending path on Passport. The default is stateful SHRINCS. **Change spending path** cycles through the five profiles. To reproduce the triple-signature run, select **secp256k1 + P-521 + SHRINCS**, then tap **Toggle stateful / recovery** until the review screen says **Stateless recovery**.
5. Choose **Approve and sign**, then **Broadcast on SHRINCSnet**. The browser links to the public transaction once the explorer returns the exact signed bytes. Confirmation appears when a miner includes it in a block.

The app uses dedicated random test keys in its KeyOS app storage. The two addresses commit to all five supported checks. The ECC-only leaves become invalid once the signet tripwire takes effect. The companion checks the public tripwire before broadcast. The demo implements a single-input sweep between its own addresses. External recipients, arbitrary PSBTs, and importing a backup are outside this prototype.

The app shares a conservative pool of 17 stateful reservations across its two keys. It saves the updated counter with the SDK durable-file API before signing. An interrupted signature can consume a slot. After those reservations, the app uses stateless signatures. Copying or rolling back account state can invalidate the counter guarantee.

## Verify against the upstream reference

The companion launcher pins the SHRINCSnet Bitcoin Core fork to `d8b78453361927175ce9c3c4465bd9294659f26a`. Using Python 3.11+ and the functional-test library from that checkout:

```sh
cargo run --release --manifest-path tools/vectors/Cargo.toml | PYTHONPATH="$SHRINCSNET_CORE/test/functional" python3.11 tools/check_vectors.py
```

This generates deterministic host fixtures through the same Rust transaction builder and signer as the device. The independent verifier checks the input, destination, fee, Merkle path, signature hash type, and every component signature. It covers all five spending paths, including both stateful and stateless signatures for each of the three SHRINCS paths. The public dashboard labels mempool acceptance separately from block confirmation.

[Network and faucet](https://shrincsnet.com/) · [Upstream consensus rules](https://github.com/shrincsnet/bitcoin-dev/blob/d8b78453361927175ce9c3c4465bd9294659f26a/doc/p2mr-pqc.md)

## Stateful SHRINCS run

On December 9, 2026, Passport Prime signed a 98,000-sat reserve sweep using its first stateful SHRINCS slot. The device measured 0.067 seconds for transaction construction, signing, and its local self-check. The signature was 548 bytes, plus one sighash byte. The transaction was 263 vB and paid 2,000 signet sats. The companion checked the signature, retrieved the exact signed transaction from the public explorer, and acknowledged it on Passport. SHRINCSnet confirmed the spend in block 693.

[Public payment](https://mempool.shrincsnet.com/tx/10498543bb0c1a02623b6dca613d35ac7cbcc98c6c01c56bd7f00c4b0f0ff9ba) · [Device screen](evidence/passport-submission.png) · [Run details](evidence/passport-payment.json)
