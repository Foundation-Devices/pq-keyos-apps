# Espresso for Passport Prime

Espresso is a recording-ready research wallet for Espresso’s SegWit level-64 and level-80 PQSB constructions. Passport generates the one-time keys, reviews the recipient, signs the payment and controls the change. A Mac companion funds and confirms transactions on a private Bitcoin Core **regtest** chain. It creates the blocks locally. There is no mainnet sync.

The original copper-and-ivory demitasse icon is available as [scalable artwork](resources/icon.svg) and a [1024 px PNG](artwork/Espresso-1024.png).

See the [shared Mac companion setup](../studio/README.md) before recording.

## Record a take

1. Connect and unlock Passport Prime with Developer Mode enabled. Double-click **studio/Run Demo Studio.command** on the Mac. Select **Espresso** in the browser, then open **Espresso** on Passport. Keep the companion open during the take.
2. Tap **Test level 64** for the quick take, then **Receive**. Pause on the receive address. Tap **Request demo deposit**. The Mac receives the funding request through the SDK USB bridge, funds the address, mines a block and returns the receipt.
3. Pause on **+250,000 sats** and its block height. Tap **View balance → Send**. The recipient and **75,000 sats** are prefilled and editable. Tap **Review payment**.
4. Show the recipient, **2,220-sat fee** and **172,780 sats** going to a fresh change lock. Slide to sign. The animated bar shows trials and elapsed seconds as the device searches.
5. Pause on **Payment signed** for the measured time and transaction size. Tap **Submit payment**. The signed transaction is transferred over USB and the browser shows the result. Core checks standard mempool policy, broadcasts locally and mines a new block.
6. End on **Payment confirmed → View balance → Locks**. The remaining **172,780 sats** sit at a different address, and the first lock is retired.

**Suggested narration.** “This is a real Bitcoin transaction on a private test chain. Passport receives 250,000 sats at a one-time address. I’m sending 75,000. The search and signature both happen here on Passport. Bitcoin Core accepted the signed transaction under its existing rules. My change is already in a fresh lock.”

For another take, go to **Demo settings → Restart recording → Restart demo**. This removes only Espresso’s disposable account on Passport. Leave the companion and its local chain running. An ordinary app restart keeps the wallet, including any pending signed transaction.

## What the camera is showing

The receive screen shows the regtest address. **Request demo deposit** asks the companion to fund it. **Submit payment** sends the already signed transaction through the SDK demo bridge. The browser camera films the device and plays no role in the transfer. The companion never receives the seeds. Keep it running during the recording.

The receipt is a report from the trusted local companion. Passport matches it to the pending request or signed txid. Bitcoin Core verifies consensus and mempool acceptance. The app persists each payment reservation and fresh change key before signing, drops the spent signing seed when it saves the finished witness, and retries the same payment after interruption. This demo supports app relaunch on the same Passport. Restoring a stale device backup or migrating keys to another device requires additional wallet design. Use the disposable regtest account for this walkthrough.

## Build and run

Install Foundation SDK 1.1.0. The PQSB Rust signer is included in [crates/pqsb](../crates/pqsb). In the SDK development shell:

```sh
foundation sim
foundation pack --release
```

The named installer is **target/keyos/Espresso.app** (`foundation pack --release --out target/keyos/Espresso.app`). Install through **Settings → Apps → Install App** or the SDK sideload command. The app ID is distinct from Bitcoin 2, SHRINCS and PQSB Signer.

The [studio setup](../studio/README.md) covers Python, the USB companion and the private Bitcoin Core node.

Choose **Test level 80** to use the published level-80 SegWit benchmark parameters. The device does the entire search at either level. Level 80 can take days on Passport. **Pause signing** saves the trial count and active signing time. The app also saves progress every five minutes. Resume by sliding on the reserved payment. **Demo settings → Open level 64/80** switches accounts and keeps each level’s balance, change, and reserved payment. The paused payment screen also lets you switch accounts. The level is the classical forgery-work target during the spend window. [Reference construction](https://github.com/EspressoSystems/PQSB/tree/944bc932151ea61bfd4774b6855a36a2b96b62bb)

## Rehearsal evidence

In a full simulator rehearsal, Core 30.2 funded the account in block 102 and confirmed the payment in block 103. The payment was 1,104 vB. A separate node query returned the 172,780-sat change as unspent at output 1 of transaction `82374c06923b7040e208c0ee012a4ea4033f45f2a27f898b32c5c78e9c06bf28`. Addresses, trial count, time, transaction IDs and heights vary with each take.

## Verification

`tests/restart.rs` exercises funding receipt validation, immutable payment reservation, deterministic crash recovery, duplicate confirmation rejection and a second spend from the recovered change key. Run `cargo test --locked --test restart` in the SDK development shell with the same generated theme and UI paths used by the simulator build.

### Shared browser rehearsal on physical hardware

The USB-only Bitcoin PQ build funded a 250,000-sat lock in regtest block 110. Passport signed the 75,000-sat payment in 5.27 seconds over 41,452 trials. The 1,103-vB payment confirmed in block 111 with 172,780 sats of change, and all seven Espresso scanner checks passed. The shared browser independently verified the Bitcoin 2 app’s 548-byte stateful and 5,777-byte recovery signatures and the original SHRINCS Signer’s 5,777-byte recovery signature. An edited proof failed verification. Browser QA used a test video stream to confirm the camera stays live across both views.

### Independent replay of the physical Passport spend

The recorded device transaction in regtest block 105 uses Espresso’s 79-commitment, nine-gate, four-pin SegWit profile at level 64. On December 6 the unmodified Espresso scanner passed all seven checks on both the original reference revision (944bc93) and the then-current main revision (d021ad9). Each rebuilt the 1,985-byte witness script exactly, found 120 permitted arrangements, and passed Bitcoin Core consensus verification. A one-satoshi edit invalidated the witness. The saved fixture contains the public spend and funding transaction. With Espresso’s verifier built, replay it from this directory:

```sh
python3 tools/check_recorded_spend.py /path/to/PQSB
```

The December 5 multi-position-pin writeup describes a separate 2,526-byte layout. The demonstrated hardware timing applies to this app’s level-64 profile. Espresso’s public builder recommends level 80 or above for real value. [Tested upstream revision](https://github.com/EspressoSystems/PQSB/tree/d021ad902931f606430276268941856df11f1415) · [Authors’ weekend writeup](https://delvingbitcoin.org/t/practical-quantum-safe-bitcoin/3228)
