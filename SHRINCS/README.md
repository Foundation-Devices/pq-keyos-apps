# SHRINCS for Passport Prime

SHRINCS is a standalone KeyOS research app for trying SHRINCS as a Bitcoin user. The wallet generates and restores keys, signs a payment on each path, verifies the signatures, and tracks unspent outputs on a local demo network. The launcher displays **SHRINCS**. The original sphinx emblem is available as [scalable artwork](resources/icon.svg) and a [1024 px PNG](artwork/SHRINCS-1024.png).

## Try the recording sequence

1. Create a disposable account. The app keeps its generated demo words on a separate local word card for the recording.
2. Tap **Receive → Receive demo deposit** to credit 250,000 demo sats. Under **Addresses**, the first key has 32 lower-fee signatures available.
3. Send the prefilled 75,000-sat payment. Review its recipient, fee, and change, then slide to sign. After the encrypted signing record is acknowledged, tap **Submit payment**.
4. Look at **Addresses**. Receive 1 has 31 lower-fee signatures left. Change 1 controls 174,424 sats and has all 32.
5. Open **Device services → Practice recovery**. Confirm loss of this app’s private account and its latest backup. Choose **Use recovery words** and tap **Restore account**. The app autofills the word card into the numbered fields. Accounts created before autofill require manual entry. The replacement derives its own keys and finds the same balance using public history. Its old keys now show **Unknown**.
6. Set up the replacement demo backup. Send another 75,000 sats. The recovery path creates a 5,777-byte signature. The signing indicator stays active until the worker finishes. Submit the payment after the backup receipt. The new change address holds 96,234 sats and has 32 lower-fee signatures available.
7. To try cleanup, choose **Device services → Practice address cleanup**. This explicitly loads two demo deposits and retires 30 slots on a dedicated key. Review the suggested self-transfer and its fee. Each of its two inputs needs a separate signature and backup acknowledgment. You can leave the suggestion alone.
8. **Device services → Restart demo** clears this app’s ledger, backup, and account after confirmation. **Practice recovery** preserves public history for rediscovery and the separate demo word card for autofill. **Restart demo** also clears the word card. The card contains no signing counters.

## What runs where

- **On Passport** — BIP39 entropy and seed derivation, app-specific HKDF key derivation, the SHRINCS signer and verifier, spend planning, change generation, slot reservation, and encrypted checkpoint creation. Each receive and change key uses an unbalanced tree of depth 31 with 32 compact signing slots.
- **Demo node** — an on-device ledger holds public derivation hints, unspent outputs and payment history. New accounts use a fresh seed. Restored accounts recompute the public keys for the recorded paths before accepting a match. Recovery creates a random new derivation branch for future keys.
- **Demo backup** — an app-private local service stores the XChaCha20-Poly1305 checkpoint. The wallet reads it back, authenticates it, and compares the branch, revision, key records and payment before recording a receipt. A failed acknowledgment leaves the payment pending. A crash after reserving a slot retires it. The walkthrough simulates losing the device and backup by clearing the private app state while retaining the node’s public data.
- **Pricing and fees** — USD values use a dated mempool.space BTC/USD quote bundled at build time. See **Device services** for the source and timestamp. The demo fee rate is fixed at 2 sat/vB. Each fee covers the whole experimental transaction, including its inputs, witness and outputs. The first example pays 576 sats and the recovery example pays 3,190 sats.
- **Network** — b2demo addresses, public derivation hints, digest, and witness conventions belong to this local research network. Bitcoin mainnet does not validate these payments. The app uses a simulated node connection and backup destination on one Passport. A fresh installation on a second physical device would also need a transport for the public ledger.

## Build

Use the Foundation SDK 1.1.0 development shell. From this directory:

```sh
python3 tools/refresh_exchange_quote.py
foundation pack --release
```

Refreshing the quote needs internet access. The last timestamped quote stays in the source if a fetch fails. Build the named installer with `foundation pack --release --out target/keyos/SHRINCS.app`. Install via **Settings → Apps → Install App**. Use `foundation sim` to run the hosted app.

After the SDK has generated the theme and UI files, run the cryptographic reference and wallet regression tests in the same shell:

```sh
FOUNDATION_THEMES_RUST_DIR="$PWD/target/foundation/themes/rust" \
FOUNDATION_THEMES_SLINT_DIR="$PWD/target/foundation/themes/slint" \
FOUNDATION_UI_LIBRARY_PATH="$PWD/target/foundation/ui/ui" \
cargo test --locked --lib
```

The Rust signature implementation and reference vectors come from Foundation’s [SHRINCS Signer](https://github.com/Foundation-Devices/pq-keyos-apps/tree/774ab61544d582343b4768ee857733893d089135). The wallet-specific derivation, recovery and fee rules are demo choices. The app uses the separately installed Foundation SDK and Foundation artwork.

## Shared Mac recording view

For the webcam and live USB signature verification alongside Espresso, start the [shared companion](../studio/README.md) before signing and select **SHRINCS**. The computer verifies the public proof using the proposal authors’ Python implementation.
