# SHRINCS Signer

A Passport Prime research app and a local proof verifier for the [draft SHRINCS specification](https://github.com/SHRINCS/shrincs-bip/blob/ab78e53e09736576adc53a76a0e6aa0efbc8b6b7/SHRINCS.md). Sign a sample payment digest, see how large the signature is, and check it independently with the proposal authors’ Python implementation.

**Experimental demo.** Use disposable keys. The app uses sample payment data and does not produce a Bitcoin transaction for broadcast. The implementation has not been audited for custody or for protection against storage rollback.

## Try the verifier

From the repository root, with Python 3.11 or newer:

```sh
python3 tools/local_verifier.py
```

Open <http://127.0.0.1:8765>. Step through the four-screen SHRINCS introduction or select **Skip intro**. Choose a JSON proof from [the two simulator examples](tools/demo-proofs) or from Passport. Both examples use the same public key. The verifier checks the signature against the key, digest and context in the file. Compare the public key independently if you need to identify the signer.

The web demo estimates each signature’s share of a Bitcoin fee using mempool.space’s [one-hour confirmation estimate](https://mempool.space/api/v1/fees/precise) and converts sats to dollars using its [BTC/USD price](https://mempool.space/api/v1/prices). It checks both once a minute and displays their times. The market requests contain no proof or camera data. If the fee estimate is unavailable, the page labels the 10 sat/vB example rate. If a recent price is unavailable, the current column shows sats alone. The Passport app uses 10 sat/vB for its example fee. It shows one 0.25 BTC payment and calculates both its dollar amount and signature fee from a dated mempool.space BTC/USD quote bundled with the app. To refresh that quote before recording, run `python3 tools/refresh_exchange_quote.py` and rebuild the simulator or device app.

The **2024 spike** column uses 1,840 sat/vB, the average of the median fee rates in blocks mined during the first hour after the April 20, 2024 halving. It converts sats at **$63,995.14 per BTC**, the Coinbase BTC/USD closing price for the 00:09 UTC minute when block 840,000 was mined. These two historical inputs stay fixed, including offline. [Coinbase price data](https://api.exchange.coinbase.com/products/BTC-USD/candles?start=2024-04-20T00:09:00Z&end=2024-04-20T00:10:00Z&granularity=60) · [Galaxy Research, 2024 Bitcoin Mining Mid-Year Report](https://assets.ctfassets.net/h62aj7eo1csj/6aeeTUuknj37LXZmFZzTRb/a69b7635cac3880ef594bdc07151eec0/GLXY_2024_Whitepaper_BTC-Mining-Mid-Year_v03.pdf#page=9)

For recording, choose your iPhone by name, then select **Start camera**. If the device list is empty, select **Find cameras** and allow access so the browser can show camera names. A single recognized iPhone is preselected. The preview requests the selected device explicitly. On a compatible Mac, an iPhone can appear through [Continuity Camera](https://support.apple.com/en-us/102546). The live preview occupies the left half of the desktop layout. The lower-right corner stays clear for a presenter overlay. The page requests video only and processes proof files on the loopback server. No package installation is required.

For a terminal result:

```sh
python3 tools/verify_proof.py --file tools/demo-proofs/stateful.json
python3 tools/verify_proof.py --file tools/demo-proofs/stateless.json
```

## Run the Passport app

Install the [Foundation SDK](https://github.com/Foundation-Devices/KeyOS#readme). This project was built with SDK 1.1.0. From this repository, enter the development shell and launch the simulator:

```sh
foundation develop
foundation doctor
foundation sim
```

With a configured SDK publisher identity, `foundation pack --release` produces `target/keyos/shrincs-signer.app`.

1. On first launch, tap **Create key** for 32 stateful signatures with low initial fees. **Signing settings**, accessible during setup and from **Key & Backup**, saves a preference for future keys. Back discards unsaved changes. With an existing key, open **Key & Backup → New demo key**. Review the default, then confirm replacement. The [draft’s FXMSS section](https://github.com/SHRINCS/shrincs-bip/blob/ab78e53e09736576adc53a76a0e6aa0efbc8b6b7/SHRINCS.md#fxmss) assigns tree selection to the signer at key generation. Passport exposes three profiles:

   | Choice on Passport | Stateful signatures | Estimated fee for signature bytes at 10 sat/vB |
   | --- | --- | --- |
   | 16-signature key | 16, unbalanced depth 15 | ≈1,370 sats first to ≈1,933 last (548–773 bytes) |
   | Lower fees at first (default) | 32, unbalanced depth 31 | ≈1,370 sats first to ≈2,578 last (548–1,031 bytes) |
   | Steady signature cost | 32, balanced depth 5 | ≈1,530 sats each (612 bytes) |

   At the same fee rate, the 5,777-byte fallback signature contributes about 14,443 sats. These examples count witness signature bytes at one weight unit per byte, divided by four to obtain virtual bytes. A complete transaction also includes other inputs, outputs, data and rounding. [Bitcoin weight and virtual size](https://bips.dev/141/#transaction-size-calculations)

   Select **Review transaction**, check the amount, fee and full recipient address, then slide to sign. The intro follows the 32-slot default. All three profiles use the same 5,777-byte stateless fallback. The chosen tree is fixed for the lifetime of the key.
2. Select **Flip one bit** to see verification fail. Select **Restore proof** to recover the original result.
3. Tap **Save to Files**, select a storage location, open the desired folder, then confirm it in the system Files picker. Grant file access if prompted. The signed screen displays the saved JSON path. Open that file in the verifier on your computer. Cancelling the picker returns to the signed proof.
4. Under **Key & Backup**, confirm **Simulate Seed Restore**. The demo keeps the public key and switches to 5,777-byte stateless signatures. This demonstrates loss of signing state. A real seed or Magic Backups restore is outside this demo.

The [presentation notes](DEMO_SCRIPT.md) accompany the intro and live walkthrough.

## Run the checks

The cryptographic tests run independently of the SDK with a Rust compiler. They cover SHA-256 vectors, both tree shapes, stateful budget exhaustion, stateless fallback, context separation, altered signatures and reference vectors.

```sh
rustc --edition=2021 --test -O src/shrincs.rs -o /tmp/shrincs-tests
/tmp/shrincs-tests
python3 -m unittest discover -s tools -p 'test_*.py'
```

Foundation’s app and verifier interface are MIT-licensed. The bundled reference implementation is attributed separately. [License](LICENSE) · [Third-party notices](THIRD_PARTY.md)
