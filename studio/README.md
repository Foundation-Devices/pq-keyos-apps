# Passport Demo Studio

Double-click **Run Demo Studio.command** to open **Passport Demo Studio** at <http://127.0.0.1:8765/>. The webcam fills the left half and the verification results sit on the right, leaving space below for a presenter overlay. **Find cameras → select your iPhone → Start camera** uses the original SHRINCS camera controls and Continuity Camera. One video stream stays active across the **Espresso** and **SHRINCS** tabs. Camera video stays in the browser.

For **Espresso**, the Mac receives public demo messages over the Foundation SDK’s USB Developer Mode interface. The page shows the selected SegWit level (64 or 80), active signing time in seconds, and trial count, then the Bitcoin Core block, amounts, fee and change. Expand **Transaction evidence** for the txid and the individual Espresso reference checks. The scanner requires the built upstream checkout at `studio/target/reference/PQSB`; if it is unavailable the page reports that separately from node confirmation.

For **SHRINCS**, open the SHRINCS app and sign on Passport. After backup acknowledgment, the device sends each public proof to the local Python SHRINCS reference verifier. **Resend proof to Mac** replays the public proof for a pending payment without generating a new signature. Both tabs show Passport signing seconds, Mac verification seconds, fee, change, transaction size and verification status. SHRINCS also shows the signature size and whether the stateful or recovery path signed. The computer derives the payment amounts from the digest-bound demo transaction. Device timings are reported by Passport. Older untimed exports are labeled accordingly. You can open or drop a saved proof file, try clearly labeled recorded examples, or open the original four-screen walkthrough. A SHRINCS signature result verifies the key, digest and context; the SHRINCS demo ledger runs on Passport.

The browser is a read-only view of the live exchange. It has no spend or signing controls. This recording build uses USB debug events for outgoing public messages and the SDK’s input channel for receipts. Bluetooth QuantumLink is a separate product integration.


## Run on macOS

Install Python 3.11, the Foundation SDK and Bitcoin Core. Put `bitcoind` on PATH or set `BITCOIND` to its absolute path. Connect an unlocked Passport with Developer Mode enabled. Run `./Run Demo Studio.command` from this directory. This creates a local Python environment, starts or reconnects to a dedicated regtest node, and opens the browser on port 8765. Regtest blocks are created locally. Leave the terminal running while recording.

To enable the seven independent Espresso checks, install Rust and prepare the upstream verifier once **from this directory**:

```sh
mkdir -p target/reference
git clone https://github.com/EspressoSystems/PQSB.git target/reference/PQSB
git -C target/reference/PQSB checkout --detach d021ad902931f606430276268941856df11f1415
cargo build --release --locked --manifest-path target/reference/PQSB/pqai-btc-everything/implementation-app/verifier/Cargo.toml
```

From the repository root, replay the public Passport transaction independently:

```sh
python3.11 espresso/tools/check_recorded_spend.py studio/target/reference/PQSB
```
