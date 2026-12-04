# SHRINCS Signer

A Passport Prime research app and a local proof verifier for the [draft SHRINCS specification](https://github.com/SHRINCS/shrincs-bip/blob/ab78e53e09736576adc53a76a0e6aa0efbc8b6b7/SHRINCS.md). Sign a sample payment digest, see how large the signature is, and check it independently with the proposal authors’ Python implementation.

**Experimental demo.** Use disposable keys. The app uses sample payment data and does not produce a Bitcoin transaction for broadcast. The implementation has not been audited for custody or for protection against storage rollback.

## Try the verifier

From the repository root, with Python 3.11 or newer:

```sh
python3 tools/local_verifier.py
```

Open <http://127.0.0.1:8765>. Step through the five-screen introduction or select **Skip intro**. Choose a JSON proof from [the two simulator examples](tools/demo-proofs) or from Passport. Both examples use the same public key. The verifier checks the signature against the key, digest and context in the file. Compare the public key independently if you need to identify the signer.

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

1. On first launch, select a signing profile and tap **Create key**. With an existing key, open **Key & Backup → New demo key**. Review the options, then explicitly confirm replacement. The [draft’s FXMSS section](https://github.com/SHRINCS/shrincs-bip/blob/ab78e53e09736576adc53a76a0e6aa0efbc8b6b7/SHRINCS.md#fxmss) assigns tree selection to the signer at key generation. Passport exposes three profiles:

   | Stateful slots | Tree | Stateful signature sizes |
   | --- | --- | --- |
   | 16 | Unbalanced, depth 15 | 548–773 bytes; shortest setup |
   | 32 | Unbalanced, depth 31 | 548–1,031 bytes; smallest early signatures |
   | 32 | Balanced, depth 5 | 612 bytes every time |

   Select **Review transaction**, check the amount, fee and full recipient address, then slide to sign. The intro follows the 16-slot example. All three profiles use the same 5,777-byte stateless fallback. The chosen tree is fixed for the lifetime of the key.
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
