# Ring Bench for Passport Prime

Ring Bench measures Bram Cohen’s experimental layered-ring construction alongside the existing SHRINCS stateless recovery signer. It uses fixed public test keys and deterministic 32-byte messages. It needs only the KeyOS GUI permissions and can run offline.

| Profile | Signature bytes | What gets timed |
| --- | ---: | --- |
| Balanced | 3,429 | Complete ring signature with a 1,019-node ring and a four-layer hypertree |
| Compact | 2,561 | Complete ring signature with a 16,381-node ring and a three-layer hypertree |
| SHRINCS recovery | 5,777 | The stateless path from the sibling SHRINCS app |

Select a profile, choose **1 message** or **3 messages**, and tap **Run benchmark**. The screen shows active elapsed seconds during a run. Results include signing and verification seconds, encoded signature bytes, and the maximum extra live Rust heap above the pre-signing baseline. The heap figure includes concurrent UI allocations and excludes stacks and OS memory. The ring portion of signing includes its retry search, ring construction and opening, and top Merkle path. The full signing time also includes randomizer generation and hypertree authentication. Key setup is outside the signing interval. Three-message results show median times. The three fixed inputs make repeated builds comparable, while providing only a small sample of variable retry times. The SDK log records each sample separately.

## Physical Passport Prime run

Measured December 7, 2026, with the release build. Each signature verified on the device; times are medians of the same three fixed messages. The ring times include cooperative yields to keep the Passport UI responsive. All trials and the signed app hash are in the [hardware results](benchmarks/passport-prime.json).

| Profile | Sign (s) | Ring portion (s) | Verify (s) | Largest extra live heap (KiB) |
| --- | ---: | ---: | ---: | ---: |
| Balanced ring | 16.881 | 3.829 | 0.0120 | 972.1 |
| Compact ring | 124.849 | 44.164 | 0.0129 | 563.0 |
| SHRINCS recovery | 15.109 | — | 0.0122 | 52.6 |

## Construction and independent check

The profiles follow section 6 of [Cohen’s paper at revision a7f50dd](https://github.com/bramcohen/layered-ring-hash-signatures/blob/a7f50dd6cb7350d2795037260483747396971be1/paper/ring-fts.pdf). Both ring profiles use 16-byte SHA-256 outputs, one shared chain per node, 44 layers, halving offsets, and fixed-sum blocks of five depths. Balanced uses the paper’s two-tracked-signature retry estimate (43,141 expected tries). Compact uses 707,843. All three profiles share the same SHA-256 compression implementation.

Upstream publishes a cost model and parameter searches. This benchmark defines its own byte encoding. SHA-256 addresses encode role, layer, tree, node, chain, and step. The message counter yields a uniform retry field, a bottom-key address and route bits. A domain-separated expansion samples the start node and lexicographic depth codes by rejection. A tagged message randomizer and big-endian counters are included in the signature. Top-tree padding uses zero public nodes. The Winternitz layers use the paper’s constant-sum requirements and four-byte per-layer counters. The app verifies each result against an independently reproducible public root. These measurements characterize this implementation and its chosen parameters.

From this directory, generate the three signatures for each ring profile and check them with an independent Python implementation:

```sh
mkdir -p target/host-vectors
rustc --edition=2021 -O tools/host_check.rs -o target/host-check
target/host-check target/host-vectors
python3 tools/check_vectors.py target/host-vectors
```

The Python verifier derives both public roots from the fixture key, parses each signature from bytes, reconstructs both the ring and the hypertree, and rejects altered messages and signature fields.

## Build

Keep this app beside the repository’s SHRINCS directory for the shared SHA-256 and recovery baseline. From this directory, link the Foundation SDK as for the other apps and build in its development shell.

```sh
mkdir -p .foundation-sdk
ln -s "${FOUNDATION_SDK_ROOT:-$HOME/.foundation/sdk/current}" .foundation-sdk/current
foundation pack --release --out target/keyos/RingBench.app
```

Install **RingBench.app** through **Settings → Apps → Install App**. Choose **3 messages** on the same physical Passport for each profile to compare results. Hosted simulator timings are Mac timings.
