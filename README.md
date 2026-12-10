# Post-quantum KeyOS apps

Research apps for Passport Prime and Mac companions for viewing and verifying their payments.

| App | What you can try | Who verifies it |
| --- | --- | --- |
| [SHRINCS](SHRINCS/) | Sign with a compact stateful SHRINCS signature, restore a demo account, then sign with the stateless recovery path. | The Mac checks the signature against the SHRINCS authors’ Python reference implementation. Passport simulates the payment ledger. |
| [Espresso](espresso/) | Receive a regtest deposit, spend from a one-time level-64 or level-80 PQSB lock, and send change to a fresh lock. | A local Bitcoin Core node validates and mines the transaction on private regtest. The studio also runs Espresso Systems’ reference checks when installed. |
| [SHRINCSnet](shrincsnet/) | Receive faucet coins and sign a transfer between two device-owned P2MR addresses using any of five spending paths. | The companion checks the witness with the SHRINCSnet reference library and broadcasts to its public custom signet. |

[Passport Demo Studio](studio/) shows the physical Passport camera alongside either verifier. The [PQSB signer](crates/pqsb/) runs the one-time signing operation on the device. The apps use disposable demo accounts.

[Ring Bench](ring-bench/) is a separate KeyOS app for measuring BGS-CC, the experimental layered-ring signature profiles, and SHRINCS recovery on the same device.

## Build for Passport Prime

Install the [Foundation SDK](https://github.com/Foundation-Devices/KeyOS) and its development shell. These apps were built with SDK 1.1.0. From the repository root, link each app to your installed SDK:

```sh
mkdir -p SHRINCS/.foundation-sdk espresso/.foundation-sdk shrincsnet/.foundation-sdk
ln -s "${FOUNDATION_SDK_ROOT:-$HOME/.foundation/sdk/current}" SHRINCS/.foundation-sdk/current
ln -s "${FOUNDATION_SDK_ROOT:-$HOME/.foundation/sdk/current}" espresso/.foundation-sdk/current
ln -s "${FOUNDATION_SDK_ROOT:-$HOME/.foundation/sdk/current}" shrincsnet/.foundation-sdk/current
```

In the SDK development shell, use `foundation sim` inside an app directory for a hosted run. With an SDK publisher identity configured, build the installable archives:

```sh
(cd SHRINCS && foundation pack --release --out target/keyos/SHRINCS.app)
(cd espresso && foundation pack --release --out target/keyos/Espresso.app)
(cd shrincsnet && foundation pack --release --out target/keyos/SHRINCSnet.app)
```

Install the resulting archive from **Settings → Apps → Install App**. The original SHRINCS Signer prototype is available in [repository history](https://github.com/Foundation-Devices/pq-keyos-apps/tree/774ab61544d582343b4768ee857733893d089135). The current apps keep their existing on-device IDs.

[License](LICENSE) · [Third-party notices](THIRD_PARTY.md)
