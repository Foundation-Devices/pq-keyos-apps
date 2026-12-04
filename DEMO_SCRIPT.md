# SHRINCS on Passport Prime

Start at **Set up demo key**. For an existing key, open **Key & Backup → New demo key** before recording. Open the local verifier on the computer before recording. The examples sign a digest of a demo transaction. They never broadcast a Bitcoin payment.

## Visual introduction

1. **Start with the everyday signature.** “Look at the boxes. A Taproot signature today takes four of them: 64 bytes. A standard quantum-resistant hash-based signature can take 7,856 bytes. Putting that much data on chain every time would be expensive. Here’s why we built this demo: with SHRINCS, the first stateful signature on my Passport is 548 bytes.”
2. **Choose a profile.** “The wallet sets the budget when it makes the key. Passport lets me pick. Sixteen slots are quicker to prepare. With 32, I can start small and let signature sizes grow, or keep every signature at 612 bytes. I’ll use 16 for this demo.”
3. **Show what ‘stateful’ means.** “Look at these 16 slots. I’ve used three, so my wallet remembers to use number four next. That count is the state. Once I’ve used number 16, there isn’t a seventeenth slot.”
4. **Lose the record.** “Now rewind to signature three. I lose my Passport and I have no backup of that count. I still have my seed words. They bring back the very same keys, but look at the checkmarks: they’re gone. Thirteen slots were unused, but my replacement wallet can’t safely tell which ones. Guessing risks using a one-time key twice.”
5. **Reveal the full proposal.** “SHRINCS gives that same public key a second way to sign. Whether I’ve used all 16 slots or I’ve lost the count, I can make a stateless signature from the recovered key. It’s bigger — 5,777 bytes — but I only need that extra block space when I fall back. We’re excited to show both paths on Passport Prime hardware for the first time. Let’s sign.”

Use the arrow keys to advance, then select **Enter demo**. Choose the iPhone by name and select **Start camera**. If the browser hides camera names, use **Find cameras** and allow access. Keep the lower-right corner available for the presenter overlay.

The Taproot baseline uses the default sighash. The ECDSA example includes the appended sighash byte and varies with the signing implementation. The size comparisons apply to signature bytes. The default demo key uses an unbalanced tree of depth 15. For this tree shape and positive depth, the number of one-time keys is depth plus one: depth 15 yields 16 slots, and depth 31 yields 32. The balanced depth-5 option has 32 slots and a fixed 612-byte size. For most unbalanced-tree uses, the draft recommends maximum depth unless computing power is limited. The smaller profiles here are choices for this demo. The stateless path remains available after the last slot. [BIP 340](https://bips.dev/340/) · [BIP 341](https://bips.dev/341/) · [BIP 66](https://bips.dev/66/) · [SHRINCS specification](https://github.com/SHRINCS/shrincs-bip/blob/ab78e53e09736576adc53a76a0e6aa0efbc8b6b7/SHRINCS.md)

## Live walkthrough

1. **Key setup and home.** Show the three choices on Passport. Select **16 slots · growing size** and tap **Create key**. If replacing a disposable key, confirm **Replace key**. “Here’s the fresh key on Passport. All 16 slots are available. Let’s use the first one.”
2. **Review transaction.** “Here’s a sample payment of 0.25 BTC. I can check the amount, fee and full recipient address before I approve it.” Slide **Sign**.
3. **Signed.** “My first signature is 548 bytes. Passport just checked it. If I flip one bit, verification fails.” Tap **Flip one bit**, then **Restore proof**.
4. **Independent check.** Tap **Save to Files**, choose the folder you want in the system picker, and confirm. Open the saved JSON in the local verifier. “This computer checked the same signature with the proposal authors’ implementation. You can compare the public key and the signed digest.”
5. **Recovery.** Open **Key & Backup**, note the Key ID, and confirm **Simulate Seed Restore**. “A seed can recover the key, but it can’t tell you which signing slots have already been used. That’s where keeping a current signing record matters. Magic Backups are relevant here, though this demo only simulates losing that record.”
6. **Review transaction and sign again.** “It’s the same public key. With the counter gone, Passport uses the stateless path. That signature is 5,777 bytes. If Bitcoin adopted this proposal, the larger signature would take more block space and generally cost more in fees at the same fee rate.”
