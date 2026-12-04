# SHRINCS on Passport Prime

Start with a fresh demo key to show the 548-byte first signature. Open the local verifier on the computer before recording. The examples sign a digest of a demo transaction. They never broadcast a Bitcoin payment.

## Visual introduction

1. **Start with the everyday signature.** “Look at the boxes. A Taproot signature today takes four of them: 64 bytes. A standard quantum-resistant hash-based signature can take 7,856 bytes. Putting that much data on chain every time would be expensive. Here’s why we built this demo: with SHRINCS, the first stateful signature on my Passport is 548 bytes.”
2. **Show what ‘stateful’ means.** “There’s a catch. This demo key gives me 16 one-time signing slots. I’ve used three, so which one do I use next? Four. My wallet has to remember that count. And once I’ve used number 16, there isn’t a seventeenth slot.” Point to the highlighted four, then the fully used row.
3. **Lose the record.** “Now rewind to signature three. I lose my Passport and I have no backup of that count. I still have my seed words. They bring back the very same keys, but look at the checkmarks: they’re gone. Thirteen slots were unused, but my replacement wallet can’t safely tell which ones. Guessing risks using a one-time key twice.”
4. **Reveal the full proposal.** “SHRINCS gives that same public key a second way to sign. Whether I’ve used all 16 slots or I’ve lost the count, I can make a stateless signature from the recovered key. It’s bigger — 5,777 bytes — but I only need that extra block space when I fall back. We’re excited to show both paths on Passport Prime hardware for the first time. Let’s sign.”

Use the arrow keys to advance, then select **Enter demo**. Choose the iPhone by name and select **Start camera**. If the browser hides camera names, use **Find cameras** and allow access. Keep the lower-right corner available for the presenter overlay.

The Taproot baseline uses the default sighash. The ECDSA example includes the appended sighash byte and varies with the signing implementation. The size comparisons apply to signature bytes. The 16-slot limit belongs to the demo’s default key profile. [BIP 340](https://bips.dev/340/) · [BIP 341](https://bips.dev/341/) · [BIP 66](https://bips.dev/66/) · [SHRINCS specification](https://github.com/SHRINCS/shrincs-bip/blob/ab78e53e09736576adc53a76a0e6aa0efbc8b6b7/SHRINCS.md)

## Live walkthrough

1. **Home.** “Here’s the fresh key on Passport. All 16 slots are available. Let’s use the first one.”
2. **Review transaction.** “Here’s a sample payment of 0.25 BTC. I can check the amount, fee and full recipient address before I approve it.” Slide **Sign**.
3. **Signed.** “My first signature is 548 bytes. Passport just checked it. If I flip one bit, verification fails.” Tap **Flip one bit**, then **Restore proof**.
4. **Independent check.** With the USB data cable unplugged, tap **Save to Airlock** and allow the file permission if prompted. Connect Passport, open its Airlock volume, and choose the saved JSON from the **shrincs** folder in the local verifier. “This computer checked the same signature with the proposal authors’ implementation. You can compare the public key and the signed digest.”
5. **Recovery.** Open **Key & Backup**, note the Key ID, and confirm **Simulate Seed Restore**. “A seed can recover the key, but it can’t tell you which signing slots have already been used. That’s where keeping a current signing record matters. Magic Backups are relevant here, though this demo only simulates losing that record.”
6. **Review transaction and sign again.** “It’s the same public key. With the counter gone, Passport uses the stateless path. That signature is 5,777 bytes. If Bitcoin adopted this proposal, the larger signature would take more block space and generally cost more in fees at the same fee rate.”
