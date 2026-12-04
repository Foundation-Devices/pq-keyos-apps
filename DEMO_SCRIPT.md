# SHRINCS on Passport Prime

Start with a fresh demo key to show the 548-byte first signature. Open the local verifier on the computer before recording. The examples sign a digest of a demo transaction. They never broadcast a Bitcoin payment.

## Visual introduction

1. **Bitcoin today.** “When I spend from a Taproot address, my signature is just 64 bytes. With a typical SegWit v0 spend, it’s around 71 or 72. A sufficiently powerful quantum computer could break the cryptography behind either one. So what would it cost to replace it?”
2. **The cost of going stateless.** “Here’s one hash-based alternative. I can sign from my seed alone, but look at the size: 7,856 bytes. Each box is 16 bytes. Taproot fills four of them. This signature fills 491 — about 123 times as much data. Imagine paying for that extra block space every time you spend.”
3. **Losing the wallet.** “Look at the top row. I’ve made three payments. My wallet marked off the first three keys, so it knows to use key four next. Now imagine I lose the wallet and its latest backup. I get a new Passport and enter my seed words. Look at the bottom row: same keys, but every checkmark is gone. How do I make my next payment without accidentally using a key twice?”
4. **SHRINCS on Passport Prime.** “SHRINCS gives the same public key two ways to sign. My first everyday signature on this demo key is 548 bytes. If all I recover is my seed, I can still spend with a larger, 5,777-byte signature. We’re excited to demo this on Passport Prime hardware for the first time. Let me show you.”

Use the arrow keys to advance, then select **Enter demo**. Choose the iPhone by name and select **Start camera**. If the browser hides camera names, use **Find cameras** and allow access. Keep the lower-right corner available for the presenter overlay.

The Taproot baseline uses the default sighash. The ECDSA example includes the appended sighash byte and varies with the signing implementation. The 123× comparison applies to signature bytes. [BIP 340](https://bips.dev/340/) · [BIP 341](https://bips.dev/341/) · [BIP 66](https://bips.dev/66/) · [SHRINCS specification](https://github.com/SHRINCS/shrincs-bip/blob/ab78e53e09736576adc53a76a0e6aa0efbc8b6b7/SHRINCS.md)

## Live walkthrough

1. **Home.** “This is SHRINCS, a proposed way to sign Bitcoin transactions using hash-based signatures. Passport is keeping track of which signing slots this key has already used. Watch what that buys us in signature size.”
2. **Review transaction.** “Here’s a sample payment of 0.25 BTC. I can check the amount, fee and full recipient address before I approve it.” Slide **Sign**.
3. **Signed.** “My first signature is 548 bytes. Passport just checked it. If I flip one bit, verification fails.” Tap **Flip one bit**, then **Restore proof**.
4. **Independent check.** With the USB data cable unplugged, tap **Save to Airlock** and allow the file permission if prompted. Connect Passport, open its Airlock volume, and choose the saved JSON from the **shrincs** folder in the local verifier. “This computer checked the same signature with the proposal authors’ implementation. You can compare the public key and the signed digest.”
5. **Recovery.** Open **Key & Backup**, note the Key ID, and confirm **Simulate Seed Restore**. “A seed can recover the key, but it can’t tell you which signing slots have already been used. That’s where keeping a current signing record matters. Magic Backups are relevant here, though this demo only simulates losing that record.”
6. **Review transaction and sign again.** “It’s the same public key. With the counter gone, Passport uses the stateless path. That signature is 5,777 bytes. If Bitcoin adopted this proposal, the larger signature would take more block space and generally cost more in fees at the same fee rate.”
