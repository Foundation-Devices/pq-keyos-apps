# SHRINCS on Passport Prime

Start with a fresh demo key to show the 548-byte first signature. Open the local verifier on the computer before recording. The examples sign a digest of a demo transaction. They never broadcast a Bitcoin payment.

## Visual introduction

Advance the three screens at your own pace. On the first, point to the full grid and explain that Bitcoin fees depend partly on how much data a transaction carries. On the second, let the grid shrink before introducing the signing counter. On the third, explain that losing the counter costs space while preserving the ability to sign. Select **Enter demo**, start the camera, and choose the iPhone pointed at Passport.

## Live walkthrough

1. **Home.** “This is SHRINCS, a proposed way to sign Bitcoin transactions using hash-based signatures. Passport is keeping track of which signing slots this key has already used. Watch what that buys us in signature size.”
2. **Review transaction.** “Here’s a sample payment of 0.25 BTC. I can check the amount, fee and full recipient address before I approve it.” Slide **Sign**.
3. **Signed.** “My first signature is 548 bytes. Passport just checked it. If I flip one bit, verification fails.” Tap **Flip one bit**, then **Restore proof**.
4. **Independent check.** With the USB data cable unplugged, tap **Save to Airlock** and allow the file permission if prompted. Connect Passport, open its Airlock volume, and choose the saved JSON from the **shrincs** folder in the local verifier. “This computer checked the same signature with the proposal authors’ implementation. You can compare the public key and the signed digest.”
5. **Recovery.** Open **Key & Backup**, note the Key ID, and confirm **Simulate Seed Restore**. “A seed can recover the key, but it can’t tell you which signing slots have already been used. That’s where keeping a current signing record matters. Magic Backups are relevant here, though this demo only simulates losing that record.”
6. **Review transaction and sign again.** “It’s the same public key. With the counter gone, Passport uses the stateless path. That signature is 5,777 bytes. If Bitcoin adopted this proposal, the larger signature would take more block space and generally cost more in fees at the same fee rate.”
