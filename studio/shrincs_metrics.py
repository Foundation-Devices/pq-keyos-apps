"""Public demo payment fields committed to by a SHRINCS input signature."""
import hashlib
import json


def payment_metrics(proof, checked):
    data = proof.get("payment")
    if data is None or not checked["valid"]:
        return {}
    try:
        base = bytes.fromhex(data["base_hex"])
        coins = [{k: c[k] for k in ("id", "index", "sats", "addr")} for c in data["coins"]]
        idx = data["input"]
        if not (checked["context"] == "bitcoin-2.0-demo" and type(idx) is int and 0 <= idx < len(coins) <= 65535):
            raise ValueError
        txid = hashlib.sha256(hashlib.sha256(base).digest()).hexdigest()
        preimage = [list(checked["context"].encode()), txid, coins, idx]
        payload = json.dumps(preimage, ensure_ascii=False, separators=(",", ":")).encode()
        if hashlib.sha256(payload).hexdigest() != checked["message"]:
            raise ValueError
        n = len(coins)
        prefix = bytearray((2).to_bytes(4,"little") + (bytes([n]) if n < 253 else b'\xfd'+n.to_bytes(2,'little')))
        for c in coins:
            prev = bytes.fromhex(c["id"])
            if len(prev)!=32 or type(c["sats"]) is not int or c["sats"]<0:
                raise ValueError
            prefix.extend(prev + c["index"].to_bytes(4,"little") + b'\x00\xfd\xff\xff\xff')
        if not base.startswith(prefix) or base[-4:] != bytes(4):
            raise ValueError
        tail=base[len(prefix):-4]
        count=tail[0]
        if count not in (1,2) or len(tail)!=1+43*count:
            raise ValueError
        outputs=[]
        for i in range(count):
            output=tail[1+i*43:1+(i+1)*43]
            if output[8:11]!=b'\x22\x52\x20':
                raise ValueError
            outputs.append(int.from_bytes(output[:8],'little'))
        fee=sum(c['sats'] for c in coins)-sum(outputs)
        if fee < 0:
            raise ValueError
        return dict(amount=outputs[0], fee=fee, change=outputs[1] if count==2 else 0,
                    txid=txid, input=idx+1, inputs=n, estimated_vbytes=fee//2)
    except (IndexError, KeyError, TypeError, ValueError, OverflowError, AttributeError):
        raise ValueError("Payment details do not match the signed demo digest.") from None
