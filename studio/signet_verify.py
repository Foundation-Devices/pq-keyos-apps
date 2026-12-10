"""Independent checks using the SHRINCSnet Bitcoin Core fork's functional-test library."""
from test_framework import key, p2mr
from test_framework.crypto import p521, shrincs
from test_framework.messages import CTxOut, ser_string, tx_from_hex
from test_framework.script import CScript, OP_2, OP_CHECKSIG
from test_framework.segwit_addr import decode_segwit_address

PROFILES = {1: "SHRINCS", 3: "SHRINCS + P-521", 7: "SHRINCS + P-521 + secp256k1",
            0: "P-521", 6: "P-521 + secp256k1"}

def require(condition, reason):
    if not condition:
        raise ValueError(reason)

def program(address):
    version, words = decode_segwit_address("tb", address)
    require(version == 2 and len(words) == 32, "Expected a SHRINCSnet P2MR address")
    return bytes(words)

def inspect(raw, txid, coin, addresses):
    tx = tx_from_hex(raw)
    require(tx.serialize_with_witness().hex() == raw and tx.txid_hex == txid, "Transaction ID or encoding mismatch")
    require(len(tx.vin) == len(tx.vout) == len(tx.wit.vtxinwit) == 1, "Expected a single-input sweep")
    prev = tx.vin[0].prevout
    require(f"{prev.hash:064x}" == coin["txid"] and prev.n == coin["vout"], "Unexpected funding outpoint")
    amount, role = coin["value"], coin["role"]
    require(tx.vout[0].nValue == amount-2000 and tx.vout[0].scriptPubKey == CScript([OP_2, program(addresses[1-role])]), "Unexpected fee or destination")
    sig, script, control = tx.wit.vtxinwit[0].scriptWitness.stack
    require(len(control) in (65, 97) and control[0] in (0xc3, 0xc5) and sig[-1] == 1, "Invalid witness")
    ver = control[0] & 0xfe
    root = key.TaggedHash("TapLeaf", bytes([ver])+ser_string(script))
    for i in range(1, len(control), 32):
        root = key.TaggedHash("TapBranch", b"".join(sorted([root, control[i:i+32]])))
    require(root == program(addresses[role]), "Merkle proof does not match the funding address")
    pub, op = list(CScript(script))
    require(op == OP_CHECKSIG and isinstance(pub,bytes) and CScript([pub, OP_CHECKSIG]) == script, "Unexpected leaf")
    pq = ver == 0xc2
    kind = pub[0] if pq else {66:0,98:6}.get(len(pub))
    require((pq and (kind,len(pub)) in ((1,49),(3,115),(7,147))) or (not pq and kind in (0,6)), "Unknown key type")
    leaf = p2mr.P2MRLeafInfo(CScript(script),ver,control[1:],None)
    msg = p2mr.p2mr_sighash(tx,[CTxOut(amount,CScript([OP_2,root]))],1,0,leaf,key_version=kind)
    rest = sig[:-1]
    if kind in (6,7):
        s, rest = rest[:64], rest[64:]
        require(key.verify_schnorr(pub[-32:],s,msg), "Invalid secp256k1 signature")
        msg += s
    if kind != 1:
        offset = 49 if pq else 0
        s, rest = rest[:132], rest[132:]
        require(p521.verify_schnorr(pub[offset:offset+66],s,msg), "Invalid P-521 signature")
        msg += s
    if pq:
        require(shrincs.shrincs_verify(msg,rest,b"",pub[1:49]), "Invalid SHRINCS signature")
    else:
        require(not rest, "Unexpected trailing signature bytes")
    return {"txid":txid,"profile":PROFILES[kind], "kind":kind, "sats":amount-2000,"fee":2000,
            "signature_bytes":len(sig)-1,"shrincs_bytes":len(rest),"mode":("stateless" if len(rest)==5777 else "stateful") if pq else "ECC",
            "destination":addresses[1-role], "vbytes":tx.get_vsize()}
