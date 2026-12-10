"""Read the output of tools/vectors and verify every witness with the fork's reference code."""
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"studio"))
from signet_verify import inspect

cases=[]
for line in sys.stdin:
    v=json.loads(line)
    s=v["signed"]
    receipt=inspect(s["raw"],s["txid"],v["coin"],v["addresses"])
    cases.append((receipt["kind"],receipt["mode"]))
    print(receipt["profile"],receipt["mode"],receipt["signature_bytes"],"bytes")
if cases!=[(1,"stateful"),(3,"stateful"),(7,"stateful"),(0,"ECC"),(6,"ECC"),(1,"stateless"),(3,"stateless"),(7,"stateless")]:
    raise SystemExit("Incomplete profile coverage")

# Changing the unhashed witness leaves the txid intact; an independent checker must still reject it.
from test_framework.messages import tx_from_hex
tx = tx_from_hex(s["raw"])
stack=tx.wit.vtxinwit[0].scriptWitness.stack
signature=bytearray(stack[0])
signature[-13]^=1
stack[0]=bytes(signature)
try:
    inspect(tx.serialize_with_witness().hex(),s["txid"],v["coin"],v["addresses"])
except ValueError as exc:
    if str(exc)!="Invalid SHRINCS signature":
        raise
else:
    raise ValueError("Accepted a modified signature")
print("Modified witness rejected")
