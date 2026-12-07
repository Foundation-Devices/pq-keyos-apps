"""Replay the physical Passport's public regtest spend against a built Espresso checkout."""
import argparse
import json
from pathlib import Path
import sys


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path, help="EspressoSystems/PQSB checkout with its consensus verifier built")
    args = parser.parse_args()
    sys.path.insert(0, str(args.reference.resolve() / "pqai-btc-everything/implementation-app"))
    from qsb2 import check, scan, tx as bitcoin

    fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/passport-level64-block105.json"
    vector = json.loads(fixture.read_text())
    tx = bitcoin.parse_tx(bytes.fromhex(vector["raw"]))
    funding = bitcoin.parse_tx(bytes.fromhex(vector["funding"]))
    require(tx.txid() == "759ccbf9d2bbb3ac8ca91e0f03799c5789d1c3fb5b4d2fc1149207e0180255cf", "Wrong recording")
    require(len(tx.inputs) == 1 and tx.inputs[0].txid == funding.txid(), "Wrong funding transaction")
    value, spk = funding.outputs[tx.inputs[0].vout]
    require(value == 250_000 and [n for n,_ in tx.outputs] == [75_000,172_780], "Unexpected amounts")
    script = tx.inputs[0].witness[-1]
    profile = scan.Catalogue().classify(script, "segwit")
    require(profile and profile["layout"] == "p2wsh-pins" and profile["level"] == 64, "Unexpected profile")
    require(profile["D"] == [58] + [59] * 8 and len(script) == 1985, "Wrong gate lengths or script size")
    checks, details = scan.verify_spend(tx, vector["raw"], 0, spk, value, profile, "segwit")
    expected = {"consensus","model","relay","script_hash","rebuilt","arrangements","t_lengths"}
    require(expected <= checks.keys() and all(v is True for v in checks.values()), f"Failed or missing check: {checks}")
    require(details["arrangements"] == details["cutoff"] == 120, "Wrong signer-side cutoff")
    amount, dest = tx.outputs[0]
    tx.outputs[0] = (amount - 1, dest)
    require(check.consensus_output(tx.serialize().hex(), spk, value, 0) is False, "Edited payment accepted")
    print(json.dumps({"checks": checks, "details":details, "edited_payment":"rejected"}, indent=2))


if __name__ == "__main__":
    main()
