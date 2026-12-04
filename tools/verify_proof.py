#!/usr/bin/env python3
"""
Verify a SHRINCS signature exported from Passport Prime (`SHRINCS_PROOF,{...}`)
directly against the official `SHRINCS/shrincs-bip` reference `impl/shrincs.py`.

Usage:
    python3.11 tools/verify_proof.py --shrincs-py /path/to/shrincs.py --proof '<json>'
    foundation logs | python3.11 tools/verify_proof.py --shrincs-py /path/to/shrincs.py
"""

import argparse
import importlib.util
import json
from pathlib import Path
import sys
import time


def load_shrincs(path: str):
    spec = importlib.util.spec_from_file_location("shrincs", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def check_proof(shrincs, proof: dict) -> dict:
    if not isinstance(proof, dict) or proof.get("spec") != "SHRINCS/shrincs-bip":
        raise ValueError("Choose a SHRINCS proof exported by Passport.")
    try:
        pk = bytes.fromhex(proof["pubkey_hex"])
        msg = bytes.fromhex(proof["message_hex"])
        sig = bytes.fromhex(proof["signature_hex"])
        ctx = proof["ctx"].encode("utf-8")
    except (KeyError, ValueError, TypeError, AttributeError) as error:
        raise ValueError("The proof is missing a field or contains invalid data.") from error
    if len(pk) != 48 or len(msg) != 32 or len(ctx) > 255 or not sig:
        raise ValueError("The public key, digest, context, or signature has the wrong length.")
    path = "stateless" if sig[0] == shrincs.FXMSS_HEIGHT else "stateful"
    if proof.get("path") != path or proof.get("sig_bytes") != len(sig):
        raise ValueError("The path or byte count disagrees with the signature.")
    return {
        "valid": shrincs.shrincs_verify(msg, sig, ctx, pk),
        "path": path,
        "bytes": len(sig),
        "key": pk.hex(),
        "message": msg.hex(),
        "context": proof["ctx"],
    }


def verify_one(shrincs, raw: str) -> bool:
    t0 = time.perf_counter()
    try:
        result = check_proof(shrincs, json.loads(raw.split("SHRINCS_PROOF,", 1)[-1]))
    except (ValueError, RecursionError) as error:
        print(f"[INVALID] {error}", file=sys.stderr)
        return False
    ok = result["valid"]
    status = "VALID" if ok else "INVALID"
    print(
        f"[{status}] path={result['path']} sig={result['bytes']}B ctx={result['context']!r} "
        f"pk={result['key'][:16]}... verify={(time.perf_counter() - t0) * 1000:.2f}ms"
    )
    return ok


def main() -> int:
    parser = argparse.ArgumentParser(description="Cross-verify Passport Prime SHRINCS proofs")
    parser.add_argument("--shrincs-py", default=Path(__file__).with_name("shrincs_bip_ref.py"), help="Path to SHRINCS/shrincs-bip/impl/shrincs.py")
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--file", type=Path, help="Exported proof JSON file")
    inputs.add_argument("--proof", help="SHRINCS_PROOF JSON string (reads stdin if omitted)")
    args = parser.parse_args()

    shrincs = load_shrincs(args.shrincs_py)

    if args.file:
        try:
            return 0 if verify_one(shrincs, args.file.read_text(encoding="utf-8")) else 1
        except (OSError, UnicodeError) as error:
            parser.exit(2, f"Cannot read proof: {error}\n")

    if args.proof:
        return 0 if verify_one(shrincs, args.proof) else 1

    ok_all = True
    seen = 0
    for line in sys.stdin:
        if "SHRINCS_PROOF," in line or line.lstrip().startswith("{"):
            seen += 1
            if not verify_one(shrincs, line):
                ok_all = False

    if seen == 0:
        print("No SHRINCS_PROOF lines received.", file=sys.stderr)
        return 2
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
