"""Cross-check the two public simulator exports and reject altered proofs."""

import json
import unittest
from pathlib import Path

import shrincs_bip_ref
from verify_proof import check_proof


class ExportedProofTests(unittest.TestCase):
    def test_reference_verifier(self):
        examples = Path(__file__).with_name("demo-proofs")
        keys = set()
        for path, size in [("stateful", 548), ("stateless", 5777)]:
            proof = json.loads((examples / f"{path}.json").read_bytes())
            with self.subTest(path=path):
                result = check_proof(shrincs_bip_ref, proof)
                self.assertTrue(result["valid"])
                self.assertEqual((result["path"], result["bytes"]), (path, size))
                keys.add(result["key"])
                sig = bytearray.fromhex(proof["signature_hex"])
                sig[-1] ^= 1
                for change in [{"signature_hex": sig.hex()}, {"ctx": "another-context"}]:
                    self.assertFalse(check_proof(shrincs_bip_ref, proof | change)["valid"])
                for change in [{"sig_bytes": 0}, {"path": "other"}, {"pubkey_hex": "zz"}]:
                    with self.assertRaises(ValueError):
                        check_proof(shrincs_bip_ref, proof | change)
        self.assertEqual(len(keys), 1)
