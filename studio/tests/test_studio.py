"""Public proof interoperability and live USB transfer regressions."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT / "studio"))
from companion import Exchange
from studio import SHR, Studio


class LogFeed:
    def tool(self, name, **args):
        return {"text": self.lines if args["filter"]=="SHRUSB|" else ""}


class ProofTransportTest(unittest.TestCase):
    def test_partial_recovery_frames_must_verify_before_presentation(self):
        packet=(SHR/"demo-proofs/stateless.json").read_bytes()
        digest=hashlib.sha256(packet).hexdigest()
        hexdata=packet.hex()
        chunks=[hexdata[i:i+240] for i in range(0,len(hexdata),240)]
        lines=[f"[0] INF 41 bitcoin_2::wallet: SHRUSB|{digest}|{i}|{len(chunks)}|{data};"
               for i,data in enumerate(chunks)]
        feed=LogFeed()
        studio=Studio()
        exchange=Exchange(feed,None,studio)
        feed.lines="\n".join(lines[::2]);exchange.read_usb()
        self.assertIsNone(studio.state["shr"])
        feed.lines="\n".join(lines[1::2]);exchange.read_usb()
        self.assertTrue(studio.state["shr"]["valid"])
        self.assertEqual(studio.state["shr"]["bytes"],5777)
        self.assertIsNone(studio.state["shr_receiving"])

    def test_original_sender_and_negative_control(self):
        proof=json.loads((SHR/"demo-proofs/stateful.json").read_bytes())
        studio=Studio()
        self.assertTrue(studio.shrincs(proof,"SHRINCS Signer · USB")["valid"])
        proof["message_hex"]="ff"*32
        self.assertFalse(studio.shrincs(proof,"Imported file")["valid"])

    def test_shrinks_measured_time_and_untimed_archived_proof(self):
        proof=json.loads((SHR/"demo-proofs/stateful.json").read_bytes())
        from studio import verify_shrinks
        self.assertNotIn("ms", verify_shrinks(proof))
        result=verify_shrinks(dict(proof, sign_us=123456))
        self.assertEqual(result["ms"],123.456)
        self.assertGreater(result["verify_ms"],0)
        with self.assertRaises(ValueError):
            verify_shrinks(dict(proof,payment={"input":0,"coins":[],"base_hex":"00"}))

    def test_new_payment_clears_old_confirmation(self):
        studio=Studio()
        studio.pq("confirmed",height=111,txid="old",verified=True,change=50000)
        studio.pq("review",amount=9000)
        self.assertEqual(studio.state["pq"],{"phase":"review","amount":9000})
