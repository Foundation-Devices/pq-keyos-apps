"""Loopback presentation view and independent public-proof checks."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
from threading import Lock, Thread
from time import time, perf_counter

ROOT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
SHR = HERE / "reference"
ESP = HERE / "target/reference/PQSB/pqai-btc-everything/implementation-app"
sys.path.insert(0, str(SHR))
import shrincs_bip_ref
from verify_proof import check_proof
from shrincs_metrics import payment_metrics


def verify_shrincs(proof):
    started = perf_counter()
    result = check_proof(shrincs_bip_ref, proof)
    result["verify_ms"] = (perf_counter() - started) * 1000
    elapsed = proof.get("sign_us")
    if type(elapsed) is int and 0 <= elapsed < 2**53:
        result["ms"] = elapsed / 1000
    result.update(payment_metrics(proof, result))
    return result


class Studio:
    def __init__(self, recordings=None):
        self.recordings = recordings
        self.guard = Lock()
        self.state = dict(pq={"phase":"idle"}, shr=None, height=None, contact=0, error="")
        if recordings:
            recordings.mkdir(parents=True,exist_ok=True)
            for item in sorted((*recordings.glob("shrincs-*.json"), *recordings.glob("shrinks-*.json")), key=lambda p:p.stat().st_mtime, reverse=True):
                try:
                    checked=verify_shrincs(json.loads(item.read_text()))
                    if checked["valid"]:
                        self.state["shr"]=dict(checked,source="SHRINCS · last recorded proof",at=int(item.stat().st_mtime))
                        break
                except (ValueError,TypeError,OSError):
                    continue

    def example(self, path):
        if self.recordings:
            for prefix in ("shrincs", "shrinks"):
                recorded = self.recordings / f"{prefix}-{path}.json"
                if recorded.is_file():
                    return recorded
        return SHR / "demo-proofs" / f"{path}.json"


    def set(self, **fields):
        with self.guard:
            self.state.update(fields)

    def snapshot(self):
        with self.guard:
            return json.dumps(self.state).encode()

    def pq(self, phase, **fields):
        with self.guard:
            previous = self.state["pq"]
            if phase in ("idle", "funding", "receive") or ("level" in fields and fields["level"] != previous.get("level")):
                data = {}
            elif phase == "review" and previous.get("phase") != "review":
                data = {k: previous[k] for k in ("deposit", "deposit_height") if k in previous}
            else:
                data = dict(previous)
            self.state["pq"] = dict(data, phase=phase, **fields)

    def shrincs(self, proof, source):
        checked = verify_shrincs(proof)
        if self.recordings and source == "SHRINCS · USB" and checked["valid"] and "ms" in checked:
            dest = self.recordings / ("shrincs-"+checked["path"]+".json")
            tmp = dest.with_suffix(".tmp")
            tmp.write_text(json.dumps(proof))
            tmp.replace(dest)
        self.set(shr=dict(checked, source=source, at=int(time())))
        return checked


def inspect_payment(node, raw, height):
    tx = node.rpc("decoderawtransaction",raw)
    txid = tx["txid"]
    mined = node.rpc("getrawtransaction",txid, True)
    if mined["hex"] != raw or mined.get("confirmations",0) < 1:
        raise ValueError("Confirmed witness does not match the submitted transaction")
    block = node.rpc("getblockheader",mined["blockhash"])
    if block["height"] != height:
        raise ValueError("Confirmation height mismatch")
    vin = tx["vin"][0]
    prev = node.rpc("getrawtransaction",vin["txid"],True)["vout"][vin["vout"]]
    sats = lambda out: round(out["value"] * 100_000_000)
    pay, change = tx["vout"]
    result = dict(txid=txid, height=height, amount=sats(pay), change=sats(change),
                  fee=sats(prev)-sats(pay)-sats(change), vbytes=tx["vsize"], verified=None)
    if ESP.is_dir():
        if str(ESP) not in sys.path:
            sys.path.insert(0,str(ESP))
        from qsb2 import scan, tx as bitcoin
        parsed = bitcoin.parse_tx(bytes.fromhex(raw))
        profile = scan.Catalogue().classify(parsed.inputs[0].witness[-1],"segwit")
        if profile and profile["level"] in (64, 80):
            result["level"] = profile["level"]
            started=perf_counter()
            checks, _ = scan.verify_spend(parsed,raw,0,bytes.fromhex(prev["scriptPubKey"]["hex"]),
                                           sats(prev),profile,"segwit")
            result["verify_ms"] = (perf_counter()-started)*1000
            required = {"consensus","model","relay","script_hash","rebuilt","arrangements","t_lengths"}
            result["verified"] = all(checks.get(k) is True for k in required)
            result["checks"] = {k:checks.get(k) for k in sorted(required)}
        else:
            result["verified"] = False
    return result


def serve(studio, port):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, status, mime, body):
            self.send_response(status)
            self.send_header("Content-Type",mime)
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            try: self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError): pass

        def local(self):
            allowed={f"127.0.0.1:{port}", f"localhost:{port}"}
            origin=self.headers.get("Origin")
            if self.headers.get("Host") in allowed and (origin is None or origin in {"http://"+h for h in allowed}):
                return True
            self.send_error(403)
            return False

        def do_GET(self):
            if not self.local(): return
            resources = {
                "/": (HERE/"studio.html","text/html; charset=utf-8"),
                "/icons/espresso.svg": (ROOT/"espresso/resources/icon.svg","image/svg+xml"),
                "/icons/shrincs.svg": (ROOT/"SHRINCS/resources/icon.svg","image/svg+xml"),
                "/passport_camera.js": (SHR/"passport_camera.js","text/javascript"),
                "/original": (SHR/"verifier.html","text/html; charset=utf-8"),
                "/examples/stateful": (studio.example("stateful"),"application/json"),
                "/examples/stateless": (studio.example("stateless"),"application/json"),
            }
            if self.path == "/state":
                self.reply(200,"application/json", studio.snapshot())
            elif self.path in resources:
                path,mime = resources[self.path]
                self.reply(200,mime,path.read_bytes())
            else: self.send_error(404)

        def do_POST(self):
            if not self.local(): return
            if self.path != "/verify": return self.send_error(404)
            if self.headers.get_content_type() != "application/json": return self.send_error(415)
            try:
                size=int(self.headers.get("Content-Length",0))
                if not 0 < size <= 65536: return self.send_error(413)
                # This result belongs to the requesting tab, separate from the USB proof.
                result=verify_shrincs(json.loads(self.rfile.read(size)))
                self.reply(200,"application/json",json.dumps(result).encode())
            except (ValueError,TypeError,RecursionError) as e:
                self.reply(400,"application/json",json.dumps({"error":str(e)}).encode())
    server=ThreadingHTTPServer(("127.0.0.1",port),Handler)
    Thread(target=server.serve_forever,daemon=True).start()
    return server
