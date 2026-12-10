"""Passport Prime USB companion for the public SHRINCSnet signet; loopback dashboard."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from passport import Passport
from signet_verify import inspect, program, require

ROOT = Path(__file__).resolve().parent
BASE = "https://mempool.shrincsnet.com/api"
FAUCET = "https://faucet.shrincsnet.com/api"
BLOCK_ONE = "000001723d91eb85aab7bf877ed5c62ac000e4791376fb55f299ded4b5c865b2"
TXID = re.compile(r"[0-9a-f]{64}")
RECORD = re.compile(r"shrincsnet(?:[.:]+\w+)*: SN1\|([a-f0-9]{16})\|(\d+)\|([^;\r\n]+);")

def request(url, payload=None, *, raw=False):
    data = payload.encode() if isinstance(payload, str) else json.dumps(payload).encode() if payload is not None else None
    req = Request(url, data=data, headers={"User-Agent":"Passport-SHRINCSnet/0.1",
                  "Content-Type":"text/plain" if isinstance(payload,str) else "application/json"})
    with urlopen(req, timeout=65) as res:
        text = res.read(2_000_000).decode().strip()
    return text if raw else json.loads(text)

class Bridge:
    def __init__(self, passport, folder):
        self.p = passport
        folder.mkdir(parents=True, exist_ok=True)
        self.file = folder/"public-state.json"
        self.data = json.loads(self.file.read_text()) if self.file.exists() else {}
        receipt = self.data.get("receipt",{})
        stage = ("Confirmed" if receipt["status"]["confirmed"] else "Accepted in mempool") if receipt else "Open SHRINCSnet on Passport"
        self.state = {"stage":stage, **receipt}
        if self.data.get("addresses"):
            self.state.update(zip(("receive","reserve"),self.data["addresses"]))
        self.last_batch = None
        self.parts = {}
        self.sent_at = 0
        self.last_status = 0

    def save(self):
        temp = self.file.with_suffix(".tmp")
        temp.write_text(json.dumps(self.data))
        temp.replace(self.file)

    def show(self, stage, **fields):
        self.state = dict(self.state, stage=stage, **fields)

    def line(self, text):
        frame = "~"+text+"!"
        for i in range(0,len(frame),24):
            self.p.tool("input_text", text=frame[i:i+24])

    def chain(self):
        require(request(BASE+"/block-height/1",raw=True)==BLOCK_ONE, "SHRINCSnet checkpoint mismatch")
        trip = request(BASE+"/v1/p2mr/tripwire")
        require(trip.get("supported") and trip.get("active") and isinstance(trip.get("tripped"),bool), "P2MR rules unavailable")
        self.state = dict(self.state, tripwire=trip["tripped"])
        return trip["tripped"]

    def coins(self, addrs):
        for role,address in enumerate(addrs):
            utxos = request(f"{BASE}/address/{address}/utxo")
            for u in sorted(utxos,key=lambda x:not x["status"]["confirmed"]):
                if 3000 <= u["value"] <= 100_000_000 and TXID.fullmatch(u["txid"]):
                    prev = request(f'{BASE}/tx/{u["txid"]}')["vout"][u["vout"]]
                    require(prev["scriptpubkey"]=="5220"+program(address).hex() and prev["value"]==u["value"],"Funding output mismatch")
                    return dict(u, role=role)

    def claim(self, address):
        claims = self.data.setdefault("claims",{})
        if time.time()-claims.get(address,{}).get("when",0)<900:
            return
        proof = request(FAUCET+"/challenge")
        challenge,bits = proof["challenge"],proof["bits"]
        require(isinstance(bits,int) and 0 <= bits <= 24, "Unsupported faucet challenge")
        nonce = 0
        while int.from_bytes(hashlib.sha256(f"{challenge}:{nonce}".encode()).digest(),"big") >= 1<<(256-bits):
            nonce += 1
        claims[address] = {"when":time.time()}
        self.save()
        result = request(FAUCET+"/claim",{"address":address,"sats":100000,"challenge":challenge,"nonce":str(nonce)})
        require(TXID.fullmatch(result["txid"]), "Invalid faucet transaction ID")
        claims[address]["txid"] = result["txid"]
        self.save()

    def funding(self, kind, addresses):
        for address in addresses:
            program(address)
        require(len(addresses)==2 and addresses[0]!=addresses[1],"Invalid account")
        self.show("Looking up spendable outputs", receive=addresses[0], reserve=addresses[1])
        self.chain()
        claims=self.data.get("claims",{})
        coin=None
        if kind=="FUND" and addresses[0] not in claims:
            self.show("Requesting 100,000 test sats")
            self.claim(addresses[0])
        claim=self.data.get("claims",{}).get(addresses[0],{})
        if kind=="FUND" and claim.get("txid") and not self.data.get("coin"):
            self.show("Finding the faucet output",funding=claim["txid"])
            for _ in range(12):
                try:
                    funding=request(f'{BASE}/tx/{claim["txid"]}')
                    require(funding["txid"]==claim["txid"],"Faucet transaction mismatch")
                    for i,out in enumerate(funding["vout"]):
                        if out["value"]==100000 and out["scriptpubkey"]=="5220"+program(addresses[0]).hex():
                            coin={"txid":claim["txid"],"vout":i,"value":100000,"role":0}
                            break
                    require(coin is not None,"Faucet transaction has no matching deposit")
                    break
                except HTTPError as exc:
                    if exc.code!=404: raise
                    time.sleep(2)
        if not coin:
            coin=self.coins(addresses)
        if not coin and kind=="FUND" and time.time()-claim.get("when",0)>=900:
            self.show("Requesting 100,000 test sats")
            self.claim(addresses[0])
            coin=self.coins(addresses)
        if not coin:
            self.line("ERROR|No spendable coins yet. Try again from the account.")
            return
        self.data.update(coin=coin,addresses=addresses)
        self.save()
        self.line(f'UTXO|{coin["txid"]}|{coin["vout"]}|{coin["value"]}|{coin["role"]}')

    def broadcast(self, txid, raw):
        coin, addr = self.data["coin"], self.data["addresses"]
        self.show("Checking signatures and Merkle proof")
        result = inspect(raw,txid,coin,addr)
        tripped = self.chain()
        require(not (tripped and result["kind"] in (0,6)), "Tripwire has disabled this ECC leaf")
        self.show("Submitting signed transaction", **result)
        previous=self.data.get("receipt",{}).get("txid")
        if previous!=txid:
            try:
                returned = request(BASE+"/tx",raw,raw=True)
                require(returned==txid, "Node returned a different transaction ID")
            except HTTPError as exc:
                reason=exc.read(1000).decode(errors="replace")
                if "already" not in reason.lower():
                    raise ValueError(f"Broadcast rejected: {reason[:190]}") from exc
        seen=None
        for _ in range(10):
            try:
                seen=request(f"{BASE}/tx/{txid}/hex",raw=True)
                break
            except HTTPError as exc:
                if exc.code!=404: raise
                time.sleep(1)
        require(seen==raw,"Waiting for explorer to index the signed witness")
        status = request(f"{BASE}/tx/{txid}/status")
        receipt = dict(result, signed_ms=self.data.get("times",{}).get(txid), status=status, funding=coin["txid"])
        self.data["receipt"] = receipt
        self.save()
        self.show("Confirmed" if status["confirmed"] else "Accepted in mempool", **receipt)
        self.line("OK|"+txid)

    def poll(self):
        log = self.p.tool("get_logs",filter="SN1|",max_lines=230)["text"]
        rows = RECORD.findall(log)
        if not rows: return
        session,seq,payload = rows[-1]
        if (session,seq)==self.last_batch: return
        self.last_batch = session,seq
        kind,*args = payload.split("|")
        if kind=="PART":
            txid,index,count,_ = args
            require(TXID.fullmatch(txid) and 0<int(count)<=72,"Invalid transfer header")
            if txid not in self.parts: self.parts = {txid:{}}
            chunks = self.parts[txid]
            for sid,_,part in rows:
                v = part.split("|")
                if sid==session and len(v)==5 and v[:2]==["PART",txid] and v[3]==count and 0<=int(v[2])<int(count) and re.fullmatch(r"[0-9a-f]{2,220}",v[4]):
                    chunks[int(v[2])] = v[4]
            if len(chunks)==int(count) and time.monotonic()-self.sent_at>2:
                self.sent_at = time.monotonic()
                self.broadcast(txid,"".join(chunks[i] for i in range(int(count))))
        elif kind in ("SCAN","FUND"):
            self.funding(kind,args)
        elif kind=="HOME":
            self.state = {"stage":"Receive test bitcoin", "receive":args[0], "reserve":args[1]}
        elif kind=="NEW":
            self.state = {"stage":"Create a test account on Passport"}
        elif kind=="REVIEW":
            self.show("Review on Passport",sats=int(args[0]),fee=int(args[1]),profile=args[2],signed_ms=None)
        elif kind=="SIGNING":
            self.show("Signing on Passport",elapsed=int(args[0])/1000)
        elif kind=="SIGNED":
            txid,amount,ms,_ = args
            if self.data.setdefault("times",{}).get(txid)!=int(ms):
                self.data["times"][txid]=int(ms)
                self.save()
            self.show("Signed · ready to broadcast",signed_ms=int(ms),sats=int(amount))
        elif kind=="DONE":
            self.refresh()

    def refresh(self):
        receipt = self.data.get("receipt")
        if not receipt or time.monotonic()-self.last_status<15: return
        self.last_status=time.monotonic()
        if not receipt["status"]["confirmed"]:
            receipt["status"] = request(BASE+"/tx/"+receipt["txid"]+"/status")
            self.save()
        self.show("Confirmed" if receipt["status"]["confirmed"] else "Accepted in mempool",**receipt)

def serve(bridge,port=8766):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/state":
                body,typ = json.dumps(bridge.state).encode(),"application/json"
            elif self.path=="/":
                body,typ=(ROOT/"shrincsnet.html").read_bytes(),"text/html; charset=utf-8"
            elif self.path=="/icon.svg":
                body,typ=(ROOT.parent/"shrincsnet/resources/icon.svg").read_bytes(),"image/svg+xml"
            else:
                self.send_error(404); return
            self.send_response(200)
            self.send_header("Content-Type",typ)
            self.send_header("Cache-Control","no-store")
            self.end_headers()
            self.wfile.write(body)
        def log_message(self,*args):
            pass
    server=ThreadingHTTPServer(("127.0.0.1",port),Handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    return server

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port",type=int,default=8766)
    args=parser.parse_args()
    bridge=Bridge(None,ROOT/"target"/"shrincsnet")
    server=serve(bridge,args.port)
    print(f"SHRINCSnet companion http://127.0.0.1:{args.port}",flush=True)
    try:
        while True:
            try:
                if bridge.p is None:
                    bridge.p=Passport()
                    bridge.p.tool("connect")
                bridge.poll()
                if bridge.state["stage"]=="Accepted in mempool":
                    bridge.refresh()
            except RuntimeError as exc:
                print(str(exc),flush=True)
                if bridge.p:
                    bridge.p.close()
                    bridge.p=None
                time.sleep(2)
            except (ValueError, OSError, KeyError) as exc:
                bridge.show(str(exc)[:160])
                print(str(exc),flush=True)
                time.sleep(3)
            time.sleep(0.5)
    finally:
        if bridge.p:
            bridge.p.close()
        server.server_close()
