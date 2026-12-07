#!/usr/bin/env python3
"""Local regtest faucet and broadcaster for the Bitcoin PQ recording."""
import argparse
import base64
import fcntl
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

import hashlib
import webbrowser
from studio import Studio, serve, inspect_payment
from passport import Passport

ROOT = Path(__file__).resolve().parent
STATE = ROOT / "target" / "companion"
WALLET = "bitcoin-pq-demo"
SATOSHIS = 100_000_000
PORT = 18947


class RPCError(RuntimeError):
    def __init__(self, result):
        self.code = result["code"]
        super().__init__(result["message"])


class Node:
    def __init__(self, binary):
        self.datadir = STATE / "node"
        self.datadir.mkdir(parents=True, exist_ok=True)
        self.cookie = self.datadir / "regtest" / ".cookie"
        try:
            self.rpc("getblockcount")
        except (OSError, RuntimeError):
            subprocess.run([binary, "-regtest", "-daemonwait", "-server", "-listen=0", "-connect=0",
                            "-dnsseed=0", "-txindex=1", "-rpcbind=127.0.0.1", f"-rpcport={PORT}",
                            "-fallbackfee=0.0001", "-acceptnonstdtxn=0", f"-datadir={self.datadir}"],
                           check=True)
        if self.rpc("getblockchaininfo")["chain"] != "regtest":
            raise RuntimeError("The recording requires regtest.")
        if WALLET not in self.rpc("listwallets"):
            existing = {item["name"] for item in self.rpc("listwalletdir")["wallets"]}
            self.rpc("loadwallet" if WALLET in existing else "createwallet", WALLET)
        self.miner = self.rpc("getnewaddress", wallet=True)
        if self.rpc("getbalance", wallet=True) < 1:
            self.rpc("generatetoaddress", 101, self.miner)

    def rpc(self, method, *params, wallet=False):
        auth = base64.b64encode(self.cookie.read_bytes()).decode()
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
        try:
            c.request("POST", f"/wallet/{WALLET}" if wallet else "/",
                      json.dumps({"id": 1, "method": method, "params": params}),
                      {"Authorization": "Basic " + auth, "Content-Type": "application/json"})
            reply = json.load(c.getresponse())
            if reply.get("error"):
                raise RPCError(reply["error"])
            return reply["result"]
        finally:
            c.close()

    def confirmed(self, txid):
        tx = self.rpc("getrawtransaction", txid, True)
        if not tx.get("confirmations", 0):
            self.rpc("generatetoaddress", 1, self.miner)
            tx = self.rpc("getrawtransaction", txid, True)
        if tx.get("confirmations", 0) < 1:
            raise RuntimeError("Waiting for confirmation")
        return self.rpc("getblockheader", tx["blockhash"])["height"]

    def fund(self, address):
        if not re.fullmatch(r"bcrt1q[0-9a-z]{58}", address):
            raise ValueError("Unexpected receive address")
        info = self.rpc("validateaddress", address)
        if not info.get("isvalid") or not info["scriptPubKey"].startswith("0020"):
            raise ValueError("Expected a regtest P2WSH lock")
        # The faucet's own send history survives restarts, even if interrupted after sendtoaddress.
        offset = 0
        while True:
            items = self.rpc("listtransactions", "*", 100, offset, wallet=True)
            found = [x for x in items if x.get("category") == "send" and x.get("address") == address]
            if found:
                txid = found[0]["txid"]
                break
            if len(items) < 100:
                txid = self.rpc("sendtoaddress", address, 0.0025, wallet=True)
                break
            offset += 100
        height = self.confirmed(txid)
        raw = self.rpc("getrawtransaction", txid, True)
        vout = next(o for o in raw["vout"] if o["scriptPubKey"]["hex"] == info["scriptPubKey"]
                    and round(o["value"] * SATOSHIS) == 250_000)
        if self.rpc("gettxout", txid, vout["n"]) is None:
            raise ValueError("That receive lock has already been spent")
        return f"~F|{address}|{txid}|{vout['n']}|{height}!"

    def submit(self, txid, raw):
        tx = self.rpc("decoderawtransaction", raw)
        if tx["txid"] != txid or len(tx["vin"]) != 1 or len(tx["vout"]) != 2:
            raise ValueError("Unexpected payment")
        try:
            existing = self.rpc("getrawtransaction", txid, False)
        except RPCError as e:
            if e.code != -5:
                raise
        else:
            if existing != raw:
                raise ValueError("Different witness for this payment")
            return f"~C|{txid}|{self.confirmed(txid)}!"
        verdict = self.rpc("testmempoolaccept", [raw])[0]
        if not verdict["allowed"]:
            raise ValueError(verdict.get("reject-reason", "Node rejected payment"))
        if self.rpc("sendrawtransaction", raw) != txid:
            raise RuntimeError("Unexpected node transaction ID")
        return f"~C|{txid}|{self.confirmed(txid)}!"


class Exchange:
    def __init__(self, passport, node, studio):
        self.passport, self.node, self.studio = passport, node, studio
        self.replies = {}
        self.last_sent = ("", 0)
        self.last_batch = None
        self.tx_parts = {}
        self.tx_key = None
        self.proof_seen = None
        self.proof_parts = {}
        self.proof_key = None

    def reply(self, key, create):
        if key not in self.replies:
            self.replies[key] = create()
        if self.last_sent[0] == key and time.monotonic() - self.last_sent[1] < 3:
            return
        reply = self.replies[key]
        for i in range(0, len(reply), 24):
            self.passport.tool("input_text", text=reply[i:i+24])
        self.last_sent = (key, time.monotonic())

    def read_usb(self):
        lines = self.passport.tool("get_logs", filter="BPQU2|", max_lines=100)["text"]
        records = re.findall(r"bitcoin_pq: BPQU2\|([a-f0-9]{16})\|(\d+)\|([^;\r\n]+);", lines)
        if records:
            batch = records[-1][:2]
            if batch != self.last_batch:
                self.studio.set(contact=time.time())
                payloads = [v.split("|") for session, num, v in records if (session,num)==batch]
                if self.dispatch(payloads):
                    self.last_batch = batch
        lines = self.passport.tool("get_logs", filter="SHRUSB|", max_lines=200)["text"]
        chunks = re.findall(r"(bitcoin_2|shrincs_signer)(?:[.:]+[a-zA-Z0-9_]+)*: SHRUSB\|([a-f0-9]{64})\|(\d+)\|(\d+)\|([a-f0-9]+);", lines)
        if chunks and chunks[-1][1] != self.proof_seen:
            sender, key, _, total, _ = chunks[-1]
            if self.proof_key != key:
                self.proof_parts.clear()
                self.proof_key = key
            parts = self.proof_parts
            parts.update({int(i):payload for app,digest,i,n,payload in chunks if app==sender and digest==key and n==total and 0 <= int(i) < int(total) <= 180})
            if 0 < len(parts) < int(total):
                self.studio.set(shr_receiving=[len(parts),int(total)])
            if 0 < int(total) <= 180 and set(parts)==set(range(int(total))):
                data = bytes.fromhex("".join(parts[i] for i in range(int(total))))
                if hashlib.sha256(data).hexdigest() != key:
                    raise ValueError("Incomplete SHRINCS proof")
                self.studio.shrincs(json.loads(data),("SHRINCS" if sender=="bitcoin_2" else "SHRINCS Signer")+" · USB")
                self.proof_seen = key
                self.studio.set(shr_receiving=None)
                print("SHRINCS proof checked.",flush=True)

    def dispatch(self, records):
        # The original USB format predates selectable levels and always signed at 64.
        tag = records[-1][0]
        level = 64
        if tag.startswith("L"):
            if tag not in ("L64", "L80") or any(row[0] != tag or len(row) < 2 for row in records):
                raise ValueError("Invalid Espresso profile")
            level = int(tag[1:])
            records = [row[1:] for row in records]
        def update(phase, **fields):
            fields.setdefault("level", level)
            self.studio.pq(phase, **fields)
        fields = records[-1]
        phase = fields[0]
        if phase == "PART":
            _, txid, _, count, _ = fields
            total = int(count)
            if not (re.fullmatch("[0-9a-f]{64}",txid) and 0 < total <= 128):
                raise ValueError("Invalid USB transaction header")
            if self.tx_key != (txid,total):
                self.tx_parts.clear()
                self.tx_key = (txid,total)
            parts = self.tx_parts
            for tag,k,i,n,data in records:
                if tag=="PART" and k==txid and n==count and 0<=int(i)<total and re.fullmatch("[0-9a-f]{2,240}",data):
                    parts[int(i)] = data
            if set(parts) != set(range(total)):
                update("transfer",received=len(parts),total=total)
                return False
            raw = "".join(parts[i] for i in range(total))
            def submit():
                update("validating")
                receipt = self.node.submit(txid,raw)
                height = int(receipt.rstrip("!").split("|")[-1])
                try:
                    fact = inspect_payment(self.node,raw,height)
                except (ValueError,OSError,RuntimeError,ImportError) as exc:
                    fact = dict(txid=txid,height=height,verified=None,verify_error=str(exc))
                update("confirmed",**fact)
                print(f"Payment confirmed in block {height}.",flush=True)
                return receipt
            self.reply("S"+txid,submit)
        elif phase == "FUND":
            address=fields[1]
            def fund():
                update("funding",address=address)
                receipt = self.node.fund(address)
                update("funded",deposit=250000,address=address,
                               deposit_height=int(receipt.rstrip("!").split("|")[-1]))
                return receipt
            self.reply("F"+address,fund)
        elif phase == "WELCOME":
            update("idle",level=None)
        elif phase == "RECEIVE":
            update("receive",address=fields[1])
        elif phase == "REVIEW":
            update("review",amount=int(fields[1]))
        elif phase == "PAUSED":
            update("paused",amount=int(fields[1]),trials=int(fields[2]),ms=int(fields[3]))
        elif phase == "SEARCH":
            update("signing",trials=int(fields[1]),ms=int(fields[2]))
        elif phase == "SIGNED":
            _,txid,ms,trials,vbytes = fields[:5]
            payment = dict(zip(("amount","fee","change"),map(int,fields[5:8]))) if len(fields)==8 else {}
            update("signed",txid=txid,ms=int(ms),trials=int(trials),vbytes=int(vbytes),**payment)
        elif phase == "CONFIRMED":
            # Reconnects fetch confirmation evidence from Core; a screen event alone cannot verify a spend.
            txid, height = fields[1], int(fields[2])
            if self.studio.state["pq"].get("height") != height or self.studio.state["pq"].get("txid") != txid:
                raw=self.node.rpc("getrawtransaction",txid,False)
                metrics = dict(ms=int(fields[3]),trials=int(fields[4])) if len(fields)==5 else {}
                update("confirmed",**inspect_payment(self.node,raw,height),**metrics)
        elif phase == "WALLET":
            self.studio.set(balance=int(fields[1]))
            if self.studio.state["pq"]["phase"] not in ("confirmed","funded") or self.studio.state["pq"].get("level") != level:
                update("wallet")
        return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sim", help="Hosted simulator address (physical Passport is the default)")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    STATE.mkdir(parents=True, exist_ok=True)
    lock = (STATE / ("simulator.lock" if args.sim else "companion.lock")).open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("Passport Demo Studio is already running.", flush=True)
        return
    binary = os.environ.get("BITCOIND") or shutil.which("bitcoind") or str(STATE / "bin/bitcoind")
    studio = Studio(STATE / "recorded-proofs")
    server = serve(studio,args.port)
    url = f"http://127.0.0.1:{args.port}/"
    print("Passport Demo Studio: "+url,flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    passport = None
    node = None
    error = ""
    last_ping = 0
    try:
        while True:
            try:
                if node is None:
                    node = Node(binary)
                if time.monotonic()-last_ping >= 3:
                    studio.set(height=node.rpc("getblockcount"))
                    if passport is not None:
                        passport.tool("get_version")
                        studio.set(contact=time.time())
                    last_ping=time.monotonic()
                if passport is None:
                    passport = Passport(args.sim)
                    passport.tool("connect")
                    exchange = Exchange(passport,node,studio)
                exchange.read_usb()
                if error:
                    studio.set(error="")
                error = ""
            except (ValueError,KeyError,RuntimeError,OSError,subprocess.SubprocessError) as e:
                if str(e)!=error:
                    print(f"Waiting: {e}",flush=True)
                    error=str(e)
                    studio.set(error=error[:240])
                if passport:
                    passport.close()
                    passport=None
                time.sleep(1)
            time.sleep(.30)
    finally:
        if passport: passport.close()
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
