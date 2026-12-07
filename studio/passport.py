"""One local Foundation SDK session for the duration of a recording."""
import base64
import io
import json
import os
from pathlib import Path
import subprocess

from PIL import Image


class Passport:
    def __init__(self, sim=None):
        sdk = Path(os.environ.get("FOUNDATION_SDK_ROOT", Path.home()/".foundation/sdk/current"))
        cmd = [str(sdk/"bin/foundation-passport-drive")]
        if sim:
            cmd += ["--sim="+sim]
        self.proc = subprocess.Popen(cmd+["mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, text=True)
        self.serial = 0
        self.request("initialize", {"protocolVersion":"2024-11-05","capabilities":{},
                                    "clientInfo":{"name":"Bitcoin PQ Companion","version":"1"}})
        self.send({"jsonrpc":"2.0","method":"notifications/initialized"})

    def send(self, packet):
        self.proc.stdin.write(json.dumps(packet)+"\n")
        self.proc.stdin.flush()

    def request(self, method, params):
        self.serial += 1
        self.send({"jsonrpc":"2.0","id":self.serial,"method":method,"params":params})
        for line in self.proc.stdout:
            reply=json.loads(line)
            if reply.get("id") == self.serial:
                if "error" in reply:
                    raise RuntimeError(reply["error"]["message"])
                return reply["result"]
        raise RuntimeError("Foundation SDK session closed")

    def tool(self, name, **args):
        result=self.request("tools/call",{"name":name,"arguments":args})
        if result.get("isError"):
            raise RuntimeError(str(result.get("content",[]))[:300])
        return result["content"][0]

    def screen(self):
        item=self.tool("screenshot")
        if item["type"] != "image":
            raise RuntimeError("Passport screen unavailable")
        with Image.open(io.BytesIO(base64.b64decode(item["data"]))) as im:
            return im.convert("RGB")

    def close(self):
        self.proc.terminate()
        self.proc.wait(timeout=5)
