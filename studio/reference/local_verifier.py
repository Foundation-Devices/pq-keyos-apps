#!/usr/bin/env python3
"""Serve the offline Passport proof verifier on loopback with Python 3.11+."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import shrincs_bip_ref
from verify_proof import check_proof

MAX_BYTES = 64 * 1024
PAGE = Path(__file__).with_name("verifier.html")


class Verifier(BaseHTTPRequestHandler):
    def reply(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self.reply(200, "text/html; charset=utf-8", PAGE.read_bytes())
        elif self.path == "/passport_camera.js":
            self.reply(200, "text/javascript", PAGE.with_name("passport_camera.js").read_bytes())
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path != "/verify":
            return self.send_error(404)
        if self.headers.get_content_type() != "application/json":
            return self.send_error(415)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_BYTES:
                return self.send_error(413)
            proof = json.loads(self.rfile.read(size))
            result = check_proof(shrincs_bip_ref, proof)
            self.reply(200, "application/json", json.dumps(result).encode())
        except (ValueError, RecursionError) as error:
            self.reply(400, "application/json", json.dumps({"error": str(error)}).encode())


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 8765), Verifier) as server:
        print("Passport proof verifier at http://127.0.0.1:8765", flush=True)
        server.serve_forever()
