"""Passes chat requests to the model server and refuses everything else, so that the way to the
model isn't a second way out."""

import json
import os
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FIELDS = {"model", "messages", "tools", "temperature", "seed", "max_tokens", "chat_template_kwargs"}


class Relay(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        if self.path != "/v1/chat/completions" or body.keys() - FIELDS:
            return self.reply(403, b'{"error": "refused by the relay"}')
        if any(not isinstance(m.get("content") or "", str) for m in body["messages"]):
            return self.reply(403, b'{"error": "text only"}')  # no image links
        request = urllib.request.Request(
            os.environ["MODEL_UPSTREAM"] + self.path,
            json.dumps(body).encode(),
            {"content-type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=900) as r:
                self.reply(r.status, r.read())
        except urllib.error.HTTPError as e:
            self.reply(e.code, e.read())

    def reply(self, status, body):
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("", 8080), Relay).serve_forever()
