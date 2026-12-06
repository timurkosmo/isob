#!/usr/bin/env python3
# Пример приёмника webhook ИСОБ на межсетевом экране.
# Проверяет подпись X-ISOB-Signature и блокирует IP из оповещения
# через nftables на время таймаута set-а.
#
# Подготовка nftables (один раз):
#   nft add set inet filter isob_block '{ type ipv4_addr; flags timeout; timeout 1h; }'
#   nft add rule inet filter input ip saddr @isob_block drop
#
# В канале ИСОБ: тип Webhook, URL http://<этот сервер>:9000/, тот же секрет HMAC,
# фильтр критичности - критичные и высокие.
import hashlib
import hmac
import ipaddress
import json
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

SECRET = b"<секрет HMAC из настроек канала>"
NEVER_BLOCK = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "192.168.0.0/16", "127.0.0.0/8")]


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        expected = "sha256=" + hmac.new(SECRET, body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, self.headers.get("X-ISOB-Signature", "")):
            return self.reply(403, {"ok": False, "error": "bad signature"})

        alert = json.loads(body).get("data", {}).get("alert") or {}
        ip = alert.get("ip")
        if alert.get("severity") in ("critical", "high") and ip:
            addr = ipaddress.ip_address(ip)
            if any(addr in net for net in NEVER_BLOCK):
                return self.reply(200, {"ok": True, "skipped": "whitelisted"})
            subprocess.run(["nft", "add", "element", "inet", "filter", "isob_block",
                            "{ %s }" % addr], check=False)
            return self.reply(200, {"ok": True, "blocked": ip})
        self.reply(200, {"ok": True})

    def reply(self, code, data):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())


HTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
