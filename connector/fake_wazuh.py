"""A stand-in for Wazuh's indexer and manager API, for tests only. It is never deployed.

It implements just the calls the connector makes, in the shapes Wazuh's documentation describes.
Passing against it proves the connector's logic. It does not prove it works with your Wazuh server.
"""
import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeWazuh:
    def __init__(self, context=None, version="v5.0.0"):
        self.findings, self.agents, self.vulnerabilities = [], [], []
        self.version, self.down, self.searches, self.logins, self.expire = version, False, [], 0, False
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def answer(self, body, status=200):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def handle_any(self):
                body = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}")
                auth, basic = self.headers.get("authorization", ""), "Basic " + base64.b64encode(b"reader:secret").decode()
                if outer.down:
                    return self.answer({"error": "down"}, 503)
                if self.path == "/security/user/authenticate":
                    outer.logins += 1
                    return self.answer({"data": {"token": "jwt"}}) if auth == basic else self.answer({}, 401)
                if "/_search" in self.path:
                    if auth != basic:
                        return self.answer({}, 401)
                    return self.answer(outer.search(self.path, body))
                if auth != "Bearer jwt" or outer.expire:
                    outer.expire = False
                    return self.answer({}, 401)
                if self.path == "/":
                    return self.answer({"data": {"title": "Wazuh API REST", "api_version": outer.version}})
                if self.path.startswith("/agents"):
                    return self.answer({"data": {"affected_items": outer.agents, "total_affected_items": len(outer.agents)}, "error": 0})
                return self.answer({}, 404)

            do_GET = do_POST = do_DELETE = handle_any

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if context:
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.url = f"{'https' if context else 'http'}://localhost:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def search(self, path, body):
        if path.startswith("/_search/scroll"):
            return {"_scroll_id": "s", "hits": {"hits": []}}
        if "vulnerabilities" in path:
            return {"_scroll_id": "s", "hits": {"hits": self.vulnerabilities}}
        self.searches.append(path.split("/")[1])
        lower = body["query"]["range"]["@timestamp"]["gte"][:26].rstrip("Z")
        hits = sorted((f for f in self.findings if f["_source"]["@timestamp"][:26].rstrip("Z") >= lower), key=lambda f: f["_source"]["@timestamp"])
        return {"hits": {"hits": hits[body.get("from", 0):][:body["size"]]}}


def finding(n, when, **over):
    source = {
        "@timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.%f") + "123Z",
        "event": {"action": "authentication-failure", "outcome": "failure", "category": ["authentication"]},
        "message": f"Failed password for invalid user admin from 203.0.113.77 port {40000 + n % 9000} ssh2",
        "source": {"ip": "203.0.113.77", "port": 40000 + n % 9000}, "user": {"name": "admin"}, "process": {"name": "sshd"},
        "wazuh": {"agent": {"id": "001", "name": "ubuntu-lab"}, "integration": {"name": "system-auth", "category": "system-activity"},
                  "rule": {"id": "42532ad3-3951-57ee-a3a3-bc6a1b9e6e72", "title": "Failed authentication attempt - admin", "level": "low",
                           "mitre": {"technique": {"id": ["T1110"]}}}},
    }
    source.update(over)
    return {"_index": ".ds-wazuh-findings-v5-system-activity-000001", "_id": f"finding-{n}", "_source": source}
