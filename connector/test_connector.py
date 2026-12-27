"""Run with: python3 -m unittest discover connector"""
import json
import os
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import nigran_connector as nc
from fake_wazuh import FakeWazuh, finding


class FakeNigran:
    def __init__(self):
        self.pushes, self.fail = [], 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                status = 503 if outer.fail and body["kind"] == "events" else 200
                if status == 503:
                    outer.fail -= 1
                else:
                    outer.pushes.append(body)
                data = json.dumps({"stored": len(body["items"]), "rejected": 0}).encode()
                self.send_response(status)
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://localhost:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def ids(self):
        return [i["_id"] for p in self.pushes if p["kind"] == "events" for i in p["items"]]


class ConnectorTest(unittest.TestCase):
    def setUp(self):
        self.wazuh, self.nigran = FakeWazuh(), FakeNigran()
        self.folder = tempfile.TemporaryDirectory()
        os.environ.update(NIGRAN_URL=self.nigran.url, NIGRAN_TOKEN="t", INDEXER_URL=self.wazuh.url, MANAGER_URL=self.wazuh.url, INDEXER_USER="reader",
                          INDEXER_PASSWORD="secret", MANAGER_USER="reader", MANAGER_PASSWORD="secret", STATE_FILE=f"{self.folder.name}/state.json")
        self.now = datetime.now(timezone.utc)

    def tearDown(self):
        for s in (self.wazuh.server, self.nigran.server):
            s.shutdown()
            s.server_close()
        self.folder.cleanup()

    def test_sends_everything_once_even_with_many_shared_timestamps(self):
        same = self.now - timedelta(hours=1)
        self.wazuh.findings = [finding(n, same) for n in range(1300)] + [finding(2000 + n, self.now - timedelta(seconds=900 - n)) for n in range(700)]
        connector = nc.Connector()
        connector.cycle()
        connector.cycle()
        self.assertEqual(len(self.nigran.ids()), 2000)
        self.assertEqual(len(set(self.nigran.ids())), 2000)
        self.assertLessEqual(max(len(p["items"]) for p in self.nigran.pushes), 200)

    def test_restart_resumes_and_late_findings_are_caught(self):
        self.wazuh.findings = [finding(1, self.now - timedelta(minutes=5))]
        nc.Connector().cycle()
        self.wazuh.findings.append(finding(2, self.now - timedelta(minutes=8)))
        nc.Connector().cycle()
        self.assertEqual(self.nigran.ids(), ["finding-1", "finding-2"])

    def test_a_failed_send_is_retried_not_skipped(self):
        self.wazuh.findings = [finding(1, self.now - timedelta(minutes=5))]
        self.nigran.fail = 1
        connector = nc.Connector()
        _, errors = connector.cycle()
        self.assertIn("503", errors[0])
        connector.cycle()
        self.assertEqual(self.nigran.ids(), ["finding-1"])

    def test_reports_wazuh_being_down_without_leaking_the_password(self):
        self.wazuh.down = True
        nc.Connector().cycle()
        report = self.nigran.pushes[-1]
        self.assertEqual(report["kind"], "heartbeat")
        self.assertIn("503", report["error"])
        self.assertNotIn("secret", json.dumps(self.nigran.pushes))

    def test_logs_in_again_when_the_token_expires(self):
        connector = nc.Connector()
        connector.cycle()
        self.wazuh.expire = True
        _, errors = connector.cycle()
        self.assertEqual((errors, self.wazuh.logins), ([], 2))

    def test_reads_the_right_index_for_each_version(self):
        nc.Connector().cycle()
        self.wazuh.version = "4.14.12"
        nc.Connector().cycle()
        self.assertEqual(self.wazuh.searches, ["wazuh-findings-v5-*", "wazuh-alerts-4.x-*"])

    def test_vulnerability_scan_ends_complete_and_skips_the_4x_manager_entry(self):
        self.wazuh.vulnerabilities = [{"_id": str(n), "_source": {}} for n in range(700)]
        self.wazuh.agents = [{"id": "000", "name": "manager"}, {"id": "001", "name": "a"}]
        nc.Connector().cycle()
        scans = [p for p in self.nigran.pushes if p["kind"] == "vulnerabilities"]
        self.assertEqual([(len(p["items"]), p["complete"]) for p in scans], [(500, False), (200, True)])
        self.assertEqual([a["id"] for p in self.nigran.pushes if p["kind"] == "agents" for a in p["items"]], ["001"])

    def test_parses_wazuh_timestamps(self):
        for text in ("2026-10-13T16:01:29.016482913Z", "2026-10-13T16:01:29.016+0000", "2026-10-13T21:01:29.016482+05:00"):
            self.assertEqual(nc.parse_time(text).replace(microsecond=0), datetime(2026, 10, 13, 16, 1, 29, tzinfo=timezone.utc))

    def test_refuses_to_send_credentials_over_plain_http(self):
        with self.assertRaises(SystemExit):
            nc.Http("Nigran", "http://nigran.example")


if __name__ == "__main__":
    unittest.main()
