#!/usr/bin/env python3
"""Sends Wazuh findings, agent status and vulnerabilities to Nigran SOC.

Runs next to Wazuh and only makes outbound HTTPS calls, so nothing in Wazuh has to be opened to the
internet and its passwords never leave this machine. Needs Python 3.9 or later and no packages.
Works with Wazuh 5.x (findings) and 4.8 or later (alerts).
"""
import base64
import hashlib
import json
import logging
import os
import signal
import ssl
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone

VERSION = "1.0.0"
PAGE = 500
MAX_ITEMS = 200
MAX_BYTES = 2_500_000
OVERLAP = timedelta(minutes=15)  # a finding keeps its event's time, so it can appear behind the cursor
log = logging.getLogger("nigran")
stopping = threading.Event()


class Problem(Exception):
    """An expected failure, with a message worth showing to a person."""


class Refused(Problem):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def setting(name, default=None):
    value = os.environ.get(name, default)
    if value is None or value == "":
        sys.exit(f"{name} is not set. See nigran-connector.env.example.")
    return value


class Http:
    def __init__(self, name, base, ca=None, headers=None):
        self.name, self.base, self.headers = name, base.rstrip("/"), headers or {}
        host = urllib.request.urlparse(self.base)
        if host.scheme != "https" and host.hostname not in ("localhost", "127.0.0.1", "::1"):
            sys.exit(f"{name}: use an https:// address, because credentials are sent to it.")
        self.context = ssl.create_default_context(cafile=ca or None) if host.scheme == "https" else None
        if self.context and ca:
            # Python 3.13+ also rejects private CAs that lack the key usage extension, which many self-made ones do.
            # This drops only that format rule: the certificate chain and the host name are still checked.
            self.context.verify_flags &= ~ssl.VERIFY_X509_STRICT

    def call(self, method, path, body=None, headers=None, timeout=60):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(self.base + path, data=data, method=method, headers={
            "content-type": "application/json", "user-agent": f"nigran-connector/{VERSION}", **self.headers, **(headers or {})})
        try:
            with urllib.request.urlopen(request, timeout=timeout, context=self.context) as response:
                return json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as error:
            detail = error.read(400).decode("utf-8", "replace")
            raise Refused(error.code, f"{self.name} answered {error.code}: {detail}") from None
        except (urllib.error.URLError, OSError, ValueError) as error:
            raise Problem(f"Can't reach {self.name}: {getattr(error, 'reason', error)}") from None


def basic(user, password):
    return {"authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


def parse_time(text):
    """Reads Wazuh's timestamps, which can carry nine decimal places and +0000 offsets."""
    text = text.strip().replace("Z", "+00:00")
    if len(text) > 5 and text[-5] in "+-" and ":" not in text[-5:]:
        text = text[:-2] + ":" + text[-2:]
    head, dot, rest = text.partition(".")
    if dot:
        digits = "".join(c for c in rest[: next((i for i, c in enumerate(rest) if c in "+-"), len(rest))])
        text = f"{head}.{digits[:6].ljust(6, '0')}{rest[len(digits):]}"
    value = datetime.fromisoformat(text)
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def iso(value):
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class State:
    """The read position. Saved only after Nigran has confirmed a batch, so a crash repeats work and never loses it."""

    def __init__(self, path, backfill_hours):
        self.path, self.cursor, self.seen = path, datetime.now(timezone.utc) - timedelta(hours=backfill_hours), {}
        try:
            with open(path, encoding="utf-8") as f:
                saved = json.load(f)
            self.cursor = parse_time(saved["cursor"])
            self.seen = {k: parse_time(v) for k, v in saved["seen"].items()}
        except FileNotFoundError:
            pass
        except (ValueError, KeyError) as error:
            log.warning("Ignoring an unreadable state file (%s). Nigran drops any repeats.", error)

    def done(self, hits):
        for hit_id, when in hits:
            self.seen[hit_id] = when
            self.cursor = max(self.cursor, when)
        # A clock running fast must not push the cursor past events that are still to come.
        self.cursor = min(self.cursor, datetime.now(timezone.utc))
        self.seen = {k: v for k, v in self.seen.items() if v >= self.cursor - OVERLAP}
        folder = os.path.dirname(self.path) or "."
        fd, temp = tempfile.mkstemp(dir=folder)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"cursor": iso(self.cursor), "seen": {k: iso(v) for k, v in self.seen.items()}}, f)
        os.replace(temp, self.path)


class Connector:
    def __init__(self):
        self.interval = max(5, int(setting("INTERVAL_SECONDS", "30")))
        self.vulnerability_interval = max(600, int(setting("VULNERABILITY_INTERVAL_SECONDS", "21600")))
        self.nigran = Http("Nigran", setting("NIGRAN_URL"), headers={"authorization": f"Bearer {setting('NIGRAN_TOKEN')}"})
        self.indexer = Http("the Wazuh indexer", setting("INDEXER_URL", "https://localhost:9200"), os.environ.get("INDEXER_CA"),
                            basic(setting("INDEXER_USER"), setting("INDEXER_PASSWORD")))
        self.manager = Http("the Wazuh manager API", setting("MANAGER_URL", "https://localhost:55000"), os.environ.get("MANAGER_CA"))
        self.manager_login = basic(setting("MANAGER_USER"), setting("MANAGER_PASSWORD"))
        self.state = State(setting("STATE_FILE", "/var/lib/nigran-connector/state.json"), float(setting("BACKFILL_HOURS", "24")))
        self.token, self.wazuh_version, self.next_vulnerabilities, self.vulnerability_digest = None, None, 0.0, None
        self.rejected = 0

    # Nigran

    def push(self, kind, items, **extra):
        body = {"kind": kind, "items": items, "interval_seconds": self.interval, "version": VERSION, **extra}
        if self.wazuh_version:
            body["wazuh_version"] = self.wazuh_version
        return self.nigran.call("POST", "/api/ingest", body)

    # Wazuh manager

    def manager_get(self, path):
        for attempt in (1, 2):
            if not self.token:
                self.token = self.manager.call("POST", "/security/user/authenticate", headers=self.manager_login)["data"]["token"]
            try:
                return self.manager.call("GET", path, headers={"authorization": f"Bearer {self.token}"})
            except Refused as error:
                self.token = None  # tokens expire after 15 minutes
                if error.status != 401 or attempt == 2:
                    raise

    def send_agents(self):
        self.wazuh_version = str(self.manager_get("/")["data"].get("api_version", "")) or None
        agents, total = [], 1
        while len(agents) < total:
            data = self.manager_get(f"/agents?limit=500&offset={len(agents)}&sort=%2Bid")["data"]
            if not data["affected_items"]:
                break
            agents += data["affected_items"]
            total = data["total_affected_items"]
        # In 4.x, agent 000 is the manager's own entry.
        agents = [a for a in agents if a.get("id") != "000"][:2000]
        self.push("agents", agents, complete=True)
        return len(agents)

    # Wazuh indexer

    def index_pattern(self):
        chosen = os.environ.get("INDEX_PATTERN")
        if chosen:
            return chosen
        return "wazuh-alerts-4.x-*" if (self.wazuh_version or "").lstrip("v").startswith("4.") else "wazuh-findings-v5-*"

    def search(self, index, body, query=""):
        return self.indexer.call("POST", f"/{index}/_search?ignore_unavailable=true&allow_no_indices=true{query}", body)

    def pages(self):
        """Yields pages of hits not sent yet, oldest first."""
        lower, skip = iso(self.state.cursor - OVERLAP), 0
        while not stopping.is_set():
            hits = self.search(self.index_pattern(), {
                "size": PAGE, "from": skip, "query": {"range": {"@timestamp": {"gte": lower}}},
                "sort": [{"@timestamp": {"order": "asc", "unmapped_type": "date"}}]})["hits"]["hits"]
            if hits:
                yield [(h, parse_time(h["_source"]["@timestamp"])) for h in hits if h["_id"] not in self.state.seen]
            if len(hits) < PAGE:
                return
            last = hits[-1]["_source"]["@timestamp"]
            # Start the next page at the last time seen, not after it: several findings can share a timestamp.
            if last == lower:
                skip += PAGE
                if skip + PAGE > 10_000:
                    raise Problem("More than 10,000 findings share one timestamp, so they can't all be read.")
            else:
                lower, skip = last, 0

    def send_findings(self):
        sent = 0
        for page in self.pages():
            batch, size = [], 0
            for hit, when in page:
                item = {"_id": hit["_id"], "_index": hit.get("_index"), "_source": hit["_source"]}
                weight = len(json.dumps(item))
                if weight > MAX_BYTES:
                    log.warning("Skipping finding %s: it is too large to send.", hit["_id"])
                    self.state.done([(hit["_id"], when)])
                    continue
                if batch and (len(batch) >= MAX_ITEMS or size + weight > MAX_BYTES):
                    sent += self.send_batch(batch)
                    batch, size = [], 0
                batch.append((item, when))
                size += weight
            if batch:
                sent += self.send_batch(batch)
        return sent

    def send_batch(self, batch):
        result = self.push("events", [item for item, _ in batch])
        self.rejected += result.get("rejected", 0)
        self.state.done([(item["_id"], when) for item, when in batch])
        return result.get("stored", 0)

    def send_vulnerabilities(self):
        sync, digest, total = uuid.uuid4().hex, hashlib.sha256(), 0
        page = self.search("wazuh-states-vulnerabilities*", {"size": 1000, "sort": ["_doc"]}, "&scroll=2m")
        scroll, pages = page.get("_scroll_id"), []
        while page["hits"]["hits"]:
            pages.append([{"_id": h["_id"], "_source": h["_source"]} for h in page["hits"]["hits"]])
            total += len(pages[-1])
            digest.update("".join(sorted(h["_id"] for h in pages[-1])).encode())
            if stopping.is_set() or not scroll:
                break
            page = self.indexer.call("POST", "/_search/scroll", {"scroll": "2m", "scroll_id": scroll})
            scroll = page.get("_scroll_id", scroll)
        if scroll:
            try:
                self.indexer.call("DELETE", "/_search/scroll", {"scroll_id": [scroll]})
            except Problem:
                pass  # it expires by itself
        if stopping.is_set():
            return 0
        chunks = [p[i:i + 500] for p in pages for i in range(0, len(p), 500)] or [[]]
        for n, chunk in enumerate(chunks):
            # Only the last push is marked complete. Nigran then closes whatever this scan no longer lists.
            self.push("vulnerabilities", chunk, sync_id=sync, complete=n == len(chunks) - 1)
        return total

    def cycle(self):
        """One round. A failure in one part is reported and doesn't stop the others."""
        errors, summary = [], {}
        steps = [("agents", self.send_agents), ("findings", self.send_findings)]
        if time.monotonic() >= self.next_vulnerabilities:
            steps.append(("vulnerabilities", self.send_vulnerabilities))
        for name, step in steps:
            try:
                summary[name] = step()
                if name == "vulnerabilities":
                    self.next_vulnerabilities = time.monotonic() + self.vulnerability_interval
            except (Problem, KeyError, TypeError, ValueError) as error:
                message = str(error) if isinstance(error, Problem) else f"Unexpected answer while reading {name}: {error!r}"
                log.error("%s", message)
                errors.append(message)
        if self.rejected:
            errors.append(f"{self.rejected} findings had a format Nigran couldn't read.")
            self.rejected = 0
        # The report never includes a password or token: errors hold only the address asked and its answer.
        self.push("heartbeat", [], error=". ".join(dict.fromkeys(errors))[:500] or None)
        return summary, errors

    def run(self, once=False):
        failures = 0
        while not stopping.is_set():
            started = time.monotonic()
            try:
                summary, errors = self.cycle()
                log.info("Sent %s", ", ".join(f"{v} {k}" for k, v in summary.items()) or "nothing")
                failures = failures + 1 if errors else 0
            except Problem as error:
                log.error("%s", error)
                errors, failures = [str(error)], failures + 1
            if once:
                return 1 if errors else 0
            wait = min(900, self.interval * 2 ** min(failures, 5)) if failures else self.interval
            stopping.wait(max(1, wait - (time.monotonic() - started)))
        return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: stopping.set())
    sys.exit(Connector().run(once="--once" in sys.argv))
