import { expect, it } from "vitest";
import { parseLogs } from "@/core/parsers";

const now = new Date("2027-01-02T00:00:00Z");
it("parses sshd failures, including invalid users, and rolls the year back", () => {
  const { events } = parseLogs("Dec 31 23:59:01 srv sshd[12]: Failed password for invalid user admin from 192.0.2.5 port 22 ssh2", now);
  expect(events[0]).toMatchObject({ action: "login_failure", user_name: "admin", src_ip: "192.0.2.5", host: "srv", ts: "2026-12-31T23:59:01.000Z" });
});
it("parses accepted keys, sudo and ISO timestamps", () => {
  const { events } = parseLogs([
    "2026-12-31T10:00:00+05:00 srv sshd[1]: Accepted publickey for bob from 2001:db8::1 port 9 ssh2",
    "Dec 31 10:00:00 srv sudo:  bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls",
    "Dec 31 10:00:00 srv sudo:  eve : user NOT in sudoers ; TTY=pts/0 ; COMMAND=/bin/sh",
  ].join("\n"), now);
  expect(events.map((e) => [e.action, e.user_name])).toEqual([["login_success", "bob"], ["privilege_change", "bob"], ["access_denied", "eve"]]);
  expect(events[0].ts).toBe("2026-12-31T05:00:00.000Z");
});
it("parses access logs with a time zone", () => {
  const { events } = parseLogs('192.0.2.7 - - [31/Dec/2026:10:00:00 +0500] "GET /x?id=1 HTTP/1.1" 200 12 "-" "curl"', now);
  expect(events[0]).toMatchObject({ source: "web", src_ip: "192.0.2.7", ts: "2026-12-31T05:00:00.000Z" });
});
it("counts what it cannot read and survives hostile JSON", () => {
  const r = parseLogs('garbage\n{bad\n{"ts":"2026-12-31","action":"__proto__","dest_port":99999999,"message":5}\n\n', now);
  expect(r).toMatchObject({ skipped: 2, total: 3 });
  expect(r.events[0]).toMatchObject({ action: "other", dest_port: null });
});
