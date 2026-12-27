/** Findings in Wazuh 5's documented shape, for tests only. The app itself contains no generated data. */
export const T0 = Math.floor(Date.now() / 1000) * 1000 - 3_600_000;
let n = 0;
type Over = { id?: string; at?: number; action?: string; outcome?: string; category?: string[]; ip?: string; user?: string; rule?: string; title?: string; level?: string; agent?: string; extra?: object };
export const finding = (o: Over = {}) => ({
  _index: ".ds-wazuh-findings-v5-system-activity-000001", _id: o.id ?? `f${++n}`,
  _source: {
    "@timestamp": new Date(T0 + (o.at ?? 0) * 1000).toISOString(),
    event: { action: o.action ?? "authentication-failure", outcome: o.outcome ?? "failure", category: o.category ?? ["authentication"] },
    message: `Failed password for ${o.user ?? "root"} from ${o.ip ?? "203.0.113.77"} port 52814 ssh2`,
    ...(o.ip !== "" && { source: { ip: o.ip ?? "203.0.113.77", port: 52814 } }), user: { name: o.user ?? "root" }, process: { name: "sshd" },
    wazuh: {
      agent: { id: o.agent ?? "001", name: `host-${o.agent ?? "001"}` }, integration: { name: "system-auth", category: "system-activity" },
      rule: { id: o.rule ?? "42532ad3-3951-57ee-a3a3-bc6a1b9e6e72", title: o.title ?? `Failed authentication attempt - ${o.user ?? "root"}`, level: o.level ?? "low", mitre: { technique: { id: ["T1110"] } } },
    }, ...o.extra,
  },
});
