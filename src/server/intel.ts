import "server-only";
import { isIP } from "node:net";
import type pg from "pg";
import { ApiError } from "@/core/types";
import { one, transaction } from "./db";

export type Reputation = {
  provider: "virustotal" | "abuseipdb"; score: number; summary: string; details: [string, string][]; link: string; fetched_at?: string;
};
export type ProviderState = Reputation | { provider: Reputation["provider"]; unavailable: string };

const HASH = /^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/;
const DOMAIN = /^([a-z0-9_-]+\.)+[a-z][a-z0-9-]+$/;

export function kindOf(value: string): "ip" | "domain" | "hash" | null {
  return isIP(value) ? "ip" : HASH.test(value) ? "hash" : DOMAIN.test(value) ? "domain" : null;
}

/** Private, reserved and documentation addresses mean nothing to outside services, and naming them leaks your network. */
export function isPublicIp(ip: string) {
  if (isIP(ip) === 6) return /^[23]/i.test(ip) && !/^2001:0?db8:/i.test(ip);
  const [a, b, c] = ip.split(".").map(Number);
  return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b < 32)
    || (a === 192 && b === 168) || (a === 192 && b === 0 && (c === 0 || c === 2)) || (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) || (a === 203 && b === 0 && c === 113));
}

const LIMITS = { virustotal: { minute: 4, day: 500 }, abuseipdb: { minute: 60, day: 1000 } };

/** Counts calls in the database, because every server instance shares the same quota. */
async function spend(pool: pg.Pool, provider: Reputation["provider"]) {
  return transaction(pool, async (tx) => {
    await tx.query("select pg_advisory_xact_lock(hashtext($1))", [`intel:${provider}`]);
    const used = await one<{ minute: number; day: number }>(tx,
      `select count(*) filter (where called_at > now() - interval '1 minute') as minute, count(*) as day
       from intel_calls where provider = $1 and called_at >= date_trunc('day', now() at time zone 'utc') at time zone 'utc'`, [provider]);
    if (used!.minute >= LIMITS[provider].minute) return "The per-minute limit is used up. Try again in a minute.";
    if (used!.day >= LIMITS[provider].day) return "Today's free lookups are used up. They reset at midnight UTC.";
    await tx.query("insert into intel_calls (provider) values ($1)", [provider]);
    return null;
  });
}

async function get(url: string, headers: Record<string, string>, fetcher: typeof fetch) {
  const res = await fetcher(url, { headers: { accept: "application/json", ...headers }, cache: "no-store", signal: AbortSignal.timeout(10_000) });
  if (res.status === 404) return null;
  if (res.status === 401 || res.status === 403) throw new Error("The API key was refused.");
  if (res.status === 429) throw new Error("The service says its limit is used up. Try again later.");
  if (!res.ok) throw new Error(`The service answered with error ${res.status}.`);
  return res.json();
}

async function virustotal(value: string, kind: "ip" | "domain" | "hash", key: string, f: typeof fetch): Promise<Reputation> {
  const [api, page] = { ip: ["ip_addresses", "ip-address"], domain: ["domains", "domain"], hash: ["files", "file"] }[kind];
  const link = `https://www.virustotal.com/gui/${page}/${encodeURIComponent(value)}`;
  const data = (await get(`https://www.virustotal.com/api/v3/${api}/${encodeURIComponent(value)}`, { "x-apikey": key }, f))?.data?.attributes;
  if (!data) return { provider: "virustotal", score: 0, summary: "VirusTotal has no record of this.", details: [], link };
  const s = data.last_analysis_stats ?? {}, bad = Number(s.malicious) || 0, odd = Number(s.suspicious) || 0;
  const total = bad + odd + (Number(s.harmless) || 0) + (Number(s.undetected) || 0);
  const details: [string, string][] = [["Suspicious", String(odd)]];
  if (data.country) details.push(["Country", String(data.country)]);
  if (data.as_owner) details.push(["Network", String(data.as_owner)]);
  if (data.meaningful_name) details.push(["File name", String(data.meaningful_name)]);
  // Two or three engines are often wrong together, so confidence climbs with the number that agree.
  return { provider: "virustotal", score: Math.min(100, bad * 12 + odd * 4), summary: `${bad} of ${total} security vendors call this malicious.`, details, link };
}

async function abuseipdb(value: string, key: string, f: typeof fetch): Promise<Reputation> {
  const d = (await get(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(value)}&maxAgeInDays=90`, { Key: key }, f))?.data;
  if (!d) throw new Error("The service sent an empty answer.");
  const details: [string, string][] = [];
  if (d.countryCode) details.push(["Country", String(d.countryCode)]);
  if (d.isp) details.push(["Provider", String(d.isp)]);
  if (d.usageType) details.push(["Use", String(d.usageType)]);
  if (d.isTor) details.push(["Tor", "Yes"]);
  return {
    provider: "abuseipdb", score: Math.max(0, Math.min(100, Number(d.abuseConfidenceScore) || 0)),
    summary: `Reported ${Number(d.totalReports) || 0} times in the last 90 days.`, details, link: `https://www.abuseipdb.com/check/${encodeURIComponent(value)}`,
  };
}

/** Answers from the cache when it can. With allowCalls it asks the service, within its published limits. */
export async function reputation(pool: pg.Pool, value: string, allowCalls: boolean, f: typeof fetch = fetch): Promise<ProviderState[]> {
  const kind = kindOf(value);
  if (!kind) throw new ApiError(400, "Enter an IP address, a domain or a file hash.");
  const providers: Reputation["provider"][] = kind === "ip" ? ["abuseipdb", "virustotal"] : ["virustotal"];
  if (kind === "ip" && !isPublicIp(value)) return providers.map((provider) => ({ provider, unavailable: "This is a private or reserved address, so outside services know nothing about it." }));
  return Promise.all(providers.map(async (provider): Promise<ProviderState> => {
    const cached = await one<{ result: Reputation; fetched_at: string }>(pool,
      "select result, fetched_at from intel_cache where provider = $1 and value = $2 and fetched_at > now() - interval '24 hours'", [provider, value]);
    if (cached) return { ...cached.result, fetched_at: cached.fetched_at };
    const key = provider === "virustotal" ? process.env.VIRUSTOTAL_API_KEY : process.env.ABUSEIPDB_API_KEY;
    if (!key) return { provider, unavailable: "No API key is set up for this service." };
    if (!allowCalls) return { provider, unavailable: "Not checked in the last day." };
    try {
      const refused = await spend(pool, provider);
      if (refused) return { provider, unavailable: refused };
      const result = provider === "virustotal" ? await virustotal(value, kind, key, f) : await abuseipdb(value, key, f);
      await pool.query("insert into intel_cache (provider, value, result) values ($1,$2,$3) on conflict (provider, value) do update set result = excluded.result, fetched_at = now()", [provider, value, JSON.stringify(result)]);
      return { ...result, fetched_at: new Date().toISOString() };
    } catch (e) {
      console.error("Threat intelligence", provider, e instanceof Error ? e.message : e);
      return { provider, unavailable: e instanceof Error && e.name === "Error" ? e.message : "The service didn't answer. Try again shortly." };
    }
  }));
}
