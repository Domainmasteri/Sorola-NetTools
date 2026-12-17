import { canonicalHost, canonicalUrl } from "./urls.js";
import { boundedText } from "./io.js";

export const POLICY_KEY = "policy/v1.json";
const MAX_POLICY = 512 * 1024;
const MAX_RULES = 5000;

export async function readPolicy(bucket) {
  const blob = await bucket.get(POLICY_KEY);
  if (!blob?.body || blob.size > MAX_POLICY) throw new Error("policy_missing_or_large");
  const doc = JSON.parse(await boundedText(blob.body, MAX_POLICY));
  if (doc?.version !== 1 || !Array.isArray(doc.urls) ||
      !Array.isArray(doc.hosts) || !Array.isArray(doc.sha256) ||
      doc.urls.length + doc.hosts.length + doc.sha256.length > MAX_RULES) throw new Error("policy_schema");
  const urls = new Set(), hosts = new Set(), subtrees = new Set(), hashes = new Set();
  for (const raw of doc.urls) {
    const target = canonicalUrl(raw);
    if (!target) throw new Error("policy_url");
    urls.add(target.url);
  }
  for (const entry of doc.hosts) {
    if (!entry || typeof entry.subdomains !== "boolean") throw new Error("policy_host");
    const host = canonicalHost(entry.host);
    if (!host) throw new Error("policy_host");
    (entry.subdomains ? subtrees : hosts).add(host);
  }
  for (const hash of doc.sha256) {
    if (typeof hash !== "string" || !/^[a-f0-9]{64}$/i.test(hash)) throw new Error("policy_hash");
    hashes.add(hash.toLowerCase());
  }
  return { urls, hosts, subtrees, hashes };
}

export function policyMatchesUrl(policy, target) {
  if (policy.urls.has(target.url) || policy.hosts.has(target.host)) return true;
  const labels = target.host.split(".");
  return labels.some((_, i) => policy.subtrees.has(labels.slice(i).join(".")));
}
