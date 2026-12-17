import { canonicalUrl } from "./urls.js";
import { readPolicy, policyMatchesUrl } from "./policy.js";
import { checkFeed, refreshFeed, feedStatus } from "./feed.js";
import { boundedText, result, reply } from "./io.js";

async function checkUrl(bucket, input) {
  const target = canonicalUrl(input);
  if (!target) return result("invalid", "invalid_url");
  const policy = await readPolicy(bucket);
  if (policyMatchesUrl(policy, target)) return result("blocked", "manual_url_rule");
  const feed = await checkFeed(bucket, target);
  if (feed.matched) return result("blocked", "known_malware_url");
  if (!feed.available) return result("unavailable", "feed_unavailable");
  return result("no_known_threat", "local_lists_only");
}

async function checkHash(bucket, input) {
  if (typeof input !== "string" || !/^[a-f0-9]{64}$/i.test(input)) return result("invalid", "invalid_sha256");
  const policy = await readPolicy(bucket);
  if (policy.hashes.has(input.toLowerCase())) return result("blocked", "manual_hash_rule");
  // A hash miss does not constitute a malware scan or permission to publish.
  return result("unverified", "file_scan_required");
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    // Private Service Binding only. No public routes/previews; no CORS.
    if (url.search) return reply(result("invalid", "query_not_supported"), 400);
    try {
      if (request.method === "GET" && path === "/v1/health") {
        await readPolicy(env.SECURITY_DATA);
        const feed = await feedStatus(env.SECURITY_DATA);
        return reply({ version: 1, policy: "ready", feed }, feed.available ? 200 : 503);
      }
      if (request.method !== "POST" || !["/v1/check-url", "/v1/check-hash"].includes(path)) return reply(result("invalid", "not_found"), 404);
      if (request.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !== "application/json") return reply(result("invalid", "json_required"), 415);
      let body;
      try {
        body = JSON.parse(await boundedText(request.body, 8192));
      } catch {
        return reply(result("invalid", "invalid_body"), 400);
      }
      const verdict = path === "/v1/check-url" ? await checkUrl(env.SECURITY_DATA, body?.url) : await checkHash(env.SECURITY_DATA, body?.sha256);
      return reply(verdict, verdict.decision === "invalid" ? 400 : verdict.decision === "unavailable" ? 503 : 200);
    } catch {
      // Never log submitted URLs, hashes, exception text or secrets.
      console.error(JSON.stringify({ event: "security_check_failed" }));
      return reply(result("unavailable", "security_unavailable"), 503);
    }
  },
  async scheduled(_event, env) {
    if (!env.URLHAUS_FEED_URL) {
      console.warn(JSON.stringify({ event: "feed_not_configured", source: "urlhaus" }));
      return;
    }
    try {
      const update = await refreshFeed(env.SECURITY_DATA, env.URLHAUS_FEED_URL);
      console.log(JSON.stringify({ event: "feed_refresh", source: "urlhaus", ...update }));
    } catch (error) {
      const safeReasons = new Set(["feed_not_configured", "feed_url_invalid", "feed_url_not_allowed", "feed_network_error", "body_limit", "missing_body", "feed_format", "feed_records_limit", "feed_too_small", "feed_shrink", "feed_readback_failed"]);
      const message = error instanceof Error ? error.message : "";
      const reason = safeReasons.has(message) || /^feed_http_[1-5][0-9]{2}$/.test(message) ? message : "feed_processing_error";
      console.error(JSON.stringify({ event: "feed_refresh_failed", source: "urlhaus", reason }));
      throw new Error("feed_refresh_failed");
    }
  }
};
