import { Buffer } from "node:buffer";
import { canonicalUrl, sha256 } from "./urls.js";
import { boundedText } from "./io.js";

export const FEED_KEY = "feeds/urlhaus-v1.bin";
export const HEADER_SIZE = 257 * 4;
export const MAX_FEED_AGE = 3 * 60 * 60 * 1000;
const MAX_FEED_BYTES = 24 * 1024 * 1024;
const MAX_RECORDS = 200_000;
const MIN_RECORDS = 10;

// Sorted SHA-256 hashes, 257 little-endian uint32 record offsets,
// then fixed-size 32-byte records. The query requires <=2 ranged R2 reads.
export function buildSnapshot(text) {
  const hashes = new Set();
  let skipped = 0;
  let sample = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    // The provider also includes FTP URLs; Sorola only supports HTTP(S).
    if (/^ftps?:\/\//i.test(line)) { skipped++; continue; }
    if (!/^https?:\/\//i.test(line)) throw new Error("feed_format");
    const parsed = canonicalUrl(line);
    if (!parsed) { skipped++; continue; }
    hashes.add(sha256(parsed.url));
    sample ??= parsed;
    if (hashes.size > MAX_RECORDS) throw new Error("feed_records_limit");
  }
  if (hashes.size < MIN_RECORDS) throw new Error("feed_too_small");
  const sorted = [...hashes].sort();
  const blob = Buffer.alloc(HEADER_SIZE + sorted.length * 32);
  let index = 0;
  for (let prefix = 0; prefix <= 256; prefix++) {
    while (index < sorted.length && parseInt(sorted[index].slice(0, 2), 16) < prefix) index++;
    blob.writeUInt32LE(index, prefix * 4);
  }
  sorted.forEach((value, i) => Buffer.from(value, "hex").copy(blob, HEADER_SIZE + i * 32));
  return { blob, count: sorted.length, skipped, sample };
}

export function validateFeedUrl(secret) {
  if (typeof secret !== "string" || !secret || secret.length > 1024) throw new Error("feed_not_configured");
  let url;
  try { url = new URL(secret.trim()); } catch { throw new Error("feed_url_invalid"); }
  if (url.protocol !== "https:" || url.hostname !== "urlhaus-api.abuse.ch" ||
      url.username || url.password || url.port || url.search || url.hash ||
      !url.pathname.startsWith("/v2/files/exports/")) throw new Error("feed_url_not_allowed");
  return url.href;
}

export async function refreshFeed(bucket, secret, fetcher = fetch) {
  const url = validateFeedUrl(secret);
  const started = Date.now();
  // Never send user data to this endpoint. Redirects are rejected to protect the key.
  let response;
  try { response = await fetcher(url, { redirect: "manual", signal: AbortSignal.timeout(90_000) }); }
  catch { throw new Error("feed_network_error"); }
  if (!response.ok) {
    await response.body?.cancel().catch(() => {});
    throw new Error("feed_http_" + response.status);
  }
  const content = await boundedText(response.body, MAX_FEED_BYTES);
  const { blob, count, skipped, sample } = buildSnapshot(content);
  const previous = await bucket.head(FEED_KEY);
  const previousCount = Number(previous?.customMetadata?.count);
  // A surprisingly small valid-looking snapshot must not silently erase coverage.
  if (previousCount >= 100 && count < previousCount / 2) throw new Error("feed_shrink");
  const updatedAt = String(started);
  if (Number(previous?.customMetadata?.updatedAt) >= started) return { count, skipped, replaced: false };
  const saved = await bucket.put(FEED_KEY, blob, {
    onlyIf: previous ? { etagMatches: previous.etag } : { etagDoesNotMatch: "*" },
    customMetadata: { format: "sha256-v1", updatedAt, count: String(count) }
  });
  if (!saved) return { count, skipped, replaced: false };
  // Verify a real feed entry using the same read path as link screening. Never return the URL.
  const checked = await checkFeed(bucket, sample);
  if (!checked.available || !checked.matched) throw new Error("feed_readback_failed");
  return { count, skipped, replaced: true, readback: "passed" };
}

function metadata(object, now) {
  const m = object?.customMetadata;
  const count = Number(m?.count);
  const updatedAt = Number(m?.updatedAt);
  if (m?.format !== "sha256-v1" || !Number.isInteger(count) || count < MIN_RECORDS ||
      count > MAX_RECORDS || object.size !== HEADER_SIZE + count * 32 ||
      !Number.isSafeInteger(updatedAt) || updatedAt <= 0 || updatedAt > now + 60_000) throw new Error("invalid_feed_metadata");
  return { count, updatedAt, fresh: now - updatedAt <= MAX_FEED_AGE };
}

export async function feedStatus(bucket, now = Date.now()) {
  const object = await bucket.head(FEED_KEY);
  if (!object) return { available: false, reason: "feed_missing" };
  const { count, updatedAt, fresh } = metadata(object, now);
  return { available: fresh, count, updatedAt: new Date(updatedAt).toISOString(), reason: fresh ? "ready" : "feed_stale" };
}

export async function checkFeed(bucket, target, now = Date.now()) {
  const hash = Buffer.from(sha256(target.url), "hex");
  const header = await bucket.get(FEED_KEY, { range: { offset: 0, length: HEADER_SIZE } });
  if (!header?.body) return { available: false, matched: false };
  const { count, fresh } = metadata(header, now);
  const bytes = Buffer.from(await header.arrayBuffer());
  if (bytes.length !== HEADER_SIZE || bytes.readUInt32LE(0) !== 0 || bytes.readUInt32LE(256 * 4) !== count) throw new Error("invalid_feed_index");
  const min = bytes.readUInt32LE(hash[0] * 4);
  const max = bytes.readUInt32LE((hash[0] + 1) * 4);
  if (min > max || max > count) throw new Error("invalid_feed_index");
  if (min === max) return { available: fresh, matched: false };
  const part = await bucket.get(FEED_KEY, {
    onlyIf: { etagMatches: header.etag },
    range: { offset: HEADER_SIZE + min * 32, length: (max - min) * 32 }
  });
  if (!part?.body || part.etag !== header.etag) return { available: false, matched: false };
  const records = Buffer.from(await part.arrayBuffer());
  if (records.length !== (max - min) * 32) throw new Error("invalid_feed_range");
  let low = 0, high = max - min - 1;
  while (low <= high) {
    const mid = Math.floor((low + high) / 2);
    const cmp = Buffer.compare(hash, records.subarray(mid * 32, (mid + 1) * 32));
    if (!cmp) return { available: fresh, matched: true };
    if (cmp < 0) high = mid - 1;
    else low = mid + 1;
  }
  return { available: fresh, matched: false };
}
