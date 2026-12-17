import test from "node:test";
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import worker from "../src/service.js";
import { canonicalUrl, canonicalHost, sha256 } from "../src/urls.js";
import { buildSnapshot, checkFeed, refreshFeed, FEED_KEY, HEADER_SIZE, MAX_FEED_AGE } from "../src/feed.js";
import { POLICY_KEY } from "../src/policy.js";

class MemoryR2 {
  objects = new Map();
  seq = 0;
  async head(key) {
    const item = this.objects.get(key);
    if (!item) return null;
    return item.meta;
  }
  async put(key, bytes, opts = {}) {
    const previous = await this.head(key);
    if (opts.onlyIf?.etagMatches && previous?.etag !== opts.onlyIf.etagMatches) return null;
    if (opts.onlyIf?.etagDoesNotMatch === "*" && previous) return null;
    const value = typeof bytes === "string" ? Buffer.from(bytes) : Buffer.from(bytes);
    const meta = { size: value.length, etag: String(++this.seq), customMetadata: opts.customMetadata };
    this.objects.set(key, { value, meta });
    return meta;
  }
  async get(key, options = {}) {
    const item = this.objects.get(key);
    if (!item) return null;
    const { meta, value } = item;
    if (options.onlyIf?.etagMatches && options.onlyIf.etagMatches !== meta.etag) return meta;
    const part = options.range ? value.subarray(options.range.offset, options.range.offset + options.range.length) : value;
    const body = new Response(part);
    return { ...meta, body: body.body, arrayBuffer: () => body.arrayBuffer() };
  }
}

const urls = Array.from({ length: 20 }, (_, i) => "https://example.com/malware-" + i);
const feedText = ["# synthetic test data; not a real threat feed", "ftp://example.com/fixture", ...urls].join("\n");
const secretUrl = "https://urlhaus-api.abuse.ch/v2/files/exports/example-key/urls.txt";
const emptyPolicy = { version: 1, urls: [], hosts: [], sha256: [] };
const hash = sha256("harmless synthetic test fixture");

async function setup({ fresh = true, feed = true, policy = emptyPolicy } = {}) {
  const bucket = new MemoryR2();
  if (policy !== null) await bucket.put(POLICY_KEY, JSON.stringify(policy));
  if (feed) {
    const snapshot = buildSnapshot(feedText);
    await bucket.put(FEED_KEY, snapshot.blob, { customMetadata: {
      format: "sha256-v1", count: String(snapshot.count),
      updatedAt: String(Date.now() - (fresh ? 0 : MAX_FEED_AGE + 5000))
    } });
  }
  return bucket;
}

async function request(bucket, path, body) {
  const res = await worker.fetch(new Request("https://security.internal/v1/" + path, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body)
  }), { SECURITY_DATA: bucket });
  return { status: res.status, ...await res.json() };
}

test("canonicalizes public web URLs consistently", () => {
  assert.deepEqual(canonicalUrl("HTTPS://ExAmPle.COM.:443/a#fragment"), { url: "https://example.com/a", host: "example.com" });
  assert.equal(canonicalUrl("https://esimerkki.ää.com/")?.host, "esimerkki.xn--4caa.com");
  assert.equal(canonicalUrl("https://example.com/a?token=x")?.url, "https://example.com/a?token=x");
  for (const raw of ["javascript:alert(1)", "https://root@example.com", "https://root:@example.com", "https://127.0.0.1", "https://0x7f000001", "https://[::1]", "https://host.local", "https://localhost", "https://example.com\\x", "https://example.com/\nabc", "https://example.com/abc def", "https://example.com/" + "a".repeat(2050)]) {
    assert.equal(canonicalUrl(raw), null, raw);
  }
  for(const raw of ["example.com:443", "127.1", "*.example.com", "example.com/path"]) assert.equal(canonicalHost(raw), null);
});

test("snapshot exact URL match, fragment normalization and no broad domain blocking", async () => {
  const bucket = await setup();
  for (const url of urls) assert.deepEqual(await checkFeed(bucket, canonicalUrl(url + "#ignored")), { available: true, matched: true });
  assert.deepEqual(await checkFeed(bucket, canonicalUrl("https://example.com/ordinary")), { available: true, matched: false });
  assert.deepEqual(await checkFeed(bucket, canonicalUrl(urls[0] + "?different=1")), { available: true, matched: false });
});

test("manual exact and subtree restrictions use label boundaries", async () => {
  const bucket = await setup({ policy: { version: 1, urls: ["https://example.com/exact"], hosts: [
    { host: "blocked.example.com", subdomains: false }, { host: "other.example.com", subdomains: true }
  ], sha256: [hash.toUpperCase()] } });
  for (const url of ["https://example.com/exact#x", "https://blocked.example.com/a", "https://child.other.example.com/a"]) {
    assert.equal((await request(bucket,"check-url",{url})).decision, "blocked");
  }
  for (const url of ["https://child.blocked.example.com/a", "https://notother.example.com/a", "https://other.example.com.good.com/a"]) {
    assert.equal((await request(bucket,"check-url",{url})).decision, "no_known_threat");
  }
  assert.equal((await request(bucket,"check-hash",{sha256:hash})).decision,"blocked");
  assert.equal((await request(bucket,"check-hash",{sha256:sha256("not blocked")})).decision,"unverified");
});

test("missing and stale feeds never report a negative match as safe", async () => {
  for (const opts of [{feed:false}, {fresh:false}, {policy:null}]) {
    const bucket = await setup(opts);
    const verdict = await request(bucket,"check-url",{url:"https://good.example.com/"});
    assert.equal(verdict.status,503);
    assert.equal(verdict.decision,"unavailable");
  }
  const stale = await setup({fresh:false});
  assert.equal((await request(stale,"check-url",{url:urls[0]})).decision,"blocked");
});

test("corrupt index and mixed snapshot reads fail closed", async () => {
  const bucket = await setup();
  const item = bucket.objects.get(FEED_KEY);
  item.value.writeUInt32LE(999, HEADER_SIZE-4);
  assert.equal((await request(bucket,"check-url",{url:urls[0]})).decision,"unavailable");
  const changed = await setup();
  const get = changed.get.bind(changed);
  changed.get = async (key, opts) => key === FEED_KEY && opts?.onlyIf ? { ...await changed.head(key), etag: "changed" } : get(key,opts);
  assert.equal((await request(changed,"check-url",{url:urls[0]})).decision,"unavailable");
});

test("feed refresh rejects empty, corrupted, redirected and unauthorized sources; preserves old snapshot", async () => {
  const bucket = await setup({ feed: false });
  const result = await refreshFeed(bucket, secretUrl, async (url, opts) => {
    assert.equal(url,secretUrl);
    assert.equal(opts.redirect,"manual");
    return new Response(feedText);
  });
  assert.equal(result.replaced,true);
  assert.equal(result.readback,"passed");
  assert.equal(result.skipped,1);
  const old = await bucket.head(FEED_KEY);
  for (const bad of ["<html>bad</html>", "https://example.com/only-one", "", "https://example.com/a\nnot-a-url"]) {
    await assert.rejects(refreshFeed(bucket, secretUrl, async () => new Response(bad)));
    assert.equal((await bucket.head(FEED_KEY)).etag,old.etag);
  }
  await assert.rejects(refreshFeed(bucket, "https://example.com/v2/files/exports/key/urls.txt", async () => { throw new Error("should not fetch"); }));
  await assert.rejects(refreshFeed(bucket,secretUrl,async()=>new Response("",{status:403})), /feed_http_403/);
  await assert.rejects(refreshFeed(bucket,secretUrl,async()=>new Response(null,{status:302,headers:{Location:"https://example.com/"}})), /feed_http_302/);
});

test("HTTP boundary validates size and content type and does not echo private URLs", async () => {
  const bucket = await setup();
  const r = await request(bucket,"check-url",{url:"https://good.example.com/?private=secret"});
  assert.equal(r.decision,"no_known_threat");
  assert.ok(!JSON.stringify(r).includes("secret"));
  const tooBig = await request(bucket,"check-url",{url:"a".repeat(10000)});
  assert.equal(tooBig.status,400);
  const res = await worker.fetch(new Request("https://security.internal/v1/check-url",{method:"POST",body:"hi"}),{SECURITY_DATA:bucket});
  assert.equal(res.status,415);
  assert.equal((await request(bucket,"check-hash",{sha256:"abc"})).decision,"invalid");
});
