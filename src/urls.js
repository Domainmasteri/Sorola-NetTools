import { createHash } from "node:crypto";

export function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

// Only syntactically valid public DNS names, not IP literals, credentials or local names.
export function canonicalHost(input) {
  if (typeof input !== "string" || input.length > 254 || !input || /[\s\/:@?#\\%\[\]]/u.test(input)) return null;
  try {
    let host = new URL("https://" + input).hostname.toLowerCase().replace(/\.$/, "");
    const labels = host.split(".");
    if (labels.length < 2 || host.length > 253 ||
        labels.some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ||
        /^\d+$/.test(labels.at(-1)) ||
        ["localhost", "local", "internal", "invalid", "test", "onion"].includes(labels.at(-1))) return null;
    return host;
  } catch {
    return null;
  }
}

export function canonicalUrl(input) {
  if (typeof input !== "string" || input.length > 2048 || /[\x00-\x20\x7f\\]/u.test(input) || !/^https?:\/\//i.test(input)) return null;
  try {
    const url = new URL(input);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) return null;
    const host = canonicalHost(url.hostname);
    if (!host) return null;
    url.hostname = host;
    url.hash = "";
    return { url: url.href, host };
  } catch {
    return null;
  }
}
