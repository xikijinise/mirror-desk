// Optional Cloudflare Worker for R2 Edge Direct Delivery.
// Bindings required in wrangler.toml / Dashboard:
// - R2 bucket binding named `MIRROR_CACHE`
// - Optional secret `EDGE_SIGNING_SECRET` (matches R2_EDGE_SIGNING_SECRET on backend)

async function verifySignature(secret, payload, suppliedHex) {
  if (!suppliedHex || !/^[a-f0-9]{64}$/i.test(suppliedHex)) return false;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload)));
  const expected = [...mac].map((b) => b.toString(16).padStart(2, "0")).join("");
  if (expected.length !== suppliedHex.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= expected.charCodeAt(i) ^ suppliedHex.toLowerCase().charCodeAt(i);
  return diff === 0;
}

export default {
  async fetch(request, env) {
    if (!["GET", "HEAD"].includes(request.method)) {
      return new Response("Method Not Allowed", { status: 405 });
    }
    const url = new URL(request.url);
    const key = decodeURIComponent(url.pathname.replace(/^\/+/, ""));
    if (!key || !key.startsWith("software-cache/v1/")) {
      return new Response("Not Found", { status: 404 });
    }
    const filename = url.searchParams.get("filename") || key.split("/").pop() || "download.bin";
    if (env.EDGE_SIGNING_SECRET) {
      const exp = Number(url.searchParams.get("exp") || 0);
      const sig = url.searchParams.get("sig") || "";
      if (!Number.isSafeInteger(exp) || exp < Math.floor(Date.now() / 1000)) {
        return new Response("Link Expired", { status: 403 });
      }
      const ok = await verifySignature(env.EDGE_SIGNING_SECRET, `${key}\n${filename}\n${exp}`, sig);
      if (!ok) return new Response("Invalid Signature", { status: 403 });
    }

    const reqHasRange = request.headers.has("range");
    const getOpts = reqHasRange
      ? { range: request.headers, onlyIf: request.headers }
      : { onlyIf: request.headers };
    const object = await env.MIRROR_CACHE.get(key, getOpts);
    if (!object) return new Response("Not Found", { status: 404 });

    const headers = new Headers();
    object.writeHttpMetadata(headers);
    headers.set("ETag", object.httpEtag);
    headers.set("Accept-Ranges", "bytes");
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("Content-Disposition", `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`);
    headers.set("Cache-Control", "private, max-age=300");

    const hasRange = reqHasRange && object.range && ("offset" in object.range || "length" in object.range || "suffix" in object.range);
    if (hasRange && object.range) {
      const offset = object.range.offset ?? Math.max(0, object.size - (object.range.suffix ?? 0));
      const length = object.range.length ?? (object.size - offset);
      headers.set("Content-Range", `bytes ${offset}-${offset + length - 1}/${object.size}`);
      headers.set("Content-Length", String(length));
    } else {
      headers.set("Content-Length", String(object.size));
    }

    return new Response(request.method === "HEAD" ? null : object.body, {
      status: hasRange ? 206 : 200,
      headers,
    });
  },
};
