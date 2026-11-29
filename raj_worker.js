// =========================================================================
// RAJ PROJECT — MASTER CONTROL OS | FILE 1/22: raj_worker.js
// Universal Dynamic Cloudflare Worker:
// 1. 10-Min Render Keep-Alive Cron (Zero-Sleep)
// 2. Smart Edge Cache Proxy for Render (/edge/*) -> Saves 90%+ Render Bandwidth
// 3. Dynamic Header/Cookie/POST API Proxy (/api & /?url=...)
// 4. True HD HLS Manifest Rewriter (/stream) + Multi-Proxy Segment Fetcher (/proxy)
// 5. Live Health Monitor (/health)
// =========================================================================

const HOP_BY_HOP_HEADERS = new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "content-length",
  "cf-connecting-ip",
  "cf-ipcountry",
  "cf-ray",
  "cf-visitor",
  "x-forwarded-for",
  "x-forwarded-proto",
  "x-real-ip",
  "x-raj-target-url",
  "x-raj-headers-b64",
  "x-raj-proxy-key"
]);

function corsHeaders(request, extra = {}) {
  const reqOrigin = request.headers.get("Origin") || "*";
  const reqHeaders = request.headers.get("Access-Control-Request-Headers") ||
    "Content-Type, Authorization, X-Raj-Admin-Key, X-Raj-Worker-Token, X-Raj-Target-URL, X-Raj-Headers-B64, X-Raj-Proxy-Key, X-Idempotency-Key";
  return {
    "Access-Control-Allow-Origin": reqOrigin,
    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD",
    "Access-Control-Allow-Headers": reqHeaders,
    "Access-Control-Expose-Headers": "X-Raj-Cache, X-Raj-Worker, X-Raj-Bandwidth-Mode, ETag, Content-Length, Content-Range",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
    ...extra
  };
}

function jsonResp(request, obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: corsHeaders(request, {
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders
    })
  });
}

function decodeBase64Json(b64Str) {
  if (!b64Str) return null;
  try {
    let clean = String(b64Str).trim().replace(/-/g, "+").replace(/_/g, "/");
    while (clean.length % 4 !== 0) clean += "=";
    const binStr = atob(clean);
    const bytes = new Uint8Array(binStr.length);
    for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
    const text = new TextDecoder("utf-8").decode(bytes);
    const parsed = JSON.parse(text);
    return (parsed && typeof parsed === "object") ? parsed : null;
  } catch {
    return null;
  }
}

function checkProxyKey(request, urlObj, env) {
  const expected = (env.PROXY_ACCESS_KEY || "").trim();
  if (!expected) return true; // Open if not locked via env
  const provided = (
    request.headers.get("X-Raj-Proxy-Key") ||
    urlObj.searchParams.get("pkey") ||
    ""
  ).trim();
  return provided === expected;
}

function buildUpstreamHeaders(request, urlObj, targetUrl) {
  const out = new Headers();
  const targetObj = new URL(targetUrl);

  // 1. Copy safe incoming headers (skipping hop-by-hop & browser-only headers)
  for (const [k, v] of request.headers.entries()) {
    const kl = k.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(kl)) continue;
    if (kl === "origin" || kl === "referer" || kl.startsWith("sec-")) continue;
    out.set(k, v);
  }

  // Default User-Agent if none provided
  if (!out.has("User-Agent")) {
    out.set(
      "User-Agent",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
    );
  }

  // 2. Dynamic JSON headers from Admin Panel (?headers=<base64> or X-Raj-Headers-B64)
  const b64Hdrs =
    urlObj.searchParams.get("headers") ||
    request.headers.get("X-Raj-Headers-B64") ||
    "";
  const dynObj = decodeBase64Json(b64Hdrs);
  if (dynObj) {
    for (const [k, v] of Object.entries(dynObj)) {
      if (k && v !== undefined && v !== null && !HOP_BY_HOP_HEADERS.has(k.toLowerCase())) {
        out.set(k, String(v));
      }
    }
  }

  // 3. Direct query param overrides (100% compatible with legacy TeachX/AppX & new Raj formats)
  const qCookie = urlObj.searchParams.get("cookie");
  const qToken = urlObj.searchParams.get("token");
  const qUid = urlObj.searchParams.get("uid");
  const qReferer = urlObj.searchParams.get("referer");
  const qOrigin = urlObj.searchParams.get("origin");
  const qUa = urlObj.searchParams.get("ua");
  const qBase = urlObj.searchParams.get("base_url");

  if (qCookie) out.set("Cookie", qCookie);
  if (qToken && !out.has("Authorization")) out.set("Authorization", qToken);
  if (qUid && !out.has("User-ID")) out.set("User-ID", qUid);
  if (qReferer) out.set("Referer", qReferer);
  if (qOrigin) out.set("Origin", qOrigin);
  if (qUa) out.set("User-Agent", qUa);

  // Auto-set TeachX standard headers only if target looks like TeachX/AppX and not already set
  if (qBase && !out.has("Referer")) {
    try {
      out.set("Referer", decodeURIComponent(qBase));
    } catch {
      out.set("Referer", qBase);
    }
  }
  if (!out.has("Referer") && targetObj.hostname.includes("teachx")) {
    out.set("Referer", targetObj.origin + "/");
  }

  return out;
}

function buildRewriteUrl(workerOrigin, routePath, rawTargetUrl, carryParams) {
  const u = new URL(workerOrigin + routePath);
  u.searchParams.set("url", rawTargetUrl);
  for (const [k, v] of carryParams.entries()) {
    if (v) u.searchParams.set(k, v);
  }
  return u.toString();
}

function rewriteM3u8Manifest(playlistText, targetUrl, workerOrigin, urlObj) {
  // Preserve auth/header params for child playlists & segments so 403 never hits
  const carry = new URLSearchParams();
  for (const key of ["headers", "cookie", "referer", "origin", "ua", "pkey"]) {
    const val = urlObj.searchParams.get(key);
    if (val) carry.set(key, val);
  }

  // Carry forward signed query token (e.g. edge-cache-token) if present on master URL
  const tokMatch = targetUrl.match(/(edge-cache-token=[^&]+)/i);
  const edgeToken = tokMatch ? tokMatch[1] : "";

  const resolveAndWrap = (ref, isPlaylistHint = false) => {
    const cleanRef = String(ref || "").trim();
    if (!cleanRef) return cleanRef;
    let absUrl = cleanRef;
    try {
      absUrl = new URL(cleanRef, targetUrl).toString();
    } catch {
      return cleanRef;
    }
    if (edgeToken && !absUrl.includes("edge-cache-token=")) {
      absUrl += (absUrl.includes("?") ? "&" : "?") + edgeToken;
    }
    const isSubM3u8 = isPlaylistHint || /\.m3u8(\?|$)/i.test(absUrl.split("?")[0]);
    const route = isSubM3u8 ? "/stream" : "/proxy";
    return buildRewriteUrl(workerOrigin, route, absUrl, carry);
  };

  const lines = playlistText.split(/\r?\n/);
  let nextLineIsVariant = false;
  const rewritten = lines.map((line) => {
    const trimmed = line.trim();
    if (!trimmed) return line;

    if (trimmed.startsWith("#EXT-X-STREAM-INF")) {
      nextLineIsVariant = true;
      return line;
    }

    if (trimmed.startsWith("#EXT-X-KEY") || trimmed.startsWith("#EXT-X-MAP") || trimmed.startsWith("#EXT-X-MEDIA")) {
      return line.replace(/URI="([^"]+)"/gi, (_, uri) => {
        const isMediaM3u8 = /\.m3u8(\?|$)/i.test(uri.split("?")[0]);
        return `URI="${resolveAndWrap(uri, isMediaM3u8)}"`;
      });
    }

    if (trimmed.startsWith("#")) {
      return line;
    }

    const wrapped = resolveAndWrap(trimmed, nextLineIsVariant);
    nextLineIsVariant = false;
    return wrapped;
  });

  return rewritten.join("\n");
}

// =========================================================================
// EDGE CACHE PROXY FOR RENDER BACKEND (/edge/*) -> SAVES 90%+ BANDWIDTH
// =========================================================================
async function handleEdgeBackendProxy(request, env, ctx, urlObj) {
  const renderOrigin = (env.RENDER_ORIGIN || "").trim().replace(/\/+$/, "");
  if (!renderOrigin) {
    return jsonResp(request, {
      status: "error",
      message: "RENDER_ORIGIN environment variable Cloudflare Worker mein set nahi hai."
    }, 500);
  }

  const backendPath = urlObj.pathname.replace(/^\/edge/, "") || "/";
  const targetUrl = renderOrigin + backendPath + urlObj.search;
  const isGet = request.method === "GET";
  const bypassCache =
    !isGet ||
    urlObj.searchParams.get("bypass") === "1" ||
    Boolean(request.headers.get("X-Raj-Admin-Key")) ||
    Boolean(request.headers.get("Authorization"));

  const cache = caches.default;
  const cacheKey = new Request(urlObj.origin + urlObj.pathname + urlObj.search, { method: "GET" });

  if (!bypassCache) {
    const cached = await cache.match(cacheKey);
    if (cached) {
      const hitHdrs = new Headers(cached.headers);
      hitHdrs.set("X-Raj-Cache", "HIT");
      hitHdrs.set("X-Raj-Worker", env.WORKER_NAME || "raj-cf-edge");
      const finalCors = corsHeaders(request);
      for (const [k, v] of Object.entries(finalCors)) hitHdrs.set(k, v);
      return new Response(cached.body, { status: cached.status, headers: hitHdrs });
    }
  }

  const fwdHeaders = new Headers();
  for (const [k, v] of request.headers.entries()) {
    if (!HOP_BY_HOP_HEADERS.has(k.toLowerCase())) fwdHeaders.set(k, v);
  }
  fwdHeaders.set("X-Raj-Via-Worker", env.WORKER_NAME || "raj-cf-edge");

  try {
    const init = {
      method: request.method,
      headers: fwdHeaders,
      redirect: "follow"
    };
    if (!["GET", "HEAD"].includes(request.method)) {
      init.body = request.body;
    }

    const upstream = await fetch(targetUrl, init);
    const respHeaders = new Headers(upstream.headers);
    const finalCors = corsHeaders(request);
    for (const [k, v] of Object.entries(finalCors)) respHeaders.set(k, v);
    respHeaders.set("X-Raj-Cache", bypassCache ? "BYPASS" : "MISS");
    respHeaders.set("X-Raj-Worker", env.WORKER_NAME || "raj-cf-edge");

    // Respect backend TTL or default 600s (10 min); triple TTL automatically if Render is in Eco Mode
    const customTtl = parseInt(upstream.headers.get("X-Raj-Cache-TTL") || env.DEFAULT_EDGE_TTL || "600", 10);
    const ecoMode = upstream.headers.get("X-Raj-Bandwidth-Mode") === "ECO";
    const effectiveTtl = Math.max(30, ecoMode ? customTtl * 3 : customTtl);

    if (!bypassCache && upstream.ok) {
      respHeaders.set("Cache-Control", `public, max-age=${effectiveTtl}, s-maxage=${effectiveTtl}`);
      const respToReturn = new Response(upstream.body, {
        status: upstream.status,
        headers: respHeaders
      });
      ctx.waitUntil(cache.put(cacheKey, respToReturn.clone()));
      return respToReturn;
    }

    return new Response(upstream.body, {
      status: upstream.status,
      headers: respHeaders
    });
  } catch (err) {
    // Stale-while-error fallback if Render temporarily glitches
    if (!bypassCache) {
      const stale = await cache.match(cacheKey);
      if (stale) {
        const sh = new Headers(stale.headers);
        sh.set("X-Raj-Cache", "STALE-FALLBACK");
        return new Response(stale.body, { status: 200, headers: sh });
      }
    }
    return jsonResp(request, {
      status: "error",
      message: "Backend temporarily unreachable",
      detail: String(err && err.message || err).slice(0, 140)
    }, 502);
  }
}

// =========================================================================
// DYNAMIC API, HLS STREAM & SEGMENT PROXY HANDLER
// =========================================================================
async function handleDynamicProxy(request, env, urlObj, mode) {
  if (!checkProxyKey(request, urlObj, env)) {
    return jsonResp(request, { status: "error", message: "Invalid Proxy Access Key" }, 403);
  }

  const targetUrl = (
    urlObj.searchParams.get("url") ||
    request.headers.get("X-Raj-Target-URL") ||
    ""
  ).trim();

  if (!targetUrl || !/^https?:\/\//i.test(targetUrl)) {
    return jsonResp(request, {
      status: "error",
      message: "Valid target ?url=https://... ya X-Raj-Target-URL header required hai."
    }, 400);
  }

  const upstreamHeaders = buildUpstreamHeaders(request, urlObj, targetUrl);
  const fetchInit = {
    method: request.method,
    headers: upstreamHeaders,
    redirect: "follow"
  };

  if (!["GET", "HEAD"].includes(request.method)) {
    fetchInit.body = request.body;
  }

  try {
    const upstream = await fetch(targetUrl, fetchInit);
    const ct = (upstream.headers.get("Content-Type") || "").toLowerCase();
    const looksLikeM3u8 =
      mode === "stream" ||
      ct.includes("mpegurl") ||
      ct.includes("vnd.apple") ||
      /\.m3u8(\?|$)/i.test(targetUrl.split("?")[0]);

    if (looksLikeM3u8 && upstream.ok && request.method === "GET") {
      const rawText = await upstream.text();
      if (rawText.includes("#EXTM3U")) {
        const rewritten = rewriteM3u8Manifest(rawText, targetUrl, urlObj.origin, urlObj);
        return new Response(rewritten, {
          status: 200,
          headers: corsHeaders(request, {
            "Content-Type": "application/vnd.apple.mpegurl; charset=utf-8",
            "Cache-Control": "no-cache",
            "X-Raj-Worker": env.WORKER_NAME || "raj-cf-proxy"
          })
        });
      }
      // If upstream returned JSON/HTML error instead of m3u8
      return new Response(rawText, {
        status: upstream.status,
        headers: corsHeaders(request, {
          "Content-Type": upstream.headers.get("Content-Type") || "text/plain; charset=utf-8",
          "X-Raj-Worker": env.WORKER_NAME || "raj-cf-proxy"
        })
      });
    }

    const respHeaders = new Headers();
    for (const copyKey of [
      "content-type",
      "content-length",
      "content-range",
      "accept-ranges",
      "content-disposition",
      "etag",
      "last-modified",
      "cache-control"
    ]) {
      const val = upstream.headers.get(copyKey);
      if (val) respHeaders.set(copyKey, val);
    }

    const cors = corsHeaders(request, {
      "X-Raj-Worker": env.WORKER_NAME || "raj-cf-proxy"
    });
    for (const [k, v] of Object.entries(cors)) respHeaders.set(k, v);

    return new Response(upstream.body, {
      status: upstream.status,
      headers: respHeaders
    });
  } catch (err) {
    return jsonResp(request, {
      status: "error",
      message: "Upstream fetch failed",
      detail: String(err && err.message || err).slice(0, 160),
      worker: env.WORKER_NAME || "raj-cf-proxy"
    }, 502);
  }
}

// =========================================================================
// WORKER ENTRYPOINT (FETCH + 10-MINUTE ZERO-SLEEP CRON)
// =========================================================================
export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }

    const urlObj = new URL(request.url);
    const path = urlObj.pathname.toLowerCase();

    // 1. Live Worker Health Endpoint (For Raj Admin Dashboard Proxy Grid)
    if (path === "/health" || (path === "/" && !urlObj.searchParams.has("url") && !request.headers.has("X-Raj-Target-URL"))) {
      return jsonResp(request, {
        status: "healthy",
        service: "Raj Master Universal Cloudflare Worker",
        worker_name: env.WORKER_NAME || "raj-cf-worker-1",
        render_linked: Boolean((env.RENDER_ORIGIN || "").trim()),
        edge_cache_ready: true,
        ts: Date.now()
      });
    }

    // 2. Render Edge Cache Route (/edge/api/...)
    if (path.startsWith("/edge/")) {
      return handleEdgeBackendProxy(request, env, ctx, urlObj);
    }

    // 3. HLS Stream Rewriter (/stream?url=...)
    if (path === "/stream" || path.startsWith("/stream/")) {
      return handleDynamicProxy(request, env, urlObj, "stream");
    }

    // 4. Raw Segment / Binary / API Proxy (/proxy, /api, or /?url=...)
    return handleDynamicProxy(request, env, urlObj, "proxy");
  },

  // Zero-Sleep Autonomous Keep-Alive Cron (Set Trigger: */10 * * * *)
  async scheduled(event, env, ctx) {
    const renderOrigin = (env.RENDER_ORIGIN || "").trim().replace(/\/+$/, "");
    if (!renderOrigin) return;

    const pingUrl = `${renderOrigin}/ping?src=${encodeURIComponent(env.WORKER_NAME || "cf-cron")}`;
    ctx.waitUntil(
      fetch(pingUrl, {
        method: "GET",
        headers: { "User-Agent": "Raj-ZeroSleep-Cron/1.0" }
      }).catch(() => {})
    );
  }
};
