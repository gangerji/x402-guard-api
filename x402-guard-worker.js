// x402Guard Agent API — Cloudflare Worker (single file, no dependencies)
// Pre-payment safety checks for AI agents: verify an x402 endpoint before
// paying it, audit an MCP server, or preflight a batch of paid endpoints.
// This service NEVER pays the target and never forwards payment headers or
// credentials to it; probes are unauthenticated GET/POST requests only.
//
// Deploy: Cloudflare dashboard → Workers & Pages → Create → paste → Deploy.
// Env vars: PAY_TO_ADDRESS (Base wallet for USDC, required, env only),
//   FACILITATOR_URL (default https://facilitator.payai.network),
//   X402_NETWORK (default "base"; base-mainnet/eip155:8453 normalized to base),
//   PUBLIC_BASE_URL (absolute HTTPS base for discovery docs),
//   X402_SANDBOX="true" (dev only; default false = real payments, fail-closed).

const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const DEFAULT_FACILITATOR = "https://facilitator.payai.network";
const PRICES = {
  "/v1/verify-x402": 10000,        // $0.01
  "/v1/verify-mcp": 15000,         // $0.015
  "/v1/preflight-batch": 20000,    // $0.02
}; // USDC atomic units (6 decimals)
const DESCRIPTIONS = {
  "/v1/verify-x402": "Verify an x402 endpoint before paying: 402 shape, network, asset, payTo, price cap, well-known discovery ($0.01)",
  "/v1/verify-mcp": "Audit an MCP server: initialize handshake, tools/list quality, discovery files, 0-100 score ($0.015)",
  "/v1/preflight-batch": "Preflight up to 10 x402 endpoints at once: SAFE/WARN/FAIL per endpoint plus total estimated cost ($0.02)",
};
const UA = "x402Guard-Agent-API/1.0";
const PROBE_TIMEOUT_MS = 5000;
const PROBE_BODY_CAP = 1024 * 1024; // 1 MB
const SAMPLE_BODY_CAP = 4096;       // 4 KB serialized JSON
const MAX_REDIRECTS = 3;
const SUPPORTED_MCP_PROTOCOLS = ["2025-06-18", "2025-03-26", "2024-11-05"];

// ---------- helpers ----------
const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type,PAYMENT-SIGNATURE,X-PAYMENT,Idempotency-Key",
  "Access-Control-Expose-Headers": "X-PAYMENT-RESPONSE,X-Idempotent-Replay",
};
function json(code, obj) {
  return new Response(JSON.stringify(obj, null, 2), {
    status: code,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS },
  });
}
const round6 = (n) => Math.round(n * 1e6) / 1e6;

// ---------- idempotency (in-memory, per isolate, 10 min) ----------
const IDEMPOTENCY_TTL_MS = 10 * 60 * 1000;
const idempotencyCache = new Map();
function idempotencyKey(request, scope) {
  const raw = (request.headers.get("Idempotency-Key") || "").trim();
  if (!raw) return null;
  if (raw.length > 255) throw new Error("Idempotency-Key too long (max 255 chars)");
  return `${scope}\n${raw}`;
}
function idempotencyGet(key) {
  if (!key) return null;
  const hit = idempotencyCache.get(key);
  if (!hit) return null;
  if (hit.expires <= Date.now()) { idempotencyCache.delete(key); return null; }
  return new Response(hit.body, {
    status: hit.status,
    headers: { "Content-Type": hit.contentType, "X-Idempotent-Replay": "true", ...CORS_HEADERS },
  });
}
async function idempotencyStore(key, response) {
  if (!key || response.status !== 200) return response;
  const body = await response.clone().text();
  if (idempotencyCache.size >= 1000) {
    const now = Date.now();
    for (const [k, v] of idempotencyCache) if (v.expires <= now) idempotencyCache.delete(k);
    while (idempotencyCache.size >= 1000) idempotencyCache.delete(idempotencyCache.keys().next().value);
  }
  idempotencyCache.set(key, {
    expires: Date.now() + IDEMPOTENCY_TTL_MS, status: response.status,
    contentType: response.headers.get("Content-Type") || "application/json; charset=utf-8", body,
  });
  return response;
}

// ---------- SSRF guard ----------
// https-only targets; loopback/private/link-local/metadata/reserved hosts
// blocked before any fetch, re-checked on every redirect hop, and hostnames
// are checked against DoH-resolved A/AAAA records (DNS rebinding).
function isPrivateIPv4(host) {
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b] = [+m[1], +m[2]];
  if ([+m[1], +m[2], +m[3], +m[4]].some((n) => n > 255)) return true;
  return a === 0 || a === 10 || a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) ||
    (a === 192 && b === 2) || (a === 198 && b === 51) || (a === 203 && b === 113) ||
    a >= 224;
}
function isPrivateIPv6(host) {
  let h = host.toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  const mapped = h.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isPrivateIPv4(mapped[1]);
  const mappedHex = h.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16), lo = parseInt(mappedHex[2], 16);
    return isPrivateIPv4(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
  }
  if (h === "::" || h === "::1") return true;
  const first = parseInt(h.split(":")[0] || "0", 16);
  if ((first & 0xfe00) === 0xfc00) return true;
  if ((first & 0xffc0) === 0xfe80) return true;
  if ((first & 0xff00) === 0xff00) return true;
  if (h.startsWith("2001:db8:") || h === "2001:db8::") return true;
  if (h.startsWith("64:ff9b:")) return true;
  return false;
}
function assertPublicHost(hostname, original) {
  const host = String(hostname || "").toLowerCase().replace(/\.$/, "");
  const blocked =
    !host || host === "localhost" || host.endsWith(".localhost") ||
    host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".home.arpa") ||
    isPrivateIPv4(host) || (host.includes(":") && isPrivateIPv6(host));
  if (blocked) throw new Error(`blocked private or metadata host: ${original ?? host}`);
  return host;
}
// Target URLs must be absolute https URLs on public hosts. No credentials.
function validateTargetUrl(input, field = "url") {
  const s = String(input ?? "").trim();
  if (!s) throw new Error(`${field} is required (absolute https URL)`);
  let u;
  try { u = new URL(s); } catch { throw new Error(`invalid ${field}: ${input}`); }
  if (u.protocol !== "https:") throw new Error(`${field} must use https: ${input}`);
  if (u.username || u.password) throw new Error(`${field} must not contain credentials`);
  assertPublicHost(u.hostname, input);
  return u;
}
async function fetchTimeout(url, opts = {}, ms = PROBE_TIMEOUT_MS) {
  return fetch(url, {
    ...opts,
    headers: { "User-Agent": UA, Accept: "*/*", ...(opts.headers || {}) },
    signal: AbortSignal.timeout(ms),
  });
}
async function dnsQuery(name, type) {
  try {
    const r = await fetchTimeout(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
      { headers: { Accept: "application/dns-json" } }, PROBE_TIMEOUT_MS);
    if (!r.ok) return [];
    const data = await r.json();
    return (data.Answer || []).map((a) => String(a.data).replace(/^"|"$/g, ""));
  } catch { return []; }
}
async function assertResolvedPublic(hostname) {
  if (/^[\d.]+$/.test(hostname) || hostname.includes(":")) return;
  const [a, aaaa] = await Promise.all([dnsQuery(hostname, "A"), dnsQuery(hostname, "AAAA")]);
  for (const ip of a) if (isPrivateIPv4(ip.trim())) throw new Error(`blocked private or metadata host: ${hostname} resolves to ${ip.trim()}`);
  for (const ip of aaaa) if (isPrivateIPv6(ip.trim())) throw new Error(`blocked private or metadata host: ${hostname} resolves to ${ip.trim()}`);
}
async function readTextCapped(resp, cap = PROBE_BODY_CAP) {
  if (!resp.body || typeof resp.body.getReader !== "function") {
    const buf = await resp.arrayBuffer();
    return new TextDecoder("utf-8", { fatal: false }).decode(buf.byteLength > cap ? buf.slice(0, cap) : buf);
  }
  const reader = resp.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > cap) {
      chunks.push(value.slice(0, value.byteLength - (total - cap)));
      try { await reader.cancel(); } catch { /* ignore */ }
      break;
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(chunks.reduce((n, c) => n + c.byteLength, 0));
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
  return new TextDecoder("utf-8", { fatal: false }).decode(buf);
}
// Unauthenticated probe: manual redirects (max 3, every hop re-validated
// https + public host + DNS), 5s timeout per hop, 1 MB body cap.
// Callers pass only Content-Type/Accept headers — never payment or auth.
async function probe(startUrl, { method = "GET", body = undefined, headers = {} } = {}) {
  const chain = [];
  let current = String(startUrl);
  let curMethod = method;
  let curBody = body;
  let curHeaders = { ...headers };
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const hopUrl = validateTargetUrl(current);
    await assertResolvedPublic(hopUrl.hostname);
    const resp = await fetchTimeout(current, {
      method: curMethod, headers: curHeaders, body: curBody, redirect: "manual",
    }, PROBE_TIMEOUT_MS);
    chain.push({ url: current, status: resp.status });
    const loc = resp.headers.get("location");
    if ([301, 302, 303, 307, 308].includes(resp.status) && loc) {
      if (hop >= MAX_REDIRECTS) throw new Error(`too many redirects (>${MAX_REDIRECTS})`);
      try { await resp.body?.cancel(); } catch { /* ignore */ }
      if (resp.status === 303 || ((resp.status === 301 || resp.status === 302) && curMethod === "POST")) {
        curMethod = "GET"; curBody = undefined;
        curHeaders = Object.fromEntries(Object.entries(curHeaders).filter(([k]) => k.toLowerCase() !== "content-type"));
      }
      current = new URL(loc, current).toString();
      continue;
    }
    const text = await readTextCapped(resp);
    return { status: resp.status, headers: resp.headers, text, finalUrl: current, chain };
  }
  throw new Error(`too many redirects (>${MAX_REDIRECTS})`);
}
function tryParseJson(text) {
  try { return JSON.parse(text); } catch { return null; }
}

// ---------- input validation (after unpaid 402, before verify/settle) ----------
function validateMethod(m, field = "method") {
  const method = String(m ?? "POST").toUpperCase();
  if (!["GET", "POST"].includes(method)) throw new Error(`${field} must be GET or POST`);
  return method;
}
function validatePriceCap(v, field) {
  if (v === undefined || v === null) return null;
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0) throw new Error(`${field} must be a non-negative number (USDC)`);
  return n;
}
function serializeSampleBody(sampleBody) {
  if (sampleBody === undefined || sampleBody === null) return "{}";
  const s = JSON.stringify(sampleBody);
  if (s === undefined) throw new Error("sample_body must be a JSON value");
  if (new TextEncoder().encode(s).byteLength > SAMPLE_BODY_CAP)
    throw new Error(`sample_body too large (max ${SAMPLE_BODY_CAP} bytes serialized JSON)`);
  return s;
}
// Synchronous shape/SSRF checks + async DNS-rebinding checks, all pre-gate,
// so invalid or blocked requests are 400 and never charged.
async function validateToolInput(name, args) {
  const p = args || {};
  if (name === "verify_x402_endpoint") {
    const u = validateTargetUrl(p.url, "url");
    validateMethod(p.method);
    validatePriceCap(p.max_expected_usdc, "max_expected_usdc");
    if (p.sample_body !== undefined) serializeSampleBody(p.sample_body);
    await assertResolvedPublic(u.hostname);
  } else if (name === "verify_mcp_server") {
    const u = validateTargetUrl(p.mcp_url, "mcp_url");
    await assertResolvedPublic(u.hostname);
  } else if (name === "preflight_agent_endpoints") {
    const eps = p.endpoints;
    if (!Array.isArray(eps) || eps.length < 1 || eps.length > 10)
      throw new Error("endpoints array required (1-10 entries of {url, method?})");
    validatePriceCap(p.max_price_usdc, "max_price_usdc");
    const urls = eps.map((e, i) => {
      const u = validateTargetUrl(e?.url, `endpoints[${i}].url`);
      validateMethod(e?.method, `endpoints[${i}].method`);
      return u;
    });
    await Promise.all(urls.map((u) => assertResolvedPublic(u.hostname)));
  }
}
const PATH_TO_TOOL = {
  "/v1/verify-x402": "verify_x402_endpoint",
  "/v1/verify-mcp": "verify_mcp_server",
  "/v1/preflight-batch": "preflight_agent_endpoints",
};

// ---------- tool: verify_x402_endpoint ----------
function addIssue(issues, code, severity, message, fix) {
  issues.push({ code, severity, message, fix });
}
const EVM_ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const BASE_FAMILY = new Set(["base", "base-mainnet", "eip155:8453"]);
function parseAmountAtomic(raw) {
  // Returns {atomic, nonAtomic} or null. x402 amounts are atomic-unit
  // strings; a decimal like "0.01" is interpreted as USDC and flagged.
  if (raw === undefined || raw === null || raw === "") return null;
  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || raw < 0) return null;
    return Number.isInteger(raw) ? { atomic: raw, nonAtomic: false }
      : { atomic: Math.round(raw * 1e6), nonAtomic: true };
  }
  const s = String(raw).trim();
  if (/^\d+$/.test(s)) return { atomic: Number(s), nonAtomic: false };
  if (/^\d+\.\d+$/.test(s)) return { atomic: Math.round(Number(s) * 1e6), nonAtomic: true };
  return null;
}
function emptyParsedPayment() {
  return {
    network: null, asset: null, asset_recognized_usdc: false,
    pay_to: null, pay_to_valid_evm: false,
    amount_atomic: null, amount_usdc: null,
    resource: null, resource_is_absolute_https: false,
  };
}
function pickAccept(accepts) {
  // Prefer the entry an agent would actually pay: exact + Base + USDC.
  let best = null, bestScore = -1;
  for (const a of accepts) {
    if (!a || typeof a !== "object") continue;
    let score = 0;
    if (a.scheme === "exact") score += 2;
    if (BASE_FAMILY.has(String(a.network || "").toLowerCase())) score += 2;
    if (String(a.asset || "").toLowerCase() === USDC_BASE.toLowerCase()) score += 2;
    if (EVM_ADDRESS.test(String(a.payTo || ""))) score += 1;
    if (score > bestScore) { bestScore = score; best = a; }
  }
  return best;
}
async function checkWellKnownX402(origin, targetUrl) {
  const out = { exists: false, status: null, lists_target_route: false };
  try {
    const r = await probe(`${origin}/.well-known/x402`, { method: "GET" });
    out.status = r.status;
    if (r.status !== 200) return { ...out, parseable: false };
    out.exists = true;
    const data = tryParseJson(r.text);
    if (!data || typeof data !== "object") return { ...out, parseable: false };
    const listed = [];
    const collect = (v) => {
      if (typeof v === "string") listed.push(v);
      else if (v && typeof v === "object") {
        for (const k of ["url", "resource", "href", "path"]) if (typeof v[k] === "string") listed.push(v[k]);
      }
    };
    for (const k of ["resources", "routes", "endpoints", "accepts"]) {
      if (Array.isArray(data[k])) data[k].forEach(collect);
      else if (data[k] && typeof data[k] === "object") Object.keys(data[k]).forEach(collect);
    }
    const norm = (s) => s.replace(/\/$/, "");
    const target = new URL(targetUrl);
    out.lists_target_route = listed.some((item) => {
      if (norm(item) === norm(targetUrl)) return true;
      try { return norm(new URL(item, origin).pathname) === norm(target.pathname) && new URL(item, origin).origin === origin; }
      catch { return false; }
    });
    return { ...out, parseable: true };
  } catch {
    return { ...out, parseable: false };
  }
}
async function verifyX402(payload, { checkWellKnown = true } = {}) {
  const target = validateTargetUrl(payload.url, "url");
  const method = validateMethod(payload.method);
  const maxExpected = validatePriceCap(payload.max_expected_usdc, "max_expected_usdc");
  const issues = [];
  const result = {
    url: target.toString(), method,
    verdict: "FAIL", bazaar_ready: false,
    http_status: null, final_url: null, x402_version: null, accepts_count: 0,
    parsed_payment: emptyParsedPayment(),
    well_known_x402: { exists: false, status: null, lists_target_route: false },
    issues,
  };

  const probeOpts = method === "POST"
    ? { method, body: serializeSampleBody(payload.sample_body), headers: { "Content-Type": "application/json", Accept: "application/json" } }
    : { method, headers: { Accept: "application/json" } };
  const [probeRes, wellKnown] = await Promise.all([
    probe(target.toString(), probeOpts).then((r) => ({ r })).catch((e) => ({ error: e })),
    checkWellKnown ? checkWellKnownX402(target.origin, target.toString()) : Promise.resolve(null),
  ]);
  if (wellKnown) result.well_known_x402 = {
    exists: wellKnown.exists, status: wellKnown.status, lists_target_route: wellKnown.lists_target_route,
  };

  if (probeRes.error) {
    const blocked = /^blocked private/.test(probeRes.error.message);
    addIssue(issues, blocked ? "SSRF_BLOCKED_REDIRECT" : "TARGET_UNREACHABLE", "high",
      blocked ? `Target redirected to a blocked private/metadata host: ${probeRes.error.message}`
              : `Target could not be probed: ${probeRes.error.message}`,
      blocked ? "Do not pay; the endpoint redirects to a non-public address."
              : "Check the URL is live and publicly reachable over https, then retry.");
  } else {
    const { r } = probeRes;
    result.http_status = r.status;
    result.final_url = r.finalUrl;
    const data = tryParseJson(r.text);
    if (data && typeof data === "object")
      result.x402_version = data.x402Version ?? data.x402_version ?? null;

    if (r.status === 200) {
      addIssue(issues, "NO_PAYMENT_GATE", "high",
        "Endpoint returned HTTP 200 without payment: it is free or its x402 gate is not enforced.",
        "If this endpoint should charge, enforce the x402 gate before running the tool; agents should not pay for a 200 response.");
    } else if (r.status !== 402) {
      addIssue(issues, "NOT_PAYMENT_REQUIRED", "high",
        `Expected HTTP 402 with x402 accepts, got HTTP ${r.status}.`,
        "Return 402 with an accepts array for unpaid requests; check the route/method is the paid one.");
    } else {
      const accepts = data && Array.isArray(data.accepts) ? data.accepts : null;
      result.accepts_count = accepts ? accepts.length : 0;
      const accept = accepts ? pickAccept(accepts) : null;
      if (!accept) {
        addIssue(issues, "MALFORMED_ACCEPTS", "high",
          "HTTP 402 body has no parseable accepts array.",
          "Return JSON {x402Version:1, accepts:[{scheme,network,maxAmountRequired,resource,payTo,asset,extra}]}.");
      } else {
        const pp = result.parsed_payment;
        pp.network = accept.network ?? null;
        pp.asset = accept.asset ?? null;
        pp.asset_recognized_usdc = String(accept.asset || "").toLowerCase() === USDC_BASE.toLowerCase();
        pp.pay_to = accept.payTo ?? accept.pay_to ?? null;
        pp.pay_to_valid_evm = EVM_ADDRESS.test(String(pp.pay_to || "")) &&
          String(pp.pay_to).toLowerCase() !== "0x0000000000000000000000000000000000000000";
        const amount = parseAmountAtomic(accept.maxAmountRequired ?? accept.amount ?? accept.max_amount_required);
        if (amount) { pp.amount_atomic = amount.atomic; pp.amount_usdc = round6(amount.atomic / 1e6); }
        pp.resource = accept.resource ?? null;
        pp.resource_is_absolute_https = typeof pp.resource === "string" && /^https:\/\/[^/]+/.test(pp.resource);

        if (accept.scheme !== "exact")
          addIssue(issues, "UNSUPPORTED_SCHEME", "high",
            `accepts scheme is ${JSON.stringify(accept.scheme ?? null)}, not "exact".`,
            'Use scheme "exact" for fixed-price USDC payments.');
        const net = String(accept.network || "").toLowerCase();
        if (net === "base") { /* canonical */ }
        else if (BASE_FAMILY.has(net))
          addIssue(issues, "NON_CANONICAL_NETWORK", "medium",
            `network is "${accept.network}"; canonical x402/Bazaar form is "base". Some facilitators and catalogs reject or mis-index the alias.`,
            'Advertise network: "base" in accepts (and normalize incoming payment payloads).');
        else
          addIssue(issues, "UNSUPPORTED_NETWORK", "high",
            `network is ${JSON.stringify(accept.network ?? null)}, not Base ("base"). An agent holding Base USDC cannot pay this as advertised.`,
            'Advertise network: "base" with the Base USDC asset, or document the other network clearly.');
        if (!pp.asset_recognized_usdc)
          addIssue(issues, "ASSET_NOT_BASE_USDC", "high",
            `asset ${JSON.stringify(pp.asset)} is not Base USDC (${USDC_BASE}).`,
            `Set asset to the Base USDC contract ${USDC_BASE}.`);
        if (!pp.pay_to_valid_evm)
          addIssue(issues, "INVALID_PAY_TO", "high",
            `payTo ${JSON.stringify(pp.pay_to)} is not a valid non-zero EVM address.`,
            "Set payTo to the Base wallet address that should receive USDC.");
        if (!amount)
          addIssue(issues, "MISSING_AMOUNT", "high",
            "accepts entry has no parseable maxAmountRequired/amount.",
            "Set maxAmountRequired to the price in atomic USDC units (6 decimals), e.g. \"10000\" for $0.01.");
        else {
          if (amount.nonAtomic)
            addIssue(issues, "AMOUNT_NOT_ATOMIC", "medium",
              `Amount ${JSON.stringify(accept.maxAmountRequired ?? accept.amount)} looks like a decimal USDC value, not atomic units; interpreted as $${pp.amount_usdc}.`,
              "Advertise the amount in atomic units (price × 1e6) as an integer string.");
          if (maxExpected !== null && pp.amount_usdc > maxExpected)
            addIssue(issues, "PRICE_EXCEEDS_CAP", "high",
              `Price $${pp.amount_usdc} exceeds your cap of $${maxExpected}.`,
              "Do not pay, or raise max_expected_usdc if this price is expected.");
        }
        if (!pp.resource)
          addIssue(issues, "MISSING_RESOURCE", "medium",
            "accepts entry has no resource URL; catalogs (Bazaar/x402scan) cannot index this route.",
            "Set resource to the absolute https URL of this endpoint.");
        else if (!pp.resource_is_absolute_https)
          addIssue(issues, "RESOURCE_NOT_ABSOLUTE_HTTPS", "medium",
            `resource ${JSON.stringify(pp.resource)} is not an absolute https URL.`,
            "Set resource to the full https URL of this endpoint, not a path.");
        else if (pp.resource.replace(/\/$/, "") !== target.toString().replace(/\/$/, ""))
          addIssue(issues, "RESOURCE_MISMATCH", "low",
            `resource ${pp.resource} does not match the probed URL ${target.toString()}.`,
            "Make resource exactly the canonical URL agents should pay for.");
        if (pp.asset_recognized_usdc && BASE_FAMILY.has(net)) {
          const extra = accept.extra || {};
          if (extra.name !== "USD Coin" || String(extra.version) !== "2")
            addIssue(issues, "MISSING_EIP712_EXTRA", "medium",
              "extra {name:\"USD Coin\", version:\"2\"} is missing or wrong; EIP-712 authorization signing may fail.",
              'Add extra: {name: "USD Coin", version: "2"} to the accepts entry.');
        }
        const hasDescription = typeof accept.description === "string" && accept.description.trim().length > 0;
        const hasOutputSchema = !!(accept.outputSchema && typeof accept.outputSchema === "object");
        if (!hasDescription)
          addIssue(issues, "BAZAAR_MISSING_DESCRIPTION", "low",
            "accepts entry has no description; Bazaar/catalog listings will be blank or rejected.",
            "Add a one-line description with what the endpoint returns and its price.");
        if (!hasOutputSchema)
          addIssue(issues, "BAZAAR_MISSING_OUTPUT_SCHEMA", "low",
            "accepts entry has no outputSchema; agents cannot discover input/output shapes from the 402.",
            "Add outputSchema {input:{type:\"http\",method,bodyType:\"json\",bodyFields}, output:{...}}.");
        result.bazaar_ready = net === "base" && pp.asset_recognized_usdc && pp.pay_to_valid_evm &&
          pp.resource_is_absolute_https && !!amount && hasDescription && hasOutputSchema &&
          accept.scheme === "exact";
      }
    }
  }

  if (checkWellKnown) {
    if (!result.well_known_x402.exists)
      addIssue(issues, "MISSING_WELL_KNOWN_X402", "low",
        `No /.well-known/x402 on ${target.origin} (status ${result.well_known_x402.status ?? "unreachable"}); agents cannot discover paid routes from the origin.`,
        "Publish /.well-known/x402 listing your paid resource URLs.");
    else if (!result.well_known_x402.lists_target_route)
      addIssue(issues, "WELL_KNOWN_MISSING_ROUTE", "low",
        "/.well-known/x402 exists but does not list this route.",
        "Add this endpoint's absolute URL to the resources list in /.well-known/x402.");
  }

  result.verdict = issues.some((i) => i.severity === "high") ? "FAIL"
    : issues.length ? "WARN" : "SAFE";
  return result;
}

// ---------- tool: verify_mcp_server ----------
function parseJsonRpcResponse(text, contentType, expectId) {
  // Handles plain JSON and SSE (text/event-stream) framed JSON-RPC.
  const direct = tryParseJson(text);
  if (direct && typeof direct === "object") return direct;
  if (/text\/event-stream/i.test(contentType || "") || /^\s*(event|data):/m.test(text)) {
    const messages = [];
    for (const line of text.split(/\r?\n/)) {
      const m = line.match(/^data:\s?(.*)$/);
      if (!m || m[1] === "[DONE]") continue;
      const parsed = tryParseJson(m[1]);
      if (parsed && typeof parsed === "object") messages.push(parsed);
    }
    return messages.find((m) => m.id === expectId) ||
      [...messages].reverse().find((m) => m.result !== undefined || m.error !== undefined) || null;
  }
  return null;
}
async function mcpCall(mcpUrl, rpc, sessionId) {
  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
  };
  if (sessionId) headers["Mcp-Session-Id"] = sessionId;
  const r = await probe(mcpUrl, { method: "POST", body: JSON.stringify(rpc), headers });
  return {
    status: r.status,
    sessionId: r.headers.get("mcp-session-id") || sessionId || null,
    data: parseJsonRpcResponse(r.text, r.headers.get("content-type"), rpc.id),
    text: r.text,
  };
}
async function discoveryCheck(origin, path, { json: wantJson = false } = {}) {
  try {
    const r = await probe(origin + path, { method: "GET" });
    if (r.status !== 200) return false;
    if (wantJson) return !!tryParseJson(r.text);
    return r.text.trim().length > 10 && !/<html/i.test(r.text.slice(0, 500));
  } catch { return false; }
}
async function verifyMcp(payload) {
  const target = validateTargetUrl(payload.mcp_url, "mcp_url");
  const fixes = [];
  const out = {
    mcp_url: target.toString(),
    score: 0, grade: "F",
    mcp_reachable: false, initialize_ok: false, payment_gated: false,
    protocol_version: null, server_name: null, server_version: null,
    tools: { count: 0, names: [], missing_description_count: 0, missing_schema_count: 0 },
    tools_list_ok: false,
    discovery: { agent_card_json: false, llms_txt: false, well_known_x402: false },
    score_breakdown: {},
    actionable_fixes: fixes,
  };
  const breakdown = out.score_breakdown;
  let sessionId = null;

  // initialize
  try {
    const init = await mcpCall(target.toString(), {
      jsonrpc: "2.0", id: 1, method: "initialize",
      params: {
        protocolVersion: "2025-03-26", capabilities: {},
        clientInfo: { name: "x402-guard-api", version: "1.0.0" },
      },
    }, null);
    out.mcp_reachable = true;
    sessionId = init.sessionId;
    if (init.status === 402) {
      out.payment_gated = true;
      fixes.push("MCP endpoint returns HTTP 402 on initialize; agents cannot discover tools before paying. Keep initialize/tools/list free and gate only paid tools/call.");
    }
    const result = init.data?.result;
    if (result && typeof result === "object") {
      out.initialize_ok = true;
      out.protocol_version = result.protocolVersion ?? null;
      out.server_name = result.serverInfo?.name ?? null;
      out.server_version = result.serverInfo?.version ?? null;
    } else if (!out.payment_gated) {
      fixes.push(`initialize did not return a JSON-RPC result (HTTP ${init.status}); check the URL is a streamable-HTTP MCP endpoint and returns JSON or SSE JSON-RPC.`);
    }
  } catch (e) {
    fixes.push(`MCP endpoint could not be reached: ${e.message}. Check it is publicly reachable over https.`);
  }
  breakdown.reachable = out.mcp_reachable ? 10 : 0;
  breakdown.initialize = out.initialize_ok ? 20 : 0;
  breakdown.protocol_version = out.protocol_version
    ? (SUPPORTED_MCP_PROTOCOLS.includes(out.protocol_version) ? 10 : 5) : 0;
  if (out.initialize_ok && !out.protocol_version)
    fixes.push("initialize result has no protocolVersion; echo the negotiated MCP protocol version.");
  else if (out.protocol_version && !SUPPORTED_MCP_PROTOCOLS.includes(out.protocol_version))
    fixes.push(`protocolVersion "${out.protocol_version}" is not a widely supported MCP version (${SUPPORTED_MCP_PROTOCOLS.join(", ")}).`);
  breakdown.server_info = out.server_name ? 5 : 0;
  if (out.initialize_ok && !out.server_name)
    fixes.push("initialize result has no serverInfo.name; identify your server to clients and registries.");

  // notifications/initialized (best effort) + tools/list
  if (out.initialize_ok) {
    try {
      await mcpCall(target.toString(), { jsonrpc: "2.0", method: "notifications/initialized" }, sessionId);
    } catch { /* stateless servers may reject; tools/list is what matters */ }
  }
  if (out.mcp_reachable && !out.payment_gated) {
    try {
      const list = await mcpCall(target.toString(), { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }, sessionId);
      const tools = list.data?.result?.tools;
      if (Array.isArray(tools)) {
        out.tools_list_ok = true;
        out.tools.count = tools.length;
        out.tools.names = tools.map((t) => String(t?.name ?? "")).filter(Boolean).slice(0, 100);
        out.tools.missing_description_count = tools.filter((t) => !String(t?.description ?? "").trim()).length;
        out.tools.missing_schema_count = tools.filter((t) =>
          !(t?.inputSchema && typeof t.inputSchema === "object")).length;
        if (!tools.length) fixes.push("tools/list returned zero tools; register at least one tool.");
        if (out.tools.missing_description_count)
          fixes.push(`${out.tools.missing_description_count} tool(s) have no description; agents pick tools by description, include price if paid.`);
        if (out.tools.missing_schema_count)
          fixes.push(`${out.tools.missing_schema_count} tool(s) have no inputSchema; publish JSON Schema for every tool input.`);
      } else {
        fixes.push(`tools/list did not return result.tools (HTTP ${list.status}); implement tools/list over the same transport.`);
      }
    } catch (e) {
      fixes.push(`tools/list call failed: ${e.message}.`);
    }
  }
  const tc = out.tools.count;
  breakdown.tools_present = out.tools_list_ok && tc > 0 ? 20 : 0;
  breakdown.tool_descriptions = tc ? Math.round(10 * (tc - out.tools.missing_description_count) / tc) : 0;
  breakdown.tool_schemas = tc ? Math.round(10 * (tc - out.tools.missing_schema_count) / tc) : 0;

  // discovery files on the origin
  const [agentCard, llms, wkx402] = await Promise.all([
    discoveryCheck(target.origin, "/.well-known/agent-card.json", { json: true }),
    discoveryCheck(target.origin, "/llms.txt"),
    discoveryCheck(target.origin, "/.well-known/x402", { json: true }),
  ]);
  out.discovery = { agent_card_json: agentCard, llms_txt: llms, well_known_x402: wkx402 };
  breakdown.discovery = (agentCard ? 5 : 0) + (llms ? 5 : 0) + (wkx402 ? 5 : 0);
  if (!agentCard) fixes.push("No /.well-known/agent-card.json on the origin; publish one so agents can discover this server.");
  if (!llms) fixes.push("No /llms.txt on the origin; add one summarizing the service for LLM agents.");
  if (!wkx402) fixes.push("No /.well-known/x402 on the origin; list paid routes there if tools are x402-paid.");

  out.score = Math.max(0, Math.min(100,
    Object.values(breakdown).reduce((a, b) => a + b, 0)));
  out.grade = out.score >= 85 ? "A" : out.score >= 70 ? "B" : out.score >= 55 ? "C" : out.score >= 40 ? "D" : "F";
  return out;
}

// ---------- tool: preflight_agent_endpoints ----------
async function preflightBatch(payload) {
  const maxPrice = validatePriceCap(payload.max_price_usdc, "max_price_usdc");
  const endpoints = payload.endpoints;
  const results = await Promise.all(endpoints.map(async (e) => {
    const url = String(e?.url ?? "");
    try {
      const r = await verifyX402(
        { url, method: e?.method, max_expected_usdc: maxPrice ?? undefined },
        { checkWellKnown: false });
      return {
        url: r.url, verdict: r.verdict, http_status: r.http_status,
        network: r.parsed_payment.network, amount_usdc: r.parsed_payment.amount_usdc,
        pay_to: r.parsed_payment.pay_to,
        flags: r.issues.map((i) => i.code),
      };
    } catch (err) {
      // One bad endpoint must not kill the batch.
      return {
        url, verdict: "FAIL", http_status: null, network: null,
        amount_usdc: null, pay_to: null, flags: ["PROBE_ERROR"],
        error: err.message,
      };
    }
  }));
  const summary = { total: results.length, safe: 0, warn: 0, fail: 0, total_estimated_usdc: 0 };
  for (const r of results) {
    summary[r.verdict.toLowerCase()]++;
    if (typeof r.amount_usdc === "number") summary.total_estimated_usdc += r.amount_usdc;
  }
  summary.total_estimated_usdc = round6(summary.total_estimated_usdc);
  return { summary, results };
}

// ---------- catalog / discovery ----------
const TOOLS = [
  {
    name: "verify_x402_endpoint", endpoint: "POST /v1/verify-x402", price_usd: 0.01,
    description: DESCRIPTIONS["/v1/verify-x402"],
    input_schema: { type: "object", properties: {
      url: { type: "string", example: "https://api.example.com/v1/tool" },
      method: { type: "string", enum: ["GET", "POST"], default: "POST" },
      sample_body: { type: "object", description: "JSON body sent with the unpaid probe (max 4 KB). No payment/auth headers are forwarded." },
      max_expected_usdc: { type: "number", example: 0.05 },
    }, required: ["url"] },
    output_schema: { type: "object", properties: {
      verdict: { type: "string", enum: ["SAFE", "WARN", "FAIL"] }, bazaar_ready: { type: "boolean" },
      http_status: { type: ["integer", "null"] }, x402_version: { type: ["integer", "null"] },
      accepts_count: { type: "integer" }, parsed_payment: { type: "object" },
      well_known_x402: { type: "object" },
      issues: { type: "array", items: { type: "object", properties: {
        code: { type: "string" }, severity: { type: "string" }, message: { type: "string" }, fix: { type: "string" } } } },
    } },
    example: { url: "https://api.example.com/v1/tool", method: "POST", sample_body: {}, max_expected_usdc: 0.05 },
  },
  {
    name: "verify_mcp_server", endpoint: "POST /v1/verify-mcp", price_usd: 0.015,
    description: DESCRIPTIONS["/v1/verify-mcp"],
    input_schema: { type: "object", properties: {
      mcp_url: { type: "string", example: "https://api.example.com/mcp" },
    }, required: ["mcp_url"] },
    output_schema: { type: "object", properties: {
      score: { type: "integer" }, grade: { type: "string" },
      mcp_reachable: { type: "boolean" }, initialize_ok: { type: "boolean" },
      protocol_version: { type: ["string", "null"] }, server_name: { type: ["string", "null"] },
      tools: { type: "object" }, discovery: { type: "object" }, actionable_fixes: { type: "array" },
    } },
    example: { mcp_url: "https://api.example.com/mcp" },
  },
  {
    name: "preflight_agent_endpoints", endpoint: "POST /v1/preflight-batch", price_usd: 0.02,
    description: DESCRIPTIONS["/v1/preflight-batch"],
    input_schema: { type: "object", properties: {
      max_price_usdc: { type: "number", example: 0.05 },
      endpoints: { type: "array", minItems: 1, maxItems: 10, items: { type: "object", properties: {
        url: { type: "string" }, method: { type: "string", enum: ["GET", "POST"], default: "POST" },
      }, required: ["url"] } },
    }, required: ["endpoints"] },
    output_schema: { type: "object", properties: {
      summary: { type: "object", properties: {
        total: { type: "integer" }, safe: { type: "integer" }, warn: { type: "integer" },
        fail: { type: "integer" }, total_estimated_usdc: { type: "number" } } },
      results: { type: "array", items: { type: "object", properties: {
        url: { type: "string" }, verdict: { type: "string" }, http_status: { type: ["integer", "null"] },
        network: { type: ["string", "null"] }, amount_usdc: { type: ["number", "null"] },
        pay_to: { type: ["string", "null"] }, flags: { type: "array" } } } },
    } },
    example: { max_price_usdc: 0.05, endpoints: [{ url: "https://api.example.com/v1/tool" }] },
  },
];
function catalog(base) {
  return {
    service: "x402-guard-api", version: "1.0.0",
    description: "Pre-payment safety checks for AI agents: verify an x402 endpoint before paying it, audit an MCP server, preflight a batch of paid endpoints. Probes never pay and never forward payment headers.",
    base_url: base,
    payment: { protocol: "x402", scheme: "exact", network: "base", asset: "USDC", asset_address: USDC_BASE },
    tools: TOOLS.map((t) => ({ ...t, url: `${base}${t.endpoint.split(" ")[1]}` })),
    free_endpoints: [`GET ${base}/v1/catalog`, `GET ${base}/health`, `GET ${base}/.well-known/x402`, `GET ${base}/.well-known/agent-card.json`, `GET ${base}/llms.txt`, `GET ${base}/openapi.json`],
    mcp: { endpoint: `POST ${base}/mcp`, url: `${base}/mcp`, transport: "streamable-http (JSON-RPC)", note: "Paid tools require x402 payment header on the /mcp request." },
  };
}
function llmsTxt(base) { return `# x402Guard Agent API

Pre-payment safety checks for AI agents. Before paying an unknown x402
endpoint, spend $0.01-$0.02 USDC (x402, Base) to verify it is safe to pay:
canonical network, real Base USDC asset, valid payTo, price within your
cap, absolute https resource, Bazaar-ready metadata, discovery files.
Probes never pay the target and never forward payment/auth headers.

## Endpoints
- GET ${base}/v1/catalog — free. Tool list, prices, schemas, examples.
- POST ${base}/v1/verify-x402 — $0.01.
  Body: {"url":"https://api.example.com/v1/tool","method":"POST",
  "sample_body":{},"max_expected_usdc":0.05}
  Returns verdict SAFE/WARN/FAIL, bazaar_ready, parsed_payment
  (network, asset, pay_to, amount_usdc, resource), well_known_x402,
  issues[] with code/severity/message/fix.
- POST ${base}/v1/verify-mcp — $0.015. Body: {"mcp_url":"https://api.example.com/mcp"}
  Runs MCP initialize + tools/list, checks tool descriptions/schemas and
  origin discovery (agent-card.json, llms.txt, .well-known/x402).
  Returns score 0-100, grade A-F, actionable_fixes.
- POST ${base}/v1/preflight-batch — $0.02.
  Body: {"max_price_usdc":0.05,"endpoints":[{"url":"https://..."}]} (1-10)
  Returns summary {total,safe,warn,fail,total_estimated_usdc} and
  per-endpoint verdict/flags.
- POST ${base}/mcp — MCP JSON-RPC (tools/list and get_service_catalog free; other tools/call paid per tool).

## Payment
x402 exact scheme, USDC on Base. Unpaid requests return HTTP 402 with an
accepts array. Discovery: ${base}/.well-known/x402
`; }

// ---------- OpenAPI (x402scan discovery) ----------
function paymentInfo(path, env) {
  return {
    price: { mode: "fixed", currency: "USD", amount: (PRICES[path] / 1e6).toFixed(6) },
    protocols: [{ x402: { scheme: "exact", network: network(env), payTo: env.PAY_TO_ADDRESS || "", asset: USDC_BASE } }],
  };
}
function openApiDoc(env, base) {
  const paths = {};
  for (const t of TOOLS) {
    const path = t.endpoint.split(" ")[1];
    paths[path] = { post: {
      operationId: t.name, summary: t.description, tags: ["x402Guard"],
      "x-payment-info": paymentInfo(path, env),
      requestBody: { required: true, content: { "application/json": { schema: t.input_schema, example: t.example } } },
      responses: {
        "200": { description: "OK", content: { "application/json": { schema: t.output_schema } } },
        "400": { description: "Bad Request" },
        "402": { description: "Payment Required" },
      },
    } };
  }
  for (const [path, summary] of [
    ["/v1/catalog", "Free. Tool catalog with prices, schemas, examples."],
    ["/health", "Free. Health check."],
    ["/.well-known/x402", "Free. x402 discovery document."],
    ["/.well-known/agent-card.json", "Free. Agent card."],
    ["/llms.txt", "Free. LLM-readable service summary."],
    ["/openapi.json", "Free. This OpenAPI document."],
  ]) paths[path] = { get: { operationId: "get_" + path.replace(/[^a-z0-9]+/gi, "_"), summary,
    "x-free": true,
    responses: { "200": { description: "OK" } } } };
  return {
    openapi: "3.1.0",
    info: { title: "x402Guard Agent API", version: "1.0.0",
      description: "Pre-payment safety checks for AI agents: verify x402 endpoints, audit MCP servers, preflight paid endpoint batches. Paid per call via x402 (USDC on Base).",
      "x-guidance": "Start with GET /v1/catalog (free). Before paying an unknown x402 endpoint, call POST /v1/verify-x402 ($0.01, {url, method?, sample_body?, max_expected_usdc?}) and only pay on SAFE (or WARN within your risk tolerance). Audit MCP servers with POST /v1/verify-mcp ($0.015, {mcp_url}). Check up to 10 endpoints with POST /v1/preflight-batch ($0.02, {endpoints:[{url}], max_price_usdc?}). Unpaid requests return HTTP 402 with x402 accepts; pay USDC on Base and retry with the X-PAYMENT header. An Idempotency-Key header makes retries safe. MCP is also available at POST /mcp." },
    servers: [{ url: base }],
    ...(env.PAY_TO_ADDRESS ? { "x-discovery": { ownershipProofs: [env.PAY_TO_ADDRESS] } } : {}),
    paths,
  };
}

// ---------- x402 gate (this service's own paywall) ----------
function isSandbox(env) { return String(env.X402_SANDBOX ?? "false").toLowerCase() === "true"; }
function network(env) {
  const n = String(env.X402_NETWORK || "base").toLowerCase();
  return n === "base-mainnet" || n === "eip155:8453" ? "base" : n;
}
function facilitatorUrl(env) {
  return String(env.FACILITATOR_URL || DEFAULT_FACILITATOR).replace(/\/$/, "");
}
function configError(env) {
  if (String(env.X402_ENABLED ?? "true").toLowerCase() === "false" || isSandbox(env)) return null;
  // Fail-closed: without a pay-to address we cannot accept payment.
  // FACILITATOR_URL has a default, so it is not required.
  return env.PAY_TO_ADDRESS ? null
    : "server misconfigured: missing PAY_TO_ADDRESS (set it, or X402_SANDBOX=true for local testing)";
}
function toolFor(path) { return TOOLS.find((t) => t.endpoint.endsWith(path)); }
function accepts(path, env, base) {
  const tool = toolFor(path);
  return [{
    scheme: "exact",
    network: network(env),
    maxAmountRequired: String(PRICES[path]),
    amount: String(PRICES[path]),
    resource: base ? `${base}${path}` : path,
    description: DESCRIPTIONS[path],
    mimeType: "application/json",
    payTo: env.PAY_TO_ADDRESS || "",
    maxTimeoutSeconds: 60,
    asset: USDC_BASE,
    extra: { name: "USD Coin", version: "2" },
    outputSchema: {
      input: { type: "http", method: "POST", bodyType: "json", bodyFields: tool?.input_schema?.properties || {} },
      output: tool?.output_schema || { type: "object" },
    },
  }];
}
function paymentRequired(path, env, base, why, detail) {
  const tool = toolFor(path);
  return json(402, {
    x402Version: 1, error: why, ...(detail ? { facilitatorDetail: detail } : {}), accepts: accepts(path, env, base),
    discovery: { description: DESCRIPTIONS[path], input_schema: tool?.input_schema, output_schema: tool?.output_schema },
  });
}
// Discovery probes (Bazaar/x402scan) often POST an empty body unpaid.
// No payment header -> 402 challenge before body parsing/validation.
// With a payment header, validation still runs before verify/settle,
// so malformed or SSRF input is 400 and never charged.
function unpaidChallenge(request, path, env, base) {
  if (String(env.X402_ENABLED ?? "true").toLowerCase() === "false") return null;
  const cfg = configError(env);
  if (cfg) return json(500, { error: cfg });
  const header = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT") || "";
  if (header) return null;
  return paymentRequired(path, env, base, "payment required");
}
// Returns [ok, reason, httpStatusIfNotOk, detail?]. Fail-closed.
async function paymentOk(request, path, env, base) {
  if (String(env.X402_ENABLED ?? "true").toLowerCase() === "false") return [true, "disabled", 200];
  const cfg = configError(env);
  if (cfg) return [false, cfg, 500];
  const header = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT") || "";
  if (!header) return [false, "payment required", 402];
  if (isSandbox(env)) return [["sandbox-ok", "test-paid"].includes(header.trim()), "sandbox", 402];
  const facilitator = facilitatorUrl(env);
  let payload;
  try { payload = JSON.parse(atob(header)); }
  catch { return [false, "invalid X-PAYMENT header", 402, { stage: "decode" }]; }
  if (payload.network === "base-mainnet" || payload.network === "eip155:8453") payload.network = "base";
  if (payload.accepted && (payload.accepted.network === "base-mainnet" || payload.accepted.network === "eip155:8453"))
    payload.accepted.network = "base";
  const body = JSON.stringify({ x402Version: 1, paymentPayload: payload, paymentRequirements: accepts(path, env, base)[0] });
  try {
    const vResp = await fetch(`${facilitator}/verify`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body,
    });
    const vText = await vResp.text();
    const vData = tryParseJson(vText);
    if (!vResp.ok || !vData || vData.isValid !== true)
      return [false, `facilitator rejected payment: ${vData?.invalidReason || `verify HTTP ${vResp.status}`}`, 402, { stage: "verify", status: vResp.status, body: vData ?? vText }];
    const sResp = await fetch(`${facilitator}/settle`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body,
    });
    const sText = await sResp.text();
    const sData = tryParseJson(sText);
    if (!sResp.ok || !sData || sData.success !== true)
      return [false, `payment settlement failed: ${sData?.errorReason || sData?.error || `settle HTTP ${sResp.status}`}`, 402, { stage: "settle", status: sResp.status, body: sData ?? sText }];
    return [true, "facilitator", 200];
  } catch (e) {
    return [false, `facilitator error: ${e.message}`, 502];
  }
}

// ---------- MCP (JSON-RPC over HTTP) ----------
const TOOL_TO_PATH = {
  verify_x402_endpoint: "/v1/verify-x402",
  verify_mcp_server: "/v1/verify-mcp",
  preflight_agent_endpoints: "/v1/preflight-batch",
};
async function runTool(name, args) {
  if (name === "verify_x402_endpoint") return verifyX402(args || {});
  if (name === "verify_mcp_server") return verifyMcp(args || {});
  if (name === "preflight_agent_endpoints") return preflightBatch(args || {});
  throw new Error(`unknown tool: ${name}`);
}
async function handleMcp(request, env, base) {
  let rpc;
  try { rpc = await request.json(); }
  catch { return json(400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }); }
  const { id = null, method, params = {} } = rpc;
  const reply = (result) => json(200, { jsonrpc: "2.0", id, result });
  const fail = (code, message) => json(200, { jsonrpc: "2.0", id, error: { code, message } });
  if (method === "initialize") {
    const requested = params?.protocolVersion;
    return reply({
      protocolVersion: SUPPORTED_MCP_PROTOCOLS.includes(requested) ? requested : "2025-03-26",
      capabilities: { tools: {} },
      serverInfo: { name: "x402-guard-api", version: "1.0.0" },
    });
  }
  if (method === "notifications/initialized") return new Response(null, { status: 202, headers: CORS_HEADERS });
  if (method === "ping") return reply({});
  if (method === "tools/list")
    return reply({ tools: [
      { name: "get_service_catalog",
        description: "Free. List x402Guard tools, x402 prices, input/output schemas, and examples. No payment required.",
        inputSchema: { type: "object", properties: {} } },
      ...TOOLS.map((t) => ({ name: t.name, description: `${t.description} Price: $${t.price_usd} via x402.`, inputSchema: t.input_schema })),
    ] });
  if (method === "tools/call") {
    if (params.name === "get_service_catalog") {
      const data = catalog(base);
      return reply({ content: [{ type: "text", text: JSON.stringify(data) }], structuredContent: data });
    }
    const path = TOOL_TO_PATH[params.name];
    if (!path) return fail(-32602, `unknown tool: ${params.name}`);
    let idemKey;
    try { idemKey = idempotencyKey(request, `/mcp:${params.name}`); }
    catch (e) { return json(400, { jsonrpc: "2.0", id, error: { code: -32602, message: e.message } }); }
    const cached = idempotencyGet(idemKey);
    if (cached) return cached;
    const challenge = unpaidChallenge(request, path, env, base);
    if (challenge) return challenge;
    try { await validateToolInput(params.name, params.arguments || {}); }
    catch (e) { return json(400, { jsonrpc: "2.0", id, error: { code: -32602, message: e.message } }); }
    const [ok, why, status, detail] = await paymentOk(request, path, env, base);
    if (!ok) return status === 402 ? paymentRequired(path, env, base, why, detail)
      : json(status, { error: why, ...(detail ? { facilitatorDetail: detail } : {}) });
    try {
      const data = await runTool(params.name, params.arguments || {});
      return await idempotencyStore(idemKey,
        reply({ content: [{ type: "text", text: JSON.stringify(data) }], structuredContent: data }));
    } catch (e) {
      if (/^blocked private/.test(e.message))
        return json(400, { jsonrpc: "2.0", id, error: { code: -32602, message: e.message } });
      return reply({ content: [{ type: "text", text: `Error: ${e.message}` }], isError: true });
    }
  }
  return fail(-32601, `method not found: ${method}`);
}

// ---------- router ----------
export default {
  async fetch(request, env = {}) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/$/, "") || "/";
    const base = String(env.PUBLIC_BASE_URL || url.origin).replace(/\/$/, "");

    if (request.method === "OPTIONS")
      return new Response(null, { status: 204, headers: CORS_HEADERS });

    if (request.method === "GET") {
      if (path === "/health") return json(200, { ok: true, service: "x402-guard-api" });
      if (path === "/") return json(200, catalog(base));
      if (path === "/v1/catalog") return json(200, catalog(base));
      if (path === "/openapi.json") return json(200, openApiDoc(env, base));
      if (path === "/.well-known/x402")
        return json(200, {
          version: 1, x402Version: 1,
          resources: Object.keys(PRICES).map((p) => `${base}${p}`),
          ...(env.PAY_TO_ADDRESS ? { ownershipProofs: [env.PAY_TO_ADDRESS] } : {}),
        });
      if (path === "/.well-known/agent-card.json")
        return json(200, {
          name: "x402Guard Agent API",
          description: "Pre-payment safety checks for AI agents: verify x402 endpoints, audit MCP servers, preflight paid endpoint batches. Deterministic JSON, x402 micropayments.",
          url: base, version: "1.0.0",
          capabilities: TOOLS.map((t) => t.name),
          endpoints: { catalog: `${base}/v1/catalog`, mcp: `${base}/mcp` },
          payment: { protocol: "x402", network: network(env), asset: "USDC", payTo: env.PAY_TO_ADDRESS || "" },
        });
      if (path === "/llms.txt")
        return new Response(llmsTxt(base), { headers: { "Content-Type": "text/plain; charset=utf-8", ...CORS_HEADERS } });
      return json(404, { error: "not found", path,
        paths: ["/", "/health", "/v1/catalog", ...Object.keys(PRICES), "/mcp", "/.well-known/x402", "/.well-known/agent-card.json", "/llms.txt", "/openapi.json"] });
    }

    if (request.method === "POST") {
      if (path === "/mcp") return handleMcp(request, env, base);
      if (!(path in PRICES)) return json(404, { error: "not found", path });
      let idemKey;
      try { idemKey = idempotencyKey(request, path); }
      catch (e) { return json(400, { error: e.message }); }
      const cached = idempotencyGet(idemKey);
      if (cached) return cached;
      const challenge = unpaidChallenge(request, path, env, base);
      if (challenge) return challenge;
      let payload;
      try { payload = await request.json(); }
      catch { return json(400, { error: "invalid JSON body" }); }
      // Input validation (incl. SSRF + DNS rebinding) before verify/settle.
      try { await validateToolInput(PATH_TO_TOOL[path], payload); }
      catch (e) { return json(400, { error: e.message }); }
      const [ok, why, status, detail] = await paymentOk(request, path, env, base);
      if (!ok) return status === 402 ? paymentRequired(path, env, base, why, detail)
        : json(status, { error: why, ...(detail ? { facilitatorDetail: detail } : {}) });
      try {
        const data = await runTool(PATH_TO_TOOL[path], payload);
        return await idempotencyStore(idemKey, json(200, data));
      } catch (e) {
        return json(/^blocked private/.test(e.message) ? 400 : 500, { error: e.message });
      }
    }

    return json(405, { error: "method not allowed" });
  },
};
