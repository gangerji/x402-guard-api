// Deterministic local tests: global fetch is fully mocked (DoH, facilitator,
// and every probe target). No real network access.
// Run: node test_local.mjs   (exit 1 on any failed assertion)
import worker from "./worker.js";

let passed = 0, failed = 0;
function check(name, cond, extra = "") {
  if (cond) { passed++; console.log(`ok - ${name}`); }
  else { failed++; console.error(`FAIL - ${name} ${extra}`); }
}
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// ---------- mock fetch ----------
const calls = [];
const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const TARGET_PAYTO = "0x1111111111111111111111111111111111111111";
function jsonResp(status, obj, headers = {}) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json", ...headers } });
}
function x402Body(resource, overrides = {}) {
  return {
    x402Version: 1, error: "payment required",
    accepts: [{
      scheme: "exact", network: "base", maxAmountRequired: "10000",
      resource, description: "Demo tool ($0.01)", mimeType: "application/json",
      payTo: TARGET_PAYTO, maxTimeoutSeconds: 60, asset: USDC,
      extra: { name: "USD Coin", version: "2" },
      outputSchema: { input: { type: "http", method: "POST", bodyType: "json", bodyFields: {} }, output: { type: "object" } },
      ...overrides,
    }],
  };
}
globalThis.fetch = async (url, opts = {}) => {
  const u = new URL(String(url));
  const method = opts.method || "GET";
  calls.push({ url: u.toString(), method, headers: opts.headers || {}, body: opts.body });
  const host = u.hostname, path = u.pathname;

  if (host === "cloudflare-dns.com") {
    const name = u.searchParams.get("name"), type = u.searchParams.get("type");
    if (name === "rebinding.example.com" && type === "A")
      return jsonResp(200, { Answer: [{ data: "127.0.0.1" }] });
    return jsonResp(200, { Answer: [] });
  }
  if (host === "facilitator.payai.network") {
    const body = String(opts.body || "");
    if (path === "/verify")
      return body.includes("bad-pay")
        ? jsonResp(200, { isValid: false, invalidReason: "bad signature" })
        : jsonResp(200, { isValid: true });
    if (path === "/settle") return jsonResp(200, { success: true, transaction: "0xabc" });
  }
  if (host === "good.example.com") {
    if (path === "/v1/tool") return jsonResp(402, x402Body("https://good.example.com/v1/tool"));
    if (path === "/.well-known/x402") return jsonResp(200, { version: 1, resources: ["https://good.example.com/v1/tool"] });
  }
  if (host === "warn.example.com") {
    if (path === "/v1/tool") return jsonResp(402, x402Body("https://warn.example.com/v1/tool", { network: "base-mainnet" }));
    return jsonResp(404, { error: "not found" });
  }
  if (host === "free.example.com" && path === "/v1/tool") return jsonResp(200, { ok: true, free: true });
  if (host === "redirect.example.com" && path === "/v1/tool")
    return new Response(null, { status: 302, headers: { Location: "https://127.0.0.1/admin" } });
  if (host === "mcp.example.com") {
    if (path === "/mcp") {
      const rpc = JSON.parse(opts.body);
      if (rpc.method === "initialize")
        return jsonResp(200, { jsonrpc: "2.0", id: rpc.id, result: {
          protocolVersion: "2025-03-26", capabilities: { tools: {} },
          serverInfo: { name: "demo-mcp", version: "2.0.0" } } });
      if (rpc.method === "notifications/initialized") return new Response(null, { status: 202 });
      if (rpc.method === "tools/list")
        return jsonResp(200, { jsonrpc: "2.0", id: rpc.id, result: { tools: [
          { name: "alpha", description: "Alpha tool", inputSchema: { type: "object", properties: {} } },
          { name: "beta", inputSchema: { type: "object", properties: {} } },
        ] } });
    }
    if (path === "/.well-known/agent-card.json") return jsonResp(200, { name: "demo-mcp" });
    if (path === "/llms.txt") return new Response("# demo-mcp\nTools for agents.\n", { headers: { "Content-Type": "text/plain" } });
    return jsonResp(404, { error: "not found" });
  }
  if (host === "sse.example.com") {
    if (path === "/mcp") {
      const rpc = JSON.parse(opts.body);
      const result = rpc.method === "initialize"
        ? { protocolVersion: "2025-03-26", capabilities: { tools: {} }, serverInfo: { name: "sse-mcp", version: "1.0.0" } }
        : rpc.method === "tools/list"
          ? { tools: [{ name: "only", description: "Only tool", inputSchema: { type: "object" } }] }
          : null;
      if (result === null) return new Response(null, { status: 202 });
      const payload = JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result });
      return new Response(`event: message\ndata: ${payload}\n\n`,
        { headers: { "Content-Type": "text/event-stream" } });
    }
    return jsonResp(404, { error: "not found" });
  }
  return jsonResp(404, { error: "not found" });
};

// ---------- helpers ----------
const PAY_TO = "0x000000000000000000000000000000000000dEaD";
const env = { PAY_TO_ADDRESS: PAY_TO, X402_SANDBOX: "true", PUBLIC_BASE_URL: "https://guard.test" };
const paid = { "X-PAYMENT": "sandbox-ok" };
async function call(method, path, body, headers = {}, useEnv = env) {
  const r = await worker.fetch(new Request("https://guard.test" + path, {
    method, headers: { "Content-Type": "application/json", ...headers },
    body: body ? JSON.stringify(body) : undefined,
  }), useEnv);
  const text = await r.text();
  let data; try { data = JSON.parse(text); } catch { data = text; }
  return { status: r.status, data, headers: r.headers };
}
const probeCount = (substr) => calls.filter((c) => c.url.includes(substr)).length;

// ---------- free endpoints ----------
let r = await call("GET", "/health");
check("health 200", r.status === 200 && r.data.ok === true);
r = await call("GET", "/v1/catalog");
check("catalog lists 3 paid tools", r.status === 200 && r.data.tools.length === 3 &&
  eq(r.data.tools.map((t) => t.price_usd), [0.01, 0.015, 0.02]));
check("catalog payment network base", r.data.payment.network === "base" && r.data.payment.asset_address === USDC);
r = await call("GET", "/.well-known/x402");
check("well-known x402 lists 3 resources", r.status === 200 && r.data.resources.length === 3 &&
  r.data.resources[0] === "https://guard.test/v1/verify-x402");
r = await call("GET", "/.well-known/agent-card.json");
check("agent-card", r.status === 200 && r.data.capabilities.includes("verify_x402_endpoint"));
r = await call("GET", "/llms.txt");
check("llms.txt mentions endpoints", r.status === 200 && String(r.data).includes("/v1/verify-x402"));
r = await call("GET", "/openapi.json");
const pi = r.data.paths["/v1/verify-x402"].post["x-payment-info"];
check("openapi x-payment-info", pi.price.amount === "0.010000" &&
  pi.protocols[0].x402.network === "base" && pi.protocols[0].x402.asset === USDC &&
  pi.protocols[0].x402.payTo === PAY_TO);

// ---------- own x402 gate ----------
r = await call("POST", "/v1/verify-x402", { url: "https://good.example.com/v1/tool" });
check("unpaid -> 402", r.status === 402);
const acc = r.data.accepts?.[0] || {};
check("402 accepts canonical base + USDC + payTo + absolute resource",
  acc.network === "base" && acc.asset === USDC && acc.payTo === PAY_TO &&
  acc.resource === "https://guard.test/v1/verify-x402" &&
  acc.maxAmountRequired === "10000" && acc.amount === "10000" &&
  acc.extra.name === "USD Coin" && acc.extra.version === "2", JSON.stringify(acc));
check("CORS allows Idempotency-Key", (r.headers.get("access-control-allow-headers") || "").includes("Idempotency-Key"));
r = await call("POST", "/v1/verify-x402", { url: "https://good.example.com/v1/tool" }, {},
  { PUBLIC_BASE_URL: "https://guard.test" });
check("fail-closed without PAY_TO_ADDRESS (500, not free)", r.status === 500);

// ---------- unpaid invalid -> 402; paid SSRF/invalid -> 400 before settle ----------
for (const [name, body] of [
  ["http target", { url: "http://good.example.com/v1/tool" }],
  ["loopback IP", { url: "https://127.0.0.1/admin" }],
  ["metadata IP", { url: "https://169.254.169.254/latest/meta-data" }],
  ["localhost", { url: "https://localhost/admin" }],
  ["private IP", { url: "https://192.168.1.1/admin" }],
  ["credentials in URL", { url: "https://user:pass@good.example.com/v1/tool" }],
  ["DNS rebinding to loopback", { url: "https://rebinding.example.com/v1/tool" }],
  ["bad method", { url: "https://good.example.com/v1/tool", method: "DELETE" }],
  ["oversized sample_body", { url: "https://good.example.com/v1/tool", sample_body: { x: "a".repeat(5000) } }],
  ["negative cap", { url: "https://good.example.com/v1/tool", max_expected_usdc: -1 }],
]) {
  r = await call("POST", "/v1/verify-x402", body);
  check(`unpaid invalid -> 402 challenge: ${name}`, r.status === 402, `got ${r.status}`);
  r = await call("POST", "/v1/verify-x402", body, paid);
  check(`paid validation before settle: ${name} -> 400`, r.status === 400, `got ${r.status}`);
}
r = await call("POST", "/v1/preflight-batch",
  { endpoints: Array.from({ length: 11 }, () => ({ url: "https://good.example.com/v1/tool" })) }, paid);
check("preflight >10 endpoints -> 400 before settle", r.status === 400);
r = await call("POST", "/v1/verify-mcp", { mcp_url: "https://10.0.0.5/mcp" }, paid);
check("verify-mcp SSRF -> 400 before settle", r.status === 400);

// ---------- verify-x402 verdicts ----------
r = await call("POST", "/v1/verify-x402",
  { url: "https://good.example.com/v1/tool", sample_body: { hello: "world" }, max_expected_usdc: 0.05 }, paid);
check("verify good -> SAFE", r.status === 200 && r.data.verdict === "SAFE", JSON.stringify(r.data));
check("verify good bazaar_ready", r.data.bazaar_ready === true);
check("verify good parsed_payment", r.data.parsed_payment.network === "base" &&
  r.data.parsed_payment.asset_recognized_usdc === true &&
  r.data.parsed_payment.pay_to === TARGET_PAYTO && r.data.parsed_payment.pay_to_valid_evm === true &&
  r.data.parsed_payment.amount_atomic === 10000 && r.data.parsed_payment.amount_usdc === 0.01 &&
  r.data.parsed_payment.resource_is_absolute_https === true);
check("verify good well-known lists route", r.data.well_known_x402.exists === true &&
  r.data.well_known_x402.lists_target_route === true && r.data.x402_version === 1 && r.data.accepts_count === 1);
const goodProbes = calls.filter((c) => c.url === "https://good.example.com/v1/tool");
const lastProbe = goodProbes[goodProbes.length - 1];
check("probe forwards sample_body with Content-Type only (no payment/auth)",
  lastProbe.body === JSON.stringify({ hello: "world" }) &&
  lastProbe.headers["Content-Type"] === "application/json" &&
  !Object.keys(lastProbe.headers).some((k) => /payment|authorization|cookie/i.test(k)),
  JSON.stringify(lastProbe.headers));

r = await call("POST", "/v1/verify-x402", { url: "https://warn.example.com/v1/tool" }, paid);
check("verify base-mainnet -> WARN NON_CANONICAL_NETWORK", r.data.verdict === "WARN" &&
  r.data.issues.some((i) => i.code === "NON_CANONICAL_NETWORK") && r.data.bazaar_ready === false,
  JSON.stringify(r.data.issues));
r = await call("POST", "/v1/verify-x402", { url: "https://free.example.com/v1/tool" }, paid);
check("verify free 200 -> FAIL NO_PAYMENT_GATE", r.data.verdict === "FAIL" &&
  r.data.http_status === 200 && r.data.issues.some((i) => i.code === "NO_PAYMENT_GATE"));
r = await call("POST", "/v1/verify-x402",
  { url: "https://good.example.com/v1/tool", max_expected_usdc: 0.001 }, paid);
check("price over cap -> FAIL PRICE_EXCEEDS_CAP", r.data.verdict === "FAIL" &&
  r.data.issues.some((i) => i.code === "PRICE_EXCEEDS_CAP"));
r = await call("POST", "/v1/verify-x402", { url: "https://redirect.example.com/v1/tool" }, paid);
check("redirect to private -> FAIL SSRF_BLOCKED_REDIRECT", r.data.verdict === "FAIL" &&
  r.data.issues.some((i) => i.code === "SSRF_BLOCKED_REDIRECT"), JSON.stringify(r.data.issues));

// ---------- verify-mcp ----------
r = await call("POST", "/v1/verify-mcp", { mcp_url: "https://mcp.example.com/mcp" }, paid);
check("verify-mcp initialize + tools", r.status === 200 && r.data.mcp_reachable === true &&
  r.data.initialize_ok === true && r.data.protocol_version === "2025-03-26" &&
  r.data.server_name === "demo-mcp" && r.data.tools.count === 2 &&
  eq(r.data.tools.names, ["alpha", "beta"]) && r.data.tools.missing_description_count === 1 &&
  r.data.tools.missing_schema_count === 0, JSON.stringify(r.data));
check("verify-mcp discovery + score 90/A", r.data.discovery.agent_card_json === true &&
  r.data.discovery.llms_txt === true && r.data.discovery.well_known_x402 === false &&
  r.data.score === 90 && r.data.grade === "A" && r.data.actionable_fixes.length >= 2,
  `score=${r.data.score}`);
r = await call("POST", "/v1/verify-mcp", { mcp_url: "https://sse.example.com/mcp" }, paid);
check("verify-mcp SSE responses parsed", r.data.initialize_ok === true &&
  r.data.server_name === "sse-mcp" && r.data.tools.count === 1, JSON.stringify(r.data));

// ---------- preflight ----------
r = await call("POST", "/v1/preflight-batch", {
  max_price_usdc: 0.05,
  endpoints: [
    { url: "https://good.example.com/v1/tool" },
    { url: "https://warn.example.com/v1/tool" },
    { url: "https://free.example.com/v1/tool" },
  ],
}, paid);
check("preflight summary", r.status === 200 && eq(r.data.summary,
  { total: 3, safe: 1, warn: 1, fail: 1, total_estimated_usdc: 0.02 }), JSON.stringify(r.data.summary));
check("preflight per-endpoint flags", eq(r.data.results.map((x) => x.verdict), ["SAFE", "WARN", "FAIL"]) &&
  r.data.results[1].flags.includes("NON_CANONICAL_NETWORK") &&
  r.data.results[0].pay_to === TARGET_PAYTO && r.data.results[0].amount_usdc === 0.01);

// ---------- MCP surface ----------
r = await call("POST", "/mcp", { jsonrpc: "2.0", id: 1, method: "tools/list" });
check("mcp tools/list free, 4 tools", r.status === 200 && r.data.result.tools.length === 4 &&
  r.data.result.tools[0].name === "get_service_catalog");
r = await call("POST", "/mcp", { jsonrpc: "2.0", id: 2, method: "tools/call",
  params: { name: "get_service_catalog", arguments: {} } });
check("mcp get_service_catalog free", r.status === 200 && r.data.result.structuredContent.service === "x402-guard-api");
r = await call("POST", "/mcp", { jsonrpc: "2.0", id: 3, method: "tools/call",
  params: { name: "verify_x402_endpoint", arguments: { url: "https://good.example.com/v1/tool" } } });
check("mcp paid tool unpaid -> 402", r.status === 402);
r = await call("POST", "/mcp", { jsonrpc: "2.0", id: 4, method: "tools/call",
  params: { name: "verify_x402_endpoint", arguments: { url: "https://127.0.0.1/admin" } } });
check("mcp unpaid SSRF input -> 402 challenge", r.status === 402);
r = await call("POST", "/mcp", { jsonrpc: "2.0", id: 4, method: "tools/call",
  params: { name: "verify_x402_endpoint", arguments: { url: "https://127.0.0.1/admin" } } }, paid);
check("mcp paid tool SSRF -> 400 before settle", r.status === 400);
r = await call("POST", "/mcp", { jsonrpc: "2.0", id: 5, method: "tools/call",
  params: { name: "verify_x402_endpoint", arguments: { url: "https://good.example.com/v1/tool" } } }, paid);
check("mcp paid tool sandbox -> SAFE", r.status === 200 &&
  r.data.result.structuredContent.verdict === "SAFE");

// ---------- idempotency ----------
const before = probeCount("https://good.example.com/v1/tool");
const idem = { ...paid, "Idempotency-Key": "test-key-1" };
const first = await call("POST", "/v1/verify-x402", { url: "https://good.example.com/v1/tool" }, idem);
const mid = probeCount("https://good.example.com/v1/tool");
const second = await call("POST", "/v1/verify-x402", { url: "https://good.example.com/v1/tool" }, idem);
check("idempotent replay cached, target not re-probed",
  first.status === 200 && second.status === 200 &&
  second.headers.get("x-idempotent-replay") === "true" &&
  probeCount("https://good.example.com/v1/tool") === mid && mid === before + 1);

// ---------- facilitator flow (non-sandbox, default PayAI URL) ----------
const realEnv = { PAY_TO_ADDRESS: PAY_TO, PUBLIC_BASE_URL: "https://guard.test" };
const goodPayment = btoa(JSON.stringify({ x402Version: 1, scheme: "exact", network: "base-mainnet", payload: { signature: "0xsig" } }));
const facBefore = calls.filter((c) => c.url.includes("facilitator.payai.network")).length;
r = await call("POST", "/v1/verify-x402", { url: "https://good.example.com/v1/tool" },
  { "X-PAYMENT": goodPayment }, realEnv);
const facCalls = calls.filter((c) => c.url.includes("facilitator.payai.network")).slice(facBefore);
check("facilitator verify->settle at default PayAI URL", r.status === 200 &&
  eq(facCalls.map((c) => new URL(c.url).pathname), ["/verify", "/settle"]),
  JSON.stringify(facCalls.map((c) => c.url)));
check("payment payload network normalized to base for facilitator",
  JSON.parse(facCalls[0].body).paymentPayload.network === "base" &&
  JSON.parse(facCalls[0].body).paymentRequirements.network === "base");
const badPayment = btoa(JSON.stringify({ x402Version: 1, scheme: "exact", network: "base", payload: { signature: "bad-pay" } }));
r = await call("POST", "/v1/verify-x402", { url: "https://good.example.com/v1/tool" },
  { "X-PAYMENT": badPayment }, realEnv);
check("facilitator rejection -> 402", r.status === 402 && /bad signature/.test(r.data.error));

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
