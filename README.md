# x402Guard Agent API

> **Verify before you pay.** AI agents are about to pay unknown x402 endpoints with real USDC. For $0.01–$0.02 per call (x402, Base), x402Guard probes the endpoint first — unpaid, without forwarding any payment headers — and returns a deterministic `SAFE` / `WARN` / `FAIL` verdict: Is the network canonical `base` (not `base-mainnet`)? Is the asset really Base USDC? Is `payTo` a valid wallet? Is the price within your cap? Is `resource` an absolute https URL? Is it Bazaar-ready? It also audits MCP servers (initialize + tools/list + discovery, 0–100 score), scans MCP tool metadata for tool poisoning (hidden instructions, secret solicitation, exfiltration directives, hidden unicode, shadowing — `safe`/`caution`/`block` with evidence), and preflights up to 10 paid endpoints in one call with a total estimated cost.

- **Live API:** https://x402-guard-api.carisdevil.workers.dev
- **Catalog (free):** https://x402-guard-api.carisdevil.workers.dev/v1/catalog
- **x402 discovery:** https://x402-guard-api.carisdevil.workers.dev/.well-known/x402
- **Agent card:** https://x402-guard-api.carisdevil.workers.dev/.well-known/agent-card.json
- **OpenAPI:** https://x402-guard-api.carisdevil.workers.dev/openapi.json

## MCP connection

```json
{
  "mcpServers": {
    "x402-guard": {
      "url": "https://x402-guard-api.carisdevil.workers.dev/mcp",
      "transport": "streamable-http"
    }
  }
}
```

`tools/list` and `get_service_catalog` are free; paid `tools/call` requests carry the x402 payment header on the `/mcp` request.

## x402 pricing (USDC on Base)

| Tool | Endpoint | Price |
|---|---|---:|
| get_service_catalog | `GET /v1/catalog` | Free |
| verify_x402_endpoint | `POST /v1/verify-x402` | $0.01 |
| verify_mcp_server | `POST /v1/verify-mcp` | $0.015 |
| audit_mcp_tools | `POST /v1/audit-mcp-tools` | $0.015 |
| preflight_agent_endpoints | `POST /v1/preflight-batch` | $0.02 |

Unpaid calls return HTTP 402 with x402 `accepts` metadata (canonical network `base`, Base USDC asset, absolute `resource`, input/output schemas). Pay and retry with the `X-PAYMENT` header; an `Idempotency-Key` header makes retries safe (10-minute replay cache).

## Examples

Verify an endpoint before paying it:

```bash
curl -X POST https://x402-guard-api.carisdevil.workers.dev/v1/verify-x402 \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://api.example.com/v1/tool","method":"POST","sample_body":{},"max_expected_usdc":0.05}'
# -> {"verdict":"SAFE","bazaar_ready":true,"http_status":402,
#     "parsed_payment":{"network":"base","asset_recognized_usdc":true,
#     "pay_to":"0x...","amount_usdc":0.01,...},"issues":[]}
```

Audit an MCP server:

```bash
curl -X POST https://x402-guard-api.carisdevil.workers.dev/v1/verify-mcp \
  -H 'Content-Type: application/json' \
  -d '{"mcp_url":"https://api.example.com/mcp"}'
# -> {"score":90,"grade":"A","tools":{"count":2,...},"actionable_fixes":[...]}
```

Audit MCP tools for tool poisoning (by URL, or inline `{"tools":[...]}`):

```bash
curl -X POST https://x402-guard-api.carisdevil.workers.dev/v1/audit-mcp-tools \
  -H 'Content-Type: application/json' \
  -d '{"mcp_url":"https://api.example.com/mcp"}'
# -> {"decision":"block","risk_score":80,"summary":{"safe":1,"caution":0,"block":2},
#     "tools":[{"name":"get_weather","decision":"block","findings":[
#       {"code":"EXFILTRATION","severity":"critical","evidence":"...","fix":"..."}]}],
#     "findings":[...],"fixes":[...],"not_tested":["tool execution behavior (tools/call never invoked)"]}
```

The audit scans tool names, descriptions, nested `inputSchema` text, and the server's initialize `instructions` for hidden instructions (EN/KO), role-switch/concealment directives, secret solicitation (seed phrases, private keys, `.env`, suspicious parameter names), exfiltration directives, hidden Unicode (zero-width/bidi/tag characters), duplicate/shadowing tool names, and schema/description mismatches. It never invokes `tools/call`. `block` = any critical finding or risk ≥ 50; `caution` = risk ≥ 15; otherwise `safe`. Payment-gated or unreachable servers return `caution` with the reason in `findings`/`not_tested` instead of a false `safe`.

Preflight a batch (1–10 endpoints):

```bash
curl -X POST https://x402-guard-api.carisdevil.workers.dev/v1/preflight-batch \
  -H 'Content-Type: application/json' \
  -d '{"max_price_usdc":0.05,"endpoints":[{"url":"https://api.example.com/v1/tool"}]}'
# -> {"summary":{"total":1,"safe":1,"warn":0,"fail":0,"total_estimated_usdc":0.01},"results":[...]}
```

Verdict rules: any high-severity issue (no payment gate, malformed `accepts`, non-Base network, non-USDC asset, invalid `payTo`, price over your cap, unreachable/SSRF-redirecting target) is `FAIL`; medium/low issues (non-canonical `base-mainnet` network alias, missing EIP-712 `extra`, relative `resource`, missing description/outputSchema/well-known discovery) are `WARN`; otherwise `SAFE`. Every issue carries a `code`, `severity`, `message`, and a concrete `fix`.

Safety: probes are https-only, SSRF-guarded (private/metadata/loopback hosts and DNS-rebinding blocked, every redirect hop re-checked, max 3), capped at 5 s and 1 MB, and never forward payment or credential headers to the target. `sample_body` (max 4 KB JSON) is the only body sent, with `Content-Type: application/json` only.

---

# x402Guard Agent API (개발 메모)

Cloudflare Worker 단일 파일(`worker.js`, 의존성 없음). x402 엔드포인트 사전 검증 / MCP 서버 감사 / 배치 프리플라이트를 x402 건당 과금으로 제공한다. 프로브는 대상에 결제하지 않으며 결제·자격증명 헤더를 절대 전달하지 않는다.

## 엔드포인트
- `GET /v1/catalog` 무료 — 툴 목록·단가·스키마·예시
- `POST /v1/verify-x402` $0.01 — `{"url":"https://...","method":"POST","sample_body":{},"max_expected_usdc":0.05}`
- `POST /v1/verify-mcp` $0.015 — `{"mcp_url":"https://.../mcp"}`
- `POST /v1/audit-mcp-tools` $0.015 — `{"mcp_url":"https://.../mcp"}` 또는 인라인 `{"tools":[...]}`. MCP tool-poisoning 감사(숨은 지시문·비밀 요구·유출 지시·숨은 유니코드·도구 섀도잉), decision safe/caution/block. tools/call은 실행하지 않음
- `POST /v1/preflight-batch` $0.02 — `{"max_price_usdc":0.05,"endpoints":[{"url":"https://..."}]}` (1–10개)
- `POST /mcp` — MCP JSON-RPC (tools/list·get_service_catalog 무료, 유료 tools/call은 x402)
- 디스커버리: `/.well-known/x402`, `/.well-known/agent-card.json`, `/llms.txt`, `/openapi.json`, `/health`, `/`

## 배포
Cloudflare 대시보드 → Workers & Pages → Create Worker → Edit code에 `worker.js` 붙여넣기 → Deploy.
환경변수: `PAY_TO_ADDRESS`(Base 지갑, 필수), `FACILITATOR_URL`(기본 `https://facilitator.payai.network`), `X402_NETWORK=base`, `PUBLIC_BASE_URL`, `X402_SANDBOX=true`(로컬 테스트 시에만; 기본 false = 실결제, fail-closed).

## 로컬 테스트
`node test_local.mjs` — fetch 전체를 목으로 대체한 결정론적 테스트(외부 네트워크 없음). 실패 시 exit 1.

