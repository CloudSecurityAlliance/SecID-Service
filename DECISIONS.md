# Architecture Decision Records

Sequential log of decisions for SecID-Service.

---

## ADR-001: Cloudflare Workers as runtime

**Date:** 2025-02-01 (approx, from initial scaffolding)
**Status:** Accepted
**Decision method:** Human directive

**Goal:** Deploy a globally distributed, low-latency API for resolving SecID strings.

**Context:** SecID needs a lightweight API that's fast worldwide. The service is stateless (reads registry data, returns URLs). No database, no auth, no sessions.

**Decision:** Use Cloudflare Workers as the runtime platform.

**Rationale:** Edge deployment gives low latency globally. Workers' pricing model (CPU time, not duration) is ideal for a service that's mostly I/O-bound (KV reads). Free tier is generous (10M requests/month). Same platform hosts the static website via Workers Assets.

**Rejected alternatives:**
- **AWS Lambda + CloudFront** — More complex setup, cold starts, higher cost at low volume
- **Traditional VPS** — Single region, ops burden, no auto-scaling

---

## ADR-002: Hono as HTTP framework

**Date:** 2025-02-01 (approx, from initial scaffolding)
**Status:** Accepted
**Decision method:** AI default

**Goal:** Route HTTP requests in the Worker with minimal overhead.

**Context:** Need a lightweight router that works natively on Cloudflare Workers (Web Standards API, not Node.js).

**Decision:** Use Hono for HTTP routing.

**Rationale:** Hono is purpose-built for edge runtimes, tiny (~96 KB bundled), fast, and has first-class Cloudflare Workers support. TypeScript native.

**Rejected alternatives:**
- **itty-router** — Even smaller but less mature ecosystem
- **Raw fetch handler** — No routing abstraction, harder to maintain as endpoints grow

---

## ADR-003: Official MCP SDK for MCP server

**Date:** 2025-02-01 (approx, from initial implementation)
**Status:** Accepted
**Decision method:** AI default

**Goal:** Expose SecID as an MCP server so AI assistants can resolve security identifiers.

**Context:** MCP is the emerging standard for AI tool integration. Need to implement the Streamable HTTP transport for remote MCP servers on Cloudflare Workers.

**Decision:** Use `@modelcontextprotocol/sdk` with `WebStandardStreamableHTTPServerTransport`.

**Rationale:** Official SDK ensures protocol compliance and will track spec changes. The `WebStandardStreamableHTTPServerTransport` works directly on Workers without Node.js compatibility. Tool parameter schemas are defined with zod as the SDK requires.

**Rejected alternatives:**
- **Custom MCP implementation** — Protocol is complex (JSON-RPC, SSE, session management). Rolling our own would be fragile and drift from the spec.

---

## ADR-004: Astro for static website

**Date:** 2025-02-15 (approx, from website addition)
**Status:** Accepted
**Decision method:** AI default

**Goal:** Serve a documentation and demo website from the same Worker.

**Context:** Need a static site with the interactive resolver component. Served via Cloudflare Workers Assets (same deployment).

**Decision:** Use Astro to generate the static site, served from `website/dist/` via Workers Assets.

**Rationale:** Astro produces zero-JS static HTML by default, with islands for interactive components. The resolver is a `<script>` tag in an Astro component — no React/Vue runtime needed. Build output is plain HTML/CSS/JS.

**Rejected alternatives:**
- **Plain HTML** — Harder to maintain as pages grow, no component reuse
- **Next.js/Nuxt** — Overkill for a mostly-static site, heavier build output

---

## ADR-005: Bundled in-memory registry → KV-backed registry

**Date:** 2025-03-05
**Status:** Accepted
**Decision method:** Collaborative

**Goal:** Decouple registry data updates from Worker code deployments.

**Context:** The registry was compiled into `src/registry.ts` at build time — a giant TypeScript object bundled into the Worker. Every registry update (new namespace, pattern fix) required rebuilding and redeploying the entire Worker. The compiled registry was also excluded from git (`.gitignore`) since it was a build artifact.

**Decision:** Store registry data in Cloudflare KV (`secid_REGISTRY` namespace). Worker reads from KV at request time. `RegistryContext` provides per-request caching. `resolveFromKV()` fetches only the namespace(s) needed for each query.

**Rationale:** Registry updates become KV writes (no redeploy). Worker bundle drops from ~1.5 MB to ~1.2 MB (registry data removed from bundle). Per-request caching means repeated KV reads within one request are free. Partial fetching means a CVE lookup only loads the `advisory/mitre.org` namespace, not all 121.

**Rejected alternatives:**
- **Keep bundled registry** — Tight coupling between data and code, large bundle
- **External API/database** — Unnecessary complexity; KV is built into Workers and globally replicated

---

## ADR-006: KV registry upload via GitHub Actions

**Date:** 2025-03-05
**Status:** Accepted
**Decision method:** AI proposal, human approved

**Goal:** Automate registry data uploads when the spec repo changes.

**Context:** With KV-backed registry (ADR-005), need a way to push updated registry data. The SecID spec repo is the source of truth for registry JSON files.

**Decision:** GitHub Actions workflow (`registry-kv-upload.yml`) triggers on `repository_dispatch` from the spec repo or manual `workflow_dispatch`. Checks out both repos, runs tests, uploads to KV, then deploys the Worker.

**Rationale:** Fully automated pipeline from registry change to production. Tests run before upload. Manual trigger available for ad-hoc updates.

**Rejected alternatives:**
- **Manual wrangler CLI uploads** — Error-prone, no test gate
- **Webhook to Worker** — Worker would need write access to its own KV and a way to fetch/build registry data at runtime

---

## ADR-007: Observability via KV error logging

**Date:** 2025-03-05
**Status:** Accepted
**Decision method:** Collaborative — informed by operational philosophy of always-on, zero-config observability

**Goal:** Record errors with enough context to debug without external logging infrastructure.

**Context:** Cloudflare Workers have limited built-in observability. `console.log` output is ephemeral. Need persistent error records without adding external services (Sentry, Datadog, etc.).

**Decision:** Errors are recorded to `secid_OBSERVABILITY` KV namespace with UUIDv7 keys. Each entry captures error message, stack trace, request metadata, and parsed query state. Falls back to `console.log` if KV is unavailable.

**Rationale:** KV is already available (no new dependencies). UUIDv7 keys are time-sortable for browsing. Zero external services to configure or pay for. The fallback ensures errors are never silently lost.

**Rejected alternatives:**
- **External logging service** — Additional cost, config, and external dependency
- **Workers Analytics Engine** — Limited query capability, no stack traces

---

## ADR-008: Playwright E2E tests against live production site

**Date:** 2025-03-05
**Status:** Accepted
**Decision method:** Collaborative

**Goal:** Verify the full user experience — website, resolver, explorer, downloads, external links.

**Context:** Vitest with `@cloudflare/vitest-pool-workers` (since 2026-12-21 `@cloudflare/vitest-plugin`) tests the Worker logic in isolation. But the website's interactive resolver (form, example buttons, explorer drill-down) and integration with the live API had no test coverage.

**Decision:** Playwright tests in `e2e/` run against the live production site (`SITE_URL` from `.env`). Chromium only, 30s timeout, 1 retry. Separate from vitest (which is scoped to `test/`).

**Rationale:** Testing the live site validates the full stack: static site + Worker API + KV registry. No need to replicate the Cloudflare environment locally. The site is public with no auth, making live testing straightforward.

**Rejected alternatives:**
- **Vitest + jsdom** — Can't test real browser interactions, API calls, downloads
- **Local dev server testing** — `wrangler dev` doesn't fully replicate Workers Assets + KV bindings

**Update (2026-10-01):** the suite is now also the **post-deploy gate** — `registry-kv-upload.yml`
runs it against production after every `wrangler deploy` and fails the run if it breaks. Until
then it ran only by hand, and two explorer tests had been failing since the registry grew from 7 to
10 types without anyone noticing; their expected count now comes from `/api/v1/types`. It now
covers the MCP endpoint too (`e2e/mcp.spec.ts`). Tests that depend on third-party sites are tagged
`@third-party` and excluded from the gate, so another site's outage cannot fail a SecID deploy.

---

## ADR-009: Accept MCP SDK bundle size, skip zod locale stripping

**Date:** 2025-03-05
**Status:** Accepted
**Decision method:** Collaborative — informed by Cloudflare Workers pricing model analysis

**Goal:** Determine whether to optimize the Worker bundle size by stripping unused zod locale files.

**Context:** The Worker bundle is 1.2 MB uncompressed / 218 KB gzipped. Analysis showed 88% comes from the MCP SDK's dependency chain: zod (657 KB, including 269 KB of 40 unused locale translations), ajv (230 KB), zod-to-json-schema (44 KB). The actual application code is 1.5 KB. A wrangler alias shim could replace the locale barrel with English-only, saving ~263 KB.

**Decision:** Don't strip the locales. Accept the current bundle size.

**Rationale:** Cloudflare Workers billing is based on CPU milliseconds and request count — bundle size has zero cost impact. The bundle is 2% of the 10 MB Worker size limit. The alias shim (`wrangler.toml [alias]` pointing at an internal zod path) would break silently if zod restructures its internals in a minor update, adding maintenance burden for zero financial benefit. If the bundle approaches the size limit in the future, this optimization is available.

**Rejected alternatives:**
- **Zod locale alias shim** — Fragile (depends on zod internal paths), saves ~263 KB but costs $0
- **Fork/replace MCP SDK** — Would lose protocol compliance and automatic spec tracking
- **Bundle size CI check** — Useful in principle but premature; we're at 2% of the limit

---

## ADR-010: CI/CD authentication strategy

**Date:** 2025-03-05
**Status:** Accepted
**Decision method:** Collaborative — informed by Cloudflare docs, GitHub best practices, and organizational context

**Goal:** Securely authenticate two CI/CD flows: (1) deploying the Worker and uploading registry data to Cloudflare KV, and (2) triggering SecID-Service builds from the SecID spec repo.

**Context:** Two secrets are needed. The Cloudflare API token grants access to deploy Workers and write KV data. The cross-repo trigger lets the spec repo tell the service repo "registry data changed, rebuild." Both repos are under the `CloudSecurityAlliance` GitHub org.

**Decision:**

**Cloudflare:** Create a scoped API token (not a global API key) via the Cloudflare dashboard using the "Edit Cloudflare Workers" template. Scope to the SecID-Service account only, with permissions: Workers KV Storage (Edit), Workers Scripts (Edit), Workers Routes (Edit). Store as `CLOUDFLARE_API_TOKEN` in SecID-Service repo secrets.

**Cross-repo trigger:** Start with a fine-grained GitHub PAT scoped to `CloudSecurityAlliance/SecID-Service` with Contents (Read and Write) permission. Store as `SERVICE_REPO_TOKEN` in SecID repo secrets. Migrate to a GitHub App before v1.0.

**Rationale:**

*Cloudflare:* Scoped API tokens follow least-privilege — the token can only manage Workers and KV for this account, not DNS, firewall rules, or other Cloudflare services. The account ID isn't sensitive (already in `wrangler.toml`).

*Cross-repo:* A GitHub App is the org-level best practice (own identity, short-lived tokens, not tied to a person, higher rate limits, org-auditable). But a fine-grained PAT is adequate to start and can be swapped to a GitHub App later without changing workflow files — just replace the secret. The migration is a TODO for pre-v1.0.

**Rejected alternatives:**
- **Cloudflare global API key** — Grants access to everything on the account; violates least-privilege
- **Classic GitHub PAT with `repo` scope** — Far too broad; grants access to all repos the user can see
- **GitHub App immediately** — More setup (create app, install on both repos, generate keys) for a flow that isn't running yet. Fine-grained PAT unblocks the pipeline now; migrate later when it matters

---

## ADR-011: Accept regex runtime risk with registry-layer controls

**Date:** 2026-03-06  
**Status:** Accepted  
**Decision method:** Collaborative

**Goal:** Define how SecID-Service handles ReDoS risk from registry-provided regex patterns.

**Context:** Resolver paths compile and execute registry `patterns` against user input. A pathological pattern could trigger catastrophic backtracking and increase CPU time per request.

**Decision:** Keep runtime regex matching, and control risk at the registry authoring/review layer. Require regex safety checks in SecID registry workflow and PR review, with rollback as the operational response if a bad pattern escapes review.

**Rationale:**
- SecID depends on source-specific identifier patterns; removing regex matching would materially reduce coverage and accuracy.
- Registry controls are centralized and auditable.
- Cloudflare Worker runtime limits and existing observability provide containment and detection, but are not primary prevention.

**Controls:**
- Anchored patterns and anti-backtracking guidance in SecID docs.
- Required regex safety review notes in registry PRs.
- Cross-runtime compatibility checks for patterns used by clients and service.

**Residual risk:** Non-zero. If production telemetry indicates regex abuse/regression, rollback the offending registry change and re-review before re-deploy.

---

## ADR-012: Abuse throttling at Cloudflare edge

**Date:** 2026-03-06  
**Status:** Accepted  
**Decision method:** Collaborative

**Goal:** Protect `secid.cloudsecurityalliance.org` from abusive traffic patterns without adding app-layer rate limiting complexity in Worker code.

**Context:** SecID-Service is a public unauthenticated endpoint (REST + MCP). Abuse controls are needed, but Cloudflare already provides edge-native protection primitives (WAF rules, bot controls, managed protections, and rate limiting).

**Decision:** Use Cloudflare edge controls as the primary throttling and abuse-mitigation layer for SecID-Service. Keep Worker-level input-size guards (query/body limits) as defense-in-depth, but do not implement custom per-IP throttling logic in the application runtime by default.

**Rationale:**
- Edge enforcement drops abusive traffic before Worker execution, reducing CPU burn.
- Cloudflare controls are operationally centralized and adjustable without redeploying code.
- App code remains simpler and less stateful.

**Operational expectations:**
- Maintain and periodically review Cloudflare WAF/rate-limit configuration for this zone.
- Tune thresholds based on observed traffic and false-positive rates.
- Keep app-layer hard limits (e.g., query/body length) in place even with edge controls.

**Residual risk:** Misconfigured edge rules can under-block or over-block. Monitor and tune continuously.

---

## ADR-013: Website build versioning via commit SHA

**Date:** 2026-04-05
**Status:** Accepted
**Decision method:** Collaborative

**Goal:** Show a traceable build identifier on the website that links to the exact source commit.

**Context:** The website footer displays "Service build: {hash}" linking to the GitHub commit. The build system uses an environment variable (`PUBLIC_COMMIT_SHA`) injected at Astro build time. When the variable is missing (local dev, CI that skips the website build step), it falls back to "dev" — which produced a broken link (`/commit/dev` is a GitHub 404).

**Decision:** Use a 12-character short git commit SHA as the build identifier, injected via `PUBLIC_COMMIT_SHA` at website build time. The canonical build command is `npm run build:website` from the repo root, which chains `git rev-parse --short=12 HEAD` into the Astro build. CI must run this step before `wrangler deploy`. When the SHA is the "dev" fallback, render it as plain text (no link) to avoid broken URLs.

**How it works:**

1. `package.json` script: `"build:website"` runs `git rev-parse --short=12 HEAD`, exports it as `PUBLIC_COMMIT_SHA`, then runs the Astro build.
2. `Base.astro` reads `process.env.PUBLIC_COMMIT_SHA ?? "dev"` at build time (Astro SSG bakes it into static HTML).
3. If the value is a real SHA, the footer links to `https://github.com/CloudSecurityAlliance/SecID-Service/commit/{sha}`.
4. If the value is "dev", the footer shows `dev` as plain text with no link.
5. The CI workflow (`registry-kv-upload.yml`) runs `npm run build:website` before `wrangler deploy` to ensure production always has a real SHA.

**Rationale:** A commit SHA is the simplest traceable identifier — it tells you exactly what code is running. 12 characters is short enough for display but long enough to be unambiguous. Linking to the GitHub commit gives one-click access to the diff. The "dev" fallback gracefully handles local development without broken UI.

**Why not a version number or tag?** The website is rebuilt on every registry update (not just code changes), so semantic versions would require a release process that doesn't match the deployment cadence. The commit SHA is always available and always unique.

---

## ADR-014: Namespace counts are manually updated at deploy time

**Date:** 2026-04-05
**Status:** Accepted
**Decision method:** Collaborative

**Goal:** Keep the namespace count displayed on the website and in READMEs reasonably current without adding runtime API calls or build-time complexity.

**Context:** The website (`index.astro`) and READMEs display a namespace count like "661 namespaces across 9 types." This number changes as the registry grows. Options are: (1) fetch from API at build time, (2) fetch client-side at runtime, (3) update manually when deploying.

**Decision:** Update the count manually in `index.astro` and README files when deploying or when the count has drifted noticeably. No API call, no build-time fetch.

**Locations to update:**
- `website/src/pages/index.astro` — "The Registry" section
- `README.md` — architecture line ("661 namespaces, 9 types") and MCP description ("650+ other security knowledge sources")

**Rationale:** The count is for human context ("this is a substantial registry"), not for precision. A count of 661 vs 670 doesn't change anyone's decision. API calls at build time add a dependency on the live service during builds. Client-side fetches add JS complexity for a vanity number. Manual updates are simple, and the count is easy to regenerate:

```bash
# In the SecID spec repo:
for type in advisory weakness ttp control capability disclosure regulation entity reference; do
  count=$(find registry/$type -name '*.json' -not -name '_*' 2>/dev/null | wc -l | tr -d ' ')
  echo "$type: $count"
done
```

**When to update:** During deploys, or when someone notices it's significantly stale (50+ difference). Exact counts are available via the API and the registry download.

---

## ADR-015: MCP endpoint answers every HTTP method explicitly

> Numbering note: this is SecID-Service's ADR-015. Comments in `src/resolver.ts` and
> `src/types.ts` citing "SecID spec ADR-015" mean the version-aliases decision in the
> [SecID spec repo](https://github.com/CloudSecurityAlliance/SecID/blob/main/DECISIONS.md).

**Date:** 2026-09-30
**Status:** Accepted
**Decision method:** Collaborative — after an incident on a sibling server

**Goal:** `/mcp` gives every request a correct, explicit answer, so no client misreads the endpoint
and no browser visitor hits a bare JSON error.

**Context:** SecID has answered `GET` and `DELETE` on `/mcp` with 405 since 2026-03-05, when a GET
on the stateless transport was found hanging. On 2026-09-30 a sibling CSA MCP server (csa-mcp) was
found redirecting `GET /mcp` to an HTML page: the TypeScript SDK client follows the redirect, reads
the HTML as an empty SSE stream, and reconnects once a second for the life of the session. A fleet
contract was written from that incident. Measured against it, SecID still returned 404 for `PUT`,
`PATCH` and `QUERY`, sent no `Allow` header on its 405s, and its bare `cors()` advertised `PUT`,
`DELETE` and `PATCH` in preflights.

**Decision:** one middleware, `src/method-gate.ts`, on exactly `/mcp` and `/mcp/`:
- `POST` passes to the MCP handler; `OPTIONS` is answered by CORS first.
- `GET`/`HEAD` from a **positively identified browser** → 302 to `/#mcp-setup`. MCP-client signals
  are checked first (`text/event-stream` in `Accept` — which the MCP spec requires on a client's
  GET — then `MCP-Protocol-Version` / `Mcp-Session-Id`), then `Sec-Fetch-Mode: navigate`, then
  `Accept: text/html`.
- Every other `GET`/`HEAD`, and `DELETE`, `PUT`, `PATCH`, `QUERY`, `TRACE`, `CONNECT` → 405 with
  `Allow: POST, OPTIONS` and a JSON-RPC error naming the setup URL. Unregistered methods → 501
  (RFC 9110 §9.1).
- `Vary: Accept, Sec-Fetch-Mode` and `Cache-Control: no-store` on every answer.
- CORS lists `GET, HEAD, POST, OPTIONS` explicitly, never credentials.

**Rationale:** the costs are asymmetric. A browser wrongly given a 405 sees an error page once; an
MCP client wrongly given a redirect loops for its whole session — so browsers must be identified
positively and everything else treated as a client. 405 is the answer under MCP 2025-06-18,
2025-11-25 and 2026-07-28 alike; `Allow` on a 405 is an RFC 9110 MUST.

**Rejected alternatives:**
- **Keep GET/DELETE-only handling** — correct for the case that hurts, but leaves 404s, no `Allow`,
  and a preflight that lies; "mostly right" is how the sibling server shipped a loop.
- **Import the gate from CSA-MCP-Core** — unwarranted here, not wrong: Core is private and this
  repo is public. A local copy carries a header saying it mirrors Core's, and both run the same
  contract table; the fleet check is what catches drift.
- **Redirect every GET to the homepage** — exactly the sibling's bug.

**Affects:** `src/method-gate.ts`, `src/index.ts`, `test/method-gate.test.ts`, `e2e/mcp.spec.ts`,
`website/src/pages/index.astro` (`id="mcp-setup"`). Shipped in #40, verified in production; the
post-deploy gate (#41) re-verifies it on every deploy.

---

## ADR-016: Pin GitHub Actions to Node 24 releases (`actions/checkout@v7.0.1`, `actions/setup-node@v7.1.0`)

**Date:** 2026-11-04
**Status:** Accepted
**Decision method:** AI decision (Gemini), reviewed by Codex (#20)

**Goal:** Eliminate the GitHub Actions Node 20 runtime deprecation warning across CI and deployment workflows while preserving full commit-SHA pinning.

**Context:** Both `.github/workflows/ci.yml` and `.github/workflows/registry-kv-upload.yml` pinned `actions/checkout@v4.4.0` and `actions/setup-node@v4.4.0`, which use the deprecated `node20` action runtime.

**Decision:** Update both workflows to the SHA-pinned Node 24 (`using: node24`) releases: `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` (`v7.0.1`) and `actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1` (`v7.1.0`).

**Rejected alternatives:**
- **Floating major tags (`@v7`)** — Violates repository supply-chain security policy requiring full 40-char commit SHA pins.
- **Keep `@v4` with `FORCE_JAVASCRIPT_ACTIONS_TO_NODE24`** — Temporary workaround rather than upgrading to the native Node 24 action releases.

---

## ADR-017: `secid_FEEDBACK` inbox retention and 30-day resolved TTL

**Date:** 2026-11-04
**Status:** Accepted
**Decision method:** AI decision (Gemini), reviewed by Codex (#22)

**Goal:** Prevent silent loss of untriaged user/agent feedback while ensuring triaged feedback records expire automatically after 30 days.

**Context:** Passive namespace-miss capture (`miss:*`) was migrated from `secid_FEEDBACK` KV to Cloudflare Workers Analytics Engine (`secid_DEMAND`, 3-month retention) in #39. Remaining writes to `secid_FEEDBACK` KV are active `feedback:<uuid>` inbox submissions from the `submit_feedback` MCP tool. Applying an immediate 30-day `expirationTtl` on `recordFeedback()` would silently delete unprocessed user submissions if triage is delayed beyond 30 days.

**Decision:**
- Keep open (untriaged) `feedback:<uuid>` records written by `recordFeedback()` without an `expirationTtl` so inbox items persist until triaged.
- Provide `resolveFeedback(kv, id, resolutionNote?)` in `src/feedback.ts`, which marks a record with `resolved_at` (and optional `resolution_note`) and re-writes it with a 30-day KV `expirationTtl` (`RESOLVED_FEEDBACK_TTL_SECONDS = 2,592,000` seconds).
- Document the retention policies across `secid_OBSERVABILITY` (30-day TTL), `secid_FEEDBACK` (no TTL while open; 30-day TTL once resolved), and `secid_DEMAND` (3-month Analytics Engine retention) in `OPERATIONAL-RESOURCES.md` and `BACKUP-RESOURCES.md`.

**Rejected alternatives:**
- **Unconditional 30-day `expirationTtl` on `recordFeedback()`** — Silently drops untriaged feedback if triage is delayed.
- **Never expire resolved feedback** — Accumulates resolved records indefinitely in KV.

---

## ADR-018: Return namespace-level metadata when `match_nodes` is empty (`[]`)

**Date:** 2026-11-04
**Status:** Accepted
**Decision method:** AI decision (Gemini), reviewed by Codex (#11)

**Goal:** Return useful organization/entity metadata for namespace-level queries (`secid:<type>/<namespace>`, e.g., `secid:entity/uaepass.ae`) when the namespace has no child `match_nodes`.

**Context:** Entity registry files (`registry/entity/*.json`) store organization metadata at the namespace root (`official_name`, `common_name`, `alternate_names`, `notes`, `urls`, `wikidata`, `wikipedia`) and have `match_nodes: []`. Previously, `listSources()` in `src/resolver.ts` mapped over `ns.match_nodes`, returning `status: "found", results: []` whenever `match_nodes` was empty.

**Decision:** When `ns.match_nodes.length === 0`, `listSources()` returns a single `RegistryResult` for `secid:<type>/<namespace>` containing the namespace's own metadata (`official_name`, `common_name`, `alternate_names`, `notes`, `urls`, `wikidata`, `wikipedia`, `source_count: 0`, and optional `country`). Add `"alternate_names"` to `UNTRUSTED_TEXT_KEYS` in `src/sanitize.ts` so contributor-authored alternate names are relocated under `registry_text_untrusted` across the MCP output boundary. Port the identical behavior to `SecID-Server-API` (`python/resolver.py`) for resolver parity.

**Rejected alternatives:**
- **Synthesize dummy `match_nodes` inside every `entity/*.json` file** — Duplicates namespace-level metadata across hundreds of entity files and violates the registry schema design where organization-only entities have `match_nodes: []`.

---

## ADR-019: MCP tool contract hashes (`_meta`) and `describe_changes` differential change log

**Date:** 2026-11-04
**Status:** Accepted
**Decision method:** AI decision (Gemini), reviewed by Codex (#44)

**Goal:** Let MCP clients and agent harnesses detect when SecID's MCP tool contracts or behavior have changed without re-diffing full JSON schemas on every session.

**Context:** MCP's `notifications/tools/list_changed` only fires inside a live stateful session; stateless HTTP clients reconnecting across sessions have no cheap way to know whether a server's tools changed since their last session or why.

**Decision:** Implement both complementary mechanisms proposed in #44 (`src/tool-changes.ts`, wired into `src/mcp.ts`):
1. **Per-tool `_meta` in `tools/list`:** Every tool registered via `server.registerTool()` carries `_meta["io.cloudsecurityalliance.secid/contractHash"]` (`"sha256:<hex>"` computed at module initialization over the RFC 8785 JCS canonical JSON of `{ name, description, inputSchema, annotations }`, using the exact JSON Schema produced by `@modelcontextprotocol/sdk`) and `_meta["io.cloudsecurityalliance.secid/changed"]` (derived from the newest entry for that tool in `TOOL_CHANGE_LOG`).
2. **`describe_changes` MCP tool:** Accepts optional `since` (RFC 3339 / ISO 8601 timestamp) and returns `{ toolset_hash, last_changed, since, tools, changes }`, filtering `changes` to entries strictly newer than `since`.

**Rejected alternatives:**
- **Hand-maintained static contract hashes** — Guaranteed to drift whenever a tool description or Zod schema is edited; computing hashes at startup from the actual registered definitions eliminates drift.
- **Only `_meta` hashes without `describe_changes`** — Tells a client *that* a hash changed, but not *what* changed or why.
- **Only `describe_changes` without `_meta` hashes** — Requires an extra `tools/call` round-trip even when the client already calls `tools/list`.

---

## ADR-020: MCP output sanitizer is a schema allow-list

**Date:** 2026-11-14
**Status:** Accepted (pending merge of #68)
**Decision method:** AI decision (Claude, implementer for the SecID governing agent), following the
fix proposed by the 2026-11-13 independent code-security review (CSA-Internal-Governance/SecID
`reviews/2026-11-13/review-5-code-security.md`, F1 and F13; plan item 0.5). Revised twice the same
day after Codex's cross-vendor reviews of #68:
- **Round 1** (`9de9197`): a key-name allow-list let prose through.
- **Round 2** (`6fe663d`): short instructions still passed as identifiers; traversal was
  unbounded; truncation retained its input; the detector had blind spots; the docs overstated the
  guarantees.
- **Round 3** (`fc97663`): the byte budget counted raw characters rather than retained ones;
  Python kept arbitrarily large integers; the version grammar admitted words (`1-RUN`, `0BEY`);
  the tool descriptions still described the old shape.

The round-2 fix for the first point follows the governing agent's decision: move all free-form
values into the envelope and keep only closed grammars in place. Review records are on #68.
Supersedes the `UNTRUSTED_TEXT_KEYS` deny-list, including the `alternate_names` addition in ADR-018.

**Goal:** Registry text written by third-party contributors and caller text echoed back reach MCP
clients only inside the `registry_text_untrusted` envelope. Values outside the envelope come from
closed grammars, and the tool descriptions tell clients that every field is still untrusted data.

**Context:**
- **Production (re-checked read-only on 2026-11-14).** `describe` of
  `secid:capability/amazon.com/aws/lambda/execution-role` returned shell commands and
  `vendor_recommendation` outside the envelope. The echoed `secid_query` kept U+202E and U+200B.
- **Why grammar is not enough.** Any grammar loose enough for real identifiers ("Annex A",
  "LEGGI ED ALTRI ATTI NORMATIVI: 2 (1)") also admits "Ignore previous instructions".
- **Measured over the registry walk** (13,061 queries; the walk test's independent detector):
  - `main`: 35,133 violations;
  - `6fe663d`: 22,806;
  - `fc97663`: 35;
  - this version: 0.

**Decision:**
1. **Budgets first.** Before copying, a measuring pass checks each payload against these limits:
   container depth 16; 256 members per object; 20,000 values; 1 MiB of output; 4 Mi code points
   scanned.
   - **Output is charged for what will be emitted:** the UTF-8 bytes each string and key keeps after
     cleaning; 32 bytes per number and 5 per `true`/`false`/`null`; the envelope each object may
     gain; the marker each list slot may become; the message pointer.
   - **The scan budget** bounds the work of measuring strings that keep little, such as a long run
     of stripped characters.
   - **The verdict does not depend on visit order.** Results and listing records are charged in
     order, and one that does not fit is replaced by a truncation marker. Listings stop at 2,048
     records and say so.
   - **Exact boundary:** a shared fixture checks that a payload charged exactly 1,048,576 bytes
     fits and one byte more does not.
2. **Characters.** Strip category Cc (except TAB, LF, CR), category Cf, and
   Default_Ignorable_Code_Point (Unicode 16.0; 29 frozen code-point ranges in both
   implementations). Cap strings at 4,000 code points, built as an independent copy so a large
   input is never kept alive; cap arrays at 64.
3. **Closed grammars only.** `RESPONSE_SCHEMA` declares per location the fields that may stay,
   with a JSON type and a closed grammar:
   - enumerations;
   - dates, ISO language and country codes, MIME types, Q-ids, UUIDs;
   - http(s) URLs with an ASCII host;
   - numbers and booleans. A number stays only if finite and at most 2^53 − 1 in magnitude, so
     both languages print the same value. `-0` becomes `0`; anything else becomes the string
     `"[omitted: number out of range]"`;
   - numeric version labels: dotted numbers with an optional `v`, optionally one release token
     with digits (`R`, `RC`, `rev`, `alpha`, `beta`, `a`, `b`). Seven registry alias labels
     (`1556-r`, `2020-dsu`, `2021-qdr`, `2023-ndr`, `2024-nds`, `2025-ndr`, `2025-qdr`) moved into
     the envelope when the grammar was tightened in round 3;
   - the result's own resolver-built `secid`, with no whitespace. Amended 2026-12-21 (#99): except in an item of NIST's AI
     RMF, such as `GOVERN 1.1`. NIST prints these ids with a space, and SecID copies ids as printed. The four function
     names are listed, so the value cannot carry prose; a rule for any word was rejected because it would let `Ignore 1`
     through. Ids with `](`, such as `AC-3(3)[6](a)`, stay in the envelope, because Markdown shows them as links.

   Everything else moves to the envelope: free-form registry values (examples, word labels,
   namespaces, patterns, schema references, ...) and caller echoes (`secid_query`, feedback's
   `secid`). A non-conforming value moves too; for an array, one bad element moves the whole
   field. `describeSource` no longer passes a contributor `data.patterns` through.
4. **Messages.** A response `message` moves into the envelope behind a fixed pointer. Only
   constant messages in `src/mcp.ts` stay in place (`serviceMessage`).
5. **Protocol boundary.** Every JSON transport response goes through `sanitizeJsonRpcForMcp`: static
   error text by code, with the SDK's text in `error.data.registry_text_untrusted`. Tool error
   results are treated the same way.
6. **Client guidance.** The tool descriptions state that all output is derived from registry
   content or the request, that every field is untrusted, and that the envelope marks the free text.
   They describe the actual shape, including the truncation marker that can replace a result.
7. **Parity and tests.**
   - SecID-Server-API `python/sanitize.py` implements the same rules, and its `/mcp` applies the
     protocol pass with ASGI middleware.
   - Both run `test/fixtures/mcp-sanitize-fixtures.json` (57 cases, some with hand-written
     expectations; small macros expand the multi-megabyte budget cases). It also lists the
     vocabularies, budgets and charging constants.
   - `test/mcp-output-walk.test.ts` walks the registry before every deploy, using an independent
     schema tree, and has negative controls.

**Scope and exceptions** (not passed through the sanitizer):
- **JSON-RPC `id`:** echoed verbatim; the protocol requires it.
- **Static content:**
  - tool descriptions and `tools/list`;
  - the `secid://docs/*` resources;
  - the `secid://registry` counts resource;
  - the constant-text errors `handleMCP` returns before the transport runs;
  - `submit_feedback`'s rate-limited and storage-error responses (constant text and a service UUID).
- **`describe_changes` success payloads:** built only from `src/tool-changes.ts` constants and a
  `since` that passed the RFC 3339 check. A test asserts they carry no other string.
- **The REST API:** unchanged.

**Rejected alternatives:**
- **A deny-list of prose keys:** fails open on every new field.
- **A key-name allow-list with length checks** (`9de9197`): key names do not establish provenance
  or content.
- **Grammar-checked free-form identifiers** (`6fe663d`): short instructions pass any grammar that
  admits real identifiers.
- **Rewrite every resolver message as a template plus details** in both languages: more churn and
  parity risk than moving the message.
- **Wrap the whole `data` object:** the agent loses the closed values it can use as structure.
- **Fail the deploy on a non-conforming value:** moving it to the envelope fails safe.

**Residual risk:**
- **A resolver-built `secid` can carry a short single token from the caller's item** or from a
  description-derived name, for example `#Ignore_previous_instructions` (review-5 F2).
- **Closed grammars bound text; they do not make it safe.** Values outside the envelope are still
  data.
- **The envelope labels text; it does not neutralise it.**
- **The budgets are not yet a hard cap** (#69, labelled in place under CINO rule A2):
  - cleaning can scan past the scan budget through a stripped suffix;
  - rejected records refund their scan work;
  - truncation markers can overflow the 1 MiB output budget;
  - the charge counts content bytes, not serialized JSON bytes;
  - Python and TypeScript serialize some floats differently (`1.0` versus `1`).

  The four budget gaps need oversized adversarial content in the registry itself, which arrives
  only through reviewed, CI-gated PRs. The float difference happens with ordinary values (`1.0`)
  and only affects byte parity, not safety.


## ADR-021: Optional version trees retain live identifier lookup

**Date:** 2026-11-18
**Status:** Accepted for implementation; independent review required before merge
**Decision method:** AI decision (Codex), with fresh-context Claude review before merge.
**Issue:** [#75](https://github.com/CloudSecurityAlliance/SecID-Service/issues/75).

Recognize a direct child with `data.type: "version"` and a `children` array as
an optional release branch when the source does not require versions. Explicit
`@version` queries on optional-version sources resolve only within that branch,
including version descriptions. Existing required-version source descriptions
retain their full source metadata; their item queries still select a release.
Unversioned scoped, namespace and type searches use direct item children only.
Required-version sources retain their existing layout. A version-shaped leaf
(e.g. schema `#8.0`) remains an item; matching a version string alone is insufficient.

This lets CWE keep bare identifier lookup while versioned results link to exact
archives. An audit of the registry found no existing optional-version source with
nested release children, so the new layout deploys after this code. Missing
release trees and missing items never substitute live results. Python receives
the same traversal change. Synthetic tests let both resolver PRs pass before the
registry is published; generated registry examples then verify the actual train.

**Rejected alternatives:** requiring versions for CWE would break common lookup;
mapping historical requests to today's API would falsely claim a snapshot;
inferencing version branches solely from numeric patterns confuses ordinary IDs.
No new schema fields or changes to authorization, sanitization or CI gates.


**Review amendment (2026-11-18):** preserve required-version source descriptions
(S1), extend the MCP sanitizer query walk to optional release trees (S2), and
exclude optional release branches from production/test item indexes (S3). Optional
source descriptions list live item patterns and keep releases in versions_available.
KV regressions cover bare casing and explicit release lookup; website verification
follows the registry deploy. The sanitizer's existing string cap is unchanged.
