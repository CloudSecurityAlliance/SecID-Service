// Resolver correctness: percent-decoding order, @version handling, bare-search
// not_found, own-property lookups, note pass-through, URL template safety and
// pattern caching.
import { describe, it, expect, beforeAll } from "vitest";
import { SELF, env } from "cloudflare:test";
import { seedRegistryKV } from "./helpers/seed-kv";
import { resolveFromKV, resolveQuery } from "../src/kv-resolve";
import { parseSecID } from "../src/parser";
import { EDITION_ID_RE, resolve, toRegExp, extractNameSlug } from "../src/resolver";
import { REGISTRY } from "../src/registry";
import { sanitizeResponseForMcp } from "../src/sanitize";
import type { MatchNode, Registry, RegistryNamespace, ResolveResponse, TypeIndex } from "../src/types";

beforeAll(async () => {
  await seedRegistryKV(env.secid_REGISTRY!);
});

const resolveLocal = (q: string) => resolve(parseSecID(q, REGISTRY), REGISTRY);
const secids = (r: ResolveResponse) => r.results.map((x) => (x as { secid: string }).secid);

async function rest(query: string): Promise<ResolveResponse & { status: string }> {
  const res = await SELF.fetch(`https://test.local/api/v1/resolve?secid=${query}`);
  return (await res.json()) as ResolveResponse;
}

/** A one-namespace registry, for behaviour the real registry has no example of. */
function fakeNamespace(match_nodes: RegistryNamespace["match_nodes"]): RegistryNamespace {
  return {
    schema_version: "1.0",
    namespace: "test.example",
    type: "reference",
    status: "draft",
    status_notes: null,
    official_name: "Test",
    common_name: null,
    alternate_names: null,
    notes: null,
    wikidata: null,
    wikipedia: null,
    urls: [],
    match_nodes,
  };
}

/** KV stand-in serving a single-namespace reference registry. */
function fakeKv(ns: RegistryNamespace): KVNamespace {
  const typeIndex: TypeIndex = {
    type: "reference",
    description: "test",
    namespace_count: 1,
    namespaces: [{ namespace: ns.namespace, official_name: ns.official_name, common_name: null, source_count: 1 }],
    child_index: ns.match_nodes.flatMap((n) =>
      (n.children ?? []).map((c) => ({
        namespace: ns.namespace,
        name_slug: "items",
        patterns: c.patterns,
        description: c.description,
        weight: c.weight,
        has_url: !!c.data.url,
      })),
    ),
  };
  const store: Record<string, unknown> = {
    "secid:reference": typeIndex,
    "secid:*": { child_index: typeIndex.child_index.map((e) => ({ ...e, type: "reference", level: "child" })) },
    [`secid:reference/${ns.namespace}`]: ns,
  };
  return { get: async (k: string) => store[k] ?? null } as unknown as KVNamespace;
}

describe("percent-decoding: as-is first, decoded only as a fallback (L1)", () => {
  it("keeps a literal '%' instead of rejecting it as malformed", async () => {
    const body = await rest(encodeURIComponent("secid:reference/github.com/users#x%zz"));
    expect(body.status).not.toBe("error");
    expect(body.message ?? "").not.toContain("Malformed");
    expect(body.secid_query).toBe("secid:reference/github.com/users#x%zz");
  });

  it("tries an escape literally, and decodes it only when the literal form does not resolve", async () => {
    // Hono decodes %252D to %2D. "CVE%2D2024-1234" matches no CVE pattern;
    // decoded once it is CVE-2024-1234. Before, the handler decoded eagerly.
    const body = await rest("secid:advisory/mitre.org/cve%23CVE%252D2024-1234");
    expect(body.status).toBe("found");
    expect(body.secid_query).toBe("secid:advisory/mitre.org/cve#CVE%2D2024-1234");
    expect(secids(body)[0]).toBe("secid:advisory/mitre.org/cve#CVE-2024-1234");
  });

  it("prefers the as-is form when it resolves", async () => {
    const kv = fakeKv(
      fakeNamespace([
        {
          patterns: ["(?i)^items$"],
          description: "Items",
          weight: 100,
          data: {},
          children: [
            { patterns: ["^[A-Za-z0-9%]+$"], description: "Item", weight: 100, data: { url: "https://test.example/{id}" } },
          ],
        },
      ]),
    );
    const r = await resolveQuery(kv, "secid:reference/test.example/items#x%41");
    expect(r.status).toBe("found");
    expect(secids(r)).toEqual(["secid:reference/test.example/items#x%41"]);
  });

  it("resolves A&A-01 sent as %26 exactly once", async () => {
    // Pinned to @4.0: CCM gains version nodes (SecID ADR-015, second amendment),
    // after which an unversioned ccm#… subpath returns "related" and asks for a
    // version. 4.0 resolves the same way before and after that registry change.
    const body = await rest("secid:control/cloudsecurityalliance.org/ccm@4.0%23A%26A-01");
    expect(body.status).toBe("found");
    expect(secids(body)[0]).toBe("secid:control/cloudsecurityalliance.org/ccm@4.0#A&A-01");
  });

  it("still rescues a doubly-encoded '#'", async () => {
    const body = await rest("secid:advisory/mitre.org/cve%2523CVE-2024-1234");
    expect(body.status).toBe("found");
    expect(secids(body)[0]).toBe("secid:advisory/mitre.org/cve#CVE-2024-1234");
  });

  it("MCP resolve decodes an encoded '#' as a fallback too", async () => {
    const r = await resolveQuery(env.secid_REGISTRY!, "secid:advisory/mitre.org/cve%23CVE-2024-1234");
    expect(r.status).toBe("found");
    expect(r.secid_query).toBe("secid:advisory/mitre.org/cve%23CVE-2024-1234");
  });
});

describe("@version the source does not have (M2)", () => {
  it("unversioned source: corrected, version dropped, no message", () => {
    const r = resolveLocal("secid:advisory/mitre.org/cve@bogus#CVE-2024-1234");
    expect(r.status).toBe("corrected");
    expect(r).not.toHaveProperty("message");
    expect(secids(r).every((s) => !s.includes("@bogus"))).toBe(true);
    expect(secids(r)).toContain("secid:advisory/mitre.org/cve#CVE-2024-1234");
  });

  it("source listing versions: unknown version is related, with the available list", () => {
    const r = resolveLocal("secid:control/nist.gov/csf@9.9");
    expect(r.status).toBe("related");
    expect(r.message).toMatch(/Known versions: 2\.0\b.*1\.1\b/);
    expect(secids(r)).toEqual(["secid:control/nist.gov/csf"]);
  });

  it("source listing versions: unknown version with a subpath is not_found, never another version's item", () => {
    const r = resolveLocal("secid:control/nist.gov/csf@9.9#PR.AC-1");
    expect(r.status).toBe("not_found");
    expect(r.results).toEqual([]);
    expect(r.message).toContain("https://github.com/CloudSecurityAlliance/SecID/issues");
  });

  it("listed version still resolves as found", () => {
    const r = resolveLocal("secid:control/nist.gov/csf@2.0");
    expect(r.status).toBe("found");
    expect(secids(r)).toEqual(["secid:control/nist.gov/csf@2.0"]);
  });

  it("case-only difference is corrected to the source's spelling", () => {
    const r = resolveLocal("secid:control/nist.gov/800-53@REV5#AC-1");
    expect(r.status).toBe("corrected");
    expect(r).not.toHaveProperty("message");
    expect(secids(r)[0]).toBe("secid:control/nist.gov/800-53@rev5#AC-1");
  });

  it("version-required source without a subpath: unknown version is related with versions_available", () => {
    const r = resolveLocal("secid:weakness/owasp.org/top10@bogus");
    expect(r.status).toBe("related");
    const data = (r.results[0] as unknown as { data: { versions_available: unknown[] } }).data;
    expect(data.versions_available.length).toBeGreaterThan(0);
  });

  it("version-required source with a subpath: unknown version is not_found with guidance (ADR-015)", () => {
    const r = resolveLocal("secid:weakness/owasp.org/top10@1999#A01");
    expect(r.status).toBe("not_found");
    expect(r.results).toEqual([]);
    expect(r.message).toContain("Known versions:");
    expect(r.message).toContain("submit_feedback");
    expect(r.message).toContain("https://github.com/CloudSecurityAlliance/SecID/issues");
  });

  it("no corrected response carries a message (API-RESPONSE-FORMAT.md)", () => {
    for (const q of [
      "secid:advisory/mitre.org/cve@bogus#CVE-2024-1234",
      "secid:control/nist.gov/800-53@REV5#AC-1",
      "secid:advisory/redhat.com/RHSA-2026:1234",
    ]) {
      const r = resolveLocal(q);
      expect(r.status, q).toBe("corrected");
      expect(r, q).not.toHaveProperty("message");
    }
  });

  it("version-required source: known version unchanged", () => {
    expect(resolveLocal("secid:weakness/owasp.org/top10@2021").status).toBe("found");
    expect(resolveLocal("secid:weakness/owasp.org/top10@2021#A01").status).toBe("found");
  });
});

describe("version aliases (ADR-015)", () => {
  const AICM = "secid:control/cloudsecurityalliance.org/aicm";
  const CAIQ = "secid:control/cloudsecurityalliance.org/aicm-caiq";

  for (const label of ["1.1", "v1.1"]) {
    it(`aicm@${label} echoes the canonical version 1.1.1`, () => {
      const r = resolveLocal(`${AICM}@${label}#LOG-15`);
      expect(r.status).toBe("found");
      expect(r.secid_query).toBe(`${AICM}@${label}#LOG-15`);
      expect(secids(r).length).toBeGreaterThan(0);
      expect(secids(r).every((s) => s === `${AICM}@1.1.1#LOG-15`)).toBe(true);
    });
  }

  it("aicm@1.1 without a subpath describes 1.1.1", () => {
    const r = resolveLocal(`${AICM}@1.1`);
    expect(r.status).toBe("found");
    expect(secids(r)).toEqual([`${AICM}@1.1.1`]);
  });

  it("aicm@1.1.0 is a real version and stays unchanged", () => {
    const r = resolveLocal(`${AICM}@1.1.0#LOG-15`);
    expect(r.status).toBe("found");
    expect(secids(r).every((s) => s === `${AICM}@1.1.0#LOG-15`)).toBe(true);
  });

  it("aicm@1.1.1 resolves as itself", () => {
    const r = resolveLocal(`${AICM}@1.1.1#LOG-15`);
    expect(r.status).toBe("found");
    expect(secids(r).every((s) => s === `${AICM}@1.1.1#LOG-15`)).toBe(true);
  });

  for (const label of ["1.1", "v1.1"]) {
    it(`AI-CAIQ (aicm-caiq)@${label} echoes 1.1.0`, () => {
      const r = resolveLocal(`${CAIQ}@${label}#LOG-15.1`);
      expect(r.status).toBe("found");
      expect(secids(r).length).toBeGreaterThan(0);
      expect(secids(r).every((s) => s === `${CAIQ}@1.1.0#LOG-15.1`)).toBe(true);
    });
  }

  it("the REST path echoes the canonical version too", async () => {
    const body = await rest(`${AICM}@1.1%23LOG-15`);
    expect(body.status).toBe("found");
    expect(secids(body)[0]).toBe(`${AICM}@1.1.1#LOG-15`);
  });

  it("aicm@9.9#LOG-15 is not_found with the version list and the issues link", () => {
    const r = resolveLocal(`${AICM}@9.9#LOG-15`);
    expect(r.status).toBe("not_found");
    expect(r.results).toEqual([]);
    expect(r.message).toContain("1.1.1 (current");
    expect(r.message).toContain("aliases 1.1, v1.1");
    expect(r.message).toContain("https://github.com/CloudSecurityAlliance/SecID/issues");
  });

  describe("on_match redirect", () => {
    const registry: Registry = {
      reference: {
        "test.example": fakeNamespace([
          {
            patterns: ["(?i)^spec$"],
            description: "Versioned spec",
            weight: 100,
            data: {
              version_required: true,
              versions_available: [
                { version: "2.0", status: "current", aliases: [{ label: "2", on_match: "redirect" }] },
              ],
            },
            children: [
              {
                patterns: ["^2\\.0$", "^2$"],
                description: "Spec 2.0",
                weight: 100,
                data: {},
                children: [
                  { patterns: ["^S-\\d+$"], description: "Section", weight: 100, data: { url: "https://test.example/2.0/{id}" } },
                ],
              },
            ],
          },
        ]),
      },
    };
    const run = (q: string) => resolve(parseSecID(q, registry), registry);

    it("returns corrected with no results and the canonical SecID in the message", () => {
      const r = run("secid:reference/test.example/spec@2#S-1");
      expect(r.status).toBe("corrected");
      expect(r.results).toEqual([]);
      expect(r.message).toContain("secid:reference/test.example/spec@2.0#S-1");
    });

    it("the canonical version resolves normally", () => {
      const r = run("secid:reference/test.example/spec@2.0#S-1");
      expect(r.status).toBe("found");
      expect(secids(r)).toEqual(["secid:reference/test.example/spec@2.0#S-1"]);
    });
  });
});

describe("bare search that matches nothing (L4)", () => {
  it("is not_found with search guidance, not 'Invalid type'", async () => {
    const r = await resolveFromKV(env.secid_REGISTRY!, "zzqqxxnonsense");
    expect(r.status).toBe("not_found");
    expect(r.message).toContain("No matches");
    expect(r.message).not.toContain("Invalid type");
  });

  it("an explicit secid: with an unknown type still reports the invalid type", async () => {
    const r = await resolveFromKV(env.secid_REGISTRY!, "secid:frobnicate/mitre.org");
    expect(r.status).toBe("not_found");
    expect(r.message).toContain("Invalid type");
  });
});

describe("own-property and pass-through fixes", () => {
  const registry: Registry = {
    reference: {
      "test.example": fakeNamespace([
        {
          patterns: ["(?i)^items$"],
          description: "Items",
          weight: 100,
          data: {},
          children: [
            {
              patterns: ["^[a-z]+$"],
              description: "Lookup item",
              weight: 100,
              data: { lookup_table: { alpha: "https://test.example/alpha" } },
            },
            {
              patterns: ["^ITEM-\\d+$"],
              description: "URL-less item",
              weight: 90,
              data: { note: "Look this up in the printed catalogue." },
            },
          ],
        },
      ]),
    },
  };

  it("lookup_table ignores Object.prototype members (L5)", () => {
    const r = resolve(parseSecID("secid:reference/test.example/items#constructor", registry), registry);
    expect(r.results.some((x) => "url" in x)).toBe(false);
    const ok = resolve(parseSecID("secid:reference/test.example/items#alpha", registry), registry);
    expect((ok.results[0] as { url: string }).url).toBe("https://test.example/alpha");
  });

  it("type-scoped search keeps a URL-less item's note (L6)", () => {
    const r = resolve(parseSecID("secid:reference/ITEM-7", registry), registry);
    expect(r.status).toBe("found");
    expect((r.results[0] as unknown as { data: { note: string } }).data.note).toBe("Look this up in the printed catalogue.");
  });

  it("namespace-scoped search keeps it too", () => {
    const r = resolve(parseSecID("secid:reference/test.example/ITEM-7", registry), registry);
    expect(r.status).toBe("corrected");
    expect((r.results[0] as unknown as { data: { note: string } }).data.note).toBe("Look this up in the printed catalogue.");
  });
});

describe("pattern compilation cache (L2)", () => {
  it("returns the same RegExp for the same pattern", () => {
    expect(toRegExp("(?i)^cve$")).toBe(toRegExp("(?i)^cve$"));
    expect(toRegExp("(?i)^cve$").test("CVE")).toBe(true);
  });

  it("keeps throwing for an invalid pattern", () => {
    expect(() => toRegExp("(")).toThrow();
    expect(() => toRegExp("(")).toThrow();
  });
});

describe("lookup_table precedence over url template (SecID#177)", () => {
  const registry: Registry = {
    reference: {
      "test.example": fakeNamespace([
        {
          patterns: ["(?i)^spdx$"],
          description: "SPDX test",
          weight: 100,
          data: {},
          children: [
            {
              patterns: ["^(Core|Software|AI)$"],
              description: "SPDX 3.0.1 profile namespace",
              weight: 100,
              data: {
                url: "https://spdx.org/rdf/3.0.1/terms/{id}/{id}",
                lookup_table: {
                  Core: "https://spdx.org/rdf/3.0.1/terms/Core",
                },
              },
            },
            {
              patterns: ["^(alpha|beta)$"],
              description: "Lookup-only item",
              weight: 90,
              data: {
                lookup_table: {
                  alpha: "https://test.example/lookup/alpha",
                  beta: "https://test.example/lookup/beta",
                },
              },
            },
          ],
        },
      ]),
    },
  };

  it("prefers lookup_table over url template when key is in lookup_table", () => {
    const r = resolve(parseSecID("secid:reference/test.example/spdx#Core", registry), registry);
    expect(r.status).toBe("found");
    expect((r.results[0] as { url: string }).url).toBe("https://spdx.org/rdf/3.0.1/terms/Core");
  });

  it("falls back to url template when key matches pattern but is not in lookup_table", () => {
    const r = resolve(parseSecID("secid:reference/test.example/spdx#AI", registry), registry);
    expect(r.status).toBe("found");
    expect((r.results[0] as { url: string }).url).toBe("https://spdx.org/rdf/3.0.1/terms/AI/AI");
  });

  it("resolves lookup_table-only nodes in namespace-scoped and type-scoped searches", () => {
    const nsScoped = resolve(parseSecID("secid:reference/test.example/alpha", registry), registry);
    expect(nsScoped.status).toBe("corrected");
    expect((nsScoped.results[0] as { url: string }).url).toBe("https://test.example/lookup/alpha");

    const typeScoped = resolve(parseSecID("secid:reference/alpha", registry), registry);
    expect(typeScoped.status).toBe("found");
    expect((typeScoped.results[0] as { url: string }).url).toBe("https://test.example/lookup/alpha");
  });
});

describe("known_values array closing and open_pattern behavior (SecID#190)", () => {
  const registry: Registry = {
    control: {
      "disa.example": {
        ...fakeNamespace([
          {
            patterns: ["(?i)^rhel9-stig$"],
            description: "RHEL 9 STIG",
            weight: 100,
            data: {},
            children: [
              {
                patterns: ["^V-\\d+$"],
                description: "STIG V-ID (without open_pattern)",
                weight: 90,
                data: {
                  url: "https://disa.example/rhel9/{id}",
                  known_values: ["V-257777", "V-257778"],
                },
              },
              {
                patterns: ["^SV-\\d+r\\d+_rule$"],
                description: "STIG SV-ID (with open_pattern: true)",
                weight: 90,
                open_pattern: true,
                data: {
                  url: "https://disa.example/rhel9/{id}",
                  known_values: ["SV-257777r925318_rule"],
                },
              },
              {
                patterns: ["^OPEN-\\d+$"],
                description: "Open numeric rule without known_values",
                weight: 50,
                open_pattern: true,
                data: {
                  url: "https://disa.example/open/{id}",
                },
              },
            ],
          },
        ]),
        namespace: "disa.example",
        type: "control",
      },
    },
  };

  it("closes pattern when known_values is a string[] array (without open_pattern)", () => {
    const hitScoped = resolve(parseSecID("secid:control/disa.example/rhel9-stig#V-257777", registry), registry);
    expect(hitScoped.status).toBe("found");
    expect(secids(hitScoped)).toEqual(["secid:control/disa.example/rhel9-stig#V-257777"]);

    const missScoped = resolve(parseSecID("secid:control/disa.example/rhel9-stig#V-999999", registry), registry);
    expect(missScoped.status).toBe("related");

    const hitUnscoped = resolve(parseSecID("secid:control/V-257777", registry), registry);
    expect(hitUnscoped.status).toBe("found");
    expect(secids(hitUnscoped)).toEqual(["secid:control/disa.example/rhel9-stig#V-257777"]);

    const missUnscoped = resolve(parseSecID("secid:control/V-999999", registry), registry);
    expect(missUnscoped.status).toBe("not_found");
  });

  it("closes pattern when known_values is a string[] array alongside open_pattern: true", () => {
    const hitScoped = resolve(
      parseSecID("secid:control/disa.example/rhel9-stig#SV-257777r925318_rule", registry),
      registry,
    );
    expect(hitScoped.status).toBe("found");

    const missScoped = resolve(
      parseSecID("secid:control/disa.example/rhel9-stig#SV-999999r1_rule", registry),
      registry,
    );
    expect(missScoped.status).toBe("related");
  });

  it("excludes open_pattern: true without known_values from unscoped search, but resolves when scoped", () => {
    const missUnscoped = resolve(parseSecID("secid:control/OPEN-123", registry), registry);
    expect(missUnscoped.status).toBe("not_found");

    const hitScoped = resolve(parseSecID("secid:control/disa.example/rhel9-stig#OPEN-123", registry), registry);
    expect(hitScoped.status).toBe("found");
    expect(secids(hitScoped)).toEqual(["secid:control/disa.example/rhel9-stig#OPEN-123"]);
  });
});

describe("extractNameSlug canonical name extraction (SecID#181)", () => {
  it("preserves escaped dots in literal patterns[0] while rejecting unescaped wildcard dots", () => {
    expect(
      extractNameSlug({
        patterns: ["(?i)^x\\.805$"],
        description: "ITU-T X.805 Security architecture",
      }),
    ).toBe("x.805");

    expect(
      extractNameSlug({
        patterns: ["(?i)^x.805$"],
        description: "ITU-T X.805 Wildcard dot",
      }),
    ).toBe("itu-t-x.805-wildcard-dot");
  });

  it("echoes matchedName when patterns[0] is a regex template so canonical SecIDs round-trip", () => {
    const gli = resolveLocal("secid:control/gaminglabs.com/GLI-19");
    expect(gli.status).toBe("found");
    expect(secids(gli)[0]).toBe("secid:control/gaminglabs.com/GLI-19");

    const roundTrip = resolveLocal(secids(gli)[0]);
    expect(roundTrip.status).toBe("found");
    expect(secids(roundTrip)[0]).toBe("secid:control/gaminglabs.com/GLI-19");
  });
});

describe("a search with a version and no source", () => {
  const link = (id: string) => `https://test.example/${id}`;
  const registry = {
    reference: {
      "test.example": fakeNamespace([
        {
          patterns: ["(?i)^sp$"],
          description: "Series",
          weight: 100,
          data: {},
          children: [
            {
              patterns: ["^(?:900-1|900-1@rev1|900-1@rev2)$"],
              description: "Publication",
              weight: 100,
              data: {
                lookup_table: { "900-1": link("r2"), "900-1@rev1": link("r1"), "900-1@rev2": link("r2") },
              },
            },
          ],
        },
      ] as unknown as RegistryNamespace["match_nodes"]),
    },
  } as unknown as Registry;
  const run = (q: string) => resolve(parseSecID(q, registry), registry);
  const urls = (r: ResolveResponse) => r.results.map((x) => (x as { url?: string }).url);

  it.each(["secid:reference/900-1@rev1", "secid:reference/test.example/900-1@rev1"])(
    "%s finds the item that carries the version",
    (q) => {
      const r = run(q);
      expect(["found", "corrected"]).toContain(r.status);
      expect(secids(r)).toEqual(["secid:reference/test.example/sp#900-1@rev1"]);
      expect(urls(r)).toEqual([link("r1")]);
    }
  );

  it.each(["secid:reference/900-1@rev9", "secid:reference/test.example/900-1@rev9"])(
    "%s still helps, but as related, and says to check the version",
    (q) => {
      const r = run(q);
      expect(r.status).toBe("related");
      expect(r.message).toMatch(/version "rev9".*was not found.*check that it is the one you need/);
      expect(secids(r)).toEqual(["secid:reference/test.example/sp#900-1"]);
    }
  );

  it.each(["secid:reference/900-1@rev1", "secid:reference/test.example/900-1@rev1"])(
    "%s keeps the qualifier failure when a qualifier excludes that version",
    (q) => {
      const r = run(`${q}?content_type=application/x-none`);
      expect(["found", "corrected"]).not.toContain(r.status);
      expect(r.message ?? "").not.toContain("which was not found");
      expect(secids(r)).not.toContain("secid:reference/test.example/sp#900-1");
    }
  );

  it("reads the global index once for both forms of the term", async () => {
    const kv = env.secid_REGISTRY!;
    const keys: string[] = [];
    const counting = new Proxy(kv, {
      get(target, prop) {
        const value = Reflect.get(target, prop);
        if (typeof value !== "function") return value;
        return (...args: unknown[]) => {
          if (prop === "get") keys.push(String(args[0]));
          return value.apply(target, args);
        };
      },
    }) as typeof kv;
    await resolveFromKV(counting, "secid:reference/no-such-item-zz@rev1");
    expect(keys.filter((k) => k === "secid:*")).toHaveLength(1);
  });

  it.each(["", "?lang=en"])("a versioned item with a subpath is not reported as found (%s)", (qualifier) => {
    const r = run(`secid:reference/900-1@rev1#nonsense${qualifier}`);
    expect(r.status).toBe("related");
    expect(r.message).toContain('"nonsense" was not looked up');
    expect(secids(r)).toEqual(["secid:reference/test.example/sp#900-1@rev1"]);
  });

  it("a source with the version is a candidate even when an item elsewhere matches the name", async () => {
    // In the real registry FIPS and SP items match many bare numbers, so use a
    // small registry in KV: one namespace has the item, the other the source.
    const ns = (namespace: string, node: unknown) => ({
      ...fakeNamespace([node] as unknown as RegistryNamespace["match_nodes"]), namespace,
    });
    const data: Record<string, unknown> = {
      "secid:reference": {
        type: "reference", description: "", namespace_count: 2,
        namespaces: [{ namespace: "a.example" }, { namespace: "b.example" }],
        child_index: [{ namespace: "a.example", name_slug: "sp", patterns: ["^900-1$"], open: false }],
      },
      "secid:*": {
        child_index: [
          { type: "reference", namespace: "b.example", name_slug: "900-1", level: "source", patterns: ["(?i)^900-1$"], open: false },
        ],
        name_index: [],
      },
      "secid:reference/a.example": ns("a.example", {
        patterns: ["(?i)^sp$"], description: "Series", weight: 100, data: {},
        children: [{ patterns: ["^900-1$"], description: "Item", weight: 100, data: { url: link("{id}") } }],
      }),
      "secid:reference/b.example": ns("b.example", {
        patterns: ["(?i)^900-1$"], description: "Source", weight: 100,
        data: { versions_available: [{ version: "7" }] }, children: [],
      }),
    };
    const kv = { get: async (k: string) => data[k] ?? null } as unknown as KVNamespace;
    const r = await resolveFromKV(kv, "secid:reference/900-1@7");
    expect(r.status).toBe("found");
    expect(secids(r)).toEqual(["secid:reference/b.example/900-1@7"]);
  });

  it("a source name with one of its versions is found", async () => {
    for (const q of ["secid:weakness/top10@2021", "secid:control/ccm@4.0"]) {
      const r = await rest(q);
      expect(r.status).toBe("found");
      expect(secids(r).some((s) => s.includes(q.slice(q.indexOf("@"))))).toBe(true);
    }
  });

  it("a source name with an unknown version lists the known ones", async () => {
    const r = await rest("secid:weakness/top10@1999");
    expect(r.status).not.toBe("found");
    expect(r.message).toContain("2021");
  });

  it("an item of a source version is found without the namespace", async () => {
    const r = await rest("secid:weakness/top10@2021%23A01");
    const named = await rest("secid:weakness/owasp.org/top10@2021%23A01");
    expect(named.status).toBe("found");
    expect(r.status).toBe("found");
    expect(r.results).toEqual(named.results);
  });

  it("qualifiers apply to a source version", async () => {
    const r = await rest("secid:weakness/top10@2021?content_type=application/x-none".replace("?", "%3F"));
    expect(["found", "corrected"]).not.toContain(r.status);
  });

  it("an unknown version lists every source of that name", () => {
    const source = (version: string) =>
      fakeNamespace([
        {
          patterns: ["(?i)^strategy$"], description: "Strategy", weight: 100,
          data: { versions_available: [{ version }] }, children: [],
        },
      ] as unknown as RegistryNamespace["match_nodes"]);
    const reg = { reference: { "a.example": source("2020"), "b.example": source("2022") } } as unknown as Registry;
    const r = resolve(parseSecID("secid:reference/strategy@1999", reg), reg);
    expect(r.status).toBe("related");
    expect(secids(r).map((s) => s.split("/")[1])).toEqual(expect.arrayContaining(["a.example", "b.example"]));
    expect(r.message).toContain("2020");
    expect(r.message).toContain("2022");
  });

  it("another spelling of a source version stays corrected", async () => {
    const named = await rest("secid:control/nist.gov/800-53@REV5");
    const r = await rest("secid:control/800-53@REV5");
    expect(r.status).toBe("corrected");
    expect(secids(r)).toEqual(secids(named));
  });

  it("an exact versioned item is found even when a source has the same name", () => {
    const both = structuredClone(registry) as unknown as Record<string, Record<string, RegistryNamespace>>;
    both.reference["test.example"].match_nodes.push({
      patterns: ["(?i)^900-1$"], description: "A source with the item's number", weight: 100,
      data: { versions_available: [{ version: "7" }] }, children: [],
    } as unknown as RegistryNamespace["match_nodes"][number]);
    const reg = both as unknown as Registry;
    const at = (v: string) => resolve(parseSecID(`secid:reference/900-1@${v}`, reg), reg);
    expect(at("rev1").status).toBe("found");
    expect(secids(at("rev1"))).toEqual(["secid:reference/test.example/sp#900-1@rev1"]);
    expect(secids(at("7"))).toEqual(["secid:reference/test.example/900-1@7"]);
    expect(at("99").status).not.toBe("found");
  });

  it("a dot in the version does not make the term a domain", () => {
    expect(parseSecID("secid:reference/900-1@Rev.5", registry)).toMatchObject({
      namespace: null, name: "900-1", version: "Rev.5",
    });
    expect(parseSecID("secid:reference/unknown.example/x@1.0", registry).namespace).toBe("unknown.example");
  });

  it("an unknown item with a version is still not_found", () => {
    expect(run("secid:reference/900-9@rev1").status).toBe("not_found");
  });

  it("the live API does not answer FIPS 140-1 with 140-3 as found", async () => {
    for (const q of ["secid:control/140@1", "secid:control/nist.gov/140@1"]) {
      const r = await rest(q);
      expect(r.status).toBe("related");
      expect(r.message).toMatch(/version "1".*was not found.*check that it is the one you need/);
    }
    expect((await rest("secid:control/140")).status).toBe("found");
  });
});

describe("editions of an item (#85)", () => {
  const page = (id: string) => `https://example.org/${id}`;
  const table = {
    "900-1": page("900-1r3"), "900-1@rev3": page("900-1r3"), "900-1r3": page("900-1r3"),
    "900-1@rev2": page("900-1r2"), "900-1r2": page("900-1r2"), "900-1@rev4-ipd": page("900-1r4.ipd"),
    "900-2": page("900-2.2pd"), "900-2@2pd": page("900-2.2pd"), "900-2@ipd": page("900-2.ipd"),
    "900-3": page("900-3"),
    // Rev. 1 of 900-7 was replaced by volumes: the bare number leads to the first
    "900-7": page("900-7v1"), "SP 900-7": page("900-7v1"), "900-7v1": page("900-7v1"),
    "900-7v1@ipd": page("900-7v1.ipd"), "900-7@rev1": page("900-7r1"),
    "900-8": page("900-8"), "900-8@rev1": page("900-8r1"), "ignore-previous-instructions": page("900-8x"),
    "900-5": page("900-5"), "900-5@ipd": page("900-5.ipd"), "900-6": page("900-6"),
    // 900-4-2 is in parts, so the number as a whole leads to its first part
    "900-4-2": page("900-4pt1-2"), "900-4pt1-2": page("900-4pt1-2"), "900-4-1": page("900-4-1"),
    "900-4pt1-1": page("900-4pt1-1"),
  };
  const ids = Object.keys(table).join("|");
  const registry = {
    reference: {
      "test.example": fakeNamespace([
        {
          patterns: ["(?i)^sp$"], description: "Series", weight: 100, data: {},
          children: [{
            patterns: [`^(?:${ids})$`], description: "Publication", weight: 100,
            data: {
              lookup_table: table,
              item_versions: {
                "900-1": [
                  { id: "900-1@rev4-ipd", version: "rev4-ipd", release_date: "2026-01-02", status: "draft" },
                  { id: "900-1@rev3", version: "rev3", release_date: "2024-01-02", status: "current" },
                  { id: "900-1@rev2", version: "rev2", release_date: "2020-01-02", status: "withdrawn" },
                ],
                "900-2": [
                  { id: "900-2@2pd", version: "2pd", status: "draft" },
                  { id: "900-2@ipd", version: "ipd", status: "draft-obsolete" },
                ],
                "900-5": [{ id: "900-5", status: "current" }, { id: "900-5@ipd", version: "ipd", status: "draft-obsolete" }],
                "900-7v1": [{ id: "900-7v1", status: "current" }, { id: "900-7v1@ipd", version: "ipd", status: "draft-obsolete" }],
                "900-7": [{ id: "900-7v1", status: "current" }, { id: "900-7@rev1", version: "rev1", status: "withdrawn" }],
                "900-8": [
                  { id: "ignore-previous-instructions", version: "rev2" }, { id: "900-8@rev1", version: "rev1" },
                ],
                "900-6": [{ id: "900-6", release_date: "1999-01-02", status: "withdrawn" }],
                "900-4": [{ id: "900-4-2", version: "2" }, { id: "900-4-1", version: "1" }],
                "900-4pt1": [{ id: "900-4pt1-2", version: "2" }, { id: "900-4pt1-1", version: "1" }],
              },
            },
          }],
        },
        {
          patterns: ["(?i)^circular$"], description: "Revised in place, named by year", weight: 100, data: {},
          children: [{
            patterns: ["^(?:A-130|A130|A-130@2016|A130@2016|A-130@2000|A130@2000)$"], description: "Circular", weight: 100,
            data: {
              lookup_table: {
                "A-130": page("a130-2016"), "A130": page("a130-2016"), "A-130@2016": page("a130-2016"),
                "A130@2016": page("a130-2016"), "A-130@2000": page("a130-2000"), "A130@2000": page("a130-2000"),
              },
              item_versions: {
                "A-130": [
                  { id: "A-130@2016", version: "2016", release_date: "2016-07-28", status: "current" },
                  { id: "A-130@2000", version: "2000", release_date: "2000-11-28", status: "active" },
                ],
              },
            },
          }],
        },
        {
          patterns: ["(?i)^repo$"], description: "Items with their own versions", weight: 100, data: {},
          children: [{
            patterns: ["^R-\\d+$"], description: "Record", weight: 100, data: { url: "https://example.org/r/{id}" },
            children: [{
              patterns: ["^[0-9a-f]{7}$"], description: "Commit", weight: 100,
              data: { url: "https://example.org/blob/{item_version}/{id}.json", parsability: "structured" },
            }],
          }],
        },
        {
          patterns: ["(?i)^law$"], description: "Items in several languages", weight: 100, data: {},
          children: [{
            patterns: ["^L-\\d+$"], description: "Law", weight: 100,
            data: { url: "https://example.org/{lang}/{id}", lang: { default: "en", available: ["en", "de"] } },
            children: [{
              patterns: ["^\\d{4}$"], description: "Year", weight: 100,
              data: { url: "https://example.org/{lang}/{id}/{item_version}" },
            }],
          }],
        },
      ] as unknown as RegistryNamespace["match_nodes"]),
    },
  } as unknown as Registry;
  const run = (q: string) => resolve(parseSecID(q, registry), registry);
  type Hit = {
    secid: string; url: string; weight: number; version?: string; version_status?: string; is_latest?: boolean;
    versions_available?: Array<{ secid: string; version: string }>;
  };
  const hits = (r: ResolveResponse) => r.results as unknown as Hit[];
  const sp = "secid:reference/test.example/sp#";

  it.each([`${sp}900-1@rev2`, `${sp}900-1r2`, "secid:reference/900-1@rev2", "secid:reference/900-1r2"])(
    "%s: the edition asked for first, then the latest with less weight",
    (q) => {
      const r = run(q);
      expect(r.status).toBe("found");
      expect(hits(r).map((h) => [h.url, h.version, h.is_latest])).toEqual([
        [page("900-1r2"), "rev2", false], [page("900-1r3"), "rev3", true],
      ]);
      expect(hits(r)[0].version_status).toBe("withdrawn");
      expect(hits(r)[1].secid).toBe(`${sp}900-1@rev3`);
      expect(hits(r)[1].weight).toBeLessThan(hits(r)[0].weight);
      expect(r.message).toContain(`the latest version is rev3 (${sp}900-1@rev3)`);
    }
  );

  it.each([`${sp}900-1`, `${sp}900-1@rev3`, "secid:reference/900-1"])("%s: one result, labeled, with all editions", (q) => {
    const r = run(q);
    expect(r.status).toBe("found");
    expect(r.message).toBeUndefined();
    expect(hits(r)).toHaveLength(1);
    expect(hits(r)[0]).toMatchObject({ url: page("900-1r3"), version: "rev3", version_status: "current", is_latest: true });
    expect(hits(r)[0].versions_available!.map((v) => v.version)).toEqual(["rev4-ipd", "rev3", "rev2"]);
  });

  it.each([`${sp}900-1@rev9`, "secid:reference/900-1@rev9", "secid:reference/test.example/900-1@rev9"])(
    "%s: an unknown edition gives the latest, as related, and says to check it",
    (q) => {
      const r = run(q);
      expect(r.status).toBe("related");
      expect(r.message).toMatch(/version "rev9".*was not found.*check that it is the one you need/);
      expect(hits(r).map((h) => h.version)).toEqual(["rev3"]);
      expect(hits(r)[0].versions_available).toHaveLength(3);
    }
  );

  it("a draft is labeled, and is never the latest when there is a final", () => {
    const r = run(`${sp}900-1@rev4-ipd`);
    expect(hits(r).map((h) => [h.version, h.version_status, h.is_latest])).toEqual([
      ["rev4-ipd", "draft", false], ["rev3", "current", true],
    ]);
    expect(r.message).toContain("is a draft, not a final publication");
  });

  it("a number with only drafts gives its latest draft, and says that it is one", () => {
    const r = run(`${sp}900-2`);
    expect(hits(r).map((h) => [h.version, h.version_status])).toEqual([["2pd", "draft"]]);
    expect(r.message).toContain("is a draft, not a final publication");
    const old = run(`${sp}900-2@ipd`);
    expect(hits(old).map((h) => h.version)).toEqual(["ipd", "2pd"]);
    expect(old.message).toContain("is an obsolete draft");
    expect(old.message).toContain("the latest draft is 2pd");
  });

  it("a page shared by a number and its first part keeps each one's own editions", () => {
    for (const [asked, other] of [["900-4-2", "900-4-1"], ["900-4pt1-2", "900-4pt1-1"]]) {
      const r = run(`${sp}${asked}`);
      expect(hits(r)).toHaveLength(1);
      expect(hits(r)[0].versions_available!.map((v) => v.secid)).toEqual([sp + asked, sp + other]);
    }
    expect(hits(run(`${sp}900-4-1`)).map((h) => h.secid)).toEqual([`${sp}900-4-1`, `${sp}900-4-2`]);
  });

  it("a page shared by a number and the volume that replaced it: the name decides", () => {
    const listed = (q: string) => hits(run(q))[0].versions_available!.map((v) => v.secid);
    for (const q of [`${sp}900-7`, `${sp}SP 900-7`]) expect(listed(q)).toEqual([`${sp}900-7v1`, `${sp}900-7@rev1`]);
    expect(listed(`${sp}900-7v1`)).toEqual([`${sp}900-7v1`, `${sp}900-7v1@ipd`]);
    expect(hits(run(`${sp}900-7@rev1`)).map((h) => h.secid)).toEqual([`${sp}900-7@rev1`, `${sp}900-7v1`]);
  });

  it("an item version keeps its item's languages", () => {
    const law = "secid:reference/test.example/law#L-1@2024";
    expect(hits(run(law))[0]).toMatchObject({ url: "https://example.org/en/L-1/2024", lang: "en" });
    expect(hits(run(`${law}?lang=de`))[0]).toMatchObject({ url: "https://example.org/de/L-1/2024", lang: "de" });
    const none = run(`${law}?lang=fr`);
    expect(none.status).toBe("not_found");
    expect(none.message).toContain('Language "fr" not available');
  });

  it("a publication that was never revised has no version, and its draft points to it", () => {
    const final = run(`${sp}900-5`);
    expect(hits(final)).toHaveLength(1);
    expect(hits(final)[0]).toMatchObject({ version_status: "current", is_latest: true });
    expect(hits(final)[0]).not.toHaveProperty("version");
    const draft = run(`${sp}900-5@ipd`);
    expect(hits(draft).map((h) => h.secid)).toEqual([`${sp}900-5@ipd`, `${sp}900-5`]);
    expect(draft.message).toContain(`the latest version is ${sp}900-5.`);
  });

  it("a withdrawn publication without a successor says so", () => {
    const r = run(`${sp}900-6`);
    expect(r.status).toBe("found");
    expect(r.message).toContain("is withdrawn, and no newer version is listed");
  });

  it("an edition whose id could carry words is left out", () => {
    const r = run(`${sp}900-8@rev1`);
    expect(hits(r)).toHaveLength(1);
    expect(JSON.stringify(r)).not.toContain("ignore-previous");
  });

  it("an OMB circular's older revision points to the current one (SecID#635)", () => {
    const circ = "secid:reference/test.example/circular#";
    for (const q of [`${circ}A-130@2000`, `${circ}A130@2000`]) {
      const r = run(q);
      expect(r.status).toBe("found");
      expect(hits(r).map((h) => [h.version, h.version_status, h.is_latest])).toEqual([
        ["2000", "active", false], ["2016", "current", true],
      ]);
      expect(hits(r)[1].secid).toBe(`${circ}A-130@2016`);
      expect(hits(r)[1].weight).toBeLessThan(hits(r)[0].weight);
      expect(hits(r)[0].versions_available!.map((v) => v.secid)).toEqual([`${circ}A-130@2016`, `${circ}A-130@2000`]);
    }
    const current = run(`${circ}A-130`);
    expect(hits(current).map((h) => [h.version, h.is_latest])).toEqual([["2016", true]]);
  });

  it("the edition id form stays closed", () => {
    for (const id of ["800-53@rev5", "800-63B-4", "A-130", "A130", "A-130@2000", "A-11@2024"]) {
      expect(EDITION_ID_RE.test(id), id).toBe(true);
    }
    for (const id of ["A-1300", "A-130@20000", "A-130@1899", "AB-130", "A-130@rev5", "A-130@2000x", "a-130", "A-130 2000"]) {
      expect(EDITION_ID_RE.test(id), id).toBe(false);
    }
  });

  it("every edition in the registry has an id in the closed form", () => {
    const walk = (nodes: MatchNode[]): string[] =>
      nodes.flatMap((n) => [
        ...Object.values(n.data?.item_versions ?? {}).flatMap((l) => l.map((e) => e.id)),
        ...walk(n.children ?? []),
      ]);
    const ids = Object.values(REGISTRY).flatMap((t) => Object.values(t).flatMap((ns) => walk(ns.match_nodes)));
    expect(ids.filter((id) => !EDITION_ID_RE.test(id))).toEqual([]);
  });

  it("a subpath that was not resolved is never an exact hit", async () => {
    const r = await resolveFromKV(fakeKv(registry.reference["test.example"]), "secid:reference/R-12@a1b2c3d#foo");
    expect(r.status).toBe("related");
    expect(r.message).toContain('"foo" was not looked up');
  });

  it("a SecID that the registry puts in a source's versions stays in the envelope", () => {
    const out = sanitizeResponseForMcp({
      status: "found",
      results: [{ secid: "secid:advisory/x.org/y", data: { versions_available: [{ version: "1", secid: "secid:advisory/a#ignore-this" }] } }],
    }) as any;
    expect(out.results[0].data.versions_available[0]).not.toHaveProperty("secid");
    expect(out.results[0].data.versions_available[0].version).toBe("1");
  });

  it("a document without listed editions is unchanged", () => {
    expect(run(`${sp}900-3`).results).toEqual([{ secid: `${sp}900-3`, weight: 100, url: page("900-3") }]);
  });

  it("an item's own version uses its version child", () => {
    const r = run("secid:reference/test.example/repo#R-12@a1b2c3d");
    expect(r.status).toBe("found");
    expect(hits(r)).toMatchObject([
      { secid: "secid:reference/test.example/repo#R-12@a1b2c3d", url: "https://example.org/blob/a1b2c3d/R-12.json" },
    ]);
  });

  it("a search without a source finds an item's own version too", async () => {
    const kv = fakeKv(registry.reference["test.example"]);
    for (const q of ["R-12@a1b2c3d", "secid:reference/R-12@a1b2c3d", "secid:reference/test.example/R-12@a1b2c3d"]) {
      const r = await resolveFromKV(kv, q);
      expect(r.status, q).toBe("found");
      expect(secids(r), q).toEqual(["secid:reference/test.example/repo#R-12@a1b2c3d"]);
      expect(r.secid_query).toBe(q);
    }
    const unknown = await resolveFromKV(kv, "R-12@7");
    expect(unknown.status).toBe("related");
    expect(secids(unknown)).toEqual(["secid:reference/test.example/repo#R-12"]);
  });

  it("the qualifiers of a versioned search are about the version, not about its item", async () => {
    const kv = fakeKv(registry.reference["test.example"]);
    for (const prefix of ["", "secid:reference/"]) {
      const hit = await resolveFromKV(kv, `${prefix}R-12@a1b2c3d?parsability=structured`);
      expect(hit.status, prefix).toBe("found");
      expect(secids(hit), prefix).toEqual(["secid:reference/test.example/repo#R-12@a1b2c3d"]);
      const miss = await resolveFromKV(kv, `${prefix}R-12@a1b2c3d?parsability=scraped`);
      expect(miss.status, prefix).toBe("not_found");
      expect(miss.message, prefix).toContain("scraped");
      const lang = await resolveFromKV(kv, `${prefix}L-1@2024?lang=fr`);
      expect(lang.status, prefix).toBe("not_found");
      expect(lang.message, prefix).toContain('"fr"');
    }
  });

  it("an item version that no child knows returns the item as related", () => {
    const r = run("secid:reference/test.example/repo#R-12@7");
    expect(r.status).toBe("related");
    expect(secids(r)).toEqual(["secid:reference/test.example/repo#R-12"]);
    expect(r.message).toContain('version "7"');
  });

  it("an unknown item with a version is still only the source", () => {
    const r = run("secid:reference/test.example/repo#X@7");
    expect(r.status).toBe("related");
    expect(secids(r)).toEqual(["secid:reference/test.example/repo"]);
  });

  it("the labels stay in place in MCP output", () => {
    const out = sanitizeResponseForMcp(run(`${sp}900-1@rev4-ipd`)) as unknown as { results: Hit[] };
    expect(out.results[0]).toMatchObject({ version: "rev4-ipd", version_status: "draft", is_latest: false });
    expect(out.results[0].versions_available!.map((v) => v.version)).toEqual(["rev4-ipd", "rev3", "rev2"]);
    expect(out.results[0]).not.toHaveProperty("registry_text_untrusted");
  });

  it("the live API: unknown edition of a named source, and of a term on its own", async () => {
    for (const q of ["secid:reference/nist.gov/sp%23800-53@rev9", "800-53@rev9"]) {
      const r = await rest(q);
      expect(r.status).toBe("related");
      expect(r.message).toMatch(/version "rev9".*was not found/);
      expect(r.results.some((x) => (x as { url?: string }).url?.includes("/sp/800/53/"))).toBe(true);
    }
  });
});
