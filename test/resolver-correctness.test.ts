// Resolver correctness: percent-decoding order, @version handling, bare-search
// not_found, own-property lookups, note pass-through, URL template safety and
// pattern caching.
import { describe, it, expect, beforeAll } from "vitest";
import { SELF, env } from "cloudflare:test";
import { seedRegistryKV } from "./helpers/seed-kv";
import { resolveFromKV, resolveQuery } from "../src/kv-resolve";
import { parseSecID } from "../src/parser";
import { resolve, toRegExp, extractNameSlug } from "../src/resolver";
import { REGISTRY } from "../src/registry";
import type { Registry, RegistryNamespace, ResolveResponse, TypeIndex } from "../src/types";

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
