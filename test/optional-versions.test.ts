import { describe, expect, it } from "vitest";
import { parseSecID } from "../src/parser";
import { resolve, isVersionBranch } from "../src/resolver";
import { resolveQuery } from "../src/kv-resolve";
import { sanitizeResponseForMcp } from "../src/sanitize";
import type { MatchNode, Registry, RegistryNamespace, ResolveResponse } from "../src/types";

// Independent of the live registry: Service must deploy before the CWE data.
const ns: RegistryNamespace = {
  schema_version: "1.0", namespace: "test.example", type: "weakness", status: "draft",
  status_notes: null, official_name: "Test", common_name: null, alternate_names: null,
  notes: null, wikidata: null, wikipedia: null, urls: [],
  match_nodes: [{ patterns: ["^cwe$"], description: "CWE fixture", weight: 100,
    data: { version_required: false, versions_available: [
      { version: "5.0" }, { version: "4.19", aliases: [{ label: "old", on_match: "resolve" }] },
      { version: "empty" }, { version: "metadata-only" },
    ] },
    children: [
      { patterns: ["(?i)^CWE-(?:79|1448)$"], description: "Live", weight: 100,
        data: { url: "https://test.example/live/{id_upper}" } },
      // A version-shaped leaf remains an ordinary item, not a release tree.
      { patterns: ["^8\\.0$"], description: "Schema", weight: 100,
        data: { type: "version", url: "https://test.example/schema/8.0" } },
      ...["5.0", "4.19", "empty"].map((v) => ({
        patterns: ["^" + v.replaceAll(".", "\\.") + "$"], description: v, weight: 100,
        data: { type: "version", urls: [{ type: "bulk_data", url: `https://test.example/${v}.zip` }] },
        children: v === "empty" ? [] : [{
          patterns: [v === "5.0" ? "(?i)^CWE-(?:79|1448)$" : "(?i)^CWE-79$"],
          description: "Archive entry", weight: 100,
          data: { url: `https://test.example/${v}.zip`, content_type: "application/zip" },
        }],
      })),
    ],
  }],
};
const registry: Registry = { weakness: { "test.example": ns } };
const local = (query: string) => resolve(parseSecID(query, registry), registry);
const urls = (r: ResolveResponse) => r.results.flatMap((x) => "url" in x ? [x.url] : []);
const scoped = "secid:weakness/test.example/cwe";

describe("optional release branches", () => {
  it("tolerates unmatched children without metadata, as allowed by the JSON schema", () => {
    const copy = structuredClone(registry);
    copy.weakness[ns.namespace].match_nodes[0].children!.unshift({
      patterns: ["^unrelated$"], description: "No metadata", weight: 100,
    } as MatchNode);
    const q = `${scoped}#CWE-79`;
    expect(urls(resolve(parseSecID(q, copy), copy))).toEqual(["https://test.example/live/CWE-79"]);
  });
  it("preserves live scoped and cross-source item lookup", () => {
    for (const q of [`${scoped}#cwe-79`, "secid:weakness/CWE-79", "secid:weakness/test.example/CWE-79"]) {
      expect(urls(local(q))).toEqual(["https://test.example/live/CWE-79"]);
    }
  });
  it("finds bare lowercase IDs through the KV global index", async () => {
    const index = ns.match_nodes[0].children!.filter((c) => !isVersionBranch(c)).map((c) => ({ type: "weakness", namespace: ns.namespace,
      name_slug: "cwe", patterns: c.patterns, description: c.description, weight: c.weight, level: "child" }));
    const store: Record<string, unknown> = { "secid:*": { child_index: index },
      "secid:weakness/test.example": ns,
      "secid:weakness": { type: "weakness", description: "Test", namespace_count: 1,
        namespaces: [{ namespace: ns.namespace, official_name: "Test", common_name: null, source_count: 1 }], child_index: index },
    };
    const kv = { get: async (k: string) => store[k] ?? null } as unknown as KVNamespace;
    for (const q of ["CWE-79", "cwe-79"]) {
      expect(urls(await resolveQuery(kv, q))).toEqual(["https://test.example/live/CWE-79"]);
    }
    expect(urls(await resolveQuery(kv, `${scoped}@4.19#cwe-79`))).toEqual(["https://test.example/4.19.zip"]);
    expect(urls(await resolveQuery(kv, `${scoped}@4.19#CWE-1448`))).toEqual([]);
  });
  it("honors explicit versions and aliases, including source descriptions", () => {
    for (const v of ["5.0", "4.19", "old"]) {
      const expected = v === "old" ? "4.19" : v;
      const r = local(`${scoped}@${v}#cwe-79`);
      expect(r.status).toBe("found");
      expect(urls(r)).toEqual([`https://test.example/${expected}.zip`]);
      expect(r.results[0].secid).toBe(`${scoped}@${expected}#cwe-79`);
      const description = local(`${scoped}@${v}`).results[0];
      expect("data" in description && description.data.urls).toEqual([{ type: "bulk_data", url: `https://test.example/${expected}.zip` }]);
    }
  });
  it("never substitutes live content for an absent release or item", () => {
    for (const q of ["@4.19#CWE-1448", "@5.0#CWE-999999", "@empty#CWE-79", "@missing#CWE-79", "@metadata-only#CWE-79"]) {
      const r = local(scoped + q);
      expect(r.status).not.toBe("found");
      expect(urls(r)).toEqual([]);
    }
  });
  it("keeps full required-version source descriptions and resolves their items", () => {
    const copy = structuredClone(registry);
    const source = copy.weakness[ns.namespace].match_nodes[0];
    source.data.version_required = true;
    source.data.version_disambiguation = "Choose an edition";
    source.children = source.children!.filter(isVersionBranch);
    const query = `${scoped}@4.19`;
    const r = resolve(parseSecID(query, copy), copy);
    expect("data" in r.results[0] && r.results[0].data).toMatchObject({
      version_required: true, version_disambiguation: "Choose an edition",
      versions_available: source.data.versions_available,
    });
    const item = `${query}#CWE-79`;
    expect(urls(resolve(parseSecID(item, copy), copy))).toEqual(["https://test.example/4.19.zip"]);
  });
  it("lists only live item patterns for optional sources", () => {
    const r = local(scoped);
    expect("data" in r.results[0] && r.results[0].data.patterns).toEqual([
      { pattern: "(?i)^CWE-(?:79|1448)$", description: "Live" },
      { pattern: "^8\\.0$", description: "Schema" },
    ]);
  });
  it("does not confuse release branches with unversioned items", () => {
    expect(urls(local(`${scoped}#5.0`))).toEqual([]);
    expect(urls(local("secid:weakness/5.0"))).toEqual([]);
    expect(urls(local(`${scoped}#8.0`))).toEqual(["https://test.example/schema/8.0"]);
  });
});

describe("the version of its source an item comes from (#89)", () => {
  const branch = (v: string, ids: string[]): MatchNode => ({
    patterns: [`^${v}$`], description: v, weight: 100, data: { type: "version", urls: [] },
    children: [{ patterns: [`^(?:${ids.join("|")})$`], description: "Item", weight: 100,
      data: { lookup_table: Object.fromEntries(ids.map((i) => [i, `https://test.example/${v}/${i}`])) } }],
  });
  const make = (statuses: string[], required = false): Registry => ({ control: { "test.example": { ...ns, type: "control",
    match_nodes: [{ patterns: ["(?i)^req$"], description: "Requirements", weight: 100,
      data: { version_required: required, versions_available: ["rev3", "rev2"].map((version, i) => (
        { version, status: statuses[i], release_date: `202${4 - i}-01-01` })) },
      children: [
        { patterns: ["^(?:new|same)$"], description: "Rev. 3", weight: 100, data: { lookup_table: {
          new: "https://test.example/rev3/new", same: "https://test.example/rev3/same" } } },
        { patterns: ["^old$"], description: "Rev. 2", weight: 100, data: { lookup_table: { old: "https://test.example/rev2/old" } } },
        branch("rev3", ["new", "same"]), branch("rev2", ["old", "same"]),
      ].slice(required ? 2 : 0) }] } } });
  const ask = (q: string, reg = make(["current", "withdrawn"])) => resolve(parseSecID(`secid:control/${q}`, reg), reg);
  const rev2 = { version: "rev2", version_status: "withdrawn", release_date: "2023-01-01", is_latest: false };
  const rev3 = { version: "rev3", version_status: "current", release_date: "2024-01-01", is_latest: true };

  it("labels an item with the version asked for, or the newest one that has it", () => {
    for (const [q, label] of [["req@rev3#new", rev3], ["req#same", rev3], ["req@rev2#same", rev2], ["req#old", rev2]] as const) {
      const r = ask(`test.example/${q}`);
      expect(r.status, q).toBe("found");
      expect(r.results, q).toHaveLength(1);
      expect(r.results[0], q).toMatchObject(label);
      expect(r.results[0], q).not.toHaveProperty("versions_available");
    }
  });
  it("says when a number is no longer in use, and where it went (#102)", () => {
    const reg = make(["current", "withdrawn"]);
    const node = reg.control["test.example"].match_nodes[0];
    const gone = (type: string, id: string, text?: string): MatchNode => ({ patterns: [`^${id}$`], description: "Gone", weight: 100,
      data: { type, lookup_table: { [id]: `https://test.example/rev3/${id}` }, ...(text ? { known_values: { [id]: text } } : {}) } });
    const nodes = () => [gone("moved", "m", "Moved to new"), gone("withdrawn", "w")];
    node.children!.unshift(...nodes());
    node.children!.find((c) => c.description === "rev3")!.children!.push(...nodes());
    const note = (r: ResolveResponse) => r.results.map((x) => ("note" in x ? x.note : undefined));
    const moved = 'No longer in use in version rev3. The registry says: "Moved to new"';
    const withdrawn = "No longer in use in version rev3.";
    for (const at of ["", "@rev3"]) {
      const r = ask(`test.example/req${at}#m`, reg);
      expect(r.status).toBe("found");
      expect(r.results[0]).toMatchObject({ url: "https://test.example/rev3/m", ...rev3 });
      expect(note(r)).toEqual([moved]);
      expect(note(ask(`test.example/req${at}#w`, reg))).toEqual([withdrawn]);
      expect(ask(`test.example/req${at}#new`, reg).results[0]).not.toHaveProperty("note");
    }
    // Every way to the item: a corrected version, the namespace, and the type.
    const corrected = ask("test.example/req@r3#w", reg);
    expect(corrected.status).toBe("corrected");
    expect(note(corrected)).toEqual([withdrawn]);
    expect(note(ask("test.example/m", reg))).toEqual([moved]);
    expect(note(ask("m", reg))).toEqual([moved]);
    // In use in the older version.
    expect(ask("test.example/req@rev2#old", reg).results[0]).not.toHaveProperty("note");
    // Registry text: only in the envelope of MCP output.
    const mcp = sanitizeResponseForMcp(ask("test.example/req#m", reg));
    expect(JSON.stringify(mcp)).toContain("Moved to new");
    expect(JSON.stringify(mcp, (k, v) => (k === "registry_text_untrusted" ? undefined : v))).not.toContain("Moved to new");
  });
  it("says in words that the version is not the latest, and only then", () => {
    expect(ask("test.example/req#old").message).toBe(
      "secid:control/test.example/req#old is from version rev2 (withdrawn). The latest version is rev3 (secid:control/test.example/req@rev3), where the same id can be missing or mean something else.");
    expect(ask("test.example/req@rev2#same").message).toContain("is from version rev2");
    expect(ask("test.example/req#same").message).toBeUndefined();
  });
  it("labels results of a search too", () => {
    expect(ask("old").results[0]).toMatchObject(rev2);
    expect(ask("test.example/new").results[0]).toMatchObject(rev3);
  });
  it("works for a source that requires a version", () => {
    expect(ask("test.example/req@rev2#same", make(["current", "withdrawn"], true)).results[0]).toMatchObject(rev2);
  });
  it("does not depend on the order of the versions when they share a page", () => {
    const shared = (statuses: string[]) => {
      const reg = make(statuses);
      const node = reg.control["test.example"].match_nodes[0];
      node.data.versions_available!.reverse();
      for (const b of node.children!.slice(2)) b.children![0].data.lookup_table!.same = "https://test.example/rev3/same";
      return ask("test.example/req#same", reg);
    };
    expect(shared(["current", "withdrawn"]).results[0]).toMatchObject(rev3);
    expect(shared(["current", "withdrawn"]).message).toBeUndefined();
    expect(shared(["superseded", "withdrawn"]).results[0]).not.toHaveProperty("version");
  });
  it("does not label a live page that belongs to no version", () => {
    const r = local(`${scoped}#CWE-79`);
    expect(r.results[0]).not.toHaveProperty("version");
    expect(r.message).toBeUndefined();
  });
  it("does not guess which version is the latest", () => {
    for (const s of [["current", "current"], ["superseded", "withdrawn"]]) {
      const r = ask("test.example/req@rev2#same", make(s));
      expect(r.results[0]).toMatchObject({ version: "rev2" });
      expect(r.results[0]).not.toHaveProperty("is_latest");
      expect(r.message).toBeUndefined();
    }
  });
  it("labels an item without a link when a version is asked for (#91)", () => {
    const reg = make(["current", "withdrawn"]);
    const node = reg.control["test.example"].match_nodes[0];
    for (const c of [...node.children!, ...node.children!.slice(2).flatMap((b) => b.children!)]) {
      if (c.data.lookup_table) { c.patterns = ["^(?:new|same|old)$"]; delete c.data.lookup_table; }
    }
    const r = ask("test.example/req@rev2#same", reg);
    expect(r.results[0]).toMatchObject({ ...rev2, data: { description: "Item" } });
    expect(r.message).toContain("is from version rev2 (withdrawn). The latest version is rev3");
    expect(ask("test.example/req@rev3#same", reg).message).toBeUndefined();
    expect(ask("test.example/req#same", reg).results[0]).not.toHaveProperty("version");

    node.children = [{ patterns: ["^same$"], description: "Item", weight: 100, data: {} }];
    const flat = ask("test.example/req@rev2#same", reg);
    expect(flat.results[0]).not.toHaveProperty("version");
    expect(flat.message).toBe(
      "The registry does not check whether version rev2 (withdrawn) has this id. The latest version is rev3 (secid:control/test.example/req@rev3).");
    // The only sign that the item was not checked, so a corrected spelling keeps it
    for (const q of ["req@r2", "req@REV2", "reqr2"]) {
      expect(ask(`test.example/${q}#same`, reg), q).toMatchObject({ status: "corrected", message: flat.message });
    }
    expect(ask("test.example/req@rev3#same", reg).message).toBeUndefined();
    expect(ask("test.example/req#same", reg).message).toBeUndefined();
  });
  it("says when the latest version does not list an item that has no version (#91)", () => {
    const reg = make(["current", "withdrawn"]);
    const node = reg.control["test.example"].match_nodes[0];
    node.children = node.children!.filter((c) => c.patterns[0] !== "^rev2$");
    const r = ask("test.example/req#old", reg);
    expect(r.status).toBe("found");
    expect(r.results[0]).not.toHaveProperty("version");
    expect(r.results[0]).not.toHaveProperty("is_latest");
    expect(r.message).toBe(
      "The registry does not list \"old\" in the latest version, rev3 (secid:control/test.example/req@rev3). It can be from an older edition: check that it is the one you need.");
    expect(ask("test.example/req#new", reg).message).toBeUndefined();
    // Only when the latest version has its items in tables
    node.children.find((c) => c.patterns[0] === "^rev3$")!.children!.push({ patterns: ["^x"], description: "Open", weight: 1, data: {} });
    expect(ask("test.example/req#old", reg).message).toBeUndefined();
    delete (node.children.find((c) => c.patterns[0] === "^rev3$")!.children!.at(-1) as Partial<MatchNode>).data;
    expect(ask("test.example/req#old", reg).message).toBeUndefined();
  });
  it("accepts a version in the spelling of the publisher (#92)", () => {
    const to = (q: string, version: string) => {
      const r = ask(`test.example/${q}#same`);
      expect([r.status, r.results[0]?.secid], q).toEqual(["corrected", `secid:control/test.example/req@${version}#same`]);
      expect(r.message, q).toBeUndefined();
    };
    for (const q of ["req@r2", "req@Rev. 2", "req@Revision 2", "req@2", "reqr2", "req-r2", "req:rev2", "req Rev. 2", "REQ rev2"]) to(q, "rev2");
    to("reqr3", "rev3");
    for (const q of ["req2", "req-2", "req-r9", "req@v2", "reqx-r2", "r2", "req-rev"]) {
      expect(ask(`test.example/${q}#same`).status, q).not.toBe("corrected");
    }
  });
  it("splits a name only where one source and version fit (#92)", () => {
    const reg = make(["current", "withdrawn"]);
    const node = reg.control["test.example"].match_nodes[0];
    const named = (name: string, versions: string[]): MatchNode => ({ ...node, patterns: [`(?i)^${name}$`],
      data: { ...node.data, versions_available: versions.map((version) => ({ version })) },
      children: versions.map((v) => branch(v.replace(".", "\\."), ["same"])) });
    reg.control["test.example"].match_nodes = [
      named("800-63", ["4", "3"]), named("800-63b", ["4", "3"]), named("800-171", ["2", "rev3"]), named("csf", ["2.0"]), named("csf-2", ["0"])];
    const secid = (q: string) => { const r = ask(`test.example/${q}#same`, reg); return r.status === "corrected" ? r.results[0].secid.split("/")[2] : null; };
    expect(secid("800-63-4")).toBe("800-63@4#same");
    expect(secid("800-63B-3")).toBe("800-63b@3#same");
    expect(secid("800-171 Rev. 3")).toBe("800-171@rev3#same");
    expect(secid("csf2.0")).toBe("csf@2.0#same");
    expect(secid("800-1712")).toBeNull(); // not 800-171, version 2
    expect(secid("800-63-5")).toBeNull();
    expect(secid("csf-2.0")).toBeNull(); // csf 2.0 or csf-2 0
  });
  it("names the versions that have an item when the one asked for lacks it (#96)", () => {
    for (const required of [false, true]) {
      const reg = make(["current", "withdrawn"], required);
      const old = ask("test.example/req@rev3#old", reg);
      // The version asked for, never the other version's item: it can be another control (SecID ADR-015)
      expect(old).toMatchObject({ status: "related", results: [{ secid: "secid:control/test.example/req@rev3", data: { official_name: "rev3" } }] });
      expect(old.results).toHaveLength(1);
      expect(urls(old)).toEqual([]);
      expect(old.message).toBe('Item "old" not found in version rev3. Listed in rev2 (withdrawn): secid:control/test.example/req@rev2#old. The same id can mean something else there.');
      expect(ask("test.example/req@rev2#new", reg).message).toContain("Listed in rev3 (current): secid:control/test.example/req@rev3#new.");
      // A corrected spelling of the version does not make it an exact answer
      expect(ask("test.example/req@r3#old", reg)).toMatchObject({ status: "related", message: old.message });
      const none = ask("test.example/req@rev3#none", reg);
      expect(none).toMatchObject({ status: "related", message: 'Item "none" not found in version rev3.', results: old.results });
    }
  });
  it("counts a pattern that spells out its ids as a list, and no other pattern (#96)", () => {
    expect(local(`${scoped}@4.19#CWE-1448`).message).toContain(`Listed in 5.0: ${scoped}@5.0#CWE-1448.`);
    const reg = make(["current", "withdrawn"]);
    const node = reg.control["test.example"].match_nodes[0];
    const item = node.children!.find((c) => c.patterns[0] === "^rev2$")!.children![0];
    const named = (pattern: string, id: string) => {
      Object.assign(item, { patterns: [pattern], data: {} });
      return ask(`test.example/req@rev3#${id}`, reg).message!.includes("Listed in rev2");
    };
    for (const p of ["^A-1$", "(?i)^a-(?:1|2)$", "^A-1(?:\\.1)?$", "^A-1(?:\\(2\\))?$"]) expect(named(p, "A-1"), p).toBe(true);
    for (const p of ["^A-\\d$", "^A-[0-9]$", "^A-.$", "^A-1+$", "^A-1*$", "^A-1{1}$", "^\\w-1$"]) expect(named(p, "A-1"), p).toBe(false);
  });
  it("describes a version that has no metadata (#96)", () => {
    const reg = make(["current", "withdrawn"], true);
    delete (reg.control["test.example"].match_nodes[0].children!.find((c) => c.patterns[0] === "^rev3$") as Partial<MatchNode>).data;
    expect(ask("test.example/req@rev3#old", reg)).toMatchObject({ status: "related",
      results: [{ secid: "secid:control/test.example/req@rev3", data: { official_name: "rev3", urls: [] } }] });
  });
  it("names the latest versions first, drafts last, and at most three (#96)", () => {
    const reg = make(["current", "withdrawn"]);
    const node = reg.control["test.example"].match_nodes[0];
    node.children!.push(branch("rev1", ["old", "first"]), branch("rev4", ["old", "soon"]), branch("rev0", ["old"]));
    node.data.versions_available = [{ version: "rev1", release_date: "2020-01-01" }, { version: "rev4", status: "draft", release_date: "2025-01-01" },
      { version: "rev0" }, ...node.data.versions_available!];
    const named = (id: string) => [...ask(`test.example/req@rev3#${id}`, reg).message!.matchAll(/@(rev\d)#/g)].map((m) => m[1]);
    expect(named("old")).toEqual(["rev2", "rev1", "rev0"]);
    expect(ask("test.example/req@rev3#old", reg).message).toContain("; and 1 more.");
    expect(named("soon")).toEqual(["rev4"]);
  });
  it("names an item without a version, and no version that only has a pattern (#96)", () => {
    const reg = make(["current", "withdrawn"]);
    const node = reg.control["test.example"].match_nodes[0];
    const rev2Branch = node.children!.find((c) => c.patterns[0] === "^rev2$")!;
    rev2Branch.children = [{ patterns: ["^[a-z]+$"], description: "Item", weight: 100, data: { url: "https://test.example/{id}" } }];
    expect(ask("test.example/req@rev3#old", reg).message).toBe(
      'Item "old" not found in version rev3. Listed without a version: secid:control/test.example/req#old. It can be from another edition.');
    expect(ask("test.example/req@rev3#other", reg).message).toBe('Item "other" not found in version rev3.');
    for (const known of [["other"], { other: "Its name" }]) {
      rev2Branch.children[0].data.known_values = known;
      expect(ask("test.example/req@rev3#other", reg).message).toContain("Listed in rev2 (withdrawn)");
      expect(ask("test.example/req@rev3#toString", reg).message).toBe('Item "toString" not found in version rev3.');
    }
  });
  it("returns an item without a version from each version that lists it, labeled (#105)", () => {
    const reg = make(["current", "withdrawn"], true);
    const same = ask("test.example/req#same", reg);
    expect(same.status).toBe("related");
    expect(same.results).toEqual([
      expect.objectContaining({ secid: "secid:control/test.example/req@rev3#same", url: "https://test.example/rev3/same", ...rev3 }),
      expect.objectContaining({ secid: "secid:control/test.example/req@rev2#same", url: "https://test.example/rev2/same", ...rev2 }),
    ]);
    expect(same.message).toBe('This source requires a version. "same" is listed in versions rev3, rev2, and can be a different item in each version. ' +
      "Add @version to pick one (secid:control/test.example/req@rev3#same).");
    // One version: found, labeled; an older version says which is the latest
    const old = ask("test.example/req#old", reg);
    expect(old).toMatchObject({ status: "found", results: [{ secid: "secid:control/test.example/req@rev2#old", url: "https://test.example/rev2/old", ...rev2 }] });
    expect(old.results).toHaveLength(1);
    expect(old.message).toBe(ask("test.example/req@rev2#old", reg).message);
    expect(old.message).toContain("The latest version is rev3");
    expect(ask("test.example/req#new", reg).message).toBeUndefined();
    // Every matching node of a version that lists the item answers, as with @version
    const rev3Branch = reg.control["test.example"].match_nodes[0].children!.find((c) => c.patterns[0] === "^rev3$")!;
    rev3Branch.children!.push({ patterns: ["^[a-z]+$"], description: "Mirror", weight: 50, data: { url: "https://mirror.example/rev3/{id}" } });
    expect(urls(ask("test.example/req#new", reg))).toEqual(urls(ask("test.example/req@rev3#new", reg)));
    expect(urls(ask("test.example/req#new", reg))).toHaveLength(2);
    rev3Branch.children!.pop();
    // None: the source, asking for a version, as before
    expect(ask("test.example/req#none", reg)).toMatchObject({ status: "related", message: "This source requires a version. Specify @version in your query." });
    // A version whose pattern only has the shape of the id does not count
    const node = reg.control["test.example"].match_nodes[0];
    node.children!.find((c) => c.patterns[0] === "^rev2$")!.children = [
      { patterns: ["^[a-z]+$"], description: "Item", weight: 100, data: { url: "https://test.example/rev2/{id}" } }];
    // ...but it may have the item, so the one version that lists it is not a unique answer (#105, Codex)
    expect(ask("test.example/req#same", reg)).toMatchObject({ status: "related", results: [{ secid: "secid:control/test.example/req@rev3#same" }],
      message: 'This source requires a version. "same" is listed in version rev3, and can be a different item in each version. ' +
        "Version rev2 may also have it: the registry does not list its ids. Add @version to pick one (secid:control/test.example/req@rev3#same)." });
    expect(ask("test.example/req#same", reg).results).toHaveLength(1);
    expect(ask("test.example/req#old", reg).message).toBe("This source requires a version. Specify @version in your query.");
    expect(ask("test.example/req#NEW", reg).message).toBe("This source requires a version. Specify @version in your query.");
  });
  it("puts a current version without a date first, and accepts an item node without data (#105)", () => {
    const reg = make(["withdrawn", "current"], true);
    const node = reg.control["test.example"].match_nodes[0];
    delete node.data.versions_available![1].release_date; // rev2 is current and has no date
    const same = ask("test.example/req#same", reg);
    expect(same.results.map((x) => (x as { secid: string }).secid)).toEqual(
      ["secid:control/test.example/req@rev2#same", "secid:control/test.example/req@rev3#same"]);
    expect(same.message).toContain("(secid:control/test.example/req@rev2#same)");
    const rev2Branch = node.children!.find((c) => c.patterns[0] === "^rev2$")!;
    rev2Branch.children!.push({ patterns: ["^bare$"], description: "No data", weight: 100 } as MatchNode);
    expect(ask("test.example/req#bare", reg)).toMatchObject({ status: "found",
      results: [{ secid: "secid:control/test.example/req@rev2#bare", data: { description: "No data" } }] });
    // A branch without data, and an item whose link uses a variable
    delete (rev2Branch as Partial<MatchNode>).data;
    rev2Branch.children!.push({ patterns: ["^v-1$"], description: "Variable", weight: 100,
      data: { url: "https://test.example/rev2/{n}", variables: { n: { extract: "^v-(\\d+)$" } } } });
    expect(ask("test.example/req#v-1", reg)).toMatchObject({ status: "found", results: [{ url: "https://test.example/rev2/1" }] });
  });
  it("says when a versionless item is not in the language asked for (#105)", () => {
    const reg = make(["current", "withdrawn"], true);
    for (const b of reg.control["test.example"].match_nodes[0].children!) {
      for (const c of b.children ?? []) c.data.lang = { default: "en", available: ["en", "fr"] };
    }
    expect(ask("test.example/req#same?lang=fr", reg)).toMatchObject({ status: "related" });
    expect(ask("test.example/req#same?lang=de", reg)).toMatchObject({ status: "not_found",
      message: 'Language "de" not available. Available: en, fr. Remove ?lang to use default (en).' });
  });
  it("treats a version without items in the registry as one that may have the item (#105)", () => {
    const reg = make(["current", "withdrawn"], true);
    const node = reg.control["test.example"].match_nodes[0];
    node.children!.find((c) => c.patterns[0] === "^rev3$")!.children = [];
    const old = ask("test.example/req#old", reg);
    expect(old.status).toBe("related");
    expect(old.message).toContain("Version rev3 may also have it");
    node.children = node.children!.filter((c) => c.patterns[0] !== "^rev3$"); // and a version with no branch at all
    expect(ask("test.example/req#old", reg)).toMatchObject({ status: "related", results: [{ secid: "secid:control/test.example/req@rev2#old" }] });
  });
  it("does not take a table's list of its items for the item (#105)", () => {
    const reg = make(["current", "withdrawn"], true);
    const rev2Item = reg.control["test.example"].match_nodes[0].children!.find((c) => c.patterns[0] === "^rev2$")!.children![0];
    rev2Item.patterns = ["^(?:old|same|gone)$"]; // spells out "gone", but its table has no link for it
    const r = ask("test.example/req#gone", reg);
    expect(r).toMatchObject({ status: "related", message: "This source requires a version. Specify @version in your query." });
    expect(r.results.map((x) => (x as { secid: string }).secid)).toEqual(["secid:control/test.example/req"]);
  });
  it("stays related when a language leaves one version's result, and suggests that version (#105)", () => {
    const reg = make(["current", "withdrawn"], true);
    for (const b of reg.control["test.example"].match_nodes[0].children!) {
      for (const c of b.children ?? []) c.data.lang = { default: "en", available: b.patterns[0] === "^rev2$" ? ["en", "fr"] : ["en"] };
    }
    const r = ask("test.example/req#same?lang=fr", reg);
    expect(r.status).toBe("related");
    expect(r.results.map((x) => (x as { secid: string }).secid)).toEqual(["secid:control/test.example/req@rev2#same"]);
    expect(r.message).toContain("is listed in versions rev3, rev2");
    expect(r.message).toContain("(secid:control/test.example/req@rev2#same)");
  });
  it("corrects a version written in another case, without a message", () => {
    const r = ask("test.example/req@REV2#same");
    expect(r.status).toBe("corrected");
    expect(r.results[0]).toMatchObject({ secid: "secid:control/test.example/req@rev2#same", ...rev2 });
    expect(r.message).toBeUndefined();
    expect(ask("test.example/req@rev9#same").status).toBe("not_found");
  });
});
