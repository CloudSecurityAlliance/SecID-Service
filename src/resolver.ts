import type {
  ParsedSecID,
  Registry,
  RegistryNamespace,
  RegistryResult,
  ResolutionResult,
  ResolveResponse,
  MatchNode,
  MatchNodeData,
  VariableDefinition,
  LookupTableEntry,
  ItemVersion,
  ItemVersionInfo,
  VersionInfo,
  ResultEntry,
} from "./types";
import { SECID_TYPES } from "./types";
import { matchesNamespaceIdentity } from "./identity";
import { parseSecID } from "./parser";

// ReDoS runtime bound. Registry-authored patterns (patterns[], variables.*.extract)
// run against attacker-controlled input via JS RegExp — no RE2, no timeout.
// Catastrophic backtracking is super-linear in input size, so capping input
// length is the minimal stopgap. Real SecID components are well under this;
// over-long input is treated as no-match (not truncated), so valid resolution
// is unaffected. The query as a whole is already capped in mcp.ts.
export const MAX_REGEX_INPUT_CHARS = 256;

// ── Main Entry Point ──

export function resolve(
  parsed: ParsedSecID,
  registry: Registry
): ResolveResponse {
  return withVersionMessage(resolveParsed(parsed, registry));
}

function resolveParsed(
  parsed: ParsedSecID,
  registry: Registry
): ResolveResponse {
  const query = parsed.raw;

  // Invalid or empty input
  if (!parsed.type) {
    if (!parsed.raw || !parsed.raw.trim()) {
      return response(query, "error", [], "Empty query. Provide a SecID string.");
    }
    return response(
      query,
      "not_found",
      [],
      `Invalid type. Valid types: ${SECID_TYPES.join(", ")}`
    );
  }

  const typeRegistry = registry[parsed.type];
  if (!typeRegistry || Object.keys(typeRegistry).length === 0) {
    return response(query, "not_found", [], `No namespaces registered for type "${parsed.type}". Request one at https://github.com/CloudSecurityAlliance/SecID/issues`);
  }

  // Type-only query: list namespaces
  if (!parsed.namespace && !parsed.name) {
    return listNamespaces(query, parsed.type, typeRegistry);
  }

  // Wildcard: `secid:control/*` means "list every namespace of this type".
  // PRINCIPLES.md documents /* at any level for exploration, but nothing
  // implemented it — it fell through to cross-source search and looked for a
  // literal "*" identifier, so the documented convention returned not_found.
  if (!parsed.namespace && parsed.name === "*") {
    return listNamespaces(query, parsed.type, typeRegistry);
  }

  // Has name but no namespace → cross-source search across type
  if (!parsed.namespace && parsed.name) {
    return searchWithVersion(
      parsed,
      (p) => typeScopedSearch(query, p, typeRegistry),
      typeRegistry,
      searchSourceVersion(query, parsed, typeRegistry)
    );
  }

  const ns = Object.hasOwn(typeRegistry, parsed.namespace!)
    ? typeRegistry[parsed.namespace!]
    : undefined;

  // Namespace not in registry — a namespace-level miss. The KV-backed flow
  // records this in secid_FEEDBACK and MCP clients can request it via the
  // submit_feedback tool (see kv-resolve / mcp).
  if (!ns) {
    return response(
      query,
      "not_found",
      [],
      `Namespace "${parsed.namespace}" not found in type "${parsed.type}".`
    );
  }

  // Namespace-only query (or namespace/* wildcard): list sources
  if (!parsed.name || parsed.name === "*") {
    return listSources(query, parsed, ns);
  }

  // Have namespace + name: try to match against match_nodes
  return resolveWithName(query, parsed, ns, typeRegistry);
}

// ── Level 1: List Namespaces ──

function listNamespaces(
  query: string,
  type: string,
  typeRegistry: Record<string, RegistryNamespace>
): ResolveResponse {
  // Note: in the live worker, type-only queries (e.g., "secid:methodology")
  // short-circuit in kv-resolve.ts and return data straight from the
  // TypeIndex KV key without ever reaching this function. The path here
  // remains for in-memory resolution against a fully-loaded Registry —
  // tests, future client SDKs, and partial-registry resolution after
  // bare-name search.
  const results: RegistryResult[] = Object.entries(typeRegistry)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([ns, data]) => {
      const subtypes = new Set<string>();
      for (const node of data.match_nodes ?? []) {
        const raw = (node.data as Record<string, unknown> | undefined)?.subtype;
        if (Array.isArray(raw)) {
          for (const v of raw) if (typeof v === "string") subtypes.add(v);
        } else if (typeof raw === "string") {
          subtypes.add(raw);
        }
      }
      const country = (data as unknown as { tags?: { country?: unknown } }).tags?.country;
      return {
        secid: `secid:${type}/${ns}`,
        data: {
          official_name: data.official_name,
          common_name: data.common_name,
          source_count: data.match_nodes.length,
          subtypes: [...subtypes].sort(),
          ...(Array.isArray(country) && country.length ? { country } : {}),
        },
      };
    });

  return response(query, "found", results);
}

// ── Level 2: List Sources Under a Namespace ──

function listSources(
  query: string,
  parsed: ParsedSecID,
  ns: RegistryNamespace
): ResolveResponse {
  const country = (ns as unknown as { tags?: { country?: unknown } }).tags?.country;
  if (ns.match_nodes.length === 0) {
    return response(query, "found", [
      {
        secid: `secid:${parsed.type}/${parsed.namespace}`,
        data: {
          official_name: ns.official_name,
          common_name: ns.common_name ?? null,
          alternate_names: ns.alternate_names ?? null,
          notes: ns.notes ?? null,
          urls: ns.urls ?? [],
          wikidata: ns.wikidata ?? null,
          wikipedia: ns.wikipedia ?? null,
          source_count: 0,
          ...(Array.isArray(country) && country.length ? { country } : {}),
        },
      },
    ]);
  }

  const results: RegistryResult[] = ns.match_nodes.map((node) => {
    const nameSlug = extractNameSlug(node);
    const subtypes = new Set<string>();
    const raw = (node.data as Record<string, unknown> | undefined)?.subtype;
    if (Array.isArray(raw)) {
      for (const v of raw) if (typeof v === "string") subtypes.add(v);
    } else if (typeof raw === "string") {
      subtypes.add(raw);
    }
    return {
      secid: `secid:${parsed.type}/${parsed.namespace}/${nameSlug}`,
      data: {
        official_name: node.data.official_name ?? node.description,
        common_name: node.data.common_name ?? null,
        description: node.data.description ?? node.description,
        child_count: describedChildren(node).length,
        subtypes: [...subtypes].sort(),
        ...(Array.isArray(country) && country.length ? { country } : {}),
      },
    };
  });

  return response(query, "found", results);
}

// ── Level 3+4: Resolve with Name ──

function resolveWithName(
  query: string,
  parsed: ParsedSecID,
  ns: RegistryNamespace,
  typeRegistry: Record<string, RegistryNamespace>
): ResolveResponse {
  // Find matching top-level match_node by name
  const matchedNode = findMatchingNode(ns.match_nodes, parsed.name!);

  if (!matchedNode && parsed.version) {
    return searchWithVersion(parsed, (p) => resolveWithName(query, p, ns, typeRegistry), typeRegistry);
  }

  if (!matchedNode) {
    const identifier = parsed.name! + (parsed.subpath ? `${parsed.subpath}` : "");
    // Name didn't match any match_node — try cross-source within this namespace
    const crossResults = namespaceScopedSearch(parsed, ns);
    if (crossResults.length > 0) {
      const filtered = applyQualifierFilters(crossResults, parsed.qualifiers);
      if (filtered !== null) {
        return response(query, "corrected", filtered);
      }
      if (parsed.qualifiers?.lang) {
        for (const node of ns.match_nodes) {
          if (!node.children) continue;
          const langMsg = buildLangNotFoundMessage(node.children, identifier, parsed.qualifiers.lang);
          if (langMsg) return response(query, "not_found", [], langMsg);
        }
      }
      return qualifierNotFoundResponse(query, crossResults, parsed.qualifiers!);
    }

    if (parsed.qualifiers?.lang) {
      for (const node of ns.match_nodes) {
        if (!node.children) continue;
        const langMsg = buildLangNotFoundMessage(node.children, identifier, parsed.qualifiers.lang);
        if (langMsg) return response(query, "not_found", [], langMsg);
      }
    }

    // The edition as part of the name, the way publishers write it: 800-53r5, 800-63-4
    const split = parsed.version ? null : splitNameAndVersion(ns, parsed.name!);
    if (split) return asCorrected(resolveWithName(query, { ...parsed, ...split }, ns, typeRegistry));

    // Try type-wide cross-source
    const typeResults = typeScopedSearch(query, parsed, typeRegistry);
    if (
      typeResults.results.length > 0 ||
      (typeResults.status === "not_found" &&
        parsed.qualifiers &&
        !typeResults.message?.startsWith("No results found for "))
    ) {
      return typeResults;
    }

    return response(
      query,
      "related",
      listSources(query, parsed, ns).results,
      `Name "${parsed.name}" not found in ${parsed.namespace}. Available sources listed.`
    );
  }

  if (parsed.version) {
    // A version alias (SecID spec ADR-015) is answered as its canonical version, so the
    // result SecIDs name the release the data actually comes from.
    const alias = matchVersionAlias(matchedNode, parsed.version);
    if (alias) {
      const canonical = { ...parsed, version: alias.canonical };
      if (alias.onMatch === "redirect") {
        return versionRedirect(query, parsed.version, canonical, matchedNode);
      }
      parsed = canonical;
    }

    // A version the source does not have must not come back as "found".
    const versionOutcome = resolveVersionMismatch(query, parsed, matchedNode, ns, typeRegistry);
    if (versionOutcome) return versionOutcome;
  }

  // Explicit releases use their own item tree even when a source also has
  // unversioned/live item children (e.g. CWE). Never fall back to live URLs.
  if (parsed.version && !matchedNode.data.version_required && versionChildren(matchedNode).length > 0) {
    return resolveVersioned(query, parsed, matchedNode);
  }

  // No subpath → return source-level detail (Level 3)
  if (!parsed.subpath) {
    return describeSource(query, parsed, matchedNode);
  }

  // Has subpath → resolve against children (Level 4)
  return resolveSubpath(query, parsed, matchedNode, ns);
}

/**
 * `secid:weakness/top10@2021`: the term names a source, and the version is the
 * source's own. Each source of that name answers exactly as if its namespace had
 * been given, so a version it has is found, another spelling is corrected, and an
 * unknown one lists the known versions. Sources that list no versions are skipped.
 */
function searchSourceVersion(
  query: string,
  parsed: ParsedSecID,
  typeRegistry: Record<string, RegistryNamespace>
): ResolveResponse[] {
  if (!parsed.version) return [];
  const responses: ResolveResponse[] = [];
  for (const [namespace, ns] of Object.entries(typeRegistry)) {
    const node = ns.match_nodes.find((n) => nodeMatches(n, parsed.name!, false));
    if (!node) continue;
    if (!node.data.versions_available?.length && !versionChildren(node).length) continue;
    const r = resolveWithName(query, { ...parsed, namespace }, ns, typeRegistry);
    // A source description does not go through the qualifier filters itself.
    const isHit = r.results.length > 0 && (r.status === "found" || r.status === "corrected");
    const kept = isHit ? applyQualifierFilters(r.results, parsed.qualifiers) : r.results;
    responses.push(
      kept === null ? qualifierNotFoundResponse(query, r.results, parsed.qualifiers!) : { ...r, results: kept }
    );
  }
  return responses;
}

/**
 * Search for a term that was parsed as `name@version` without naming a source.
 *
 * Exact answers come first: an item that carries its version in its identifier
 * (`800-53@rev5`), and sources that have the version (`sources`). Then a source
 * that knows its versions but not this one. Last, the item without the version,
 * which is only `related`: still useful, but the caller has to check that it is
 * the version they need.
 */
function searchWithVersion(
  parsed: ParsedSecID,
  search: (parsed: ParsedSecID) => ResolveResponse,
  typeRegistry: Record<string, RegistryNamespace>,
  sources: ResolveResponse[] = []
): ResolveResponse {
  if (!parsed.version) return search(parsed);

  const isHit = (r: ResolveResponse) => r.status === "found" || r.status === "corrected";
  const term = { ...parsed, name: `${parsed.name}@${parsed.version}`, version: null };
  const whole = search(term);
  // The search matches items only, not what follows "#", so with a subpath an
  // item is never the exact answer. A source resolves its own subpath.
  const hits = [...(parsed.subpath ? [] : [whole]), ...sources].filter(isHit);
  if (hits.length > 0) return mergeResponses(hits);
  // The version exists and only the qualifiers exclude it: keep that answer
  // instead of saying the version was not found.
  if (parsed.qualifiers && !isHit(whole) && isHit(search({ ...term, qualifiers: null }))) return whole;
  if (sources.length > 0) return mergeResponses(sources);

  const related = (r: ResolveResponse, note: string): ResolveResponse => ({
    ...r,
    status: "related",
    message: r.message ? `${note} ${r.message}` : note,
  });
  if (isHit(whole)) {
    return related(whole, `"${parsed.subpath}" was not looked up inside "${term.name}": these results are for "${term.name}" as a whole.`);
  }
  const r = search({ ...parsed, version: null });
  // The qualifiers are about the version asked for, which can differ from its item in language or format.
  const items = parsed.qualifiers ? search({ ...parsed, version: null, qualifiers: null }) : r;
  const inVersion = itemsInVersion(items.results, parsed.version, { [parsed.type!]: typeRegistry }, parsed);
  if (inVersion) {
    return parsed.subpath && isHit(inVersion)
      ? related(inVersion, `"${parsed.subpath}" was not looked up inside "${term.name}": these results are for "${term.name}" as a whole.`)
      : inVersion;
  }
  if (!isHit(r)) return r;
  return related(r, unknownVersionNote(parsed.version, parsed.name!));
}

/**
 * The items a search found, in the version asked for, where an item has version
 * children. Null when none knows the version. A version that exists but that the
 * qualifiers exclude gives the answer that says so.
 */
export function itemsInVersion(
  results: ResultEntry[],
  version: string,
  registry: Registry,
  asked: Pick<ParsedSecID, "raw" | "qualifiers">
): ResolveResponse | null {
  const known = results
    .filter((r) => r.secid.includes("#"))
    .map((r) => ({ ...parseSecID(`${r.secid}@${version}`, registry), raw: asked.raw, qualifiers: null }))
    .filter((p) => resolve(p, registry).status === "found")
    .map((p) => resolve({ ...p, qualifiers: asked.qualifiers }, registry));
  const found = known.filter((r) => r.status === "found");
  return found.length > 0 ? mergeResponses(found) : (known[0] ?? null);
}

/** One answer from several, with the best status. A single one is kept exactly as it is. */
function mergeResponses(responses: ResolveResponse[]): ResolveResponse {
  if (responses.length === 1) return responses[0];
  const status = (["found", "corrected", "related"] as const).find((s) => responses.some((r) => r.status === s));
  const message = [...new Set(responses.map((r) => r.message).filter(Boolean))].join(" ");
  return response(
    responses[0].secid_query,
    status ?? responses[0].status,
    responses.flatMap((r) => r.results),
    message || undefined
  );
}

// ── Version Checking ──

/** Optional version branches are explicitly typed and have an item tree.
 * A leaf whose ID happens to be a version (e.g. schema #8.0) stays an item.
 * Required-version sources retain their existing all-children layout.
 */
export function isVersionBranch(node: { data?: { type?: unknown }; children?: unknown }): boolean {
  return node.data?.type === "version" && Array.isArray(node.children);
}

function versionChildren(node: MatchNode): MatchNode[] {
  return (node.children ?? []).filter((child) =>
    node.data.version_required || isVersionBranch(child)
  );
}

// Required-version sources still describe their version children as before.
// Optional sources describe live items; versions_available carries their releases.
function describedChildren(node: MatchNode): MatchNode[] {
  return node.data.version_required ? (node.children ?? []) : itemChildren(node);
}

function itemChildren(node: MatchNode): MatchNode[] {
  const versions = new Set(versionChildren(node));
  return (node.children ?? []).filter((child) => !versions.has(child));
}

interface VersionAliasMatch {
  canonical: string;
  onMatch: "resolve" | "redirect";
}

/**
 * If `version` is an alias of another version of this source, return the
 * canonical version and how the alias is answered. Null for a canonical or
 * unknown version.
 *
 * `versions_available[].aliases` is authoritative (it carries `on_match`).
 * The tree is consulted as well: a version node matched through a pattern
 * other than its `patterns[0]` literal is an alias of that literal, answered
 * as `resolve` — the registry validator keeps the two in step, so this only
 * matters for data that has drifted.
 */
function matchVersionAlias(node: MatchNode, version: string): VersionAliasMatch | null {
  for (const entry of node.data.versions_available ?? []) {
    const alias = entry.aliases?.find((a) => a.label === version);
    if (alias && entry.version !== version) {
      return { canonical: entry.version, onMatch: alias.on_match === "redirect" ? "redirect" : "resolve" };
    }
  }
  if (versionChildren(node).length) {
    const child = versionChildren(node).find((c) => matchesAnyPattern(c.patterns, version));
    const canonical = child ? patternLiteral(child.patterns[0] ?? "") : null;
    if (canonical && canonical !== version) return { canonical, onMatch: "resolve" };
  }
  return null;
}

/**
 * The literal string an anchored pattern matches, or null when it is not a
 * plain literal (SecID spec ADR-015: a version node's patterns[0] is the canonical form).
 * `(?i)^1\.1\.1$` → "1.1.1".
 */
export function patternLiteral(pat: string): string | null {
  const body = pat.replace(/^\(\?i\)/i, "").replace(/^\^/, "").replace(/\$$/, "");
  let out = "";
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch === "\\") {
      const next = body[i + 1];
      if (next === undefined || /[A-Za-z0-9]/.test(next)) return null; // \d, \w, ...
      out += next;
      i++;
    } else if (".*+?()[]{}|^$".includes(ch)) {
      return null;
    } else {
      out += ch;
    }
  }
  return out || null;
}

interface VersionParts {
  word: string; // "rev", "ver" or "" for a bare number
  number: string;
}

/** "Rev. 5", "r5" and "rev5" are the same version; null when it is not a word and a number. */
function versionParts(text: string): VersionParts | null {
  const m = /^(revision|rev|r|version|ver|v)?[. ]{0,2}(\d[\w.-]{0,30}|[a-z])$/.exec(text.toLowerCase());
  if (!m) return null;
  return { word: !m[1] ? "" : m[1][0] === "r" ? "rev" : "ver", number: m[2] };
}

/**
 * The one listed version that `asked` is another spelling of. This is never another
 * version (SecID spec ADR-015): the number has to be the same, and two versions that
 * both fit are not chosen between. `strict` also refuses a bare number for "rev5".
 */
function respelledVersion(node: MatchNode, asked: string, strict = false): string | null {
  const want = versionParts(asked);
  if (!want) return null;
  const same = (node.data.versions_available ?? []).filter((v) => {
    const have = versionParts(v.version);
    return have !== null && have.number === want.number &&
      (have.word === want.word || have.word === "" || (want.word === "" && !strict));
  });
  return same.length === 1 ? same[0].version : null;
}

/**
 * A name that is the name of a source followed by one of its versions: `800-53r5`,
 * `800-171 Rev. 3`, `800-63-4`, `csf2.0`, `27001:2022`. Only when exactly one source and version fit.
 * A bare number needs a separator or a letter before it, so 800-1712 is not 800-171.
 */
function splitNameAndVersion(ns: RegistryNamespace, name: string): { name: string; version: string } | null {
  const sources = ns.match_nodes.filter((n) => n.data.versions_available?.length && !isNodeOpen(n));
  if (sources.length === 0 || name.length > 100) return null;
  const found = new Map<string, { name: string; version: string }>();
  for (let i = Math.max(1, name.length - 20); i < name.length; i++) {
    const tail = name.slice(i);
    if (!versionParts(tail) || (/^\d/.test(tail) && /\d$/.test(name.slice(0, i)))) continue;
    const head = name.slice(0, i).replace(/[ _.:-]$/, "");
    for (const node of sources) {
      if (!head || !matchesAnyPattern(node.patterns, head)) continue;
      const version = respelledVersion(node, tail, true);
      if (version) found.set(`${ns.match_nodes.indexOf(node)} ${version}`, { name: head, version });
    }
  }
  return found.size === 1 ? [...found.values()][0] : null;
}

/** An alias whose on_match is "redirect": no data, the canonical SecID in the message. */
function versionRedirect(
  query: string,
  asked: string,
  canonical: ParsedSecID,
  node: MatchNode
): ResolveResponse {
  const base = `secid:${canonical.type}/${canonical.namespace}/${extractNameSlug(node, canonical.name ?? undefined)}@${canonical.version}`;
  const target = canonical.subpath ? `${base}#${canonical.subpath}` : base;
  return response(
    query,
    "corrected",
    [],
    `Version "${asked}" is an alias of ${canonical.version}. Query ${target} instead.`
  );
}

const ISSUES_URL = "https://github.com/CloudSecurityAlliance/SecID/issues";

/** "1.1.1 (current; aliases 1.1, v1.1), 1.1.0 (superseded, 2026-06-22)" */
function describeVersions(node: MatchNode): string {
  const entries = node.data.versions_available ?? [];
  if (entries.length === 0) return "none listed";
  return entries
    .map((e) => {
      const facts: string[] = [];
      const status = [e.status, e.release_date].filter(Boolean).join(", ");
      if (status) facts.push(status);
      const labels = (e.aliases ?? []).map((a) => a.label);
      if (labels.length) facts.push(`aliases ${labels.join(", ")}`);
      return facts.length ? `${e.version} (${facts.join("; ")})` : e.version;
    })
    .join(", ");
}

/**
 * An item asked for under a version the source does not have (SecID spec ADR-015).
 *
 * not_found, never another version's item: IDs can designate a different
 * item in another release (54 AICM control IDs changed meaning in 1.1.0), so
 * a substitute answer would be confidently wrong. The message lists the known
 * versions and where to report a missing release.
 */
function versionNotFound(query: string, parsed: ParsedSecID, node: MatchNode): ResolveResponse {
  const slug = extractNameSlug(node, parsed.name ?? undefined);
  return response(
    query,
    "not_found",
    [],
    `Version "${parsed.version}" is not a known version of ${slug}. Known versions: ${describeVersions(node)}. ` +
      `To list versions, describe the source without a version (secid:${parsed.type}/${parsed.namespace}/${slug}). ` +
      `Report a genuinely missing release via the submit_feedback tool (include a source URL) or ${ISSUES_URL}`
  );
}

/**
 * Handle an @version the matched source cannot honour. Returns null when the
 * version is fine and normal resolution should proceed.
 *
 * Follows the four outcomes in SecID docs/reference/VERSIONING.md:
 *
 *  - source has versions (version nodes or versions_available), version not
 *    among them, with a subpath → not_found with the known versions and where
 *    to report a missing release (SecID spec ADR-015). Another version's item is never
 *    substituted: IDs can change meaning between releases.
 *  - the same without a subpath → related: a discovery question, answered
 *    with the source and its versions.
 *  - version is another spelling of a listed one (Rev5, r5 or Rev. 5 for rev5)
 *    → corrected, using the listed spelling.
 *  - source lists no versions → corrected: the version cannot be checked, so
 *    it is dropped rather than echoed back as if it had been validated.
 *
 * `corrected` responses carry no message (API-RESPONSE-FORMAT.md).
 *
 * Result SecIDs never carry a version that was not honoured, so a client that
 * copies them does not propagate the bad version.
 */
function resolveVersionMismatch(
  query: string,
  parsed: ParsedSecID,
  node: MatchNode,
  ns: RegistryNamespace,
  typeRegistry: Record<string, RegistryNamespace>
): ResolveResponse | null {
  const version = parsed.version!;
  const listed = (node.data.versions_available ?? []).map((v) => v.version);

  if (node.data.version_required || versionChildren(node).length > 0) {
    if (!versionChildren(node).length) return null; // nothing to check against
    const known = versionChildren(node).some((c) => matchesAnyPattern(c.patterns, version));
    if (known) return null;
    const other = listed.find((v) => v.toLowerCase() === version.toLowerCase()) ?? respelledVersion(node, version);
    if (other && versionChildren(node).some((c) => matchesAnyPattern(c.patterns, other))) {
      return asCorrected(resolveWithName(query, { ...parsed, version: other }, ns, typeRegistry));
    }
    return parsed.subpath ? versionNotFound(query, parsed, node) : versionRequiredMiss(query, parsed, node);
  }

  if (listed.includes(version)) return null;

  const withVersion = (v: string | null) =>
    resolveWithName(query, { ...parsed, version: v }, ns, typeRegistry);

  // A `corrected` response carries no message (API-RESPONSE-FORMAT.md: the
  // results speak for themselves). The correction is visible in the result
  // SecIDs, which carry the source's spelling, or no version at all.
  const caseMatch = listed.find((v) => v.toLowerCase() === version.toLowerCase()) ?? respelledVersion(node, version);
  if (caseMatch) {
    return asCorrected(withVersion(caseMatch));
  }

  if (listed.length > 0 && parsed.subpath) return versionNotFound(query, parsed, node);

  const r = withVersion(null);
  if (listed.length > 0) {
    if (r.status === "found" || r.status === "corrected") r.status = "related";
    const note = `Version "${version}" not found for ${extractNameSlug(node, parsed.name ?? undefined)}. Known versions: ${describeVersions(node)}. Showing the source without a version.`;
    r.message = r.message ? `${note} ${r.message}` : note;
    return r;
  }
  // No versions listed: the version cannot be checked, so it is dropped.
  return asCorrected(r);
}

/**
 * Mark a successful resolution as corrected. The message is dropped when the results
 * say the same (`is_latest`), and kept when it is all there is: an item that was not
 * checked against the version asked for.
 */
function asCorrected(r: ResolveResponse): ResolveResponse {
  if (r.status !== "found" && r.status !== "corrected") return r;
  const { message, ...rest } = r;
  const unchecked = message?.startsWith(NOT_CHECKED);
  return { ...rest, status: "corrected", ...(unchecked ? { message } : {}) };
}

/** Version-required source queried with a version it does not have. */
function versionRequiredMiss(
  query: string,
  parsed: ParsedSecID,
  node: MatchNode
): ResolveResponse {
  const nameSlug = extractNameSlug(node, parsed.name ?? undefined);
  return response(
    query,
    "related",
    [{
      secid: `secid:${parsed.type}/${parsed.namespace}/${nameSlug}`,
      data: {
        official_name: node.data.official_name ?? node.description,
        version_required: node.data.version_required ?? false,
        versions_available: node.data.versions_available ?? [],
        version_disambiguation: node.data.version_disambiguation ?? null,
      },
    }],
    `Version "${parsed.version}" is not a known version of ${nameSlug}. Known versions: ${describeVersions(node)}.`
  );
}

// ── Level 3: Describe Source ──

function describeSource(
  query: string,
  parsed: ParsedSecID,
  node: MatchNode
): ResolveResponse {
  // Pass through all non-null data fields from the match node, except
  // `patterns`: in a response that key holds only the child regexes the
  // resolver executes (set below), so MCP output can trust it (#67).
  const data: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(node.data)) {
    if (val != null && key !== "patterns") data[key] = val;
  }
  // Ensure core fields have defaults
  if (!data.official_name) data.official_name = node.description;
  if (!data.description) data.description = node.description;
  if (!data.urls) data.urls = [];

  if (node.children && node.children.length > 0) {
    data.patterns = describedChildren(node).map((c) => ({
      pattern: c.patterns[0],
      description: c.description,
    }));
  }

  const nameSlug = extractNameSlug(node, parsed.name ?? undefined);
  const secid = parsed.version
    ? `secid:${parsed.type}/${parsed.namespace}/${nameSlug}@${parsed.version}`
    : `secid:${parsed.type}/${parsed.namespace}/${nameSlug}`;

  return response(query, "found", [{ secid, data }]);
}

// ── Level 4: Resolve Subpath ──

function resolveSubpath(
  query: string,
  parsed: ParsedSecID,
  node: MatchNode,
  _ns: RegistryNamespace
): ResolveResponse {
  // Handle version_required sources (3-level nesting)
  if (node.data.version_required) {
    return resolveVersioned(query, parsed, node);
  }

  // Standard 2-level: name → children → match subpath
  if (!node.children || node.children.length === 0) {
    return describeSource(query, parsed, node);
  }

  const results = matchChildrenAndResolve(
    itemChildren(node),
    parsed.subpath!,
    parsed,
    node
  );

  if (results.length > 0) {
    const filtered = applyQualifierFilters(results, parsed.qualifiers);
    if (filtered === null) {
      if (parsed.qualifiers?.lang) {
        const langMsg = buildLangNotFoundMessage(node.children, parsed.subpath!, parsed.qualifiers.lang);
        if (langMsg) return response(query, "not_found", [], langMsg);
      }
      return qualifierNotFoundResponse(query, results, parsed.qualifiers!);
    }
    return response(query, "found", filtered, olderVersionNote(filtered, parsed, node));
  }

  // Check if subpath matched but lang was unavailable (results empty due to lang skip)
  if (parsed.qualifiers?.lang) {
    const langMsg = buildLangNotFoundMessage(node.children, parsed.subpath!, parsed.qualifiers.lang);
    if (langMsg) return response(query, "not_found", [], langMsg);
  }

  const versioned = resolveItemVersion(query, parsed, node, itemChildren(node));
  if (versioned) return versioned;

  // Subpath didn't match any child pattern
  return response(
    query,
    "related",
    [describeSource(query, parsed, node).results[0]],
    `Subpath "${parsed.subpath}" did not match any known pattern for this source.`
  );
}

// ── Version-Required Resolution (3-level) ──

function resolveVersioned(
  query: string,
  parsed: ParsedSecID,
  node: MatchNode
): ResolveResponse {
  if (!parsed.version) {
    // An item without a version: the item from each version that lists it, labeled (#105)
    const each = parsed.subpath ? itemInEachVersion(query, parsed, node) : null;
    if (each) return each;
    // No version supplied — return all versions with disambiguation guidance
    const data: Record<string, unknown> = {
      official_name: node.data.official_name ?? node.description,
      version_required: true,
      versions_available: node.data.versions_available ?? [],
      version_disambiguation: node.data.version_disambiguation ?? null,
      unversioned_behavior: node.data.unversioned_behavior ?? null,
    };

    const nameSlug = extractNameSlug(node, parsed.name ?? undefined);
    return response(
      query,
      "related",
      [{ secid: `secid:${parsed.type}/${parsed.namespace}/${nameSlug}`, data }],
      "This source requires a version. Specify @version in your query."
    );
  }

  // Find matching version child
  if (!node.children || node.children.length === 0) {
    return describeSource(query, parsed, node);
  }

  const versionChild = versionChildren(node).find((child) =>
    matchesAnyPattern(child.patterns, parsed.version!)
  );

  if (!versionChild) {
    return parsed.subpath ? versionNotFound(query, parsed, node) : versionRequiredMiss(query, parsed, node);
  }

  // No subpath — describe version
  if (!parsed.subpath) {
    const nameSlug = extractNameSlug(node, parsed.name ?? undefined);
    const data: Record<string, unknown> = {
      // The JSON schema lets a node leave out `data`.
      official_name: versionChild.data?.official_name ?? versionChild.description,
      urls: versionChild.data?.urls ?? [],
      note: versionChild.data?.note ?? null,
    };
    if (versionChild.children && versionChild.children.length > 0) {
      data.patterns = versionChild.children.map((c) => ({
        pattern: c.patterns[0],
        description: c.description,
      }));
    }
    return response(query, "found", [{
      secid: `secid:${parsed.type}/${parsed.namespace}/${nameSlug}@${parsed.version}`,
      data,
    }]);
  }

  // Match subpath against version's children (grandchildren of root node)
  if (!versionChild.children || versionChild.children.length === 0) {
    return response(query, "related", [], "This version has no resolvable items.");
  }

  const results = matchChildrenAndResolve(
    versionChild.children,
    parsed.subpath!,
    parsed,
    versionChild,
    node  // root match_node for correct name slug
  );

  if (results.length > 0) {
    const filtered = applyQualifierFilters(results, parsed.qualifiers);
    if (filtered === null) {
      if (parsed.qualifiers?.lang) {
        const langMsg = buildLangNotFoundMessage(versionChild.children, parsed.subpath!, parsed.qualifiers.lang);
        if (langMsg) return response(query, "not_found", [], langMsg);
      }
      return qualifierNotFoundResponse(query, results, parsed.qualifiers!);
    }
    return response(query, "found", filtered, olderVersionNote(filtered, parsed, node));
  }

  // Check if subpath matched but lang was unavailable
  if (parsed.qualifiers?.lang) {
    const langMsg = buildLangNotFoundMessage(versionChild.children, parsed.subpath!, parsed.qualifiers.lang);
    if (langMsg) return response(query, "not_found", [], langMsg);
  }

  const versioned = resolveItemVersion(query, parsed, versionChild, versionChild.children, node);
  if (versioned) return versioned;

  return itemNotInVersion(query, parsed, node, versionChild);
}

/** The versions of a source: drafts last, a current version before the others (it may have no date), then latest first. */
function versionsLatestFirst(node: MatchNode) {
  const current = (v: { status?: string }) => Number(v.status === "current");
  return [...(node.data.versions_available ?? [])]
    .sort((a, b) => Number(isDraft(a)) - Number(isDraft(b)) || current(b) - current(a) ||
      (b.release_date ?? "").localeCompare(a.release_date ?? ""));
}

/**
 * A source that requires a version, asked for an item without one: the item from each version
 * that lists it, each labeled with its version, latest first (#105; SecID ADR-019). A version
 * counts only if it lists the id (the test of #96), never because its pattern has the id's
 * shape. Several versions are `related`, with a message asking for one; a single one is
 * `found`. Null when no version lists the item.
 */
function itemInEachVersion(query: string, parsed: ParsedSecID, node: MatchNode): ResolveResponse | null {
  const item = parsed.subpath!;
  const results: ResultEntry[] = [];
  const listedIn: string[] = []; // every version that lists the id, whether or not a qualifier keeps its result
  const listed: MatchNode[] = [];
  const shaped: string[] = [];
  // The JSON schema lets a node leave out `data`; the resolver below reads it, from the item and from its branch.
  const withData = (c: MatchNode): MatchNode => (c.data ? c : { ...c, data: {} });
  for (const { version } of versionsLatestFirst(node)) {
    const branch = versionChildren(node).find((c) => matchesAnyPattern(c.patterns, version));
    // A version with no items in the registry is unknown, not empty: it may have the id (Codex, #105)
    if (!branch?.children?.length) {
      shaped.push(version);
      continue;
    }
    const listing = branch.children.filter((c) => namesItem(c, item) && nodeMatches(c, item, true)).map(withData);
    if (listing.length === 0) {
      // Its pattern has the item's shape but does not list ids: the item may be there, maybe as another item
      if (branch.children.some((c) => nodeMatches(c, item, true))) shaped.push(version);
      continue;
    }
    // The listing shows the version has the item; then every matching node of the version answers, as with @version
    const answers = matchChildrenAndResolve(branch.children.map(withData), item, { ...parsed, version }, withData(branch), node);
    // A table that lacks the id answers with its contents (available_items), not the item: unknown, not found
    const items = answers.filter((r) => !("data" in r && r.data && "available_items" in r.data));
    if (answers.length > 0 && items.length === 0) {
      shaped.push(version);
      continue;
    }
    listed.push(...listing);
    listedIn.push(version);
    results.push(...items);
  }
  if (results.length === 0) {
    // Listed, but not in the language asked for: say so, as for a version that is given
    const lang = parsed.qualifiers?.lang;
    const langMsg = lang && listed.length > 0 ? buildLangNotFoundMessage(listed, item, lang) : null;
    return langMsg ? response(query, "not_found", [], langMsg) : null;
  }
  const filtered = applyQualifierFilters(results, parsed.qualifiers);
  if (filtered === null) return qualifierNotFoundResponse(query, results, parsed.qualifiers!);
  // Never `found` while another version has, or may have, the same id: it can be a different item there
  if (listedIn.length === 1 && shaped.length === 0) {
    return response(query, "found", filtered, olderVersionNote(filtered, { ...parsed, version: listedIn[0] }, node));
  }
  const source = `secid:${parsed.type}/${parsed.namespace}/${extractNameSlug(node, parsed.name ?? undefined)}`;
  const inVersions = listedIn.length === 1 ? `version ${listedIn[0]}` : `versions ${listedIn.join(", ")}`;
  const maybe = shaped.length === 0 ? "" :
    ` ${shaped.length === 1 ? "Version" : "Versions"} ${shaped.join(", ")} may also have it: the registry does not list ${shaped.length === 1 ? "its" : "their"} ids.`;
  // The example names a version whose result the qualifiers kept, so following it finds the item
  const pick = filtered.map((r) => (r as { version?: string }).version).find((v) => v) ?? listedIn[0];
  return response(query, "related", filtered,
    `This source requires a version. "${item}" is listed in ${inVersions}, and can be a different item in each version.${maybe} ` +
    `Add @version to pick one (${source}@${pick}#${item}).`);
}

/** How many other versions a message names. */
const MAX_NAMED_VERSIONS = 3;

/**
 * The version asked for does not have the item: describe that version, and name the
 * versions that do have the id, latest first (SecID ADR-019). Their item is not
 * returned: publishers reuse ids for other items, so it can be another control
 * (ADR-015). Only versions that list their ids are named: a pattern such as
 * `^[A-Z]{3}-\d+$` shows the form of an id and not that it exists.
 */
function itemNotInVersion(
  query: string,
  parsed: ParsedSecID,
  node: MatchNode,
  asked: MatchNode
): ResolveResponse {
  const item = parsed.subpath!;
  const source = `secid:${parsed.type}/${parsed.namespace}/${extractNameSlug(node, parsed.name ?? undefined)}`;
  const lists = (children: MatchNode[]) => children.some((c) => namesItem(c, item) && nodeMatches(c, item, true));
  const having = versionsLatestFirst(node)
    .filter(({ version }) => {
      const branch = versionChildren(node).find((c) => matchesAnyPattern(c.patterns, version));
      return branch !== asked && lists(branch?.children ?? []);
    })
    .map(({ version, status }) => `${version}${status ? ` (${status})` : ""}: ${source}@${version}#${item}`);
  const more = having.length > MAX_NAMED_VERSIONS ? `; and ${having.length - MAX_NAMED_VERSIONS} more` : "";
  let where = "";
  if (having.length > 0) {
    where = ` Listed in ${having.slice(0, MAX_NAMED_VERSIONS).join("; ")}${more}. The same id can mean something else there.`;
  } else if (!node.data.version_required && lists(itemChildren(node))) {
    where = ` Listed without a version: ${source}#${item}. It can be from another edition.`;
  }
  return response(
    query,
    "related",
    resolveVersioned(query, { ...parsed, subpath: null }, node).results,
    `Item "${item}" not found in version ${parsed.version}.${where}`
  );
}

// ── Match Children and Generate URLs ──

function matchChildrenAndResolve(
  children: MatchNode[],
  subpath: string,
  parsed: ParsedSecID,
  parentNode: MatchNode,
  nameNode?: MatchNode
): ResultEntry[] {
  const results: ResultEntry[] = [];
  const slugNode = nameNode ?? parentNode;
  const qualifiers = parsed.qualifiers;

  for (const child of children) {
    if (!nodeMatches(child, subpath, true)) {
      continue;
    }

    // Validate lang qualifier against available languages
    if (qualifiers?.lang && child.data.lang) {
      if (!child.data.lang.available.includes(qualifiers.lang)) {
        // Requested language not available — skip this child (caller handles not_found)
        continue;
      }
    }

    const nameSlug = extractNameSlug(slugNode, parsed.name ?? undefined);
    const secid = parsed.version
      ? `secid:${parsed.type}/${parsed.namespace}/${nameSlug}@${parsed.version}#${subpath}`
      : `secid:${parsed.type}/${parsed.namespace}/${nameSlug}#${subpath}`;

    // Try to build a URL (lookup_table takes precedence over url template;
    // parentNode has the notes for variable extraction)
    const url = resolveChildUrl(child, subpath, parentNode, qualifiers);

    if (url) {
      const res: ResolutionResult = { secid, weight: child.weight, url };
      if (child.data.content_type) res.content_type = child.data.content_type;
      addFormatMetadata(res, child.data);

      // Set lang on result
      if (child.data.lang) {
        const langCode = qualifiers?.lang ?? child.data.lang.default;
        res.lang = langCode;
        // +1 weight nudge for default language when no lang qualifier specified
        if (!qualifiers?.lang) res.weight += 1;
      }

      labelSourceVersion(slugNode, res, subpath, parsed.version);
      noteNotInUse(child, res, subpath);
      results.push(...withEditions(child, res, subpath));
    } else if (child.data.lookup_table) {
      // Child has a lookup_table (and no fallback url template), and subpath was
      // not a key in lookup_table — return available_items as registry data.
      // Not labeled with a version: the item itself was not found.
      results.push({
        secid,
        data: {
          description: child.description,
          available_items: Object.keys(child.data.lookup_table),
        },
      } as RegistryResult);
    } else {
      // No URL pattern — return as registry data
      const res: RegistryResult = {
        secid,
        data: {
          description: child.description,
          weight: child.weight,
          note: child.data.note ?? null,
        },
      };
      labelSourceVersion(slugNode, res, subpath, parsed.version);
      results.push(res);
    }
  }

  // Sort: ResolutionResults first (by weight desc), then RegistryResults
  results.sort((a, b) => {
    const aIsRes = "url" in a;
    const bIsRes = "url" in b;
    if (aIsRes && bIsRes) {
      return (b as ResolutionResult).weight - (a as ResolutionResult).weight;
    }
    if (aIsRes) return -1;
    if (bIsRes) return 1;
    return 0;
  });

  return results;
}

// ── Version of the Source an Item Comes From ──

/** An item's own entry in a node's lookup_table. */
function tableUrl(node: MatchNode, id: string): string | undefined {
  const table = node.data?.lookup_table;
  const entry = table && Object.hasOwn(table, id) ? table[id] : undefined;
  return typeof entry === "string" ? entry : entry?.url;
}

/** A pattern that spells out its ids, as `^CWE-(?:79|89)$` does: no classes, wildcards or repetition. */
function spellsOutIds(pattern: string): boolean {
  const rest = pattern.replace(/^\(\?i\)/, "").replace(/\\[^A-Za-z0-9]/g, "");
  return !/[\\.+*[{]/.test(rest);
}

/** The registry names this item, in a table, a list or its pattern, and not only the form of its id. */
function namesItem(node: MatchNode, id: string): boolean {
  const known = node.data?.known_values;
  return !!tableUrl(node, id) || (Array.isArray(known) ? known.includes(id) : !!known && Object.hasOwn(known, id)) ||
    (node.patterns ?? []).some((p) => spellsOutIds(p) && matchesAnyPattern([p], id));
}

/** The one version a source calls current. Null when it names none, or several. */
function currentVersion(node: MatchNode): VersionInfo | null {
  const current = (node.data.versions_available ?? []).filter((v) => v.status === "current");
  return current.length === 1 ? current[0] : null;
}

/**
 * Say which version of its source an item comes from: the version asked for, or
 * without one, the version whose own copy of the item is what was returned
 * (800-171#3.1.1 is in Rev. 2 only). Without a tree per version the registry does
 * not say which items a version has, so nothing is labeled.
 *
 * Unlike for editions of a document, the latest version's item is not added to the
 * answer: publishers reuse ids for other items (CSA's AICM 1.1 did), so the
 * same id in another version is not known to be the same item.
 */
function labelSourceVersion(
  node: MatchNode,
  res: ResultEntry,
  item: string,
  version: string | null | undefined
): void {
  const branches = versionChildren(node);
  const url = "url" in res ? res.url : undefined;
  if (branches.length === 0) return;
  const entries = node.data.versions_available ?? [];
  const current = currentVersion(node);
  const branchOf = (v: string) => branches.find((b) => matchesAnyPattern(b.patterns, v));
  let own: VersionInfo | undefined;
  if (version) {
    own = entries.find((e) => e.version === version);
    if (!own) {
      // Another label for a version: the one entry that shares its branch.
      const branch = branchOf(version);
      const same = branch ? entries.filter((e) => branchOf(e.version) === branch) : [];
      if (same.length === 1) own = same[0];
    }
  } else if (url) {
    // Only by lookup_table, which needs no pattern: a source can have dozens of
    // versions, and this runs for every lookup without one. A live page that is
    // not a version's own (CWE's definitions) belongs to no version, so gets no label.
    const having = branches.filter((b) => b.children?.some((c) => tableUrl(c, item) === url));
    if (having.length > 0) {
      const found = entries.filter((e) => having.some((b) => matchesAnyPattern(b.patterns, e.version)));
      // Versions can share a page, and the registry does not promise an order.
      own = found.length === 1 ? found[0] : found.find((e) => e === current);
    }
  }
  if (!own) return;
  res.version = own.version;
  if (own.status) res.version_status = own.status;
  if (own.release_date) res.release_date = own.release_date;
  if (current) res.is_latest = own === current;
}

/** The version has its items in tables, and this is not in them. */
function lacksItem(branch: MatchNode | undefined, item: string): boolean {
  const children = branch?.children ?? [];
  return children.length > 0 && children.every((c) => c.data?.lookup_table && !c.data.url && !tableUrl(c, item));
}

const NOT_CHECKED = "The registry does not check whether";

/** In words, for a named source: the item is not from the latest version. */
function olderVersionNote(results: ResultEntry[], parsed: ParsedSecID, node: MatchNode): string | undefined {
  const current = currentVersion(node);
  const older = results.find((r) => r.is_latest === false && !("versions_available" in r));
  if (!current) return undefined;
  const source = `secid:${parsed.type}/${parsed.namespace}/${extractNameSlug(node, parsed.name ?? undefined)}`;
  if (versionChildren(node).length === 0) {
    // Items that are not listed per version: the version asked for was not checked.
    const asked = parsed.version && (node.data.versions_available ?? []).find((v) => v.version === parsed.version);
    if (!asked || asked === current || results.some((r) => "version" in r)) return undefined;
    return `${NOT_CHECKED} version ${asked.version}${asked.status ? ` (${asked.status})` : ""} has this id. The latest version is ${current.version} (${source}@${current.version}).`;
  }
  if (!older) {
    // The item can be from an edition that has no version in the registry, or on a live
    // page. The registry does not say which, so only what it does know: no label.
    const latest = versionChildren(node).find((b) => matchesAnyPattern(b.patterns, current.version));
    const unlisted = !parsed.version && results.length > 0 && results.every((r) => !("version" in r)) && lacksItem(latest, parsed.subpath!);
    return unlisted
      ? `The registry does not list "${parsed.subpath}" in the latest version, ${current.version} (${source}@${current.version}). It can be from an older edition: check that it is the one you need.`
      : undefined;
  }
  const status = older.version_status ? ` (${older.version_status})` : "";
  return `${older.secid} is from version ${older.version}${status}. The latest version is ${current.version} (${source}@${current.version}), where the same id can be missing or mean something else.`;
}

/**
 * Say that the source no longer uses this number, and where it went. Such an item has
 * a page and is `found`, so without this it looks like any other item of its version.
 *
 * On the result and not in the message: a corrected answer has no message, and a
 * search has one for many results. The text is the registry's, so MCP output has it
 * in the envelope, as every field that sanitize.ts does not declare.
 */
function noteNotInUse(child: MatchNode, res: ResolutionResult, item: string): void {
  if (child.data.type !== "moved" && child.data.type !== "withdrawn") return;
  const known = child.data.known_values;
  const text = known && !Array.isArray(known) && Object.hasOwn(known, item) ? known[item] : undefined;
  const version = res.version ? ` in version ${res.version}` : "";
  // Without a text, no word on where it went: a withdrawn item can have no successor.
  res.note = `No longer in use${version}.${text ? ` The registry says: "${text}"` : ""}`;
}

// ── Editions of an Item ──

/** The answer is about another version, or may be: the caller has to check it. */
export function unknownVersionNote(version: string, name: string): string {
  return `You asked for version "${version}" of "${name}", which was not found. These results are for "${name}" without a version and may be a different version: check that it is the one you need before relying on it.`;
}

interface Edition extends ItemVersionInfo {
  url: string;
}

const isDraft = (e: { status?: string }) => e.status?.startsWith("draft") ?? false;

/**
 * What an edition's id may look like: a publication number, with a letter, part or
 * volume and an edition (800-53@rev5, 800-63B-4, 800-57pt1@rev6-ipd, 8011v1); or an
 * OMB circular, revised in place and named by the year of a revision (A-130@2016,
 * A130@2000; SecID#635).
 *
 * MCP output shows a result's SecID as a closed value. These ids come from the
 * registry and nobody asked for them, so they must not be able to carry words
 * (AGENTS.md rule 2). An id in another form is left out; widening this needs the
 * same reason as widening a grammar in sanitize.ts.
 */
export const EDITION_ID_RE =
  /^(?:[0-9]{1,5}(?:-[0-9]{1,5})?[A-Z]?(?:(?:pt|v|sup)[0-9]{1,3})?(?:-(?:[0-9]{1,3}|add))?(?:@(?:(?:rev|ver|e)[0-9]{1,4}|rev[a-z])?-?(?:[if0-9]?(?:p|pr|w)d(?:-[0-9])?)?)?|A-?[0-9]{1,3}(?:@(?:19|20)[0-9]{2})?)$/;

/**
 * The editions of the document that `item` names and `url` leads to. Only the
 * document found is read in full: a node can list hundreds, and a request
 * starts with a freshly parsed namespace, so there is nothing to cache.
 */
function editionsOf(child: MatchNode, url: string, item: string): Edition[] | null {
  const urlOf = (id: string) => tableUrl(child, id);
  const found = Object.entries(child.data.item_versions ?? {}).filter(([, list]) => list.some((e) => urlOf(e.id) === url));
  if (found.length === 0) return null;
  // Two documents can share a page: 800-73-5 is in parts, and its first part is 800-73pt1-5. Then the name
  // decides, also with something in front of it ("SP 800-73"): the document's own, or that of an edition.
  const [, list] =
    found.find(([name]) => item.endsWith(name)) ??
    found.find(([, l]) => l.some((e) => item.endsWith(e.id))) ??
    found[0];
  const editions = list.flatMap((e): Edition[] => {
    const target = urlOf(e.id);
    return target && EDITION_ID_RE.test(e.id) && nodeMatches(child, e.id, true) ? [{ ...e, url: target }] : [];
  });
  return editions.some((e) => e.url === url) ? editions : null;
}

/**
 * Say which edition a result is, and add the latest one after it when that is
 * another (SecID ADR-019). The latest is the newest that is not a draft, or the
 * newest draft of a document that has nothing else.
 *
 * The added result has half the weight, so a client that sorts by weight and
 * takes the first result still gets the edition that was asked for.
 */
function withEditions(child: MatchNode, res: ResolutionResult, item: string): ResolutionResult[] {
  const editions = editionsOf(child, res.url, item);
  if (!editions) return [res];
  const base = res.secid.slice(0, res.secid.length - item.length);
  const latest = editions.find((e) => !isDraft(e)) ?? editions[0];
  const all = editions.map((e): ItemVersion => ({
    secid: base + e.id,
    ...(e.version ? { version: e.version } : {}),
    ...(e.release_date ? { release_date: e.release_date } : {}),
    ...(e.status ? { status: e.status } : {}),
    url: e.url,
  }));
  const label = (r: ResolutionResult, e: Edition): ResolutionResult => ({
    ...r,
    ...(e.version ? { version: e.version } : {}),
    ...(e.status ? { version_status: e.status } : {}),
    ...(e.release_date ? { release_date: e.release_date } : {}),
    is_latest: e === latest,
  });
  const own = editions.find((e) => e.url === res.url)!;
  const result = { ...label(res, own), versions_available: all };
  if (own === latest) return [result];
  return [
    result,
    label({ ...res, secid: base + latest.id, url: latest.url, weight: Math.floor(res.weight / 2) }, latest),
  ];
}

/** Tell the caller about drafts and newer editions in words too. A `corrected` response has no message. */
export function withVersionMessage(r: ResolveResponse): ResolveResponse {
  if (r.status !== "found" && r.status !== "related") return r;
  const notes: string[] = [];
  for (const x of r.results) {
    const res = x as ResolutionResult;
    if (!res.versions_available) continue;
    const latest = r.results.find(
      (y) => (y as ResolutionResult).is_latest && res.versions_available!.some((v) => v.secid === y.secid)
    ) as ResolutionResult | undefined;
    if (isDraft({ status: res.version_status })) {
      const obsolete = res.version_status !== "draft" ? "an obsolete draft" : "a draft";
      notes.push(`${res.secid} is ${obsolete}, not a final publication.`);
    }
    if (res.is_latest && res.version_status === "withdrawn") {
      notes.push(`${res.secid} is withdrawn, and no newer version is listed.`);
    }
    if (!res.is_latest && latest && latest !== res) {
      const which = isDraft({ status: latest.version_status }) ? "latest draft" : "latest version";
      const name = latest.version ? `${latest.version} (${latest.secid})` : latest.secid;
      notes.push(`${res.secid} is not the latest: the ${which} is ${name}.`);
    }
  }
  if (notes.length === 0) return r;
  return { ...r, message: [r.message, ...new Set(notes)].filter(Boolean).join(" ") };
}

/**
 * `cve#CVE-2024-1234@2`: an item that no pattern matches as a whole, whose part
 * before the last "@" is an item. Patterns that contain "@" themselves were tried
 * first by the caller.
 *
 * A version child of the item (REGISTRY-JSON-FORMAT.md, "Item Version Children")
 * resolves it. Otherwise the version is not known: the item is still returned,
 * as `related`, with a message that says so.
 */
function resolveItemVersion(
  query: string,
  parsed: ParsedSecID,
  node: MatchNode,
  children: MatchNode[],
  nameNode?: MatchNode
): ResolveResponse | null {
  const at = parsed.subpath!.lastIndexOf("@");
  if (at < 1 || at === parsed.subpath!.length - 1) return null;
  const item = parsed.subpath!.slice(0, at);
  const itemVersion = parsed.subpath!.slice(at + 1);
  const asked = { ...parsed, subpath: item, itemVersion };
  const secidOf = (version: string | null, name: string) =>
    `secid:${parsed.type}/${parsed.namespace}/${name}${parsed.version ? `@${parsed.version}` : ""}#${item}${version ? `@${version}` : ""}`;
  const name = extractNameSlug(nameNode ?? node, parsed.name ?? undefined);

  const wanted = parsed.qualifiers?.lang;
  const exact: ResultEntry[] = [];
  let noLang: string | null = null;
  for (const child of children) {
    if (!nodeMatches(child, item, true)) continue;
    for (const v of child.children ?? []) {
      if (!nodeMatches(v, itemVersion, true)) continue;
      // A version is in its item's languages unless it says otherwise.
      const lang = v.data.lang ?? child.data.lang;
      const inLang = lang ? { ...v, data: { ...v.data, lang } } : v;
      if (wanted && lang && !lang.available.includes(wanted)) {
        noLang ??= buildLangNotFoundMessage([inLang], itemVersion, wanted);
        continue;
      }
      const url = resolveChildUrl(inLang, item, node, parsed.qualifiers, itemVersion);
      if (!url) continue;
      const res: ResolutionResult = { secid: secidOf(itemVersion, name), weight: v.weight, url, version: itemVersion };
      if (v.data.content_type) res.content_type = v.data.content_type;
      addFormatMetadata(res, v.data);
      if (lang) res.lang = wanted ?? lang.default;
      exact.push(res);
    }
  }
  if (exact.length === 0 && noLang) return response(query, "not_found", [], noLang);
  const results = exact.length > 0 ? exact : matchChildrenAndResolve(children, item, asked, node, nameNode);
  if (results.length === 0) return null;
  const filtered = applyQualifierFilters(results, parsed.qualifiers);
  if (filtered === null) return qualifierNotFoundResponse(query, results, parsed.qualifiers!);
  if (exact.length > 0) return response(query, "found", filtered);
  return response(query, "related", filtered, unknownVersionNote(itemVersion, item));
}

// ── URL Resolution for a Child Node ──

function resolveChildUrl(
  child: MatchNode,
  subpath: string,
  parentNode: MatchNode,
  qualifiers?: Record<string, string> | null,
  itemVersion?: string
): string | null {
  // Per REGISTRY-JSON-FORMAT.md (#177): if a node has both lookup_table and url,
  // lookup_table takes priority for IDs it contains; url is the fallback for
  // matching IDs not in the table. Own-property check avoids Object.prototype hits.
  if (child.data.lookup_table && Object.hasOwn(child.data.lookup_table, subpath)) {
    const entry = child.data.lookup_table[subpath];
    if (entry) {
      return typeof entry === "string" ? entry : entry.url;
    }
  }

  const urlTemplate = child.data.url;
  if (!urlTemplate) return null;

  // If the template has no placeholders, return as-is
  if (!urlTemplate.includes("{")) return urlTemplate;

  // Extract variables if defined
  const variables: Record<string, string> = {};

  if (child.data.variables) {
    for (const [varName, varDef] of Object.entries(child.data.variables)) {
      const value = extractVariable(varDef, subpath, parentNode.data.notes ?? null);
      if (value !== null) {
        variables[varName] = value;
      }
    }
  }

  // Add qualifier-derived variables (lang)
  if (child.data.lang) {
    const langCode = qualifiers?.lang ?? child.data.lang.default;
    const transform = child.data.lang.url_transform;
    variables["lang"] = transform === "uppercase" ? langCode.toUpperCase() : langCode;
  }

  // Always provide {id} and common transformations
  variables["id"] = subpath;
  variables["id_lower"] = subpath.toLowerCase();
  variables["id_upper"] = subpath.toUpperCase();
  if (itemVersion !== undefined) variables["item_version"] = itemVersion;

  return buildUrl(urlTemplate, variables);
}

// ── Variable Extraction ──

function extractVariable(
  varDef: VariableDefinition,
  subpath: string,
  parentNotes: string | null
): string | null {
  if (subpath.length > MAX_REGEX_INPUT_CHARS) return null; // ReDoS bound
  const re = toRegExp(varDef.extract);
  const match = subpath.match(re);
  if (!match || !match[1]) return null;

  const captured = match[1];

  // Mode 1: Simple extract (no format, no lookup)
  if (!varDef.format && !varDef.lookup) {
    return captured;
  }

  // Mode 2: Extract + format template
  if (varDef.format) {
    return varDef.format.replace(/\{1\}/g, captured);
  }

  // Mode 3: Range table lookup
  if (varDef.lookup === "range_table") {
    return lookupRangeTable(parseInt(captured, 10), parentNotes);
  }

  return captured;
}

// ── Range Table Lookup ──

function lookupRangeTable(
  number: number,
  notes: string | null
): string | null {
  if (!notes) return null;

  // Parse "YYYY: N" pairs from the notes text
  // Format: "2000: 1, 2001: 11, 2002: 96, ..."
  const pairs: Array<{ year: string; start: number }> = [];
  const pairRegex = /(\d{4}):\s*(\d+)/g;
  let m: RegExpExecArray | null;
  while ((m = pairRegex.exec(notes)) !== null) {
    pairs.push({ year: m[1], start: parseInt(m[2], 10) });
  }

  if (pairs.length === 0) return null;

  // Sort by start ascending
  pairs.sort((a, b) => a.start - b.start);

  // Find the highest start <= number
  let result: string | null = null;
  for (const pair of pairs) {
    if (pair.start <= number) {
      result = pair.year;
    } else {
      break;
    }
  }

  return result;
}

// ── URL Template Substitution ──

// Schemes a resolved URL may use. http: is accepted only when the template
// itself declared it (checked below); https: is always allowed.
const ALLOWED_URL_SCHEMES = new Set(["https:", "http:"]);

/**
 * Parse a template's literal authority by replacing every {placeholder} with an
 * inert token, so new URL() can read its intended scheme/host. Returns null for
 * a non-absolute template (or one whose scheme/host is itself a placeholder).
 */
function parseTemplateUrl(template: string): URL | null {
  try {
    return new URL(template.replace(/\{[^}]*\}/g, "x"));
  } catch {
    return null;
  }
}

/** Which part of the URL a placeholder sits in, decided from the template. */
type UrlPart = "path" | "query" | "fragment";

// Characters a substituted value must not contribute raw, per URL part. The
// sets are deliberately small: identifiers legitimately carry ':' (RHSA-2024:1234),
// '/' (DOIs, owner/repo) and '&' in a path (CCM A&A-01), and the registry's
// expected URLs keep them literal. What is encoded is exactly what would change
// the URL's structure: ending the path early (? #), smuggling a dot-segment
// through percent-encoding (% → %2e%2e), backslash (a path separator to the
// WHATWG parser), whitespace/controls, and in a query the separators that
// would split or add parameters.
const UNSAFE_IN: Record<UrlPart, RegExp> = {
  path: /[?#%\\\s\x00-\x1f\x7f]/g,
  query: /[#&+%\\\s\x00-\x1f\x7f]/g,
  fragment: /[#%\\\s\x00-\x1f\x7f]/g,
};

function encodeForPart(value: string, part: UrlPart): string {
  return value.replace(UNSAFE_IN[part], (ch) =>
    [...new TextEncoder().encode(ch)]
      .map((b) => "%" + b.toString(16).toUpperCase().padStart(2, "0"))
      .join(""),
  );
}

/** A '.' or '..' path segment inside a value would climb out of the template's path. */
const DOT_SEGMENT = /(^|\/)\.{1,2}(\/|$)/;

export function buildUrl(
  template: string,
  variables: Record<string, string>
): string | null {
  // Only absolute http(s) templates are emitted. A relative or scheme-less
  // template has no authority to hold substitution to, so it cannot be checked
  // for an open redirect; no registry entry uses one.
  const templateUrl = parseTemplateUrl(template);
  if (!templateUrl || !ALLOWED_URL_SCHEMES.has(templateUrl.protocol)) return null;

  const queryAt = template.indexOf("?");
  const fragmentAt = template.indexOf("#");
  const partAt = (offset: number): UrlPart => {
    if (fragmentAt !== -1 && offset > fragmentAt) return "fragment";
    if (queryAt !== -1 && offset > queryAt && (fragmentAt === -1 || queryAt < fragmentAt)) return "query";
    return "path";
  };

  // Single left-to-right pass over the template, so a substituted value is
  // never itself scanned for placeholders.
  let unsafe = false;
  const url = template.replace(/\{([^{}]*)\}/g, (whole, key: string, offset: number) => {
    if (!Object.hasOwn(variables, key)) return whole;
    const value = variables[key];
    const part = partAt(offset);
    if (part === "path" && DOT_SEGMENT.test(value)) unsafe = true;
    return encodeForPart(value, part);
  });
  if (unsafe) return null;

  // Re-parse the substituted result and require that substitution did not
  // change the scheme or authority of the template — that is the open-redirect
  // primitive. Fail closed on a scheme/host/userinfo change or an unparseable
  // result.
  let resultUrl: URL;
  try {
    resultUrl = new URL(url);
  } catch {
    return null;
  }
  if (resultUrl.protocol !== templateUrl.protocol) return null;
  if (
    resultUrl.host !== templateUrl.host ||
    resultUrl.username !== templateUrl.username ||
    resultUrl.password !== templateUrl.password
  ) {
    return null;
  }
  return url;
}

// ── Cross-Source Search (Namespace-Scoped) ──

function namespaceScopedSearch(
  parsed: ParsedSecID,
  ns: RegistryNamespace
): ResultEntry[] {
  // The "name" didn't match any match_node name pattern.
  // Treat it as a subpath identifier and try against all children.
  const identifier = parsed.name! + (parsed.subpath ? `${parsed.subpath}` : "");
  const results: ResultEntry[] = [];

  for (const node of ns.match_nodes) {
    if (!node.children) continue;

    for (const child of itemChildren(node)) {
      if (!nodeMatches(child, identifier, true)) continue;

      if (parsed.qualifiers?.lang && child.data.lang) {
        if (!child.data.lang.available.includes(parsed.qualifiers.lang)) {
          continue;
        }
      }

      const nameSlug = extractNameSlug(node);
      const secid = `secid:${parsed.type}/${parsed.namespace}/${nameSlug}#${identifier}`;
      const url = resolveChildUrl(child, identifier, node, parsed.qualifiers);

      if (url) {
        const res: ResolutionResult = { secid, weight: child.weight, url };
        if (child.data.content_type) res.content_type = child.data.content_type;
        addFormatMetadata(res, child.data);
        if (child.data.lang) {
          const langCode = parsed.qualifiers?.lang ?? child.data.lang.default;
          res.lang = langCode;
          if (!parsed.qualifiers?.lang) res.weight += 1;
        }
        labelSourceVersion(node, res, identifier, null);
        noteNotInUse(child, res, identifier);
        results.push(...withEditions(child, res, identifier));
      } else {
        results.push({
          secid,
          data: { description: child.description, weight: child.weight, note: child.data.note ?? null },
        } as RegistryResult);
      }
    }
  }

  results.sort((a, b) => {
    const aW = "weight" in a ? (a as ResolutionResult).weight : 0;
    const bW = "weight" in b ? (b as ResolutionResult).weight : 0;
    return bW - aW;
  });

  return results;
}

// ── Cross-Source Search (Type-Scoped) ──

function typeScopedSearch(
  query: string,
  parsed: ParsedSecID,
  typeRegistry: Record<string, RegistryNamespace>
): ResolveResponse {
  const identifier = parsed.name ?? "";
  if (!identifier) {
    return response(query, "not_found", [], "No identifier to search for.");
  }

  const results: ResultEntry[] = [];

  for (const [nsKey, ns] of Object.entries(typeRegistry)) {
    // Namespace identity match — user typed the org or programme name rather
    // than a source name (e.g., "ismap" for ismap.go.jp, whose only source is
    // named "control-criteria"). Without this, a namespace is findable only by
    // a slug the user has no way to guess.
    if (matchesNamespaceIdentity(nsKey, ns, identifier)) {
      const secid = `secid:${parsed.type}/${nsKey}`;
      const nsUrl = ns.urls?.[0]?.url;
      if (nsUrl) {
        results.push({ secid, weight: NAMESPACE_IDENTITY_WEIGHT, url: nsUrl });
      } else {
        results.push({
          secid,
          data: {
            description: ns.official_name,
            weight: NAMESPACE_IDENTITY_WEIGHT,
            official_name: ns.official_name,
            common_name: ns.common_name,
            source_count: ns.match_nodes.length,
          },
        } as RegistryResult);
      }
    }

    for (const node of ns.match_nodes) {
      // Source-level pattern match — user typed the source's own name
      // (e.g., "cwe" matches the cwe source in weakness/mitre.org).
      // Return source-level info rather than a child resolution.
      if (nodeMatches(node, identifier, false)) {
        const nameSlug = extractNameSlug(node, identifier);
        const secid = `secid:${parsed.type}/${nsKey}/${nameSlug}`;
        // Prefer source-level url; fall back to first namespace url; otherwise
        // emit a RegistryResult with description so the consumer at least gets
        // useful metadata.
        const sourceUrl = node.data?.url ?? ns.urls?.[0]?.url;
        if (sourceUrl) {
          const res: ResolutionResult = { secid, weight: node.weight ?? 100, url: sourceUrl };
          addFormatMetadata(res, node.data ?? {});
          results.push(res);
        } else {
          results.push({
            secid,
            data: {
              description: node.description,
              weight: node.weight ?? 100,
              official_name: ns.official_name,
              common_name: ns.common_name,
              child_count: describedChildren(node).length,
            },
          } as RegistryResult);
        }
      }

      // Child-level pattern match — user typed an item identifier
      // (e.g., "CVE-2021-44228" matches a child of the cve source).
      if (!node.children) continue;
      for (const child of itemChildren(node)) {
        if (!nodeMatches(child, identifier, false)) continue;

        if (parsed.qualifiers?.lang && child.data.lang) {
          if (!child.data.lang.available.includes(parsed.qualifiers.lang)) {
            continue;
          }
        }

        const nameSlug = extractNameSlug(node);
        const secid = `secid:${parsed.type}/${nsKey}/${nameSlug}#${identifier}`;
        const url = resolveChildUrl(child, identifier, node, parsed.qualifiers);

        if (url) {
          const res: ResolutionResult = { secid, weight: child.weight, url };
          if (child.data.content_type) res.content_type = child.data.content_type;
          addFormatMetadata(res, child.data);
          if (child.data.lang) {
            res.lang = parsed.qualifiers?.lang ?? child.data.lang.default;
          }
          labelSourceVersion(node, res, identifier, null);
          noteNotInUse(child, res, identifier);
          results.push(...withEditions(child, res, identifier));
        } else {
          // Same shape as matchChildrenAndResolve: the note often carries the
          // only guidance for a URL-less item (where to look it up instead).
          results.push({
            secid,
            data: { description: child.description, weight: child.weight, note: child.data.note ?? null },
          } as RegistryResult);
        }
      }
    }
  }

  if (results.length === 0) {
    if (parsed.qualifiers?.lang) {
      for (const ns of Object.values(typeRegistry)) {
        for (const node of ns.match_nodes) {
          if (!node.children) continue;
          const langMsg = buildLangNotFoundMessage(node.children, identifier, parsed.qualifiers.lang, false);
          if (langMsg) return response(query, "not_found", [], langMsg);
        }
      }
    }
    return response(query, "not_found", [], `No results found for "${identifier}" in type "${parsed.type}". If this source should be covered, request it at https://github.com/CloudSecurityAlliance/SecID/issues`);
  }

  results.sort((a, b) => {
    const aW = "weight" in a ? (a as ResolutionResult).weight : 0;
    const bW = "weight" in b ? (b as ResolutionResult).weight : 0;
    if (bW !== aW) return bW - aW;
    return (a as { secid: string }).secid.localeCompare((b as { secid: string }).secid);
  });

  const filtered = applyQualifierFilters(results, parsed.qualifiers);
  if (filtered === null) {
    if (parsed.qualifiers?.lang) {
      for (const ns of Object.values(typeRegistry)) {
        for (const node of ns.match_nodes) {
          if (!node.children) continue;
          const langMsg = buildLangNotFoundMessage(node.children, identifier, parsed.qualifiers.lang, false);
          if (langMsg) return response(query, "not_found", [], langMsg);
        }
      }
    }
    return qualifierNotFoundResponse(query, results, parsed.qualifiers!);
  }

  return response(query, "found", filtered);
}

// ── Helpers ──

/** Copy format metadata fields from registry data onto a resolution result. */
function addFormatMetadata(res: ResolutionResult, data: MatchNodeData): void {
  if (data.parsability) res.parsability = data.parsability;
  if (data.schema) res.schema = data.schema;
  if (data.parsing_instructions) res.parsing_instructions = data.parsing_instructions;
  if (data.auth) res.auth = data.auth;
}

function findMatchingNode(
  nodes: MatchNode[],
  name: string
): MatchNode | null {
  for (const node of nodes) {
    if (matchesAnyPattern(node.patterns, name)) {
      return node;
    }
  }
  return null;
}

// Tokens no legitimate identifier pattern should accept. A pattern matching
// these accepts essentially anything, so it cannot discriminate between a real
// identifier and an arbitrary search term.
// Namespace identity matches rank just below an exact source-name match.
const NAMESPACE_IDENTITY_WEIGHT = 90;

// Coverage matters as much as content, and the first version of this list got
// that wrong: every token was long and lower/mixed-case, so ^[A-Z&]{2,3}$ could
// not match one and was never recognised as open. Nothing then enforced the 17
// enumerated CCM domains, and secid:control/FOO returned seven fabricated
// results in production. A sentinel only tests the patterns whose length and
// character class it can actually reach, so short all-uppercase, short
// all-lowercase, and punctuated forms all have to be present.
//
// Keep in step with scripts/pattern-probes.json in the SecID repo — the registry
// gate and this resolver must agree on what "open" means, or a pattern passes CI
// and then behaves differently in production.
const OPEN_PATTERN_SENTINELS = [
  "qxzjvwk", "Qx9Zjvwk7", "zzqqxxjj", "Zq7Xv9Kw", "wkqzjxvq",
  "QZX", "XQ", "ZQJ", "QQ9", "QZXJ",
  "qzx", "zj", "qqj",
  "ZQ.XJ", "QZX-99",
];

const openPatternCache = new Map<string, boolean>();

/** Does this pattern set accept arbitrary input (e.g. `^.+$`, `^[a-z-]+$`)? */
export function isOpenPattern(patterns: string[]): boolean {
  const key = JSON.stringify(patterns);
  const cached = openPatternCache.get(key);
  if (cached !== undefined) return cached;

  let open = false;
  for (const pat of patterns) {
    try {
      const re = toRegExp(pat);
      if (OPEN_PATTERN_SENTINELS.some((s) => re.test(s))) {
        open = true;
        break;
      }
    } catch {
      // Invalid regex — skip
    }
  }
  openPatternCache.set(key, open);
  return open;
}

/**
 * Does `input` match this node? Three gates, in order:
 *
 *  1. When the pattern is open, `known_values` is the only real validation the
 *     node has, so it becomes a closed set. A tight pattern keeps authority
 *     instead — entries like CSA AICM enumerate only a subset of real IDs, and
 *     closing those would manufacture false negatives.
 *  2. An open pattern with no enumeration cannot discriminate at all, so it is
 *     unreachable from an unscoped search. Otherwise every free-text query
 *     matches it and one namespace buries every other result.
 *  3. Otherwise the regex decides, as before.
 *
 * `scoped` is true when the caller already named the namespace, which is what
 * keeps genuinely unbounded spaces (GitHub usernames, paper slugs) resolvable.
 */
/**
 * Is this node's identifier space unbounded — either because the registry says
 * so, or because the pattern demonstrably accepts anything?
 *
 * Both halves are load-bearing and neither subsumes the other. Detection catches
 * patterns nobody declared, including ones added after this code shipped.
 * Declaration catches patterns detection cannot see: `^\d+$` accepts every
 * integer, yet matches no nonsense token, because every sentinel contains
 * letters. Only the registry can say that space is open.
 */
function isNodeOpen(node: MatchNode): boolean {
  return node.open_pattern === true || isOpenPattern(node.patterns);
}

function nodeMatches(node: MatchNode, input: string, scoped: boolean): boolean {
  const known = node.data?.known_values;
  // A string[] known_values array has no descriptions — its sole role in the
  // schema is to enumerate the closed set of valid identifiers (#190).
  if (Array.isArray(known)) {
    if (known.length > 0) {
      return known.includes(input) && matchesAnyPattern(node.patterns, input);
    }
    if (isNodeOpen(node) && !scoped) return false;
    return matchesAnyPattern(node.patterns, input);
  }
  if (isNodeOpen(node)) {
    if (known && Object.keys(known).length > 0) {
      return Object.hasOwn(known, input) && matchesAnyPattern(node.patterns, input);
    }
    if (!scoped) return false;
  }
  return matchesAnyPattern(node.patterns, input);
}

function matchesAnyPattern(patterns: string[], input: string): boolean {
  if (input.length > MAX_REGEX_INPUT_CHARS) return false; // ReDoS bound
  for (const pat of patterns) {
    try {
      if (toRegExp(pat).test(input)) return true;
    } catch {
      // Invalid regex — skip
    }
  }
  return false;
}

// Compiled patterns, keyed by source string. Patterns come only from the
// registry (never from the query), so the cache is bounded by registry size;
// a large namespace (disa.mil) would otherwise recompile thousands of patterns
// on every query. The flags never include g/y, so a shared RegExp's .test() is
// stateless. Invalid patterns are cached as null so they are not retried.
const regexCache = new Map<string, RegExp | null>();

/**
 * Convert a pattern string to a RegExp, handling (?i) inline flag → JS 'i'
 * flag. Throws on an invalid pattern, like `new RegExp` — callers skip those.
 */
export function toRegExp(pat: string): RegExp {
  let re = regexCache.get(pat);
  if (re === undefined) {
    try {
      re = pat.startsWith("(?i)") ? new RegExp(pat.slice(4), "i") : new RegExp(pat);
    } catch {
      re = null;
    }
    regexCache.set(pat, re);
  }
  if (re === null) throw new SyntaxError(`Invalid registry pattern: ${pat}`);
  return re;
}

export function extractNameSlug(
  node: { patterns: string[]; description: string },
  matchedName?: string
): string {
  // Extract a human-readable canonical name from the first pattern when it is a
  // plain literal (e.g., "(?i)^cve$" → "cve", "(?i)^cna\-tlr$" → "cna-tlr",
  // "(?i)^x\.805$" → "x.805"). Unescaped '.' is rejected by patternLiteral as a
  // regex wildcard while escaped '\.' is preserved (#181).
  const lit = patternLiteral(node.patterns[0] ?? "");
  if (lit && /^[\w.-]+$/.test(lit)) {
    return lit.toLowerCase();
  }
  // When patterns[0] is a regex template (numbered series like GLI-19 or
  // direct identifier patterns like arXiv IDs and DOIs) and the caller matched
  // a specific name, echo that matched name so the emitted SecID round-trips
  // (#181).
  if (matchedName) {
    return matchedName;
  }
  // Fallback for static listings (Level 2 / index build) where no query name matched
  return node.description.toLowerCase().replace(/\s+/g, "-");
}

export function applyQualifierFilters(
  results: ResultEntry[],
  qualifiers: Record<string, string> | null
): ResultEntry[] | null {
  if (!qualifiers) return results;

  let filtered = results;

  // content_type filter — only URL resolution results carry content_type
  if (qualifiers.content_type) {
    const target = qualifiers.content_type;
    filtered = filtered.filter((r) => {
      if (!("url" in r)) return false;
      return (r as ResolutionResult).content_type === target;
    });
  }

  // parsability filter — only URL resolution results carry parsability
  if (qualifiers.parsability) {
    const target = qualifiers.parsability;
    filtered = filtered.filter((r) => {
      if (!("url" in r)) return false;
      return (r as ResolutionResult).parsability === target;
    });
  }

  // lang filter — keep only URL resolution results matching the requested language
  if (qualifiers.lang) {
    filtered = filtered.filter((r) => {
      if (!("url" in r)) return false;
      const res = r as ResolutionResult;
      // If result has no lang set, it's not lang-aware — keep it
      if (!res.lang) return true;
      return res.lang === qualifiers.lang;
    });
  }

  // If all results (or all ResolutionResults) were filtered out, signal "not found"
  if (filtered.length === 0 && results.length > 0) return null;
  const hasResolution = filtered.some((r) => "url" in r);
  if (!hasResolution && results.some((r) => "url" in r)) return null;
  return filtered;
}

/** Build a not_found response when qualifier filtering removed all results. */
export function qualifierNotFoundResponse(
  query: string,
  results: ResultEntry[],
  qualifiers: Record<string, string>
): ResolveResponse {
  const parts: string[] = [];

  if (qualifiers.content_type) {
    const available = [...new Set(
      results.filter((r): r is ResolutionResult => "url" in r && !!r.content_type)
        .map((r) => r.content_type!)
    )];
    if (!available.includes(qualifiers.content_type)) {
      parts.push(`No results with content_type "${qualifiers.content_type}". Available: ${available.join(", ") || "none declared"}.`);
    }
  }

  if (qualifiers.parsability) {
    const available = [...new Set(
      results.filter((r): r is ResolutionResult => "url" in r && !!r.parsability)
        .map((r) => r.parsability!)
    )];
    if (!available.includes(qualifiers.parsability as NonNullable<ResolutionResult["parsability"]>)) {
      parts.push(`No results with parsability "${qualifiers.parsability}". Available: ${available.join(", ") || "none declared"}.`);
    }
  }

  if (qualifiers.lang) {
    const available = [...new Set(
      results.filter((r): r is ResolutionResult => "url" in r && !!r.lang)
        .map((r) => r.lang!)
    )];
    if (!available.includes(qualifiers.lang)) {
      parts.push(`No results for lang "${qualifiers.lang}". Available: ${available.join(", ") || "none declared"}.`);
    }
  }

  if (parts.length === 0) {
    const active = Object.entries(qualifiers)
      .filter(([k]) => k === "content_type" || k === "parsability" || k === "lang")
      .map(([k, v]) => `${k}="${v}"`)
      .join(", ");
    if (active) {
      parts.push(`No results matched the combined qualifiers (${active}).`);
    }
  }

  parts.push("Remove qualifiers to see all results.");
  return response(query, "not_found", [], parts.join(" "));
}

/** Check if a subpath would have matched children but was skipped due to unavailable lang. */
function buildLangNotFoundMessage(
  children: MatchNode[],
  subpath: string,
  lang: string,
  allowOpen = true
): string | null {
  for (const child of children) {
    if (!nodeMatches(child, subpath, allowOpen)) continue;
    if (child.data.lang && !child.data.lang.available.includes(lang)) {
      return `Language "${lang}" not available. Available: ${child.data.lang.available.join(", ")}. Remove ?lang to use default (${child.data.lang.default}).`;
    }
  }
  return null;
}

function response(
  query: string,
  status: ResolveResponse["status"],
  results: ResultEntry[],
  message?: string
): ResolveResponse {
  const r: ResolveResponse = { secid_query: query, status, results };
  if (message) r.message = message;
  return r;
}
