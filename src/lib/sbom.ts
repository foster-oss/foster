import { depKey } from "./data.js";
import { type DepGraph, introducedBy, nodeName } from "./graph.js";
import { readText } from "./lockfile.js";
import { isRange, normalizePyName, plainText } from "./osv.js";
import type { Dependency, Ecosystem } from "./types.js";

/**
 * Read dependencies from a Software Bill of Materials: CycloneDX JSON (components[].purl)
 * or SPDX JSON (packages[].externalRefs[] of type purl). Package URLs (purl) carry the
 * ecosystem, name and version, so any tool that emits an SBOM can feed Foster.
 */

const PURL_TYPE: Record<string, Ecosystem> = {
  npm: "npm",
  pypi: "pypi",
  cargo: "cargo",
  golang: "go",
  gem: "rubygems",
  composer: "packagist",
  maven: "maven",
  nuget: "nuget",
};

export interface SbomRead {
  format: "cyclonedx" | "spdx";
  dependencies: Dependency[];
  /** purl types Foster does not cover yet (e.g. hex), with counts. */
  skipped: Record<string, number>;
  /**
   * Packages of a covered type that the SBOM lists without an exact version, with counts: GitHub's does for most Java
   * ones, and writes the range of the manifest ("^7.0.2") when a repository has no lockfile.
   */
  unversioned: Record<string, number>;
}

/** Parse a purl such as pkg:npm/%40scope/name@1.2.3 or pkg:golang/github.com/a/b@v1.0.0. Java names come out as group:artifact. */
export function parsePurl(purl: string): { type: string; name: string; version?: string } | null {
  // The name may start with an unencoded npm scope ("pkg:npm/@babel/core@7.22.5").
  const m = purl.match(/^pkg:([a-zA-Z0-9.+-]+)\/(@?[^@?#]+)(?:@([^?#]+))?/);
  if (!m?.[1] || !m[2]) return null;
  try {
    const type = m[1].toLowerCase();
    const name = m[2].split("/").map(decodeURIComponent).join(type === "maven" ? ":" : "/").trim();
    const version = (m[3] && decodeURIComponent(m[3]).trim()) || undefined;
    return { type, name, version };
  } catch {
    return null; // malformed percent-encoding
  }
}

export function readSbom(path: string): SbomRead {
  const doc = JSON.parse(readText(path)) as Record<string, unknown>;
  const purls: string[] = [];
  // Element id (CycloneDX bom-ref, SPDX SPDXID) → purl, and who depends on whom, when the SBOM records it.
  const purlOf = new Map<string, string>();
  const dependsOn: [string, string][] = [];
  const top = new Set<string>(); // the element(s) the SBOM describes: the project itself
  let format: SbomRead["format"];
  if (doc.bomFormat === "CycloneDX" || Array.isArray(doc.components)) {
    format = "cyclonedx";
    type Component = { purl?: string; "bom-ref"?: string; components?: unknown[] };
    const walk = (components: unknown) => {
      for (const c of (components as Component[] | undefined) ?? []) {
        if (c.purl) purls.push(c.purl);
        if (c.purl && c["bom-ref"]) purlOf.set(c["bom-ref"], c.purl);
        if (c.components) walk(c.components);
      }
    };
    walk(doc.components);
    const described = (doc.metadata as { component?: Component } | undefined)?.component;
    const root = described?.["bom-ref"];
    if (root) top.add(root);
    if (root && described.purl) purlOf.set(root, described.purl);
    for (const d of (doc.dependencies as { ref?: string; dependsOn?: string[] }[] | undefined) ?? []) {
      for (const to of d.dependsOn ?? []) if (d.ref) dependsOn.push([d.ref, to]);
    }
  } else if (typeof doc.spdxVersion === "string" || Array.isArray(doc.packages)) {
    format = "spdx";
    type Pkg = { SPDXID?: string; externalRefs?: { referenceType?: string; referenceLocator?: string }[] };
    type Rel = { spdxElementId?: string; relationshipType?: string; relatedSpdxElement?: string };
    const packages = (doc.packages as Pkg[] | undefined) ?? [];
    const relationships = (doc.relationships as Rel[] | undefined) ?? [];
    for (const id of (doc.documentDescribes as string[] | undefined) ?? []) top.add(id);
    for (const r of relationships) if (r.relationshipType === "DESCRIBES" && r.relatedSpdxElement) top.add(r.relatedSpdxElement);
    for (const p of packages) {
      // the project itself; an SBOM that "describes" several packages may just list all of them
      const project = top.size === 1 && packages.length > 1 && top.has(p.SPDXID ?? "");
      for (const ref of p.externalRefs ?? []) {
        if (ref.referenceType === "purl" && ref.referenceLocator) {
          if (!project) purls.push(ref.referenceLocator);
          if (p.SPDXID) purlOf.set(p.SPDXID, ref.referenceLocator);
        }
      }
    }
    for (const r of relationships) {
      if (!r.spdxElementId || !r.relatedSpdxElement) continue;
      if (r.relationshipType === "DEPENDS_ON") dependsOn.push([r.spdxElementId, r.relatedSpdxElement]);
      else if (/^(\w+_)?DEPENDENCY_OF$/.test(r.relationshipType ?? "")) dependsOn.push([r.relatedSpdxElement, r.spdxElementId]);
    }
  } else {
    throw new Error(`${path} is not a CycloneDX or SPDX JSON document`);
  }

  const dependencies: Dependency[] = [];
  const skipped: Record<string, number> = {};
  const unversioned: Record<string, number> = {};
  // Keep the first spelling of each package for "via", even when another component uses a different case.
  const names = new Map<string, string>();
  for (const purl of purls) {
    const p = parsePurl(purl);
    if (!p) {
      skipped["unreadable purl"] = (skipped["unreadable purl"] ?? 0) + 1;
      continue;
    }
    const ecosystem = PURL_TYPE[p.type];
    if (!p.version || (ecosystem && isRange(p.version, ecosystem))) {
      if (ecosystem) unversioned[ecosystem] = (unversioned[ecosystem] ?? 0) + 1;
      continue;
    }
    if (!ecosystem) {
      skipped[p.type] = (skipped[p.type] ?? 0) + 1;
      continue;
    }
    const name = ecosystem === "pypi" ? normalizePyName(p.name) : p.name;
    const key = depKey({ ecosystem, name, version: p.version });
    if (names.has(key)) continue;
    names.set(key, name);
    dependencies.push({ ecosystem, name, version: p.version, direct: true, source: path.replace(/^.*[\\/]/, "") });
  }
  markDirect(dependencies, purlOf, dependsOn, top, names);
  return { format, dependencies, skipped, unversioned };
}

/** With a dependency graph and a known root, mark only the root's own dependencies as direct and name the rest's "via". */
function markDirect(deps: Dependency[], purlOf: Map<string, string>, dependsOn: [string, string][], top: Set<string>, names: Map<string, string>): void {
  if (top.size === 0 || dependsOn.length === 0) return; // no graph: everything stays direct, as before
  const keyOfId = (id: string): string | undefined => {
    const p = parsePurl(purlOf.get(id) ?? "");
    const ecosystem = p && PURL_TYPE[p.type];
    if (!p?.version || !ecosystem) return undefined;
    const key = depKey({ ecosystem, name: p.name, version: p.version });
    // A package listed with a version range can still bring in an exact version.
    if (!names.has(key)) names.set(key, ecosystem === "pypi" ? normalizePyName(p.name) : p.name);
    return key;
  };
  // A multi-module Java build: the root depends on its own modules (same group and version), and only they on libraries.
  const module = (id: string) => /^pkg:maven\/([^/]+)\/[^@]+@([^?#]+)/.exec(purlOf.get(id) ?? "");
  const modules = new Set<string>();
  for (const id of top) {
    // this also visits the ones added on the way
    const own = module(id);
    if (!own || !(modules.has(id) || /[?&](type=pom|project_path=)/.test(purlOf.get(id)!))) continue;
    for (const [from, to] of dependsOn) {
      const m = from === id ? module(to) : null;
      if (m && m[2] === own[2] && `${m[1]}.`.startsWith(`${own[1]}.`)) modules.add(to), top.add(to);
    }
  }
  const graph: DepGraph = { edges: new Map(), roots: new Set() };
  for (const [from, to] of dependsOn) {
    const toKey = top.has(to) ? undefined : keyOfId(to);
    if (!toKey) continue;
    if (top.has(from)) graph.roots!.add(toKey);
    else {
      const fromKey = keyOfId(from);
      if (!fromKey) continue;
      let set = graph.edges.get(fromKey);
      if (!set) graph.edges.set(fromKey, (set = new Set()));
      set.add(toKey);
    }
  }
  if (graph.roots!.size === 0) return;
  // Keep one display name per parent, but check every version's spelling for collisions.
  const parents = new Map<string, string>();
  const keysByName = new Map<string, Set<string>>();
  for (const [root, name] of names) {
    if (!graph.roots!.has(root)) continue;
    const key = nodeName(root);
    if (!parents.has(key)) parents.set(key, name);
    let keys = keysByName.get(name);
    if (!keys) keysByName.set(name, (keys = new Set()));
    keys.add(key);
  }
  const via = introducedBy(graph, graph.roots!);
  for (const id of modules) if (keyOfId(id)) graph.roots!.add(keyOfId(id)!);
  for (const d of deps) {
    const key = depKey(d);
    d.direct = graph.roots!.has(key);
    const by = d.direct ? undefined : via.get(key);
    if (by?.size) {
      const keys = [...by];
      d.via = [...new Set(keys.map((k) => parents.get(k)!))].sort();
      if (d.via.some((name) => keysByName.get(name)!.size > 1)) d.viaKeys = keys.filter((k) => plainText(parents.get(k)!, 512)).sort();
    }
  }
}
