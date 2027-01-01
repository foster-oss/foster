import { fetchJson, HttpError } from "./http.js";
import type { Ecosystem } from "./types.js";
import { compareVersions, newestMavenRelease } from "./versions.js";

const BASE = "https://packages.ecosyste.ms/api/v1";

const REGISTRY: Record<Ecosystem, string> = {
  npm: "npmjs.org",
  pypi: "pypi.org",
  cargo: "crates.io",
  go: "proxy.golang.org",
  rubygems: "rubygems.org",
  packagist: "packagist.org",
  maven: "repo1.maven.org",
  nuget: "nuget.org",
};

/** The subset of the ecosyste.ms package record that Foster relies on. */
export interface RawAdvisoryPackage {
  ecosystem?: string;
  package_name?: string;
  versions?: { first_patched_version?: string | null; vulnerable_version_range?: string | null }[];
}

export interface RawAdvisory {
  uuid?: string;
  url?: string;
  title?: string;
  severity?: string | null;
  classification?: string | null;
  withdrawn_at?: string | null;
  identifiers?: string[];
  /** Where ecosyste.ms got it: "github" or "osv". */
  source_kind?: string | null;
  packages?: RawAdvisoryPackage[];
}

export interface RawIssueMetadata {
  past_year_issues_count?: number | null;
  past_year_pull_requests_count?: number | null;
  past_year_issues_closed_count?: number | null;
  past_year_pull_requests_closed_count?: number | null;
  past_year_merged_pull_requests_count?: number | null;
}

export interface RawRepoMetadata {
  html_url?: string | null;
  archived?: boolean | null;
  pushed_at?: string | null;
}

export interface RawPackage {
  name: string;
  ecosystem?: string;
  downloads?: number | null;
  downloads_period?: string | null;
  dependent_repos_count?: number | null;
  dependent_packages_count?: number | null;
  latest_release_number?: string | null;
  latest_release_published_at?: string | null;
  repository_url?: string | null;
  maintainers?: unknown[] | null;
  funding_links?: string[] | null;
  status?: string | null;
  critical?: boolean | null;
  registry?: { name?: string } | null;
  advisories?: RawAdvisory[] | null;
  repo_metadata?: RawRepoMetadata | null;
  issue_metadata?: RawIssueMetadata | null;
}

const packageCache = new Map<string, Promise<RawPackage>>();

/** One package record. Cached for the life of the process: guard looks a package up more than once. */
export function getPackage(ecosystem: Ecosystem, name: string): Promise<RawPackage> {
  const url = `${BASE}/registries/${REGISTRY[ecosystem]}/packages/${encodeURIComponent(name)}`;
  let p = packageCache.get(url);
  if (!p) {
    p = fetchJson<RawPackage>(url);
    if (ecosystem === "maven") p = p.then(withCentralLatest);
    // a failure (404, timeout) is not cached, so a retry can still succeed
    p.catch(() => packageCache.delete(url));
    packageCache.set(url, p);
  }
  return p;
}

/** One page of the ecosyste.ms "critical" package set for a registry. Empty array when past the end. */
export async function listCriticalPage(ecosystem: Ecosystem, page: number, perPage = 100): Promise<RawPackage[]> {
  const url = `${BASE}/registries/${REGISTRY[ecosystem]}/packages?critical=true&per_page=${perPage}&page=${page}`;
  return fetchJson<RawPackage[]>(url, { timeoutMs: 120_000, retries: 4 });
}

const PURL_TYPE: Partial<Record<Ecosystem, string>> = { go: "golang", rubygems: "gem", packagist: "composer" };

/** Current records of many packages, 100 per request. Names ecosyste.ms does not know are left out. */
export async function getPackages(ecosystem: Ecosystem, names: string[]): Promise<RawPackage[]> {
  const out: RawPackage[] = [];
  for (let i = 0; i < names.length; i += 100) {
    const purls = names.slice(i, i + 100).map((n) => `pkg:${PURL_TYPE[ecosystem] ?? ecosystem}/${(ecosystem === "maven" ? n.replace(":", "/") : n).replace(/^@/, "%40")}`);
    const found = await fetchJson<RawPackage[]>(`${BASE}/packages/bulk_lookup`, { method: "POST", body: { purls }, timeoutMs: 120_000, retries: 4 });
    out.push(...found.filter((p) => p.registry?.name === REGISTRY[ecosystem]));
  }
  return out;
}

export const nugetIndex = (name: string) => `https://api.nuget.org/v3-flatcontainer/${encodeURIComponent(name.toLowerCase())}/index.json`;

/** Where Maven Central keeps a "group:artifact". */
export const mavenCentral = (name: string) => {
  const [group = "", artifact = ""] = name.split(":");
  return `https://repo1.maven.org/maven2/${group.split(".").map(encodeURIComponent).join("/")}/${encodeURIComponent(artifact)}`;
};

export const mavenPom = (name: string, version: string) => `${mavenCentral(name)}/${encodeURIComponent(version)}/${encodeURIComponent(name.split(":")[1] ?? "")}-${encodeURIComponent(version)}.pom`;

let misses = 0;
let lastMiss = 0;

/** Ask Maven Central. A network that drops its packets costs 20 seconds each time: after five failures in a row it is left alone for a minute. */
async function askCentral(url: string): Promise<string> {
  if (misses >= 5 && Date.now() - lastMiss < 60_000) throw new Error("Maven Central does not answer");
  try {
    const body = await fetchJson<string>(url, { text: true, timeoutMs: 10_000, retries: 1 });
    misses = 0;
    return body;
  } catch (err) {
    if (err instanceof HttpError && err.status === 404) misses = 0;
    else {
      misses++;
      lastMiss = Date.now();
    }
    throw err;
  }
}

/** Is this release on Maven Central? Its list of releases misses a few old ones (xwork 1.2.3). */
export const onMavenCentral = (name: string, version: string): Promise<boolean> => askCentral(mavenPom(name, version)).then(() => true, () => false);

export interface MavenReleases {
  /** Ascending. */
  versions: string[];
  /** When the newest upload happened. */
  updated: string | null;
}

/** An upload named after its build time (dom4j 20040902.021138): it sorts above every real release, for good. */
const BUILD_STAMP = /^(19|20)\d{6}([.-]|$)/;

const centralCache = new Map<string, Promise<MavenReleases | null>>();

/** Every release of a Java package, from Maven Central itself; null when it is not there (Google's repository, a company's own). */
export function mavenReleases(name: string): Promise<MavenReleases | null> {
  let p = centralCache.get(name);
  if (!p) {
    p = askCentral(`${mavenCentral(name)}/maven-metadata.xml`).then(
      (xml) => {
        const all = [...xml.matchAll(/<version>\s*([^<\s]+)\s*<\/version>/g)].map((m) => m[1]!);
        if (!all.length) throw new Error(`no releases in Maven Central's answer for ${name}`); // a proxy's sign-in page
        const named = all.filter((v) => !BUILD_STAMP.test(v));
        // org.json:json has only ever used dates
        const versions = (named.length * 2 >= all.length ? named : all).sort((a, b) => compareVersions(a, b, "maven"));
        const at = /<lastUpdated>(\d{4})(\d\d)(\d\d)/.exec(xml);
        return { versions, updated: at ? `${at[1]}-${at[2]}-${at[3]}T00:00:00.000Z` : null };
      },
      (err) => {
        if (err instanceof HttpError && err.status === 404) return null;
        throw err;
      },
    );
    p.catch(() => centralCache.delete(name));
    centralCache.set(name, p);
  }
  return p;
}

/** ecosyste.ms can name an old build stamp as the newest release of a Java package, or lag behind: take Maven Central's word. */
export async function withCentralLatest(pkg: RawPackage): Promise<RawPackage> {
  const central = await mavenReleases(pkg.name).catch(() => null);
  const newest = central && newestMavenRelease(central.versions);
  if (!newest || newest === pkg.latest_release_number) return pkg;
  return { ...pkg, latest_release_number: newest, latest_release_published_at: central.updated ?? pkg.latest_release_published_at };
}
