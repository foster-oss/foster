import { normalizeSeverity } from "./classify.js";
import { fetchJson, type FetchJsonOptions, mapLimit } from "./http.js";
import type { AdvisorySummary, Dependency, Ecosystem, Severity } from "./types.js";

const OSV = "https://api.osv.dev/v1";
export const OSV_ECOSYSTEM: Record<Ecosystem, string> = {
  npm: "npm",
  pypi: "PyPI",
  cargo: "crates.io",
  go: "Go",
  rubygems: "RubyGems",
  packagist: "Packagist",
  maven: "Maven",
  nuget: "NuGet",
};

interface OsvBatchResponse {
  results: { vulns?: { id: string }[]; next_page_token?: string }[];
}

interface OsvRangeEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
}

export interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  withdrawn?: string;
  database_specific?: { severity?: string; cwe_ids?: string[] };
  affected?: {
    package?: { ecosystem?: string; name?: string };
    ranges?: { type?: string; events?: OsvRangeEvent[] }[];
    versions?: string[];
    database_specific?: { severity?: string; informational?: string };
  }[];
}

/**
 * RustSec notices that are not vulnerabilities ("unmaintained", "unsound", "notice"): maintenance
 * information, which Foster reports from its own index and never blocks on.
 */
export function isInformational(v: Pick<OsvVuln, "affected">): boolean {
  const affected = v.affected ?? [];
  return affected.length > 0 && affected.every((a) => !!a.database_specific?.informational);
}

export interface VulnForDependency {
  advisory: AdvisorySummary;
  /** Versions that fix this vulnerability for this package, from OSV "fixed" events. Empty when no fix exists. */
  fixedVersions: string[];
  /** Highest version known to be affected ("last_affected" events). A newer release is then not affected. */
  lastAffected: string[];
  /** Java: those of `fixedVersions` under a major version the advisory does not mention, between two that it does. */
  betweenLines?: string[];
  isMalware: boolean;
}

/** Control characters, spaces, quotes, backslashes, pipes and brackets are in no registry's names or versions. */
export const plainText = (s: string, maxBytes: number): boolean => Buffer.byteLength(s) <= maxBytes && /^[^\s`"'\\|<>[\]\p{Cc}\p{Cf}\p{Cs}]+$/u.test(s);

/** "^7.0.2", "~> 1.0", "4.x": which version that installs is not known. */
export function isRange(version: string, ecosystem: Ecosystem): boolean {
  // In NuGet, "x" in a prerelease label or build metadata is literal.
  const release = ecosystem === "nuget" ? version.split(/[-+]/, 1)[0]! : version;
  return /[\^~<>=*,\s]/.test(version) || /(^|\.)x(\.|$)/i.test(release);
}

/**
 * Can OSV be asked about this package? A lockfile in a pull request can hold anything, and one entry that OSV refuses
 * (a name over 1,500 bytes) makes it refuse the whole request, and with it the check of every other package.
 */
export const askable = (d: Dependency): boolean => plainText(d.name, 512) && plainText(d.version, 256) && (d.external || !isRange(d.version, d.ecosystem));

/** Answers already fetched in this process, per "ecosystem:name@version". */
const batchCache = new Map<string, string[]>();
const batchKey = (d: Dependency) => `${d.ecosystem}:${d.name}@${d.version}`;

/** OSV answers in pages when a query is large or slow; this many pages is far past any real package. */
const MAX_PAGES = 25;

/**
 * Query OSV for every dependency in batches of up to 1000. Returns vuln ids per dependency index.
 * Answers are remembered for the life of the process, so guard can ask about every package of a
 * command in one request up front and the per-package checks after it need none.
 * Entries that are not `askable` get an empty answer: callers have to say that they were not checked.
 */
export async function queryBatch(deps: readonly Dependency[]): Promise<string[][]> {
  const missing = [...new Map(deps.filter((d) => askable(d) && !batchCache.has(batchKey(d))).map((d) => [batchKey(d), d])).values()];
  // a monorepo lockfile is several batches: sent together, or guard runs out of time
  const chunks = Array.from({ length: Math.ceil(missing.length / 1000) }, (_, n) => missing.slice(n * 1000, (n + 1) * 1000));
  // one batch without an answer is no answer: do not leave the others running, the process would wait for them
  const failed = new AbortController();
  const ask = async (chunk: Dependency[]) => {
    const queries = chunk.map((d) => ({ package: { name: d.name, ecosystem: OSV_ECOSYSTEM[d.ecosystem] }, version: d.version }));
    const ids: string[][] = chunk.map(() => []);
    // Follow next_page_token: a page can be cut short, even empty, and the advisory left out may be the
    // malware report. An answer that never ends is an error (guard says "not checked"), not a clean result.
    let pending: { i: number; token?: string }[] = chunk.map((_, i) => ({ i }));
    for (let page = 0; pending.length; page++) {
      if (page >= MAX_PAGES) throw new Error("OSV did not finish answering (too many result pages)");
      const body = { queries: pending.map((p) => (p.token ? { ...queries[p.i]!, page_token: p.token } : queries[p.i]!)) };
      const res = await fetchJson<OsvBatchResponse>(`${OSV}/querybatch`, { method: "POST", body, timeoutMs: 60_000, signal: failed.signal });
      const more: typeof pending = [];
      res.results.forEach((r, j) => {
        const { i } = pending[j]!;
        ids[i]!.push(...(r.vulns ?? []).map((v) => v.id));
        if (r.next_page_token) more.push({ i, token: r.next_page_token });
      });
      pending = more;
    }
    chunk.forEach((d, i) => batchCache.set(batchKey(d), ids[i]!));
  };
  await mapLimit(chunks, 8, (chunk) =>
    ask(chunk).catch((err) => {
      failed.abort(err);
      throw err;
    }),
  );
  return deps.map((d) => batchCache.get(batchKey(d)) ?? []);
}

const vulnCache = new Map<string, Promise<OsvVuln>>();

export function getVuln(id: string, options: FetchJsonOptions = {}): Promise<OsvVuln> {
  let p = vulnCache.get(id);
  if (!p) {
    p = fetchJson<OsvVuln>(`${OSV}/vulns/${encodeURIComponent(id)}`, options);
    vulnCache.set(id, p);
    p.catch(() => vulnCache.delete(id));
  }
  return p;
}

/** One small request per advisory; a large lockfile has hundreds. */
const DETAIL_REQUESTS = 24;

/**
 * Fetch full records for a set of ids. A record that OSV does not deliver is left out and goes to `lost`, with the
 * reason: it must not take the others with it. A malware report is known by its id alone.
 */
export async function getVulns(ids: Iterable<string>, lost: Map<string, string> = new Map(), options: FetchJsonOptions = {}): Promise<Map<string, OsvVuln>> {
  const found = new Map<string, OsvVuln>();
  let failed = 0;
  await mapLimit([...new Set(ids)], DETAIL_REQUESTS, async (id) => {
    try {
      // a full round without an answer: the rest would only wait as long
      if (failed >= DETAIL_REQUESTS) throw new Error("OSV does not deliver advisory details");
      found.set(id, await getVuln(id, options));
    } catch (err) {
      failed++;
      if (id.startsWith("MAL-")) found.set(id, { id, summary: "known malicious package" });
      else lost.set(id, (err as Error).message);
    }
  });
  return found;
}

const titleOf = (v: OsvVuln, id: string) => v.summary ?? v.details?.split("\n")[0]?.slice(0, 160) ?? id;

function displayId(v: OsvVuln): string {
  if (v.id.startsWith("GHSA-")) return v.id;
  return v.aliases?.find((a) => a.startsWith("GHSA-")) ?? v.id;
}

/**
 * Summarise one OSV vulnerability from the point of view of a single dependency.
 *
 * With `releases` (every release of a Maven package, ascending) the fixes are the newer releases the advisory
 * does not cover, not the version it names: Java advisories often name one that only came out under another
 * name (log4j:log4j "2.0", bcprov-jdk15on "1.78").
 */
export function describeForDependency(v: OsvVuln, dep: Dependency, releases?: string[]): VulnForDependency {
  let fixed: string[] = [];
  let lastAffected: string[] = [];
  let betweenLines: string[] | undefined;
  let severity: Severity = normalizeSeverity(v.database_specific?.severity);
  const installed = stripV(dep.version);
  let open = false;
  for (const aff of affectedFor(v, dep)) {
    if (severity === "UNKNOWN") severity = normalizeSeverity(aff.database_specific?.severity);
    for (const range of releaseRanges(aff)) {
      const end = intervalEndFor(range.events ?? [], installed, dep.ecosystem);
      if (end === "unrelated") continue;
      if (end?.fixed) fixed.push(end.fixed);
      if (end?.last_affected) lastAffected.push(end.last_affected);
      // end === null: the installed version is in an open-ended interval, nothing fixes it on this line.
      if (end === null) open = true;
    }
  }
  // PyPI's records also list versions that lie outside their own ranges (certifi 2019.9.11, range from 2021.5.30):
  // the release that fixes the range is the way out for those too
  if (!open && !fixed.length && !lastAffected.length) {
    const listed = affectedFor(v, dep).filter((aff) => aff.versions?.some((x) => compareVersions(x, installed, dep.ecosystem) === 0));
    const ends = listed.flatMap((aff) => releaseRanges(aff).flatMap((r) => r.events ?? []));
    const later = (end?: string) => (end && compareVersions(end, installed, dep.ecosystem) > 0 ? end : []);
    fixed = ends.flatMap((e) => later(e.fixed));
    lastAffected = ends.flatMap((e) => later(e.last_affected));
  }
  if (releases && coversMaven(v, dep, dep.version)) {
    const order = (a: string, b: string) => compareVersions(a, b, "maven");
    const events = affectedFor(v, dep).flatMap((aff) => releaseRanges(aff).flatMap((r) => r.events ?? []));
    // a beta is only a way out when the advisory names a fix at or below it, or when a beta is what is installed
    const beta = (r: string) => isMavenPrerelease(r) && !isMavenPrerelease(installed) && !events.some((e) => e.fixed !== undefined && order(e.fixed, r) <= 0);
    fixed = releases.filter((r) => order(r, installed) > 0 && !coversMaven(v, dep, r) && !beta(r));
    const starts = events.flatMap((e) => (e.introduced && e.introduced !== "0" ? e.introduced : []));
    const ends = events.flatMap((e) => e.fixed ?? e.last_affected ?? []).sort(order);
    betweenLines = fixed.filter((r) => {
      const end = ends.filter((x) => order(withoutPlatform(x), withoutPlatform(r)) <= 0).at(-1);
      return starts.some((x) => order(x, r) > 0) && (end === undefined || mavenMajor(end) !== mavenMajor(r));
    });
    lastAffected = [];
  }
  const id = displayId(v);
  const isMalware = isMalwareRecord(v, installed);
  return {
    advisory: {
      id,
      url: id.startsWith("GHSA-") ? `https://github.com/advisories/${id}` : `https://osv.dev/vulnerability/${v.id}`,
      severity,
      title: titleOf(v, id),
    },
    fixedVersions: [...new Set(fixed)],
    lastAffected: [...new Set(lastAffected)],
    ...(betweenLines?.length ? { betweenLines } : {}),
    isMalware,
  };
}

const affectedFor = (v: OsvVuln, dep: Dependency) => (v.affected ?? []).filter((aff) => sameName(aff.package?.name, dep));
/** GIT ranges hold commit hashes, not release versions. */
const releaseRanges = (aff: NonNullable<OsvVuln["affected"]>[number]) => (aff.ranges ?? []).filter((r) => !r.type || r.type === "SEMVER" || r.type === "ECOSYSTEM");

/** Does the advisory cover this Maven release? Where there are ranges, OSV's list of versions is made from them, platform builds in the wrong place. */
function coversMaven(v: OsvVuln, dep: Dependency, version: string): boolean {
  return affectedFor(v, dep).some((aff) => {
    const ranges = releaseRanges(aff);
    // compared as versions: Bouncy Castle's "1.81" is listed as "1.81.0"
    if (!ranges.length) return aff.versions?.some((x) => compareVersions(x, version, "maven") === 0);
    return ranges.some((r) => intervalEndFor(r.events ?? [], version, "maven") !== "unrelated") || (mavenPlatform(version) === undefined && aff.versions?.includes(version));
  });
}

/** The advisories that cover each of these Maven releases, also those that say nothing about the installed version. */
export async function mavenCoverage(name: string, releases: string[]): Promise<Map<string, string[]>> {
  const all = (await packageVulns("maven", name)).filter((v) => !v.withdrawn);
  const dep: Dependency = { ecosystem: "maven", name, version: "0", direct: true, source: "osv" };
  return new Map(releases.map((r) => [r, all.filter((v) => coversMaven(v, dep, r)).map(displayId)]));
}

/**
 * The one release to move to: none of the fixable advisories covers it (the highest of their separate fixes may be
 * vulnerable on its own line). Where there is a choice: a final release for the platform in use, not on a line the
 * advisories skip (Spring Boot 3.0.0 is not listed because that line is out of support, not because it is fixed), and
 * without vulnerabilities of its own (`coverage`), except those that no release fixes (`unfixed`).
 */
export function mavenFix(vulns: VulnForDependency[], releases: string[], installed: string, coverage?: Map<string, string[]>, unfixed = vulns.filter((v) => !v.fixedVersions.length).map((v) => v.advisory.id)): string | undefined {
  const fixable = vulns.filter((v) => v.fixedVersions.length).map((v) => ({ fixed: new Set(v.fixedVersions), between: new Set(v.betweenLines) }));
  if (!fixable.length) return undefined;
  const open = new Set(unfixed);
  const platform = mavenPlatform(installed.replace(/-preview$/i, ""));
  let left = releases.filter((r) => compareVersions(r, installed, "maven") > 0 && fixable.every((v) => v.fixed.has(r)));
  const prefer = (want: (r: string) => boolean) => {
    const some = left.filter(want);
    if (some.length) left = some;
  };
  if (!isMavenPrerelease(installed) || platform) prefer((r) => !isMavenPrerelease(r));
  prefer((r) => mavenPlatform(r) === platform);
  prefer((r) => !fixable.some((v) => v.between.has(r)));
  prefer((r) => !coverage?.get(r)?.some((id) => !open.has(id)));
  return pickMavenRelease(left, installed);
}

/** The patched release for another platform: OSV sorts mssql-jdbc's "12.8.2.jre8" below the fix, "12.8.2.jre11". */
export function isPatchedBuild(v: OsvVuln, dep: Dependency): boolean {
  return dep.ecosystem === "maven" && mavenPlatform(dep.version) !== undefined && affectedFor(v, dep).length > 0 && !coversMaven(v, dep, dep.version);
}

/** The fixes an advisory names for this package, released under its name or not. */
export function namedFixes(v: OsvVuln, dep: Dependency): string[] {
  return affectedFor(v, dep).flatMap((aff) => releaseRanges(aff).flatMap((r) => (r.events ?? []).flatMap((e) => e.fixed ?? [])));
}

function stripV(version: string): string {
  return version.replace(/^v(?=\d)/, "");
}

/**
 * OSV ranges are lists of intervals: introduced → fixed / last_affected, possibly several per
 * range (one per release line). Return the end of the interval that contains the installed
 * version: { fixed } or { last_affected }, null when that interval is open-ended (no fix), or
 * "unrelated" when no interval contains it.
 */
export function intervalEndFor(events: OsvRangeEvent[], installed: string, ecosystem?: Ecosystem): { fixed?: string; last_affected?: string } | null | "unrelated" {
  let start: string | null = null;
  const maven = ecosystem === "maven";
  const plain = (v: string) => (maven ? withoutPlatform(stripV(v)) : stripV(v));
  const cmp = (a: string, b: string) => compareVersions(plain(a), plain(b), ecosystem);
  // 10.0.0-alpha0 sorts below "introduced: 10.0.0", but it is no way out of the 9.x line
  const reached = (from: string) => from === "0" || cmp(installed, from) >= 0 || (maven && sameMavenNumber(installed, from));
  for (const ev of events) {
    if (ev.introduced !== undefined) {
      start = ev.introduced;
      continue;
    }
    if (start === null) continue;
    const afterStart = reached(start);
    if (ev.fixed !== undefined) {
      if (afterStart && cmp(installed, ev.fixed) < 0) return { fixed: ev.fixed };
      start = null;
    } else if (ev.last_affected !== undefined) {
      if (afterStart && cmp(installed, ev.last_affected) <= 0) return { last_affected: ev.last_affected };
      start = null;
    }
  }
  if (start !== null && reached(start)) return null;
  return "unrelated";
}

/** Advisories about hijacked or sabotaged releases: the answer is "avoid that version", not a patch. */
export const MALWARE_TITLE = /malicious|malware|compromised|hijack|embedded .*(code|payload)|protestware|sabotage/i;

/**
 * How GitHub and the OpenSSF malicious-packages database title malware reports: "Malicious code in x",
 * "Embedded malware in x", "x is malware". Stricter than MALWARE_TITLE, so that an ordinary
 * vulnerability ("session hijacking", "lets an attacker inject malicious code into ...") is not
 * mistaken for a malicious release.
 */
const MALWARE_REPORT =
  /\b(embedded )?(malicious (code|package|version|release|payload)s?|malware|protestware) in\b|\bis (a )?malware\b|\bcontain(s|ed)? (a )?(malware|malicious (code|crypto ?miner|payload|version))\b|^malware\b|\bcompromised (package|version|release)s?\b|\bmalicious (version|release)s? (caus|of|with|publish)/i;

/** How older PyPI and crates.io records say that the whole package was malware. PyPI's often have no summary, only details. */
const MALWARE_PACKAGE = /^`[\w-]+` was removed from crates\.io (for|due to) [\w ]*\bmalicious (code|dependency)\b|^malicious package\.|\btyposquatting malware\b|\bexfiltrates\b.{0,60}\bhard-?coded\b/i;

/** The same for some releases of a real package. */
const BACKDOORED_RELEASE =
  /^(?!.*without this backdoor).*(\bcode([- ](execution|injection))? backdoor\b|^backdoor in [\w.-]+$|\bcompromised, malicious releases? made\b|\bwas taken over via user account compromise\b|\bcredential-stealing code\b|\bcontaining malware\b|\bwas removed from crates\.io (for|due to) [\w ]*\bmalicious (code|dependency)\b)/i;

/**
 * Records that match releases they are not about: marcador restarted its numbering after 0.17, and bit-flags
 * was registered again by someone else. Ordinary advisories for Foster, not malware reports.
 */
const NOT_THESE_RELEASES = new Set(["GHSA-57qv-h9m7-jxfg", "PYSEC-2022-185", "RUSTSEC-2023-0124"]);

type ReportText = Pick<OsvVuln, "summary" | "details">;
const reportText = (v: ReportText) => v.summary || (v.details ?? "").trim().split("\n")[0]!;

/**
 * The hijacked release of a record that names one but no end (deep-translator: everything since 1.8.5), as
 * PyPI's often do: later releases are clean. "0" when it names no release either; undefined for other records.
 */
export function openHijack(v: ReportText & Pick<OsvVuln, "affected">): string | undefined {
  const text = reportText(v);
  if (MALWARE_PACKAGE.test(text) || !BACKDOORED_RELEASE.test(text)) return undefined;
  const from = (v.affected ?? []).flatMap((a) => a.ranges ?? []).filter((r) => r.type !== "GIT").map((r) => r.events?.at(-1)?.introduced).find((x) => x !== undefined);
  return from?.replace(/-0$/, "").replace(/^0\.0\.0$/, "0"); // RustSec writes "0.3.10-0" for 0.3.10
}

/** Is this OSV record a malware report (a malicious package or a hijacked release, `version` when known) rather than a vulnerability? */
export function isMalwareRecord(v: Pick<OsvVuln, "id" | "aliases" | "summary" | "details" | "affected"> & { database_specific?: OsvVuln["database_specific"] }, version?: string): boolean {
  if (NOT_THESE_RELEASES.has(v.id)) return false;
  // CWE-506: Embedded Malicious Code
  if (v.database_specific?.cwe_ids?.includes("CWE-506")) return true;
  if (v.id.startsWith("MAL-") || (v.aliases ?? []).some((a) => a.startsWith("MAL-")) || MALWARE_REPORT.test(v.summary ?? "")) return true;
  const text = reportText(v);
  if (MALWARE_PACKAGE.test(text)) return true;
  const open = openHijack(v);
  return BACKDOORED_RELEASE.test(text) && (open === undefined || (version !== undefined && compareVersions(open, version) === 0));
}

export interface MalwareReport {
  id: string;
  url: string;
  title: string;
  /** Every release is malicious (the report starts at version 0), not just some hijacked versions. */
  wholePackage: boolean;
  /** The malicious releases, when the report lists them. */
  versions?: string[];
}

/**
 * Known malware reports for a package (OSV, which includes the OpenSSF malicious-packages database
 * and GitHub's malware advisories). With a version, only reports that cover that version.
 */
export async function malwareReports(ecosystem: Ecosystem, name: string, version?: string): Promise<MalwareReport[]> {
  const vulns = await packageVulns(ecosystem, name, version);
  const dep: Dependency = { ecosystem, name, version: version ?? "0", direct: true, source: "guard" };
  const reports = vulns
    .filter((v) => !v.withdrawn && isMalwareRecord(v, version))
    .map((v) => {
      const id = v.id.startsWith("MAL-") ? v.id : (v.aliases?.find((a) => a.startsWith("MAL-")) ?? displayId(v));
      const wholePackage = (v.affected ?? []).some(
        (a) => sameName(a.package?.name, dep) && (a.ranges ?? []).some((r) => /^0(\.0\.0-0)?$/.test(r.events?.[0]?.introduced ?? "")),
      );
      return { id, url: `https://osv.dev/vulnerability/${v.id}`, title: titleOf(v, id), wholePackage, versions: (v.affected ?? []).filter((a) => sameName(a.package?.name, dep)).flatMap((a) => a.versions ?? []) };
    });
  return [...new Map(reports.map((r) => [r.id, r])).values()]; // PyPI's copy of a GitHub advisory has the same id here
}

/** Every advisory OSV has for a package, or for one version of it. */
async function packageVulns(ecosystem: Ecosystem, name: string, version?: string): Promise<OsvVuln[]> {
  const body = { package: { name, ecosystem: OSV_ECOSYSTEM[ecosystem] }, ...(version ? { version } : {}) };
  const vulns: OsvVuln[] = [];
  let token: string | undefined;
  let page = 0;
  do {
    if (page++ >= MAX_PAGES) throw new Error("OSV did not finish answering (too many result pages)");
    const res = await fetchJson<{ vulns?: OsvVuln[]; next_page_token?: string }>(`${OSV}/query`, { method: "POST", body: token ? { ...body, page_token: token } : body, timeoutMs: 15_000, retries: 1 });
    vulns.push(...(res.vulns ?? []));
    token = res.next_page_token;
  } while (token);
  return vulns;
}

export { compareVersions } from "./versions.js";
import { compareVersions, isMavenPrerelease, mavenPlatform, pickMavenRelease, mavenMajor, sameMavenNumber, withoutPlatform } from "./versions.js";

/**
 * Is there a release newer than every "last_affected" bound? Then upgrading fixes the advisory,
 * even though OSV records no explicit "fixed" event.
 */
export function newerReleaseEscapes(v: VulnForDependency, latest: string | null | undefined, ecosystem?: Ecosystem): boolean {
  if (!latest || v.lastAffected.length === 0 || v.fixedVersions.length > 0) return false;
  return v.lastAffected.every((la) => compareVersions(latest, la, ecosystem) > 0);
}

function sameName(name: string | undefined, dep: Dependency): boolean {
  if (!name) return false;
  if (dep.ecosystem === "pypi") return normalizePyName(name) === normalizePyName(dep.name);
  if (dep.ecosystem === "nuget") return name.toLowerCase() === dep.name.toLowerCase();
  return name === dep.name;
}

export function normalizePyName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, "-");
}

/**
 * The lowest fixed version above the installed one. OSV lists one "fixed" event per release line
 * (e.g. 8.5.52 and 9.6.33), so the nearest fix above the installed version is the relevant one.
 */
export function lowestFixAbove(dep: Dependency, fixedVersions: string[]): string | undefined {
  if (fixedVersions.length === 0) return undefined;
  const installed = dep.version.replace(/^v(?=\d)/, "");
  const above = fixedVersions
    .filter((f) => compareVersions(f.replace(/^v(?=\d)/, ""), installed, dep.ecosystem) > 0)
    .sort((a, b) => compareVersions(a.replace(/^v(?=\d)/, ""), b.replace(/^v(?=\d)/, ""), dep.ecosystem));
  // Never suggest a fix below the installed version: that would be a downgrade.
  return above[0];
}

export interface LockedMalware {
  dependency: Dependency;
  report: MalwareReport;
}

/**
 * Known malware among locked dependencies: one OSV batch query for all of them, then the details
 * of the advisories found (cached), keeping only malware reports. `lost`: see getVulns.
 */
export async function lockfileMalware(deps: Dependency[], lost?: Map<string, string>): Promise<LockedMalware[]> {
  if (deps.length === 0) return [];
  const ids = await queryBatch(deps);
  // short: an install is waiting, and what OSV does deliver has to be used before guard's time is up
  const details = await getVulns(ids.flat(), lost, { timeoutMs: 8_000, retries: 1 });
  const out: LockedMalware[] = [];
  deps.forEach((dep, i) => {
    for (const id of ids[i] ?? []) {
      const v = details.get(id);
      if (!v || v.withdrawn || !isMalwareRecord(v, dep.version)) continue;
      const mal = v.id.startsWith("MAL-") ? v.id : (v.aliases?.find((a) => a.startsWith("MAL-")) ?? displayId(v));
      out.push({ dependency: dep, report: { id: mal, url: `https://osv.dev/vulnerability/${v.id}`, title: titleOf(v, mal), wholePackage: false } });
    }
  });
  return out;
}
