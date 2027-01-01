import semver from "semver";
import type { Ecosystem } from "./types.js";

interface Parsed {
  release: number[];
  /** -4 dev, -3 alpha, -2 beta, -1 rc/pre, 0 final, 1 post */
  phase: number;
  phaseNumber: number;
}

const PHASE: Record<string, number> = { dev: -4, alpha: -3, a: -3, beta: -2, b: -2, rc: -1, c: -1, pre: -1, preview: -1, post: 1, rev: 1, r: 1 };

/** Parse PEP 440 / RubyGems / Go style versions: release numbers plus an optional pre/post/dev tag. */
function parse(version: string): Parsed | null {
  const s = version.trim().toLowerCase().replace(/^v(?=\d)/, "").replace(/\+.*$/, "");
  const m = s.match(/^(\d+(?:\.\d+)*)(.*)$/);
  if (!m?.[1]) return null;
  const release = m[1].split(".").map(Number);
  const rest = (m[2] ?? "").replace(/^[.\-_]/, "");
  if (!rest) return { release, phase: 0, phaseNumber: 0 };
  // The leading tag decides ("1.0rc1.post2" sorts as an rc).
  const t = rest.match(/^(preview|alpha|beta|post|pre|rev|dev|rc|a|b|c|r)[.\-_]?(\d*)(?![a-z])/);
  if (t?.[1]) return { release, phase: PHASE[t[1]] ?? 0, phaseNumber: Number(t[2] || 0) };
  // Unknown suffix (platform, build tag): treat as the final release.
  return { release, phase: 0, phaseNumber: 0 };
}

/** NuGet's normalized version for registry lookups: three numbers plus a nonzero revision, no build metadata. */
export function nugetVersion(version: string): string {
  const match = /^(\d+(?:\.\d+){0,3})(-[\w.-]+)?(?:\+[\w.-]+)?$/.exec(version);
  if (!match) return version;
  const [major, minor = 0, patch = 0, revision] = match[1]!.split(".").map(Number);
  return [major, minor, patch, ...(revision ? [revision] : [])].join(".") + (match[2] ?? "").toLowerCase();
}

/**
 * Compare two versions. Uses semver when both parse; otherwise understands release numbers and
 * pre/post-release tags (PEP 440 "2.0.0rc1" < "2.0.0" < "2.0.0.post1", RubyGems "7.1.0.rc1" < "7.1.0").
 * Maven has an order of its own ("1.0.Final" = "1.0", "32.0.0-android" < "32.0.0-jre").
 */
export function compareVersions(a: string, b: string, ecosystem?: Ecosystem): number {
  if (ecosystem === "maven") return compareMavenItems(parseMaven(a), parseMaven(b));
  if (ecosystem === "nuget") {
    a = nugetVersion(a);
    b = nugetVersion(b);
    // Compare all four numbers first, then let semver order the prerelease labels.
    const release = (v: string) => v.split("-", 1)[0]!.split(".").map(Number);
    const order = compareArrays(release(a), release(b));
    if (order) return order;
    a = a.replace(/^([0-9]+\.\d+\.\d+)\.\d+/, "$1");
    b = b.replace(/^([0-9]+\.\d+\.\d+)\.\d+/, "$1");
  }
  if (semver.valid(a) && semver.valid(b)) return semver.compare(a, b);
  const pa = parse(a);
  const pb = parse(b);
  if (!pa || !pb) {
    // Fall back to digit groups for anything unparsable.
    const da = a.split(/[^0-9]+/).filter(Boolean).map(Number);
    const db = b.split(/[^0-9]+/).filter(Boolean).map(Number);
    return compareArrays(da, db);
  }
  return compareArrays(pa.release, pb.release) || Math.sign(pa.phase - pb.phase) || Math.sign(pa.phaseNumber - pb.phaseNumber);
}

function compareArrays(a: number[], b: number[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

/** Maven's ComparableVersion: numbers, qualifiers, and a nested list after each "-" and each digit/letter border. */
type MavenItem = bigint | string | MavenItem[];

const MAVEN_QUALIFIERS = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
const MAVEN_ALIAS: Record<string, string> = { ga: "", final: "", release: "", cr: "rc" };
const MAVEN_SHORT: Record<string, string> = { a: "alpha", b: "beta", m: "milestone" };

const mavenParsed = new Map<string, MavenItem[]>();

/** Parsed once per version: a scan compares every release of a package with every advisory. */
function parseMaven(version: string): MavenItem[] {
  let items = mavenParsed.get(version);
  if (!items) mavenParsed.set(version, (items = parseMavenItems(version.toLowerCase())));
  return items;
}

function parseMavenItems(version: string): MavenItem[] {
  const root: MavenItem[] = [];
  const lists = [root];
  const nest = () => {
    const list: MavenItem[] = [];
    lists.at(-1)!.push(list);
    lists.push(list);
  };
  for (const [part, at] of [...version.matchAll(/\d+|[^\d.-]+|[.-]/g)].map((m) => [m[0], m.index] as const)) {
    const before = version[at - 1];
    if (part === "." || part === "-") {
      if (before === undefined || before === "." || before === "-") lists.at(-1)!.push(0n); // "1..2" is "1.0.2"
      if (part === "-") nest();
      continue;
    }
    if (before !== undefined && before !== "." && before !== "-") nest(); // digit/letter border: "1rc2" is "1-rc-2"
    if (/\d/.test(part)) lists.at(-1)!.push(BigInt(part));
    else {
      const word = (/\d/.test(version[at + part.length] ?? "") && MAVEN_SHORT[part]) || part; // "b2" is "beta-2", "b" is not
      lists.at(-1)!.push(MAVEN_ALIAS[word] ?? word);
    }
  }
  // trailing zeros and empty qualifiers mean nothing: "1.0.0" is "1", "1.0-ga" is "1"
  for (const list of lists.reverse()) {
    for (let i = list.length - 1; i >= 0; i--) {
      const item = list[i]!;
      if (item === 0n || item === "" || (Array.isArray(item) && item.length === 0)) list.splice(i, 1);
      else if (!Array.isArray(item)) break;
    }
  }
  return root;
}

function compareMavenItems(a: MavenItem | undefined, b: MavenItem | undefined): number {
  if (a === undefined) return b === undefined ? 0 : -compareMavenItems(b, undefined);
  if (Array.isArray(a)) {
    if (b !== undefined && !Array.isArray(b)) return typeof b === "string" ? 1 : -1;
    for (let i = 0; i < Math.max(a.length, b?.length ?? 0); i++) {
      const c = compareMavenItems(a[i], b?.[i]);
      if (c) return c;
    }
    return 0;
  }
  if (typeof a === "bigint") return b === undefined ? (a === 0n ? 0 : 1) : typeof b === "bigint" ? (a < b ? -1 : a > b ? 1 : 0) : 1;
  if (b !== undefined && typeof b !== "string") return -1;
  const rank = (q: string) => (MAVEN_QUALIFIERS.includes(q) ? MAVEN_QUALIFIERS.indexOf(q) : MAVEN_QUALIFIERS.length);
  const other = b ?? "";
  return Math.sign(rank(a) - rank(other)) || (rank(a) < MAVEN_QUALIFIERS.length || a === other ? 0 : a < other ? -1 : 1);
}

/** Pre-releases, and builds named after a commit (http4s "1.0-2-1e49ccf"). */
const PRERELEASE = /(^|[\d._-])(alpha|beta|milestone|snapshot|preview|pre|dev|rc|cr|pr|ea|a|b|m)[\d._-]*$|(-\d+-|[.-](?=\d*[a-f]))[\da-f]{7,40}$/i;
export const isMavenPrerelease = (version: string): boolean => PRERELEASE.test(version);

/** The same release built for another platform: guava's -jre and -android, mssql-jdbc's .jre8 and .jre11. */
const PLATFORM = /[.-](android|jre\d*|jdk\d+|hadoop\d+)$/i;
export const mavenPlatform = (version: string): string | undefined => PLATFORM.exec(version)?.[1]?.toLowerCase();
export const withoutPlatform = (version: string): string => version.replace(PLATFORM, "");

export const mavenMajor = (version: string): string | undefined => /^\d+/.exec(version)?.[0];

/** Do two Maven versions have the same number, whatever follows it ("10.0.0-alpha0" and "10.0.0")? */
export function sameMavenNumber(a: string, b: string): boolean {
  const number = (v: string) => /^\d+(\.\d+)*/.exec(v)?.[0];
  const [x, y] = [number(a), number(b)];
  return x !== undefined && y !== undefined && compareVersions(x, y, "maven") === 0;
}

/**
 * Of Maven releases in ascending order, the one to move to: the lowest final one, for the platform in use when there
 * is one. Guava's old releases without a suffix are the JRE build, so "-android" is only for those who have it.
 */
export function pickMavenRelease(ascending: string[], installed: string): string | undefined {
  const final = ascending.filter((v) => !PRERELEASE.test(v));
  return final.find((v) => mavenPlatform(v) === mavenPlatform(installed)) ?? final.find((v) => mavenPlatform(v) !== "android") ?? final[0] ?? ascending[0];
}

/** The newest of Maven releases in ascending order: a pre-release only when there is nothing else. */
export function newestMavenRelease(ascending: string[]): string | undefined {
  return ascending.filter((v) => !PRERELEASE.test(v)).at(-1) ?? ascending.at(-1);
}

/**
 * Does a GitHub-advisory style range (e.g. "<= 2.0.1", ">= 2.0.0, <= 3.0.0", "= 1.2.9")
 * include this version? Returns true when the range cannot be parsed, so callers err on the side of caution.
 */
export function rangeIncludes(range: string | undefined, version: string, ecosystem?: Ecosystem): boolean {
  if (!range) return true;
  const parts = range.split(",").map((s) => s.trim()).filter(Boolean);
  for (const part of parts) {
    const m = part.match(/^(<=|>=|<|>|=|==)?\s*v?([0-9][^\s]*)$/);
    if (!m?.[2]) return true;
    const cmp = compareVersions(version, m[2], ecosystem);
    switch (m[1] ?? "=") {
      case "<=":
        if (!(cmp <= 0)) return false;
        break;
      case ">=":
        if (!(cmp >= 0)) return false;
        break;
      case "<":
        if (!(cmp < 0)) return false;
        break;
      case ">":
        if (!(cmp > 0)) return false;
        break;
      default:
        if (cmp !== 0) return false;
    }
  }
  return true;
}
