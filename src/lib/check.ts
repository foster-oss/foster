import { alternativesFor, type AlternativeSet } from "./replacements.js";
import { toOrphanRecord } from "./classify.js";
import { findPatch, indexKey, loadRegistry } from "./data.js";
import { getPackage, mavenPom, nugetIndex } from "./ecosystems.js";
import { fetchJson, HttpError } from "./http.js";
import { nugetVersion } from "./versions.js";
import { malwareReports } from "./osv.js";
import { analyzeDependencies } from "./scan.js";
import type { Ecosystem, Finding, OrphanRecord, PatchEntry } from "./types.js";

export interface CheckResult {
  ecosystem: Ecosystem;
  name: string;
  version?: string;
  record: OrphanRecord | null;
  /** Findings for the given version (only when a version was supplied). */
  findings: Finding[];
  patch?: PatchEntry;
  notFound: boolean;
  /** Maintained replacements (npm only). */
  alternatives?: AlternativeSet;
  /** What could not be looked up. */
  warnings?: string[];
  /** Why OSV's answer about this version is missing or not complete: no finding then does not mean that there is none. */
  osvFailed?: string;
}

/** Parse "name", "name@1.2.3" or "@scope/name@1.2.3", and Java's "group:artifact:1.2.3". */
export function parseSpec(spec: string, ecosystem?: Ecosystem): { name: string; version?: string } {
  const java = ecosystem === "maven" && /^([^:@]+:[^:@]+):([^:@]+)$/.exec(spec);
  if (java) return { name: java[1]!, version: java[2] };
  const at = spec.lastIndexOf("@");
  if (at > 0) return { name: spec.slice(0, at), version: spec.slice(at + 1) || undefined };
  return { name: spec };
}

/** Live check of one package: maintenance status, unpatched advisories and Foster patches. */
export async function checkPackage(ecosystem: Ecosystem, name: string, version?: string, opts: { includeStaged?: boolean } = {}): Promise<CheckResult> {
  let record: OrphanRecord | null = null;
  let notFound = false;
  try {
    record = toOrphanRecord(await getPackage(ecosystem, name), ecosystem);
    // ecosyste.ms ignores case, Maven Central does not
    if (ecosystem === "maven" && record.name !== name) notFound = true;
  } catch (err) {
    if (err instanceof HttpError && err.status === 404) notFound = true;
    else throw err;
  }
  let findings: Finding[] = [];
  let patch: PatchEntry | undefined;
  const warnings: string[] = [];
  let osvFailed: string | undefined;
  if (version) {
    const dep = { ecosystem, name, version, direct: true, source: "cli" };
    const records = new Map(record && !notFound ? [[indexKey(ecosystem, name), record] as const] : []);
    findings = await analyzeDependencies([dep], { includeStaged: opts.includeStaged, deep: false, records, onOsvFailure: (why) => (osvFailed = why) }, warnings);
    patch = findPatch(await loadRegistry(), dep, opts.includeStaged);
  }
  return { ecosystem, name, version, record, findings, patch, notFound, alternatives: alternativesFor(ecosystem, name), ...(warnings.length ? { warnings } : {}), ...(osvFailed ? { osvFailed } : {}) };
}

/** The line `check` ends with when it found nothing. */
export const nothingFound = ({ osvFailed }: CheckResult, spec: string): string => (osvFailed ? `${spec}: could not be checked for vulnerabilities.` : `${spec}: no known vulnerabilities.`);

/** Why a Java package may be "not found" although it exists. `similar` is the name that differs only in case. */
export function notFoundHint(ecosystem: Ecosystem, name: string, similar?: string): string {
  if (ecosystem !== "maven") return "";
  if (similar) return ` Did you mean ${similar}? Upper and lower case matter in Java package names.`;
  return /^[^:]+:[^:]+$/.test(name) ? " Foster looks at Maven Central only, not at Google's or a company's own repository." : " Java packages are named group:artifact, e.g. org.apache.logging.log4j:log4j-core.";
}

/**
 * What `check` says about known malware: with no version a package check looks at the latest release
 * only, and a package taken down for malware (crossenv) or hijacked in a few releases (ua-parser-js)
 * would read as merely unmaintained. Asks OSV about the package as a whole; null when nothing is known
 * or the lookup fails (it fails open, like every other lookup, with a warning).
 */
export async function malwareNotice(ecosystem: Ecosystem, name: string, version: string | undefined, findings: Finding[], warnings: string[]): Promise<string | null> {
  if (findings.some((f) => f.kind === "malicious")) return null;
  const reports = await malwareReports(ecosystem, name, version).catch((err: Error) => {
    if (!version) warnings.push(`could not ask OSV about known malware: ${err.message}`); // with a version, the lookup of its advisories covers it
    return [];
  });
  if (reports.length === 0) return null;
  const list = reports.slice(0, 3).map((r) => `${r.id} (${r.url})`).join(", ");
  if (version || reports.some((r) => r.wholePackage))
    return `MALWARE: ${name}${version ? `@${version}` : ""} (${ecosystem}) is known malware: ${list}. Do not install it; if it is installed, remove it and rotate the credentials and tokens this machine holds.`;
  return `MALWARE: some releases of ${name} (${ecosystem}) were malicious: ${list}. Check the exact version before you install or keep it.`;
}

/** For a version nobody could confirm: the registry did not answer. Foster does not ask Packagist. */
export const unconfirmed = (ecosystem: Ecosystem, version: string): string[] => (ecosystem === "packagist" ? [] : [`could not ask the ${ecosystem} registry whether version ${version} exists`]);

const PATIENT = { timeoutMs: 10_000, retries: 1 };
const e = encodeURIComponent;
const npmPath = (name: string) => (name.startsWith("@") ? `@${e(name.slice(1))}` : e(name));
const goPath = (name: string) => name.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`);

/**
 * Does this exact version exist on the registry? `check x@99.0.0` must not read as "no known
 * vulnerability" for a version nobody can install. null when the registry cannot say (or is not asked).
 */
export async function versionExists(ecosystem: Ecosystem, name: string, version: string, wait = PATIENT): Promise<boolean | null> {
  const npmName = npmPath(name);
  const url: Partial<Record<Ecosystem, string>> = {
    npm: `https://registry.npmjs.org/${npmName}/${e(version)}`,
    pypi: `https://pypi.org/pypi/${e(name)}/${e(version)}/json`,
    cargo: `https://crates.io/api/v1/crates/${e(name)}/${e(version)}`,
    rubygems: `https://rubygems.org/api/v2/rubygems/${e(name)}/versions/${e(version)}.json`,
    go: `https://proxy.golang.org/${goPath(name)}/@v/${e(version)}.info`,
    maven: mavenPom(name, version),
    nuget: nugetIndex(name),
  };
  const target = url[ecosystem];
  if (!target || !/^[\w.+-]+$/.test(version)) return target ? false : null;
  try {
    if (ecosystem === "nuget") {
      const { versions } = await fetchJson<{ versions: string[] }>(target, wait);
      return versions.includes(nugetVersion(version));
    }
    await fetchJson(target, { ...wait, text: true });
    return true;
  } catch (err) {
    if (err instanceof HttpError && (err.status === 404 || err.status === 410)) return false;
    return null;
  }
}

/**
 * The registry's own newest release when `version` is no longer on it; null when it still is, or nobody can say.
 * ecosyste.ms can name a hijacked release as the latest for months after its removal (arrayref 0.3.10).
 */
export async function newestIfRemoved(ecosystem: Ecosystem, name: string, version: string, wait = PATIENT): Promise<string | null> {
  if ((await versionExists(ecosystem, name, version, wait)) !== false) return null;
  const sources: Partial<Record<Ecosystem, [url: string, read: (body: any) => unknown]>> = {
    npm: [`https://registry.npmjs.org/${npmPath(name)}/latest`, (b) => b.version],
    pypi: [`https://pypi.org/pypi/${e(name)}/json`, (b) => b.info?.version],
    cargo: [`https://crates.io/api/v1/crates/${e(name)}`, (b) => b.crate?.max_stable_version ?? b.crate?.max_version],
    rubygems: [`https://rubygems.org/api/v1/versions/${e(name)}/latest.json`, (b) => b.version],
    go: [`https://proxy.golang.org/${goPath(name)}/@latest`, (b) => b.Version],
  };
  const source = sources[ecosystem];
  if (!source) return null;
  const newest = await fetchJson(source[0], wait).then(source[1], () => null);
  return typeof newest === "string" && /\d/.test(newest) && newest !== version ? newest : null;
}
