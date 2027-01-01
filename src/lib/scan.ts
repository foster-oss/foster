import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, statSync, type Dirent } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { readSbom } from "./sbom.js";
import { maxSeverity, toOrphanRecord } from "./classify.js";
import { depKey, findPatch, indexByName, indexKey, loadOrphanIndex, loadRegistry, notInIndex, viaKey, type PatchRegistry } from "./data.js";
import { getPackage, mavenReleases, onMavenCentral } from "./ecosystems.js";
import { mapLimit } from "./http.js";
import { findIgnoreRule, loadIgnoreRules, type IgnoreRule } from "./ignore.js";
import { decodeText, detectLockfiles, isFile, mergeInto, parseGradleLock, readDependencies, readRequirements, readText, unpinned } from "./lockfile.js";
import { askable, describeForDependency, isInformational, isMalwareRecord, isPatchedBuild, getVulns, namedFixes, openHijack, lowestFixAbove, mavenCoverage, mavenFix, newerReleaseEscapes, plainText, queryBatch, type OsvVuln, type VulnForDependency } from "./osv.js";
import { compareVersions, rangeIncludes } from "./versions.js";
import { alternativesFor } from "./replacements.js";
import type { AdvisorySummary, Dependency, Ecosystem, Finding, FindingSummary, IgnoredAdvisory, MaintenanceStatus, OrphanRecord, ScanResult, Severity } from "./types.js";

export interface ScanOptions {
  /** Use only data bundled with this release: no OSV, no ecosyste.ms, no remote registry. */
  offline?: boolean;
  includeStaged?: boolean;
  /** Look up maintenance status live for vulnerable packages missing from the index. Default true. */
  deep?: boolean;
  /** Maximum live ecosyste.ms lookups per scan. */
  deepLimit?: number;
  registryFile?: string;
  indexFile?: string;
  /** Maintenance records already known to the caller (key: "ecosystem:name"); they take precedence over the index. */
  records?: Map<string, OrphanRecord>;
  /** Called when OSV did not answer in full: "nothing found" then says nothing. */
  onOsvFailure?: (why: string) => void;
  /** Also scan lockfiles in subfolders (monorepos), skipping node_modules, vendor, target, etc. */
  recursive?: boolean;
  /** Only check dependencies added or changed since this git ref (e.g. the base of a pull request). */
  since?: string;
  /** Advisories to leave out. scanProject and scanSbom read them from the project's `.foster.json`. */
  ignore?: IgnoreRule[];
}

const KIND_ORDER: Finding["kind"][] = ["malicious", "patch-available", "orphaned-vulnerable", "unpatched-vulnerable", "upgrade-available", "orphaned"];
const SEVERITY_ORDER: Severity[] = ["CRITICAL", "HIGH", "MODERATE", "LOW", "UNKNOWN"];

/** Folders never worth descending into when looking for lockfiles. */
const SKIP_DIRS = new Set(["node_modules", ".git", "vendor", "target", "dist", "build", ".venv", "venv", "__pycache__", ".next", ".nuxt", ".cache", "coverage", ".tox", "bower_components"]);

/** Directories under `root` (including root) that contain at least one supported lockfile. */
export function findProjectDirs(root: string, maxDepth = 6): string[] {
  return subfolders(root, maxDepth).filter((dir) => detectLockfiles(dir).length);
}

/** `root` and the folders under it worth looking into. */
function subfolders(root: string, maxDepth = 6): string[] {
  const out: string[] = [];
  const walk = (dir: string, depth: number) => {
    out.push(dir);
    if (depth >= maxDepth) return;
    let entries: Dirent[];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (!e.isDirectory() || SKIP_DIRS.has(e.name) || (e.name.startsWith(".") && e.name !== ".")) continue;
      walk(join(dir, e.name), depth + 1);
    }
  };
  walk(root, 0);
  return out;
}

/** The folder to scan, resolved; a path that is not a folder is an error, never an empty, clean result. */
export function projectDir(dirInput: string): string {
  const dir = resolve(dirInput);
  let isDir = false;
  try {
    isDir = statSync(dir).isDirectory();
  } catch {
    // missing or unreadable
  }
  if (!isDir) throw Object.assign(new Error(`no such folder: ${dir}`), { code: "FOSTER_NO_DIR" });
  return dir;
}

/** A folder name comes from the repository: not as markdown, and not as shell code in a command to paste. */
const shownPath = (path: string) => path.replace(/\\/g, "/").replace(/[^\p{L}\p{N} ./@+~:_-]/gu, "?");

/** Is `path` the folder `parent`, or inside it? */
const within = (path: string, parent: string) => path === parent || path.startsWith(parent.endsWith(sep) ? parent : parent + sep);

/**
 * Java build files whose dependencies nobody looked at, nearest to the root first. Most Java projects have no lockfile,
 * and a build file does not say which versions end up installed. With `since`, only those that changed.
 */
function uncheckedJava(folders: string[], since?: string): string[] {
  const read = (f: string) => {
    try {
      return readText(f);
    } catch {
      return "dependencies include"; // unreadable: not checked either
    }
  };
  const first = (d: string, names: string[], what: RegExp) => names.map((n) => join(d, n)).find((f) => isFile(f) && what.test(read(f)));
  const unread = folders.flatMap((d) => {
    const lockfile = join(d, "gradle.lockfile");
    const locked = isFile(lockfile);
    if (locked && (folders.length > 1 || parseGradleLock(read(lockfile)).length)) return [];
    if (!locked && isFile(join(d, "pom.xml"))) return [join(d, "pom.xml")];
    const build = locked ? undefined : first(d, ["build.gradle", "build.gradle.kts"], /\bdependencies\b/);
    // only the root was asked for: its subprojects hold the dependencies, also when its own lockfile is there but empty
    const settings = folders.length === 1 ? first(d, ["settings.gradle", "settings.gradle.kts"], /\binclude/) : undefined;
    return build ?? settings ?? [];
  });

  if (!unread.length) return [];

  const root = folders[0]!;
  const catalogOf = (d: string) => join(d, "gradle", "libs.versions.toml");
  const repoOf = (f: string) => {
    let repo = dirname(f);
    while (repo !== root && !existsSync(join(repo, ".git")) && dirname(repo) !== repo) repo = dirname(repo);
    return repo;
  };
  const inRepo = new Map<string, string[]>([[root, []]]);
  if (since) for (const f of [...unread, ...folders.map(catalogOf).filter(isFile)]) inRepo.set(repoOf(f), [...(inRepo.get(repoOf(f)) ?? []), f]);
  const repos = new Map([...inRepo].map(([repo, files]) => [repo, since ? changedBuildFiles(repo, since, files) : null]));
  const changed = (f: string) => {
    if (!since) return true;
    const repo = repoOf(f);
    // a submodule does not know the ref of the repository around it: no warning on every pull request for that
    return repos.get(repo)?.has(fileKey(f)) ?? (repo === root || !repos.get(root));
  };
  const files = unread.filter(changed);
  const pomFolders = new Set(files.filter((f) => f.endsWith("pom.xml")).map(dirname));
  // a pom.xml under another one is a module of that build
  const isModule = (f: string) => {
    if (!f.endsWith("pom.xml")) return false;
    // a drive root can be written in two ways: `\\?\C:` and `\\?\C:\`
    for (let d = dirname(f); d !== root && dirname(d) !== d; ) if (pomFolders.has((d = dirname(d)))) return true;
    return false;
  };
  // the versions of a whole Gradle build can be in this one file
  const catalogs = since ? folders.map(catalogOf).filter((f) => isFile(f) && changed(f) && unread.some((u) => !u.endsWith("pom.xml") && within(u, dirname(dirname(f))))) : [];
  const depth = (f: string) => f.split(sep).length;
  return [...files.filter((f) => !isModule(f)), ...catalogs].sort((a, b) => depth(a) - depth(b));
}

/** Git and the disk can disagree about upper and lower case, and about how an accent is written. */
const fileKey = (path: string) => path.normalize("NFC").toLowerCase();

/** The Java build files under a folder that differ from the git ref, new ones too; null when git cannot say, or not in time (links that lead in circles). */
function changedBuildFiles(dir: string, ref: string, found: string[]): Set<string> | null {
  const run = (input: string, ...args: string[]) => execFileSync("git", ["-C", dir, ...args], { input, stdio: ["pipe", "pipe", "ignore"], maxBuffer: 1 << 28, timeout: 5_000 }).toString("utf8").split("\0").filter(Boolean);
  const git = (...args: string[]) => run("", ...args);
  const files = ["--", ...["pom.xml", ".gradle", ".gradle.kts", "libs.versions.toml"].map((end) => `:(icase)*${end}`)];
  try {
    const commit = git("rev-parse", "--verify", "--quiet", `${ref}^{commit}`).join("").trim();
    // "added, deleted, name" per file: none and none when only the line endings differ
    const edited = git("diff", "--numstat", "--ignore-cr-at-eol", "--no-renames", "--relative", "-z", commit, ...files).filter((l) => !l.startsWith("0\t0\t")).map((l) => l.replace(/^\S+\t\S+\t/, ""));
    // "ls-files --others" would list new files too, but it walks the whole folder: with links that loop, that never ends
    const tracked = new Set(git("ls-files", "-z", ...files).map((f) => fileKey(join(dir, f))));
    const fresh = found.filter((f) => !tracked.has(fileKey(f)));
    const ignored = new Set<string>();
    if (fresh.length) {
      try {
        for (const f of run(fresh.map((x) => relative(dir, x).split(sep).join("/")).join("\0"), "check-ignore", "-z", "--stdin")) ignored.add(fileKey(join(dir, f)));
      } catch (err) {
        if ((err as { status?: number }).status !== 1) throw err; // 1: none of them is ignored
      }
    }
    return new Set([...edited.map((f) => fileKey(join(dir, f))), ...fresh.map(fileKey).filter((f) => !ignored.has(f))]);
  } catch {
    return null;
  }
}

export async function scanProject(dirInput: string, opts: ScanOptions = {}): Promise<ScanResult> {
  const dir = projectDir(dirInput);
  const warnings: string[] = [];
  const folders = opts.recursive ? subfolders(dir) : [dir];
  const projectDirs = folders.filter((d) => detectLockfiles(d).length);
  const lockfiles: string[] = [];
  const unreadable: string[] = [];
  const all: Dependency[] = [];
  let unchanged = 0;
  for (const pd of projectDirs) {
    for (const lock of detectLockfiles(pd)) {
      const prefix = relative(dir, pd).replace(/\\/g, "/");
      const source = prefix ? `${prefix}/${lock.file}` : lock.file;
      lockfiles.push(source);
      const before = opts.since ? lockfileAt(pd, lock.file, opts.since) : { text: null };
      let current: Dependency[];
      let loose: string[] = [];
      try {
        current = readDependencies(pd, lock);
        if (lock.kind === "requirements") loose = unpinned(readRequirements(join(pd, lock.file)));
      } catch (err) {
        // The others are still worth reading; the exit code says that this one is missing. Not in a pull request that
        // leaves the file as it was.
        if (before.text === null || !sameText(before.text, join(pd, lock.file))) unreadable.push(source);
        warnings.push(`${source} could not be read, so the packages in it were not checked: ${plainMessage(err)}`);
        continue;
      }
      if (opts.since) {
        if (before.error) warnings.push(`--since ${opts.since}: ${before.error}; checking every dependency in ${source}`);
        else {
          let old = new Set<string>();
          try {
            if (before.text !== null) {
              old = new Set(readDependencies(pd, lock, before.text).map(depKey));
              const known = new Set(lock.kind === "requirements" ? unpinned(before.text) : []);
              loose = loose.filter((l) => !known.has(l));
            }
          } catch (err) {
            warnings.push(`--since ${opts.since}: ${source} could not be read there (${plainMessage(err)}); checking every dependency in it`);
          }
          const kept = current.filter((d) => !old.has(depKey(d)));
          unchanged += current.length - kept.length;
          current = kept;
        }
      }
      if (loose.length) warnings.push(`${loose.length} package(s) in ${source} have no exact version and were not checked`);
      for (const d of current) all.push({ ...d, source });
    }
  }
  if (lockfiles.length === 0) {
    warnings.push(
      `no supported lockfile found${opts.recursive ? " in this folder or its subfolders" : " (use --recursive for monorepos)"}: package-lock.json, pnpm-lock.yaml, yarn.lock, bun.lock, uv.lock, poetry.lock, Pipfile.lock, requirements.txt, Cargo.lock, go.mod, Gemfile.lock, composer.lock, gradle.lockfile, packages.lock.json`,
    );
  }
  const java = uncheckedJava(folders, opts.since);
  if (java.length) {
    // as code: in a pull request comment a bare "@name" would mention someone
    const shown = java.slice(0, 3).map((f) => `\`${shownPath(relative(dir, f))}\``);
    const pom = java.find((f) => f.endsWith("pom.xml"));
    // the folder of the whole build, also when only a module of it changed
    const build = pom && folders.find((d) => isFile(join(d, "pom.xml")) && within(pom, d));
    const folder = build && shownPath(relative(dir, build));
    const bom = build && shownPath(relative(process.cwd(), join(build, "target", "bom.json")));
    const how = build
      ? `run \`mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom\`${folder && ` in \`${folder}\``}, then \`foster-oss scan --sbom ${/ /.test(bom!) ? `"${bom}"` : bom}\``
      : !opts.recursive && basename(java[0]!).startsWith("settings.gradle")
        ? "use --recursive: the dependencies are in its subprojects"
        : "turn on Gradle's dependency locking (gradle.lockfile), or write an SBOM with the CycloneDX plugin and use `foster-oss scan --sbom <file>`";
    warnings.push(`Java dependencies were not checked: ${shown.join(", ")}${java.length > 3 ? ` and ${java.length - 3} more` : ""} ${java.length === 1 ? "does" : "do"} not list the versions that get installed. To check them, ${how}`);
  }
  // The same package version used by several sub-projects is reported once (first lockfile wins).
  const merged = new Map<string, Dependency>();
  for (const d of all) {
    const key = depKey(d);
    const prev = merged.get(key);
    if (!prev) merged.set(key, { ...d });
    else mergeInto(prev, d); // direct in any sub-project counts
  }
  const deps = [...merged.values()];
  const ignored: IgnoredAdvisory[] = [];
  const since = opts.since ? { ref: opts.since, read: (d: string, file: string) => lockfileAt(d, file, opts.since!) } : undefined;
  const ignore = opts.ignore ?? loadIgnoreRules(dir, warnings, new Date(), since);
  const findings = await analyzeDependencies(deps, { ...opts, ignore }, warnings, ignored);
  return {
    dir,
    scannedAt: new Date().toISOString(),
    lockfiles,
    dependencyCount: deps.filter(askable).length,
    findings,
    summary: summarize(findings),
    warnings,
    ...(unreadable.length ? { unreadable } : {}),
    ...(ignored.length ? { ignored } : {}),
    ...(opts.since ? { since: opts.since, unchangedCount: unchanged } : {}),
  };
}

/** Is the file what it was in git? Line endings can differ there. */
function sameText(before: string, path: string): boolean {
  const lf = (s: string) => s.replace(/\r\n/g, "\n");
  try {
    return lf(before) === lf(readText(path));
  } catch {
    return false;
  }
}

/** The message of a parser, which can quote the file: one line, without control characters. */
const plainMessage = (err: unknown) => (err as Error).message.replace(/[\p{Cc}\s]+/gu, " ").slice(0, 160);

/**
 * The lockfile's content at a git ref: text, null when the file did not exist then (everything is new),
 * or an error when git is unavailable or the ref is unknown.
 */
export function lockfileAt(dir: string, file: string, ref: string): { text: string | null; error?: string } {
  try {
    execFileSync("git", ["-C", dir, "rev-parse", "--verify", "--quiet", `${ref}^{commit}`], { stdio: "pipe" });
  } catch {
    return { text: null, error: `git ref "${ref}" not found here (shallow clone? fetch it first)` };
  }
  try {
    return { text: decodeText(execFileSync("git", ["-C", dir, "show", `${ref}:./${file}`], { stdio: ["ignore", "pipe", "pipe"], maxBuffer: 1 << 28 })) };
  } catch {
    return { text: null }; // the file did not exist at that ref
  }
}

/** Scan an SBOM (CycloneDX or SPDX JSON) instead of lockfiles. */
export async function scanSbom(file: string, opts: ScanOptions = {}): Promise<ScanResult> {
  const path = resolve(file);
  const warnings: string[] = [];
  const sbom = readSbom(path);
  const skipped = Object.entries(sbom.skipped);
  if (skipped.length) warnings.push(`not covered yet: ${skipped.map(([t, n]) => `${n} ${t}`).join(", ")} package(s)`);
  for (const [ecosystem, n] of Object.entries(sbom.unversioned)) warnings.push(`${n} ${ecosystem} package(s) have no exact version in this SBOM and were not checked`);
  if (sbom.dependencies.length === 0) warnings.push(`no supported packages with versions found in this ${sbom.format} SBOM`);
  const ignored: IgnoredAdvisory[] = [];
  const findings = await analyzeDependencies(sbom.dependencies, { ...opts, ignore: opts.ignore ?? loadIgnoreRules(dirname(path), warnings) }, warnings, ignored);
  return {
    dir: dirname(path),
    scannedAt: new Date().toISOString(),
    lockfiles: [basename(path)],
    dependencyCount: sbom.dependencies.filter(askable).length,
    findings,
    summary: summarize(findings),
    warnings,
    ...(ignored.length ? { ignored } : {}),
  };
}

export async function analyzeDependencies(listed: Dependency[], opts: ScanOptions = {}, warnings: string[] = [], ignored: IgnoredAdvisory[] = []): Promise<Finding[]> {
  // left out altogether: these names would end up in a terminal or a pull request comment
  const deps = listed.filter(askable);
  const odd = listed.filter((d) => !d.external && !askable(d)).length;
  if (odd) warnings.push(`${odd} package(s) have a name or version that no registry accepts and were not checked`);
  for (const d of deps) if (d.via) d.via = d.via.filter((v) => plainText(v, 512));
  /** Does the project ignore this advisory for this package? If so, it is listed in `ignored`, once. */
  const isIgnored = (dep: Dependency, advisory: string, severity: Severity = "UNKNOWN"): boolean => {
    const rule = findIgnoreRule(opts.ignore ?? [], dep.ecosystem, dep.name, advisory);
    if (!rule) return false;
    if (!ignored.some((i) => i.ecosystem === dep.ecosystem && i.package === dep.name && i.version === dep.version && i.advisory === advisory))
      ignored.push({ ecosystem: dep.ecosystem, package: dep.name, version: dep.version, advisory, severity, ...(rule.reason ? { reason: rule.reason } : {}), ...(rule.until ? { until: rule.until } : {}) });
    return true;
  };
  const loadOpts = { offline: opts.offline };
  const [registry, indexFile] = await Promise.all([
    loadRegistry({ ...loadOpts, file: opts.registryFile }, warnings),
    loadOrphanIndex({ ...loadOpts, file: opts.indexFile }, warnings),
  ]);
  const index = indexByName(indexFile);
  if (opts.offline) warnings.push(...notInIndex(indexFile, deps));
  for (const [key, record] of opts.records ?? []) index.set(key, record);

  // 1. Live vulnerability data from OSV (skipped offline).
  let vulnIds: string[][] = deps.map(() => []);
  if (!opts.offline && deps.length > 0) {
    try {
      vulnIds = await queryBatch(deps);
    } catch (err) {
      warnings.push(`OSV vulnerability lookup failed, results use bundled data only: ${(err as Error).message}`);
      opts.onOsvFailure?.((err as Error).message);
    }
  }
  const lost = new Map<string, string>();
  const vulnDetails = await getVulns(vulnIds.flat(), lost);
  if (lost.size) {
    opts.onOsvFailure?.([...lost.values()][0]!);
    const about = [...new Set(deps.filter((_, i) => vulnIds[i]!.some((id) => lost.has(id))).map((d) => `${d.name}@${d.version}`))];
    warnings.push(`could not fetch vulnerability details: ${[...lost.values()][0]}. What ${lost.size} ${lost.size === 1 ? "advisory says" : "advisories say"} about ${about.slice(0, 5).join(", ")}${about.length > 5 ? ` and ${about.length - 5} more` : ""} is missing from this result`);
  }

  // Advisories for Java packages name fixes that were never released under that name: ask Maven Central what exists.
  // Only Java names have the form group:artifact, so this map needs no ecosystem in its key.
  const releases = new Map<string, { versions: string[]; coverage?: Map<string, string[]> }>();
  const javaNames = [...new Set(deps.filter((d, i) => d.ecosystem === "maven" && vulnIds[i]?.length).map((d) => d.name))];
  let unanswered = 0;
  let unasked = 0;
  await mapLimit(javaNames, 12, async (name) => {
    try {
      const found = await mavenReleases(name);
      if (!found) return;
      const named = new Set(deps.flatMap((d, i) => (d.name === name ? vulnIds[i]!.flatMap((id) => (vulnDetails.has(id) ? namedFixes(vulnDetails.get(id)!, d) : [])) : [])));
      const unlisted = [...named].filter((v) => !found.versions.some((r) => compareVersions(r, v, "maven") === 0));
      const present = await Promise.all(unlisted.map((v) => onMavenCentral(name, v)));
      const versions = [...found.versions, ...unlisted.filter((_, i) => present[i])].sort((a, b) => compareVersions(a, b, "maven"));
      releases.set(name, { versions, coverage: await mavenCoverage(name, versions).catch(() => (unasked++, undefined)) });
    } catch {
      unanswered++;
    }
  });
  if (unanswered) warnings.push(`Maven Central did not answer for ${unanswered} package(s): their fixed versions are the ones the advisories name, released or not`);

  if (unasked) warnings.push(`OSV did not answer for ${unasked} Java package(s): the version named as the fix may have vulnerabilities of its own`);

  // 2. Per-dependency vulnerability descriptions.
  interface Pending {
    dep: Dependency;
    vulns: VulnForDependency[];
    record?: OrphanRecord;
    /** Its advisories without a fix, ignored or not: its maintenance status then matters to the other findings. */
    unfixed: string[];
  }
  const pending: Pending[] = deps.map((dep, i) => {
    const vulns: VulnForDependency[] = [];
    for (const id of vulnIds[i] ?? []) {
      const v = vulnDetails.get(id);
      if (!v || v.withdrawn || isInformational(v)) continue;
      if (isPatchedBuild(v, dep)) continue;
      const hijacked = openHijack(v);
      if (hijacked !== undefined && hijacked !== "0" && compareVersions(hijacked, dep.version) !== 0 && !isMalwareRecord(v)) continue; // a later, clean release
      vulns.push(describeForDependency(v, dep, releases.get(dep.name)?.versions));
    }
    // from git or a URL: the registry's advisories and status describe another artefact. Known malware stays.
    const counted = dep.external ? vulns.filter((v) => v.isMalware) : vulns;
    const unfixed = counted.filter((v) => v.fixedVersions.length === 0).map((v) => v.advisory.id);
    if (dep.external) return { dep, vulns: counted, record: undefined, unfixed };
    const record = index.get(indexKey(dep.ecosystem, dep.name));
    // Offline, fall back to the index's own list of unpatched advisories for this package.
    if (opts.offline && record) {
      for (const a of record.unpatchedAdvisories) {
        if (!a.range || rangeIncludes(a.range, dep.version, dep.ecosystem)) vulns.push({ advisory: a, fixedVersions: [], lastAffected: [], isMalware: false });
      }
    }
    // malware is never ignored, whatever the project's file says
    return { dep, vulns: vulns.filter((v) => v.isMalware || !isIgnored(dep, v.advisory.id, v.advisory.severity)), record, unfixed };
  });

  // 3. Live maintenance lookups for vulnerable packages the index does not cover.
  if (!opts.offline && opts.deep !== false) {
    const needLookup = pending.filter((p) => p.unfixed.length && !p.record);
    const unique = [...new Map(needLookup.map((p) => [indexKey(p.dep.ecosystem, p.dep.name), p.dep])).values()].slice(0, opts.deepLimit ?? 50);
    const looked = new Map<string, OrphanRecord>();
    await mapLimit(unique, 4, async (dep) => {
      try {
        const raw = await getPackage(dep.ecosystem, dep.name);
        looked.set(indexKey(dep.ecosystem, dep.name), toOrphanRecord(raw, dep.ecosystem));
      } catch {
        // unknown status is fine; reported as such
      }
    });
    for (const p of needLookup) p.record = looked.get(indexKey(p.dep.ecosystem, p.dep.name));
  }

  // 4. Split into "fixed somewhere upstream" and "no fix anywhere", then turn into findings.
  const findings: Finding[] = [];
  for (const p of pending) {
    // a git or URL copy: no patch, upgrade or maintenance finding applies to it
    if (p.dep.external && !p.vulns.length) continue;
    // A malicious package or hijacked release: removal, not a patch or an upgrade path.
    const malware = p.vulns.filter((v) => v.isMalware);
    if (malware.length) {
      const advisories = dedupeAdvisories(malware.map((v) => ({ ...v.advisory, severity: "CRITICAL" as Severity })));
      // "0.1.10-0" is RustSec's way to end a range, not a release anyone can move to
      const fix = highestVersion(malware.flatMap((v) => v.fixedVersions).filter((f) => !f.endsWith("-0")), p.dep.ecosystem);
      findings.push({
        kind: "malicious",
        dependency: p.dep,
        status: p.record?.status ?? "unknown",
        severity: "CRITICAL",
        advisories,
        ...(fix ? { fixedIn: fix } : {}),
        message: `${p.dep.name}@${p.dep.version}: known malware (${advisories.map((a) => a.id).join(", ")}). ${fix ? `Move to ${fix} or later, ` : "Remove it, "}then rotate every credential and token this machine or CI can reach.`,
      });
      continue;
    }
    const unpatched: AdvisorySummary[] = [];
    const fixable: AdvisorySummary[] = [];
    const fixes: string[] = [];
    const released = releases.get(p.dep.name);
    const javaFix = released && mavenFix(p.vulns, released.versions, p.dep.version, released.coverage, p.unfixed);
    for (const v of p.vulns) {
      if (v.fixedVersions.length > 0) {
        fixable.push(v.advisory);
        const f = released ? javaFix : lowestFixAbove(p.dep, v.fixedVersions);
        if (f) fixes.push(f);
      } else if (newerReleaseEscapes(v, p.record?.latestVersion, p.dep.ecosystem)) {
        fixable.push(v.advisory);
        fixes.push(p.record!.latestVersion!);
      } else {
        unpatched.push(v.advisory);
      }
    }
    const f = toFinding(p.dep, dedupeAdvisories(unpatched), dedupeAdvisories(fixable), highestVersion(fixes, p.dep.ecosystem), p.record, registry, opts.includeStaged ?? false, (id) => isIgnored(p.dep, id), ignored.some((i) => i.ecosystem === p.dep.ecosystem && i.package === p.dep.name && i.version === p.dep.version));
    if (f) {
      // Where to go next: a maintained replacement, for anything that is not a plain upgrade.
      if (f.kind !== "upgrade-available") f.alternatives = alternativesFor(f.dependency.ecosystem, f.dependency.name);
      // The cause of orphaned packages is unpaid maintenance: show where to fund it.
      if (f.kind !== "upgrade-available" && p.record?.funding?.length) f.funding = p.record.funding;
      findings.push(f);
    }
  }
  // Looked up only because of an ignored advisory: worth a finding of its own when other advice builds on it.
  const needed = (f: Finding) => index.has(indexKey(f.dependency.ecosystem, f.dependency.name)) || findings.some((o) => viaKey(o.dependency, f.dependency));
  return sortFindings(findings.filter((f) => f.kind !== "orphaned" || needed(f)));
}

function dedupeAdvisories(list: AdvisorySummary[]): AdvisorySummary[] {
  return [...new Map(list.map((a) => [a.id, a])).values()];
}

function toFinding(
  dep: Dependency,
  unpatched: AdvisorySummary[],
  fixable: AdvisorySummary[],
  fixedIn: string | undefined,
  record: OrphanRecord | undefined,
  registry: PatchRegistry,
  includeStaged: boolean,
  isIgnored: (advisory: string) => boolean,
  hasIgnored: boolean,
): Finding | null {
  const status: MaintenanceStatus = record?.status ?? "unknown";
  const found = findPatch(registry, dep, includeStaged);
  // a patch is still worth reporting while it fixes something the project has not accepted
  const patched = found?.advisories.filter((id) => !isIgnored(id)) ?? [];
  const patch = patched.length ? found : undefined;
  const label = `${dep.name}@${dep.version}`;
  // the other advisories, which an upgrade does fix: one without a fix must not hide them
  const others = fixable.filter((a) => !patch?.advisories.includes(a.id));
  const also = others.length ? { fixable: others, ...(fixedIn ? { fixedIn } : {}) } : {};
  const alsoText = others.length ? ` ${others.length} more ${others.length === 1 ? "is" : "are"} fixed upstream${fixedIn ? ` in ${fixedIn}` : ""}: upgrade for ${others.length === 1 ? "that one" : "those"}.` : "";

  if (patch) {
    const advisories = unpatched.length ? unpatched : patched.map((id) => fixable.find((a) => a.id === id) ?? { id, url: id.startsWith("GHSA-") ? `https://github.com/advisories/${id}` : `https://osv.dev/vulnerability/${id}`, severity: "UNKNOWN" as Severity, title: id });
    return {
      kind: "patch-available",
      dependency: dep,
      status,
      severity: maxSeverity([...advisories, ...fixable]),
      advisories,
      ...also,
      patch,
      message: `${label}: drop-in patch ${patch.replacement.name}@${patch.replacement.version} by ${patch.provider?.name ?? "Foster"}${patch.status === "staged" ? " (staged, not yet released)" : ""} fixes ${patch.advisories.join(", ")}. Run \`foster-oss fix\`.${alsoText}`,
    };
  }
  if (unpatched.length > 0) {
    const orphaned = status === "dead" || status === "dormant";
    return {
      kind: orphaned ? "orphaned-vulnerable" : "unpatched-vulnerable",
      dependency: dep,
      status,
      severity: maxSeverity([...unpatched, ...fixable]),
      advisories: unpatched,
      ...also,
      message: (orphaned
        ? `${label}: ${unpatched.length} advisory(ies) with no fix anywhere, and the package looks ${status}. A good candidate for Foster adoption.`
        : `${label}: ${unpatched.length} advisory(ies) with no released fix yet (maintenance: ${status}).`) + alsoText,
    };
  }
  if (fixable.length > 0) {
    return {
      kind: "upgrade-available",
      dependency: dep,
      status,
      severity: maxSeverity(fixable),
      advisories: fixable,
      fixedIn,
      message: `${label}: fixed upstream${fixedIn ? ` in ${fixedIn}` : ""}. Upgrade normally; no patch needed.`,
    };
  }
  if (record && (record.status === "dead" || record.status === "dormant")) {
    return {
      kind: "orphaned",
      dependency: dep,
      status: record.status,
      severity: "UNKNOWN",
      advisories: [],
      message: `${label}: ${hasIgnored ? "" : "widely used but "}${record.status} (${record.reasons.join("; ")}). No known vulnerability today${hasIgnored || found ? " besides what .foster.json ignores" : ""}.`,
    };
  }
  return null;
}

/** Highest of several fix versions: upgrading to it fixes every listed advisory. */
function highestVersion(versions: string[], ecosystem: Ecosystem): string | undefined {
  if (versions.length === 0) return undefined;
  return [...versions].sort((a, b) => compareVersions(a, b, ecosystem)).at(-1);
}

export function sortFindings(findings: Finding[]): Finding[] {
  return findings.sort(
    (a, b) =>
      KIND_ORDER.indexOf(a.kind) - KIND_ORDER.indexOf(b.kind) ||
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
      Number(b.dependency.direct) - Number(a.dependency.direct) || // what you can change yourself first
      a.dependency.name.localeCompare(b.dependency.name),
  );
}

/** Findings per kind, and how many of them are direct dependencies (the ones the project declares itself). */
export function summarize(findings: Finding[]): FindingSummary {
  const s = Object.fromEntries(KIND_ORDER.map((k) => [k, { total: 0, direct: 0 }])) as FindingSummary;
  for (const f of findings) {
    s[f.kind].total++;
    if (f.dependency.direct) s[f.kind].direct++;
  }
  return s;
}

export type FailOn = "none" | "malicious" | "patch-available" | "orphaned-vulnerable" | "unpatched" | "any";

/** Whether the scan should fail CI, given the --fail-on threshold. */
export function shouldFail(findings: Finding[], failOn: FailOn): boolean {
  switch (failOn) {
    case "none":
      return false;
    case "malicious":
      return findings.some((f) => f.kind === "malicious");
    // Malware fails every threshold except "none".
    case "patch-available":
      return findings.some((f) => f.kind === "malicious" || f.kind === "patch-available");
    case "orphaned-vulnerable":
      return findings.some((f) => ["malicious", "patch-available", "orphaned-vulnerable"].includes(f.kind));
    case "unpatched":
      return findings.some((f) => ["malicious", "patch-available", "orphaned-vulnerable", "unpatched-vulnerable"].includes(f.kind));
    case "any":
      return findings.length > 0;
  }
}
