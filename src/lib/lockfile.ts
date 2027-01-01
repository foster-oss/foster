import { existsSync, readFileSync, statSync } from "node:fs";
import { join, posix } from "node:path";
import semver from "semver";
import YAML from "yaml";
import {
  cargoLockGraph,
  composerLockGraph,
  type DepGraph,
  gemfileLockGraph,
  introducedBy,
  nodeKey,
  packageLockGraph,
  pnpmLockGraph,
  poetryLockGraph,
  uvLockGraph,
  yarnLockGraph,
} from "./graph.js";
import { depKey } from "./data.js";
import { normalizePyName } from "./osv.js";
import type { Dependency, Ecosystem } from "./types.js";

export type NodeManager = "npm" | "pnpm" | "yarn";

export type LockfileKind =
  | "package-lock"
  | "pnpm-lock"
  | "yarn-lock"
  | "bun-lock"
  | "requirements"
  | "uv-lock"
  | "poetry-lock"
  | "pipfile-lock"
  | "cargo-lock"
  | "go-mod"
  | "gemfile-lock"
  | "composer-lock"
  | "gradle-lock"
  | "nuget-lock";

export interface LockfileInfo {
  file: string;
  kind: LockfileKind;
  ecosystem: Ecosystem;
  manager?: NodeManager;
}

const CANDIDATES: LockfileInfo[] = [
  { file: "package-lock.json", kind: "package-lock", ecosystem: "npm", manager: "npm" },
  { file: "npm-shrinkwrap.json", kind: "package-lock", ecosystem: "npm", manager: "npm" },
  { file: "pnpm-lock.yaml", kind: "pnpm-lock", ecosystem: "npm", manager: "pnpm" },
  { file: "yarn.lock", kind: "yarn-lock", ecosystem: "npm", manager: "yarn" },
  // bun reads npm-style "overrides" from package.json, so `fix` writes those for it
  { file: "bun.lock", kind: "bun-lock", ecosystem: "npm", manager: "npm" },
  { file: "uv.lock", kind: "uv-lock", ecosystem: "pypi" },
  { file: "poetry.lock", kind: "poetry-lock", ecosystem: "pypi" },
  { file: "Pipfile.lock", kind: "pipfile-lock", ecosystem: "pypi" },
  { file: "requirements.txt", kind: "requirements", ecosystem: "pypi" },
  { file: "Cargo.lock", kind: "cargo-lock", ecosystem: "cargo" },
  { file: "go.mod", kind: "go-mod", ecosystem: "go" },
  { file: "Gemfile.lock", kind: "gemfile-lock", ecosystem: "rubygems" },
  { file: "composer.lock", kind: "composer-lock", ecosystem: "packagist" },
  { file: "gradle.lockfile", kind: "gradle-lock", ecosystem: "maven" },
  { file: "buildscript-gradle.lockfile", kind: "gradle-lock", ecosystem: "maven" },
  { file: "settings-gradle.lockfile", kind: "gradle-lock", ecosystem: "maven" },
  { file: "packages.lock.json", kind: "nuget-lock", ecosystem: "nuget" },
];

export function detectLockfiles(dir: string): LockfileInfo[] {
  return CANDIDATES.filter((c) => isFile(join(dir, c.file)) && !(/^(package-lock\.json|npm-shrinkwrap\.json|bun\.lock)$/.test(c.file) && isBlank(join(dir, c.file))));
}

/** To npm and bun, an empty lockfile is no lockfile. (An empty yarn.lock is one: a project without dependencies.) */
function isBlank(path: string): boolean {
  try {
    return statSync(path).size < 100 && !readText(path).trim();
  } catch {
    return false;
  }
}

/** Never throws: a link that points to itself, or a folder nobody may read, must not end the check of everything else. */
export function isFile(path: string): boolean {
  try {
    return statSync(path, { throwIfNoEntry: false })?.isFile() ?? false;
  } catch {
    return false;
  }
}

/**
 * UTF-8, or UTF-16 with a byte order mark: what `pip freeze > requirements.txt` writes in Windows PowerShell 5.1.
 * The mark itself is dropped, so JSON.parse accepts the text.
 */
export function decodeText(raw: Uint8Array): string {
  const encoding = raw[0] === 0xff && raw[1] === 0xfe ? "utf-16le" : raw[0] === 0xfe && raw[1] === 0xff ? "utf-16be" : "utf-8";
  return new TextDecoder(encoding).decode(raw);
}

export const readText = (path: string): string => decodeText(readFileSync(path));

/** The encoding named in the first two lines of a requirements file, as in Python source: pip then reads the file that way. */
const CODING = /^#[^\n]*?coding[:=]\s*([-\w.]+)/;
/** Python's names for encodings that the web platform calls something else. */
const PYTHON_CODECS: Record<string, string> = { cp936: "gbk", cp949: "euc-kr", cp932: "shift_jis" };

/** A requirements file as pip reads it. Throws when Foster does not know the encoding, which could hide lines. */
export function readRequirements(path: string): string {
  const raw = readFileSync(path);
  const text = decodeText(raw);
  const named = text.split("\n", 2).map((l) => CODING.exec(l)?.[1]).find(Boolean)?.toLowerCase().replace(/_/g, "-");
  if (!named || raw[0] === 0xff || raw[0] === 0xfe || /^(utf-?8|(us-?)?ascii)/.test(named)) return text;
  // to the web platform "latin1" is windows-1252, where the byte 0x85 is no line end
  if (/^(latin-?1|iso-?8859(-\d+)?)$/.test(named)) return raw.toString("latin1");
  try {
    return new TextDecoder(PYTHON_CODECS[named] ?? named.replace(/^cp(?=125\d$)/, "windows-")).decode(raw);
  } catch {
    throw new Error("text encoding not supported");
  }
}

/** Names and version ranges listed directly in package.json. */
export function npmSpecs(dir: string): Record<string, string> {
  const path = join(dir, "package.json");
  if (!existsSync(path)) return {};
  try {
    const pkg = JSON.parse(readText(path)) as Record<string, Record<string, string> | undefined>;
    const specs: Record<string, string> = {};
    for (const field of ["peerDependencies", "optionalDependencies", "devDependencies", "dependencies"]) {
      Object.assign(specs, pkg[field] ?? {});
    }
    return specs;
  } catch {
    return {};
  }
}

/** Names listed directly in package.json, used to mark direct dependencies. */
export function directNpmNames(dir: string): Set<string> {
  return new Set(Object.keys(npmSpecs(dir)));
}

/** The text inside `key = [ … ]`, honouring quotes (so "uvicorn[standard]" does not end the array). */
function tomlArray(body: string, key: string): string | undefined {
  const start = body.match(new RegExp(`^${key}\\s*=\\s*\\[`, "m"));
  if (start?.index === undefined) return undefined;
  let depth = 0;
  let quote: string | null = null;
  const from = start.index + start[0].length - 1;
  for (let i = from; i < body.length; i++) {
    const ch = body[i]!;
    if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") quote = ch;
    else if (ch === "#") i = body.indexOf("\n", i) === -1 ? body.length : body.indexOf("\n", i);
    else if (ch === "[") depth++;
    else if (ch === "]" && --depth === 0) return body.slice(from + 1, i);
  }
  return undefined;
}

const pyName = (spec: string) => spec.trim().match(/^([A-Za-z0-9][A-Za-z0-9._-]*)/)?.[1];

/**
 * Python packages the project declares itself: pyproject.toml (PEP 621 [project] dependencies and
 * optional-dependencies, PEP 735 [dependency-groups], [tool.uv] dev-dependencies, Poetry's
 * dependency tables) and Pipfile ([packages], [dev-packages]).
 */
export const directPythonNames = (dir: string): Set<string> => new Set(declaredPython(dir).map((d) => d.name));

/** The same packages, each with its version where the project pins one ("ultralytics==8.3.41"). */
export function declaredPython(dir: string): { name: string; version?: string }[] {
  const out: { name: string; version?: string }[] = [];
  const add = (n: string | undefined, spec = "") => {
    if (n && n.toLowerCase() !== "python") out.push({ name: normalizePyName(n), version: parseRequirements(spec)[0]?.[1] });
  };
  // String items of TOML arrays, skipping inline tables such as { include-group = "docs" }.
  const strings = (text: string) =>
    [...text.replace(/\{[^}]*\}/g, "").matchAll(/"([^"]*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2] ?? "");
  const keys = (body: string) => [...body.matchAll(/^\s*"?([A-Za-z0-9][A-Za-z0-9._-]*)"?\s*=/gm)].map((m) => m[1]);

  const pyproject = join(dir, "pyproject.toml");
  if (existsSync(pyproject)) {
    for (const { header, body } of tomlTables(readText(pyproject))) {
      if (header === "project" || header === "tool.uv") {
        const arr = tomlArray(body, header === "project" ? "dependencies" : "dev-dependencies");
        if (arr) for (const s of strings(arr)) add(pyName(s), s);
      } else if (header === "project.optional-dependencies" || header === "dependency-groups") {
        for (const s of strings(body)) add(pyName(s), s);
      } else if (/^tool\.poetry\.(dependencies|dev-dependencies|group\.[^.]+\.dependencies)$/.test(header)) {
        for (const k of keys(body)) add(k);
      }
    }
  }
  const pipfile = join(dir, "Pipfile");
  if (existsSync(pipfile)) {
    for (const { header, body } of tomlTables(readText(pipfile))) {
      if (header === "packages" || header === "dev-packages") for (const k of keys(body)) add(k);
    }
  }
  return out;
}

const tomlTables = (text: string) =>
  text.split(/^(?=\[)/m).map((sec) => ({ header: sec.match(/^\[([^\]]+)\]/)?.[1]?.trim() ?? "", body: sec.slice(sec.indexOf("\n") + 1) }));

/** What the Python project in a folder calls itself. */
export function pythonProjectName(dir: string): string | undefined {
  const file = join(dir, "pyproject.toml");
  if (!isFile(file)) return undefined;
  for (const { header, body } of tomlTables(readText(file))) {
    const name = header === "project" || header === "tool.poetry" ? /^[ \t]*name[ \t]*=[ \t]*["']([^"']+)["']/m.exec(body)?.[1] : undefined;
    if (name) return normalizePyName(name);
  }
  return undefined;
}

export function readDependencies(dir: string, lock: LockfileInfo, textOverride?: string): Dependency[] {
  const text = textOverride ?? (lock.kind === "requirements" ? readRequirements : readText)(join(dir, lock.file));
  // null = the lockfile format does not tell direct from transitive; report all as direct.
  let direct: Set<string> | null = null;
  // Who depends on whom, when the lockfile records it: names the direct dependency that brings each
  // transitive one in, and (when the lockfile lists the project's own dependencies) marks direct ones
  // exactly, by version.
  let graph: DepGraph | null = null;
  let pairs: [string, string][];
  switch (lock.kind) {
    case "package-lock":
      pairs = parsePackageLock(text);
      direct = directNpmNames(dir);
      graph = packageLockGraph(text);
      break;
    case "pnpm-lock":
      pairs = parsePnpmLock(text);
      direct = directNpmNames(dir);
      graph = pnpmLockGraph(text);
      break;
    case "yarn-lock":
      pairs = parseYarnLock(text);
      direct = directNpmNames(dir);
      graph = yarnLockGraph(text, npmSpecs(dir));
      break;
    case "bun-lock":
      pairs = parseBunLock(text);
      direct = directNpmNames(dir);
      break;
    case "requirements":
      pairs = parseRequirements(text);
      break;
    case "uv-lock":
      pairs = parseUvLock(text);
      direct = directPythonNames(dir);
      graph = uvLockGraph(text);
      break;
    case "poetry-lock":
      pairs = parsePoetryLock(text);
      direct = directPythonNames(dir);
      graph = poetryLockGraph(text);
      break;
    case "pipfile-lock":
      pairs = parsePipfileLock(text);
      direct = directPythonNames(dir);
      break;
    case "cargo-lock":
      pairs = parseCargoLock(text);
      direct = directCargoNames(dir);
      graph = cargoLockGraph(text);
      break;
    case "go-mod": {
      const mod = parseGoMod(text);
      pairs = mod.pairs;
      direct = mod.direct;
      break;
    }
    case "gemfile-lock": {
      const gems = parseGemfileLock(text);
      pairs = gems.pairs;
      direct = gems.direct;
      graph = gemfileLockGraph(text);
      break;
    }
    case "composer-lock":
      pairs = parseComposerLock(text);
      direct = directComposerNames(dir);
      graph = composerLockGraph(text);
      break;
    case "gradle-lock":
      pairs = parseGradleLock(text);
      break;
    case "nuget-lock":
      return parseNugetLock(text, lock.file);
  }
  const ecosystem = lock.ecosystem;
  // a padded version (" 6.1.1") is installed without its spaces, and npm reads "=6.1.1" as 6.1.1: checked as such
  const plain = (version: string) => (ecosystem === "npm" && semver.valid(version, { loose: true })) || version;
  // the graph and the list of external entries know a version as the file has it ("1.2.0+build.5")
  pairs = pairs.map(([name, version]) => [String(name), String(version)]);
  const norm = (name: string) => (ecosystem === "pypi" ? normalizePyName(name) : name);
  const declared = direct && direct.size > 0 ? new Set([...direct].map(norm)) : null;
  // Exact roots from the lockfile win over manifest names (they also tell two versions of one name apart).
  const roots = graph?.roots && graph.roots.size > 0 ? graph.roots : null;
  const isDirect = (name: string, version: string) =>
    roots ? roots.has(nodeKey(name, version)) : declared === null ? true : declared.has(norm(name));
  const via = graph ? introducedBy(graph, roots ?? pairs.filter(([n, v]) => isDirect(n, v)).map(([n, v]) => nodeKey(n, v))) : null;
  const external = externalEntries(lock.kind, text);
  return dedupe(
    pairs.map(([name, version]): Dependency => {
      const isRoot = isDirect(name, version);
      const by = isRoot ? undefined : via?.get(nodeKey(name, version));
      return {
        ecosystem,
        name: norm(name.trim()),
        version: plain(version.trim()),
        direct: isRoot,
        ...(by && by.size > 0 ? { via: [...new Set([...by].map(norm))].sort() } : {}),
        ...(external.has(`${name}@${version}`) ? { external: true } : {}),
        source: lock.file,
      };
    }),
  );
}

/** NuGet records directness per resolved version, even when a target has no direct packages. */
function parseNugetLock(text: string, source: string): Dependency[] {
  const object = (value: unknown) => {
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("expected a NuGet dependency map");
    return value as Record<string, unknown>;
  };
  const { version, ...lock } = object(JSON.parse(text));
  if (version !== 1 && version !== 2 && version !== 3) throw new Error("unsupported NuGet lock file version");
  // v3 puts target aliases (including any runtime identifier) at the top level.
  const targets = version === 3 ? lock : object(lock.dependencies);
  const deps: Dependency[] = [];
  for (const target of Object.values(targets)) {
    const packages = version === 3 ? object(target).dependencies : target;
    for (const [name, entry] of Object.entries(object(packages))) {
      if (!entry || typeof entry !== "object") continue;
      const { type, resolved } = entry as { type?: string; resolved?: unknown };
      if (type === "Project" || typeof resolved !== "string" || !resolved.trim()) continue;
      deps.push({ ecosystem: "nuget", name: name.trim(), version: resolved.trim(), direct: type === "Direct", source });
    }
  }
  return dedupe(deps);
}

/** Gradle's lockfiles: "group:artifact:version=configurations" per line. */
export function parseGradleLock(text: string): [string, string][] {
  return [...text.matchAll(/^([^\s#:=]+:[^\s:=]+):([^\s:=]+)=/gm)].map((m) => [m[1]!, m[2]!]);
}

const GIT_SOURCE = /^(git[+:@]|ssh:|github:|gitlab:|bitbucket:)|^https?:\/\/[^"\s]+\.git(#|\?|$)|codeload\.github\.com/i;
/** A download a registry serves: ".../name/-/name-1.0.0.tgz", or GitHub Packages' ".../download/@scope/…". */
const REGISTRY_TARBALL = /\/-\/(?!archive\/)|\/download\/@/; // "/-/archive/" is GitLab
const notFromRegistry = (url: string) => GIT_SOURCE.test(url) || (/^https?:\/\//i.test(url) && !REGISTRY_TARBALL.test(url) && !isMirrorDownload(url));

function isMirrorDownload(url: string): boolean {
  try {
    const { host, pathname } = new URL(url);
    return /(^|\.)npmmirror\.com$/.test(host) && pathname.includes("/download/");
  } catch {
    return false;
  }
}

/**
 * The package a registry download address names: ".../name/-/name-1.0.0.tgz" (npmmirror also has "/download/"). npm,
 * yarn, pnpm and bun install what is at that address, whatever name and version the lockfile writes beside it.
 */
export function tarballPackage(url: unknown): [string, string] | null {
  if (typeof url !== "string") return null;
  try {
    const { protocol, host, pathname } = new URL(url, "https://registry.npmjs.org/"); // pnpm accepts a relative address
    if (!/^https?:$/.test(protocol)) return null;
    // registries answer to "%6ds" and "//" too
    const m = /(?:^|\/)((?:@[^/]+\/)?[^/]+)\/(-|download)\/(?:@[^/]+\/)?([^/]+)\.tgz$/i.exec(decodeURIComponent(pathname).replace(/\/{2,}/g, "/"));
    if (!m || (m[2] !== "-" && !/(^|\.)npmmirror\.com$/.test(host))) return null;
    const version = semver.valid(m[3]!.slice(m[1]!.split("/").pop()!.length + 1), { loose: true });
    return version ? [m[1]!, version] : null;
  } catch {
    return null; // not an address
  }
}

/**
 * What a lockfile entry installs: the package its download address names, and the one written beside it. Tools always
 * write the same in both places. When a changed lockfile does not, some install the one and some the other: check both.
 */
function installed(written: [string, string] | null, url: unknown): [string, string][] {
  const download = tarballPackage(url);
  if (!download) return written ? [written] : [];
  if (!written) return [download];
  const same = written[0] === download[0] && (semver.valid(written[1], { loose: true }) ?? written[1]) === download[1];
  return same ? [written] : [download, written];
}

/** The package folder that a key under "packages" stands for; null for a workspace. To npm, "node_modules/./x/" and "node_modules\\x" are node_modules/x. */
export function lockedFolder(key: string): string | null {
  const parts = posix.normalize(key.replace(/\\/g, "/")).replace(/\/$/, "").split("node_modules/");
  if (parts.length > 100) throw new Error("folders nested more than 100 deep"); // no real tree is, and working out who depends on whom would take minutes
  return parts.length > 1 ? parts.at(-1)! : null;
}

/**
 * The "name@version" pairs of a lockfile that come from git or a plain URL rather than a registry. A
 * private mirror's downloads look like a registry's and are checked like any other.
 */
export function externalEntries(kind: string, text: string): Set<string> {
  const out = new Set<string>();
  try {
    if (kind === "package-lock") {
      const lock = JSON.parse(text) as { packages?: Record<string, { version?: string; name?: string; resolved?: string }>; dependencies?: Record<string, unknown> };
      for (const [path, e] of Object.entries(lock.packages ?? {})) {
        const folder = lockedFolder(path);
        if (folder !== null && e.version && e.resolved && notFromRegistry(e.resolved)) out.add(`${e.name ?? folder}@${e.version}`);
      }
      const walk = (deps: Record<string, unknown> | undefined) => {
        for (const [name, d] of Object.entries((deps ?? {}) as Record<string, { version?: string; dependencies?: Record<string, unknown> }>)) {
          if (d.version && notFromRegistry(d.version)) out.add(`${name}@${d.version}`);
          walk(d.dependencies);
        }
      };
      if (!lock.packages) walk(lock.dependencies);
    } else if (kind === "yarn-lock") {
      let name = "";
      let version = "";
      let source = false;
      const close = () => {
        if (name && version && source) out.add(`${name}@${version}`);
        name = version = "";
        source = false;
      };
      for (const line of text.split(/\r?\n/)) {
        if (line && !line.startsWith(" ") && line.endsWith(":")) {
          close();
          const head = /^"?((?:@[^/@"]+\/)?[^@"\s]+)@([^,"]+)/.exec(line);
          if (head) {
            name = head[1]!;
            source = GIT_SOURCE.test(head[2]!) || /^https?:/.test(head[2]!) || /^[\w.-]+\/[\w.-]+(#|:?$)/.test(head[2]!);
          }
          continue;
        }
        const v = /^\s+version:?\s+"?([^"\s]+)"?/.exec(line);
        if (v) version = v[1]!;
        const resolved = /^\s+resolved\s+"?([^"\s]+)/.exec(line);
        if (resolved && notFromRegistry(resolved[1]!)) source = true;
        const resolution = /^\s+resolution:\s+"?(?:@[^/@"]+\/)?[^@"\s]+@([^"]+)/.exec(line);
        if (resolution && notFromRegistry(resolution[1]!)) source = true;
      }
      close();
    } else if (kind === "pnpm-lock" && /\b(tarball|repo):/.test(text)) {
      const doc = pnpmLockDocument(text) as { packages?: Record<string, { name?: string; version?: string; resolution?: { tarball?: string; repo?: string; type?: string } }> } | null;
      const registry = new Set<string>();
      for (const [key, e] of Object.entries(doc?.packages ?? {})) {
        const r = e?.resolution;
        const pair = pnpmPackage(key, e)?.join("@");
        if (pair) (r && (r.type === "git" || r.repo || (r.tarball && notFromRegistry(r.tarball))) ? out : registry).add(pair);
      }
      for (const pair of registry) out.delete(pair); // the same version from both places: check it like any other
    } else if (kind === "uv-lock" || kind === "poetry-lock") {
      for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
        const name = block.match(/^name\s*=\s*"([^"]+)"/m)?.[1];
        const version = block.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
        const elsewhere = /^source\s*=\s*\{\s*(git|url)\s*=/m.test(block) || /^\[package\.source\]\s*\n\s*type\s*=\s*"(git|url)"/m.test(block);
        if (name && version && elsewhere) out.add(`${name}@${version}`);
      }
    }
  } catch {
    // unreadable: the version parser reports it
  }
  return out;
}

/** Poetry's poetry.lock (TOML): [[package]] tables with name and version. */
export function parsePoetryLock(text: string): [string, string][] {
  return packageTables(text).map(({ name, version }) => [name, version]);
}

/** Pipenv's Pipfile.lock (JSON): "default" and "develop" maps of name → { version: "==1.2.3" }. */
export function parsePipfileLock(text: string): [string, string][] {
  const lock = JSON.parse(text) as Record<string, Record<string, { version?: string }> | undefined>;
  const out: [string, string][] = [];
  for (const section of ["default", "develop"]) {
    for (const [name, spec] of Object.entries(lock[section] ?? {})) {
      const v = spec?.version?.replace(/^===?/, "");
      if (v) out.push([name, v]);
    }
  }
  return out;
}

/**
 * The [[package]] tables of a TOML lockfile (uv, Poetry, Cargo), without those of the project itself. These tools write
 * each the same way; one spelled differently would be skipped without a word, and the package in it with it.
 */
function packageTables(text: string): { name: string; version: string; block: string }[] {
  // "package =" is another spelling only above the first table: below one it is a key like any other (a dependency group named "package")
  const table = text.search(/^[ \t]*\[/m);
  const top = table < 0 ? text : text.slice(0, table);
  if (/^[ \t]*["']?package["']?[ \t]*[=.]/m.test(top) || /^(?!\[\[package\]\][ \t]*$|\[\[?package\.)[ \t]*\[\[?[ \t]*["']?package["']?[ \t]*[\].]/m.test(text)) throw new Error("a [[package]] table is not written the way package managers write it");
  return text.split(/^\[\[package\]\]\s*$/m).slice(1).flatMap((block) => {
    const [name, version] = ["name", "version"].map((key) => {
      const value = new RegExp(`^${key}\\s*=\\s*"([^"\\\\]+)"`, "m").exec(block)?.[1];
      if (!value && (key === "name" || new RegExp(`^[ \\t]*["']?${key}["']?[ \\t]*=`, "m").test(block))) throw new Error(`a [[package]] table without a readable ${key}`);
      return value;
    });
    return name && version ? [{ name, version, block }] : []; // uv leaves out the version of a project whose version is dynamic
  });
}

/** Cargo.lock: registry packages only (workspace members and git/path deps have no registry source). */
export function parseCargoLock(text: string): [string, string][] {
  return packageTables(text).flatMap(({ name, version, block }): [string, string][] => (/^source\s*=\s*"registry\+/m.test(block) ? [[name, version]] : []));
}

/** Dependency names declared in Cargo.toml ([dependencies], [dev-dependencies], [build-dependencies], target tables). */
export function directCargoNames(dir: string): Set<string> {
  const path = join(dir, "Cargo.toml");
  const names = new Set<string>();
  if (!existsSync(path)) return names;
  let inDeps = false;
  for (const raw of readFileSync(path, "utf8").split(/\r?\n/)) {
    const line = raw.trim();
    const header = line.match(/^\[(.+)\]$/);
    if (header?.[1]) {
      const h = header[1];
      const sub = h.match(/(?:^|\.)(?:dependencies|dev-dependencies|build-dependencies)\.([A-Za-z0-9_-]+)$/);
      if (sub?.[1]) {
        names.add(sub[1]);
        inDeps = false;
      } else {
        inDeps = /(?:^|\.)(?:dependencies|dev-dependencies|build-dependencies)$/.test(h);
      }
      continue;
    }
    if (!inDeps) continue;
    const m = line.match(/^([A-Za-z0-9_-]+)\s*=/);
    if (!m?.[1]) continue;
    const pkg = line.match(/package\s*=\s*"([^"]+)"/)?.[1];
    names.add(pkg ?? m[1]);
  }
  return names;
}

/**
 * go.mod: the require directives list the full module graph needed for the build since Go 1.17;
 * `// indirect` marks transitive ones. `replace` directives are honoured for module path and version.
 */
export function parseGoMod(text: string): { pairs: [string, string][]; direct: Set<string> } {
  const pairs: [string, string][] = [];
  const direct = new Set<string>();
  // replace directives: "from [fromVersion] => to [toVersion]"; a version on the left limits the replace to it.
  const replaces: { from: string; fromVersion?: string; to: [string, string] | null }[] = [];
  let block: "require" | "replace" | "other" | null = null;
  for (const raw of text.split(/\r?\n/)) {
    const indirect = /\/\/\s*indirect\b/.test(raw);
    const line = raw.replace(/\/\/.*$/, "").trim();
    if (!line) continue;
    const opener = line.match(/^(\w+)\s*\($/);
    if (opener?.[1]) {
      block = opener[1] === "require" ? "require" : opener[1] === "replace" ? "replace" : "other";
      continue;
    }
    if (line === ")") {
      block = null;
      continue;
    }
    let kind: "require" | "replace" | null = null;
    let body = line;
    const single = line.match(/^(require|replace)\s+(.+)$/);
    if (single?.[1] && single[2]) {
      kind = single[1] as "require" | "replace";
      body = single[2];
    } else if (block === "require" || block === "replace") {
      kind = block;
    }
    if (!kind) continue; // module, go, toolchain, exclude, retract…
    if (kind === "require") {
      const [mod, ver] = body.split(/\s+/);
      if (mod && ver) {
        pairs.push([mod, ver]);
        if (!indirect) direct.add(mod);
      }
    } else {
      const [left, right] = body.split("=>").map((x) => x.trim());
      const [from, fromVersion] = (left ?? "").split(/\s+/);
      const [to, toVer] = (right ?? "").split(/\s+/);
      if (!from) continue;
      // Local path replacements (./x, ../x, /abs) are not registry packages.
      replaces.push({ from, fromVersion: fromVersion || undefined, to: to && toVer && !/^[./]/.test(to) ? [to, toVer] : null });
    }
  }
  const out: [string, string][] = [];
  for (const [mod, ver] of pairs) {
    // A version-specific replace wins over a module-wide one, as in the go command.
    const r = replaces.find((x) => x.from === mod && x.fromVersion === ver) ?? replaces.find((x) => x.from === mod && !x.fromVersion);
    if (!r) {
      out.push([mod, ver]);
      continue;
    }
    if (r.to) {
      out.push(r.to);
      if (direct.has(mod)) direct.add(r.to[0]);
    }
  }
  return { pairs: out, direct };
}

/** Gemfile.lock: gems under the GEM specs section; DEPENDENCIES lists the direct ones. */
export function parseGemfileLock(text: string): { pairs: [string, string][]; direct: Set<string> } {
  const pairs: [string, string][] = [];
  const direct = new Set<string>();
  let section = "";
  let inSpecs = false;
  for (const raw of text.split(/\r?\n/)) {
    if (/^[A-Z][A-Z ]*$/.test(raw)) {
      section = raw.trim();
      inSpecs = false;
      continue;
    }
    if (section === "GEM" && raw.trim() === "specs:") {
      inSpecs = true;
      continue;
    }
    if (section === "GEM" && inSpecs) {
      const m = raw.match(/^ {4}([^\s(]+) \(([^)]+)\)$/);
      if (m?.[1] && m[2]) {
        // strip platform suffixes like "1.15.4-x86_64-linux" or "-java"
        const version = m[2].replace(/-(x86|x64|i386|i686|arm|aarch|universal|java|mingw|mswin|darwin|linux|ruby|wasm)[\w.-]*$/i, "");
        pairs.push([m[1], version]);
      }
    }
    if (section === "DEPENDENCIES") {
      const m = raw.match(/^ {2}([^\s!(]+)/);
      if (m?.[1]) direct.add(m[1]);
    }
  }
  return { pairs, direct };
}

/** composer.lock: "packages" and "packages-dev"; versions may carry a leading "v". */
export function parseComposerLock(text: string): [string, string][] {
  const lock = JSON.parse(text) as Record<string, { name?: string; version?: string }[] | undefined>;
  const out: [string, string][] = [];
  for (const section of ["packages", "packages-dev"]) {
    for (const p of lock[section] ?? []) {
      if (!p.name || !p.version || p.version.startsWith("dev-") || p.version.endsWith("-dev")) continue; // branches, not releases
      out.push([p.name, p.version.replace(/^v(?=\d)/, "")]);
    }
  }
  return out;
}

export function directComposerNames(dir: string): Set<string> {
  const path = join(dir, "composer.json");
  if (!existsSync(path)) return new Set();
  try {
    const pkg = JSON.parse(readText(path)) as Record<string, Record<string, string> | undefined>;
    return new Set([...Object.keys(pkg.require ?? {}), ...Object.keys(pkg["require-dev"] ?? {})]);
  } catch {
    return new Set();
  }
}

/** Combine two sightings of the same package version: direct anywhere wins, "via" lists are joined. */
export function mergeInto(prev: Dependency, d: Dependency): void {
  if (!d.external) delete prev.external; // one copy from the registry: check it as such
  if (d.direct) prev.direct = true;
  if (prev.direct) delete prev.via;
  else if (d.via) prev.via = [...new Set([...(prev.via ?? []), ...d.via])].sort();
}

function dedupe(deps: Dependency[]): Dependency[] {
  const map = new Map<string, Dependency>();
  for (const d of deps) {
    const key = depKey(d);
    const prev = map.get(key);
    if (!prev) map.set(key, d);
    else mergeInto(prev, d);
  }
  return [...map.values()];
}

/** package-lock.json / npm-shrinkwrap.json, lockfileVersion 1, 2 and 3. */
export function parsePackageLock(text: string): [string, string][] {
  const lock = JSON.parse(text) as {
    packages?: Record<string, { version?: string; name?: string; link?: boolean; resolved?: unknown }>;
    dependencies?: Record<string, LockV1Dep>;
  };
  const out: [string, string][] = [];
  if (lock.packages) {
    for (const [path, entry] of Object.entries(lock.packages)) {
      if (!path || entry.link) continue;
      const folder = lockedFolder(path);
      if (folder === null) continue; // workspace folder, not an installed package
      out.push(...installed(entry.version && !/^(file|link):/.test(entry.version) ? [entry.name ?? folder, entry.version] : null, entry.resolved));
    }
    return out;
  }
  const walk = (deps: Record<string, LockV1Dep> | undefined) => {
    for (const [name, d] of Object.entries(deps ?? {})) {
      // the version is an address for a URL dependency, and "npm:name@1.0.0" for an alias
      const address = tarballPackage(d.version);
      const alias = d.version?.match(/^npm:(.+)@([^@]+)$/);
      if (address) out.push(...installed(address, d.resolved));
      else out.push(...installed(alias ? [alias[1]!, alias[2]!] : d.version && !d.version.startsWith("file:") ? [name, d.version] : null, d.resolved));
      walk(d.dependencies);
    }
  };
  walk(lock.dependencies);
  return out;
}

interface LockV1Dep {
  version?: string;
  resolved?: unknown;
  dependencies?: Record<string, LockV1Dep>;
}

/** Split "name@version" where name may be scoped ("@scope/name@1.0.0"). */
export function splitNameVersion(spec: string): [string, string] | null {
  const at = spec.lastIndexOf("@");
  if (at <= 0) return null;
  return [spec.slice(0, at), spec.slice(at + 1)];
}

/**
 * bun.lock (bun 1.2+, text JSONC): "packages" maps each key to ["name@version", registry, info, integrity].
 * Workspace, link, file and git entries are not registry packages and are skipped.
 */
export function parseBunLock(text: string): [string, string][] {
  // JSONC: drop comments and trailing commas outside strings
  let json = "";
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (inString) {
      json += ch;
      if (ch === "\\") json += text[++i] ?? "";
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      json += ch;
    } else if (ch === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i++;
    } else if (ch === "/" && text[i + 1] === "*") {
      i = text.indexOf("*/", i + 2);
      if (i < 0) break;
      i++;
    } else json += ch;
  }
  json = json.replace(/,(\s*[}\]])/g, "$1");
  const doc = JSON.parse(json) as { packages?: Record<string, unknown> };
  const out: [string, string][] = [];
  for (const entry of Object.values(doc.packages ?? {})) {
    const id = Array.isArray(entry) && typeof entry[0] === "string" ? entry[0] : null;
    if (!id) continue;
    // Only a package from a registry has a string there: its address, empty when it is the usual one. A workspace, folder,
    // tarball or git entry has none; "name@https://…" is one of those, and can still be an address on a registry.
    const address = (entry as unknown[])[1];
    if (typeof address === "string") out.push(...installed(splitNameVersion(id), address));
    else out.push(...installed(null, /^.[^@]*@(.*)$/.exec(id)?.[1]));
  }
  return out;
}

/**
 * The contents of a pnpm-lock.yaml. pnpm 11+ can write two YAML documents into one file: one about pnpm itself
 * and config dependencies, then the project's lockfile. Everything in both gets installed, so the packages of
 * all documents count, and the last document's say about the project itself.
 */
export function pnpmLockDocument(text: string): Record<string, unknown> | null {
  // three readers ask for the same file, and a large one takes seconds
  if (lastPnpmLock?.text !== text) lastPnpmLock = { text, doc: parsePnpmDocument(text) };
  return lastPnpmLock.doc;
}
let lastPnpmLock: { text: string; doc: Record<string, unknown> | null } | undefined;

function parsePnpmDocument(text: string): Record<string, unknown> | null {
  // the library's own search for repeated keys compares each with all the others: minutes for 50,000 packages
  const docs = YAML.parseAllDocuments(text, { merge: true, uniqueKeys: false }).map((d) => {
    // merge conflict markers, for one: what is left of such a file is not what pnpm installs
    if (d.errors.length) throw new Error(d.errors[0]!.message.split("\n")[0]);
    YAML.visit(d, {
      Map: (_, map) => {
        if (new Set(map.items.map(({ key }) => (YAML.isScalar(key) ? String(key.value) : key))).size < map.items.length) throw new Error("a key is there twice");
      },
    });
    return d.toJS() as unknown;
  });
  const objects = docs.filter((d): d is Record<string, unknown> => !!d && typeof d === "object");
  if (objects.length < 2) return objects[0] ?? null;
  const merged: Record<string, unknown> = { ...objects.at(-1)! };
  for (const key of ["packages", "snapshots"]) if (objects.some((d) => d[key])) merged[key] = Object.assign({}, ...objects.map((d) => d[key]));
  return merged;
}

/** The name and version of an entry under "packages" in a pnpm-lock.yaml. */
function pnpmPackage(rawKey: string, entry?: { name?: string; version?: string }): [string, string] | null {
  if (entry?.name && entry.version) return [entry.name, entry.version];
  let key = rawKey.replace(/^\//, "");
  key = key.replace(/\(.*$/, ""); // peer suffix "(react@18.2.0)"
  // v9 has the address of a git or URL dependency in the key, and its version beside it
  const address = /^(.[^@]*)@([a-z][a-z+]*:.*)$/i.exec(key);
  if (address) {
    // a folder of the project, or Node itself, is no package
    if (/^(file|link):/i.test(address[2]!) || (/^(node|deno|bun)$/.test(address[1]!) && /^(runtime|tool):/.test(address[2]!))) return null;
    return [address[1]!, entry?.version ?? address[2]!];
  }
  key = key.replace(/(\/\d[^/_]*)_.*$/, "$1"); // v5 peer suffix after the version ("/foo/1.0.0_react@18"), never in a name
  // v5 uses "/name/1.2.3", v6+ uses "/name@1.2.3"
  let pair = splitNameVersion(key);
  if (!pair || pair[1].includes("/")) {
    const slash = key.lastIndexOf("/");
    if (slash > 0) pair = [key.slice(0, slash), key.slice(slash + 1)];
  }
  return pair && /^\d/.test(pair[1]) ? pair : null;
}

/** pnpm-lock.yaml, lockfile versions 5.x, 6.x and 9.x. */
export function parsePnpmLock(text: string): [string, string][] {
  const doc = pnpmLockDocument(text) as { packages?: Record<string, { name?: string; version?: string; resolution?: { tarball?: unknown } }> } | null;
  const out: [string, string][] = [];
  for (const [rawKey, entry] of Object.entries(doc?.packages ?? {})) {
    // "name@https://…" is a URL dependency: its name in the project says nothing about what the address holds
    const address = tarballPackage(entry?.resolution?.tarball) && /^\/?.[^@(]*@[a-z][a-z+]*:/i.test(rawKey);
    out.push(...installed(address ? null : pnpmPackage(rawKey, entry), entry?.resolution?.tarball));
  }
  return out;
}

/** What yarn 2+ writes in "resolution", when that is a package from a registry: what it installs, also when "version" says something else. */
export function yarnResolution(resolution: string): { name: string; version: string; url?: string } | null {
  const m = /^((?:@[^/@"]+\/)?[^@"\s]+)@npm:([^":\s]+)(.*)$/.exec(resolution);
  if (!m) return null;
  const url = /[:&]__archiveUrl=([^"&\s]+)/.exec(m[3]!)?.[1];
  return { name: m[1]!, version: m[2]!, ...(url ? { url: url.replace(/%([0-9a-f]{2})/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16))) } : {}) };
}

/**
 * The lines yarn writes. It also reads other spellings of its format (quoted keys, everything on one line, a value that
 * goes on in the next line) but writes none of them, and skipping one would hide a package.
 */
const QUOTED = String.raw`"(?:[^"\\]|\\\\)*"`;
const YARN_HEADER = new RegExp(`^(?:${QUOTED}|[^\\s"{},:]+)(?:, ?(?:${QUOTED}|[^\\s"{},:]+))*:$|^\\? ${QUOTED}$|^:$`);
const YARN_FIELD = new RegExp(String.raw`^ {2}(?!resolution )(?:[A-Za-z]+:|[A-Za-z]+:? (?:${QUOTED}|[^\s"'\\|>&*!{[][^\s"'\\]*)|conditions: [\w=&|().! -]+)$`);
const CONFLICT_MARKER = /^(<{7}|={7}|>{7}|\|{7})( [^:{]*)?$/;
/** A "resolution" that is code of the project itself. */
const YARN_LOCAL = /^(?:@[^/@\s]+\/)?[^@\s]+@(workspace|link|portal|file|patch|exec):/;

/** yarn.lock, both classic (v1) and berry (v2+). */
export function parseYarnLock(text: string): [string, string][] {
  const out: [string, string][] = [];
  let entry: { name: string | null; range: string; version?: string; resolved?: string; resolution?: string } | null = null;
  const close = () => {
    if (!entry) return;
    const { name, range, version, resolved, resolution } = entry;
    const written = name !== null && version !== undefined ? ([name, version] satisfies [string, string]) : null;
    entry = null;
    if (resolution === undefined) {
      // yarn 1. A URL dependency can have any name in the project: the address says what it is.
      out.push(...installed(written && !(/^https?:/i.test(range) && tarballPackage(resolved)) ? written : null, resolved));
      return;
    }
    const berry = yarnResolution(resolution);
    if (berry) out.push(...installed([berry.name, berry.version], berry.url));
    else if (written && !YARN_LOCAL.test(resolution)) out.push(written);
  };
  let previous: "header" | "field" | "map" | "other" = "other";
  for (const line of text.split(/\r\n|\r|\n/)) {
    if (!line.trim() || line.startsWith("#")) continue;
    const refuse = () => new Error(`not a line that yarn writes: ${line.trim().slice(0, 60)}`);
    if (line.startsWith("    ") && previous === "map") continue;
    if (CONFLICT_MARKER.test(line)) {
      // yarn merges both sides by itself. Under an entry, each side is an entry of its own with the same header.
      const above = entry as { name: string | null; range: string } | null;
      close();
      entry = { name: above?.name ?? null, range: above?.range ?? "" };
      if (previous === "header") previous = "field";
      continue;
    }
    if (previous === "header" || line.startsWith("  ")) {
      if (!YARN_FIELD.test(line)) throw refuse();
      previous = line.endsWith(":") ? "map" : "field";
      const [, key, raw] = /^ {2}(version|resolved|resolution):? (.*)$/.exec(line) ?? [];
      if (!key || !entry) continue;
      const value = raw!.replace(/^"|"$/g, "");
      // yarn drops the space in "chalk@npm: 5.6.1"
      if (/\s/.test(value) && (key === "resolved" ? /^\s*https?:/i.test(value) : !YARN_LOCAL.test(value))) throw refuse();
      // twice, or yarn 1's address next to yarn 2's: which of them counts depends on the version of yarn
      const field = key as "version" | "resolved" | "resolution";
      if (entry[field] !== undefined || (field !== "version" && (entry.resolved ?? entry.resolution) !== undefined)) throw refuse();
      entry[field] = value;
      continue;
    }
    if (!YARN_HEADER.test(line)) throw refuse();
    if (line.startsWith("? ")) continue; // a long header: its ":" is on the next line
    previous = "header";
    close();
    entry = { name: null, range: "" };
    const first = line.slice(0, -1).split(",")[0]!.trim().replace(/^"|"$/g, "");
    if (!first || first === "__metadata" || /@(workspace|patch|link|file):/.test(first)) continue;
    const npmProto = first.indexOf("@npm:");
    if (npmProto > 0) {
      // berry: "name@npm:^1.0.0" or alias "alias@npm:real@^1.0.0"
      const target = first.slice(npmProto + "@npm:".length);
      const aliased = splitNameVersion(target);
      entry.name = aliased && !/^[\^~<>=*\d]/.test(target) ? aliased[0] : first.slice(0, npmProto);
    } else [entry.name, entry.range] = splitNameVersion(first) ?? [null, ""];
  }
  close();
  return out;
}

/**
 * The options ("-r dev.txt") and requirements ("name==1.0") of a requirements file, read the way pip reads it: a line
 * that ends in "\" goes on in the next one, unless it is a comment. Throws when the text is in an encoding that hides them.
 */
export function requirementLines(text: string): string[] {
  if (text.includes("\0")) throw new Error("text encoding not supported");
  const lines: string[] = [];
  let joined = "";
  // the line ends of Python's splitlines(), and the one character it calls a space that JavaScript does not
  for (const line of text.replace(/\x1f/g, " ").split(/\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/)) {
    const comment = /^\s*#/.test(line);
    if (line.endsWith("\\") && !comment) {
      let end = line.length;
      while (line[end - 1] === "\\") end--;
      joined += line.slice(0, end).replace(/^\\+/, "");
      continue;
    }
    lines.push(comment ? joined : joined + line);
    joined = "";
  }
  lines.push(joined);
  return lines
    .map((l) => l.replace(/(^|\s)#.*$/, "").replace(/\s+/g, " ").trim())
    .filter(Boolean)
    .flatMap((l) => (l.startsWith("-") ? l.split(/ (?=-)/) : l.replace(/ -.*$/, "").replace(/^([\w.-]+ ?(?:\[[^\]]*\])?) ?\(([^()]*)\)/, "$1$2")));
}

/** requirements.txt: only exact pins (name==version) are resolvable without running pip. */
export function parseRequirements(text: string): [string, string][] {
  return requirementLines(text).flatMap((line): [string, string][] => {
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*) ?(?:\[[^\]]*\])? ?===? ?([^\s;,*$]+)(?=[ ;,]|$)/.exec(line);
    return m ? [[m[1]!, m[2]!]] : [];
  });
}

/** The lines of a requirements file that name a package without an exact version. */
export function unpinned(text: string): string[] {
  return requirementLines(text).filter((l) => /^[A-Za-z0-9]/.test(l) && !/^[^;]*[\\/]/.test(l) && !parseRequirements(l).length);
}

/** uv.lock (TOML): read name/version pairs from [[package]] tables. */
export function parseUvLock(text: string): [string, string][] {
  const isLocal = /^source\s*=\s*\{\s*(editable|virtual|directory)\s*=/m;
  return packageTables(text).flatMap(({ name, version, block }): [string, string][] => (isLocal.test(block) ? [] : [[name, version]]));
}
