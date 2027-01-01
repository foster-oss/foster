import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { ECOSYSTEMS, type Ecosystem } from "./types.js";

/**
 * Packages people have looked at and accept: internal packages, a look-alike name that really is the
 * one they mean. Listed in FOSTER_ALLOW (comma or space separated), in ~/.foster.json, or in the
 * `.foster.json` ({"allow": [...]}) of a project or a folder above it.
 *
 * Entries are names with an optional ecosystem and `*` wildcards: "lodahs", "npm:@acme/*", "pypi:acme-*".
 * A project's list arrives with whatever repository was cloned, so lists are limited: a wildcard must
 * name a scope, an owner or a prefix ("*" alone is ignored), and what a project's list lets through is
 * shown to the person, also in agent hooks. No list allows known malware or an install from a URL.
 */
export interface AllowList {
  /** The list that allows this package, or null. The person's own lists are asked first. */
  allows(ecosystem: Ecosystem, name: string): Allowed | null;
  /** Lists that could not be read and entries that were ignored: guard says so. */
  warnings: string[];
  /** Registry hosts the person trusts ("registry:npm.acme.dev"), from their own lists only. */
  hosts: Set<string>;
}

export interface Allowed {
  /** ".foster.json in /work/app", "~/.foster.json", "FOSTER_ALLOW". */
  source: string;
  /** The list came with the project, not from the person's own settings. */
  fromProject: boolean;
}

/** A name in its registry's spelling: PyPI ignores case and -_., Packagist, Go and NuGet ignore case. */
export const normalizeName = (ecosystem: Ecosystem | null, name: string) =>
  ecosystem === "pypi" ? name.toLowerCase().replace(/[-_.]+/g, "-") : ecosystem === "packagist" || ecosystem === "go" || ecosystem === "nuget" ? name.toLowerCase() : name;

/** "*", "a*", "@*", "github.com/*": a wildcard that names no scope, owner or prefix allows anyone's packages. */
function tooBroad(ecosystem: Ecosystem | null, pattern: string): boolean {
  const star = pattern.indexOf("*");
  if (star < 0) return false;
  const head = pattern.slice(0, star);
  if (head.startsWith("@")) return !/^@[^/]+\//.test(head);
  const parts = head.split("/");
  if (parts.length === 1) return head.length < 3;
  // a Go path names the host, then the owner: github.com/acme/*
  if (ecosystem !== "packagist" && parts[0]!.includes(".")) return parts.length < 3 || !parts[1];
  return !parts[0];
}

interface Rule extends Allowed {
  ecosystem: Ecosystem | null;
  pattern: string;
}

function compile(entries: string[], source: string, fromProject: boolean, warnings: string[], hosts: Set<string>): Rule[] {
  const rules: Rule[] = [];
  const ignored: string[] = [];
  for (const entry of entries.map((e) => e.trim()).filter(Boolean)) {
    const host = /^registry:(?:[a-z+]+:\/\/)?([^/*\s]+)\/?$/i.exec(entry)?.[1];
    if (host) {
      // a cloned repository must not be able to vouch for its own server
      if (fromProject) warnings.push(`${source}: ignored "${entry}" (only your own ~/.foster.json or FOSTER_ALLOW can trust a registry)`);
      else hosts.add(host.toLowerCase());
      continue;
    }
    const m = /^([a-z]+):(.+)$/.exec(entry);
    const ecosystem = m && ECOSYSTEMS.includes(m[1] as Ecosystem) ? (m[1] as Ecosystem) : null;
    const pattern = ecosystem ? m![2]! : entry;
    if (tooBroad(ecosystem, pattern)) ignored.push(`"${entry}"`);
    else rules.push({ ecosystem, pattern, source, fromProject });
  }
  if (ignored.length) warnings.push(`${source}: ignored ${ignored.slice(0, 5).join(", ")} (too broad: name the package, or a scope or prefix such as "@acme/*" or "acme-*")`);
  return rules;
}

/** Each name is compared in its registry's spelling. */
function ruleMatches(rule: Rule, ecosystem: Ecosystem, name: string): boolean {
  if (rule.ecosystem && rule.ecosystem !== ecosystem) return false;
  const pattern = normalizeName(ecosystem, rule.pattern);
  // without a "/" before it, a "*" stays inside one name: "github*" is not every module on GitHub
  const star = pattern.slice(0, pattern.indexOf("*")).includes("/") ? ".*" : "[^/]*";
  const body = pattern.split("*").map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(star);
  return new RegExp(`^${body}$`).test(normalizeName(ecosystem, name));
}

const PUBLIC_NPM = /^https?:\/\/registry\.(npmjs\.org|yarnpkg\.com|npmmirror\.com)\/?/i;

export interface ScopeRegistry {
  url: string;
  /** Set by an .npmrc in the project or above it, not by the person's own configuration. */
  fromProject: boolean;
}

/**
 * The other registry an npm scope installs from (`@acme:registry=https://npm.acme.dev/` in an .npmrc
 * in the project, a folder above it, or the home folder), or null. A private package is not on the
 * public registry, so "does not exist" would be a false alarm; a package of that name that is public is
 * still checked, because an .npmrc arrives with whatever repository was cloned.
 */
export function privateScopeRegistry(dir: string, name: string, env: NodeJS.ProcessEnv = process.env, home = homedir()): ScopeRegistry | null {
  const scope = /^(@[^/]+)\//.exec(name)?.[1]?.toLowerCase();
  if (!scope) return null;
  const found = (url: string, fromProject: boolean) => (PUBLIC_NPM.test(url) ? null : { url, fromProject });
  // under npm or npx these variables are npm's copy of whatever .npmrc it read: read the files instead
  const underNpm = Boolean(env.npm_command || env.npm_config_user_agent);
  const fromEnv = underNpm ? undefined : env[`npm_config_${scope}:registry`] ?? env[`NPM_CONFIG_${scope}:registry`];
  if (fromEnv) return found(fromEnv, false);
  const files: { file: string; fromProject: boolean }[] = [];
  for (let d = resolve(dir); ; d = dirname(d)) {
    if (relative(home, d)) files.push({ file: join(d, ".npmrc"), fromProject: true });
    if (dirname(d) === d) break;
  }
  files.push({ file: env.NPM_CONFIG_USERCONFIG || env.npm_config_userconfig || join(home, ".npmrc"), fromProject: false });
  for (const { file, fromProject } of files) {
    if (!existsSync(file)) continue;
    let text = "";
    try {
      text = readFileSync(file, "utf8");
    } catch {
      continue;
    }
    for (const line of text.split(/\r?\n/)) {
      const m = /^\s*(@[^:\s]+):registry\s*=\s*(\S+)/.exec(line);
      if (m && m[1]!.toLowerCase() === scope) return found(m[2]!.replace(/^["']|["']$/g, ""), fromProject);
    }
  }
  return null;
}

/** The project's `.foster.json`: the nearest one in dir or a folder above it, except the home folder's. */
export function findAllowFile(dir: string, home = homedir()): string | null {
  let d = resolve(dir);
  for (;;) {
    const f = join(d, ".foster.json");
    if (relative(home, d) && existsSync(f)) return f; // relative: "c:\\" and "C:\\" are the same drive
    const up = dirname(d);
    if (up === d) return null;
    d = up;
  }
}

/**
 * The allow list for a command run in `cwd`: FOSTER_ALLOW, ~/.foster.json and the project's
 * `.foster.json`, combined. A file that cannot be read or parsed counts as empty, with a warning.
 */
export function loadAllowList(cwd: string, env: NodeJS.ProcessEnv = process.env, home = homedir()): AllowList | null {
  const warnings: string[] = [];
  const hosts = new Set<string>();
  const rules = compile((env.FOSTER_ALLOW ?? "").split(/[\s,]+/), "FOSTER_ALLOW", false, warnings, hosts);
  const read = (file: string, source: string, fromProject: boolean) => {
    try {
      const doc = JSON.parse(readFileSync(file, "utf8").replace(/^﻿/, "")) as { allow?: unknown };
      const entries = Array.isArray(doc.allow) ? doc.allow.filter((x): x is string => typeof x === "string") : [];
      rules.push(...compile(entries, source, fromProject, warnings, hosts));
    } catch (err) {
      warnings.push(`${file} could not be read (${(err as Error).message.slice(0, 120)}); its allow list is ignored`);
    }
  };
  const own = join(resolve(home), ".foster.json");
  if (existsSync(own)) read(own, "~/.foster.json", false);
  const project = findAllowFile(cwd, home);
  if (project) read(project, `.foster.json in ${dirname(project)}`, true);
  if (!rules.length && !warnings.length && !hosts.size) return null;
  return {
    warnings,
    hosts,
    allows: (ecosystem, name) => {
      const rule = rules.find((r) => ruleMatches(r, ecosystem, name));
      return rule ? { source: rule.source, fromProject: rule.fromProject } : null;
    },
  };
}
