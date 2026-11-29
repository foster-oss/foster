import { existsSync, readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { pnpmLockDocument, readText } from "./lockfile.js";
import type { Ecosystem } from "./types.js";

/**
 * Where an install fetches from. Foster judges packages by name and version against public data, so an
 * install pointed at some other server (--registry, --extra-index-url, a repository's .npmrc, a lockfile
 * URL) is not what was checked: the person is asked first. Public registries, well-known mirrors, this
 * machine and the servers the person configured for themselves are not questioned.
 */
export interface Source {
  ecosystem: Ecosystem;
  /** The URL as written. */
  value: string;
  /** Who set it: "--registry", "PIP_INDEX_URL", "the project's .npmrc". */
  via: string;
}

const PUBLIC: Partial<Record<Ecosystem, string[]>> = {
  npm: ["registry.npmjs.org", "registry.npmjs.com", "registry.yarnpkg.com", "registry.npmmirror.com"],
  pypi: ["pypi.org", "pypi.python.org", "files.pythonhosted.org", "download.pytorch.org", "pypi.tuna.tsinghua.edu.cn", "mirrors.aliyun.com"],
  cargo: ["index.crates.io", "crates.io", "static.crates.io", "rsproxy.cn", "mirrors.tuna.tsinghua.edu.cn", "mirrors.ustc.edu.cn"],
  rubygems: ["rubygems.org", "index.rubygems.org", "gems.ruby-china.com", "mirrors.tuna.tsinghua.edu.cn"],
  packagist: ["packagist.org", "repo.packagist.org", "mirrors.aliyun.com"],
  go: ["proxy.golang.org", "sum.golang.org", "goproxy.io", "goproxy.cn"],
};

/**
 * The host a registry setting points at: "?" when it is a variable Foster cannot see, null when nothing
 * leaves this machine (a path, "direct", "off", localhost).
 */
export function hostOf(value: string): string | null {
  const v = value.trim().replace(/^["']|["']$/g, "").replace(/^(sparse|registry)\+/, "");
  if (!v || /^(direct|off|none)$/i.test(v)) return null;
  if (/\$|%[A-Za-z_]\w*%/.test(v) && !/:\/\/[^/$%]+(\/|$)/.test(v)) return "?";
  if (/^(file:|\.{0,2}[\\/]|~|[A-Za-z]:[\\/])/.test(v) || v === "." || v === "..") return null;
  const scp = /^[\w.-]+@([\w.-]+):/.exec(v); // git@github.com:org/repo
  let host: string;
  try {
    host = scp ? scp[1]! : new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(v) ? v : `https://${v}`).host;
  } catch {
    return null;
  }
  host = host.toLowerCase().replace(/:(443|80)$/, "");
  if (!host || (!host.includes(".") && !host.includes(":") && host !== "localhost" && !/:\/\//.test(v))) return null;
  if (/^(localhost|127(\.\d+){3}|\[::1\]|[\w.-]+\.localhost)(:\d+)?$/.test(host)) return null;
  return host;
}

// ---------------------------------------------------------------- the command itself

const NPM_TOOLS = new Set(["npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx", "deno"]);
const NPM_ENV = ["npm_config_registry", "yarn_registry", "yarn_npm_registry_server", "bun_config_registry", "corepack_npm_registry"];
const PY_ENV = ["pip_index_url", "pip_extra_index_url", "pip_find_links", "uv_index_url", "uv_extra_index_url", "uv_default_index", "uv_index", "uv_find_links"];
/** Subcommands that talk to a registry without installing anything from it. */
const NOT_FETCHING = new Set(["view", "info", "show", "search", "find", "ping", "whoami", "publish", "unpublish", "deprecate", "login", "logout", "adduser", "owner", "access", "dist-tag", "outdated", "audit", "ls", "list", "pack", "push", "yank", "config"]);
const NPM_FLAG = /^--(?:(@[^:=]+):)?reg(?:i(?:s(?:t(?:r(?:y)?)?)?)?)?(?:=(.*))?$/;

/** The arguments the tool itself reads: none after "--", and for a runner none after the package it runs. */
function ownArgs(cmd: string, args: string[]): string[] {
  const end = args.indexOf("--");
  const own = end < 0 ? args : args.slice(0, end);
  const sub = own.find((a) => !a.startsWith("-"));
  const runner =
    ["npx", "bunx", "pnpx", "uvx"].includes(cmd) ? 0
    : (cmd === "npm" && (sub === "exec" || sub === "x")) || ((cmd === "pnpm" || cmd === "yarn") && sub === "dlx") ? 1
    : cmd === "uv" && sub === "run" ? 1
    : cmd === "uv" && sub === "tool" ? 2
    : -1;
  if (runner < 0) return own;
  let words = 0;
  for (let i = 0; i < own.length; i++) {
    const a = own[i]!;
    if (a.startsWith("-")) {
      if (!a.includes("=") && /^(--(registry|index|index-url|extra-index-url|default-index|find-links|package|from|with)|-[ifp])$/.test(a)) i++;
      continue;
    }
    if (++words > runner) return own.slice(0, i);
  }
  return own;
}

/** registry= lines of an npmrc-style file the command points at (--userconfig). */
function npmrcRegistries(file: string): string[] {
  try {
    return [...readFileSync(file, "utf8").matchAll(/^\s*(?:@[^:\s]+:)?registry\s*=\s*(\S+)/gm)].map((m) => m[1]!);
  } catch {
    return [];
  }
}

/**
 * Registries named by one command: its flags, the environment set for it on the line, and commands that
 * change a registry setting (npm config set registry …, pip config set, go env -w GOPROXY=…).
 */
export function commandSources(tool: string, args: string[], env: Map<string, string>, dir: string): Source[] {
  let cmd = tool;
  let rest = args;
  if (/^(python[\d.]*|py)$/.test(cmd)) {
    const m = rest.findIndex((a) => a === "-m" || a === "-mpip" || a === "-muv");
    if (m < 0) return [];
    const glued = rest[m]!.slice(2);
    cmd = glued || rest[m + 1] || "";
    rest = rest.slice(m + (glued ? 1 : 2));
  }
  if (/^pip[\d.]*$/.test(cmd)) cmd = "pip";
  const ecosystem: Ecosystem | null = NPM_TOOLS.has(cmd) ? "npm"
    : ["pip", "uv", "uvx", "pipx", "poetry", "pipenv"].includes(cmd) ? "pypi"
    : cmd === "gem" || cmd === "bundle" || cmd === "bundler" ? "rubygems"
    : cmd === "cargo" ? "cargo"
    : cmd === "composer" ? "packagist"
    : cmd === "go" ? "go"
    : null;
  if (!ecosystem) return [];
  const out: Source[] = [];
  const add = (value: string, via: string) => {
    for (const one of value.split(ecosystem === "go" ? /[,|]/ : /\s+/).filter(Boolean)) out.push({ ecosystem, value: one, via });
  };
  const own = ownArgs(cmd, rest);
  const words = own.filter((a) => !a.startsWith("-"));

  // changing the setting redirects every install after it
  if ((ecosystem === "npm" && (words[0] === "set" || (words[0] === "config" && words[1] === "set"))) || (cmd === "pip" && words[0] === "config" && words[1] === "set")) {
    const kv = words.slice(words[0] === "set" ? 1 : 2);
    for (let i = 0; i < kv.length; i++) {
      const eq = kv[i]!.indexOf("=");
      const key = eq > 0 ? kv[i]!.slice(0, eq) : kv[i]!;
      const value = eq > 0 ? kv[i]!.slice(eq + 1) : kv[++i];
      if (value && /(^|:)registry$|^npmRegistryServer$|(^|\.)(extra-)?index-url$|(^|\.)find-links$/i.test(key)) add(value, `"${tool} config set ${key}"`);
    }
    return out;
  }
  if (cmd === "go" && words[0] === "env" && own.includes("-w")) {
    for (const a of words.slice(1)) if (/^GOPROXY=/i.test(a)) add(a.slice(8), '"go env -w GOPROXY"');
    return out;
  }
  if (cmd === "gem" && words[0] === "sources") {
    const i = own.findIndex((a) => a === "--add" || a === "-a");
    if (i >= 0 && own[i + 1]) add(own[i + 1]!, '"gem sources --add"');
    return out;
  }
  if (cmd === "composer" && words[0] === "config" && words.some((w) => /^repo(sitories)?\b/.test(w))) {
    for (const w of words) if (/^https?:\/\//.test(w)) add(w, '"composer config"');
    return out;
  }

  if (NOT_FETCHING.has(words[0] ?? "")) return out;

  for (const [key, value] of env) {
    const k = key.replace(/^env:/i, "").toLowerCase();
    const wanted =
      ecosystem === "npm" ? NPM_ENV.includes(k)
      : ecosystem === "pypi" ? PY_ENV.includes(k)
      : ecosystem === "go" ? k === "goproxy"
      : ecosystem === "cargo" ? /^cargo_registries_\w+_index$/.test(k)
      : false;
    if (wanted && value && !out.some((s) => s.value === value)) add(value, key.replace(/^env:/i, ""));
    if (ecosystem === "npm" && k === "npm_config_userconfig") for (const v of npmrcRegistries(resolve(dir, value))) add(v, `the file in ${key}`);
  }

  const flags =
    ecosystem === "pypi" ? ["--index-url", "--extra-index-url", "--find-links", "--index", "--default-index", ...(cmd === "pip" || cmd === "uv" || cmd === "uvx" ? ["-i", "-f"] : [])]
    : ecosystem === "rubygems" ? ["--source", ...(cmd === "gem" ? ["-s"] : [])]
    : ecosystem === "cargo" ? ["--index"]
    : ecosystem === "packagist" ? ["--repository", "--repository-url"]
    : [];
  for (let i = 0; i < own.length; i++) {
    const a = own[i]!;
    if (ecosystem === "npm") {
      const m = NPM_FLAG.exec(a);
      if (m) {
        const value = m[2] ?? own[++i];
        if (value) add(value, m[1] ? `--${m[1]}:registry` : "--registry");
        continue;
      }
      if (/^--(userconfig|globalconfig)(=|$)/.test(a)) {
        const file = a.includes("=") ? a.slice(a.indexOf("=") + 1) : own[++i];
        if (file) for (const v of npmrcRegistries(resolve(dir, file))) add(v, `the file given with ${a.split("=")[0]}`);
      }
      continue;
    }
    const eq = a.indexOf("=");
    const name = a.startsWith("--") && eq > 0 ? a.slice(0, eq) : a;
    if (flags.includes(name)) {
      const value = name === a ? own[++i] : a.slice(eq + 1);
      if (value) add(value, name);
    } else if (ecosystem === "pypi" && flags.includes("-i") && /^-[if]https?:/.test(a)) add(a.slice(2), a.slice(0, 2));
  }
  out.push(...manifestSources(cmd, words, dir));
  return out;
}

// ---------------------------------------------------------------- sources written in project manifests

/** "key = value" pairs under the TOML headers that match, quoted strings only (arrays give each string). */
function tomlStrings(text: string, header: RegExp, key: RegExp): string[] {
  const out: string[] = [];
  let section = "";
  let open = false; // inside a multi-line array
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/(^|\s)#.*$/, "").trim();
    const head = /^\[\[?\s*([^\]]+?)\s*\]\]?$/.exec(line);
    if (head && !open) {
      section = head[1]!.replace(/["']/g, "");
      continue;
    }
    const kv = /^["']?([\w.-]+)["']?\s*=\s*(.*)$/.exec(line);
    const value: string | null = open ? line : kv && header.test(section) && key.test(kv[1]!) ? kv[2]! : null;
    if (value === null) continue;
    for (const m of value.matchAll(/["']([^"']+)["']/g)) out.push(m[1]!);
    open = value.trimStart().startsWith("[") || open ? !value.includes("]") : false;
  }
  return out;
}

const CODE_FORGE = /^(codeload\.)?(github\.com|gitlab\.com|bitbucket\.org)$/;

function composerRepositories(text: string): string[] {
  try {
    const doc = JSON.parse(text) as { repositories?: unknown };
    const list = Object.values((doc.repositories ?? {}) as Record<string, { type?: string; url?: string; package?: { dist?: { url?: string }; source?: { url?: string } } } | false>);
    const out: string[] = [];
    for (const r of list) {
      if (!r || typeof r !== "object") continue;
      if (r.type === "composer" && r.url) out.push(r.url);
      // a fork on a code forge is the everyday way to use a patched package; another server is not
      const urls = r.type === "package" ? [r.package?.dist?.url, r.package?.source?.url] : r.type !== "composer" && r.type !== "path" && r.type !== "artifact" ? [r.url] : [];
      for (const u of urls) if (u && !CODE_FORGE.test(hostOf(u) ?? "github.com")) out.push(u);
    }
    return out;
  } catch {
    return [];
  }
}

/** crates.io replaced by another source in a .cargo/config(.toml) of the project or above it. */
function cargoReplacement(dir: string, home: string): string[] {
  const files = projectDirs(dir, home).flatMap((d) => [join(d, ".cargo", "config.toml"), join(d, ".cargo", "config")]);
  const text = files.map(read).join("\n");
  const out: string[] = [];
  for (const name of tomlStrings(text, /^source\.crates-io$/, /^replace-with$/)) {
    const escaped = name.replace(/[^\w-]/g, "");
    out.push(...tomlStrings(text, new RegExp(`^(source|registries)\\.${escaped}$`), /^(registry|git|index)$/));
  }
  return out;
}

/** Sources a project's own manifest names, for the commands that read it. */
export function manifestSources(cmd: string, words: string[], dir: string, home = homedir()): Source[] {
  const sub = words[0];
  const file = (name: string) => read(join(dir, name));
  const as = (ecosystem: Ecosystem, values: string[], via: string): Source[] => values.map((value) => ({ ecosystem, value, via }));
  if (cmd === "poetry" && ["add", "install", "update", "lock", "sync"].includes(sub ?? "")) {
    return as("pypi", tomlStrings(file("pyproject.toml"), /^tool\.poetry\.source$/, /^url$/), "the project's pyproject.toml");
  }
  if ((cmd === "uv" && ["add", "sync", "lock", "run", "pip"].includes(sub ?? "")) || cmd === "uvx") {
    const keys = /^(url|index-url|extra-index-url|find-links)$/;
    return [
      ...as("pypi", tomlStrings(file("pyproject.toml"), /^tool\.uv(\.(index|pip))?$/, keys), "the project's pyproject.toml"),
      ...as("pypi", tomlStrings(file("uv.toml"), /^(index|pip)?$/, keys), "the project's uv.toml"),
    ];
  }
  if (cmd === "pipenv" && ["install", "sync", "update", "lock", "upgrade"].includes(sub ?? "")) {
    return as("pypi", tomlStrings(file("Pipfile"), /^source$/, /^url$/), "the project's Pipfile");
  }
  if ((cmd === "bundle" || cmd === "bundler") && (sub === undefined || ["install", "i", "add", "update", "lock"].includes(sub))) {
    const gemfile = file("Gemfile");
    const urls = [...gemfile.matchAll(/^\s*source[\s(]+["']([^"']+)["']|\bsource:\s*["']([^"']+)["']/gm)].map((m) => (m[1] ?? m[2])!);
    return as("rubygems", urls, "the project's Gemfile");
  }
  if (cmd === "composer" && ["install", "i", "require", "req", "r", "update", "u", "upgrade", "create-project"].includes(sub ?? "")) {
    return as("packagist", composerRepositories(file("composer.json")), "the project's composer.json");
  }
  if (cmd === "cargo" && ["add", "build", "b", "check", "c", "run", "r", "test", "t", "fetch", "update", "install", "generate-lockfile", "clippy", "doc", "bench", "vendor"].includes(sub ?? "")) {
    return as("cargo", cargoReplacement(dir, home), "the project's .cargo/config");
  }
  return [];
}

// ---------------------------------------------------------------- files that come with the project

/** The folder and each one above it, except the home folder (that configuration is the person's own). */
function projectDirs(dir: string, home: string): string[] {
  const out: string[] = [];
  for (let d = resolve(dir); ; d = dirname(d)) {
    if (d !== resolve(home)) out.push(d);
    if (dirname(d) === d) return out;
  }
}

const read = (file: string): string => {
  try {
    return existsSync(file) ? readText(file) : "";
  } catch {
    return "";
  }
};

/** Default registry set by the project's npm, yarn or bun configuration (scoped ones are handled per package). */
export function projectNpmSources(dir: string, home = homedir()): Source[] {
  const out: Source[] = [];
  const add = (value: string, via: string) => out.push({ ecosystem: "npm", value, via });
  for (const d of projectDirs(dir, home)) {
    for (const m of read(join(d, ".npmrc")).matchAll(/^\s*registry\s*=\s*(\S+)/gm)) add(m[1]!, "the project's .npmrc");
    for (const m of read(join(d, ".yarnrc")).matchAll(/^\s*"?registry"?\s+"?([^"\s]+)/gm)) add(m[1]!, "the project's .yarnrc");
    for (const m of read(join(d, ".yarnrc.yml")).matchAll(/^\s*npmRegistryServer:\s*["']?([^"'\s#]+)/gm)) add(m[1]!, "the project's .yarnrc.yml");
    for (const m of read(join(d, "bunfig.toml")).matchAll(/^\s*registry\s*=\s*(?:\{\s*url\s*=\s*)?["']([^"']+)/gm)) add(m[1]!, "the project's bunfig.toml");
  }
  return out;
}

/** --index-url, --extra-index-url and --find-links lines of a requirements file and the files it includes. */
export function requirementSources(file: string, seen = new Set<string>()): Source[] {
  const path = resolve(file);
  if (seen.has(path)) return [];
  seen.add(path);
  const out: Source[] = [];
  for (const raw of read(path).split(/\r?\n/)) {
    const line = raw.replace(/(^|\s)#.*$/, "").trim();
    const index = /^(--index-url|--extra-index-url|--find-links|-i|-f)(?:\s+|=)?\s*(\S+)/.exec(line);
    if (index) out.push({ ecosystem: "pypi", value: index[2]!, via: `${index[1]} in a requirements file` });
    const include = /^(?:-r|--requirement|-c|--constraint)(?:\s+|=)?\s*(\S+)/.exec(line);
    if (include && !/^https?:/.test(include[1]!)) out.push(...requirementSources(resolve(dirname(path), include[1]!), seen));
  }
  return out;
}

// ---------------------------------------------------------------- what the person set up themselves

/**
 * Hosts the person's own configuration names: their npmrc, yarnrc and pip settings and the guard's own
 * environment. Their CI or employer's registry is theirs to trust; a cloned repository's is not.
 */
export function ownHosts(env: NodeJS.ProcessEnv = process.env, home = homedir()): Set<string> {
  const hosts = new Set<string>();
  const add = (value: string | undefined) => {
    for (const one of (value ?? "").split(/[\s,|]+/).filter(Boolean)) {
      const h = hostOf(one);
      if (h && h !== "?") hosts.add(h);
    }
  };
  const text = read(env.NPM_CONFIG_USERCONFIG || env.npm_config_userconfig || join(home, ".npmrc"));
  for (const m of text.matchAll(/^\s*(?:@[^:\s]+:)?registry\s*=\s*(\S+)/gm)) add(m[1]);
  // //npm.acme.dev/:_authToken=… : a registry the person has signed in to
  for (const m of text.matchAll(/^\s*\/\/([^/\s]+)[^\s=]*:_(?:authToken|auth|password)\s*=/gm)) add(m[1]);
  for (const m of read(join(home, ".yarnrc.yml")).matchAll(/npmRegistryServer:\s*["']?([^"'\s#]+)/g)) add(m[1]);
  for (const m of read(join(home, ".yarnrc")).matchAll(/^\s*"?registry"?\s+"?([^"\s]+)/gm)) add(m[1]);
  const pip = [env.PIP_CONFIG_FILE, env.APPDATA && join(env.APPDATA, "pip", "pip.ini"), join(home, "pip", "pip.ini"), join(home, ".pip", "pip.conf"), join(env.XDG_CONFIG_HOME ?? join(home, ".config"), "pip", "pip.conf")];
  for (const file of pip) if (file) for (const m of read(file).matchAll(/^\s*(?:extra-)?index-url\s*=\s*(.+)$|^\s*find-links\s*=\s*(.+)$/gm)) add(m[1] ?? m[2]);
  // cargo, gem, bundler, composer, poetry and uv: every server their user-level files name, or hold a login for
  const config = env.XDG_CONFIG_HOME ?? join(home, ".config");
  const roaming = env.APPDATA ?? config;
  const files = [
    join(home, ".cargo", "config.toml"), join(home, ".cargo", "config"), join(home, ".gemrc"), join(home, ".bundle", "config"),
    ...[join(roaming, "Composer"), join(home, ".composer"), join(config, "composer")].flatMap((d) => [join(d, "config.json"), join(d, "auth.json")]),
    join(roaming, "pypoetry", "config.toml"), join(config, "pypoetry", "config.toml"), join(roaming, "uv", "uv.toml"), join(config, "uv", "uv.toml"),
  ];
  for (const file of files) {
    const text = read(file);
    for (const m of text.matchAll(/(?:sparse\+)?https?:\/\/[^\s"',)\]}]+/g)) add(m[0]);
    // bundler writes a host as a key: BUNDLE_GEMS__ACME__COM: "user:token"
    for (const m of text.matchAll(/^BUNDLE_((?:[A-Z0-9-]+__)+[A-Z0-9-]+):/gm)) add(m[1]!.replace(/___/g, "-").replace(/__/g, ".").toLowerCase());
    if (file.endsWith("auth.json")) {
      try {
        for (const section of Object.values(JSON.parse(text || "{}") as Record<string, Record<string, unknown>>)) for (const host of Object.keys(section ?? {})) add(host);
      } catch {
        // unreadable
      }
    }
  }
  // run under npm or npx, npm_config_* variables are copied from whatever .npmrc npm read, a project's
  // included: the files above already give the person's own settings
  const underNpm = Boolean(env.npm_command || env.npm_config_user_agent);
  for (const [key, value] of Object.entries(env)) {
    const k = key.toLowerCase();
    if (underNpm && k.startsWith("npm_config_")) continue;
    if (NPM_ENV.includes(k) || PY_ENV.includes(k) || k === "goproxy") add(value);
  }
  return hosts;
}

export function isTrusted(ecosystem: Ecosystem, host: string, own: Set<string>): boolean {
  return (PUBLIC[ecosystem] ?? []).includes(host) || own.has(host);
}

// ---------------------------------------------------------------- lockfile downloads

export interface Download {
  name: string;
  url: string;
  file: string;
}

/** Every entry of an npm, yarn, pnpm or bun lockfile that says where it is downloaded from. */
export function lockfileDownloads(dir: string): Download[] {
  const out: Download[] = [];
  const add = (name: string, url: unknown, file: string) => {
    if (typeof url === "string" && /^(https?:|git[+:]|ssh:|git@|github:|gitlab:|bitbucket:)/i.test(url)) out.push({ name, url, file });
  };
  for (const file of ["package-lock.json", "npm-shrinkwrap.json"]) {
    try {
      const lock = JSON.parse(read(join(dir, file)) || "{}") as { packages?: Record<string, { resolved?: unknown; link?: boolean }>; dependencies?: Record<string, unknown> };
      if (lock.packages) {
        for (const [key, entry] of Object.entries(lock.packages)) if (key && !entry.link) add(key.split("node_modules/").pop()!, entry.resolved, file);
      } else {
        const walk = (deps: Record<string, unknown>) => {
          for (const [name, d] of Object.entries(deps as Record<string, { resolved?: unknown; version?: unknown; dependencies?: Record<string, unknown> }>)) {
            add(name, d.resolved ?? d.version, file);
            if (d.dependencies) walk(d.dependencies);
          }
        };
        walk(lock.dependencies ?? {});
      }
    } catch {
      // unreadable: the version check reports it
    }
  }
  let current = "";
  for (const line of read(join(dir, "yarn.lock")).split(/\r?\n/)) {
    const head = /^"?((?:@[^/@"]+\/)?[^@"\s]+)@/.exec(line);
    if (head) current = head[1]!;
    const classic = /^\s+resolved\s+"?([^"\s]+)/.exec(line);
    if (classic) add(current, classic[1], "yarn.lock");
    const berry = /^\s+resolution:\s+"?((?:@[^/@"]+\/)?[^@"\s]+)@([^"]+)/.exec(line);
    if (berry) add(berry[1]!, berry[2], "yarn.lock");
  }
  // parsing a large pnpm lockfile takes seconds: only one that names a download has anything to say
  const pnpm = read(join(dir, "pnpm-lock.yaml"));
  if (/\b(tarball|repo):/.test(pnpm)) {
    try {
      const doc = pnpmLockDocument(pnpm) as { packages?: Record<string, { resolution?: { tarball?: unknown; repo?: unknown } }> } | null;
      for (const [key, entry] of Object.entries(doc?.packages ?? {})) {
        const name = /^\/?((?:@[^/@]+\/)?[^@/(]+)/.exec(key)?.[1] ?? key;
        add(name, entry?.resolution?.tarball ?? entry?.resolution?.repo, "pnpm-lock.yaml");
      }
    } catch {
      // unreadable
    }
  }
  const bun = read(join(dir, "bun.lock"));
  if (bun) {
    // "name": ["name@version or url", "registry tarball url or empty", …]
    for (const m of bun.matchAll(/\[\s*"((?:@[^/@"]+\/)?[^@"]+)@([^"]*)"(?:\s*,\s*"([^"]*)")?/g)) {
      add(m[1]!, m[2], "bun.lock");
      add(m[1]!, m[3], "bun.lock");
    }
  }
  return out;
}

/** "github:org/repo", "org/repo#v1", a git URL or a tarball URL: the host a package.json spec downloads from. */
export function specHost(spec: string): string | null {
  const forge = /^(github|gitlab|bitbucket):/i.exec(spec);
  if (forge) return forge[1]!.toLowerCase() === "bitbucket" ? "bitbucket.org" : `${forge[1]!.toLowerCase()}.com`;
  if (/^[\w.-]+\/[\w.-]+(#.*)?$/.test(spec)) return "github.com"; // npm's shorthand
  return /^(https?:|git[+:]|ssh:|git@)/i.test(spec) ? hostOf(spec) : null;
}

/**
 * Which server each URL or git dependency declared in the project's package.json files comes from, as
 * "name host". Every package.json counts (nested workspaces too), but only for the server it names: a
 * declared git dependency does not excuse the same name downloaded from somewhere else.
 */
export function declaredRemote(dir: string): Set<string> {
  const declared = new Set<string>();
  const queue: [string, number][] = [[dir, 0]];
  for (let seen = 0; queue.length && seen < 3000; seen++) {
    const [at, depth] = queue.shift()!;
    try {
      const pkg = JSON.parse(read(join(at, "package.json")) || "{}") as Record<string, Record<string, unknown> | undefined>;
      for (const field of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "resolutions", "overrides"]) {
        for (const [key, spec] of Object.entries(pkg[field] ?? {})) {
          const host = typeof spec === "string" ? specHost(spec) : null;
          // resolutions keys can be paths: "**/ms", "a/b"
          if (host) declared.add(`${/(?:@[^/]+\/)?[^/@]+(?=@[^/]*$|$)/.exec(key)?.[0] ?? key} ${host}`);
        }
      }
    } catch {
      // unreadable manifest
    }
    if (depth >= 5) continue;
    try {
      for (const e of readdirSync(at, { withFileTypes: true })) {
        if (e.isDirectory() && e.name !== "node_modules" && !e.name.startsWith(".")) queue.push([join(at, e.name), depth + 1]);
      }
    } catch {
      // unreadable folder
    }
  }
  return declared;
}
