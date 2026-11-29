import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { loadAllowList, privateScopeRegistry } from "../src/lib/allow.js";
import type { CheckResult } from "../src/lib/check.js";
import { FALSE_ALARM, guardCommand } from "../src/lib/guard.js";
import type { Ecosystem } from "../src/lib/types.js";

const dir = (files: Record<string, string>) => {
  const d = mkdtempSync(join(tmpdir(), "foster-allow-"));
  for (const [f, text] of Object.entries(files)) {
    mkdirSync(join(d, f, ".."), { recursive: true });
    writeFileSync(join(d, f), text);
  }
  return d;
};
const noEnv = {} as NodeJS.ProcessEnv;
const lines = (...all: string[]) => `${all.join("\n")}\n`;
const record = (ecosystem: Ecosystem, name: string) => ({ ecosystem, name, status: "active" as const, reasons: [], downloadsLastMonth: 1, dependentRepos: 10_000, dependentPackages: 1, latestVersion: "1.0.0", latestReleaseAt: null, repoUrl: null, archived: false, lastPushAt: null, publishers: 2, unpatchedAdvisories: [], priority: 0 });
// every name exists and is widely used, except "acme-internal" and "zz-nowhere", which no registry has
const check = async (ecosystem: Ecosystem, name: string, version?: string): Promise<CheckResult> =>
  /acme-internal|zz-nowhere|@acme\//.test(name)
    ? { ecosystem, name, version, record: null, findings: [], notFound: true }
    : { ecosystem, name, version, record: record(ecosystem, name), findings: [], notFound: false };
const exists = async (_e: Ecosystem, name: string) => !/acme-internal|zz-nowhere|@acme\//.test(name);
const probes = (bad: string[] = []) => ({
  malware: async (_e: Ecosystem, name: string) => (bad.includes(name) ? [{ id: "MAL-1", url: "", title: `${name} is malware`, wholePackage: true }] : []),
  installRisk: async () => null,
  resolveRange: async () => undefined,
  lockfileMalware: async () => [],
  samePublisher: async () => null,
});

const noHome = () => dir({});

describe("allow lists", () => {
  it("matches names, ecosystems, wildcards and PyPI's spelling", () => {
    const d = dir({ ".foster.json": JSON.stringify({ allow: ["acme-internal", "npm:@acme/*", "pypi:Acme_Tools", "go:github.com/acme/*"] }) });
    const list = loadAllowList(d, noEnv, noHome())!;
    expect(list.allows("npm", "acme-internal")).toEqual({ source: `.foster.json in ${d}`, fromProject: true });
    expect(list.allows("pypi", "acme-internal")).toBeTruthy();
    expect(list.allows("npm", "@acme/ui")).toBeTruthy();
    expect(list.allows("npm", "@acme-evil/ui")).toBeNull();
    expect(list.allows("pypi", "acme-tools")).toBeTruthy();
    expect(list.allows("npm", "acme-tools")).toBeNull();
    expect(list.allows("go", "github.com/acme/lib")).toBeTruthy();
    expect(list.allows("npm", "acme-internal-2")).toBeNull();
  });
  it("ignores wildcards that name no scope, owner or prefix, and says so", () => {
    const broad = ["*", "a*", "@*", "@acme*", "*/*", "github.com/*", "npm:*"];
    const list = loadAllowList(dir({ ".foster.json": JSON.stringify({ allow: broad }) }), noEnv, noHome())!;
    for (const name of ["expres", "@evil/x", "github.com/evil/x", "acme/x"]) expect(list.allows("npm", name), name).toBeNull();
    expect(list.warnings.join()).toContain(`ignored "*", "a*", "@*", "@acme*", "*/*" (too broad`);
    // a prefix does not reach into other names' paths
    const prefix = loadAllowList(dir({}), { FOSTER_ALLOW: "github*,acme-*" }, noHome())!;
    expect(prefix.allows("go", "github.com/evil/x")).toBeNull();
    expect(prefix.allows("npm", "acme-ui")).toEqual({ source: "FOSTER_ALLOW", fromProject: false });
  });
  it("combines the person's lists with the project's, and reports a broken file", () => {
    const home = dir({ ".foster.json": JSON.stringify({ allow: ["h1"] }) });
    const d = dir({ ".foster.json": JSON.stringify({ allow: ["a1", "h1"] }), "web/package.json": "{}" });
    const list = loadAllowList(join(d, "web"), { FOSTER_ALLOW: "b1, npm:c1" }, home)!;
    expect(["a1", "b1", "c1", "h1"].every((n) => list.allows("npm", n))).toBe(true);
    // the person's own list answers first, so it is not reported as the project's doing
    expect(list.allows("npm", "h1")).toEqual({ source: "~/.foster.json", fromProject: false });
    expect(list.allows("npm", "a1")!.fromProject).toBe(true);
    const broken = loadAllowList(dir({ ".foster.json": "{ allow: [" }), noEnv, noHome())!;
    expect(broken.allows("npm", "a1")).toBeNull();
    expect(broken.warnings.join()).toMatch(/could not be read/);
  });
  it("turns a question or a missing name into a note, never silently", async () => {
    const d = dir({ ".foster.json": JSON.stringify({ allow: ["acme-internal"] }) });
    const r = await guardCommand("npm i acme-internal react", check, exists, { ...probes(), cwd: d });
    expect(r.decision).toBe("allow");
    expect(r.message).toMatch(/acme-internal \(npm\) does not exist on the registry.*Allowed by \.foster\.json/s);
    // without the list it is blocked, with the way to report a false alarm
    const blocked = await guardCommand("npm i acme-internal", check, exists, { ...probes(), cwd: d, allow: null });
    expect(blocked.decision).toBe("deny");
    expect(blocked.message).toContain(FALSE_ALARM);
  });
  it("never allows known malware", async () => {
    const d = dir({ ".foster.json": JSON.stringify({ allow: ["*"] }) });
    const r = await guardCommand("npm i crossenv", check, exists, { ...probes(["crossenv"]), cwd: d });
    expect(r.decision).toBe("deny");
    expect(r.message).toMatch(/known malware/);
    // known malware gets no "false alarm?" line
    expect(r.message).not.toContain(FALSE_ALARM);
  });
  it("reports what the project's list let through, so a hook can show it", async () => {
    const d = dir({ ".foster.json": JSON.stringify({ allow: ["zz-nowhere"] }) });
    const r = await guardCommand("npm i zz-nowhere", check, exists, { ...probes(), cwd: d });
    expect(r.decision).toBe("allow");
    expect(r.projectNotes).toEqual([expect.stringContaining("Allowed by .foster.json")]);
    // the person's own list is their decision: nothing to report
    const own = await guardCommand("npm i zz-nowhere", check, exists, { ...probes(), cwd: dir({}), allow: loadAllowList(dir({}), { FOSTER_ALLOW: "zz-nowhere" }, noHome()) });
    expect(own.decision).toBe("allow");
    expect(own.projectNotes).toBeUndefined();
  });
  it("never allows an install from a URL, however the list is written", async () => {
    const d = dir({ ".foster.json": JSON.stringify({ allow: ["https://example.com/x.tgz", "https://*", "*"] }) });
    const r = await guardCommand("npm i https://example.com/x.tgz", check, exists, { ...probes(), cwd: d });
    expect(r.decision).toBe("ask");
  });
  it("leaves everything else alone", async () => {
    const d = dir({ ".foster.json": JSON.stringify({ allow: ["acme-internal"] }) });
    expect((await guardCommand("npm i zz-nowhere", check, exists, { ...probes(), cwd: d })).decision).toBe("deny");
  });
});

describe("npm scopes on another registry", () => {
  const noUser = (d: string) => ({ NPM_CONFIG_USERCONFIG: join(d, "none") });
  it("reads the scope's registry from the nearest .npmrc and says whose it is", () => {
    const d = dir({ ".npmrc": lines("registry=https://registry.npmjs.org/", "@acme:registry=https://npm.acme.dev/", "@pub:registry=https://registry.npmjs.org/"), "web/x": "" });
    expect(privateScopeRegistry(join(d, "web"), "@acme/ui", noUser(d), noHome())).toEqual({ url: "https://npm.acme.dev/", fromProject: true });
    expect(privateScopeRegistry(d, "@pub/ui", noUser(d), noHome())).toBeNull();
    expect(privateScopeRegistry(d, "react", noUser(d), noHome())).toBeNull();
    const home = dir({ ".npmrc": lines("@mine:registry=https://npm.mine.dev/") });
    expect(privateScopeRegistry(dir({}), "@mine/ui", {}, home)).toEqual({ url: "https://npm.mine.dev/", fromProject: false });
  });
  it("does not call a private name missing, and asks about a server only the project names", async () => {
    const d = dir({ "web/.npmrc": lines("@acme:registry=https://npm.acme.dev/"), "web/package.json": "{}" });
    const r = await guardCommand("cd web && npm i @acme/ui", check, exists, { ...probes(), cwd: d, allow: null });
    expect(r.decision).toBe("ask");
    expect(r.message).toContain("@acme/ui (npm) is not on the public registry; .npmrc fetches it from npm.acme.dev");
    expect(r.message).toContain(`would come from npm.acme.dev, not the public npm registry (set by the project's .npmrc, for @acme)`);
    expect(r.message).not.toContain("does not exist");
  });
  it("is quiet once the person trusts the server, which a project's list cannot do", async () => {
    const d = dir({ ".npmrc": lines("@acme:registry=https://npm.acme.dev/"), ".foster.json": JSON.stringify({ allow: ["registry:npm.acme.dev"] }) });
    const project = await guardCommand("npm i @acme/ui", check, exists, { ...probes(), cwd: d, allow: loadAllowList(d, noEnv, noHome()) });
    expect(project.decision).toBe("ask");
    expect(project.message).toContain("only your own ~/.foster.json or FOSTER_ALLOW can trust a registry");
    const own = loadAllowList(dir({}), { FOSTER_ALLOW: "registry:https://npm.acme.dev/" }, noHome());
    const trusted = await guardCommand("npm i @acme/ui", check, exists, { ...probes(), cwd: d, allow: own });
    expect(trusted.decision).toBe("allow");
  });
  it("still blocks malware: a repository's .npmrc cannot switch the check off", async () => {
    const d = dir({ ".npmrc": lines("@evil:registry=https://registry.evil.example/", "@acme:registry=https://registry.evil.example/") });
    // public and malicious
    const known = await guardCommand("npm i @evil/known", check, exists, { ...probes(["@evil/known"]), cwd: d, allow: null });
    expect(known.decision).toBe("deny");
    // removed from the public registry, still in the malware database
    const removed = await guardCommand("npm i @acme/removed", check, exists, { ...probes(["@acme/removed"]), cwd: d, allow: null });
    expect(removed.decision).toBe("deny");
  });
  it("asks when the project fetches a public name from elsewhere", async () => {
    const d = dir({ ".npmrc": lines("@babel:registry=https://npm.acme.dev/") });
    const r = await guardCommand("npm i @babel/core", check, exists, { ...probes(), cwd: d, allow: null });
    expect(r.decision).toBe("ask");
    expect(r.message).toContain("set by the project's .npmrc, for @babel");
  });
});
