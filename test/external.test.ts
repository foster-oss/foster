import { describe, expect, it } from "vitest";
import { externalEntries, mergeInto } from "../src/lib/lockfile.js";
import { analyzeDependencies } from "../src/lib/scan.js";
import type { Dependency } from "../src/lib/types.js";

const L = (...all: string[]) => all.join(String.fromCharCode(10)) + String.fromCharCode(10);
const list = (kind: string, text: string) => [...externalEntries(kind, text)].sort();

describe("git and URL entries are not registry packages (#2)", () => {
  it("package-lock: git and plain URLs, not a private mirror's downloads", () => {
    const packages = {
      "node_modules/a": { version: "1.0.0", resolved: "git+ssh://git@github.com/x/a.git#abc" },
      "node_modules/b": { version: "2.0.0", resolved: "https://cdn.example.com/b-2.0.0/b-2.0.0.tgz" },
      "node_modules/c": { version: "3.0.0", resolved: "https://registry.npmjs.org/c/-/c-3.0.0.tgz" },
      "node_modules/d": { version: "4.0.0", resolved: "https://npm.corp.dev/artifactory/api/npm/npm/d/-/d-4.0.0.tgz" },
      "node_modules/@o/e": { version: "5.0.0", resolved: "https://npm.pkg.github.com/download/@o/e/5.0.0/abc" },
    };
    expect(list("package-lock", JSON.stringify({ lockfileVersion: 3, packages }))).toEqual(["a@1.0.0", "b@2.0.0"]);
  });
  it("yarn classic and berry", () => {
    const yarn = L(
      '"a@git+https://github.com/x/a.git":', '  version "1.0.0"', '  resolved "git+https://github.com/x/a.git#abc"', "",
      "b@dexus/b:", "  version: 2.0.0", '  resolution: "b@https://github.com/dexus/b.git#commit=abc"', "",
      "c@^3.0.0:", '  version "3.0.0"', '  resolved "https://registry.yarnpkg.com/c/-/c-3.0.0.tgz#abc"', "",
      '"d@npm:^4":', "  version: 4.0.0", '  resolution: "d@npm:4.0.0"',
    );
    expect(list("yarn-lock", yarn)).toEqual(["a@1.0.0", "b@2.0.0"]);
  });
  it("pnpm, uv and poetry", () => {
    const pnpm = L("lockfileVersion: '9.0'", "packages:", "  a@https://codeload.github.com/x/a/tar.gz/abc:", "    resolution: {tarball: https://codeload.github.com/x/a/tar.gz/abc}", "    name: a", "    version: 1.0.0", "  b@2.0.0:", "    resolution: {integrity: sha512-x}");
    expect(list("pnpm-lock", pnpm)).toEqual(["a@1.0.0"]);
    const uv = L("[[package]]", 'name = "a"', 'version = "1.0"', 'source = { git = "https://github.com/x/a" }', "[[package]]", 'name = "b"', 'version = "2.0"', 'source = { registry = "https://pypi.org/simple" }');
    expect(list("uv-lock", uv)).toEqual(["a@1.0"]);
    const poetry = L("[[package]]", 'name = "a"', 'version = "1.0"', "", "[package.source]", 'type = "git"', 'url = "https://github.com/x/a"', "[[package]]", 'name = "b"', 'version = "2.0"');
    expect(list("poetry-lock", poetry)).toEqual(["a@1.0"]);
  });
  it("reports no advisories or status for them, and keeps a registry copy checked", async () => {
    const dep = (external?: boolean): Dependency => ({ ecosystem: "npm", name: "ip", version: "2.0.1", direct: true, source: "package-lock.json", ...(external ? { external } : {}) });
    expect((await analyzeDependencies([dep()], { offline: true })).length).toBeGreaterThan(0);
    expect(await analyzeDependencies([dep(true)], { offline: true })).toEqual([]);
    const merged = dep(true);
    mergeInto(merged, dep());
    expect(merged.external).toBeUndefined();
  });
});

describe("names that are not look-alikes", () => {
  it("never flags a neighbour under the same vendor, scope or module owner", async () => {
    const { lookAlike } = await import("../src/lib/typosquat.js");
    expect(lookAlike("packagist", "laravel/pail", 1)).toBeUndefined();
    expect(lookAlike("packagist", "symfony/polyfill-php85", 0)).toBeUndefined();
    // another vendor is still a look-alike
    expect(lookAlike("packagist", "laravell/sail", 0)?.name).toBe("laravel/sail");
  });
  it("trusts names with a large all-time download count (crates.io and RubyGems count no monthly ones)", async () => {
    const { lookAlike } = await import("../src/lib/typosquat.js");
    expect(lookAlike("cargo", "adler2", 0, null, 678_000_000)).toBeUndefined();
    expect(lookAlike("cargo", "adler2", 0, null, 500)?.name).toBe("adler");
    const { toOrphanRecord } = await import("../src/lib/classify.js");
    expect(toOrphanRecord({ name: "adler2", downloads: 5_000_000, downloads_period: "total" }, "cargo").downloadsTotal).toBe(5_000_000);
  });
});
