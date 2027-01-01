import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { versionExists } from "../src/lib/check.js";
import { unpatchedAdvisories } from "../src/lib/classify.js";
import { indexKey } from "../src/lib/data.js";
import { getPackage } from "../src/lib/ecosystems.js";
import { scanProject, scanSbom } from "../src/lib/scan.js";
import { compareVersions } from "../src/lib/versions.js";

const fixtures = join(__dirname, "fixtures");
const files = { registryFile: join(fixtures, "registry.json"), indexFile: join(fixtures, "index.json") };
afterEach(() => vi.unstubAllGlobals());

describe("NuGet", () => {
  it("asks OSV about the locked versions and finds the fix even if the advisory changes case", async () => {
    const id = "GHSA-5crp-9r3c-p9vr";
    let queries;
    vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
      if (url.endsWith("/querybatch")) {
        queries = JSON.parse(String(init.body)).queries;
        return Response.json({ results: [{}, { vulns: [{ id }] }] });
      }
      return Response.json({ id, affected: [{
        package: { ecosystem: "NuGet", name: "newtonsoft.json" },
        ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "13.0.1" }] }],
      }] });
    });
    const dir = join(fixtures, "nuget");
    const scan = await scanProject(dir, files);
    expect(queries).toEqual([
      { package: { ecosystem: "NuGet", name: "Newtonsoft.Json.Bson" }, version: "1.0.2" },
      { package: { ecosystem: "NuGet", name: "Newtonsoft.Json" }, version: "12.0.1" },
    ]);
    expect(scan.findings).toMatchObject([{ kind: "upgrade-available", fixedIn: "13.0.1", dependency: { name: "Newtonsoft.Json", direct: false } }]);
    const ignored = await scanProject(dir, { ...files, ignore: [{ ecosystem: "nuget", name: "NEWTONSOFT.JSON", advisory: id }] });
    expect(ignored.ignored).toMatchObject([{ package: "Newtonsoft.Json", advisory: id }]);
  });

  it("matches the index and advisory by package id without folding punctuation", async () => {
    const pkg = { name: "lib.a", advisories: [{ uuid: "GHSA-test", packages: [
      { ecosystem: "NuGet", package_name: "Lib.A", versions: [{}] },
    ] }] };
    const fetch = vi.fn(async () => Response.json(pkg));
    vi.stubGlobal("fetch", fetch);
    const record = await getPackage("nuget", "Lib.A");
    expect(fetch).toHaveBeenCalledWith("https://packages.ecosyste.ms/api/v1/registries/nuget.org/packages/Lib.A", expect.anything());
    expect(indexKey("nuget", "Lib.A")).toBe("nuget:lib.a");
    expect(unpatchedAdvisories(record, "nuget")).toMatchObject([{ id: "GHSA-test" }]);
    expect(unpatchedAdvisories({ ...record, name: "lib-a" }, "nuget")).toEqual([]);
  });

  it("checks exact NuGet prereleases containing x but skips version ranges", async () => {
    const dir = mkdtempSync(join(tmpdir(), "foster-nuget-"));
    writeFileSync(join(dir, "packages.lock.json"), JSON.stringify({
      version: 1, dependencies: { net8: { Lib: { type: "Direct", resolved: "1.0.0-preview.x" } } },
    }));
    const opts = { ...files, offline: true };
    expect((await scanProject(dir, opts)).dependencyCount).toBe(1);

    const file = join(dir, "bom.json");
    const versions = ["1.0.0-preview.x", "1.0.x", "1.0.0-preview.*"];
    writeFileSync(file, JSON.stringify({ components: versions.map((v) => ({ purl: `pkg:nuget/Lib@${v}` })) }));
    const scan = await scanSbom(file, opts);
    expect(scan.dependencyCount).toBe(1);
    expect(scan.warnings.join(" ")).toContain("2 nuget package(s) have no exact version");
  });

  it("checks normalized versions against nuget.org, including revisions and prereleases", async () => {
    const fetch = vi.fn(async () => Response.json({ versions: ["1.0.0", "1.0.0.1-beta.2"] }));
    vi.stubGlobal("fetch", fetch);
    expect(await versionExists("nuget", "Lib.A", "1.0.0.0+build")).toBe(true);
    expect(fetch).toHaveBeenCalledWith("https://api.nuget.org/v3-flatcontainer/lib.a/index.json", expect.anything());
    expect(await versionExists("nuget", "Lib.A", "1.0.0.1-BETA.2")).toBe(true);
    expect(await versionExists("nuget", "Lib.A", "1.0.0.1")).toBe(false);
    expect(compareVersions("1.0.0.1-BETA.2", "1.0.0.1-beta.10", "nuget")).toBe(-1);
    expect(compareVersions("1.0.0.1-alpha", "1.0", "nuget")).toBe(1);
    expect(compareVersions("1.0-RC", "1.0.0-rc", "nuget")).toBe(0);
  });
});
