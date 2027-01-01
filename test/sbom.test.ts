import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parsePurl, readSbom } from "../src/lib/sbom.js";
import { formatMarkdown, formatText } from "../src/lib/report.js";
import { scanSbom } from "../src/lib/scan.js";

const fx = (f: string) => join(__dirname, "fixtures", "sbom", f);

describe("purl", () => {
  it("parses scoped, Go and encoded purls", () => {
    expect(parsePurl("pkg:npm/%40babel/core@7.24.0")).toEqual({ type: "npm", name: "@babel/core", version: "7.24.0" });
    expect(parsePurl("pkg:golang/github.com/a/b@v1.0.0%2Bincompatible?x=y")).toEqual({ type: "golang", name: "github.com/a/b", version: "v1.0.0+incompatible" });
    expect(parsePurl("pkg:npm/left-pad")).toEqual({ type: "npm", name: "left-pad", version: undefined });
    expect(parsePurl("not a purl")).toBeNull();
  });
});

describe("SBOM", () => {
  it("reads CycloneDX including nested components, skipping unsupported types", () => {
    const sbom = readSbom(fx("bom.cdx.json"));
    expect(sbom.format).toBe("cyclonedx");
    expect(sbom.dependencies.map((d) => `${d.ecosystem}:${d.name}@${d.version}`).sort()).toEqual([
      "cargo:time@0.1.43",
      "go:github.com/dgrijalva/jwt-go@v3.2.0+incompatible",
      "maven:org.apache.logging.log4j:log4j-core@2.14.1",
      "npm:@babel/core@7.24.0",
      "npm:ip@2.0.1",
      "nuget:Newtonsoft.Json@12.0.1",
      "pypi:requests@2.31.0",
      "rubygems:rack@2.2.8",
    ]);
    expect(sbom.skipped).toEqual({ hex: 1 });
    expect(sbom.unversioned).toEqual({ maven: 1, npm: 1 });
  });

  it("treats the modules of a Maven build as the project itself: what they depend on is direct", () => {
    const purl = (name: string, type = "jar") => `pkg:maven/com.${name}?type=${type}`;
    const [root, web, core, log] = [purl("acme/shop@1.0", "pom"), purl("acme/shop-web@1.0"), purl("other/core@1.0"), purl("log/log@2.14.1")];
    const file = join(mkdtempSync(join(tmpdir(), "foster-sbom-")), "bom.json");
    writeFileSync(file, JSON.stringify({
      bomFormat: "CycloneDX",
      metadata: { component: { "bom-ref": root, purl: root } },
      components: [web, core, log].map((p) => ({ "bom-ref": p, purl: p })),
      dependencies: [{ ref: root, dependsOn: [web] }, { ref: web, dependsOn: [core] }, { ref: core, dependsOn: [log] }],
    }));
    expect(readSbom(file).dependencies.map((d) => [d.name, d.direct, d.via])).toEqual([["com.acme:shop-web", true, undefined], ["com.other:core", true, undefined], ["com.log:log", false, ["com.other:core"]]]);
  });

  it("keeps the NuGet graph when two components spell the same package differently", () => {
    const file = join(mkdtempSync(join(tmpdir(), "foster-sbom-")), "bom.json");
    writeFileSync(file, JSON.stringify({
      metadata: { component: { "bom-ref": "root" } },
      components: [
        { "bom-ref": "a", purl: "pkg:nuget/Lib.A@1.0.0" },
        { "bom-ref": "also-a", purl: "pkg:nuget/lib.a@1.0.0" },
        { "bom-ref": "b", purl: "pkg:nuget/Lib.B@2.0.0" },
      ],
      dependencies: [{ ref: "root", dependsOn: ["also-a"] }, { ref: "a", dependsOn: ["b"] }],
    }));
    expect(readSbom(file).dependencies.map((d) => [d.name, d.direct, d.via])).toEqual([["Lib.A", true, undefined], ["Lib.B", false, ["Lib.A"]]]);
  });

  it("keeps identical npm and NuGet names and versions separate in CycloneDX", () => {
    const file = join(mkdtempSync(join(tmpdir(), "foster-sbom-")), "bom.json");
    writeFileSync(file, JSON.stringify({
      metadata: { component: { "bom-ref": "root" } },
      components: [
        { "bom-ref": "net", purl: "pkg:nuget/shared@1.0.0" },
        { "bom-ref": "js", purl: "pkg:npm/shared@1.0.0" },
        { "bom-ref": "parent", purl: "pkg:npm/@scope/parent@2.0.0" },
      ],
      dependencies: [{ ref: "root", dependsOn: ["net", "parent"] }, { ref: "parent", dependsOn: ["js"] }],
    }));
    expect(readSbom(file).dependencies).toMatchObject([
      { ecosystem: "nuget", direct: true },
      { ecosystem: "npm", direct: false, via: ["@scope/parent"] },
      { name: "@scope/parent", direct: true },
    ]);
  });

  it("does not attribute a NuGet dependency to an npm namesake in SPDX", () => {
    const file = join(mkdtempSync(join(tmpdir(), "foster-sbom-")), "bom.json");
    const pkg = (SPDXID: string, purl: string) => ({ SPDXID, externalRefs: [{ referenceType: "purl", referenceLocator: purl }] });
    writeFileSync(file, JSON.stringify({
      spdxVersion: "SPDX-2.3",
      documentDescribes: ["app"],
      packages: [pkg("js", "pkg:npm/shared@1.0.0"), pkg("net", "pkg:nuget/shared@1.0.0"), pkg("parent", "pkg:nuget/Lib.A@2.0.0")],
      relationships: [
        { spdxElementId: "app", relationshipType: "DEPENDS_ON", relatedSpdxElement: "js" },
        { spdxElementId: "app", relationshipType: "DEPENDS_ON", relatedSpdxElement: "parent" },
        { spdxElementId: "net", relationshipType: "DEPENDENCY_OF", relatedSpdxElement: "parent" },
      ],
    }));
    expect(readSbom(file).dependencies).toMatchObject([
      { ecosystem: "npm", direct: true },
      { ecosystem: "nuget", direct: false, via: ["Lib.A"] },
      { name: "Lib.A", direct: true },
    ]);
  });

  it("recognizes a shared parent name across NuGet versions in either root order", () => {
    const file = join(mkdtempSync(join(tmpdir(), "foster-sbom-")), "bom.json");
    for (const roots of [["v1", "v2", "js"], ["v2", "v1", "js"]]) {
      writeFileSync(file, JSON.stringify({
        metadata: { component: { "bom-ref": "root" } },
        components: [
          { "bom-ref": "v1", purl: "pkg:nuget/Shared@1.0.0" },
          { "bom-ref": "v2", purl: "pkg:nuget/shared@2.0.0" },
          { "bom-ref": "js", purl: "pkg:npm/shared@1.0.0" },
          { "bom-ref": "child", purl: "pkg:npm/child@1.0.0" },
        ],
        dependencies: [{ ref: "root", dependsOn: roots }, { ref: "js", dependsOn: ["child"] }],
      }));
      const child = readSbom(file).dependencies.find((d) => d.name === "child");
      expect(child).toMatchObject({ direct: false, via: ["shared"], viaKeys: ["npm:shared"] });
    }
  });

  it("distinguishes an unmaintained npm parent from a NuGet parent with the same name", async () => {
    const file = join(mkdtempSync(join(tmpdir(), "foster-sbom-")), "bom.json");
    const scan = async (...parents: string[]) => {
      writeFileSync(file, JSON.stringify({
        metadata: { component: { "bom-ref": "root" } },
        components: [
          { "bom-ref": "js", purl: "pkg:npm/left-pad@1.3.0" },
          { "bom-ref": "net", purl: "pkg:nuget/left-pad@2.0.0" },
          { "bom-ref": "child", purl: "pkg:npm/ip@2.0.1" },
        ],
        dependencies: [{ ref: "root", dependsOn: ["js", "net"] }, ...parents.map((ref) => ({ ref, dependsOn: ["child"] }))],
      }));
      const fixtures = join(__dirname, "fixtures");
      return scanSbom(file, { offline: true, registryFile: join(fixtures, "registry.json"), indexFile: join(fixtures, "index.json") });
    };
    const net = await scan("net");
    expect(formatText(net)).toContain("transitive, via left-pad");
    expect(formatMarkdown(net)).not.toContain("replace `left-pad`");
    expect(formatText(await scan("js"))).toContain("transitive, via unmaintained left-pad");
    expect(formatText(await scan("js", "net"))).toContain("transitive, via left-pad");
  });

  it("reads SPDX purl external references", () => {
    const sbom = readSbom(fx("sbom.spdx.json"));
    expect(sbom.format).toBe("spdx");
    expect(sbom.dependencies.map((d) => `${d.ecosystem}:${d.name}@${d.version}`).sort()).toEqual(["npm:ip@2.0.1", "nuget:Newtonsoft.Json@12.0.1", "packagist:symfony/http-kernel@4.4.0"]);
    expect(sbom.skipped).toEqual({});
  });

  it("scans an SBOM offline and warns about uncovered ecosystems", async () => {
    const fixtures = join(__dirname, "fixtures");
    const result = await scanSbom(fx("bom.cdx.json"), { offline: true, registryFile: join(fixtures, "registry.json"), indexFile: join(fixtures, "index.json") });
    expect(result.lockfiles).toEqual(["bom.cdx.json"]);
    expect(result.dependencyCount).toBe(8);
    expect(result.warnings.join(" ")).toMatch(/1 hex/);
    expect(result.findings.find((f) => f.dependency.name === "ip")?.kind).toBe("orphaned-vulnerable");
  });

  it("rejects files that are not SBOMs", () => {
    expect(() => readSbom(join(__dirname, "fixtures", "registry.json"))).toThrow(/not a CycloneDX or SPDX/);
  });
});
