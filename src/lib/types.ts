import type { AlternativeSet } from "./replacements.js";

export type Ecosystem = "npm" | "pypi" | "cargo" | "go" | "rubygems" | "packagist" | "maven" | "nuget";

export const ECOSYSTEMS: readonly Ecosystem[] = ["npm", "pypi", "cargo", "go", "rubygems", "packagist", "maven", "nuget"] as const;

/** Human-readable names, used in reports and the site. */
export const ECOSYSTEM_LABEL: Record<Ecosystem, string> = {
  npm: "npm",
  pypi: "PyPI",
  cargo: "Cargo",
  go: "Go",
  rubygems: "RubyGems",
  packagist: "Packagist",
  maven: "Maven",
  nuget: "NuGet",
};

/** A resolved package found in a project's lockfile. */
export interface Dependency {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  /** True when the package is listed directly in the project manifest. */
  direct: boolean;
  /**
   * For a transitive dependency: the direct dependencies that bring it in (upgrade or replace those).
   * Present only when the lockfile records the dependency graph.
   */
  via?: string[];
  /** Ecosystem-qualified parent names when different SBOM roots share a name. */
  viaKeys?: string[];
  /**
   * Installed from git or from a URL that is not a registry download: the registry's advisories and
   * maintenance status are about another artefact. Only known malware is reported for it.
   */
  external?: boolean;
  /** Lockfile the dependency was read from (relative to the scanned dir). */
  source: string;
}

export type MaintenanceStatus = "active" | "dormant" | "dead" | "unknown";

export type Severity = "CRITICAL" | "HIGH" | "MODERATE" | "LOW" | "UNKNOWN";

export interface AdvisorySummary {
  id: string;
  url: string;
  severity: Severity;
  title: string;
  /** Vulnerable version range as published by the advisory source. */
  range?: string;
}

/** One row of the Orphan Index. */
export interface OrphanRecord {
  ecosystem: Ecosystem;
  name: string;
  status: MaintenanceStatus;
  reasons: string[];
  downloadsLastMonth: number | null;
  /** All-time downloads, for the registries that only count those (crates.io, RubyGems, Packagist). */
  downloadsTotal?: number;
  dependentRepos: number | null;
  dependentPackages: number | null;
  latestVersion: string | null;
  latestReleaseAt: string | null;
  repoUrl: string | null;
  archived: boolean;
  lastPushAt: string | null;
  /** Number of accounts able to publish to the registry, when known. */
  publishers: number | null;
  unpatchedAdvisories: AdvisorySummary[];
  /** Priority score: higher means more people are exposed to an unmaintained, vulnerable package. */
  priority: number;
  /** Sponsorship pages for the package's maintainers (GitHub Sponsors, Open Collective, …), when known. */
  funding?: string[];
}

export type PatchStatus = "staged" | "released" | "retired";

/** An entry in Foster's patch registry (registry/patches.json). */
export interface PatchEntry {
  ecosystem: Ecosystem;
  /** Original package name. */
  name: string;
  /** semver range of original versions this patch replaces. */
  affected: string;
  replacement: {
    name: string;
    version: string;
  };
  advisories: string[];
  status: PatchStatus;
  /** Who publishes and maintains the patched package. Absent means Foster itself. */
  provider?: { name: string; url: string };
  /** Path of the patch folder inside the Foster repo (Foster patches only), e.g. patches/npm/ip. */
  patchDir?: string;
  summary: string;
}

export type FindingKind =
  /** A known malicious package or hijacked release (OSV / OpenSSF malicious-packages). Remove it now. */
  | "malicious"
  /** A published drop-in security patch (from Foster or another provider) exists for this exact version. */
  | "patch-available"
  /** Known vulnerability with no upstream fix, and the package is dead or dormant. */
  | "orphaned-vulnerable"
  /** Known vulnerability with no upstream fix; maintenance status active or unknown. */
  | "unpatched-vulnerable"
  /** Known vulnerability that is fixed in a newer upstream version: just upgrade. */
  | "upgrade-available"
  /** Critical package that is dead or dormant, no known vulnerability (yet). */
  | "orphaned";

export interface Finding {
  kind: FindingKind;
  dependency: Dependency;
  status: MaintenanceStatus;
  severity: Severity;
  advisories: AdvisorySummary[];
  patch?: PatchEntry;
  /** The lowest version that fixes the listed advisories (upgrade-available) or those in `fixable`, if known. */
  fixedIn?: string;
  /** Next to advisories without a fix or with a patch: the ones that an upgrade fixes. */
  fixable?: AdvisorySummary[];
  /** Maintained replacements worth moving to (npm only, from e18e module-replacements). */
  alternatives?: AlternativeSet;
  /** Where to fund the maintainers of an unmaintained or at-risk package. */
  funding?: string[];
  message: string;
}

/** An advisory left out of the findings because the project's `.foster.json` says so. */
export interface IgnoredAdvisory {
  ecosystem: Ecosystem;
  package: string;
  version: string;
  advisory: string;
  severity: Severity;
  reason?: string;
  until?: string;
}

export interface ScanResult {
  dir: string;
  scannedAt: string;
  lockfiles: string[];
  dependencyCount: number;
  findings: Finding[];
  /** Data sources that could not be reached; results may be incomplete. */
  warnings: string[];
  /** Lockfiles that are there but could not be read, so nothing in them was checked. */
  unreadable?: string[];
  /** When set, only dependencies added or changed since this git ref were checked. */
  since?: string;
  /** Packages skipped because they were already present at `since`. */
  unchangedCount?: number;
  /** Advisories the project's `.foster.json` ignores. Never known malware. */
  ignored?: IgnoredAdvisory[];
  /** Findings per kind, with how many are direct dependencies. */
  summary?: FindingSummary;
}

export type FindingSummary = Record<FindingKind, { total: number; direct: number }>;
