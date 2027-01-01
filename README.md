<p align="center"><img src="brand/logo-512.png" alt="Foster" width="120"></p>

<h1 align="center">Foster</h1>

<p align="center">
  <a href="https://www.npmjs.com/package/foster-oss"><img alt="npm" src="https://img.shields.io/npm/v/foster-oss"></a>
  <a href="https://github.com/foster-oss/foster/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/foster-oss/foster/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://foster-oss.github.io/foster/"><img alt="Orphan Index" src="https://img.shields.io/badge/Orphan%20Index-weekly-orange"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
  <a href="https://glama.ai/mcp/servers/foster-oss/foster"><img alt="foster-oss/foster MCP server on Glama" src="https://glama.ai/mcp/servers/foster-oss/foster/badges/score.svg"></a>
</p>

**Stop AI agents, and people, from installing malware, hallucinated names and packages nobody can fix.
Then find the dependencies nobody maintains anymore, and the fixes that exist for them.**

Foster checks every package a command would install *before* it runs, and scans the dependencies you
already have. Open source, no account or API key, six ecosystems: npm, PyPI, Cargo, Go, RubyGems and
Packagist. Scans also cover Maven (Java) and NuGet (.NET).

**Works in the coding agent you already use.** One [Agent Skill](https://agentskills.io) teaches Claude Code,
Codex, Cursor, Gemini CLI, GitHub Copilot, OpenCode, Hermes, Windsurf and 20+ other agents to check every
install first, including the `npm create` that starts a new project. Also a Claude Code plugin (hook, skill
and MCP server in one step), an MCP server in the official registry, a CLI and a GitHub Action.

```bash
npx foster-oss@latest skill install                       # teach your coding agent to check every install first
npx foster-oss@latest guard -- npm install some-package   # check an install before it runs
npx foster-oss@latest scan                                # what in my lockfile is orphaned, or vulnerable with no fix?
npx foster-oss@latest fund                                # which at-risk dependencies I rely on, and who to sponsor
npx foster-oss@latest fix                                 # switch to published drop-in patches (edits package.json or pnpm-workspace.yaml)
```

`fix` updates direct dependencies in `package.json`. For pnpm transitive dependencies, it writes where
your pnpm reads overrides: `overrides` in `pnpm-workspace.yaml` for pnpm 11 or later, or when that field already
exists and your pnpm reads it (10.5.1 or later); otherwise `pnpm.overrides` in `package.json`. When both files
have overrides, pnpm 10 gets both updated. Existing overrides are kept unless you pass `--force`.
Run with `--dry-run` to inspect the changes first; `fix` never installs packages.

<p align="center"><img src="brand/guard-demo.svg" alt="foster-oss guard blocking known malware (lodahs), a hallucinated name and an abandoned vulnerable package (request)" width="820"></p>
<p align="center"><sub>Real output. <code>lodahs</code> was picked as a made-up typo of lodash for this demo; it turned out to be reported malware.</sub></p>

**The Orphan Index**, a public dataset of which critical packages are unmaintained, is live at
**<https://foster-oss.github.io/foster/>** and rebuilt every week.

## Guard: check installs before they run

Coding agents run `npm install` and `pip install` on their own. The package they pick can be a
hallucinated name (attackers register those: "slopsquatting"), a look-alike of a popular package,
known malware, or abandoned with holes nobody will fix. `foster-oss guard` decides before anything runs:

| Situation | Decision |
|---|---|
| The package or version is known malware (OSV, including the OpenSSF malicious-packages database) | **deny** |
| The name does not exist on the registry (checked against the real registry, not just an index) | **deny**, with "did you mean …?" |
| A vulnerability that no release fixes | **deny**, with maintained alternatives |
| A look-alike of a far more popular package (`expres` → `express`, `reqeusts` → `requests`) | **ask** |
| npm: a package first published in the last 30 days that runs an install script | **ask**, showing the script |
| npm: a fresh release that adds an install script the previous release did not have (how the 2025 Shai-Hulud worm spread) | **ask**, suggesting the previous version |
| Brand-new package that no index tracks yet | **ask** |
| Installed straight from a URL or git (`https://…/x.tgz`, `github:a/b`, `git+https://…`) | **ask**, since no database covers it |
| A vulnerable version that a newer release fixes, or a drop-in patch exists | **ask** |
| Dead or dormant, with no known vulnerability | allowed, with a **note** and maintained alternatives |
| Everything else | allowed silently |

Install scripts are questions, not blocks: native modules run them too. A typical check takes one to two
seconds, and guard **fails open**: if the registry or OSV can't be reached, the install goes ahead and guard says
which packages it **could not check** (known malware is still looked up on OSV when the package index is down).
It gives up after 30 s rather than holding an agent. Only the network fails open. What guard cannot read is an ask,
not a silent pass: a name it cannot see (`npm i $PKG`, `xargs npm i`), a lockfile it cannot parse (often merge conflict markers), a line
of a requirements file it does not understand, or an error in Foster itself.

### What guard reads

The names on the command line are only part of what an install puts on disk. Guard understands npm, pnpm,
yarn, bun, pip, uv, poetry, pipx, pipenv, cargo, go, gem, bundle and composer, including `cd app && npm i -D x`
chains and options before the subcommand (`npm --prefix app ci`), and follows the less obvious ways in:

- **Lockfile installs**: `npm ci`, `pnpm install`, `yarn`, `pip install -r`, `uv sync`, `poetry install`,
  `bundle install`, `composer install`, `cargo fetch`. Every locked package is checked for known malware in
  one OSV request; locked names that look like popular packages are looked up too (missing from the
  registry: deny; a look-alike used far less than the popular name: ask).
- **No lockfile yet** (a fresh clone, `bun.lockb`): the packages in `package.json`, including dev, optional
  and peer dependencies (npm 7+ installs peers; optional ones are skipped), across every workspace of a
  monorepo (`workspaces`, `pnpm-workspace.yaml`).
- **Stale lockfiles** after a merge: a plain `npm install` (or `pnpm install`, `yarn`, `bun install`, and
  `npm install <name>`, which installs the rest of the project too) rewrites the lockfile from package.json,
  so whatever the lockfile does not have yet, or has at another version, is checked. `npm ci`,
  `--frozen-lockfile` and `--immutable` install the lockfile as it is.
- **Overrides**: npm `overrides`, yarn `resolutions` and `pnpm.overrides` replace what a dependency installs
  (`"ms": "npm:crossenv@0.0.2-security"` installs crossenv under the name ms). The replacement is checked.
- **Aliases** (`tc@npm:@ctrl/tinycolor@4.1.1`) and **registry tarball URLs**: the real package and version.
- **Ranges and dist-tags** (`x@^4.1.0`, `x@next`): the version npm would pick, not just the latest.
- **Run-once tools**: `npx`, `npm exec`, `pnpm dlx`, `pnpx`, `yarn dlx`, `bunx`, and `corepack pnpm …` /
  `corepack yarn@4 …`.
- **Project scaffolders**: `npm create vite@latest`, `npm init next-app`, `pnpm create`, `yarn create` and
  `bun create` run a `create-*` package straight from the registry; that package is checked
  (`npm create vitee` is a name that does not exist: deny).

A fixable vulnerability in a dependency your own package.json already pins is a note rather than a
question on every install (`scan` reports it). More than five notes are summarised.

### Set it up

**Any coding agent, as an [Agent Skill](https://agentskills.io)**: one folder, `skills/foster`, in the open
Agent Skills format. The agent reads it and runs `foster-oss guard` on every install command before it runs
it, including the scaffolding command that starts a new project.

```bash
npm i -g foster-oss                 # recommended: agents then run "foster-oss guard" directly
foster-oss skill install            # this project: .agents/skills (Codex, Cursor, Gemini CLI, GitHub Copilot,
                                    # OpenCode, Amp, Cline, Zed, Warp, …) and .claude/skills (Claude Code)
foster-oss skill install --global   # your user, for every agent installed on this machine
foster-oss skill install --agent hermes   # one agent (windsurf, kiro, roo, goose, trae, …; see skill --help)
npx skills add foster-oss/foster    # or with the community skills CLI
```

The same commands work in bash, zsh, PowerShell and cmd, on Linux, macOS and Windows. Without the global
install the skill falls back to `npx -y --prefix ~/ foster-oss@latest guard`, which works too but is about 1.5 s slower,
and some permission systems refuse it: Claude Code's auto mode blocks `npx -y …@latest` as code fetched from
the registry, while it lets an installed `foster-oss guard` run. For Claude Code, `skill install` also allows
Foster's own check (`foster-oss guard` and `foster-oss check`, which only read) in `.claude/settings.json`, for
both its Bash tool and its PowerShell tool on Windows, so it runs without a prompt; `--no-permissions` skips
that. `foster-oss skill print` prints the SKILL.md for agents that take instructions some other way. A skill
is advice the agent follows; the hook below enforces the check even when the agent forgets.

**Claude Code plugin** (hook + skill + MCP server in one step):

```
/plugin install foster --marketplace foster-oss/foster
```

or `/plugin marketplace add foster-oss/foster` then `/plugin install foster@foster-oss`.

**Claude Code**: a PreToolUse hook in `.claude/settings.json` (project) or `~/.claude/settings.json` (all projects):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell",
        "hooks": [{ "type": "command", "command": "npx -y --prefix ~/ foster-oss@latest guard --hook claude", "timeout": 60 }]
      }
    ]
  }
}
```

The hook answers with Claude Code's `deny` / `ask` permission decisions, uses the session's working
directory for lockfiles, and stays silent for commands that install nothing.

**Other agents (Codex, Cursor, Gemini CLI, Copilot, …)**: add the [MCP server](#mcp-server) and this rule to
your `AGENTS.md` (or `.cursorrules`, `GEMINI.md`, `.github/copilot-instructions.md`):

```markdown
Before running any command that installs packages, call the `foster_check_install_command` tool
(or run `npx -y --prefix ~/ foster-oss@latest guard -- <the exact command>`). If it says DENY, do not run the command:
explain why and suggest the alternative it names. If it says ASK, show the reason and let the user decide.
```

**Your own shell**: wrap npm, npx, pnpm, pnpx, yarn, bun, corepack, pip, uv, poetry, pipx, pipenv, cargo,
go, gem, bundle and composer, so every install you type is checked first. A deny cancels it, an ask prompts
`Install anyway? [y/N]` (and cancels when nobody can answer), and if guard itself cannot run the install goes
ahead. Install Foster once so the check starts fast:

```sh
npm i -g foster-oss
# then in ~/.bashrc or ~/.zshrc
eval "$(foster-oss shell-init bash)"     # or: zsh
```

```powershell
# $PROFILE
foster-oss shell-init powershell | Out-String | Invoke-Expression
```

To skip the check once: `command npm install …` (bash/zsh).

**Scripts and CI**: `foster-oss guard -- <command>` exits **0** (allow), **1** (deny) or **10** (ask), so
`foster-oss guard -- npm ci && npm ci` stops on both. `--strict` turns ask into 1, `--quiet` prints nothing
on allow, `--json` returns every verdict.

### Where packages come from

Guard checks names and versions against public data, so an install that fetches from somewhere else is not
what was checked. It **asks** when:

- the command names another server: `--registry`, `--index-url`, `--extra-index-url`, `--find-links`,
  `--source`, `npm_config_registry=`, `PIP_INDEX_URL=`, `GOPROXY=`, …, or changes the setting
  (`npm config set registry`, `pip config set`, `go env -w GOPROXY=`);
- the project does: a `registry=` in its `.npmrc` / `.yarnrc` / `.yarnrc.yml` / `bunfig.toml`, a scope mapped
  to another server, `--index-url` lines in a requirements file, or another source in `pyproject.toml`
  (Poetry, uv), `uv.toml`, `Pipfile`, `Gemfile`, `composer.json` or a `.cargo/config` that replaces crates.io;
- an npm, yarn, pnpm or bun lockfile downloads a package from another server than package.json asks for
  ("lockfile injection").

Public registries, well-known mirrors (npmmirror, Tsinghua, Aliyun, download.pytorch.org, goproxy.cn), localhost
and the registries in **your own** configuration (`~/.npmrc`, pip's user config, your environment) are not
questioned. To accept another one for good, add it to your own list: `{ "allow": ["registry:npm.acme.dev"] }`
in `~/.foster.json`. A project's list cannot do that. A `composer.json` fork on GitHub, GitLab or
Bitbucket is not questioned, and a private Cargo registry used by name is not one that replaces crates.io.

**Run Foster itself with `--prefix ~/`** when you use `npx` inside a repository you did not write. Without
it, that repository's `.npmrc` chooses where `npx` downloads from and can run code through `node-options`
or `script-shell`. Everything Foster ships (hook, MCP config, skill, shell functions, GitHub Action) does.
An installed `foster-oss` (`npm i -g`) is not affected.

### False alarms and private packages

A scoped npm package that an `.npmrc` maps to another registry (`@acme:registry=https://npm.acme.dev/`)
and that the public registry does not have is not called missing: the question is only whether you trust that
server (see above). A public package of that name is still checked like any other, and known malware is blocked.

For anything else Foster flags that you know is fine (an internal package, a name that really is the one you
mean), list it in `.foster.json` in the project or a folder above it, in `~/.foster.json`, or in
`FOSTER_ALLOW`:

```json
{ "allow": ["acme-internal", "npm:@acme/*", "pypi:acme-tools"] }
```

An allowed package installs with a note saying which list allowed it. A `.foster.json` or `.npmrc` arrives
with whatever repository you clone, so they are limited:

- known malware is blocked whatever they say, and an install from a URL or git repository is always asked about;
- a wildcard must name a scope, an owner or a prefix (`@acme/*`, `github.com/acme/*`, `acme-*`): `*` is ignored;
- what a project's files let through is shown to you, also in the Claude Code hook.

The skill tells agents never to edit the list themselves. Please also
[report the false alarm](https://github.com/foster-oss/foster/issues/new?template=false-alarm.yml): they are
bugs, and fixed first.

### Make sure it is the real Foster

A security tool is installed on trust, which makes its look-alikes worth a squatter's while. Foster is
published **only as `foster-oss` on npm**, from this repository (`github.com/foster-oss/foster`); there is no
PyPI, Cargo or scoped (`@…/foster-oss`) package, and the unrelated npm package `foster` is not it.

- Every release is built and published by [GitHub Actions](.github/workflows/release.yml) with npm provenance:
  the npm page shows "Built and signed on GitHub Actions" linking to this repository, and
  `npm audit signatures` verifies it on your machine.
- Guard and `check` treat names that pose as Foster (`fostre-oss`, `foster-os`, `foster-oss-cli`,
  `@x/foster-oss`, `foster-oss` on another registry, …) as look-alikes: blocked when nobody has registered
  them, a question when someone has.

### How guard is tested

Before release, an AI agent red-teamed guard for seven rounds with one goal: get known malware onto disk
without guard noticing. It found 15 bypasses (`npm ci`, aliases, overrides, corepack, stale lockfiles, peer
dependencies, …) and one regression; each is now a unit test. Because unit tests stub the network, a
[CI job](.github/workflows/ci.yml) also replays real malware (`crossenv`, `@ctrl/tinycolor@4.1.1`,
`ua-parser-js@0.7.29`, a malicious override, a workspace and a peer dependency) against the live npm
registry and OSV on every change.

Later rounds tested how guard is really used: 486 command forms through bash, PowerShell and cmd (wrappers
such as `timeout`, `sudo -E`, `call`, `Start-Process`, variables, line continuations, nested shells, here-docs),
the other five ecosystems against real malicious packages from OSV, about 300 everyday installs and a dozen
real repositories (vite, express, rails, ripgrep, yarn berry, …) for false positives, and Claude Code in auto
mode. Every miss and false alarm they found is a unit test. And on every change, CI runs
[347 command forms](test/fixtures/shell-diff/corpus.json) in the real bash, PowerShell 7, Windows PowerShell and
cmd on Linux, macOS and Windows, with fake package managers that only record their arguments, and fails if
guard missed a package the shell really passed on, or flagged one it did not
([scripts/shell-diff.mjs](scripts/shell-diff.mjs)). Found another way past it? [Report it](SECURITY.md).

## Why: the data

We classified the **5,797 most depended-on packages** across six ecosystems (the
[ecosyste.ms](https://ecosyste.ms) critical set) in November 2026:

| Ecosystem | Critical packages | Dead | Dormant | Unmaintained |
|---|---:|---:|---:|---:|
| npm | 2,295 | 195 | 514 | **31%** |
| RubyGems | 974 | 78 | 169 | **25%** |
| Cargo (Rust) | 813 | 70 | 116 | **23%** |
| Go | 645 | 120 | 168 | **45%** |
| Packagist (PHP) | 548 | 59 | 56 | **21%** |
| PyPI | 522 | 34 | 49 | **16%** |
| **All** | **5,797** | **556** | **1,072** | **28%** |

- The unmaintained npm and PyPI packages alone are downloaded **~192 billion times a month**;
  all unmaintained packages together back **~940 million** dependent repositories.
- **828** unmaintained packages can only be published by a single account.
- **10 unmaintained packages have security advisories that no upstream release fixes**, for example:

| Package | Advisory with no upstream fix | Drop-in patch |
|---|---|---|
| npm `extract-zip` (113M downloads/month) | 2 × HIGH: symlink path traversal / arbitrary file write | [`@keep-lts/extract-zip`](https://keep-lts.com) |
| npm `ip` (38M downloads/month) | HIGH: SSRF, `isPublic()` misclassifies `127.1`, `::fFFf:127.0.0.1`, … | [`@keep-lts/ip`](https://keep-lts.com) |
| Go `github.com/dgrijalva/jwt-go` (99K dependent repos) | HIGH: audience check bypass | none: move to `github.com/golang-jwt/jwt/v5` |
| Cargo `failure` | 2 × CRITICAL | none: deprecated, use `anyhow` / `thiserror` |
| Packagist `phpoffice/phpexcel` | 20 advisories, 10 HIGH | none: move to `phpoffice/phpspreadsheet` |
| npm `elliptic` (74M downloads/month) | LOW: risky cryptographic primitive | none yet |

The full list is in the [Orphan Index](https://foster-oss.github.io/foster/).

Upgrade bots (Dependabot, Renovate) can't help when no fixed version exists, and `npm audit`
just says "no fix available". Meanwhile, people *are* fixing abandoned packages: maintained forks,
community patches and services like [Keep LTS](https://keep-lts.com) publish drop-in releases. But
nothing connects "this dependency of yours is orphaned and vulnerable" to "here is the fix someone
already published". **Foster is that connection: an open, vendor-neutral index and scanner.**

## What to do about an orphaned dependency, in order

1. **Upstream first.** If anyone still answers, send the fix or report to the original project.
2. **Fund the maintainers.** Orphaned packages are a funding problem before they are a security problem.
   `npx foster-oss@latest fund` lists the at-risk dependencies you rely on and who to sponsor (most of them come down
   to a handful of people), or, when nobody takes sponsorship, where to offer help or co-maintenance.
3. **Move to a maintained alternative** when one exists (`consider:` in the scan output).
4. **Use a drop-in patch** only as a stopgap while you do one of the above (`npx foster-oss@latest fix`).

## Scan, fund and fix

<p align="center"><img src="brand/demo.svg" alt="foster-oss scan and fix on a small app: two drop-in patches, one orphaned and vulnerable dependency with suggested replacements, and upgrades held back by an unmaintained parent" width="900"></p>
<p align="center"><sub>Real output from scanning a small app that depends on <code>socks</code>, <code>request</code> and <code>extract-zip</code> (trimmed).</sub></p>

```
Orphan Index ─────► foster-oss scan ─────► patch registry ─────► foster-oss fix
(weekly, public:     (your lockfile +        (drop-in patches      (npm alias override,
 who is dead,         OSV, live)              from any provider:    imports unchanged)
 dormant, unfixed)                            Keep LTS, Foster, …)
```

1. **Orphan Index.** Every week, Foster classifies the critical package set as active / dormant /
   dead from public signals and lists advisories that no release fixes ([methodology](METHODOLOGY.md)).
2. **Scan.** `foster-oss scan` reads your lockfile, checks every package against OSV, and tells
   apart *malware*, *upgrade*, *no fix yet*, *orphaned and vulnerable*, and *a drop-in patch exists*.
3. **Patch registry.** [`registry/patches.json`](registry/patches.json) lists published drop-in
   patches for abandoned packages, whoever publishes them, with the versions they replace and the
   advisories they fix. Today: 12 packages from Keep LTS. Anyone can add an entry by PR.
4. **Fix.** `foster-oss fix` points your project at the patch through an npm alias
   (`"ip": "npm:@keep-lts/ip@2.0.2"`), so `require("ip")` keeps working.
5. **Patch Lab, as a last resort.** When an orphaned, vulnerable package has no patch anywhere,
   Foster can build one in the open under the rules in [GOVERNANCE.md](GOVERNANCE.md). Foster
   does not duplicate patches that already exist.

### CLI

Node 20+. Reads lockfiles from eight ecosystems:

| Ecosystem | Files |
|---|---|
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` (classic and berry) |
| PyPI | `uv.lock`, `poetry.lock`, `Pipfile.lock`, pinned `requirements.txt` |
| Cargo | `Cargo.lock` |
| Go | `go.mod` (including `replace` directives) |
| RubyGems | `Gemfile.lock` |
| Packagist | `composer.lock` |
| Maven (Java) | `gradle.lockfile`, and SBOMs (below) |
| NuGet (.NET) | `packages.lock.json` (generate with `dotnet restore --use-lock-file`) |

For .NET, Foster checks the resolved packages across all target frameworks and runtimes. If several projects
have lock files, use `foster-oss scan --recursive`. `guard` does not check `dotnet` commands.

**Java projects without a `gradle.lockfile`** need one extra step. A `pom.xml` or `build.gradle` does not list the
versions that end up installed, so Foster does not guess from it. Let Maven write them down, then scan that:

```bash
mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom
npx foster-oss@latest scan --sbom target/bom.json
```

For Gradle, turn on [dependency locking](https://docs.gradle.org/current/userguide/dependency_locking.html) or use its
[CycloneDX plugin](https://github.com/CycloneDX/cyclonedx-gradle-plugin). "Fixed in" names a release that is on
Maven Central; for a package that is not there (Google's repository, Jenkins plugins) it is the version the advisory
names. `guard` does not check `mvn` or `gradle` commands, and `gradle.lockfile` does not say which
package brought in another, so every package in it counts as direct.

| Command | What it does |
|---|---|
| `foster-oss guard -- <command>` | Check the packages a shell command would install, before it runs. `--hook claude` for Claude Code, `--strict`, `--quiet`, `--json` |
| `foster-oss shell-init <shell>` | Shell functions that guard the installs you type (bash, zsh, powershell) |
| `foster-oss scan [dir]` | Report malware, orphaned and unpatched dependencies. `--since <ref>` (only what changed), `--recursive` (monorepos), `--json`, `--markdown`, `--sarif <file>`, `--all`, `--fail-on <level>`, `--offline` |
| `foster-oss scan --sbom <file>` | Same, from a CycloneDX or SPDX JSON SBOM (any tool that emits one) |
| `foster-oss fund [dir]` | At-risk dependencies you rely on, ranked, with their maintainers' sponsorship links (GitHub Sponsors, Open Collective, Tidelift, …), the few people who cover most of them, and where to help when there is no link |
| `foster-oss fix [dir]` | Point dependencies at published drop-in patches. `--dry-run`, `--force` |
| `foster-oss check <name[@version]>` | Maintenance status, reach, unfixed advisories, patches and replacements for one package. Exits 1 when the package is known malware, does not exist, or the version does not exist. `--ecosystem pypi\|cargo\|go\|rubygems\|packagist\|maven\|nuget` |
| `foster-oss mcp` | Start the MCP server for AI agents |

What the findings mean:

| Finding | Meaning |
|---|---|
| `MALWARE` | This exact version is a known malicious package or hijacked release ([OSV](https://osv.dev), OpenSSF malicious-packages). Remove it and rotate credentials. Fails the scan by default. |
| `PATCH READY` | A published drop-in patch exists for this exact version. Run `foster-oss fix`. |
| `ORPHANED+VULN` | Known vulnerability, no fix anywhere, package dead or dormant. Prefer an alternative, or [nominate it](https://github.com/foster-oss/foster/issues/new?template=adopt.yml). |
| `NO FIX YET` | Known vulnerability with no release yet, but the package looks maintained. When an upgrade fixes others, this and `ORPHANED+VULN` name that version too. |
| `UPGRADE` | Fixed upstream. Just upgrade. |
| `ORPHANED` | Widely used and unmaintained, no known vulnerability. Shown with `--all`. |

**Direct or transitive, and through what.** Foster reads the dependency graph from the lockfile (npm,
pnpm, yarn, uv, Poetry, Cargo, Bundler, Composer, and CycloneDX/SPDX SBOMs that record it), so every
transitive finding names the direct dependency that brings it in, the one you can actually upgrade or
replace:

```
UPGRADE        form-data@2.3.3 [CRITICAL] (transitive, via unmaintained request)
               fixed upstream in 2.5.6.
UPGRADE        body-parser@1.20.1 [HIGH] (transitive, via express)
               fixed upstream in 1.20.9. Upgrade normally; no patch needed.
…
ORPHANED       49 widely used dependencies nobody maintains, with no known vulnerability today
               49 come in through other packages, mostly via request (34), express (17)

4 vulnerable packages come in only through request, which nobody maintains, so it will not move to the
fixed versions: replace request, or force the fixes with an npm override.

Summary: 1 patch available · 1 orphaned+vulnerable · 0 no fix yet · 11 upgrade (1 direct) · 49 orphaned (0 direct)
```

(A project depending on `request`, `express@4.18.2` and `ip@2.0.1`.) A direct dependency that nobody
maintains will never move to a fixed version of what it pulls in, so Foster says so instead of "just upgrade".

`--json` carries the same: `dependency.direct`, `dependency.via` and a `summary` with direct counts per kind.

Findings also name **maintained replacements** (`consider: fetch (built in), ofetch, ky`): for npm from
the e18e community's [module-replacements](https://github.com/e18e/module-replacements) dataset, and for
every ecosystem from Foster's reviewed list in [`registry/alternatives.json`](registry/alternatives.json)
(e.g. `jwt-go` → `golang-jwt/jwt/v5`, `failure` → `anyhow`/`thiserror`, `phpexcel` → `phpspreadsheet`, `log4j:log4j` → `log4j-core`).

**Accept a finding you have looked at**, so CI stays green, in the `.foster.json` of the scanned folder or the
nearest one above it (not `~/.foster.json`):

```json
{ "ignore": [{ "package": "elliptic", "advisory": "GHSA-848j-6mx2-7j84", "reason": "only used in tests", "until": "2027-06-01" }] }
```

`package` is one name without a version (`pypi:name` to say which registry) and `advisory` the id Foster prints;
`reason` and `until` (the last day it counts) are optional. The package's other advisories are still reported. A
pull request can change this file, so the text, markdown and JSON reports list what was ignored (SARIF leaves it
out), `--since` also names the entries a change adds (the first five, then how many more), and known malware is reported whatever the file says.

`fix` is npm-ecosystem only for now (npm, pnpm, yarn). Other ecosystems get findings only.

A patch from a third-party provider is that provider's code and responsibility. Foster lists it so
you can find it; read the provider's source and advisory before adopting it.

### GitHub Action

```yaml
- uses: foster-oss/foster@v0
  with:
    fail-on: orphaned-vulnerable   # none | malicious | patch-available | orphaned-vulnerable | unpatched | any
    comment: true                  # optional PR comment; needs pull-requests: write
    sarif: true                    # optional: findings in the Security tab; needs security-events: write
```

On pull requests the Action checks **only the dependencies the PR adds or changes** (`only-new: true`,
compared with the base branch), so existing debt doesn't drown out what the PR introduces. On pushes and
schedules it checks everything. Locally: `npx foster-oss@latest scan --since main`. Known malware fails the job at
every level except `none`.

The report is also written to the job summary. With `sarif: true`, findings appear in GitHub code
scanning next to your other security alerts.

### MCP server

Listed in the official [MCP Registry](https://registry.modelcontextprotocol.io) as `io.github.foster-oss/foster`,
or configure it directly (Claude Code, Codex, Cursor, …):

```json
{ "mcpServers": { "foster": { "command": "npx", "args": ["-y", "--prefix", "~/", "foster-oss@latest", "mcp"] } } }
```

Tools: `foster_check_install_command` (call it before running an install command), `foster_check_package`
(call it before adding a dependency; it also catches names that don't exist, a common sign of a hallucinated
package), `foster_scan_project`, `foster_fund_project`, `foster_list_patches`.

**Skill**: `npx foster-oss@latest skill install` (see [Set it up](#set-it-up)), or copy [`skills/foster`](skills/foster/SKILL.md)
into your agent's skills folder.

### Library

```ts
import { scanProject, checkPackage } from "foster-oss";
const result = await scanProject("./my-app");
```

## Adding a replacement suggestion

Know the maintained successor of an abandoned package? Add it to
[`registry/alternatives.json`](registry/alternatives.json) by pull request. Only official successors,
or replacements the original project itself recommends, with a link to the migration guide.

## Adding a patch to the registry

If you publish (or know of) a drop-in security release of an abandoned package, open a PR adding
it to [`registry/patches.json`](registry/patches.json): the original package and affected versions,
the replacement package and version, the advisories it fixes, and who maintains it. Requirements:
public source, the original license kept, and a regression test for each advisory.

## Contributing

New here? Pick a [good first issue](https://github.com/foster-oss/foster/labels/good%20first%20issue)
or something marked [help wanted](https://github.com/foster-oss/foster/labels/help%20wanted):
translations of the site, replacement suggestions, and more. Start with
[CONTRIBUTING.md](CONTRIBUTING.md).

Foster's rules are in [GOVERNANCE.md](GOVERNANCE.md), its stance on AI-written code in
[AI_POLICY.md](AI_POLICY.md), and how to report a problem in Foster itself, including a way past guard, in
[SECURITY.md](SECURITY.md).

## Data and credits

Maintenance and reach data: [ecosyste.ms](https://ecosyste.ms) (CC BY-SA 4.0). Vulnerabilities and malware:
[OSV.dev](https://osv.dev), the [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages)
database and the GitHub Advisory Database. Drop-in patches currently listed:
[Keep LTS](https://keep-lts.com). The dead/dormant buckets follow Andrew Nesbitt's
[“Weekend at Bernie's”](https://nesbitt.io/2026/05/08/weekend-at-bernies) analysis.

Replacement suggestions: [e18e module-replacements](https://github.com/e18e/module-replacements) (MIT).

Code: [Apache-2.0](LICENSE).
