# Contributing to OPNSenseMCP-Reimagined

Contributions are welcome. These rules keep every change traceable and easy to
review. They apply to the maintainer too.

## Workflow

1. **Start with an issue.** Every change (fix, feature, refactor, docs, CI) has
   an issue before work starts. Search first; comment on an existing issue
   rather than opening a duplicate. Use the issue forms. Security problems go
   through [private reporting](#security), not issues.
2. **One problem per issue.** If an issue turns out to hold two problems, split
   it. Ideas for later get their own issue too.
3. **Agree on the approach** in the issue before large work: new tools,
   breaking changes, new dependencies.
4. **Branch from `main`** as `<type>/<issue>-<slug>`, e.g.
   `fix/12-nat-mode-detection` or `feat/15-unbound-overrides`. Contributors
   without write access work on a fork.
5. **Open a pull request that resolves exactly that issue.** Put
   `Fixes #<issue>` in the description and fill in the template.
6. **Review, CI, squash merge.** CI must pass, and the PR is squash-merged, so
   its title becomes the commit on `main`.

### One problem per pull request

A pull request does one thing and resolves one issue.

- No unrelated changes: refactors, formatting, renames, dependency bumps and
  drive-by fixes go in their own issue and PR, even when small.
- A refactor the change depends on gets its own issue and PR, merged first.
- Keep it small. If a PR grows past what one review can follow, split the
  issue.
- Exceptions: Dependabot PRs need no issue, and the maintainer may build a
  feature release as one PR, with a `Fixes #N` line for each issue.

### Commits and pull request titles

[Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/):

```
<type>(<optional scope>): <summary in the imperative, lower case, no period>
```

- Types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`,
  `chore`. Scope is the area, e.g. `firewall`, `nat`, `dhcp`, `audit`.
- Breaking change: `!` after the type (`feat!: ...`) and a
  `BREAKING CHANGE:` footer saying what users must do.
- Reference the issue in the commit body or footer (`Refs #12`); the PR
  description closes it (`Fixes #12`).
- The PR title follows the same format, because it becomes the commit message
  on `main`.

### Dependencies

New package releases are a common way in for supply-chain attacks, and most bad releases are found and pulled within days. So:

- **Wait 7 days.** `bunfig.toml` makes `bun install` and `bun add` refuse versions published less than 7 days ago, and Dependabot waits as long before proposing one. For an urgent security fix, override once with `bun install --minimum-release-age=0` and say why in the PR.
- **Check an update before merging it:** the lockfile adds no unexpected packages, the new versions have npm provenance (`npm audit signatures`) and no install scripts, and nothing surprising was added to the published files.
- **Prefer Node's built-in modules** to adding a package.

### Releases

- [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Breaking
  changes bump the major version.
- Every user-visible change adds an entry under `## [Unreleased]` in
  `CHANGELOG.md`, in the PR that makes the change.
- Issues planned for a release are put in its milestone.
- Every release PR updates [ROADMAP.md](ROADMAP.md): move the release to
  "Released" and check that the coming ones still match the milestones.

## Adding a tool

Pull requests for new tools are welcome. A good tool:

- **Is general.** Networks, interfaces, hosts and ports are arguments. Do not
  default them to values from your own network, and do not add tools that fix
  one particular setup; the agent combines general tools for that.
- **Uses the API.** SSH is a fallback for what the API cannot do.
- **Lives in its feature.** Add it to `tools` in `src/features/<area>.ts`; the
  fields are documented in `src/features/define.ts`. A new area is a new file
  with `defineFeature({ ... })`, plus its line in `src/features/index.ts`. The
  feature builds its own resource classes (`resources`) and can offer
  `opnsense://` resources (`mcpResources`).
- **Is gated.** `requires.minVersion` is the first OPNsense release that has
  every endpoint the tool calls, and `requires.plugin` the plugin that
  provides it, if any. `npm run audit:api` and the
  release tags of opnsense/core and opnsense/plugins tell you which release.
- **Respects the safety modes.** Declare what the tool changes in
  `writes`: `firewall` (hidden in read-only mode,
  simulated in dry-run), `ssh`, `local` or `none`. Reads that POST must match
  `OPNSenseAPIClient.isReadOnlyPost`.
- **Has its privileges listed.** If it calls an endpoint its feature did not
  use before, check in the OPNsense `ACL.xml` files which privilege covers it,
  and add that to `FEATURES` in `scripts/create-api-user.mjs`.
- **Is documented.** Run `npm run docs:tools` to regenerate `docs/TOOLS.md`,
  and add a CHANGELOG entry.
- **Passes the contract tests.** They start the server and check every
  registered tool: it is listed, the schema is valid, required arguments are
  declared, and read-only mode hides exactly the `firewall` tools. Run
  `UPDATE_TOOL_SNAPSHOT=1 npm test -- tool-snapshot` to add the tool to its
  feature's fixture (`tests/fixtures/tools/<area>.json`), and review the diff.
- **Is tested.** Tests go in `tests/features/<area>/`, with a mocked client or
  `tests/helpers/feature-harness.ts`. Say in the PR which
  OPNsense release you ran it against. Use documentation addresses
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) in tests and examples.

## Code Style

- Start every new source file with the license header:
  `// SPDX-License-Identifier: MIT` and a `// Copyright (c) <year> <you>` line.
  When you change an existing file, add your copyright line under the others.
- Use TypeScript for all new code
- Follow the existing patterns in the codebase
- Add JSDoc comments for public APIs
- Keep files focused and modular

## Project Structure

The README has the layout. Most work happens in `src/features/` (one module
per area: its tools and handlers) and `src/resources/` (the API calls behind
them).

## Adding an IaC resource type

The `iac_*` tools plan and apply resources built on `IaCResource`
(`src/resources/base.ts`):

1. Extend `IaCResource` and implement `type`, `schema`, `toAPIPayload()`,
   `fromAPIResponse()` and `getRequiredPermissions()`
   (`src/resources/network/vlan-iac.ts` is an example).
2. Register it in `src/resources/registry.ts`.
3. Add tests.

## Testing

```bash
# Run tests
npm test

# Run tests with coverage; CI does this, and fails below 85% (branches: 80%)
npm run test:coverage
```

Before a pull request, these must pass too: `npx tsc --noEmit` (unused locals
are an error), `npm run lint` (ESLint) and `npm run docs:tools -- --check`, which CI also runs, and
`npm run audit:api -- --check` if you call a new endpoint (it clones about
1 GB of OPNsense source, so CI does not run it).

What is covered, and the known gaps: [docs/TESTING.md](docs/TESTING.md). Coverage
may only grow.

A test that ends without an assertion fails. `tests/core/model-check.test.ts` runs
every write tool against OPNsense's own models, on every supported release: a new
write tool needs a case there, or a reason why it stores nothing in a model. The
models are in `tests/fixtures/opnsense-models.json`; `scripts/extract-opnsense-models.py`
makes that file from OPNsense's source when the supported releases change.

## Reporting bugs and requesting features

Use the issue forms: **Bug report** or **Feature request**. Include the
OPNsense release and the version of this server. Remove addresses, hostnames,
API keys and other details of your network from logs before posting.

## Security

Do not open an issue for a vulnerability. Report it privately through
**Security → Report a vulnerability** on GitHub.

## License

By contributing, you agree that your contributions will be licensed under its MIT License.
