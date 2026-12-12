# OPNsense API audit

Checks every API endpoint this server calls against the OPNsense source:
which releases serve it, whether it now lives only in a plugin, or whether
it was never there.

```bash
npm run audit:api                       # report
npm run audit:api -- --fetch            # update the cached OPNsense repos first
npm run audit:api -- --check            # exit 1 on new dead/moved endpoints (CI)
npm run audit:api -- --json out.json    # machine-readable findings
npm run audit:api -- --cache DIR        # default ~/.cache/opnsense-api-audit
```

The first run clones `opnsense/core` and `opnsense/plugins` as bare repos
(about 1 GB together) and indexes every release tag from 19.7 on, point
releases included (a few seconds). The index is cached, keyed by the newest
tags. Nothing contacts a firewall.

## How it works

- **OPNsense side.** For each tag, `git grep` lists the classes and
  `*Action()` methods of the MVC API controllers
  (`controllers/OPNsense/<Module>/Api/<Name>Controller.php`). Actions
  inherited from base controllers are resolved, so `service/reconfigure` and
  `settings/get` count even where the controller does not define them. Paths
  are compared without case or underscores, the same way OPNsense routes them.
- **MCP side.** Starting at `src/index.ts`, it follows relative imports and
  collects every string that looks like `module/controller/action`.
  Template parameters (`${uuid}`) are ignored.
- **Statuses.** Each endpoint is reported as:
  - `core`: in core up to the newest release, with the first release that has it.
  - `plugin`: only in a plugin.
  - `moved`: was in core, now only a plugin.
  - `dead`: in no release of either.

## Using the result

- `requires.minVersion` of a tool in `src/features/` is the first core
  release with every endpoint a tool needs on its main path.
- `requires.plugin` names the plugin a tool needs.

Set both by hand from this report. The script sees endpoints, not which
tool calls them, and a tool with an older fallback path should not be gated
on its newest endpoint.

`known-issues.json` lists the dead or moved endpoints that are known and
being dealt with, with the reason. `--check` fails only on ones not listed.

## Limits

- **Static analysis.** Paths built at runtime from variables other than
  trailing parameters are missed. A literal in dead code is still reported.
- **Plugin minimums are approximate.** A plugin endpoint is only reported as
  present in the plugins repo; the plugin's own version is not tracked.
- **Endpoint presence only.** The script checks that an endpoint exists, not
  its parameters or response shape. Those can change between releases.
