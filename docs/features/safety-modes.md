# Safety Modes (Dry-Run & Read-Only)

## Overview

Every tool call this server exposes can eventually turn into a live change
on a production router — a firewall rule, a NAT mapping, a raw `pfctl`
command over SSH. `OPNSENSE_DRY_RUN` and `OPNSENSE_READ_ONLY` exist to put a
governor on that: an operator-set environment variable that a model can
never see, set, or talk its way around, no matter which tool it calls.

Both variables are read once from `process.env` and applied *after* any
config supplied through the `configure` tool is parsed, so a tool call can
widen nothing.

## Why two chokepoints, not one per tool

This server exposes over 160 MCP tools, and a growing list at that. Gating
safety mode inside each tool's handler would mean re-auditing all of them
every time a new one is added, and one miss is a real router change. Instead
mode enforcement lives at the two places every mutation actually has to pass
through to reach the router, regardless of which tool triggered it:

```
MCP Tool → (validation, resource logic) → OPNSenseAPIClient.post/put/delete → axios → router
MCP Tool → (validation, resource logic) → SSHExecutor.execute/runScript  → ssh2  → router
```

Every `create_*`, `update_*`, `delete_*`, `toggle_*`, `apply_*` and `restore_*`
tool bottoms out in one of those two calls (directly, or
via a resource class like `VlanResource`/`FirewallRuleResource`/
`NATResource`, all of which themselves call back into
`OPNSenseAPIClient`). Gate the two chokepoints once, and every tool built on
top of them is covered automatically — including any added later.

## OPNSenseAPIClient (`src/api/client.ts`)

Reads go out as GET; searches too, through `OPNSenseAPIClient.search()`.
Six reads that OPNsense handles fully only as POST (`POST_READS` and log files,
matched exactly by `isPostRead()`) pass every mode. Every other POST, PUT or
DELETE is a change.

A tool that declares `writes: 'none'` runs inside a verb gate
(`readOnlyTool`, set by the tool registry): if it sends anything but GET or a
POST read, the client refuses it before it is sent, whatever the mode or
role, and says that this is a bug in the tool (#238).

`OPNSenseAPIClient.post/put/delete` each start with a call to a private
`guardMutation(method, path, data)`:

- **`readOnly: true`** — logs a warning, records the attempt (via the same
  `recorder` hook macros use), and throws `OPNSenseAPIError` with a 403-style
  message before axios is ever touched. Nothing is sent.
- **`dryRun: true`** — logs what *would* have been sent, records it, and
  returns a synthetic success without calling axios:
  ```ts
  {
    result: 'dry-run',
    dryRun: true,
    message: 'DRY RUN: would have sent POST /firewall/filter/addRule — request was not executed.',
    wouldSend: { method: 'POST', path: '/firewall/filter/addRule', data: { rule: { ... } } }
  }
  ```
  The caller gets back something shaped like a normal API response, so tool
  handlers don't need special-casing — they report success with the
  simulated payload instead of a real one.
- **Neither flag set** — behaves exactly as before; this is a pure addition,
  not a rewrite of the request path.

Before any of this, every request (including `GET`) checks its path with
`assertSafePath`: a path with a `.`/`..` segment, a percent-encoded dot or
slash, a backslash, a fragment, whitespace or a control character is refused. So a request
always goes to the endpoint the safety checks below looked at.

`GET` requests are **never gated**. They can't mutate router state, and the
server needs them to keep working in both modes so an agent (or a human
reviewing dry-run output) can still see current state, list rules, and
diagnose.

`isDryRun()` / `isReadOnly()` are exposed on the client if resource code
ever needs to branch on mode explicitly.

## SSHExecutor (`src/resources/ssh/executor.ts`)

The SSH path is a second, separate blast-radius surface: `ssh_execute`
and the other `ssh_*` tools ultimately call
`SSHExecutor.execute(command)`, which runs a whitelisted shell command
directly on the router (`configctl`, `pfctl`, `service`, `rm`, `cp`, `kill`,
...). There's no structured payload here to simulate the way there is for a
JSON API body — it's an arbitrary command string — so the gating works
differently:

1. In every mode, `execute()` first checks that the command is one simple
   command (the first bullet below) and that its first word is on
   `COMMAND_WHITELIST`, by exact name, or a script below
   `/usr/local/opnsense/scripts/`. Only a bare `sudo` may come before it.
   Anything else is refused, and so is a path as an argument of `service`.
   The allowlist is not a sandbox: `cp`, `rm` or `configctl` as root can change
   anything, so use read-only mode for a caller you do not trust. Run several commands with `ssh_batch_execute`.
2. It then checks that the command is read-only
   (`src/resources/ssh/read-only-commands.ts`):
   - It must be one simple command. Any shell metacharacter (`;`, `&`, `|`,
     `$`, backticks, `<`, `>`, parentheses, braces, backslash, `!`, a
     newline) or glob character (`*`, `?`, `[`, `]`) fails the check, even
     inside quotes, so nothing can be chained after an allowed command and
     every word reaches the binary as written.
   - The command is split into words the way the shell would, and the binary
     must be on a short list (`pfctl`, `netstat`, `ifconfig`, `route`, `arp`,
     `ping`, `traceroute`, `sysctl`, `cat`, `grep`, `ls`, `date`, `service`,
     `top`, `xmllint`, ...). Every flag and operand is then checked against
     what that binary only uses to show state. For example: `pfctl` only with
     `-s <what>` or `-t <table> -T show|test`, plus `-v`/`-a <anchor>`/`-i`,
     so `pfctl -s info -d` is refused; `sysctl` only with names, never
     `name=value` or `-f`; `ifconfig` only with listing flags, or `-n` and
     one interface name (without `-n`, ifconfig loads a missing interface
     driver), so `ifconfig igb0 mtu 1280` and `ifconfig igb0` are refused;
     `date` only with `-u` or `+format`; `arp` only with `-a`;
     `service <name> status`; `xmllint` only with `--noout --nonet` and
     absolute file paths.
   - Commands must end on their own: `ping` needs `-c` 1 to 10 (no `-f`,
     interval at least 1 s, size at most 1472), `top` must run in batch mode
     (`-b`) with at most 3 displays, `netstat -w` is refused, `traceroute`
     limits are capped, and reading a device file (`/dev/...`) and
     `cat` without a file are refused.
   - Reading files counts as a read. `cat`, `grep`, `ls` and `xmllint` run as
     the SSH user (usually root) and can read anything it can, including
     `/conf/config.xml` with its password hashes and keys. The API exposes
     the same data through configuration backups. If the model must not see
     it, do not configure SSH.
3. If the command **matches** the read-only pattern set, it runs normally —
   in *either* safety mode — because it cannot change router state. This is
   what keeps diagnostics like `ssh_show_pf_rules` and `ssh_show_routing`
   useful even under `OPNSENSE_READ_ONLY=true`.
4. If it does **not** match:
   - `readOnly: true` → returns a failure result (`success: false`,
     `exitCode: 1`) explaining the block, without opening an SSH connection.
   - `dryRun: true` → returns a synthetic success (`success: true`,
     `stdout: "DRY RUN: command was not executed: <cmd>"`), again without
     connecting.

Anything not explicitly recognized as read-only is treated as a potential
mutation by default — the allowlist is deliberately narrow.

`runScript(interpreter, script, { mutating })` is the internal path the NAT
tools use on releases before 26.1, where the API cannot edit port forwards or
the NAT mode: it pipes a fixed PHP helper to `/usr/local/bin/php` on the
router. No tool exposes it, so it skips the whitelist, and the caller says
whether the script changes state. A mutating script is refused under
`readOnly` and not run under `dryRun` (stdout `DRY RUN: script was not
executed`), without connecting.

## Tool-list filtering (defense in depth)

`OPNSENSE_READ_ONLY=true` additionally:

- Removes all statically-known write-capable tools (those declared
  `writes: 'firewall'` in `src/features/`) from the `ListTools` response, so a
  model never sees them as an option in the first place.
- Hard-rejects a call to one of those tools by name in the `CallTool`
  handler, even if a client cached an older tool list.

This layer is **not** the actual safety boundary — the two chokepoints above
already reject or simulate the underlying request regardless of which tool
called it. It exists to fail fast with a clear error and to keep the model
from even attempting a call that's guaranteed to be blocked. The SSH
tools that only change things (`ssh_reload_firewall`, `ssh_backup_config`,
`ssh_restore_config`) are on this list too. `ssh_execute`, `ssh_batch_execute`
and the SSH tools that show state stay available, because the `SSHExecutor`
checks each command (see above).

## Configuration

```bash
# Block every mutating API call and every non-read-only SSH command.
# Write-capable tools are also hidden from the tool list.
OPNSENSE_READ_ONLY=true

# Let write tools be called, but simulate the request instead of sending it.
OPNSENSE_DRY_RUN=true
```

If both are set, `OPNSENSE_READ_ONLY` wins — dry-run only matters once
read-only is off.

Recommended rollout for a new deployment against a real router: start with
`OPNSENSE_READ_ONLY=true`, switch to `OPNSENSE_DRY_RUN=true` once you trust
the agent's judgment enough to see what it *would* do, then remove both.

See [CONFIGURATION.md](../../CONFIGURATION.md#safety-modes) for the
environment variable reference and MCP client config examples.

## Tests

- `tests/core/api-client-safety.test.ts` — dry-run/read-only/normal-mode
  behavior of `OPNSenseAPIClient.post/put/delete`, GET passthrough, and
  recorder integration.
- `tests/features/ssh/ssh-executor-safety.test.ts` — dry-run/read-only/normal-mode
  behavior of `SSHExecutor.execute`, including the read-only command
  check (extra flags, value assignments and chained commands after an
  allowed command) and the pre-existing base whitelist.
