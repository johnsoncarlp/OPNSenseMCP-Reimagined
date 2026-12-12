// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * OPNsense version parsing and per-tool minimum-version gating.
 *
 * Lives in its own module (not index.ts) so it can be unit tested: index.ts
 * starts the MCP server as a side effect of being imported.
 *
 * OPNsense versions look like `26.7`, `26.7.10`, `26.7.10p1`, `24.1.3_2`, or,
 * from diagnostics/system/system_information, `OPNsense 26.7.10p1-amd64`.
 * Releases are YY.1 (January) and YY.7 (July); gates only ever need
 * major.minor.patch, so the `pN` / `_N` hotfix suffixes are ignored.
 */

export interface OpnsenseVersion {
  major: number;
  minor: number;
  patch: number;
  raw: string;
}

export function parseOpnsenseVersion(input: string | undefined | null): OpnsenseVersion | null {
  if (!input) return null;
  const m = String(input).match(/(\d{2})\.(\d{1,2})(?:\.(\d+))?/);
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: m[3] ? Number(m[3]) : 0,
    raw: String(input).trim(),
  };
}

/** Negative if a < b, 0 if equal, positive if a > b (major.minor.patch only). */
export function compareOpnsenseVersions(a: OpnsenseVersion, b: OpnsenseVersion): number {
  return a.major - b.major || a.minor - b.minor || a.patch - b.patch;
}

/** What the tools need, by tool name. Derived from each tool's `requires` (src/features). */
export interface GateTables {
  /** First core release with every endpoint the tool calls. */
  minVersions: Readonly<Record<string, string>>;
  /** Plugin that provides the API. With a minimum version as well, either is enough. */
  plugins: Readonly<Record<string, string>>;
  /** Tools that only ever work over SSH. */
  ssh?: Readonly<Record<string, boolean>>;
  /** Tools that work over SSH, not the API, on releases before this one. */
  sshBefore?: Readonly<Record<string, string>>;
  /** Tools that use the API but need SSH for part of their job before this release. */
  partlySshBefore?: Readonly<Record<string, string>>;
  /** Tools that read config.xml through the config backup API before this release (no SSH needed). */
  configReadBefore?: Readonly<Record<string, string>>;
}

// ---------------------------------------------------------------------------
// Supported releases (rolling)
//
// The four most recent community releases, about two years. When a new one
// ships (January: YY.1, July: YY.7), add it and drop the oldest; then run
// npm run docs:tools to regenerate the README matrix and docs/TOOLS.md.
// Business Edition releases (YY.4, YY.10) are built on the community release
// before them and gate the same way, because they sort between the two:
// BE 26.4 is based on 26.1, BE 26.10 on 26.7. They cannot be tested here.
// ---------------------------------------------------------------------------

export const SUPPORTED_RELEASES: readonly string[] = ['25.1', '25.7', '26.1', '26.7'];
export const SUPPORTED_BUSINESS_RELEASES: readonly string[] = ['25.4', '25.10', '26.4', '26.10'];
/** Releases the integration suite ran on (lab VMs and production); 26.1 has no nano image to test with. */
export const TESTED_RELEASES: readonly string[] = ['25.1', '25.7', '26.7'];

/**
 * How `tool` works on community release `release` (e.g. "26.1", meaning any
 * 26.1.x), for the support matrix:
 *   'API'      the REST API
 *   'config'   reads config.xml through the config backup API (no SSH)
 *   'SSH'      needs SSH credentials
 *   'API+SSH'  the API, and SSH for part of the job (partlySshBefore)
 *   'plugin'   needs the plugin the tool names
 *   'X.Y.Z+'   only from that patch release of this series
 *   '-'        not available
 * Combined as "SSH < 26.1.11" when a patch release of the series changes it.
 */
export function toolSupport(tool: string, release: string, tables: GateTables): string {
  const rel = parseOpnsenseVersion(release)!;
  const series = (v: OpnsenseVersion) => rel.major === v.major && rel.minor === v.minor;
  if (tables.ssh?.[tool] === true) return 'SSH';
  const minRaw = tables.minVersions[tool];
  const plugin = tables.plugins[tool];
  if (minRaw) {
    const min = parseOpnsenseVersion(minRaw)!;
    if (compareOpnsenseVersions(min, { ...rel, patch: 0 }) > 0) {
      if (series(min)) return `${minRaw}+`;
      return plugin ? 'plugin' : '-';
    }
  } else if (plugin) {
    return 'plugin';
  }
  const fallback = (table: Readonly<Record<string, string>> | undefined, label: string): string | null => {
    const raw = table?.[tool];
    if (!raw) return null;
    const from = parseOpnsenseVersion(raw)!;
    if (compareOpnsenseVersions(from, { ...rel, patch: 0 }) <= 0) return null;
    return series(from) ? `${label} < ${raw}` : label;
  };
  return fallback(tables.sshBefore, 'SSH') ?? fallback(tables.partlySshBefore, 'API+SSH')
    ?? fallback(tables.configReadBefore, 'config') ?? 'API';
}

/**
 * Why `tool` cannot run on `version`, or null if it can.
 *
 * An unknown version (null) never blocks: the version probe needs privileges
 * a least-privilege API key may lack, and hiding tools on a guess would be
 * worse than letting the call surface its own "Endpoint not found".
 */
export function toolVersionBlocker(
  tool: string,
  version: OpnsenseVersion | null,
  minVersions: Readonly<Record<string, string>>
): string | null {
  const min = minVersions[tool];
  if (!min || !version) return null;
  const minParsed = parseOpnsenseVersion(min);
  if (!minParsed) return null;
  if (compareOpnsenseVersions(version, minParsed) >= 0) return null;
  return `Tool '${tool}' requires OPNsense ${min} or newer; this firewall runs ${version.raw}.`;
}

/** Drop tools the connected firewall is too old for. Unknown version keeps all. */
export function filterToolsByVersion<T extends { name: string }>(
  tools: T[],
  version: OpnsenseVersion | null,
  minVersions: Readonly<Record<string, string>>
): T[] {
  if (!version) return tools;
  return tools.filter(t => toolVersionBlocker(t.name, version, minVersions) === null);
}

// ---------------------------------------------------------------------------
// Plugins
//
// Some tools need an OPNsense plugin rather than (or as an alternative to) a
// core release. Whether a plugin is installed is learned by GETting one of
// its endpoints: 404 = not installed. Anything else that is not a success
// (403 for a least-privilege key, a timeout) is 'unknown', and unknown never
// hides a tool.
// ---------------------------------------------------------------------------

export type PluginState = 'installed' | 'absent' | 'unknown';

export interface GateContext {
  version: OpnsenseVersion | null;
  plugins: Readonly<Record<string, PluginState>>;
  /** false: SSH is not configured, so the ssh_* tools are unavailable. Omitted: not checked. */
  ssh?: boolean;
}

/** Why `tool` is unavailable on this firewall, or null if it may run. */
export function toolBlocker(tool: string, ctx: GateContext, tables: GateTables): string | null {
  if (ctx.ssh === false && tables.ssh?.[tool] === true) {
    return `Tool '${tool}' needs SSH: set OPNSENSE_SSH_HOST and OPNSENSE_SSH_KEY_PATH (or OPNSENSE_SSH_PASSWORD).`;
  }
  const plugin = tables.plugins[tool];
  const versionReason = toolVersionBlocker(tool, ctx.version, tables.minVersions);
  if (!plugin) return versionReason;
  const state = ctx.plugins[plugin] ?? 'unknown';
  if (state !== 'absent') return null;                       // installed or unknown
  if (tables.minVersions[tool]) {
    if (!versionReason) return null;                         // core is new enough
    return `Tool '${tool}' requires OPNsense ${tables.minVersions[tool]} or newer, or the ${plugin} plugin; ` +
      `this firewall runs ${ctx.version!.raw} without it.`;
  }
  return `Tool '${tool}' requires the ${plugin} plugin, which is not installed on this firewall.`;
}

export function filterTools<T extends { name: string }>(tools: T[], ctx: GateContext, tables: GateTables): T[] {
  return tools.filter(t => toolBlocker(t.name, ctx, tables) === null);
}

/**
 * Plugins whose state can change a decision: those required outright, and
 * those offered as the alternative to a core release this firewall is older
 * than. Everything else need not be probed.
 */
export function pluginsToProbe(version: OpnsenseVersion | null, tables: GateTables): string[] {
  const out = new Set<string>();
  for (const [tool, plugin] of Object.entries(tables.plugins)) {
    if (!tables.minVersions[tool] || toolVersionBlocker(tool, version, tables.minVersions)) out.add(plugin);
  }
  return [...out].sort();
}
