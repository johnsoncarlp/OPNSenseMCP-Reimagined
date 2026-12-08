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

/**
 * Minimum OPNsense release each version-gated tool needs, i.e. the first
 * release whose core ships the API controller/action the tool calls (checked
 * against the opnsense/core release tags). Tools not listed are ungated.
 */
export const TOOL_MIN_VERSIONS: Readonly<Record<string, string>> = {
  get_firewall_log: '19.7',
  list_firewall_states: '21.7',
  list_firewall_aliases: '19.7',
  get_firewall_alias: '19.7',
  create_firewall_alias: '19.7',
  update_firewall_alias: '19.7',
  delete_firewall_alias: '19.7',
  list_interface_groups: '23.7',
  list_kea_subnets: '24.1',
  list_kea_reservations: '24.1',
  create_kea_reservation: '24.1',
  delete_kea_reservation: '24.1',
};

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
  minVersions: Readonly<Record<string, string>> = TOOL_MIN_VERSIONS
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
  minVersions: Readonly<Record<string, string>> = TOOL_MIN_VERSIONS
): T[] {
  if (!version) return tools;
  return tools.filter(t => toolVersionBlocker(t.name, version, minVersions) === null);
}
