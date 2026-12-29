// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// One interface has three names: device (vlan0.20), description (IoT) and
// identifier (opt1). What OPNsense lists by interface seldom has all three.
import type { OPNSenseAPIClient } from '../../api/client.js';

const lower = (name: unknown) => String(name ?? '').trim().toLowerCase();

/**
 * A test for the rows of the interface `wanted`, by any of its names in any
 * case. `namesOf` gives the names a row has, which can differ from row to row
 * (ISC leases have no device). A name that no interface has is an error: an
 * empty list would read as "nothing there". `what` names the rows.
 */
export async function onInterface<T>(client: OPNSenseAPIClient, wanted: string, rows: T[], namesOf: (row: T) => unknown[], what: string): Promise<(row: T) => boolean> {
  const want = lower(wanted);
  const names = new Set([want]);
  const has = (list: unknown[]) => list.some(name => lower(name) && names.has(lower(name)));
  const add = (list: unknown[]) => list.map(lower).filter(Boolean).forEach(name => names.add(name));
  /** Take over the other names of the rows found so far; whether there are any. */
  const spread = () => {
    let found = false;
    for (let before = -1; before !== names.size;) {
      before = names.size;
      for (const row of rows) if (has(namesOf(row))) { found = true; add(namesOf(row)); }
    }
    return found;
  };
  const test = (row: T) => has(namesOf(row));
  if (want && spread()) return test;

  // Both need a privilege that a user for one feature may not have.
  const unread: string[] = [];
  const read = <R>(call: Promise<R>, privilege: string) => call.catch((error: any) => { unread.push(`"${privilege}": ${error?.message ?? error}`); return undefined; });
  const devices = Object.entries(await read(client.getEitherSpelling<Record<string, string>>(
    '/diagnostics/interface/get_interface_names', '/diagnostics/interface/getInterfaceNames'), 'Diagnostics: Logs: Firewall: Live View') ?? {});
  const named = devices.find(has);
  if (want && named) { add(named); if (spread()) return test; }
  // Identifiers are only in the interface overview.
  const overview: any = await read(client.get<any>('/interfaces/overview/interfacesInfo'), 'Status: Interfaces');
  const all: unknown[][] = (overview?.rows ?? []).map((r: any) => [r.identifier, r.device, r.description]);
  const hit = want ? all.find(has) : undefined;
  if (hit) { add(hit); add(devices.find(([device]) => device === hit[1]) ?? []); spread(); }
  if (hit || (want && named)) return test;

  const list = (interfaces: unknown[][]) => [...new Set(interfaces.map(row => {
    const [first, ...more] = [...new Set(row.filter(Boolean).map(String))];
    return more.length ? `${first} (${more.join(', ')})` : first;
  }))].filter(Boolean).join(', ');
  // The overview has all three names: only without it is the answer uncertain.
  if (!overview) {
    const seen = list(devices.length ? devices : rows.map(namesOf));
    throw new Error(`Nothing in the ${what} is on "${wanted}", and whether that interface exists could not be checked. ` +
      `${devices.length ? 'Known' : `On the ${what}`}: ${seen || 'none'}. Not readable with this API key: ${unread.join('; ')}`);
  }
  throw new Error(`There is no interface "${wanted}". Known: ${list(devices.length ? devices : all)}` +
    (/^opt\d+$/.test(want) ? '. An interface whose device is absent is known by its description only' : ''));
}
