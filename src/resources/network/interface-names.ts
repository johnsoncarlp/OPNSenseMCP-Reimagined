// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// One interface has three names: device (vlan0.20), description (IoT) and
// identifier (opt1). What OPNsense lists by interface seldom has all three.
import type { OPNSenseAPIClient } from '../../api/client.js';

export interface InterfaceNames { identifier?: unknown; device?: unknown; description?: unknown }
/** In the order that decides when a name fits two interfaces, as OPNsense's identifiers are the fixed ones. */
const KINDS = ['identifier', 'device', 'description'] as const;

const lower = (name: unknown) => String(name ?? '').trim().toLowerCase();
/** At least one name in common, and none that differs. Only names of one kind compare: opt1 can be described "LAN". */
const same = (a: InterfaceNames, b: InterfaceNames) => {
  const both = KINDS.filter(kind => lower(a[kind]) && lower(b[kind]));
  return both.length > 0 && both.every(kind => lower(a[kind]) === lower(b[kind]));
};

/**
 * A test for the rows of the interface `wanted`, by any of its names in any
 * case. `namesOf` gives the names a row has, which can differ from row to row
 * (ISC leases have no device). A name that no interface has is an error: an
 * empty list would read as "nothing there". `what` names the rows.
 */
export async function onInterface<T>(client: OPNSenseAPIClient, wanted: string, rows: T[], namesOf: (row: T) => InterfaceNames, what: string): Promise<(row: T) => boolean> {
  const want = lower(wanted);
  const known: InterfaceNames[] = rows.map(namesOf);
  /** The names of the interface called `wanted`, as far as known. */
  const find = (): InterfaceNames | undefined => {
    const kind = want ? KINDS.find(k => known.some(names => lower(names[k]) === want)) : undefined;
    if (!kind) return undefined;
    const target: InterfaceNames = { [kind]: want };
    for (let before = 0; before !== Object.keys(target).length;) {
      before = Object.keys(target).length;
      for (const names of known) if (same(names, target)) for (const k of KINDS) if (!target[k] && lower(names[k])) target[k] = names[k];
    }
    return target;
  };
  const test = (target: InterfaceNames) => (row: T) => same(namesOf(row), target);
  // A name like "lan" can be the description of another interface: then the identifier decides, so look it up.
  const certain = (target?: InterfaceNames): target is InterfaceNames => !!target && (!/^(wan|lan|opt\d+)$/.test(want) || lower(target.identifier) === want);

  let target = find();
  if (certain(target)) return test(target);

  // Both need a privilege that a user for one feature may not have.
  const unread: string[] = [];
  const read = <R>(call: Promise<R>, privilege: string) => call.catch((error: any) => { unread.push(`"${privilege}": ${error?.message ?? error}`); return undefined; });
  const devices: InterfaceNames[] = Object.entries(await read(client.getEitherSpelling<Record<string, string>>(
    '/diagnostics/interface/get_interface_names', '/diagnostics/interface/getInterfaceNames'), 'Diagnostics: Logs: Firewall: Live View') ?? {})
    .map(([device, description]) => ({ device, description }));
  known.push(...devices);
  target = find();
  if (certain(target) && rows.some(test(target))) return test(target);
  // Identifiers are only in the interface overview.
  const overview: any = await read(client.get<any>('/interfaces/overview/interfacesInfo'), 'Status: Interfaces');
  const all: InterfaceNames[] = (overview?.rows ?? []).map((r: any) => ({ identifier: r.identifier, device: r.device, description: r.description }));
  known.unshift(...all);
  target = find();
  if (target) return test(target);

  const list = (interfaces: InterfaceNames[]) => [...new Set(interfaces.map(names => {
    const [first, ...more] = [...new Set(KINDS.map(kind => names[kind]).filter(Boolean).map(String))];
    return more.length ? `${first} (${more.join(', ')})` : first;
  }))].filter(Boolean).join(', ');
  if (unread.length) {
    const seen = list(all.length ? all : devices.length ? devices : rows.map(namesOf));
    throw new Error(`Nothing in the ${what} is on "${wanted}", and whether that interface exists could not be checked. ` +
      `${all.length || devices.length ? 'Known' : `On the ${what}`}: ${seen || 'none'}. Not readable with this API key: ${unread.join('; ')}`);
  }
  throw new Error(`There is no interface "${wanted}". Known: ${list(all)}` +
    (/^opt\d+$/.test(want) ? '. An interface whose device is absent is known by its description only' : ''));
}
