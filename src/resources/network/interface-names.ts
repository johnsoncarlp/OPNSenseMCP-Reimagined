// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// One interface has three names: device (vlan0.20), description (IoT) and
// identifier (opt1). What OPNsense lists by interface seldom has all three.
import type { OPNSenseAPIClient } from '../../api/client.js';

const lower = (name: unknown) => String(name ?? '').trim().toLowerCase();

/**
 * A test for the rows of the interface `wanted`, by any of its names in any
 * case. `namesOf` gives the names a row has. A name that no interface has is an
 * error: an empty list would read as "nothing there". `what` names the rows.
 */
export async function onInterface<T>(client: OPNSenseAPIClient, wanted: string, rows: T[], namesOf: (row: T) => unknown[], what: string): Promise<(row: T) => boolean> {
  const want = lower(wanted);
  const test = (names: unknown[]) => {
    const all = new Set(names.map(lower).filter(Boolean));
    return (row: T) => namesOf(row).some(name => all.has(lower(name)));
  };
  if (want && rows.some(row => namesOf(row).some(name => lower(name) === want))) return test([want]);

  // Needs "Diagnostics: Logs: Firewall: Live View", which a user for one feature may not have.
  const devices = Object.entries(await client.getEitherSpelling<Record<string, string>>(
    '/diagnostics/interface/get_interface_names', '/diagnostics/interface/getInterfaceNames').catch(() => ({})) ?? {});
  const named = devices.find(names => names.some(name => lower(name) === want));
  if (want && named) return test(named);
  // Identifiers are only in the interface overview, which needs a privilege of its own.
  let identifiersKnown = true;
  const overview: any = await client.get('/interfaces/overview/interfacesInfo').catch(() => { identifiersKnown = false; });
  const hit = (overview?.rows ?? []).find((r: any) => [r.identifier, r.device, r.description].some(name => lower(name) === want));
  if (want && hit) return test([hit.identifier, hit.device, hit.description, devices.find(([device]) => device === hit.device)?.[1]]);

  const known = devices.map(([device, name]) => `${device} (${name})`).join(', ')
    || [...new Set(rows.map(row => { const [first, ...more] = [...new Set(namesOf(row).filter(Boolean).map(String))]; return more.length ? `${first} (${more.join(', ')})` : first; }))].filter(Boolean).join(', ');
  if (!known && !identifiersKnown) throw new Error(`Could not look up interface "${wanted}": no ${what}, and no privilege to list the interfaces`);
  throw new Error(`There is no interface "${wanted}". Known: ${known}` +
    (identifiersKnown ? '' : '. Identifiers such as opt1 cannot be looked up without the privilege "Status: Interfaces"'));
}
