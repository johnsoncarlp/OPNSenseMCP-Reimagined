// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Over SSH nothing but the script itself checks the interface: OPNsense saves
// any text, and the rule then never matches (#276). The lab suite runs it.
import { it, expect } from '@jest/globals';
import { LEGACY_NAT_PHP } from '../../../src/resources/firewall/nat-legacy-script.js';

it('add_pf refuses an interface without an address of its own when no destination is given', () => {
  const body = LEGACY_NAT_PHP.split("case 'add_pf':")[1].split("\ncase '")[0];
  const check = body.indexOf("($req['destination'] ?? '') === '' && !preg_match('/^(wan|lan|opt[0-9]+)$/', $if)");
  expect(check).toBeGreaterThan(body.indexOf('$if = pick_interface('));
  expect(check).toBeLessThan(body.indexOf('$rules[] = $e'));
});

it.each(['add_pf', 'add_out'])('%s looks the interface up before it saves the rule', op => {
  const body = LEGACY_NAT_PHP.split(`case '${op}':`)[1].split("\ncase '")[0];
  const at = (text: string) => { const i = body.indexOf(text); expect(i).toBeGreaterThan(-1); return i; };
  expect(at("$if = pick_interface((string)$req['interface']);")).toBeLessThan(at("'interface' => $if"));
  expect(at("'interface' => $if")).toBeLessThan(at('save_and_apply('));
  expect(body.match(/\$req\['interface'\]/g)).toHaveLength(1);
});
