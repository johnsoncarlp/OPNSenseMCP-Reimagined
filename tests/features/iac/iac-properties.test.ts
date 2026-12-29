// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import { resourceRegistry } from '../../../src/resources/registry.js';
import '../../../src/features/iac.js';

const make = (type: string, properties: any) => resourceRegistry.createResource(type, 'x', 'x', properties).toAPIPayload();
const RULE = 'opnsense:firewall:rule', VLAN = 'opnsense:network:vlan';
const rule = { action: 'block', interface: 'wan', direction: 'in' };

describe('IaC properties', () => {
  it('applies the documented defaults: a rule is enabled and quick', () => {
    expect(make(RULE, rule).rule).toMatchObject({ enabled: '1', quick: '1', log: '0', ipprotocol: 'inet', protocol: 'any', source_net: 'any', destination_net: 'any' });
    expect(make(RULE, { ...rule, enabled: false, quick: false }).rule).toMatchObject({ enabled: '0', quick: '0' });
  });

  it('sends a sequence only when there is one, and protocols as OPNsense spells them (#260)', () => {
    expect(make(RULE, { ...rule, protocol: 'tcp' }).rule).toMatchObject({ protocol: 'TCP' });
    expect(make(RULE, rule).rule).not.toHaveProperty('sequence');
    expect(make(RULE, { ...rule, sequence: '20' }).rule.sequence).toBe('20');
  });

  it('refuses a disabled VLAN and values of a wrong type (#260)', () => {
    expect(make(VLAN, { interface: 'igc1', tag: '100' }).vlan).toMatchObject({ tag: '100', pcp: '0' });
    expect(() => make(VLAN, { interface: 'igc1', tag: 100, enabled: false })).toThrow(/enabled: OPNsense cannot disable a VLAN/);
    expect(() => make(RULE, { ...rule, enabled: 'false' })).toThrow(/enabled: /);
    expect(() => make(RULE, { ...rule, action: 'deny' })).toThrow(/action: /);
  });

  it('refuses a property it does not know, instead of deploying a wider rule', () => {
    expect(() => make(RULE, { ...rule, action: 'pass', source_net: '192.0.2.0/24', destination_port: '22' })).toThrow(/source_net.*destination_port/);
    expect(() => make(VLAN, { interface: 'igc1', tag: 100, descr: 'x' })).toThrow(/descr/);
  });

  it('accepts every example it documents', () => {
    for (const type of [RULE, VLAN]) for (const e of resourceRegistry.getDefinition(type)!.examples ?? []) expect(() => make(type, e.properties)).not.toThrow();
  });
});
