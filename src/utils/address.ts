// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { BlockList, isIP } from 'node:net';

/** Whether an address is `want`, or inside it when `want` is a CIDR. */
export function addressMatcher(want: string, name: string): (address: unknown) => boolean {
  const [net, bits, rest] = want.trim().split('/');
  const version = isIP(net);
  const max = version === 6 ? 128 : 32;
  if (!version || rest !== undefined || (bits !== undefined && (!/^\d{1,3}$/.test(bits) || Number(bits) > max))) {
    throw new Error(`${name} must be an IP address or a CIDR such as 192.0.2.0/24, not "${want}"`);
  }
  const list = new BlockList();
  list.addSubnet(net, bits === undefined ? max : Number(bits), version === 6 ? 'ipv6' : 'ipv4');
  return address => {
    const a = String(address).split('%')[0];
    return isIP(a) === version && list.check(a, version === 6 ? 'ipv6' : 'ipv4');
  };
}
