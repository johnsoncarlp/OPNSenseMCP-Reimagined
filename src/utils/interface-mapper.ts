// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Names people use for interfaces and protocols -> what OPNsense stores.
import { logger } from './logger.js';

// Protocol mappings (OPNsense uses uppercase)
export const PROTOCOL_MAPPINGS: { [key: string]: string } = {
  'tcp': 'TCP',
  'udp': 'UDP',
  'tcp/udp': 'TCP/UDP',
  'icmp': 'ICMP',
  'esp': 'ESP',
  'ah': 'AH',
  'gre': 'GRE',
  'ipv6': 'IPv6',
  'igmp': 'IGMP',
  'pim': 'PIM',
  'ospf': 'OSPF',
  'any': 'any'
};

/** Names set in OPNSENSE_INTERFACE_MAPPINGS (JSON: your name -> identifier). */
export function customInterfaceNames(): Record<string, string> {
  if (!process.env.OPNSENSE_INTERFACE_MAPPINGS) return {};
  try {
    return JSON.parse(process.env.OPNSENSE_INTERFACE_MAPPINGS) ?? {};
  } catch (e) {
    logger.warn('Failed to parse OPNSENSE_INTERFACE_MAPPINGS:', e);
    return {};
  }
}

/** The protocol as OPNsense spells it. */
export function mapProtocol(protocol: string): string {
  return PROTOCOL_MAPPINGS[protocol.toLowerCase()] || protocol;
}
