// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Kea DHCPv4 subnets and host reservations (Services: Kea DHCP: Kea DHCPv4).
//
// OPNsense 25.x dropped ISC dhcpd; Kea is one of its replacements. Leases are
// handled by list_dhcp_leases; this resource covers the Kea configuration
// that has no ISC-shaped equivalent: subnets and per-subnet reservations.
import { OPNSenseAPIClient } from '../../../api/client.js';
import { assertApplied } from '../../apply.js';

export interface KeaSubnet {
  uuid: string;
  subnet: string;          // CIDR, e.g. 192.0.2.0/24
  description: string;
  pools: string[];         // e.g. ["192.0.2.100-192.0.2.199"]
  routers?: string;
  dnsServers?: string;
}

export interface KeaReservation {
  uuid: string;
  subnetUuid: string;
  subnet: string;          // CIDR of the owning subnet
  ip: string;
  mac: string;
  hostname: string;
  description: string;
}

export interface KeaReservationInput {
  ip: string;
  mac: string;
  hostname?: string;
  description?: string;
  /** Subnet uuid or CIDR. Default: the subnet that contains `ip`. */
  subnet?: string;
}

export interface KeaLease {
  address: string;
  mac: string;
  hostname: string;
  interface: string;     // description, e.g. IoT
  expires: string | null;
  reserved: boolean;
  state: string;
}

export class KeaDhcpResource {
  constructor(private client: OPNSenseAPIClient) {}

  async listSubnets(search = ''): Promise<KeaSubnet[]> {
    const res = await this.client.search<any>('/kea/dhcpv4/searchSubnet', { current: 1, rowCount: -1, searchPhrase: search });
    return (Array.isArray(res?.rows) ? res.rows : []).map((r: any) => ({
      uuid: r.uuid,
      subnet: r.subnet,
      description: r.description ?? '',
      pools: typeof r.pools === 'string' && r.pools ? r.pools.split(/[\n,]/).map((p: string) => p.trim()).filter(Boolean) : [],
      routers: r['option_data.routers'] || undefined,
      dnsServers: r['option_data.domain_name_servers'] || undefined,
    }));
  }

  async listReservations(search = '', subnet?: string): Promise<KeaReservation[]> {
    const res = await this.client.search<any>('/kea/dhcpv4/searchReservation', { current: 1, rowCount: -1, searchPhrase: search });
    const all: KeaReservation[] = (Array.isArray(res?.rows) ? res.rows : []).map((r: any) => ({
      uuid: r.uuid,
      subnetUuid: r.subnet,
      subnet: r['%subnet'] ?? '',
      ip: r.ip_address,
      mac: r.hw_address,
      hostname: r.hostname ?? '',
      description: r.description ?? '',
    }));
    return subnet ? all.filter(r => r.subnetUuid === subnet || r.subnet === subnet) : all;
  }

  /** Current DHCPv4 leases from Kea (OPNsense 24.1+). */
  async listLeases(opts: { search?: string; interface?: string } = {}): Promise<KeaLease[]> {
    const res: any = await this.client.search('/kea/leases4/search', {
      current: 1, rowCount: -1, searchPhrase: opts.search ?? '',
    });
    const states: Record<string, string> = { '0': 'active', '1': 'declined', '2': 'expired-reclaimed' };
    let leases: KeaLease[] = (res?.rows ?? []).map((r: any) => ({
      address: String(r.address ?? ''),
      mac: String(r.hwaddr ?? ''),
      hostname: String(r.hostname ?? ''),
      interface: String(r.if_descr || r.if || ''),
      expires: r.expire ? new Date(Number(r.expire) * 1000).toISOString() : null,
      reserved: Array.isArray(r.is_reserved) ? r.is_reserved.length > 0 : Boolean(r.is_reserved),
      state: states[String(r.state)] ?? String(r.state ?? ''),
    }));
    if (opts.interface) {
      const want = opts.interface.toLowerCase();
      leases = leases.filter(l => l.interface.toLowerCase() === want ||
        (res?.rows ?? []).some((r: any) => r.address === l.address && String(r.if).toLowerCase() === want));
    }
    return leases;
  }

  /** Add a reservation and apply. Refuses an IP or MAC that is already reserved in the subnet. */
  async createReservation(input: KeaReservationInput): Promise<{ uuid?: string; subnet: string; dryRun?: boolean }> {
    const mac = KeaDhcpResource.normalizeMac(input.mac);
    if (!mac) throw new Error(`Invalid MAC address: ${input.mac}`);
    if (ipv4ToInt(input.ip) === null) throw new Error(`Invalid IPv4 address: ${input.ip}`);

    const subnets = await this.listSubnets();
    const subnet = KeaDhcpResource.pickSubnet(subnets, input.ip, input.subnet);

    const clash = (await this.listReservations('', subnet.uuid))
      .find(r => r.ip === input.ip || KeaDhcpResource.normalizeMac(r.mac) === mac);
    if (clash) {
      throw new Error(
        `Subnet ${subnet.subnet} already has a reservation for ${clash.ip === input.ip ? `IP ${clash.ip}` : `MAC ${clash.mac}`}: ` +
        `${clash.hostname || clash.description || clash.uuid} (${clash.ip}, ${clash.mac}, uuid ${clash.uuid})`
      );
    }

    const res = await this.client.post<any>('/kea/dhcpv4/addReservation', {
      reservation: {
        subnet: subnet.uuid,
        ip_address: input.ip,
        hw_address: mac,
        hostname: input.hostname ?? '',
        description: input.description ?? '',
      },
    });
    if (res?.result !== 'saved' && !res?.dryRun) {
      throw new Error(`Failed to add reservation: ${JSON.stringify(res?.validations ?? res)}`);
    }
    await this.apply();
    return res?.dryRun ? { subnet: subnet.subnet, dryRun: true } : { uuid: res.uuid, subnet: subnet.subnet };
  }

  /** Delete by reservation uuid, IP or MAC (must match exactly one), then apply. */
  async deleteReservation(match: string): Promise<{ deleted: KeaReservation; dryRun?: boolean }> {
    const want = KeaDhcpResource.normalizeMac(match) ?? match;
    const hits = (await this.listReservations())
      .filter(r => r.uuid === match || r.ip === match || KeaDhcpResource.normalizeMac(r.mac) === want);
    if (hits.length === 0) throw new Error(`No Kea reservation matches ${match}`);
    if (hits.length > 1) {
      throw new Error(`${match} matches ${hits.length} reservations (${hits.map(h => `${h.ip} in ${h.subnet}`).join(', ')}); pass the uuid`);
    }
    const res = await this.client.post<any>(`/kea/dhcpv4/delReservation/${hits[0].uuid}`, {});
    if (res?.result !== 'deleted' && !res?.dryRun) {
      throw new Error(`Failed to delete reservation ${hits[0].uuid}: ${JSON.stringify(res)}`);
    }
    await this.apply();
    return res?.dryRun ? { deleted: hits[0], dryRun: true } : { deleted: hits[0] };
  }

  async apply(): Promise<void> {
    assertApplied(await this.client.post('/kea/service/reconfigure', {}), 'The reservation change');
  }

  static pickSubnet(subnets: KeaSubnet[], ip: string, wanted?: string): KeaSubnet {
    if (wanted) {
      const s = subnets.find(x => x.uuid === wanted || x.subnet === wanted);
      if (!s) throw new Error(`No Kea subnet ${wanted}`);
      if (!cidrContains(s.subnet, ip)) throw new Error(`${ip} is not inside subnet ${s.subnet}`);
      return s;
    }
    const s = subnets.find(x => cidrContains(x.subnet, ip));
    if (!s) throw new Error(`No Kea subnet contains ${ip} (subnets: ${subnets.map(x => x.subnet).join(', ') || 'none'})`);
    return s;
  }

  /**
   * aa:bb:cc:dd:ee:ff, lower case. Accepts aa:bb:..., aa-bb-..., aabb.ccdd.eeff
   * or aabbccddeeff; null for anything else (notably a dotted IPv4 address,
   * which can also contain 12 hex-looking digits).
   */
  static normalizeMac(mac: string): string | null {
    const m = String(mac).trim();
    const ok = /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(m)
      || /^([0-9a-f]{4}\.){2}[0-9a-f]{4}$/i.test(m)
      || /^[0-9a-f]{12}$/i.test(m);
    if (!ok) return null;
    return m.toLowerCase().replace(/[^0-9a-f]/g, '').match(/../g)!.join(':');
  }
}

function ipv4ToInt(ip: string): number | null {
  const parts = String(ip).split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
    n = n * 256 + Number(p);
  }
  return n;
}

export function cidrContains(cidr: string, ip: string): boolean {
  const [base, bitsStr] = String(cidr).split('/');
  const b = ipv4ToInt(base), a = ipv4ToInt(ip), bits = Number(bitsStr);
  if (b === null || a === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const size = 2 ** (32 - bits);
  return Math.floor(a / size) === Math.floor(b / size);
}
