// DHCP Lease Management Resource - FIXED VERSION
import { OPNSenseAPIClient } from '../../../api/client.js';
import { logger } from '../../../utils/logger.js';

export interface DhcpLease {
  address: string;          // IP address
  hwaddr: string;           // MAC address
  hostname?: string;        // Device hostname
  descr?: string;           // Description
  starts?: string;          // Lease start time
  ends?: string;            // Lease end time
  state?: string;           // active, expired, etc.
  act?: string;             // Action
  wstatus?: string;         // Status
  if?: string;              // Interface
  // Additional fields that might be in the API response
  mac?: string;             // Alternative MAC field
  interface?: string;       // Alternative interface field
  description?: string;     // Alternative description field
  type?: string;            // Lease type
  man?: string;             // Manufacturer
}

export interface DhcpStaticMapping {
  uuid?: string;
  mac: string;              // MAC address
  ipaddr: string;           // IP address
  hostname?: string;        // Hostname
  descr?: string;           // Description
  winsserver?: string;      // WINS server
  dnsserver?: string;       // DNS server
  gateway?: string;         // Gateway
  domain?: string;          // Domain
  domainsearchlist?: string; // Domain search list
  ntpserver?: string;       // NTP server
}

export class DhcpLeaseResource {
  private client: OPNSenseAPIClient;
  private debugMode: boolean;

  constructor(client: OPNSenseAPIClient, debugMode: boolean = false) {
    this.client = client;
    this.debugMode = debugMode;
  }

  /**
   * Enable/disable debug mode
   */
  setDebugMode(enabled: boolean): void {
    this.debugMode = enabled;
  }

  /**
   * Normalize lease data from different possible API response formats
   */
  private normalizeLease(rawLease: any): DhcpLease {
    return {
      address: rawLease.address || rawLease.ip || rawLease.ipaddr || '',
      hwaddr: rawLease.hwaddr || rawLease.mac || rawLease.macaddr || '',
      hostname: rawLease.hostname || rawLease.host || rawLease.name || '',
      descr: rawLease.descr || rawLease.description || rawLease.man || '',
      starts: rawLease.starts || rawLease.start || rawLease.startTime || '',
      ends: rawLease.ends || rawLease.end || rawLease.endTime || '',
      state: rawLease.state || rawLease.status || 'unknown',
      act: rawLease.act || rawLease.action || '',
      wstatus: rawLease.wstatus || rawLease.status || '',
      if: rawLease.if || rawLease.interface || rawLease.intf || ''
    };
  }

  /**
   * DHCPv4 leases from every DHCP server the firewall runs, merged:
   * ISC (core up to 25.7, then the isc-dhcp plugin), Kea (24.1+) and
   * dnsmasq (25.1.6+; the default on new installs since 25.7). A server
   * that is not installed answers 404 and is skipped.
   */
  async listLeases(): Promise<DhcpLease[]> {
    const page = { current: 1, rowCount: -1, sort: {}, searchPhrase: '' };
    const sources: [string, string][] = [
      ['isc', '/dhcpv4/leases/search_lease'],
      ['kea', '/kea/leases4/search'],
      ['dnsmasq', '/dnsmasq/leases/search'],
    ];
    const results = await Promise.all(sources.map(async ([source, path]) => {
      try {
        const res: any = await this.client.post(path, page);
        const rows: any[] = Array.isArray(res?.rows) ? res.rows : [];
        return rows.map(r => source === 'isc' ? { ...this.normalizeLease(r), type: 'isc' } : {
          address: String(r.address ?? ''),
          hwaddr: String(r.hwaddr ?? ''),
          hostname: String(r.hostname ?? ''),
          descr: String(r.descr ?? r.mac_info ?? ''),
          ends: r.expire ? new Date(Number(r.expire) * 1000).toISOString() : '',
          state: source === 'kea' && r.state !== undefined && String(r.state) !== '0' ? 'expired' : 'active',
          if: String(r.if_name || r.if || ''),
          interface: String(r.if_descr || ''),
          type: source,
        } as DhcpLease);
      } catch (error: any) {
        if (this.debugMode) logger.debug(`[DHCP] ${source} leases unavailable: ${error?.message ?? error}`);
        return [] as DhcpLease[];
      }
    }));
    const seen = new Set<string>();
    return results.flat().filter(l => {
      const key = `${l.address}|${(l.hwaddr || '').toLowerCase()}`;
      if (!l.address || seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }

  /**
   * Find leases by hostname pattern
   */
  async findByHostname(pattern: string): Promise<DhcpLease[]> {
    const leases = await this.listLeases();
    const searchPattern = pattern.toLowerCase();
    
    return leases.filter(lease => 
      lease.hostname?.toLowerCase().includes(searchPattern) ||
      lease.descr?.toLowerCase().includes(searchPattern)
    );
  }

  /**
   * Find leases by MAC address
   */
  async findByMac(mac: string): Promise<DhcpLease[]> {
    const leases = await this.listLeases();
    const searchMac = mac.toLowerCase().replace(/[:-]/g, '');
    
    return leases.filter(lease => {
      if (!lease.hwaddr) return false;
      const leaseMac = lease.hwaddr.toLowerCase().replace(/[:-]/g, '');
      return leaseMac.includes(searchMac);
    });
  }

  /**
   * Get leases for specific interface
   */
  async getInterfaceLeases(interfaceName: string): Promise<DhcpLease[]> {
    const leases = await this.listLeases();
    const want = interfaceName.toLowerCase();
    return leases.filter(lease => (lease.if || '').toLowerCase() === want || (lease.interface || '').toLowerCase() === want);
  }

  /**
   * Get device info summary
   */
  getDeviceInfo(lease: DhcpLease): string {
    const hostname = lease.hostname || 'Unknown device';
    const manufacturer = lease.hwaddr ? this.getMacManufacturer(lease.hwaddr) : 'Unknown';
    
    return `${hostname} - ${lease.address} (${manufacturer})`;
  }

  /**
   * Simple MAC address manufacturer lookup with null checks
   */
  private getMacManufacturer(mac: string): string {
    if (!mac || typeof mac !== 'string' || mac.length < 8) {
      return 'Unknown manufacturer';
    }

    const prefix = mac.substring(0, 8).toUpperCase();
    
    // Common manufacturer prefixes
    const manufacturers: { [key: string]: string } = {
      '00:1B:63': 'Apple',
      'AC:DE:48': 'Apple',
      '00:23:12': 'Apple',
      '3C:22:FB': 'Apple',
      '00:50:56': 'VMware',
      '00:0C:29': 'VMware',
      '08:00:27': 'VirtualBox',
      '00:15:5D': 'Microsoft Hyper-V',
      '00:1C:42': 'Parallels',
      'DC:A6:32': 'Raspberry Pi',
      'B8:27:EB': 'Raspberry Pi',
      '00:50:B6': 'PlayStation',
      '00:04:20': 'PlayStation',
      '00:D9:D1': 'Sony',
      '04:03:D6': 'Nintendo',
      '00:24:D6': 'Intel',
      '00:1F:16': 'Intel',
      '00:13:77': 'Samsung',
      '00:15:99': 'Samsung',
      '00:21:19': 'Samsung',
      '00:26:37': 'Samsung',
      '94:01:C2': 'Samsung',
      'AC:5F:3E': 'Samsung',
      '00:09:2D': 'HTC',
      '00:23:76': 'HTC',
      '00:BB:3A': 'Google',
      '94:EB:2C': 'Google',
      '00:1A:11': 'Google',
      '00:50:F2': 'Microsoft',
      '00:03:FF': 'Microsoft Xbox',
      '00:50:8B': 'HP',
      '00:17:A4': 'HP',
      '00:21:5A': 'HP',
      '00:1C:C4': 'HP',
      '00:23:7D': 'HP',
      '00:25:B3': 'HP',
      '3C:D9:2B': 'HP',
      '00:04:00': 'Lexmark',
      '00:20:00': 'Lexmark',
      '00:00:48': 'Epson',
      '00:1B:11': 'Dell',
      '00:14:22': 'Dell',
      '00:19:B9': 'Dell',
      'B0:83:FE': 'Dell',
      '00:0D:56': 'Dell',
      '00:12:3F': 'Dell',
      '00:15:C5': 'Dell',
      '00:18:8B': 'Dell',
      '00:1A:A0': 'Dell',
      '00:1C:23': 'Dell',
      '00:1D:09': 'Dell',
      '00:1E:4F': 'Dell',
      '00:1E:C9': 'Dell',
      '00:21:70': 'Dell',
      '00:21:9B': 'Dell',
      '00:23:AE': 'Dell',
      '00:25:64': 'Dell',
      '00:26:B9': 'Dell',
      '14:FE:B5': 'Dell',
      '18:03:73': 'Dell',
      '18:A9:9B': 'Dell',
      '1C:40:24': 'Dell',
      '20:04:0F': 'Dell',
      '24:B6:FD': 'Dell',
      '28:F1:0E': 'Dell'
    };

    // Check for manufacturer
    for (const [prefixKey, manufacturer] of Object.entries(manufacturers)) {
      if (prefix.startsWith(prefixKey)) {
        return manufacturer;
      }
    }

    return 'Unknown manufacturer';
  }

  /**
   * Format lease for display
   */
  formatLease(lease: DhcpLease): string {
    const hostname = lease.hostname || 'Unknown';
    const state = lease.state || 'unknown';
    const manufacturer = lease.hwaddr ? this.getMacManufacturer(lease.hwaddr) : 'Unknown';
    
    return `${hostname} - IP: ${lease.address}, MAC: ${lease.hwaddr} (${manufacturer}), State: ${state}`;
  }

  /**
   * Group leases by interface
   */
  async getLeasesByInterface(): Promise<Map<string, DhcpLease[]>> {
    const leases = await this.listLeases();
    const grouped = new Map<string, DhcpLease[]>();
    
    for (const lease of leases) {
      const iface = lease.if || 'unknown';
      if (!grouped.has(iface)) {
        grouped.set(iface, []);
      }
      grouped.get(iface)!.push(lease);
    }
    
    return grouped;
  }

  /**
   * Debug method to test API endpoints
   */
  async debugApiEndpoints(): Promise<void> {
    logger.debug('Debugging DHCP API Endpoints');

    // Test various endpoints
    const endpoints = [
      { method: 'POST', path: '/dhcpv4/leases/searchLease', data: { current: 1, rowCount: 10 } },
      { method: 'GET', path: '/dhcpv4/leases/get' },
      { method: 'GET', path: '/dhcpv4/leases' },
      { method: 'GET', path: '/dhcpv4/service/status' },
    ];

    for (const endpoint of endpoints) {
      logger.debug(`Testing ${endpoint.method} ${endpoint.path}...`);
      try {
        const response = endpoint.method === 'POST'
          ? await this.client.post(endpoint.path, endpoint.data || {})
          : await this.client.get(endpoint.path);

        logger.debug('Success! Response structure:', JSON.stringify(response, null, 2).substring(0, 500));
      } catch (error: any) {
        logger.debug('Failed:', error.message);
      }
    }
  }
}

export default DhcpLeaseResource;
