// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

import type { OPNSenseAPIClient } from '../api/client.js';
import type { Access } from '../roles.js';
import type { Feature } from './define.js';

/**
 * What tool handlers may use of the server, besides their own feature's
 * resources. The server (src/index.ts) implements it and passes itself.
 */
export interface ToolContext {
  /** What the active role permits; null when no role is set. */
  readonly access: Access | null;
  /** The client for this call, with the weakest key that is enough; null until the server is connected. */
  readonly client: OPNSenseAPIClient | null;
  /** Both clients. The same one twice with one key, or when nothing may be changed. */
  readonly clients: { read: OPNSenseAPIClient; write: OPNSenseAPIClient; writeKeyUnused?: boolean } | null;
  /** Connects with the environment's settings if not yet connected; throws if it cannot. */
  ensureInitialized(): Promise<void>;
  /**
   * Makes `client`, already tested, the connected firewall: detects its version
   * and rebuilds every feature's resources. `readClient`: the same firewall
   * with the read key. Omitted: `client` does everything.
   */
  adoptClient(client: OPNSenseAPIClient, version?: string, readClient?: OPNSenseAPIClient): Promise<void>;
  /** Runs a connection attempt once any other has finished. */
  connectExclusively<T>(attempt: () => Promise<T>): Promise<T>;
  /** The resources `feature` built for the connected client; null before the first connection. */
  resourcesOf(feature: Feature): unknown;
  /** Confirmation text for a write; says plainly when dry-run mode sent nothing. */
  writeDone(message: string): string;
}
