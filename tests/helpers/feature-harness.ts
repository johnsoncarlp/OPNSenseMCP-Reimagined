// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Runs one feature's tools against a fake OPNsense API, without starting the
// server or any other feature. The API client is the real one (dry-run,
// read-only and error handling included); only its HTTP transport is faked.
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { OPNSenseAPIClient } from '../../src/api/client.js';
import type { Feature } from '../../src/features/define.js';
import { buildFeatureResources, registerFeatures } from '../../src/features/registry.js';
import type { Access } from '../../src/roles.js';
import type SSHExecutor from '../../src/resources/ssh/executor.js';

/** 'GET /firewall/alias/get' -> the JSON body, or a function of the request body returning it. */
export type ApiReplies = Record<string, unknown | ((body: any) => unknown)>;

export interface ApiRequest { method: string; path: string; body: any }

export interface HarnessOptions {
  api?: ApiReplies;
  dryRun?: boolean;
  readOnly?: boolean;
  ssh?: Partial<SSHExecutor>;
  /** The active role; none when omitted. */
  access?: Access;
  /**
   * The API paths the key's privileges cover, as OPNsense checks them: against
   * the URL exactly as sent. Anything else is a 403. Omitted: full access.
   */
  allowed?: RegExp;
}

export function fakeApiClient(opts: HarnessOptions = {}): { client: OPNSenseAPIClient; requests: ApiRequest[] } {
  const requests: ApiRequest[] = [];
  const client = new OPNSenseAPIClient({
    host: 'https://fw.example.net', apiKey: 'k', apiSecret: 's', dryRun: opts.dryRun, readOnly: opts.readOnly,
  });
  (client as any).axios.defaults.adapter = async (config: any) => {
    const method = String(config.method).toUpperCase();
    const url = String(config.url);
    // A search is a GET with its parameters in the query string (#238): it is
    // matched and recorded by its path, with the parameters as its body.
    const [path, query] = url.split('?');
    const body = query !== undefined ? Object.fromEntries(new URLSearchParams(query))
      : typeof config.data === 'string' ? JSON.parse(config.data) : config.data;
    requests.push({ method, path, body });
    if (opts.allowed && !opts.allowed.test(url)) {
      return { status: 403, statusText: 'Forbidden', headers: {}, config, data: { status: 403, message: 'Forbidden' } };
    }
    const reply = opts.api?.[`${method} ${url}`] ?? opts.api?.[`${method} ${path}`];
    const found = reply !== undefined;
    return {
      status: found ? 200 : 404, statusText: found ? 'OK' : 'Not Found', headers: {}, config,
      data: found ? (typeof reply === 'function' ? reply(body) : reply) : { errorMessage: `no fake reply for ${method} ${path}` },
    };
  };
  return { client, requests };
}

export function featureHarness(feature: Feature, opts: HarnessOptions = {}) {
  const { client, requests } = fakeApiClient(opts);
  const resources = buildFeatureResources([feature], { client, ssh: (opts.ssh ?? null) as SSHExecutor | null, recorder: {} as any });
  const ctx: any = {
    client,
    access: opts.access ?? null,
    ensureInitialized: async () => {},
    resourcesOf: (f: Feature) => resources.get(f),
    writeDone: (m: string) => client.isDryRun() ? `DRY RUN: nothing was sent to the firewall. Would have: ${m}` : `✅ ${m}`,
  };
  const tools = new Map(registerFeatures([feature]).map(t => [t.definition.name, t]));
  return {
    /** Every request sent to the fake API, in order. */
    requests,
    async call(name: string, args: Record<string, unknown> = {}): Promise<CallToolResult> {
      const tool = tools.get(name);
      if (!tool) throw new Error(`Feature ${feature.name} has no tool ${name}`);
      return tool.handler(ctx, args);
    },
    /** The text of a tool's answer, or the message of the error it threw. */
    async text(name: string, args: Record<string, unknown> = {}): Promise<string> {
      try {
        const [first] = (await this.call(name, args)).content;
        return first.type === 'text' ? first.text : '';
      } catch (e) {
        return (e as Error).message;
      }
    },
  };
}
