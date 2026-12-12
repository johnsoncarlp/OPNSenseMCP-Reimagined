// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import type { CallToolResult, Tool } from '@modelcontextprotocol/sdk/types.js';
import type { GateTables } from '../utils/opnsense-version.js';
import type { ToolContext } from './context.js';
import type { Feature, FeatureEnv, ToolRequires, ToolWrites } from './define.js';

/** Every feature's resources for one connection, by feature. */
export type FeatureResources = ReadonlyMap<Feature, unknown>;

export function buildFeatureResources(features: readonly Feature[], env: FeatureEnv): FeatureResources {
  return new Map(features.map(f => [f, f.resources(env)]));
}

/** A tool as the server uses it: what ListTools shows, what runs when it is called, and what it declares. */
export interface RegisteredTool {
  definition: Tool;
  handler: (ctx: ToolContext, args: Record<string, unknown> | undefined) => Promise<CallToolResult>;
  feature: Feature;
  writes: ToolWrites;
  requires: ToolRequires;
}

/** "26.1" or "26.1.11". */
const VERSION = /^\d{2}\.\d{1,2}(\.\d+)?$/;

/**
 * The tools of `features`, in order, in the form the dispatcher uses. Throws
 * on a mistake the types cannot catch, so the server does not start with one.
 */
export function registerFeatures(features: readonly Feature[]): RegisteredTool[] {
  const out: RegisteredTool[] = [];
  const names = new Set<string>();
  const featureNames = new Set<string>();
  for (const feature of features) {
    if (featureNames.has(feature.name)) throw new Error(`Feature ${feature.name} is registered twice`);
    featureNames.add(feature.name);
    for (const tool of feature.tools) {
      const { name, description, inputSchema, writes, requires = {} } = tool;
      if (names.has(name)) throw new Error(`Tool ${name} is defined twice`);
      names.add(name);
      if (requires.plugin && !feature.plugins?.[requires.plugin]) {
        throw new Error(`Tool ${name} requires ${requires.plugin}, but feature ${feature.name} has no probe for it in plugins`);
      }
      for (const v of [requires.minVersion, requires.sshBefore, requires.partlySshBefore, requires.configReadBefore]) {
        if (v !== undefined && !VERSION.test(v)) throw new Error(`Tool ${name}: "${v}" is not an OPNsense release`);
      }
      out.push({
        feature, writes, requires,
        definition: { name, description, inputSchema },
        handler: async (ctx, args) => {
          if (tool.connect !== false) await ctx.ensureInitialized();
          return tool.handler({ res: ctx.resourcesOf(feature), args: args ?? {}, name, ctx });
        },
      });
    }
  }
  return out;
}

/** Tool name -> what it changes. */
export function toolWrites(tools: readonly RegisteredTool[]): Record<string, ToolWrites> {
  return Object.fromEntries(tools.map(t => [t.definition.name, t.writes]));
}

/** The gates the registered tools declare, by tool name, for src/utils/opnsense-version.ts. */
export function gateTables(tools: readonly RegisteredTool[]): GateTables {
  const table = <K extends keyof ToolRequires>(key: K): Record<string, NonNullable<ToolRequires[K]>> =>
    Object.fromEntries(tools.filter(t => t.requires[key] !== undefined).map(t => [t.definition.name, t.requires[key]!]));
  return {
    minVersions: table('minVersion'),
    plugins: table('plugin'),
    ssh: table('ssh'),
    sshBefore: table('sshBefore'),
    partlySshBefore: table('partlySshBefore'),
    configReadBefore: table('configReadBefore'),
  };
}

/** Plugin -> the GET endpoint that tells whether it is installed. */
export function pluginProbes(features: readonly Feature[]): Record<string, string> {
  return Object.assign({}, ...features.map(f => f.plugins ?? {}));
}
