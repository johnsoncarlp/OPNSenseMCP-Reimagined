// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import type { ToolEntry } from '../tools/types.js';
import type { Feature, FeatureEnv, ToolRequires } from './define.js';
import type { ToolWrites } from '../tools/writes.js';

/** Every feature's resources for one connection, by feature. */
export type FeatureResources = ReadonlyMap<Feature, unknown>;

export function buildFeatureResources(features: readonly Feature[], env: FeatureEnv): FeatureResources {
  return new Map(features.map(f => [f, f.resources(env)]));
}

export interface RegisteredTool extends ToolEntry {
  feature: Feature;
  writes: ToolWrites;
  requires: ToolRequires;
}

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
          await ctx.ensureInitialized();
          return tool.handler({ res: ctx.resourcesOf(feature), args: args ?? {}, name, ctx });
        },
      });
    }
  }
  return out;
}

/** The gate tables (tool name -> value) the registered tools declare. */
export function deriveTables(tools: readonly RegisteredTool[]) {
  const table = <K extends keyof ToolRequires>(key: K): Record<string, NonNullable<ToolRequires[K]>> =>
    Object.fromEntries(tools.filter(t => t.requires[key] !== undefined).map(t => [t.definition.name, t.requires[key]!]));
  return {
    writes: Object.fromEntries(tools.map(t => [t.definition.name, t.writes])) as Record<string, ToolWrites>,
    minVersions: table('minVersion'),
    plugins: table('plugin'),
    sshBefore: table('sshBefore'),
    partlySshBefore: table('partlySshBefore'),
    configReadBefore: table('configReadBefore'),
    pluginProbes: Object.assign({}, ...tools.map(t => t.feature.plugins ?? {})) as Record<string, string>,
  };
}
