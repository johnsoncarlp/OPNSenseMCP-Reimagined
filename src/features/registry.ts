// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { scrubSecretsInText } from '../utils/scrub-secrets.js';
import { readOnlyTool } from '../api/client.js';
import { ErrorCode, McpError, type CallToolResult, type Tool } from '@modelcontextprotocol/sdk/types.js';
import type { GateTables } from '../utils/opnsense-version.js';
import { checkArgs } from '../utils/validate-args.js';
import type { ToolContext } from './context.js';
import type { Feature, FeatureEnv, FeatureMcpResource, FeatureTool, ToolCall, ToolLevel, ToolRequires, ToolWrites } from './define.js';

/** The resources of every feature that is on, for one connection. */
export type FeatureResources = ReadonlyMap<Feature, unknown>;

export function buildFeatureResources(features: readonly Feature[], env: FeatureEnv): FeatureResources {
  return new Map(features.filter(f => !f.disabled?.()).map(f => [f, f.resources(env)]));
}

/** A tool as the server uses it: what ListTools shows, what runs when it is called, and what it declares. */
export interface RegisteredTool {
  definition: Tool;
  handler: (ctx: ToolContext, args: Record<string, unknown> | undefined) => Promise<CallToolResult>;
  feature: Feature;
  writes: ToolWrites;
  level: ToolLevel;
  /** Which key its requests are sent with, when there are two. */
  key: 'read' | 'write';
  requires: ToolRequires;
}

/** The tool's level, declared or derived. Throws when it must be declared, or claims a firewall change is a read. */
function levelOf({ name, writes, level }: Pick<FeatureTool<unknown>, 'name' | 'writes' | 'level'>): ToolLevel {
  if (level === 'read' && writes === 'firewall') throw new Error(`Tool ${name} changes the firewall, so its level cannot be read`);
  if (level) return level;
  if (writes === 'none') return 'read';
  if (writes === 'firewall') return 'change';
  throw new Error(`Tool ${name} writes ${writes}, so it must declare a level`);
}

async function run(tool: FeatureTool<unknown>, call: ToolCall<unknown>): Promise<CallToolResult> {
  if (!tool.json) return tool.handler(call);
  try {
    const result: any = await tool.json(call);
    const text = result && typeof result === 'object' && result.dryRun === true
      ? call.ctx.writeDone(`${tool.name} ${JSON.stringify(result.detail ?? call.args)}`)
      : JSON.stringify(result, null, 2);
    return { content: [{ type: 'text', text }] };
  } catch (error: any) {
    if (error instanceof McpError) throw error;
    throw new McpError(ErrorCode.InternalError, `${tool.name} failed: ${error.message}`);
  }
}

/**
 * The call's arguments, checked against the tool's schema and converted to
 * its types. A tool that makes changes refuses an argument it does not have,
 * as a mistyped option could make the wrong change. A read runs without it and
 * `warning` says so; so does a tool without options, unless it changes the
 * firewall: update_firmware { dryRun: true } must not install anything.
 */
function checkedCall(tool: FeatureTool<unknown>, input: unknown): { args: Record<string, unknown>; warning: string | null } {
  if (input !== undefined && input !== null && (typeof input !== 'object' || Array.isArray(input))) {
    throw new McpError(ErrorCode.InvalidParams, `${tool.name}: the arguments must be an object`);
  }
  const { args, errors, unknown } = checkArgs(tool.inputSchema as Parameters<typeof checkArgs>[0], (input ?? {}) as Record<string, unknown>);
  const names = Object.keys(tool.inputSchema.properties ?? {});
  const takes = names.length ? `It takes: ${names.join(', ')}.` : 'It takes no arguments.';
  const unknownText = `unknown argument${unknown.length > 1 ? 's' : ''} ${unknown.map(n => JSON.stringify(n)).join(', ')}`;
  const refuseUnknown = tool.writes === 'firewall' || (tool.writes !== 'none' && names.length > 0);
  const problems = unknown.length && refuseUnknown ? [...errors, unknownText] : errors;
  if (problems.length) {
    throw new McpError(ErrorCode.InvalidParams, `${tool.name} was not run: ${problems.join('; ')}. ${takes}`);
  }
  return { args, warning: unknown.length ? `Warning: ${tool.name} ignored the ${unknownText}. ${takes}` : null };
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
      const level = levelOf(tool);
      out.push({
        feature, writes, level, key: level === 'read' ? 'read' : 'write', requires,
        definition: { name, description, inputSchema },
        handler: async (ctx, args) => {
          // Before connecting: a refused call sends nothing to the firewall.
          const { args: checked, warning } = checkedCall(tool, args);
          if (tool.connect !== false) await ctx.ensureInitialized();
          // A tool that only reads may send only reads, whatever the mode (#238).
          const call = () => run(tool, { res: ctx.resourcesOf(feature), args: checked, ctx });
          const result = writes === 'none' ? await readOnlyTool.run({ tool: name }, call) : await call();
          // No secrets in answers, whatever the tool read (#238).
          const content = result.content.map(c => c.type === 'text' ? { ...c, text: scrubSecretsInText(c.text) } : c);
          return { ...result, content: warning ? [...content, { type: 'text' as const, text: warning }] : content };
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

/** Every `opnsense://` resource by URI, in order, with its feature. */
export function mcpResources(features: readonly Feature[]): Map<string, FeatureMcpResource<unknown> & { feature: Feature }> {
  const out = new Map<string, FeatureMcpResource<unknown> & { feature: Feature }>();
  for (const feature of features) {
    for (const r of feature.mcpResources ?? []) {
      if (out.has(r.uri)) throw new Error(`Resource ${r.uri} is defined twice`);
      out.set(r.uri, { ...r, feature });
    }
  }
  return out;
}

/** Plugin -> the GET endpoint that tells whether it is installed. */
export function pluginProbes(features: readonly Feature[]): Record<string, string> {
  return Object.assign({}, ...features.map(f => f.plugins ?? {}));
}
