// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * How an area of the server is declared (#154). A feature module
 * (src/features/<area>.ts) owns the area's resources and tools; what each
 * tool changes and needs is declared on the tool itself.
 */
import type { CallToolResult, Tool } from '@modelcontextprotocol/sdk/types.js';
import type { OPNSenseAPIClient } from '../api/client.js';
import type { MacroRecorder } from '../macro/index.js';
import type SSHExecutor from '../resources/ssh/executor.js';
import type { ToolContext } from '../tools/types.js';
import type { ToolWrites } from '../tools/writes.js';

/** What a feature's resources are built from. Rebuilt when `configure` connects to another firewall. */
export interface FeatureEnv {
  client: OPNSenseAPIClient;
  /** null when SSH is not configured (OPNSENSE_SSH_*). */
  ssh: SSHExecutor | null;
  recorder: MacroRecorder;
}

/** The OPNsense release, plugin or SSH access a tool needs. Omitted: any supported firewall. */
export interface ToolRequires {
  /** First core release with every endpoint the tool calls. */
  minVersion?: string;
  /** Plugin that provides the API. With minVersion as well, either is enough. */
  plugin?: string;
  /** Works only over SSH. */
  ssh?: boolean;
  /** Works over SSH, not the API, before this release. */
  sshBefore?: string;
  /** Uses the API but needs SSH for part of its job before this release. */
  partlySshBefore?: string;
  /** Reads config.xml through the config backup API before this release. */
  configReadBefore?: string;
}

/** One tool call, as a handler sees it. */
export interface ToolCall<R> {
  /** The feature's own resources, connected. */
  res: R;
  /** The call's arguments, not validated: a client can send anything. */
  args: Record<string, unknown>;
  /** The tool called. */
  name: string;
  ctx: ToolContext;
}

export interface FeatureTool<R> {
  name: string;
  description: string;
  inputSchema: Tool['inputSchema'];
  /** What the tool changes; see ToolWrites. */
  writes: ToolWrites;
  requires?: ToolRequires;
  /** Runs once the server is connected. */
  handler: (call: ToolCall<R>) => Promise<CallToolResult>;
}

export interface Feature<R = unknown> {
  /** Same as the file name: 'firewall-rules'. */
  name: string;
  /** Heading in docs/TOOLS.md and the README support matrix. */
  title: string;
  /** Plugins the tools name in `requires`, each with a cheap GET endpoint that exists when it is installed. */
  plugins?: Readonly<Record<string, string>>;
  /** Builds the feature's resources for a connected client. */
  resources: (env: FeatureEnv) => R;
  tools: ReadonlyArray<FeatureTool<R>>;
}

/**
 * Declares a feature. Handlers get `res` typed as what `resources` returns,
 * so list `resources` before `tools`, and write the tools inline.
 */
export function defineFeature<R>(feature: Feature<R>): Feature {
  return feature as Feature;
}
