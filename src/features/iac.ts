// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Infrastructure as code: plan, apply and destroy deployments.
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { DeploymentPlanner } from '../deployment/planner.js';
import { ExecutionEngine } from '../execution/engine.js';
import { resourceRegistry } from '../resources/registry.js';
import { ResourceStateStore, isValidDeploymentName, DEPLOYMENT_NAME_RULE } from '../state/store.js';
import type { ToolContext } from './context.js';
import { defineFeature, type FeatureEnv, type ToolLevel } from './define.js';

// The resource types, which register themselves.
import '../resources/network/vlan-iac.js';
import '../resources/firewall/rule-iac.js';

const resources = ({ client }: FeatureEnv) => ({
  stateStore: new ResourceStateStore(),
  planner: new DeploymentPlanner(),
  engine: new ExecutionEngine(client),
});
type IaCResources = ReturnType<typeof resources>;

export default defineFeature({
  name: 'iac',
  title: 'Infrastructure as code',
  disabled: () => process.env.IAC_ENABLED === 'false'
    ? 'IaC features are disabled. Set IAC_ENABLED=true to enable.'
    : null,
  resources,
  tools: [
    {
      name: 'iac_plan_deployment',
      description: 'Plan infrastructure deployment changes',
      inputSchema: {
        type: 'object',
        properties: {
          name: { 
            type: 'string',
            description: 'Deployment name: 1-64 letters, digits, ".", "_" or "-"'
          },
          resources: { 
            type: 'array',
            description: 'Resources to deploy',
            items: {
              type: 'object',
              properties: {
                type: { type: 'string' },
                id: { type: 'string' },
                name: { type: 'string' },
                properties: { type: 'object' }
              },
              required: ['type', 'id', 'name', 'properties']
            }
          },
          dryRun: { 
            type: 'boolean',
            default: true,
            description: 'Preview changes without applying'
          }
        },
        required: ['name', 'resources']
      },
      writes: 'local',
      level: 'operate',
      handler: async ({ res, args, ctx }) => {
        requireDeploymentName(args.name);
        requireResourceTypes(ctx, 'read', (args.resources as any[]).map(r => r.type));
        return planDeployment(res, args);
      },
    },
    {
      name: 'iac_apply_deployment',
      description: 'Apply a deployment plan',
      inputSchema: {
        type: 'object',
        properties: {
          planId: { 
            type: 'string',
            description: 'Plan ID from plan_deployment'
          },
          autoApprove: { 
            type: 'boolean',
            default: false,
            description: 'Skip confirmation'
          }
        },
        required: ['planId']
      },
      writes: 'firewall',
      handler: async ({ res, args, ctx }) => applyDeployment(res, ctx, args),
    },
    {
      name: 'iac_destroy_deployment',
      description: 'Destroy deployed resources',
      inputSchema: {
        type: 'object',
        properties: {
          deploymentId: { 
            type: 'string',
            description: 'Deployment to destroy'
          },
          force: { 
            type: 'boolean',
            default: false,
            description: 'Force destruction'
          }
        },
        required: ['deploymentId']
      },
      writes: 'firewall',
      handler: async ({ res, args, ctx }) => {
        requireDeploymentName(args.deploymentId);
        return destroyDeployment(res, ctx, args);
      },
    },
    {
      name: 'iac_list_resource_types',
      description: 'List available resource types',
      inputSchema: {
        type: 'object',
        properties: {
          category: {
            type: 'string',
            description: 'Filter by category (network, firewall, services)'
          }
        }
      },
      writes: 'none',
      connect: false,
      handler: async ({ args }) => listResourceTypes(args),
    },
  ],
  mcpResources: [
    {
      uri: 'opnsense://iac/resources',
      name: 'IaC Resource Types',
      description: 'Available infrastructure resource types',
      read: async () => ({
        types: resourceRegistry.listResourceTypes(),
        definitions: resourceRegistry.exportDefinitions(),
      }),
    },
    {
      uri: 'opnsense://iac/deployments',
      name: 'Deployments',
      description: 'Current infrastructure deployments',
      read: ({ res }) => res.stateStore.listDeployments(),
    },
    {
      uri: 'opnsense://iac/state',
      name: 'Resource State',
      description: 'Current state of managed resources',
      read: ({ res }) => res.stateStore.getCurrentState(),
    },
  ],
});

/** Deployment names become state file names: refuse anything but a plain name. */
function requireDeploymentName(deployment: unknown): void {
  if (!isValidDeploymentName(deployment)) {
    throw new McpError(ErrorCode.InvalidParams, `Invalid deployment name ${JSON.stringify(deployment)}. ${DEPLOYMENT_NAME_RULE}`);
  }
}

/** The feature whose tools do the same by hand. */
const TYPE_FEATURES: Readonly<Record<string, string>> = {
  'opnsense:network:vlan': 'vlans',
  'opnsense:firewall:rule': 'firewall-rules',
};

/** A deployment needs, besides the permission on iac, the one on each kind of resource in it. */
function requireResourceTypes(ctx: ToolContext, level: ToolLevel, types: string[]): void {
  for (const type of new Set(types)) {
    const refused = ctx.access?.refusal(`Deploying ${type}`, TYPE_FEATURES[type] ?? '*', TYPE_FEATURES[type] ? level : 'admin');
    if (refused) throw new McpError(ErrorCode.InvalidRequest, refused);
  }
}

async function planDeployment(iac: IaCResources, args: any): Promise<CallToolResult> {
  // Create resource instances
  const resources = args.resources.map((r: any) => 
    resourceRegistry.createResource(r.type, r.id, r.name, r.properties)
  );

  // Get current state
  const currentState = await iac.stateStore.getDeploymentState(args.name);
  const currentResourcesArray = currentState?.resources 
    ? Object.values(currentState.resources)
    : [];

  // Create plan
  const plan = await iac.planner.planDeployment(
    args.name,
    resources,
    currentResourcesArray
  );

  // Store plan for later execution
  await iac.stateStore.storePlan(plan);

  return {
    content: [{
      type: 'text',
      text: formatPlan(plan)
    }]
  };
}

async function applyDeployment(iac: IaCResources, ctx: ToolContext, args: any): Promise<CallToolResult> {
  // Retrieve plan
  const plan = await iac.stateStore.getPlan(args.planId);
  if (!plan) {
    throw new McpError(
      ErrorCode.InvalidRequest,
      `Plan not found: ${args.planId}`
    );
  }

  requireResourceTypes(ctx, 'change', plan.executionWaves.flatMap((w: any) => w.changes.map((c: any) => c.resource.type)));

  // A plan was computed against the state before it ran: apply it once.
  // Planning again diffs against the state this run records.
  await iac.stateStore.deletePlan(args.planId);

  // Execute plan
  const result = await iac.engine.execute(plan, {
    dryRun: false,
    parallel: true,
    maxConcurrency: 5
  });

  // Record what was changed, also after a partial failure: resources
  // created before the failure exist on the firewall and must be in state.
  // Not in dry-run mode: nothing was created, and a placeholder uuid in
  // state would break a later real destroy.
  if (result.executedChanges.length > 0 && !ctx.client?.isDryRun()) {
    await iac.stateStore.updateDeploymentState(plan.name, result, plan);
  }

  return {
    content: [{
      type: 'text',
      text: formatExecutionResult(result)
    }]
  };
}

async function destroyDeployment(iac: IaCResources, ctx: ToolContext, args: any): Promise<CallToolResult> {
  const deployment = await iac.stateStore.getDeploymentState(args.deploymentId);
  if (!deployment) {
    throw new McpError(
      ErrorCode.InvalidRequest,
      `Deployment not found: ${args.deploymentId}`
    );
  }

  // Create destruction plan
  const resourcesArray = Object.values(deployment.resources);
  requireResourceTypes(ctx, 'change', resourcesArray.map((r: any) => r.type));
  const plan = await iac.planner.planDestruction(
    args.deploymentId,
    resourcesArray
  );

  // Execute destruction. Keep going past a failed delete, so one stuck
  // resource does not leave the others in place.
  const result = await iac.engine.execute(plan, {
    dryRun: false,
    force: args.force,
    continueOnError: true
  });

  // Dry run: nothing was deleted, so the state stays as it is.
  if (!ctx.client?.isDryRun()) {
    if (result.success) {
      await iac.stateStore.deleteDeployment(args.deploymentId);
    } else if (result.executedChanges.length > 0) {
      // Drop what was deleted and keep the rest, so destroy can be retried.
      await iac.stateStore.updateDeploymentState(args.deploymentId, result, plan);
    }
  }

  return {
    content: [{
      type: 'text',
      text: result.success
        ? `Deployment ${args.deploymentId} destroyed.\n\n${formatExecutionResult(result)}`
        : `Deployment ${args.deploymentId} was NOT fully destroyed; its state is kept.\n\n${formatExecutionResult(result)}`
    }]
  };
}

async function listResourceTypes(args: any): Promise<CallToolResult> {
  const types = resourceRegistry.listResourceTypes();
  const filtered = args.category 
    ? types.filter(t => t.startsWith(args.category))
    : types;
  
  return {
    content: [{
      type: 'text',
      text: filtered.join('\n')
    }]
  };
}

function formatPlan(plan: any): string {
  let output = `Deployment Plan: ${plan.name}\n`;
  output += `Plan ID: ${plan.id}\n\n`;
  
  output += `Summary:\n`;
  output += `  + Create: ${plan.summary.create}\n`;
  output += `  ~ Update: ${plan.summary.update}\n`;
  output += `  - Delete: ${plan.summary.delete}\n`;
  output += `  [REPLACE] Replace: ${plan.summary.replace}\n\n`;
  
  output += `Execution Waves:\n`;
  plan.executionWaves.forEach((wave: any) => {
    output += `\nWave ${wave.wave} (${wave.estimatedTime}s):\n`;
    wave.changes.forEach((change: any) => {
      const symbolMap: Record<string, string> = {
        create: '+',
        update: '~',
        delete: '-',
        replace: '[R]'
      };
      const symbol = symbolMap[change.type as keyof typeof symbolMap] || '?';
      output += `  ${symbol} ${change.resource.type} "${change.resource.name}"\n`;
    });
  });
  
  if (plan.risks && plan.risks.length > 0) {
    output += `\nRisks:\n`;
    plan.risks.forEach((risk: any) => {
      output += `  [${risk.severity.toUpperCase()}] ${risk.description}\n`;
    });
  }
  
  return output;
}

function formatExecutionResult(result: any): string {
  let output = `Execution ${result.success ? 'Successful' : 'Failed'}\n`;
  output += `Duration: ${(result.duration / 1000).toFixed(2)}s\n\n`;
  
  output += `Changes Applied:\n`;
  result.executedChanges.forEach((change: any) => {
    const status = change.status === 'success' ? '[OK]' : '[FAIL]';
    output += `  ${status} ${change.type} ${change.resourceId}\n`;
  });
  
  if (result.failedChanges?.length > 0) {
    output += `\nFailed Changes:\n`;
    result.failedChanges.forEach((failure: any) => {
      output += `  [FAIL] ${failure.resourceId}: ${failure.error}\n`;
    });
  }
  
  if (result.leftInPlace?.length > 0) {
    output += `\n[WARNING] Not rolled back. These changes were made before the failure and stay on the firewall:\n`;
    result.leftInPlace.forEach((change: any) => {
      output += `  ${change.type} ${change.resourceId}\n`;
    });
  }
  
  return output;
}
