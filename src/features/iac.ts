// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Infrastructure as code: plan, apply and destroy deployments.
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { resourceRegistry } from '../resources/registry.js';
import { isValidDeploymentName, DEPLOYMENT_NAME_RULE } from '../state/store.js';
import type { ToolContext } from './context.js';
import { defineFeature } from './define.js';

export default defineFeature({
  name: 'iac',
  title: 'Infrastructure as code',
  disabled: () => process.env.IAC_ENABLED === 'false'
    ? 'IaC features are disabled. Set IAC_ENABLED=true to enable.'
    : null,
  resources: () => ({}),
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
      connect: false,
      handler: ({ ctx, args, name }) => handleIaCTool(ctx, name, args),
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
      connect: false,
      handler: ({ ctx, args, name }) => handleIaCTool(ctx, name, args),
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
      connect: false,
      handler: ({ ctx, args, name }) => handleIaCTool(ctx, name, args),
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
      handler: ({ ctx, args, name }) => handleIaCTool(ctx, name, args),
    },
  ],
});

// Moved from the server class: handleIaCTool and the methods it calls.
export async function handleIaCTool(ctx: ToolContext, name: string, args: any): Promise<CallToolResult> {
  if (!ctx.planner || !ctx.engine || !ctx.stateStore) {
    throw new McpError(
      ErrorCode.InternalError,
      'IaC components not initialized'
    );
  }

  // Deployment names become state file names: refuse anything but a plain name.
  // (iac_apply_deployment uses the name of a plan, checked when it was planned.)
  const deployment = name === 'iac_destroy_deployment' ? args?.deploymentId : args?.name;
  if ((name === 'iac_plan_deployment' || name === 'iac_destroy_deployment') && !isValidDeploymentName(deployment)) {
    throw new McpError(ErrorCode.InvalidParams, `Invalid deployment name ${JSON.stringify(deployment)}. ${DEPLOYMENT_NAME_RULE}`);
  }

  switch (name) {
    case 'iac_plan_deployment':
      return planDeployment(ctx, args);
    
    case 'iac_apply_deployment':
      return applyDeployment(ctx, args);
    
    case 'iac_destroy_deployment':
      return destroyDeployment(ctx, args);
    
    case 'iac_list_resource_types':
      return listResourceTypes(args);
    
    default:
      throw new McpError(
        ErrorCode.InvalidRequest,
        `Unknown IaC tool: ${name}`
      );
  }
}

async function planDeployment(ctx: ToolContext, args: any): Promise<CallToolResult> {
  // Create resource instances
  const resources = args.resources.map((r: any) => 
    resourceRegistry.createResource(r.type, r.id, r.name, r.properties)
  );

  // Get current state
  const currentState = await ctx.stateStore!.getDeploymentState(args.name);
  const currentResourcesArray = currentState?.resources 
    ? Object.values(currentState.resources)
    : [];

  // Create plan
  const plan = await ctx.planner!.planDeployment(
    args.name,
    resources,
    currentResourcesArray
  );

  // Store plan for later execution
  await ctx.stateStore!.storePlan(plan);

  return {
    content: [{
      type: 'text',
      text: formatPlan(plan)
    }]
  };
}

async function applyDeployment(ctx: ToolContext, args: any): Promise<CallToolResult> {
  // Retrieve plan
  const plan = await ctx.stateStore!.getPlan(args.planId);
  if (!plan) {
    throw new McpError(
      ErrorCode.InvalidRequest,
      `Plan not found: ${args.planId}`
    );
  }

  // A plan was computed against the state before it ran: apply it once.
  // Planning again diffs against the state this run records.
  await ctx.stateStore!.deletePlan(args.planId);

  // Execute plan
  const result = await ctx.engine!.execute(plan, {
    dryRun: false,
    parallel: true,
    maxConcurrency: 5
  });

  // Record what was changed, also after a partial failure: resources
  // created before the failure exist on the firewall and must be in state.
  // Not in dry-run mode: nothing was created, and a placeholder uuid in
  // state would break a later real destroy.
  if (result.executedChanges.length > 0 && !ctx.client?.isDryRun()) {
    await ctx.stateStore!.updateDeploymentState(plan.name, result, plan);
  }

  return {
    content: [{
      type: 'text',
      text: formatExecutionResult(result)
    }]
  };
}

async function destroyDeployment(ctx: ToolContext, args: any): Promise<CallToolResult> {
  const deployment = await ctx.stateStore!.getDeploymentState(args.deploymentId);
  if (!deployment) {
    throw new McpError(
      ErrorCode.InvalidRequest,
      `Deployment not found: ${args.deploymentId}`
    );
  }

  // Create destruction plan
  const resourcesArray = Object.values(deployment.resources);
  const plan = await ctx.planner!.planDestruction(
    args.deploymentId,
    resourcesArray
  );

  // Execute destruction. Keep going past a failed delete, so one stuck
  // resource does not leave the others in place.
  const result = await ctx.engine!.execute(plan, {
    dryRun: false,
    force: args.force,
    continueOnError: true
  });

  // Dry run: nothing was deleted, so the state stays as it is.
  if (!ctx.client?.isDryRun()) {
    if (result.success) {
      await ctx.stateStore!.deleteDeployment(args.deploymentId);
    } else if (result.executedChanges.length > 0) {
      // Drop what was deleted and keep the rest, so destroy can be retried.
      await ctx.stateStore!.updateDeploymentState(args.deploymentId, result, plan);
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
