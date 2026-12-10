// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

import { promises as fs } from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ResourceState, ResourceStatus } from '../resources/base.js';

/**
 * State entry for a resource
 */
export interface StateEntry {
  id: string;
  type: string;
  name: string;
  state: ResourceState;
  properties: Record<string, any>;
  outputs: Record<string, any>;
  metadata: {
    createdAt: string;
    updatedAt: string;
    version: number;
  };
  dependencies: string[];
}

/**
 * Deployment state
 */
export interface DeploymentState {
  id: string;
  name: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  resources: Record<string, StateEntry>;
  checkpoints: Checkpoint[];
}

/**
 * Checkpoint for rollback
 */
export interface Checkpoint {
  id: string;
  timestamp: string;
  description: string;
  state: Record<string, StateEntry>;
}

/**
 * State store options
 */
export interface StateStoreOptions {
  /** Where deployment state is kept. Default: ~/.opnsense-mcp/state */
  directory?: string;
}

/** Deployment names: letters, digits, ".", "_", "-"; no leading dot; at most 64. */
const DEPLOYMENT_NAME = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$/;

/** True if `name` can be used as a deployment name (and state file name). */
export function isValidDeploymentName(name: unknown): name is string {
  return typeof name === 'string' && DEPLOYMENT_NAME.test(name);
}

export const DEPLOYMENT_NAME_RULE =
  'Deployment names are 1-64 letters, digits, ".", "_" or "-", and do not start with a dot.';

/**
 * Resource State Store - Manages persistent state for deployments
 */
export class ResourceStateStore {
  private state: Map<string, DeploymentState> = new Map();
  private options: Required<StateStoreOptions>;
  private plans: Map<string, any> = new Map();
  
  constructor(options: StateStoreOptions = {}) {
    this.options = {
      directory: options.directory || path.join(os.homedir(), '.opnsense-mcp', 'state')
    };
  }

  /**
   * Load deployment state from disk
   */
  async loadDeployment(deploymentId: string): Promise<DeploymentState | null> {
    if (!isValidDeploymentName(deploymentId)) return null; // no such file can exist
    try {
      const filePath = this.getStateFilePath(deploymentId);
      const state = JSON.parse(await fs.readFile(filePath, 'utf-8')) as DeploymentState;
      this.state.set(deploymentId, state);
      return state;
    } catch (error) {
      if ((error as any).code === 'ENOENT') {
        return null; // File doesn't exist
      }
      throw error;
    }
  }

  /**
   * Save deployment state to disk
   */
  async saveDeployment(deployment: DeploymentState): Promise<void> {
    const filePath = this.getStateFilePath(deployment.id);
    
    // Update timestamp
    deployment.updatedAt = new Date().toISOString();
    deployment.version++;
    
    await fs.mkdir(this.options.directory, { recursive: true });
    await fs.writeFile(filePath, JSON.stringify(deployment, null, 2), 'utf-8');
    
    // Update in-memory cache
    this.state.set(deployment.id, deployment);
  }

  /**
   * Create a new deployment
   */
  async createDeployment(id: string, name: string): Promise<DeploymentState> {
    const deployment: DeploymentState = {
      id,
      name,
      version: 1,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      resources: {},
      checkpoints: []
    };
    
    await this.saveDeployment(deployment);
    return deployment;
  }

  /**
   * List all deployments
   */
  async listDeployments(): Promise<string[]> {
    // Nothing saved yet: the directory is created on the first save.
    const files = await fs.readdir(this.options.directory).catch(() => [] as string[]);
    return files
      .filter(f => f.endsWith('.json'))
      .map(f => f.replace('.json', ''));
  }

  /**
   * Delete deployment
   */
  async deleteDeployment(deploymentId: string): Promise<void> {
    const filePath = this.getStateFilePath(deploymentId);
    
    try {
      await fs.unlink(filePath);
      this.state.delete(deploymentId);
    } catch (error) {
      if ((error as any).code !== 'ENOENT') {
        throw error;
      }
    }
  }

  /**
   * Get state file path
   */
  private getStateFilePath(deploymentId: string): string {
    if (!isValidDeploymentName(deploymentId)) {
      throw new Error(`Invalid deployment name ${JSON.stringify(deploymentId)}. ${DEPLOYMENT_NAME_RULE}`);
    }
    const root = path.resolve(this.options.directory);
    const file = path.resolve(root, `${deploymentId}.json`);
    if (path.dirname(file) !== root) {
      throw new Error(`Invalid deployment name ${JSON.stringify(deploymentId)}. ${DEPLOYMENT_NAME_RULE}`);
    }
    return file;
  }

  /**
   * Get current state of all deployments
   */
  async getCurrentState(): Promise<Record<string, DeploymentState>> {
    const result: Record<string, DeploymentState> = {};
    for (const [id, deployment] of this.state) {
      result[id] = deployment;
    }
    return result;
  }

  /**
   * Get deployment by name
   */
  async getDeployment(name: string): Promise<DeploymentState | null> {
    for (const deployment of this.state.values()) {
      if (deployment.name === name) {
        return deployment;
      }
    }
    
    try {
      const files = await fs.readdir(this.options.directory);
      for (const file of files) {
        if (file.endsWith('.json')) {
          const deployment = await this.loadDeployment(file.replace('.json', ''));
          if (deployment && deployment.name === name) {
            return deployment;
          }
        }
      }
    } catch (error) {
      // Directory might not exist yet
    }
    
    return null;
  }

  /**
   * Get deployment state (alias for getDeployment)
   */
  async getDeploymentState(name: string): Promise<DeploymentState | null> {
    return await this.getDeployment(name);
  }

  /**
   * Store a deployment plan
   */
  async storePlan(plan: any): Promise<void> {
    if (!this.plans) {
      this.plans = new Map();
    }
    this.plans.set(plan.id, plan);
  }

  /**
   * Forget a plan: a plan is applied at most once, because it was computed
   * against the state before it ran.
   */
  async deletePlan(planId: string): Promise<void> {
    this.plans?.delete(planId);
  }

  /**
   * Get a stored plan
   */
  async getPlan(planId: string): Promise<any | null> {
    if (!this.plans) {
      return null;
    }
    return this.plans.get(planId) || null;
  }

  /**
   * Update deployment state with an execution result.
   *
   * With `plan`, the resources come from the plan's changes that succeeded
   * (`result.executedChanges`): creates, updates and replaces are recorded
   * with their properties and outputs (including the OPNsense uuid that a
   * later update or destroy needs), and deletes are removed. Without it, a
   * `result.resources` list or map replaces the recorded resources.
   */
  async updateDeploymentState(name: string, result: any, plan?: any): Promise<void> {
    let deployment = await this.getDeployment(name);
    
    if (!deployment) {
      deployment = await this.createDeployment(name, name);
    }
    
    deployment.updatedAt = new Date().toISOString();
    deployment.version++;
    
    if (plan) {
      applyExecutedChanges(deployment.resources, plan, result);
    } else if (result.resources) {
      if (Array.isArray(result.resources)) {
        const resourceMap: Record<string, StateEntry> = {};
        result.resources.forEach((res: any) => {
          resourceMap[res.id || res.name] = res;
        });
        deployment.resources = resourceMap;
      } else {
        deployment.resources = result.resources;
      }
    }
    
    await this.saveDeployment(deployment);
  }
}

/**
 * Record the successful changes of an execution in `resources` (keyed by
 * resource id): upsert what was created, updated or replaced, drop what was
 * deleted.
 */
export function applyExecutedChanges(resources: Record<string, StateEntry>, plan: any, result: any): void {
  const changes: any[] = (plan?.executionWaves ?? []).flatMap((w: any) => w.changes ?? []);
  for (const done of result?.executedChanges ?? []) {
    if (done.status !== 'success') continue;
    const change = changes.find(c => c.type === done.type && (c.resource?.id ?? c.before?.id) === done.resourceId);
    if (!change) continue;
    if (done.type === 'delete') {
      delete resources[done.resourceId];
      continue;
    }
    const r = change.resource;
    const now = new Date().toISOString();
    const previous = resources[r.id];
    const properties = typeof r.getProperties === 'function' ? r.getProperties() : (r.properties ?? {});
    const outputs = { ...(previous?.outputs ?? {}), ...(done.outputs ?? {}) };
    resources[r.id] = {
      id: r.id,
      type: r.type,
      name: r.name,
      state: {
        id: r.id, type: r.type, name: r.name, properties, outputs,
        metadata: { createdAt: previous?.metadata.createdAt ?? now, updatedAt: now, createdBy: 'iac', version: (previous?.metadata.version ?? 0) + 1, tags: {}, annotations: {} },
        status: ResourceStatus.CREATED,
      },
      properties,
      outputs,
      metadata: { createdAt: previous?.metadata.createdAt ?? now, updatedAt: now, version: (previous?.metadata.version ?? 0) + 1 },
      dependencies: previous?.dependencies ?? [],
    };
  }
}
