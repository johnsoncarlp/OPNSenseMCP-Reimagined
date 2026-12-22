// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

/**
 * Deployment Execution Engine
 * Executes deployment plans. There is no rollback: a failure stops the run
 * and the result lists the changes already made.
 */

import { DeploymentPlan, ExecutionWave, ResourceChange } from '../deployment/planner';
import { IaCResource } from '../resources/base';
import { OPNSenseAPIClient, isDryRunResponse, DRY_RUN_UUID } from '../api/client.js';

/** OPNsense API of a resource type: paths are relative to the client's /api base. */
interface TypeApi {
  base: string;
  add: string;
  set: string;
  del: string;
  apply: { path: string; body?: unknown };
}

const TYPE_APIS: Record<string, TypeApi> = {
  'opnsense:network:vlan': {
    base: '/interfaces/vlan_settings', add: 'addItem', set: 'setItem', del: 'delItem',
    apply: { path: '/interfaces/vlan_settings/reconfigure' },
  },
  'opnsense:firewall:rule': {
    base: '/firewall/filter', add: 'addRule', set: 'setRule', del: 'delRule',
    // filter/apply rejects an empty POST body as invalid JSON.
    apply: { path: '/firewall/filter/apply', body: {} },
  },
};

export interface ExecutionResult {
  success: boolean;
  planId: string;
  executedChanges: ExecutedChange[];
  failedChanges?: FailedChange[];
  /**
   * Always false: the engine has no rollback. Changes made before a failure
   * stay on the firewall and are listed in `leftInPlace`.
   */
  rollbackPerformed: boolean;
  /** Changes that succeeded before a failure stopped the run; not undone. */
  leftInPlace?: ExecutedChange[];
  duration: number;
  logs: ExecutionLog[];
}

export interface ExecutedChange {
  changeId: string;
  resourceId: string;
  type: string;
  status: 'success' | 'failed' | 'skipped';
  outputs?: Record<string, any>;
  duration: number;
}

export interface FailedChange {
  changeId: string;
  resourceId: string;
  error: string;
  canRetry: boolean;
}

export interface ExecutionLog {
  timestamp: string;
  level: 'info' | 'warn' | 'error' | 'debug';
  message: string;
  resourceId?: string;
  metadata?: Record<string, any>;
}

export interface ExecutionOptions {
  dryRun?: boolean;
  parallel?: boolean;
  maxConcurrency?: number;
  continueOnError?: boolean;
  force?: boolean;
  progressCallback?: (progress: ExecutionProgress) => void;
}

export interface ExecutionProgress {
  totalChanges: number;
  completedChanges: number;
  currentWave: number;
  totalWaves: number;
  currentResource?: string;
  estimatedTimeRemaining: number;
}

export class ExecutionEngine {
  private client: OPNSenseAPIClient;
  private logs: ExecutionLog[] = [];
  private checkpoints: Map<string, any> = new Map();

  constructor(client: OPNSenseAPIClient) {
    this.client = client;
  }

  /**
   * Execute a deployment plan
   */
  async execute(
    plan: DeploymentPlan,
    options: ExecutionOptions = {}
  ): Promise<ExecutionResult> {
    const startTime = Date.now();
    const executedChanges: ExecutedChange[] = [];
    const failedChanges: FailedChange[] = [];
    // Each result carries the logs of its own run only.
    this.logs = [];
    let aborted = false;

    this.log('info', `Starting execution of plan: ${plan.id}`);

    try {
      // Execute each wave
      for (let i = 0; i < plan.executionWaves.length; i++) {
        const wave = plan.executionWaves[i];
        
        this.log('info', `Executing wave ${wave.wave} with ${wave.changes.length} changes`);
        
        if (options.progressCallback) {
          options.progressCallback({
            totalChanges: this.getTotalChanges(plan),
            completedChanges: executedChanges.length,
            currentWave: wave.wave,
            totalWaves: plan.executionWaves.length,
            estimatedTimeRemaining: this.calculateRemainingTime(plan, i)
          });
        }

        const waveResults = await this.executeWave(wave, options);
        executedChanges.push(...waveResults.executed);
        
        if (waveResults.failed.length > 0) {
          failedChanges.push(...waveResults.failed);
          
          if (!options.continueOnError) {
            this.log('error', 'Wave execution failed; stopping. Changes already made are not rolled back.');
            aborted = true;
            break;
          }
        }
        
        // Create checkpoint after successful wave
        this.createCheckpoint(wave.wave, executedChanges);
      }
    } catch (error: any) {
      this.log('error', `Execution failed: ${error.message}. Changes already made are not rolled back.`);
      failedChanges.push({ changeId: 'execution', resourceId: '(execution)', error: error.message, canRetry: true });
      aborted = true;
    }

    const duration = Date.now() - startTime;
    
    return {
      success: failedChanges.length === 0 && !aborted,
      planId: plan.id,
      executedChanges,
      failedChanges: failedChanges.length > 0 ? failedChanges : undefined,
      rollbackPerformed: false,
      leftInPlace: failedChanges.length > 0 ? executedChanges.filter(c => c.status === 'success') : undefined,
      duration,
      logs: this.logs
    };
  }

  /**
   * Execute a single wave of changes
   */
  private async executeWave(
    wave: ExecutionWave,
    options: ExecutionOptions
  ): Promise<{ executed: ExecutedChange[]; failed: FailedChange[] }> {
    const executed: ExecutedChange[] = [];
    const failed: FailedChange[] = [];

    if (options.parallel && options.maxConcurrency && options.maxConcurrency > 1) {
      // Parallel execution
      const chunks = this.chunkArray(wave.changes, options.maxConcurrency);
      
      for (const chunk of chunks) {
        const promises = chunk.map(change => 
          this.executeChange(change, options.dryRun || false)
        );
        
        const results = await Promise.allSettled(promises);
        
        results.forEach((result, index) => {
          if (result.status === 'fulfilled') {
            executed.push(result.value);
          } else {
            failed.push({
              changeId: this.getChangeId(chunk[index]),
              resourceId: chunk[index].resource.id,
              error: result.reason.message,
              canRetry: true
            });
          }
        });
      }
    } else {
      // Sequential execution
      for (const change of wave.changes) {
        try {
          const result = await this.executeChange(change, options.dryRun || false);
          executed.push(result);
        } catch (error: any) {
          failed.push({
            changeId: this.getChangeId(change),
            resourceId: change.resource.id,
            error: error.message,
            canRetry: true
          });
          
          if (!options.continueOnError) {
            break;
          }
        }
      }
    }

    return { executed, failed };
  }

  /**
   * Execute a single resource change
   */
  private async executeChange(
    change: ResourceChange,
    dryRun: boolean
  ): Promise<ExecutedChange> {
    const startTime = Date.now();
    const changeId = this.getChangeId(change);
    
    this.log('info', `Executing ${change.type} for ${change.resource.id}`, {
      resourceId: change.resource.id,
      changeType: change.type
    });

    try {
      if (dryRun) {
        // Simulate execution
        await this.simulateDelay(1000);
        return {
          changeId,
          resourceId: change.resource.id,
          type: change.type,
          status: 'success',
          duration: Date.now() - startTime
        };
      }

      let outputs: Record<string, any> | undefined;

      switch (change.type) {
        case 'create':
          outputs = await this.createResource(change.resource);
          break;
        case 'update':
          outputs = await this.updateResource(change.resource, change.diff || [], change.before);
          break;
        case 'delete':
          await this.deleteResource(change.resource);
          break;
        case 'replace':
          await this.deleteResource(change.before!);
          outputs = await this.createResource(change.resource);
          break;
      }

      return {
        changeId,
        resourceId: change.resource.id,
        type: change.type,
        status: 'success',
        outputs,
        duration: Date.now() - startTime
      };
    } catch (error: any) {
      this.log('error', `Failed to execute ${change.type} for ${change.resource.id}: ${error.message}`, {
        resourceId: change.resource.id,
        error: error.message
      });
      throw error;
    }
  }

  /**
   * Create a resource and apply it. Returns its outputs, including the
   * OPNsense `uuid` that later updates and deletes need.
   */
  private async createResource(resource: IaCResource): Promise<Record<string, any>> {
    const api = this.apiFor(resource);
    const response = await this.client.post(`${api.base}/${api.add}`, await this.payloadOf(resource));
    const dryRun = isDryRunResponse(response);
    if (!dryRun && (response?.result !== 'saved' || !response?.uuid)) {
      throw new Error(`OPNsense refused to create ${resource.type} "${resource.id}": ${JSON.stringify(response?.validations ?? response)}`);
    }
    await this.applyType(api);
    return { ...resource.getOutputs(), uuid: dryRun ? DRY_RUN_UUID : response.uuid };
  }

  /**
   * Update a resource, addressed by the OPNsense uuid recorded when it was
   * created (not the IaC logical id), and apply it.
   */
  private async updateResource(
    resource: IaCResource,
    _diff: any[],
    before?: any
  ): Promise<Record<string, any>> {
    const api = this.apiFor(resource);
    const uuid = ExecutionEngine.opnsenseUuid(resource) ?? ExecutionEngine.opnsenseUuid(before);
    if (!uuid) throw new Error(`No OPNsense uuid recorded for ${resource.type} "${resource.id}"; cannot update it`);
    const response = await this.client.post(`${api.base}/${api.set}/${uuid}`, await this.payloadOf(resource));
    if (!isDryRunResponse(response) && response?.result !== 'saved') {
      throw new Error(`OPNsense refused to update ${resource.type} "${resource.id}": ${JSON.stringify(response?.validations ?? response)}`);
    }
    await this.applyType(api);
    return { ...ExecutionEngine.outputsOf(before), ...ExecutionEngine.outputsOf(resource), uuid };
  }

  /**
   * Delete a resource, addressed by its recorded OPNsense uuid, and apply.
   * `resource` is an IaCResource or a state entry (plain object with
   * `type`, `id` and `outputs`).
   */
  private async deleteResource(resource: any): Promise<void> {
    const api = this.apiFor(resource);
    const uuid = ExecutionEngine.opnsenseUuid(resource);
    if (!uuid) throw new Error(`No OPNsense uuid recorded for ${resource.type} "${resource.id}"; cannot delete it`);
    const response = await this.client.post(`${api.base}/${api.del}/${uuid}`, {});
    // "not found": already gone (deleted by hand, or by an earlier destroy
    // that failed later), which is what a delete wants.
    if (response?.result === 'not found') {
      this.log('warn', `${resource.type} "${resource.id}" (${uuid}) was already gone from OPNsense`);
      return;
    }
    if (!isDryRunResponse(response) && response?.result !== 'deleted') {
      throw new Error(`OPNsense did not delete ${resource.type} "${resource.id}" (${uuid}): ${JSON.stringify(response)}`);
    }
    await this.applyType(api);
  }

  /** What to send for a resource; plain objects (tests, old states) have only toAPIPayload. */
  private async payloadOf(resource: IaCResource): Promise<any> {
    return typeof (resource as any).resolvedPayload === 'function' ? resource.resolvedPayload(this.client) : resource.toAPIPayload();
  }

  private apiFor(resource: { type: string }): TypeApi {
    const api = TYPE_APIS[resource.type];
    if (!api) throw new Error(`Resource type not supported by the execution engine: ${resource.type}`);
    return api;
  }

  private async applyType(api: TypeApi): Promise<void> {
    const response = await this.client.post(api.apply.path, api.apply.body);
    const status = typeof response?.status === 'string' ? response.status.trim().toLowerCase() : '';
    if (!isDryRunResponse(response) && status && status !== 'ok') {
      throw new Error(`Applying ${api.apply.path} failed: ${JSON.stringify(response)}`);
    }
  }

  private static outputsOf(resource: any): Record<string, any> {
    if (!resource) return {};
    if (typeof resource.getOutputs === 'function') return resource.getOutputs() ?? {};
    return resource.outputs ?? {};
  }

  /** The OPNsense uuid recorded in a resource's (or state entry's) outputs. */
  private static opnsenseUuid(resource: any): string | undefined {
    const uuid = ExecutionEngine.outputsOf(resource).uuid;
    return typeof uuid === 'string' && uuid && uuid !== DRY_RUN_UUID ? uuid : undefined;
  }

  /**
   * Create execution checkpoint
   */
  private createCheckpoint(waveNumber: number, executedChanges: ExecutedChange[]): void {
    const checkpointId = `wave-${waveNumber}`;
    this.checkpoints.set(checkpointId, {
      timestamp: new Date().toISOString(),
      executedChanges: [...executedChanges]
    });
  }

  /**
   * Utility functions
   */
  private getTotalChanges(plan: DeploymentPlan): number {
    return plan.executionWaves.reduce((total, wave) => total + wave.changes.length, 0);
  }

  private calculateRemainingTime(plan: DeploymentPlan, currentWaveIndex: number): number {
    return plan.executionWaves
      .slice(currentWaveIndex + 1)
      .reduce((total, wave) => total + wave.estimatedTime, 0);
  }

  private getChangeId(change: ResourceChange): string {
    return `${change.type}-${change.resource.id}-${Date.now()}`;
  }

  private chunkArray<T>(array: T[], size: number): T[][] {
    const chunks: T[][] = [];
    for (let i = 0; i < array.length; i += size) {
      chunks.push(array.slice(i, i + size));
    }
    return chunks;
  }

  private async simulateDelay(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  private log(level: ExecutionLog['level'], message: string, metadata?: Record<string, any>): void {
    this.logs.push({
      timestamp: new Date().toISOString(),
      level,
      message,
      ...metadata
    });
  }
}
