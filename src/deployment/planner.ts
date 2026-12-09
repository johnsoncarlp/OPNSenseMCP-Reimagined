// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

/**
 * Deployment Planner with Type Exports
 */

export interface DeploymentPlan {
  id: string;
  name: string;
  summary: {
    create: number;
    update: number;
    delete: number;
    replace: number;
  };
  executionWaves: ExecutionWave[];
  risks?: any[];
}

export interface ExecutionWave {
  wave: number;
  estimatedTime: number;
  changes: ResourceChange[];
}

export interface ResourceChange {
  type: 'create' | 'update' | 'delete' | 'replace';
  resource: any;
  before?: any;
  diff?: any[];
}

/** Properties of a desired resource (IaCResource) or a state entry. */
function propertiesOf(r: any): Record<string, any> {
  if (typeof r?.getProperties === 'function') return r.getProperties() ?? {};
  return r?.properties ?? {};
}

/** JSON with sorted keys, so property order does not count as a change. */
function canonical(value: unknown): string {
  return JSON.stringify(value, (_k, v) =>
    v && typeof v === 'object' && !Array.isArray(v)
      ? Object.fromEntries(Object.keys(v).sort().map(k => [k, v[k]]))
      : v);
}

export class DeploymentPlanner {
  /**
   * Plan the changes that take the recorded state (`currentResources`, the
   * deployment's state entries) to the requested `resources`, matched by id:
   * - not recorded: create
   * - recorded with the same type and properties: nothing
   * - recorded with other properties: update (in place, by recorded uuid)
   * - recorded with another type: replace (delete, then create)
   * - recorded but no longer requested: delete
   */
  async planDeployment(name: string, resources: any[], currentResources: any[]): Promise<DeploymentPlan> {
    const current = new Map<string, any>(currentResources.map(r => [r.id, r]));
    const wanted = new Set(resources.map(r => r.id));
    const changes: ResourceChange[] = [];

    for (const r of resources) {
      const before = current.get(r.id);
      if (!before) {
        changes.push({ type: 'create', resource: r });
      } else if (before.type !== r.type) {
        changes.push({ type: 'replace', resource: r, before });
      } else if (canonical(propertiesOf(before)) !== canonical(propertiesOf(r))) {
        changes.push({ type: 'update', resource: r, before });
      }
    }
    for (const before of currentResources) {
      if (!wanted.has(before.id)) changes.push({ type: 'delete', resource: before });
    }

    const count = (t: ResourceChange['type']) => changes.filter(c => c.type === t).length;
    return {
      id: `plan-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      name,
      summary: { create: count('create'), update: count('update'), delete: count('delete'), replace: count('replace') },
      executionWaves: changes.length ? [{ wave: 1, estimatedTime: 10, changes }] : [],
      risks: []
    };
  }

  async planDestruction(name: string, resources: any[]): Promise<DeploymentPlan> {
    return {
      id: `destroy-${Date.now()}`,
      name,
      summary: {
        create: 0,
        update: 0,
        delete: resources.length,
        replace: 0
      },
      executionWaves: [{
        wave: 1,
        estimatedTime: 5,
        changes: resources.map(r => ({
          type: 'delete' as const,
          resource: r
        }))
      }]
    };
  }
}
