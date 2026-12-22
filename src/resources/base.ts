// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

/**
 * Base Resource Class for IaC Implementation
 * This is the foundation for all OPNSense resources
 */

import { z } from 'zod';

export interface ResourceState {
  id: string;
  type: string;
  name: string;
  properties: Record<string, any>;
  outputs: Record<string, any>;
  metadata: ResourceMetadata;
  status: ResourceStatus;
}

export interface ResourceMetadata {
  createdAt: string;
  updatedAt: string;
  createdBy: string;
  version: number;
  tags: Record<string, string>;
  annotations: Record<string, string>;
}

export enum ResourceStatus {
  PENDING = 'pending',
  CREATING = 'creating',
  CREATED = 'created',
  UPDATING = 'updating',
  DELETING = 'deleting',
  DELETED = 'deleted',
  FAILED = 'failed',
  UNKNOWN = 'unknown'
}

export abstract class IaCResource {
  public readonly id: string;
  public readonly name: string;
  protected _properties: Record<string, any>;
  protected _outputs: Record<string, any> = {};
  protected _metadata: ResourceMetadata;

  abstract readonly type: string;
  abstract readonly schema: z.ZodSchema<any>;

  constructor(id: string, name: string, properties: Record<string, any>) {
    this.id = id;
    this.name = name;
    this._properties = properties;
    this._metadata = {
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      createdBy: 'system',
      version: 1,
      tags: {},
      annotations: {}
    };
  }

  /**
   * Get resource outputs
   */
  getOutputs(): Record<string, any> {
    return this._outputs;
  }

  /**
   * Get resource properties
   */
  getProperties(): Record<string, any> {
    return this._properties;
  }

  /**
   * Abstract methods that must be implemented by concrete resources
   */
  abstract toAPIPayload(): any;
  /**
   * The payload to send, after looking up on the firewall what OPNsense stores
   * by UUID (#224). By default the same as toAPIPayload().
   */
  async resolvedPayload(_client: { get(path: string): Promise<any> }): Promise<any> {
    return this.toAPIPayload();
  }
  abstract fromAPIResponse(response: any): void;
  abstract getRequiredPermissions(): string[];
}
