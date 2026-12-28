// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

/**
 * Resource Registry for IaC Resource Management
 * Manages all available resource types and their factories
 */

import { IaCResource } from './base';
import { z } from 'zod';

export type ResourceFactory<T extends IaCResource = IaCResource> = (
  id: string,
  name: string,
  properties: Record<string, any>
) => T;

export interface ResourceTypeDefinition {
  type: string;
  category: string;
  description: string;
  schema: z.ZodSchema<any>;
  factory: ResourceFactory;
  examples?: Array<{
    name: string;
    description: string;
    properties: Record<string, any>;
  }>;
}

export class ResourceRegistry {
  private static instance: ResourceRegistry;
  private resources = new Map<string, ResourceTypeDefinition>();

  private constructor() {}

  static getInstance(): ResourceRegistry {
    if (!ResourceRegistry.instance) {
      ResourceRegistry.instance = new ResourceRegistry();
    }
    return ResourceRegistry.instance;
  }

  /**
   * Register a new resource type
   */
  register(definition: ResourceTypeDefinition): void {
    if (this.resources.has(definition.type)) {
      throw new Error(`Resource type ${definition.type} is already registered`);
    }
    this.resources.set(definition.type, definition);
  }

  /**
   * Get a resource type definition
   */
  getDefinition(type: string): ResourceTypeDefinition | undefined {
    return this.resources.get(type);
  }

  /**
   * Create a resource instance
   */
  createResource(
    type: string,
    id: string,
    name: string,
    properties: Record<string, any>
  ): IaCResource {
    const definition = this.getDefinition(type);
    if (!definition) {
      throw new Error(`Unknown resource type: ${type}`);
    }
    // The schema holds the defaults, such as `enabled: true` for a rule, and
    // refuses values that would reach OPNsense as something else.
    const parsed = definition.schema.safeParse(properties);
    if (!parsed.success) {
      throw new Error(`${type} "${id}": ${parsed.error.issues.map(i => `${i.path.join('.') || 'properties'}: ${i.message}`).join('; ')}`);
    }
    return definition.factory(id, name, parsed.data);
  }

  /**
   * List all registered resource types
   */
  listResourceTypes(): string[] {
    return Array.from(this.resources.keys());
  }

  /**
   * Export registry as JSON for documentation
   */
  exportDefinitions(): Record<string, any> {
    const definitions: Record<string, any> = {};
    this.resources.forEach((def, type) => {
      definitions[type] = {
        category: def.category,
        description: def.description,
        schema: def.schema._def,
        examples: def.examples
      };
    });
    return definitions;
  }
}

// Export singleton instance
export const resourceRegistry = ResourceRegistry.getInstance();
