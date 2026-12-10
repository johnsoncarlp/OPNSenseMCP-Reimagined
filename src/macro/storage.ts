// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

import { promises as fs } from 'fs';
import os from 'os';
import path from 'path';
import { MacroRecording, IMacroStorage } from './types.js';

/**
 * Macro ids are UUIDs (uuidv4) when the server creates them. Accept those and
 * other plain slugs, never anything with a path separator or a dot.
 */
const MACRO_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;

export function isValidMacroId(id: unknown): id is string {
  return typeof id === 'string' && MACRO_ID.test(id) && id !== 'index';
}

export class MacroStorage implements IMacroStorage {
  private storagePath: string;
  
  constructor(storagePath?: string) {
    this.storagePath = storagePath || path.join(os.homedir(), '.opnsense-mcp', 'macros');
  }
  
  /** The file for macro `id`, always directly inside the storage directory. */
  private fileFor(id: unknown): string {
    if (!isValidMacroId(id)) {
      throw new Error(`Invalid macro id: ${JSON.stringify(id)}`);
    }
    const root = path.resolve(this.storagePath);
    const file = path.resolve(root, `${id}.json`);
    if (path.dirname(file) !== root) {
      throw new Error(`Invalid macro id: ${JSON.stringify(id)}`);
    }
    return file;
  }

  async ensureStorageExists(): Promise<void> {
    try {
      await fs.access(this.storagePath);
    } catch {
      await fs.mkdir(this.storagePath, { recursive: true, mode: 0o700 });
    }
  }

  /** Write a file readable by the owner only (also tightens an existing file). */
  private async writePrivate(filePath: string, data: string): Promise<void> {
    await fs.writeFile(filePath, data, { encoding: 'utf8', mode: 0o600 });
    await fs.chmod(filePath, 0o600);
  }
  
  async save(macro: MacroRecording): Promise<void> {
    const filePath = this.fileFor(macro.id);
    await this.ensureStorageExists();

    const data = JSON.stringify(macro, null, 2);
    
    await this.writePrivate(filePath, data);
    
    // Also update the index
    await this.updateIndex(macro);
  }
  
  async load(id: string): Promise<MacroRecording | null> {
    if (!isValidMacroId(id)) return null;
    try {
      const filePath = this.fileFor(id);
      const data = await fs.readFile(filePath, 'utf8');
      const macro = JSON.parse(data);
      
      // Convert date strings back to Date objects
      macro.created = new Date(macro.created);
      macro.updated = new Date(macro.updated);
      
      return macro;
    } catch {
      return null;
    }
  }
  
  async list(): Promise<MacroRecording[]> {
    await this.ensureStorageExists();
    
    try {
      const indexPath = path.join(this.storagePath, 'index.json');
      const data = await fs.readFile(indexPath, 'utf8');
      const index = JSON.parse(data);
      
      // Load each macro
      const macros: MacroRecording[] = [];
      for (const entry of index.macros) {
        const macro = await this.load(entry.id);
        if (macro) {
          macros.push(macro);
        }
      }
      
      return macros;
    } catch {
      // No index or error reading it - scan directory
      return await this.scanDirectory();
    }
  }
  
  async delete(id: string): Promise<void> {
    const filePath = this.fileFor(id);
    
    try {
      await fs.unlink(filePath);
      await this.removeFromIndex(id);
    } catch {
      // File doesn't exist or can't be deleted
    }
  }
  
  async search(query: {
    name?: string;
    tags?: string[];
    category?: string;
  }): Promise<MacroRecording[]> {
    const allMacros = await this.list();
    
    return allMacros.filter(macro => {
      if (query.name && !macro.name.toLowerCase().includes(query.name.toLowerCase())) {
        return false;
      }
      
      if (query.category && macro.metadata.category !== query.category) {
        return false;
      }
      
      if (query.tags && query.tags.length > 0) {
        const macroTags = macro.metadata.tags || [];
        const hasAllTags = query.tags.every(tag => macroTags.includes(tag));
        if (!hasAllTags) {
          return false;
        }
      }
      
      return true;
    });
  }
  
  // Helper methods
  
  private async updateIndex(macro: MacroRecording): Promise<void> {
    const indexPath = path.join(this.storagePath, 'index.json');
    let index: any;
    
    try {
      const data = await fs.readFile(indexPath, 'utf8');
      index = JSON.parse(data);
    } catch {
      index = { macros: [] };
    }
    
    // Remove existing entry if any
    index.macros = index.macros.filter((m: any) => m.id !== macro.id);
    
    // Add new entry
    index.macros.push({
      id: macro.id,
      name: macro.name,
      description: macro.description,
      created: macro.created,
      updated: macro.updated,
      category: macro.metadata.category,
      tags: macro.metadata.tags || []
    });
    
    // Sort by updated date
    index.macros.sort((a: any, b: any) => 
      new Date(b.updated).getTime() - new Date(a.updated).getTime()
    );
    
    await this.writePrivate(indexPath, JSON.stringify(index, null, 2));
  }
  
  private async removeFromIndex(id: string): Promise<void> {
    const indexPath = path.join(this.storagePath, 'index.json');
    
    try {
      const data = await fs.readFile(indexPath, 'utf8');
      const index = JSON.parse(data);
      
      index.macros = index.macros.filter((m: any) => m.id !== id);
      
      await this.writePrivate(indexPath, JSON.stringify(index, null, 2));
    } catch {
      // No index to update
    }
  }
  
  private async scanDirectory(): Promise<MacroRecording[]> {
    await this.ensureStorageExists();
    
    const files = await fs.readdir(this.storagePath);
    const macros: MacroRecording[] = [];
    
    for (const file of files) {
      if (file.endsWith('.json') && file !== 'index.json') {
        const id = file.replace('.json', '');
        const macro = await this.load(id);
        if (macro) {
          macros.push(macro);
        }
      }
    }
    
    // Sort by updated date
    macros.sort((a, b) => b.updated.getTime() - a.updated.getTime());
    
    return macros;
  }
}