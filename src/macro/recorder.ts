// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

import { randomUUID } from 'node:crypto';
import { logger } from '../utils/logger.js';
import { JSONPath } from 'jsonpath-plus';
import { 
  APICall, 
  MacroRecording, 
  MacroParameter, 
  MacroAnalysis, 
  ToolDefinition,
  IMacroRecorder,
  RecorderState,
  MacroPlaybackOptions
} from './types.js';
import { MacroStorage } from './storage.js';
import { redactSecrets, containsRedacted } from './redact.js';
import { MacroAnalyzer } from './analyzer.js';
import { ToolGenerator } from './generator.js';
import { OPNSenseAPIClient } from '../api/client.js';

/**
 * What went wrong according to an answer that OPNsense sent as a success
 * (HTTP 200, no `result: "failed"`, which the client already throws on):
 * the object to change does not exist, or an apply did not finish. The
 * regular tools check for these themselves.
 */
function failureInAnswer(call: APICall, response: any): string | undefined {
  if (call.method === 'GET' || !response || typeof response !== 'object' || response.dryRun) return undefined;
  const text = (v: unknown) => (typeof v === 'string' ? v.trim().toLowerCase().replace(/_/g, ' ') : undefined);
  if ([response.result, response.message, response.status].some(v => text(v) === 'not found')) {
    return `OPNsense answered "not found": ${JSON.stringify(response).slice(0, 200)}`;
  }
  // Some applies answer "OK\n\n".
  const applies = /^(apply|reconfigure)/i.test(call.path.split('?')[0].replace(/^\/+/, '').replace(/^api\//, '').split('/')[2] ?? '');
  const status = text(response.status);
  if (applies && status !== undefined && status !== 'ok') {
    return `The change was not applied: ${JSON.stringify(response).slice(0, 200)}`;
  }
  return undefined;
}

/** The search parameters of a recorded POST search body (sort is dropped: GET cannot sort). */
function searchParams(payload: unknown): Record<string, string | number | boolean | undefined> {
  const out: Record<string, string | number | boolean | undefined> = {};
  if (payload && typeof payload === 'object') {
    for (const [k, v] of Object.entries(payload as Record<string, unknown>)) {
      if (['string', 'number', 'boolean'].includes(typeof v)) out[k] = v as string | number | boolean;
    }
  }
  return out;
}

/** A POST that only reads (#238): POST_READS and log files. */
const onlyReads = (path: string): boolean => OPNSenseAPIClient.isPostRead(path);

export class MacroRecorder implements IMacroRecorder {
  private state: RecorderState = {
    isRecording: false,
    callCount: 0
  };
  
  private storage: MacroStorage;
  private analyzer: MacroAnalyzer;
  private generator: ToolGenerator;
  private client: OPNSenseAPIClient;
  
  /** `readClient`: with separate keys, what steps that only read are played with. */
  constructor(client: OPNSenseAPIClient, storagePath?: string, private readonly readClient: OPNSenseAPIClient = client) {
    this.client = client;
    this.storage = new MacroStorage(storagePath);
    this.analyzer = new MacroAnalyzer();
    this.generator = new ToolGenerator();
  }
  
  // Recording control
  startRecording(name: string, description: string): void {
    if (this.state.isRecording) {
      throw new Error('Already recording. Stop current recording first.');
    }
    
    this.state = {
      isRecording: true,
      currentRecording: {
        id: randomUUID(),
        name,
        description,
        created: new Date(),
        updated: new Date(),
        calls: [],
        parameters: [],
        metadata: {}
      },
      callCount: 0,
      startTime: Date.now()
    };
  }
  
  stopRecording(): MacroRecording | null {
    if (!this.state.isRecording || !this.state.currentRecording) {
      return null;
    }
    
    const recording = this.state.currentRecording;
    recording.updated = new Date();
    
    // Auto-detect parameters
    const analysis = this.analyzer.analyzeMacro(recording);
    recording.parameters = analysis.parameterSuggestions;
    
    this.state = {
      isRecording: false,
      callCount: 0
    };
    
    return recording;
  }
  
  pauseRecording(): void {
    if (!this.state.isRecording) {
      throw new Error('Not currently recording');
    }
    this.state.isRecording = false;
  }
  
  resumeRecording(): void {
    if (!this.state.currentRecording) {
      throw new Error('No recording to resume');
    }
    this.state.isRecording = true;
  }
  
  clearRecording(): void {
    this.state = {
      isRecording: false,
      callCount: 0
    };
  }
  
  // Recording state
  isRecording(): boolean {
    return this.state.isRecording;
  }
  
  getCurrentRecording(): MacroRecording | null {
    return this.state.currentRecording || null;
  }
  
  // API call recording
  recordAPICall(call: Omit<APICall, 'id' | 'timestamp'>): void {
    if (!this.state.isRecording || !this.state.currentRecording) {
      return; // Silently ignore if not recording
    }
    
    // Recordings are saved and shown to the model: redact secret fields. GET
    // response bodies are not needed for playback and are dropped; other
    // bodies keep their non-secret fields (e.g. a new uuid). Headers are dropped.
    const recordedCall: APICall = {
      ...call,
      params: call.params === undefined ? undefined : redactSecrets(call.params, call.path),
      payload: call.payload === undefined ? undefined : redactSecrets(call.payload, call.path),
      response: call.response === undefined ? undefined : (
        call.method === 'GET'
          ? { status: call.response.status, data: undefined }
          : { status: call.response.status, data: redactSecrets(call.response.data, call.path) }
      ),
      id: randomUUID(),
      timestamp: Date.now()
    };
    
    this.state.currentRecording.calls.push(recordedCall);
    this.state.callCount++;
    this.state.currentRecording.updated = new Date();
  }
  
  // Macro management
  async saveMacro(recording: MacroRecording): Promise<void> {
    await this.storage.save(recording);
  }
  
  async loadMacro(id: string): Promise<MacroRecording | null> {
    return await this.storage.load(id);
  }
  
  async listMacros(): Promise<MacroRecording[]> {
    return await this.storage.list();
  }
  
  async deleteMacro(id: string): Promise<void> {
    await this.storage.delete(id);
  }
  
  // Analysis and generation
  analyzeMacro(recording: MacroRecording): MacroAnalysis {
    return this.analyzer.analyzeMacro(recording);
  }
  
  generateTool(recording: MacroRecording): ToolDefinition {
    return this.generator.generateTool(recording);
  }
  
  // Playback
  async playMacro(id: string, options?: MacroPlaybackOptions): Promise<any[]> {
    const macro = await this.loadMacro(id);
    if (!macro) {
      throw new Error(`Macro ${id} not found`);
    }
    
    const results: any[] = [];
    const params = options?.parameters || {};
    
    for (const call of macro.calls) {
      try {
        // Apply parameter substitution
        const processedCall = this.substituteParameters(call, macro.parameters, params);
        
        // Allow pre-processing
        const finalCall = options?.beforeCall 
          ? await options.beforeCall(processedCall) 
          : processedCall;
        
        if (!finalCall) continue; // Skip if beforeCall returns null

        // A secret was redacted when the macro was recorded and no parameter
        // supplied it: sending the placeholder would overwrite the real value.
        if (!options?.dryRun && containsRedacted(finalCall.payload)) {
          throw new Error(`${finalCall.method} ${finalCall.path}: the recording does not keep secret values. ` +
            'Edit the recording so those fields are {{parameters}} and pass the values, or make this change with the regular tool.');
        }
        
        // Execute if not dry run
        if (!options?.dryRun) {
          const startTime = Date.now();
          let response;
          
          switch (finalCall.method) {
            case 'GET':
              response = await this.readClient.get(finalCall.path);
              break;
            case 'POST':
              // A search recorded before 1.4.2 is replayed as the GET search it is now.
              response = OPNSenseAPIClient.isRecordedSearchPost(finalCall.path)
                ? await this.readClient.search(finalCall.path, searchParams(finalCall.payload))
                : await (onlyReads(finalCall.path) ? this.readClient : this.client).post(finalCall.path, finalCall.payload);
              break;
            case 'PUT':
              response = await this.client.put(finalCall.path, finalCall.payload);
              break;
            case 'DELETE':
              response = await this.client.delete(finalCall.path);
              break;
          }
          
          const duration = Date.now() - startTime;

          const refusal = failureInAnswer(finalCall, response);
          if (refusal) throw new Error(refusal);
          
          // Record the result
          const result = {
            call: finalCall,
            response,
            duration
          };
          
          results.push(result);
          
          // Allow post-processing
          if (options?.afterCall) {
            await options.afterCall(finalCall, response);
          }
        } else {
          // Dry run - just collect the calls
          results.push({
            call: finalCall,
            response: null,
            duration: 0,
            dryRun: true
          });
        }
      } catch (error) {
        if (options?.stopOnError) {
          throw error;
        }
        results.push({
          call,
          error,
          duration: 0
        });
      }
    }
    
    return results;
  }
  
  // Helper methods

  /**
   * Fill `{{name}}` and `{{$.jsonpath}}` templates in a call. Templates are
   * replaced inside string values only, so the result is always a valid
   * call: a string that is exactly one template takes the parameter's own
   * value (number, boolean, object), and a template inside a longer string
   * is replaced by the value's text. Keys are never touched, and a template
   * with no value is left as it is.
   */
  private substituteParameters(
    call: APICall, 
    parameters: MacroParameter[], 
    values: Record<string, any>
  ): APICall {
    // Allow $ as root context for JSONPath expressions
    const context = { ...values, $: values };
    const NOT_FOUND = Symbol('not found');

    const resolve = (expression: string): unknown => {
      if (expression.startsWith('$')) {
        try {
          const results = JSONPath({ path: expression, json: context }) as unknown[];
          return results.length > 0 ? results[0] : NOT_FOUND;
        } catch (error) {
          logger.warn(`Invalid JSONPath expression: ${expression}`, error);
          return NOT_FOUND;
        }
      }
      const param = parameters.find(p => p.name === expression);
      const value = values[expression] ?? param?.defaultValue;
      return value === undefined ? NOT_FOUND : value;
    };

    const substituteString = (str: string): unknown => {
      const whole = /^\{\{([^}]+)\}\}$/.exec(str);
      if (whole) {
        const value = resolve(whole[1].trim());
        return value === NOT_FOUND ? str : value;
      }
      return str.replace(/\{\{([^}]+)\}\}/g, (template, expression: string) => {
        const value = resolve(expression.trim());
        if (value === NOT_FOUND) return template;
        return typeof value === 'string' ? value : JSON.stringify(value);
      });
    };

    const walk = (node: unknown): unknown => {
      if (typeof node === 'string') return substituteString(node);
      if (Array.isArray(node)) return node.map(walk);
      if (node && typeof node === 'object') {
        return Object.fromEntries(Object.entries(node).map(([k, v]) => [k, walk(v)]));
      }
      return node;
    };

    // The URL path gets each value as one encoded path segment, so a value
    // with "/" or "?" cannot point the call at another endpoint, and "." or
    // ".." (which URL parsing would resolve) is refused.
    const substitutePath = (path: string): string =>
      path.replace(/\{\{([^}]+)\}\}/g, (template, expression: string) => {
        const value = resolve(expression.trim());
        if (value === NOT_FOUND) return template;
        const text = typeof value === 'string' ? value : JSON.stringify(value);
        if (text === '.' || text === '..') {
          throw new Error(`Parameter "${expression.trim()}" cannot be "${text}" in an API path`);
        }
        return encodeURIComponent(text);
      });

    // Deep clone, then substitute in string leaves (the path separately).
    const { path, ...rest } = JSON.parse(JSON.stringify(call)) as APICall;
    return { ...(walk(rest) as Omit<APICall, 'path'>), path: typeof path === 'string' ? substitutePath(path) : path } as APICall;
  }
}