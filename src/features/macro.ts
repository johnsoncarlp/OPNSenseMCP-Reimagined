// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Macro recording and playback.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { defineFeature } from './define.js';

export default defineFeature({
  name: 'macro',
  title: 'Macros',
  resources: ({ recorder }) => ({ recorder }),
  tools: [
    {
      name: 'macro_start_recording',
      description: 'Start recording API calls to create a macro',
      inputSchema: {
        type: 'object',
        properties: {
          name: { type: 'string', description: 'Macro name' },
          description: { type: 'string', description: 'Macro description' }
        },
        required: ['name', 'description']
      },
      writes: 'local',
      level: 'operate',
      handler: async ({ res, args }) => {
        if (!args || !args.name || !args.description) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'name and description parameters are required'
          );
        }

        try {
          res.recorder.startRecording(args.name as string, args.description as string);
          return {
            content: [{
              type: 'text',
              text: `Started recording macro: ${args.name}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
    {
      name: 'macro_stop_recording',
      description: 'Stop recording and save the macro',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'local',
      level: 'operate',
      handler: async ({ res }) => {
        try {
          const recording = res.recorder.stopRecording();
          if (!recording) {
            throw new Error('No recording in progress');
          }

          await res.recorder.saveMacro(recording);

          return {
            content: [{
              type: 'text',
              text: `Stopped recording and saved macro: ${recording.name}\nID: ${recording.id}\nCalls recorded: ${recording.calls.length}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
    {
      name: 'macro_list',
      description: 'List all saved macros',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      handler: async ({ res }) => {
        try {
          const macros = await res.recorder.listMacros();
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(macros.map(m => ({
                id: m.id,
                name: m.name,
                description: m.description,
                created: m.created,
                callCount: m.calls.length,
                parameters: m.parameters.length
              })), null, 2)
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            error.message
          );
        }
      },
    },
    {
      name: 'macro_play',
      description: 'Play a saved macro',
      inputSchema: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'Macro ID' },
          parameters: { 
            type: 'object', 
            description: 'Parameters to substitute in the macro',
            additionalProperties: true
          },
          dryRun: { 
            type: 'boolean', 
            description: 'Execute in dry-run mode without making actual API calls',
            default: false
          }
        },
        required: ['id']
      },
      writes: 'firewall',
      level: 'operate',
      handler: async ({ res, args, ctx }) => {
        if (!args || !args.id) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'id parameter is required'
          );
        }

        try {
          // Every step, with its parameters filled in, before the first is sent.
          if (ctx.access) {
            const steps = await res.recorder.playMacro(args.id as string, { parameters: args.parameters as Record<string, any>, dryRun: true });
            const refused = steps.map((s, i) => s.error ? null : ctx.access!.requestRefusal(s.call.method, s.call.path)?.replace(/^/, `step ${i + 1}: `)).filter(Boolean);
            if (refused.length) throw new Error(`The macro was not played. ${refused.join('\n')}`);
          }

          const results = await res.recorder.playMacro(args.id as string, {
            parameters: args.parameters as Record<string, any>,
            dryRun: args.dryRun as boolean
          });

          const summary = results.map((r, i) => ({
            step: i + 1,
            method: r.call.method,
            path: r.call.path,
            success: !r.error,
            dryRun: r.dryRun,
            duration: r.duration,
            error: r.error ? String(r.error.message ?? r.error) : undefined
          }));
          const label = `Macro playback ${args.dryRun ? '(dry run) ' : ''}`;
          const steps = JSON.stringify(summary, null, 2);

          // A failed call does not stop playback, so say which steps failed
          // and that the others were still made.
          const failed = summary.filter(s => !s.success);
          if (failed.length) {
            return {
              isError: true,
              content: [{
                type: 'text',
                text: `${label}failed: ${failed.length} of ${summary.length} calls failed.${args.dryRun ? '' : ' Playback did not stop at a failure, so the other calls were still made.'}\n` +
                  failed.map(s => `- step ${s.step} (${s.method} ${s.path}): ${s.error}`).join('\n') +
                  `\n${steps}`
              }]
            };
          }

          return {
            content: [{
              type: 'text',
              text: `${label}completed:\n${steps}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
    {
      name: 'macro_delete',
      description: 'Delete a saved macro',
      inputSchema: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'Macro ID' }
        },
        required: ['id']
      },
      writes: 'local',
      level: 'change',
      handler: async ({ res, args }) => {
        if (!args || !args.id) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'id parameter is required'
          );
        }

        try {
          await res.recorder.deleteMacro(args.id as string);
          return {
            content: [{
              type: 'text',
              text: `Successfully deleted macro ${args.id}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
    {
      name: 'macro_analyze',
      description: 'Analyze a macro to detect patterns and parameters',
      inputSchema: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'Macro ID' }
        },
        required: ['id']
      },
      writes: 'none',
      handler: async ({ res, args }) => {
        if (!args || !args.id) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'id parameter is required'
          );
        }

        try {
          const macro = await res.recorder.loadMacro(args.id as string);
          if (!macro) {
            throw new Error(`Macro ${args.id} not found`);
          }

          const analysis = res.recorder.analyzeMacro(macro);

          return {
            content: [{
              type: 'text',
              text: JSON.stringify(analysis, null, 2)
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
    {
      name: 'macro_generate_tool',
      description: 'Generate an MCP tool definition from a macro',
      inputSchema: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'Macro ID' },
          save: { 
            type: 'boolean', 
            description: 'Save the generated tool to a file',
            default: false
          }
        },
        required: ['id']
      },
      writes: 'local',
      level: 'change',
      handler: async ({ res, args }) => {
        if (!args || !args.id) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'id parameter is required'
          );
        }

        try {
          const macro = await res.recorder.loadMacro(args.id as string);
          if (!macro) {
            throw new Error(`Macro ${args.id} not found`);
          }

          const tool = res.recorder.generateTool(macro);

          if (args.save) {
            // Save to a file
            const fs = await import('fs/promises');
            const path = await import('path');
            const filename = path.default.join(
              process.cwd(),
              'generated-tools',
              `${tool.name}.ts`
            );

            await fs.mkdir(path.default.dirname(filename), { recursive: true });
            await fs.writeFile(filename, tool.implementation || '');

            return {
              content: [{
                type: 'text',
                text: `Generated tool saved to: ${filename}\n\nTool Definition:\n${JSON.stringify(tool, null, 2)}`
              }]
            };
          }

          return {
            content: [{
              type: 'text',
              text: JSON.stringify(tool, null, 2)
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
  ],
  mcpResources: [
    {
      uri: 'opnsense://macros',
      name: 'Recorded Macros',
      description: 'List of recorded API macros',
      read: ({ res }) => res.recorder.listMacros(),
    },
  ],
});
