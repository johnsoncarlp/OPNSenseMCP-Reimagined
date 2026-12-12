// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Packet capture.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { defineFeature, type FeatureTool } from './define.js';

// One handler for capture_packets, start_packet_capture, list_packet_captures,
// get_packet_capture, stop_packet_capture, download_packet_capture,
// delete_packet_capture (one switch case before).
const capturePacketsHandler: FeatureTool<unknown>['handler'] = async ({ ctx, args, name }) => {
  const pc = ctx.packetCaptureResource!;
  const a: any = args ?? {};
  const opts = {
    interfaces: Array.isArray(a.interfaces) ? a.interfaces : (a.interfaces ? [String(a.interfaces)] : []),
    host: a.host, port: a.port, portNot: a.portNot, protocol: a.protocol, protocolNot: a.protocolNot,
    family: a.family, count: a.count, snaplen: a.snaplen, promiscuous: a.promiscuous, description: a.description,
  };
  const needJob = () => { if (!a.jobId) throw new McpError(ErrorCode.InvalidRequest, 'jobId is required'); return String(a.jobId); };
  try {
    let result: any;
    switch (name) {
      case 'capture_packets':
        result = await pc.capture({ ...opts, seconds: a.seconds, detail: a.detail, keep: a.keep });
        break;
      case 'start_packet_capture':
        result = { jobId: await pc.start(opts), note: 'Running. Use get_packet_capture to read it, stop_packet_capture to stop, delete_packet_capture when done.' };
        break;
      case 'list_packet_captures': result = await pc.list(); break;
      case 'get_packet_capture': result = await pc.view(needJob(), a.detail, a.limit); break;
      case 'stop_packet_capture': await pc.stop(needJob()); result = { stopped: a.jobId }; break;
      case 'download_packet_capture':
        if (a.path !== undefined) {
          throw new McpError(ErrorCode.InvalidParams, 'download_packet_capture no longer takes "path". Pass "fileName" (a plain file name); the file is saved in the captures directory (CAPTURE_PATH, default ~/.opnsense-mcp/captures).');
        }
        result = { savedTo: await pc.download(needJob(), a.fileName) };
        break;
      default: await pc.remove(needJob()); result = { deleted: a.jobId };
    }
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  } catch (error: any) {
    if (error instanceof McpError) throw error;
    throw new McpError(ErrorCode.InternalError, `${name} failed: ${error.message}`);
  }
};

export default defineFeature({
  name: 'packet-capture',
  title: 'Packet capture',
  resources: () => ({}),
  tools: [
    {
      name: 'capture_packets',
      description: 'Capture packets on one or more interfaces for a few seconds (or until a packet count), then return them decoded (tcpdump -n -e) and delete the capture. For quick troubleshooting: is traffic arriving, from which MAC, is anything answering. Changes nothing in the firewall configuration.',
      inputSchema: {
        type: 'object',
        properties: {
          interfaces: { type: 'array', items: { type: 'string' }, description: 'Interfaces to capture on: identifiers (lan, opt3) or names (IoT)' },
          host: { type: 'string', description: 'Host filter, tcpdump style: "192.0.2.5", "net 192.0.2.0/24", "192.0.2.5 and not 192.0.2.6"' },
          port: { type: 'number', description: 'Only this port' },
          portNot: { type: 'boolean', description: 'Everything except this port' },
          protocol: { type: 'string', description: 'any (default), TCP, UDP, ICMP, IPV6-ICMP, ...' },
          protocolNot: { type: 'boolean', description: 'Everything except this protocol' },
          family: { type: 'string', enum: ['any', 'ip', 'ip6', 'arp'], description: 'Address family (default any)' },
          seconds: { type: 'number', description: 'Capture time, 1-120 (default 10)' },
          count: { type: 'number', description: 'Stop after this many packets (default 200)' },
          detail: { type: 'string', enum: ['normal', 'medium', 'high'], description: 'Decode detail (default normal)' },
          promiscuous: { type: 'boolean', description: 'Promiscuous mode (default off)' },
          keep: { type: 'boolean', description: 'Keep the capture on the firewall to download it afterwards' }
        },
        required: ['interfaces']
      },
      writes: 'local',
      requires: { minVersion: '22.7.7' },
      handler: capturePacketsHandler,
    },
    {
      name: 'start_packet_capture',
      description: 'Start a packet capture that keeps running in the background (e.g. while waiting for an intermittent problem). Returns a job id for get_packet_capture, stop_packet_capture, download_packet_capture and delete_packet_capture.',
      inputSchema: {
        type: 'object',
        properties: {
          interfaces: { type: 'array', items: { type: 'string' }, description: 'Interfaces to capture on: identifiers (lan, opt3) or names (IoT)' },
          host: { type: 'string', description: 'Host filter, tcpdump style' },
          port: { type: 'number', description: 'Only this port' },
          portNot: { type: 'boolean', description: 'Everything except this port' },
          protocol: { type: 'string', description: 'any (default), TCP, UDP, ICMP, IPV6-ICMP, ...' },
          protocolNot: { type: 'boolean', description: 'Everything except this protocol' },
          family: { type: 'string', enum: ['any', 'ip', 'ip6', 'arp'], description: 'Address family (default any)' },
          count: { type: 'number', description: 'Stop after this many packets; 0 runs until stopped (default 100)' },
          snaplen: { type: 'number', description: 'Bytes captured per packet' },
          promiscuous: { type: 'boolean', description: 'Promiscuous mode (default off)' },
          description: { type: 'string', description: 'Label for the job' }
        },
        required: ['interfaces']
      },
      writes: 'local',
      requires: { minVersion: '22.7.7' },
      handler: capturePacketsHandler,
    },
    {
      name: 'list_packet_captures',
      description: 'List packet capture jobs on the firewall and whether each is running',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { minVersion: '22.7.7' },
      handler: capturePacketsHandler,
    },
    {
      name: 'get_packet_capture',
      description: 'Decoded packets of a capture job (running or stopped)',
      inputSchema: {
        type: 'object',
        properties: {
          jobId: { type: 'string', description: 'Job id from start_packet_capture or list_packet_captures' },
          detail: { type: 'string', enum: ['normal', 'medium', 'high'], description: 'Decode detail (default normal)' },
          limit: { type: 'number', description: 'Most packets per interface (default 200; the firewall returns at most ~500)' }
        },
        required: ['jobId']
      },
      writes: 'none',
      requires: { minVersion: '22.7.7' },
      handler: capturePacketsHandler,
    },
    {
      name: 'stop_packet_capture',
      description: 'Stop a running packet capture; the captured packets stay available',
      inputSchema: { type: 'object', properties: { jobId: { type: 'string', description: 'Job id' } }, required: ['jobId'] },
      writes: 'local',
      requires: { minVersion: '22.7.7' },
      handler: capturePacketsHandler,
    },
    {
      name: 'download_packet_capture',
      description: 'Save a capture as a zip of .pcap files (one per interface) in the captures directory on the machine running this server, for Wireshark. Returns the path. Stop the capture first: a running capture can download empty.',
      inputSchema: {
        type: 'object',
        properties: {
          jobId: { type: 'string', description: 'Job id' },
          fileName: { type: 'string', description: 'File name for the zip, saved in the captures directory (CAPTURE_PATH, default ~/.opnsense-mcp/captures). Default: opnsense-capture-<job>-<time>.zip' }
        },
        required: ['jobId']
      },
      writes: 'local',
      requires: { minVersion: '22.7.7' },
      handler: capturePacketsHandler,
    },
    {
      name: 'delete_packet_capture',
      description: 'Stop a packet capture if running and delete it from the firewall',
      inputSchema: { type: 'object', properties: { jobId: { type: 'string', description: 'Job id' } }, required: ['jobId'] },
      writes: 'local',
      requires: { minVersion: '22.7.7' },
      handler: capturePacketsHandler,
    },
  ],
});
