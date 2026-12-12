// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { HAProxyResource } from '../../../src/resources/services/haproxy/index.js';

describe('HAProxy certificate creation (trust/cert/add)', () => {
  it('builds a self-signed server certificate with newline-separated SANs', () => {
    expect(HAProxyResource.trustCertPayload({ name: 'web', type: 'selfsigned', cn: 'web.example.test', san: ['a.example.test', 'b.example.test'] }))
      .toEqual({ cert: {
        descr: 'web', action: 'internal', caref: '', key_type: '2048', digest: 'sha256',
        cert_type: 'server_cert', lifetime: '397', commonname: 'web.example.test',
        altnames_dns: 'a.example.test\nb.example.test',
      } });
  });

  it('imports PEM certificate and key, and refuses an incomplete import', () => {
    expect(HAProxyResource.trustCertPayload({ name: 'x', type: 'import', certificate: 'CRT', key: 'KEY' }).cert)
      .toEqual({ descr: 'x', action: 'import', crt_payload: 'CRT', prv_payload: 'KEY' });
    expect(() => HAProxyResource.trustCertPayload({ name: 'x', type: 'import', certificate: 'CRT' })).toThrow(/key/);
  });

  it('points ACME certificates at the acme tools', () => {
    expect(() => HAProxyResource.trustCertPayload({ name: 'x', type: 'acme' })).toThrow(/acme_/);
  });

  it('posts to trust/cert/add and returns the uuid; surfaces validation errors', async () => {
    const client = { post: jest.fn(async () => ({ result: 'saved', uuid: 'u1' })), get: jest.fn() };
    const r = new HAProxyResource(client as any);
    expect(await r.createCertificate({ name: 'web', type: 'selfsigned' })).toEqual({ uuid: 'u1' });
    expect(client.post).toHaveBeenCalledWith('/trust/cert/add', expect.objectContaining({ cert: expect.objectContaining({ action: 'internal' }) }));
    client.post.mockResolvedValueOnce({ result: 'failed', validations: { 'cert.commonname': 'required' } });
    await expect(r.createCertificate({ name: 'web', type: 'selfsigned' })).rejects.toThrow(/commonname/);
  });
});
