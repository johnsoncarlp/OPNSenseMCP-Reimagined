// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest, beforeEach, afterEach } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { BackupManager, redactConfigDiff, defaultBackupDir } from '../../../src/resources/backup/manager.js';
import { OPNSenseAPIError } from '../../../src/api/client.js';

const HISTORY = {
  items: [
    { time: '1796493216.16', time_iso: '2026-12-08T10:00:00-07:00', description: '/api/firewall/alias/set_item made changes', username: 'root', filesize: 98304, id: 'config-1796493216.16.xml' },
    { time: '1796400000.01', time_iso: '2026-12-07T08:00:00-07:00', description: 'older', username: 'root', filesize: 98000, id: 'config-1796400000.01.xml' },
  ],
};

let dir: string;
beforeEach(() => { dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opn-backup-test-')); });
afterEach(() => { fs.rmSync(dir, { recursive: true, force: true }); });

function fakeClient(revertResponse: any = { status: 'reverted' }) {
  return {
    get: jest.fn(async (p: string) => {
      if (p === '/core/backup/backups/this') return HISTORY;
      if (p === '/core/backup/download/this') return '<?xml version="1.0"?>\n<opnsense><system/></opnsense>';
      throw new Error('unexpected ' + p);
    }),
    post: jest.fn(async () => revertResponse),
  };
}

describe('BackupManager', () => {
  it('defaults to a private directory under the home directory, not the cwd', () => {
    expect(defaultBackupDir()).toBe(path.join(os.homedir(), '.opnsense-mcp', 'backups'));
  });

  it('orders two revisions of the same second by the history, not by the digits of their ids', async () => {
    const same = { items: [
      { time_iso: '2026-12-22T02:38:23+00:00', description: 'newer', id: 'config-1797907103.131.xml' },
      { time_iso: '2026-12-22T02:38:22+00:00', description: 'older', id: 'config-1797907102.4342.xml' },
    ] };
    const asked: string[] = [];
    const client = { get: jest.fn(async (p: string) => {
      if (p === '/core/backup/backups/this') return same;
      asked.push(p); return { items: [] };
    }), post: jest.fn() };
    const m = new BackupManager(client as any, dir);
    for (const opts of [{}, { from: 'config-1797907103.131.xml', to: '1797907102.4342' }]) {
      const d = await m.diffRevisions(opts);
      expect([d.from.description, d.to.description]).toEqual(['older', 'newer']);
    }
    expect(asked).toEqual(Array(2).fill('/core/backup/diff/this/config-1797907103.131.xml/config-1797907102.4342.xml'));
  });

  it('lists the firewall config history', async () => {
    const revs = await new BackupManager(fakeClient() as any, dir).listRevisions();
    expect(revs[0]).toEqual({ id: 'config-1796493216.16.xml', time: '2026-12-08T10:00:00-07:00', description: '/api/firewall/alias/set_item made changes', username: 'root', size: 98304 });
  });

  it('names the missing privilege when the history is refused (#226)', async () => {
    const client = { get: async () => { throw new OPNSenseAPIError('Forbidden', 403); } };
    const m = new BackupManager(client as any, dir);
    await expect(m.listRevisions()).rejects.toThrow(/"Diagnostics: Configuration History".*--config-history/);
    await expect(m.diffRevisions()).rejects.toThrow(/Configuration History/);
    const other = { get: async () => { throw new OPNSenseAPIError('Server error', 500); } };
    await expect(new BackupManager(other as any, dir).listRevisions()).rejects.toThrow(/^Server error$/);
  });

  it('saves a real local copy with owner-only permissions and lists it', async () => {
    const m = new BackupManager(fakeClient() as any, path.join(dir, 'b'));
    const b = await m.createBackup({ description: 'before change' });
    expect(fs.readFileSync(b.path, 'utf8')).toContain('<opnsense>');
    expect(fs.statSync(b.path).mode & 0o777).toBe(0o600);
    expect(fs.statSync(path.join(dir, 'b')).mode & 0o777).toBe(0o700);
    expect(m.listLocal()).toEqual([expect.objectContaining({ id: b.id, description: 'before change' })]);
  });

  it('refuses to save something that is not an OPNsense config', async () => {
    const c = fakeClient();
    c.get.mockResolvedValueOnce({ errorMessage: 'nope' });
    await expect(new BackupManager(c as any, dir).createBackup()).rejects.toThrow(/not an OPNsense config/);
  });

  it('reverts to an existing revision via revert_backup', async () => {
    const c = fakeClient();
    const out = await new BackupManager(c as any, dir).revertToRevision('config-1796400000.01.xml');
    expect(c.post).toHaveBeenCalledWith('/core/backup/revert_backup/config-1796400000.01.xml', {});
    expect(out.reverted.description).toBe('older');
  });

  it('rejects ids that are not config history entries, before calling the API', async () => {
    const c = fakeClient();
    const m = new BackupManager(c as any, dir);
    await expect(m.revertToRevision('../../etc/passwd')).rejects.toThrow(/not a config history id/);
    await expect(m.revertToRevision('config-1.xml')).rejects.toThrow(/No config history entry/);
    expect(c.post).not.toHaveBeenCalled();
  });

  it('surfaces a failed revert and reports dry runs', async () => {
    await expect(new BackupManager(fakeClient({ status: 'not_found' }) as any, dir).revertToRevision('config-1796400000.01.xml'))
      .rejects.toThrow(/failed/);
    expect((await new BackupManager(fakeClient({ dryRun: true }) as any, dir).revertToRevision('config-1796400000.01.xml')).dryRun)
      .toBe(true);
  });
});

describe('redactConfigDiff', () => {
  const B64 = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7';
  const shown = (lines: string[]) => redactConfigDiff(lines).lines.join('\n');

  it('hides the short last line of a key when the hunk starts inside it, on both sides', () => {
    const out = shown(['@@ -10,4 +10,4 @@', ` ${B64}`, '-kFpWl0dN1Q==', '+zzQ9wXkLm+aB', '  -----END PRIVATE KEY-----</prv>', '   <descr>web</descr>']);
    expect(out).not.toMatch(/MIIE|kFpWl0dN1Q|zzQ9wXkLm|END PRIVATE/);
    expect(out).toContain('   <descr>web</descr>');
  });

  it('hides a hunk that holds no tag at all: the middle of a key', () => {
    const out = shown(['@@ -20,2 +20,2 @@', '-abcdef', '+ghijkl']);
    expect(out).not.toMatch(/abcdef|ghijkl/);
  });

  it('hides values of tags with attributes, in CDATA, and after another closing tag', () => {
    const out = shown([
      '+<password type="x">hunter2</password>',
      '+<key uuid="a">-----BEGIN PRIVATE KEY-----', '+shortline', '+-----END PRIVATE KEY-----</key>',
      '+<password><![CDATA[hunter<2]]></password>',
      '+<pre-shared-key>p1</pre-shared-key><psk>s3cr3t</psk>',
      '+<password>p1</password>LEAKME<x/>p3</password>',
      '+<descr>kept</descr>',
    ]);
    expect(out).not.toMatch(/hunter|BEGIN|shortline|END PRIVATE|p1<|s3cr3t|LEAKME|p3/);
    expect(out).toContain('<password type="x">[REDACTED]</password>');
    expect(out).toContain('+<descr>kept</descr>');
  });

  it('knows the names of credentials, HMACs, SNMP trap strings and *_pwd fields', () => {
    const out = shown(['+<mmonitRegisterCredentials>u:pw</mmonitRegisterCredentials>', '+<eab_hmac>h1</eab_hmac>',
      '+<trapstring>c1</trapstring>', '+<dns_x_pwd>d1</dns_x_pwd>']);
    expect(out).not.toMatch(/u:pw|h1|c1|d1/);
  });

  it('does not carry an open value past the end of its hunk', () => {
    const out = shown(['@@ -1,2 +1,2 @@', '+<prv>-----BEGIN PRIVATE KEY-----', `+${B64}`,
      '@@ -90,2 +90,2 @@', '-<descr>old</descr>', '+<descr>new</descr>']);
    expect(out).not.toMatch(/BEGIN|MIIE/);
    expect(out).toContain('+<descr>new</descr>');
    expect(out).toContain('-<descr>old</descr>');
  });

  it('hides a value that holds tags or its own closing tag', () => {
    const out = shown(['-      <password><b>hunter2</password>', '-      <password><a/>hunter3</password>',
      '+      <password>x</password>tail</password>', '+      <descr>kept</descr>']);
    expect(out).not.toMatch(/hunter|tail|<b>|<a\/>/);
    expect(out).toContain('+      <password>[REDACTED]</password>');
    expect(out).toContain('+      <descr>kept</descr>');
  });

  it('reads "--- " and "+++ " inside a hunk as changed lines, and unmarked lines as context', () => {
    const out = shown(['--- a/config.xml', '+++ b/config.xml', '@@ -1,3 +1,2 @@', '       <prv>', '--- SECRETLINE',
      '       </prv>', '@@ -9,2 +9,2 @@', ' <password>', 'x</password>']);
    expect(out).not.toMatch(/SECRETLINE|x<\/password>/);
    expect(out).toContain('--- a/config.xml');
  });

  it('reads <key /> as self-closing, so the next change stays visible', () => {
    const lines = ['@@ -1,4 +1,4 @@', '       <key />', ' </item>', '-  <descr>old</descr>', '+  <descr>new</descr>'];
    expect(redactConfigDiff(lines).lines).toEqual(lines);
  });

  it('keeps ordinary changes as they are, privileges and blockpriv included', () => {
    const lines = ['@@ -5,2 +5,2 @@', '-      <priv>page-all</priv>', '+      <priv>user-config-readonly</priv>', '-    <blockpriv>1</blockpriv>', '+    <blockpriv>0</blockpriv>', '@@ -1,3 +1,3 @@', '   <rule uuid="1">', '-    <action>pass</action>', '+    <action>block</action>', '   </rule>'];
    expect(redactConfigDiff(lines)).toEqual({ lines, redacted: 0 });
  });

  it('hides a key that spans lines, up to its closing tag, and keeps the rest', () => {
    const out = shown(['@@ -1,3 +1,8 @@', '   <StaticKey uuid="x">', '+    <key>-----BEGIN OpenVPN Static key V1-----',
      `+${B64}`, '+short tail', '+-----END OpenVPN Static key V1-----</key>', '+    <description>vpn</description>', '   </StaticKey>']);
    expect(out).not.toMatch(/BEGIN|MIIE|short tail|END OpenVPN/);
    expect(out).toContain('+    <key>[REDACTED]');
    expect(out).toContain('+[REDACTED]</key>');
    expect(out).toContain('+    <description>vpn</description>');
  });

  it('tracks removed and added lines apart when a key is replaced', () => {
    const out = shown(['-    <privateKey>-----BEGIN PRIVATE KEY-----', `-${B64}`, '-old tail-----END PRIVATE KEY-----</privateKey>',
      '+    <privateKey>-----BEGIN PRIVATE KEY-----', `+${B64.toLowerCase()}`, '+new tail', '+-----END PRIVATE KEY-----</privateKey>', '     <descr>kept</descr>']);
    expect(out).not.toMatch(/BEGIN|MIIE|miie|tail/);
    expect(out).toContain('     <descr>kept</descr>');
  });

  it('hides the older OpenVPN <tls> key and key material in a hunk that starts inside a key', () => {
    expect(shown(['+      <tls>IyBzdGF0aWMga2V5</tls>'])).toBe('+      <tls>[REDACTED]</tls>');
    const out = shown(['@@ -40,4 +40,4 @@', ` ${B64}`, `-${B64.slice(0, 44)}AAAA`, `+${'0123456789abcdef'.repeat(3)}`, ' -----END PRIVATE KEY-----</prv>']);
    expect(out).not.toMatch(/MIIE|0123456789abcdef|END PRIVATE/);
  });

  it('counts what it hid, and leaves ordinary lines alone', () => {
    const r = redactConfigDiff(['+<descr>Allow web to the server farm</descr>', '+<password>x</password>', '-<authkey>abc</authkey>']);
    expect(r.redacted).toBe(2);
    expect(r.lines[0]).toBe('+<descr>Allow web to the server farm</descr>');
  });
});

describe('diffRevisions (#33)', () => {
  const OLD = 'config-1796400000.01.xml', NEW = 'config-1796493216.16.xml';
  const diffClient = () => ({
    get: jest.fn(async (p: string) => {
      if (p === '/core/backup/backups/this') return HISTORY;
      if (p === `/core/backup/diff/this/${NEW}/${OLD}`) return { items: [
        `--- /conf/backup/${OLD}`, `+++ /conf/backup/${NEW}`, '@@ -1,4 +1,4 @@',
        '-      &lt;descr&gt;old &amp;amp; plain&lt;/descr&gt;', '+      &lt;descr&gt;new&lt;/descr&gt;',
        '-      &lt;password&gt;$2y$10$abc&lt;/password&gt;', '+      &lt;privkey&gt;secretkey=&lt;/privkey&gt;', '       &lt;content&gt;192.0.2.1&lt;/content&gt;',
      ] };
      throw new Error('unexpected ' + p);
    }),
  });

  it('shows the last change by default, unescaped, with secrets blanked', async () => {
    const d = await new BackupManager(diffClient() as any, dir).diffRevisions();
    expect([d.from.id, d.to.id]).toEqual([OLD, NEW]);
    expect(d.lines).toContain('-      <descr>old &amp; plain</descr>');
    expect(d.lines).toContain('-      <password>[REDACTED]</password>');
    expect(d.lines).toContain('+      <privkey>[REDACTED]</privkey>');
    expect(d.lines).toContain('       <content>192.0.2.1</content>');
    expect(JSON.stringify(d)).not.toMatch(/abc|secretkey/);
    expect([d.changed, d.redacted, d.truncated]).toEqual([4, 2, false]);
  });

  it('takes the revisions in either order, and by time only', async () => {
    const d = await new BackupManager(diffClient() as any, dir).diffRevisions({ from: NEW, to: '1796400000.01', limit: 2 });
    expect([d.from.id, d.to.id, d.lines.length, d.truncated]).toEqual([OLD, NEW, 2, true]);
  });

  it('refuses to compare a revision with itself, in either spelling (#228)', async () => {
    const c = diffClient();
    await expect(new BackupManager(c as any, dir).diffRevisions({ from: NEW, to: '1796493216.16' })).rejects.toThrow(/both config-1796493216.16.xml.*two different/);
    expect(c.get.mock.calls.map(x => x[0])).toEqual(['/core/backup/backups/this']);
  });

  it('names the revisions there are when one is unknown', async () => {
    await expect(new BackupManager(diffClient() as any, dir).diffRevisions({ from: 'config-1.xml' })).rejects.toThrow(/No revision "config-1.xml".*config-1796493216/);
  });
});
