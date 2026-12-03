// An approval the app learns about only from GET /v1/approvals (as after a reconnect) can be
// allowed, and Home and its card say what will change before Allow.
//
//   node approvals.mjs <web build folder> <screenshot folder>
//
// A real hub only lists such an approval when a member's request needs one, which a fresh hub
// has no device for, so this check plays the hub: it serves the web build and answers the
// routes the app calls on connect, with one approval in the shape GET /v1/approvals has
// (change in words, plus the exact payload), and records the decision the app sends.
// Needs CHROME, like real-hub.mjs.

import { createServer } from 'node:http';
import { readFileSync, existsSync } from 'node:fs';
import { extname, join, normalize } from 'node:path';
import { launch, Page } from './cdp.mjs';

const [web, out] = process.argv.slice(2);
if (!web || !out || !process.env.CHROME) {
  console.error('Usage: CHROME=<chrome> node approvals.mjs <web build folder> <screenshot folder>');
  process.exit(2);
}
const token = 'approvals-check-token-0000000000000000000000';
const now = Date.now();
const approval = {
  id: '0196a1c2-0000-7000-8000-0000000000a1',
  device_path: '/home/study/desk-lamp', device_name: 'Desk Lamp', action: 'Change brightness',
  requested_by: 'Sam', reason: 'Your access rules ask for approval before this change.',
  created_ms: now, expires_ms: now + 5 * 60_000,
  change: 'Set brightness to 40%', payload: { level: 0.4 },
  schema: 'brightness@1', principal: '/principals/sam',
  correlation_id: '0196a1c2-0000-7000-8000-0000000000c1', payload_hash: '5f0c1d2e',
  expires_at: new Date(now + 5 * 60_000).toISOString(),
};
let pending = [approval];
const decisions = [];

const types = { '.html': 'text/html', '.js': 'text/javascript', '.wasm': 'application/wasm', '.png': 'image/png', '.ttf': 'font/ttf' };
const json = (res, status, body) => {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
};
const server = createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  const path = url.pathname;
  if (!path.startsWith('/v1/')) {
    const file = normalize(join(web, path === '/' ? 'index.html' : path));
    if (!file.startsWith(normalize(web)) || !existsSync(file)) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { 'content-type': types[extname(file)] ?? 'application/octet-stream' });
    res.end(readFileSync(file));
    return;
  }
  if (path === '/v1/hub') return json(res, 200, { name: 'Totem', version: '0.1.0', hub_id: 'home', api: 'v1' });
  if (path === '/v1/health') return json(res, 200, { status: 'ok', version: '0.1.0', integrations: { running: 0, failed: 0 } });
  if (req.headers.authorization !== `Bearer ${token}`) return json(res, 401, { error: { code: 'unauthorized', message: 'Sign in again.' } });
  if (path === '/v1/paths') return json(res, 200, { paths: [] });
  if (path === '/v1/schemas') return json(res, 200, { schemas: [] });
  if (path === '/v1/grants') return json(res, 200, { principal: '/principals/root', grant_epoch: 1, grants: [] });
  if (path === '/v1/integrations') return json(res, 200, { integrations: [] });
  if (path === '/v1/approvals') return json(res, 200, { approvals: pending });
  if (path === '/v1/events') {
    // A live stream with nothing on it: the approval is only known from the list.
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
    res.write(': open\n\n');
    return;
  }
  if (path.startsWith('/v1/approvals/') && req.method === 'POST') {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const id = path.slice('/v1/approvals/'.length);
      decisions.push({ id, ...JSON.parse(body) });
      pending = pending.filter((a) => a.id !== id);
      json(res, 200, { approval_id: id, event_id: '0196a1c2-0000-7000-8000-0000000000e1', approved: JSON.parse(body).approved });
    });
    return;
  }
  json(res, 404, { error: { code: 'not_found', message: 'There is no such API route.' } });
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const base = `http://127.0.0.1:${server.address().port}`;

const { session, close } = await launch(process.env.CHROME);
const p = new Page(session);
let status = 0;
const expect = (cond, message) => { if (!cond) throw new Error(message); };
try {
  await p.goto(`${base}/#token=${token}`);
  await p.until("document.querySelector('[data-rune-a11y]')", 'the app to start', 30000);
  // Home's banner says what Allow changes; Details opens the card, which says it too.
  await p.waitText('Set brightness to 40%', 20000);
  await p.screenshot(join(out, 'approvals-1-home.png'));
  await p.click('Details');
  await p.waitText('Your access rules ask for approval');
  expect((await p.text()).includes('Set brightness to 40%'), 'the card does not say what will change');
  await p.screenshot(join(out, 'approvals-2-card.png'));
  const allow = (await p.mirror()).find((i) => i.role === 'button' && i.name === 'Allow');
  expect(allow && !allow.disabled, 'Allow is not offered for an approval the hub described');
  await p.clickAt(allow.x + allow.w / 2, allow.y + allow.h / 2);
  for (let i = 0; i < 200 && decisions.length === 0; i += 1) await p.frame();
  expect(decisions.length === 1, 'the app sent no decision');
  const [d] = decisions;
  expect(d.approved === true && d.correlation_id === approval.correlation_id && d.payload_hash === approval.payload_hash,
    `the decision does not match the approval: ${JSON.stringify(d)}`);
  await p.screenshot(join(out, 'approvals-3-allowed.png'));
  console.log('ok  approvals: the reloaded approval said "Set brightness to 40%" and was allowed with its fingerprint');
} catch (error) {
  console.error(`FAILED: ${error.message}`);
  await p.screenshot(join(out, 'approvals-failed.png')).catch(() => {});
  status = 1;
} finally {
  await close();
  server.close();
}
process.exit(status);
