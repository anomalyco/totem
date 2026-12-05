// The routines steps of the real-hub check, on a fresh hub of its own with one in-hub switch
// (Helpers' "Porch light") and no Sunrise and sunset:
//
//   node routines.mjs <hub address> <access token file> <screenshot folder>
//
// with CHROME and TOTEM_CLI (the `totem` binary) set. Steps: make a routine from a sentence and
// see the hub list it under the name the app shows; rename it to a name with an apostrophe and
// an accent; reload and see the same name in the app and on the hub; then a sentence the hub
// can't run (sunset, with no Sunrise and sunset) shows its one-sentence reason, the same one
// `totem routines add` gives, and nothing is saved.

import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { launch, Page } from './cdp.mjs';

const [base, tokenFile, out] = process.argv.slice(2);
if (!base || !tokenFile || !out || !process.env.CHROME || !process.env.TOTEM_CLI) {
  console.error('Usage: CHROME=<chrome> TOTEM_CLI=<totem> node routines.mjs <hub address> <token file> <screenshot folder>');
  process.exit(2);
}
const token = readFileSync(tokenFile, 'utf8').trim();
const SENTENCE = 'At 7am, turn on the porch light';
const NEW_NAME = "Anna's café light";
const REFUSED = 'At sunset, turn on the porch light';
const REASON = "Add the Sunrise and sunset integration first: without it the hub doesn't know when sunset is.";

async function hub(path, init = {}) {
  const res = await fetch(base + path, {
    ...init,
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', ...(init.headers ?? {}) },
  });
  const body = await res.text();
  return { status: res.status, json: body ? JSON.parse(body) : null };
}
function cli(args) {
  const run = spawnSync(process.env.TOTEM_CLI, args, {
    env: { ...process.env, TOTEM_URL: base, TOTEM_TOKEN: token },
    encoding: 'utf8',
  });
  return { code: run.status, out: run.stdout.trim(), err: run.stderr.trim() };
}
// The routines the hub keeps, as `totem --json routines` lists them.
function hubRoutines() {
  const run = cli(['--json', 'routines']);
  if (run.code !== 0) throw new Error(`totem routines exited ${run.code}: ${run.err || run.out}`);
  const body = JSON.parse(run.out);
  return body.routines ?? body;
}
function expect(cond, message) {
  if (!cond) throw new Error(message);
}
async function hubSays(what, check, timeoutMs = 20000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    if (await check()) return;
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`The hub never showed ${what}`);
}

const { session, close } = await launch(process.env.CHROME);
const p = new Page(session);
let step = 0;
async function snap(name) {
  step += 1;
  const file = `routines-${String(step).padStart(2, '0')}-${name}.png`;
  await p.screenshot(join(out, file));
  console.log(`ok  ${file}`);
}
async function signIn() {
  await p.goto(`${base}/#token=${encodeURIComponent(token)}`);
  await p.eval('location.reload()');
  await p.until("document.querySelector('[data-rune-a11y]')", 'the app to start', 30000);
  await p.find('Routines', { role: 'tab', timeoutMs: 20000 });
  await p.settle();
}
async function openRoutines() {
  await p.click('Routines', { role: 'tab' });
  await p.settle();
}
// A routine's row: "Edit <name>", whatever role the row reports (it can be selected).
async function row(name, timeoutMs = 20000) {
  return p.find(`Edit ${name}`, { timeoutMs });
}
async function openRow(name) {
  const el = await row(name);
  await p.clickAt(el.x + Math.min(el.w / 2, 120), el.y + el.h / 2);
  await p.settle();
}
async function describe(sentence) {
  await p.click('New routine');
  await p.fill('Describe a routine', sentence);
  await p.click('Fill in');
  await p.settle();
}

try {
  // 0. A fresh hub with one in-hub switch and no Sunrise and sunset.
  const added = await hub('/v1/integrations/helpers', {
    method: 'POST',
    body: JSON.stringify({ values: { switches: [{ name: 'Porch light' }] } }),
  });
  expect(added.status === 201, `adding Helpers: ${added.status} ${JSON.stringify(added.json)}`);
  await hubSays('the porch light', async () =>
    ((await hub('/v1/devices')).json.devices ?? []).some((d) => d.path === '/helpers/porch-light'));
  const sun = ((await hub('/v1/integrations/catalog')).json.integrations ?? []).find((e) => e.id === 'sun');
  expect(sun && sun.state === 'not_added', `this check needs a hub without Sunrise and sunset: ${JSON.stringify(sun)}`);
  await signIn();
  await openRoutines();
  await snap('empty');

  // 1. A routine from a sentence: the proposal, Apply, then Add routine.
  await describe(SENTENCE);
  await p.find('Apply', { role: 'button' });
  await snap('proposal');
  await p.click('Apply');
  await p.click('Add routine');
  let made;
  await hubSays('the new routine', async () => {
    made = hubRoutines().find((r) => JSON.stringify(r).includes('/helpers/porch-light') || /porch light/i.test(r.name ?? ''));
    return !!made;
  });
  expect(made.name, `the hub keeps the routine's name: ${JSON.stringify(made)}`);
  await row(made.name);
  await snap('made-from-a-sentence');

  // 2. Rename it to a name with an apostrophe and an accent.
  await openRow(made.name);
  await p.fill('Routine name', NEW_NAME);
  await snap('renaming');
  await p.click('Save routine');
  await hubSays(`the routine named ${NEW_NAME}`, async () => hubRoutines().some((r) => r.name === NEW_NAME));
  await row(NEW_NAME);
  {
    const all = hubRoutines();
    expect(all.length === 1, `one routine after the rename, the hub lists ${JSON.stringify(all.map((r) => r.name))}`);
  }
  await snap('renamed');

  // 3. Reload: the same name, as typed, in the app and on the hub.
  await signIn();
  await openRoutines();
  await row(NEW_NAME);
  expect(!(await p.text()).includes(made.name) || made.name === NEW_NAME, `the old name ${made.name} is still shown`);
  await snap('reloaded');

  // 4. A sentence the hub can't run: its one-sentence reason, the same as the command line's.
  await describe(REFUSED);
  await p.waitText(REASON, 20000);
  await snap('refused-with-a-reason');
  const said = cli(['routines', 'add', REFUSED, '--yes']);
  expect(said.code !== 0, `totem routines add should refuse: ${said.out}`);
  expect(`${said.err}\n${said.out}`.includes(REASON), `totem says ${JSON.stringify(said.err || said.out)}, the app ${JSON.stringify(REASON)}`);
  await p.click('Apply');
  {
    const save = await p.find('Add routine', { role: 'button' });
    expect(save.disabled, 'Add routine is offered for a routine the hub would never run');
  }
  await p.waitText(REASON, 5000);
  expect(hubRoutines().length === 1, 'nothing more was saved');
  await snap('refused-not-saved');

  const errors = p.console.filter((line) => line.startsWith('exception') || line.startsWith('error'));
  expect(!errors.length, `the page logged errors:\n${errors.join('\n')}`);
  console.log('routines: every step passed');
} catch (err) {
  try {
    await p.screenshot(join(out, 'routines-failed.png'));
  } catch {}
  console.error(`FAILED at routines step ${step + 1}: ${err.message}`);
  process.exitCode = 1;
} finally {
  await close();
}
