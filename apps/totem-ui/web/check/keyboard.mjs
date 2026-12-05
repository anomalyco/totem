// Keyboard and screen-reader basics of the web build, on a real hub that already has rooms,
// devices, routines and scenes (real-hub-check.sh runs it after names.mjs, on the same hub):
//
//   node keyboard.mjs <hub address> <access token file> <screenshot folder>
//
// with CHROME set. On every screen it walks the accessibility mirror and the Tab order and
// lists what is missing: a control with no name, a control Tab never reaches, two controls a
// screen reader can't tell apart. Then: Tab shows a focus ring, Return and Space press the
// focused control, and Escape closes the routine builder and takes back a first Remove press.
//
// Keyboard focus lives on the canvas; Rune mirrors the focused control onto the canvas's
// `aria-activedescendant` proxy with its role and name, which is what a screen reader hears.

import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { launch, Page } from './cdp.mjs';

const [base, tokenFile, out] = process.argv.slice(2);
if (!base || !tokenFile || !out || !process.env.CHROME) {
  console.error('Usage: CHROME=<chrome> node keyboard.mjs <hub address> <token file> <screenshot folder>');
  process.exit(2);
}
const token = readFileSync(tokenFile, 'utf8').trim();
const CONTROLS = ['button', 'switch', 'checkbox', 'textbox', 'textarea', 'combobox', 'option', 'tab', 'link', 'a', 'radio', 'slider', 'menuitem', 'spinbutton', 'searchbox'];
// A text field is a textarea in the mirror and a textbox on the focus proxy.
const role = (r) => (r === 'textarea' ? 'textbox' : r);

const { session, close } = await launch(process.env.CHROME);
const p = new Page(session);
let step = 0;
const problems = [];
async function snap(name) {
  step += 1;
  const file = `keyboard-${String(step).padStart(2, '0')}-${name}.png`;
  await p.screenshot(join(out, file));
  console.log(`ok  ${file}`);
}
function expect(cond, message) {
  if (!cond) throw new Error(message);
}
const focused = () => p.eval(`(() => {
  let e = document.activeElement;
  if (!e || e === document.body) return null;
  const id = e.getAttribute('aria-activedescendant');
  if (id) e = document.getElementById(id) || e;
  const r = e.getAttribute('role') || e.tagName.toLowerCase();
  return (r === 'textarea' || r === 'input' ? 'textbox' : r) + ':' + (e.getAttribute('aria-label') || '');
})()`);
async function key(name, code = name, text = undefined, vk = undefined) {
  await p.s.send('Input.dispatchKeyEvent', { type: 'keyDown', key: name, code, text, windowsVirtualKeyCode: vk });
  await p.s.send('Input.dispatchKeyEvent', { type: 'keyUp', key: name, code, windowsVirtualKeyCode: vk });
  await p.frame();
}
const enter = () => key('Enter', 'Enter', '\r', 13);
const space = () => key(' ', 'Space', ' ', 32);
async function tabTo(name, max = 200) {
  for (let i = 0; i < max; i += 1) {
    await p.key('Tab');
    if ((await focused()) === name) return;
  }
  throw new Error(`Tab never reaches ${name}`);
}

// One screen: every control has a name, Tab reaches each one, and no two share a name.
async function walk(screen, { duplicatesAllowed = false } = {}) {
  await p.settle();
  const items = await p.mirror();
  const controls = items.filter((i) => CONTROLS.includes(i.role));
  for (const c of controls.filter((i) => !i.name)) problems.push(`${screen}: a ${c.role} with no name at ${Math.round(c.x)},${Math.round(c.y)}`);
  if (!duplicatesAllowed) {
    const seen = new Map();
    for (const c of controls) {
      const k = `${role(c.role)}:${c.name}`;
      seen.set(k, (seen.get(k) ?? 0) + 1);
    }
    // A tab is heard with its tab list ("Routines, tab, Routines views"), so Routines in the
    // rail and Routines among its views are told apart.
    for (const [k, n] of seen) if (n > 1 && !k.startsWith('tab:')) problems.push(`${screen}: ${n} controls named ${JSON.stringify(k)}`);
  }
  // Tab from the top of the page all the way round.
  const order = [];
  await p.clickAt(4, 600);
  for (let n = 0; n < 300; n += 1) {
    await p.key('Tab');
    const f = await focused();
    if (f && order.length > 2 && f === order[0]) break;
    if (f) order.push(f);
  }
  const left = new Map();
  for (const k of order) left.set(k, (left.get(k) ?? 0) + 1);
  for (const c of controls.filter((i) => !i.disabled && i.name)) {
    const k = `${role(c.role)}:${c.name}`;
    if (left.get(k)) left.set(k, left.get(k) - 1);
    else problems.push(`${screen}: Tab never reaches ${k}`);
  }
  writeFileSync(join(out, `keyboard-order-${screen}.txt`), order.join('\n'));
  console.log(`    ${screen}: ${controls.length} controls, ${order.length} Tab stops`);
}

try {
  await p.goto(`${base}/#token=${encodeURIComponent(token)}`);
  await p.find('Settings', { role: 'tab', timeoutMs: 30000 });
  await p.click('All rooms');
  await p.settle();

  // 1. Every screen.
  await walk('home');
  const row = (await p.mirror()).find((i) => i.role === 'button' && i.name.startsWith('Show room and name for '));
  expect(row, 'no row on Home has a details button');
  await p.clickAt(row.x + row.w / 2, row.y + row.h / 2);
  await walk('home-row-open');
  await p.click('Activity', { role: 'tab' });
  // Events repeat (a device turned off twice in a minute), so their rows may share a name.
  await walk('activity', { duplicatesAllowed: true });
  await p.click('Routines', { role: 'tab' });
  await walk('routines');
  await p.click('New routine');
  await walk('routine-builder');
  await p.click('Close routine builder');
  await p.click('Scenes', { role: 'tab' });
  await walk('scenes');
  await p.click('Settings', { role: 'tab' });
  await p.click('Integrations', { role: 'tab' });
  await walk('settings-integrations');
  await p.click('Helpers, Working');
  await walk('integration-details');
  await p.click('Back to Integrations');
  await p.click('Add an integration');
  await walk('add-integration');
  await p.click('Back to Integrations');
  for (const tab of ['Rooms', 'General', 'About']) {
    await p.click(tab, { role: 'tab' });
    await walk(`settings-${tab.toLowerCase()}`);
  }
  await snap('walked');

  // 2. Tab shows where focus is: the Activity tab's pixels change when it takes focus.
  await p.click('Home', { role: 'tab' });
  await p.settle();
  const activity = await p.find('Activity', { role: 'tab' });
  const clip = { x: activity.x - 6, y: activity.y - 6, width: activity.w + 12, height: activity.h + 12, scale: 1 };
  const before = (await p.s.send('Page.captureScreenshot', { format: 'png', clip })).data;
  await p.clickAt(4, 600);
  await tabTo('tab:Activity');
  await p.settle();
  const after = (await p.s.send('Page.captureScreenshot', { format: 'png', clip })).data;
  expect(before !== after, 'the Activity tab looks the same with and without keyboard focus');
  await snap('focus-ring');

  // 3. Return presses the focused tab; Space presses the focused switch.
  await enter();
  await p.find('Search activity', { timeoutMs: 5000 }).catch(() => { throw new Error('Return on the Activity tab did not open Activity'); });
  await p.click('Home', { role: 'tab' });
  await p.settle();
  const sw = (await p.mirror()).find((i) => i.role === 'switch');
  await p.clickAt(4, 600);
  await tabTo(`switch:${sw.name}`);
  await space();
  {
    const end = Date.now() + 10000;
    while ((await p.find(sw.name, { role: 'switch' })).checked === sw.checked) {
      expect(Date.now() < end, `Space on ${sw.name} did not turn it`);
      await p.frame();
    }
  }

  // 4. Escape closes the routine builder, and takes back a room's first Remove press.
  await p.click('Routines', { role: 'tab' });
  await p.click('Routines', { role: 'tab', index: 1 });
  await p.click('New routine');
  await p.find('Close routine builder', { role: 'button' });
  await key('Escape', 'Escape', undefined, 27);
  await p.settle();
  expect(!(await p.text()).includes('Close routine builder'), 'Escape leaves the routine builder open');
  await p.click('Settings', { role: 'tab' });
  await p.click('Rooms', { role: 'tab' });
  const remove = (await p.mirror()).find((i) => i.role === 'button' && i.name.startsWith('Remove '));
  await p.clickAt(remove.x + remove.w / 2, remove.y + remove.h / 2);
  await p.waitText('Cancel removing', 5000);
  await key('Escape', 'Escape', undefined, 27);
  await p.settle();
  expect(!(await p.text()).includes('Cancel removing'), 'Escape leaves a room\'s Remove confirm open');
  await snap('escape');

  expect(!problems.length, `Keyboard and screen-reader gaps:\n  ${problems.join('\n  ')}`);
  console.log('keyboard: every step passed');
} catch (err) {
  try {
    await p.screenshot(join(out, 'keyboard-failed.png'));
  } catch {}
  console.error(`FAILED at keyboard step ${step + 1}: ${err.message}`);
  if (problems.length && !err.message.includes('gaps')) console.error(`Also:\n  ${problems.join('\n  ')}`);
  process.exitCode = 1;
} finally {
  await close();
}
