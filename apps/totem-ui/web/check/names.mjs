// Names in any language, on a real hub of their own: devices, rooms, routines and scenes named
// with an apostrophe, accents, Arabic, Chinese and emoji, a 40-character name, and two devices
// called the same in different rooms. Then the same hub through a guest's token. real-hub-check.sh
// runs it:
//
//   node names.mjs <hub address> <access token file> <screenshot folder>
//
// with CHROME, TOTEM_CLI (the `totem` binary), GUEST_TOKEN_FILE and CHECK_HOME (the hub's HOME)
// set.
//
// Checks: every name is shown exactly as typed, on Home, in the rail, in search, in routines
// and scenes; Arabic text keeps the row's layout (drawn from the left like every other name,
// see ink.mjs); a long name keeps its row's switch in place; two devices with one name can be
// told apart by a screen reader; a routine says which device it changes by its name. A guest is
// offered nothing it can't do, and a change the hub refuses says so in one sentence.

import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { launch, Page } from './cdp.mjs';
import { inkSpan } from './ink.mjs';

const [base, tokenFile, out] = process.argv.slice(2);
const need = ['CHROME', 'TOTEM_CLI', 'GUEST_TOKEN_FILE', 'CHECK_HOME'];
if (!base || !tokenFile || !out || need.some((name) => !process.env[name])) {
  console.error(`Usage: ${need.map((n) => `${n}=...`).join(' ')} node names.mjs <hub address> <token file> <screenshot folder>`);
  process.exit(2);
}
const token = readFileSync(tokenFile, 'utf8').trim();
const guestToken = readFileSync(process.env.GUEST_TOKEN_FILE, 'utf8').trim();

const FORTY = 'Reading lamp by the big window upstairs!';
const ARABIC_ROOM = 'غرفة المعيشة';
const ARABIC_DEVICE = 'مصباح غرفة النوم';
const SWITCHES = ["Jo's lamp", 'Café d’Été', ARABIC_DEVICE, '客厅灯', 'Night light 🌙', FORTY, 'Lamp', 'Desk light'];
const ROOMS = ["Jo's room", 'Salle à manger', ARABIC_ROOM, '客厅', '🎮 Game room', 'Kitchen', 'Den'];
const PLACES = { "Jo's lamp": "Jo's room", 'Café d’Été': 'Salle à manger', [ARABIC_DEVICE]: ARABIC_ROOM, '客厅灯': '客厅', 'Night light 🌙': '🎮 Game room', Lamp: 'Kitchen', 'Desk light': 'Den' };
const SCENES = ['Soirée d’été 🌅', 'مساء الخير', '电影之夜'];
const ROUTINES_NOT_ALLOWED = "This access token can't see or change routines. Ask the person who runs the hub.";

async function hub(path, init = {}, tok = token) {
  const res = await fetch(base + path, {
    ...init,
    headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/json', ...(init.headers ?? {}) },
  });
  const body = await res.text();
  return { status: res.status, json: body ? JSON.parse(body) : null };
}
function cli(args) {
  const run = spawnSync(process.env.TOTEM_CLI, args, {
    env: { ...process.env, HOME: process.env.CHECK_HOME, TOTEM_URL: base, TOTEM_TOKEN: token },
    encoding: 'utf8',
  });
  if (run.status !== 0) throw new Error(`totem ${args.join(' ')} exited ${run.status}: ${run.stderr || run.stdout}`);
  return run.stdout.trim();
}
function expect(cond, message) {
  if (!cond) throw new Error(message);
}
async function hubSays(what, check, timeoutMs = 20000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    if (await check()) return;
    await p.frame();
  }
  throw new Error(`The hub never showed ${what}`);
}

const { session, close } = await launch(process.env.CHROME);
const p = new Page(session);
let step = 0;
async function snap(name) {
  step += 1;
  const file = `names-${String(step).padStart(2, '0')}-${name}.png`;
  await p.screenshot(join(out, file));
  console.log(`ok  ${file}`);
}
async function signIn(tok) {
  await p.goto(`${base}/#token=${encodeURIComponent(tok)}`);
  await p.until("!location.href.includes('token=')", 'the sign-in link to leave the address bar', 5000);
  await p.eval('location.reload()');
  await p.until("document.querySelector('[data-rune-a11y]')", 'the app to start', 30000);
  await p.find('Settings', { role: 'tab', timeoutMs: 20000 });
  await p.settle();
}
async function search(query) {
  await p.fill('Search home', query);
  await p.settle();
  const items = await p.mirror();
  // Blur the field so the next search finds it in the mirror again.
  await p.key('Tab');
  return items;
}
const rowNames = (items) => items.filter((i, n) => i.role === 'p' && /^(Show|Hide) /.test(items[n + 1]?.name ?? '')).map((i) => i.name);

try {
  // 0. The hub: switches named as typed, rooms, each switch in its room, Desk light renamed to
  //    Lamp (so Kitchen and Den each have a Lamp), two routines and three scenes.
  expect([...FORTY].length === 40, `the long name has ${[...FORTY].length} characters`);
  const added = await hub('/v1/integrations/helpers', { method: 'POST', body: JSON.stringify({ values: { switches: SWITCHES.map((name) => ({ name })) } }) });
  expect(added.status === 201, `adding Helpers: ${added.status} ${JSON.stringify(added.json)}`);
  await hubSays('every switch under its name', async () => {
    const names = ((await hub('/v1/devices')).json.devices ?? []).map((d) => d.own_name);
    return SWITCHES.every((name) => names.includes(name));
  });
  const roomIds = {};
  for (const name of ROOMS) {
    const made = await hub('/v1/rooms', { method: 'POST', body: JSON.stringify({ name }) });
    expect(made.status === 201 && made.json.room.name === name, `adding the room ${name}: ${made.status} ${JSON.stringify(made.json)}`);
    roomIds[name] = made.json.room.id;
  }
  const devices = (await hub('/v1/devices')).json.devices;
  const idOf = (name) => devices.find((d) => d.own_name === name).id;
  for (const [device, room] of Object.entries(PLACES)) {
    const moved = await hub(`/v1/devices/${idOf(device)}/room`, { method: 'PUT', body: JSON.stringify({ room: roomIds[room] }) });
    expect(moved.status === 200, `moving ${device}: ${moved.status} ${JSON.stringify(moved.json)}`);
  }
  const renamed = await hub(`/v1/devices/${idOf('Desk light')}`, { method: 'PATCH', body: JSON.stringify({ name: 'Lamp' }) });
  expect(renamed.status === 200 && renamed.json.device.name === 'Lamp', `renaming Desk light: ${JSON.stringify(renamed.json)}`);
  cli(['routines', 'add', "At 7am, turn on Jo's lamp", '--name', "Jo's morning ☀️", '--yes']);
  cli(['routines', 'add', 'At 8pm, turn on 客厅灯', '--name', 'Evening', '--yes']);
  for (const scene of SCENES) cli(['scenes', 'save', scene]);

  // 1. Home: every room and device as typed, rooms in the hub's order.
  await signIn(token);
  await p.click('All rooms');
  await p.settle();
  for (const name of [...SWITCHES.filter((n) => n !== 'Desk light'), ...ROOMS]) await p.find(name, { timeoutMs: 20000 });
  {
    const items = await p.mirror();
    const rail = items.slice(items.findIndex((i) => i.name === 'All rooms') + 1, items.findIndex((i) => i.name.startsWith('Switch home')))
      .filter((i) => i.role === 'button').map((i) => i.name).filter((n) => n !== 'No room');
    const hubRooms = (await hub('/v1/rooms')).json.rooms.map((r) => r.name);
    expect(JSON.stringify(rail) === JSON.stringify(hubRooms), `the rail lists ${JSON.stringify(rail)}, the hub ${JSON.stringify(hubRooms)}`);
  }
  await snap('home-every-language');

  // 2. Right-to-left text keeps the row's layout: an Arabic room's heading and its rail entry
  //    are drawn from the left, as every other name is.
  {
    const items = await p.mirror();
    const heading = (name) => items.find((i) => i.role === 'p' && i.name === name && i.w > 200);
    const railEntry = (name) => items.find((i) => i.role === 'button' && i.name === name && i.x < 100);
    for (const [what, find] of [['heading', heading], ['rail entry', railEntry]]) {
      const latin = find('Kitchen');
      const arabic = find(ARABIC_ROOM);
      expect(latin && arabic, `no ${what} for Kitchen or ${ARABIC_ROOM}`);
      const [latinStart] = await inkSpan(p, latin);
      const [arabicStart] = await inkSpan(p, arabic);
      expect(Math.abs((arabicStart - arabic.x) - (latinStart - latin.x)) <= 6,
        `the ${what} ${ARABIC_ROOM} is drawn from ${arabicStart - arabic.x}px into its box, Kitchen from ${latinStart - latin.x}px`);
    }
    // Every switch in a column sits at the same place, whatever the name beside it.
    const switches = items.filter((i) => i.role === 'switch');
    const columns = new Map();
    for (const s of switches) {
      const col = Math.round(s.x / 100);
      columns.set(col, [...(columns.get(col) ?? []), s]);
    }
    for (const [, list] of columns) {
      const xs = new Set(list.map((s) => Math.round(s.x)));
      expect(xs.size === 1, `switches in one column sit at ${[...xs].join(', ')}: ${list.map((s) => s.name).join(', ')}`);
    }
    const long = switches.find((s) => s.name.includes(FORTY));
    expect(long, `the ${FORTY.length}-character name's switch is not named after it`);
  }

  // 3. Two devices called Lamp: each under its own room, and a screen reader can tell their
  //    switches apart.
  {
    const items = await p.mirror();
    const lamps = items.filter((i) => i.role === 'switch' && /Lamp/.test(i.name) && !i.name.includes("Jo's"));
    expect(lamps.length === 2, `two Lamp switches expected, found ${JSON.stringify(lamps.map((l) => l.name))}`);
    expect(lamps[0].name !== lamps[1].name, `the two Lamp switches are both named ${JSON.stringify(lamps[0].name)}`);
    for (const room of ['Kitchen', 'Den']) {
      expect(lamps.some((l) => l.name.includes(room)), `neither Lamp switch says it is in ${room}: ${JSON.stringify(lamps.map((l) => l.name))}`);
    }
  }

  // 4. Search finds names in every language, with or without accents.
  for (const [query, expected] of [['客厅', ['客厅灯']], ['cafe', ['Café d’Été']], ['مصباح', [ARABIC_DEVICE]], ['🌙', ['Night light 🌙']], ["jo's", ["Jo's lamp"]], ['lamp', ['Lamp', 'Lamp', "Jo's lamp", FORTY]], ['ÉTÉ', ['Café d’Été']]]) {
    const found = rowNames(await search(query));
    expect(JSON.stringify([...found].sort()) === JSON.stringify([...expected].sort()), `searching ${query} shows ${JSON.stringify(found)}`);
  }
  await search('');
  await snap('search');

  // 5. Routines name the devices they change as the devices are named.
  await p.click('Routines', { role: 'tab' });
  await p.settle();
  for (const [name, does] of [["Jo's morning ☀️", "Jo's lamp"], ['Evening', '客厅灯']]) {
    const row = await p.find(`Edit ${name}`, { timeoutMs: 20000 });
    expect(row.description.includes(does), `the routine ${name} is described as ${JSON.stringify(row.description)}`);
  }
  await snap('routines');

  // 6. Scenes keep their names.
  await p.click('Scenes', { role: 'tab' });
  await p.settle();
  for (const scene of SCENES) await p.find(scene, { exact: false, timeoutMs: 20000 });
  await snap('scenes');

  // 7. A guest: Routines and Scenes say once that this token can't see them and offer nothing;
  //    Integrations doesn't claim there are none; renaming a room is refused in one sentence.
  await signIn(guestToken);
  await p.click('Routines', { role: 'tab' });
  await p.waitText(ROUTINES_NOT_ALLOWED, 20000);
  for (const tab of ['Routines', 'Scenes']) {
    await p.click(tab, { role: 'tab', index: tab === 'Routines' ? 1 : 0 });
    await p.settle();
    const said = await p.text();
    for (const absent of ['New routine', 'New scene', 'No routines yet', 'No scenes yet', 'Loading from your hub']) {
      expect(!said.split('\n').includes(absent), `${tab}: a guest is shown ${absent}`);
    }
  }
  await snap('guest-routines');
  await p.click('Settings', { role: 'tab' });
  await p.click('Integrations', { role: 'tab' });
  await p.settle();
  {
    const add = await p.find('Add an integration', { role: 'button' });
    expect(add.disabled, 'a guest may press Add an integration');
    expect(!(await p.text()).includes('No integrations yet'), 'a guest is told the hub has no integrations');
  }
  await p.click('Rooms', { role: 'tab' });
  await p.click('Rename Kitchen');
  await p.settle();
  await p.key('a', { modifiers: process.platform === 'darwin' ? 4 : 2 });
  await p.s.send('Input.insertText', { text: 'Cuisine' });
  await p.click('Save');
  await p.waitText("This access token can't change rooms or device names. Ask the person who runs the hub.", 20000);
  expect((await hub('/v1/rooms')).json.rooms.some((r) => r.name === 'Kitchen'), 'the guest renamed Kitchen');
  await snap('guest-refused');

  const errors = p.console.filter((line) => line.startsWith('exception') || line.startsWith('error'));
  expect(!errors.length, `the page logged errors:\n${errors.join('\n')}`);
  console.log('names: every step passed');
} catch (err) {
  try {
    await p.screenshot(join(out, 'names-failed.png'));
  } catch {}
  console.error(`FAILED at names step ${step + 1}: ${err.message}`);
  if (p.console.length) console.error(`Browser console:\n${p.console.slice(-10).join('\n')}`);
  process.exitCode = 1;
} finally {
  await close();
}
