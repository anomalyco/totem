// The rooms steps of the real-hub check: the app and the `totem` command, side by side on one
// real hub. Each step changes something in the app, waits for the hub to report it, and checks
// that the app, the hub and `totem --json` all say the same thing. real-hub-check.sh runs it on
// a fresh hub of its own:
//
//   node rooms.mjs <hub address> <access token file> <screenshot folder>
//
// with CHROME, TOTEM_CLI (the `totem` binary), FAMILY_TOKEN_FILE, GUEST_TOKEN_FILE and
// CHECK_HOME (the hub's HOME) set.
//
// Steps: add the in-hub switches (Helpers), see them under No room with the one-line notice,
// make a room from a device's row and move the device into it in one step, see the sidebar and
// Home follow, rename the room in Settings > Rooms, rename a device, reload and see it all
// kept, give the device its own name back, remove the room and see the device back in No
// room. Then the same hub with a family token (may move devices) and a guest token (refused
// with one plain sentence), in the app and from the command line.

import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { launch, Page } from './cdp.mjs';

const NOT_ALLOWED_APP = "This access token can't change rooms or device names. Ask the person who runs the hub.";
const NOT_ALLOWED_HUB = 'Your access does not allow changing rooms. Ask someone in the household with full access.';

export async function roomsFlow({ p, base, token, snap, expect, hubSays, cli: cliPath, familyToken, guestToken, home }) {
  async function hub(path, tok = token, init = {}) {
    const res = await fetch(base + path, { ...init, headers: { authorization: `Bearer ${tok}`, ...(init.headers ?? {}) } });
    const body = await res.text();
    return { status: res.status, json: body ? JSON.parse(body) : null };
  }
  // `totem` against the same hub, with `tok`.
  function cli(args, tok = token) {
    const run = spawnSync(cliPath, args, {
      env: { ...process.env, HOME: home, TOTEM_URL: base, TOTEM_TOKEN: tok },
      encoding: 'utf8',
    });
    return { code: run.status, out: run.stdout.trim(), err: run.stderr.trim() };
  }
  function cliJson(args, tok = token) {
    const run = cli(['--json', ...args], tok);
    expect(run.code === 0, `totem ${args.join(' ')} exited ${run.code}: ${run.err || run.out}`);
    return JSON.parse(run.out);
  }

  // The app's rail and Home, read from what it shows: every room in the rail, and the room each
  // device row sits under on Home (with All rooms selected).
  async function appHome() {
    await p.click('Home', { role: 'tab' });
    await p.click('All rooms');
    await p.settle();
    const items = await p.mirror();
    const start = items.findIndex((i) => i.role === 'button' && i.name === 'All rooms');
    const end = items.findIndex((i) => i.role === 'button' && i.name.startsWith('Switch home'));
    const rail = items.slice(start + 1, end).filter((i) => i.role === 'button').map((i) => i.name);
    const sections = new Set(rail);
    const placement = {};
    let section = null;
    const from = items.findIndex((i) => i.role === 'textbox' && i.name === 'Search home');
    for (let n = from + 1; n < items.length; n += 1) {
      const item = items[n];
      if (item.role !== 'p') continue;
      const next = items[n + 1];
      const isRow = next && next.role === 'button' && /^(Show|Hide) room and name for /.test(next.name);
      if (isRow) placement[item.name] = section;
      else if (sections.has(item.name)) section = item.name;
    }
    return { rail, placement, notice: items.some((i) => i.name.startsWith('None of your devices are in a room yet.')) };
  }

  // The app, the hub's own answers and `totem --json` agree on every room and on the room of
  // every device the app shows.
  async function allAgree(what) {
    const app = await appHome();
    const devices = cliJson(['devices']).devices;
    const rooms = cliJson(['rooms']).rooms;
    const hubDevices = (await hub('/v1/devices')).json.devices;
    const hubRooms = (await hub('/v1/rooms')).json.rooms;
    const names = (list) => JSON.stringify(list.map((r) => `${r.id}:${r.name}:${r.device_count}`));
    expect(names(rooms) === names(hubRooms), `${what}: totem lists rooms ${names(rooms)}, the hub ${names(hubRooms)}`);
    const railRooms = app.rail.filter((name) => name !== 'No room');
    expect(JSON.stringify(railRooms) === JSON.stringify(rooms.map((r) => r.name)),
      `${what}: the rail lists ${JSON.stringify(railRooms)}, totem ${JSON.stringify(rooms.map((r) => r.name))}`);
    for (const [name, room] of Object.entries(app.placement)) {
      const device = devices.find((d) => d.name === name);
      expect(device, `${what}: the app shows ${name}, totem does not list it`);
      const hubDevice = hubDevices.find((d) => d.id === device.id);
      const said = device.room ?? 'No room';
      expect(said === room, `${what}: the app shows ${name} in ${room}, totem says ${said}`);
      expect((hubDevice.room ?? 'No room') === said && hubDevice.name === device.name,
        `${what}: totem and the hub disagree about ${name}`);
    }
    for (const room of rooms) {
      const rows = Object.values(app.placement).filter((r) => r === room.name).length;
      expect(rows === room.device_count, `${what}: the app shows ${rows} devices in ${room.name}, totem counts ${room.device_count}`);
    }
    console.log(`    agree: ${what}: ${JSON.stringify(app.placement)} rooms ${JSON.stringify(rooms.map((r) => r.name))}`);
    return { app, devices, rooms };
  }

  // The row of the device named `name` on Home, opened to show its room and name.
  async function openRow(name) {
    await p.click('Home', { role: 'tab' });
    await p.click('All rooms');
    await p.settle();
    const items = await p.mirror();
    const at = items.findIndex((i, n) => i.role === 'p' && i.name === name
      && /^(Show|Hide) room and name for /.test(items[n + 1]?.name ?? ''));
    expect(at >= 0, `no row on Home for ${name}`);
    const toggle = items[at + 1];
    if (toggle.name.startsWith('Show')) await p.clickAt(toggle.x + toggle.w / 2, toggle.y + toggle.h / 2);
    await p.find(`Room and name for ${name}`, { role: 'group' });
  }
  // A field that takes focus as it opens; the app's own text field holds the typing.
  async function typeFocused(label, value) {
    await p.settle();
    const focused = await p.eval("document.activeElement && document.activeElement.getAttribute('aria-label')");
    expect(focused === label, `"${label}" should have the focus; ${JSON.stringify(focused)} has it`);
    await p.key('a', { modifiers: process.platform === 'darwin' ? 4 : 2 });
    await p.key('Backspace');
    await p.s.send('Input.insertText', { text: value });
    await p.frame();
  }
  async function signIn(tok) {
    await p.goto(`${base}/#token=${encodeURIComponent(tok)}`);
    // A link opened in a tab already running the app: the fragment is gone at once.
    await p.until("!location.href.includes('token=')", 'the sign-in link to leave the address bar', 2000);
    await p.eval('location.reload()');
    await p.until("document.querySelector('[data-rune-a11y]')", 'the app to start', 30000);
    await p.find('Settings', { role: 'tab', timeoutMs: 20000 });
    await p.settle();
  }
  const device = async (name, tok = token) =>
    ((await hub('/v1/devices', tok)).json.devices ?? []).find((d) => d.own_name === name);

  // 1. Helpers: two switches that live in the hub. Neither is in a room.
  await p.click('Settings', { role: 'tab' });
  await p.click('Integrations', { role: 'tab' });
  // The tab keeps the page it was on; the picker may still be open from the step before.
  await p.click('Back to Integrations', { timeoutMs: 2000 }).catch(() => {});
  await p.click('Add an integration');
  await p.click('Helpers');
  await p.fill('Name', 'Guest mode', { index: 0 });
  await p.click('Add another device');
  await p.settle();
  // The field that has the focus is not in the mirror, so the new one is the last listed.
  const nameFields = (await p.mirror()).filter((i) => i.role === 'textbox' && i.name === 'Name').length;
  await p.fill('Name', 'Porch light', { index: nameFields - 1 });
  await p.click('Add');
  await p.waitText('Helpers is added', 20000);
  await p.click('Done');
  await hubSays('the two switches', async () => (await device('Guest mode')) && (await device('Porch light')));
  {
    const guest = await device('Guest mode');
    expect(guest.room === null && guest.room_id === null && guest.room_source === null && guest.own_name === 'Guest mode',
      `a new switch should be in no room with its own name: ${JSON.stringify(guest)}`);
  }
  await p.click('Home', { role: 'tab' });
  await p.waitText('Porch light', 20000);
  {
    const { app } = await allAgree('Helpers added');
    expect(app.placement['Guest mode'] === 'No room' && app.placement['Porch light'] === 'No room',
      `the switches should be under No room: ${JSON.stringify(app.placement)}`);
    expect(app.notice, 'Home should say none of the devices are in a room yet');
  }
  await snap('helpers-in-no-room');

  // 2. From Guest mode's row: a new room, and the device moved into it, in one step.
  await openRow('Guest mode');
  await p.click('Move to room, now in No room');
  await p.click('New room');
  await typeFocused('New room name', 'Study');
  await snap('new-room-from-row');
  await p.click('Add and move');
  await p.waitText('Move to room, now in Study', 20000);
  await hubSays('Guest mode in Study', async () => (await device('Guest mode')).room_id === 'study');
  {
    const guest = await device('Guest mode');
    expect(guest.room === 'Study' && guest.room_source === 'assigned', `the hub says ${JSON.stringify(guest)}`);
  }
  await snap('created-and-moved');

  // 3. The rail and Home follow: Study with one device, the notice gone.
  {
    const { app } = await allAgree('Study made from a row');
    expect(JSON.stringify(app.rail) === JSON.stringify(['Study', 'No room']), `the rail lists ${JSON.stringify(app.rail)}`);
    expect(app.placement['Guest mode'] === 'Study' && app.placement['Porch light'] === 'No room', JSON.stringify(app.placement));
    expect(!app.notice, 'the "none in a room" line should go once a device is in a room');
  }
  await p.click('Study');
  await p.settle();
  await snap('sidebar-study');
  await p.click('All rooms');

  // 4. Settings > Rooms: rename Study to Library. The id stays.
  await p.click('Settings', { role: 'tab' });
  await p.click('Rooms', { role: 'tab' });
  await p.find('Rename Study', { role: 'button', timeoutMs: 20000 });
  await snap('settings');
  await p.click('Rename Study');
  await typeFocused('New name for Study', 'Library');
  await p.click('Save');
  await p.find('Rename Library', { role: 'button', timeoutMs: 20000 });
  await hubSays('the room renamed', async () =>
    ((await hub('/v1/rooms')).json.rooms ?? []).some((r) => r.id === 'study' && r.name === 'Library'));
  await snap('renamed-in-settings');
  {
    const { app } = await allAgree('Study renamed to Library');
    expect(app.placement['Guest mode'] === 'Library', JSON.stringify(app.placement));
  }
  const renamedCli = cli(['rooms']);
  expect(renamedCli.code === 0 && renamedCli.out.includes('Library'), `totem rooms says ${renamedCli.out}`);

  // 5. Rename Guest mode to Visitors from its row.
  await openRow('Guest mode');
  await p.click('Rename Guest mode');
  await typeFocused('New name for Guest mode', 'Visitors');
  await p.click('Save');
  await hubSays('the device renamed', async () => (await device('Guest mode')).name === 'Visitors');
  await p.find('Room and name for Visitors', { role: 'group', timeoutMs: 20000 });
  await snap('device-renamed');
  await allAgree('Guest mode renamed to Visitors');
  {
    const said = cliJson(['devices']).devices.find((d) => d.name === 'Visitors');
    expect(said && said.own_name === 'Guest mode', `totem says ${JSON.stringify(said)}`);
  }

  // 6. Reload: the room, the move and the name are the hub's, so all of it is still there.
  await p.goto(`${base}/`);
  await p.eval('location.reload()');
  await p.until("document.querySelector('[data-rune-a11y]')", 'the app to start again', 30000);
  await p.find('Settings', { role: 'tab', timeoutMs: 20000 });
  await p.waitText('Visitors', 20000);
  {
    const { app } = await allAgree('after a reload');
    expect(app.placement.Visitors === 'Library' && JSON.stringify(app.rail) === JSON.stringify(['Library', 'No room']),
      `after a reload the app shows ${JSON.stringify(app)}`);
  }
  await snap('after-reload');

  // 7. Its own name back.
  await openRow('Visitors');
  await p.click('Restore its own name, Guest mode');
  await hubSays('the own name restored', async () => (await device('Guest mode')).name === 'Guest mode');
  await p.find('Room and name for Guest mode', { role: 'group', timeoutMs: 20000 });
  await snap('device-name-restored');
  await allAgree('own name restored');

  // 8. Remove Library: Guest mode goes back to No room, explicitly, and stays there.
  await p.click('Settings', { role: 'tab' });
  await p.click('Rooms', { role: 'tab' });
  await p.click('Remove Library');
  await p.waitText('Its 1 device goes back to No room.', 5000);
  await snap('remove-confirm');
  await p.clickLast('Remove');
  await hubSays('the room removed', async () => ((await hub('/v1/rooms')).json.rooms ?? []).length === 0);
  {
    const guest = await device('Guest mode');
    expect(guest.room === null && guest.room_id === null && guest.room_source === 'assigned',
      `a device whose room was removed is explicitly in no room: ${JSON.stringify(guest)}`);
    const { app } = await allAgree('Library removed');
    expect(app.placement['Guest mode'] === 'No room' && JSON.stringify(app.rail) === JSON.stringify(['No room']),
      JSON.stringify(app));
  }
  await snap('removed');

  // 9. A family token may move devices: in the app, and from the command line.
  const office = cli(['rooms', 'add', 'Office'], familyToken);
  expect(office.code === 0, `family could not add a room: ${office.err || office.out}`);
  await signIn(familyToken);
  await openRow('Guest mode');
  await p.click('Move to room, now in No room');
  await p.click('Office', { role: 'radio' });
  await hubSays('Guest mode in Office, moved by family', async () => (await device('Guest mode', familyToken)).room_id === 'office');
  await p.waitText('Move to room, now in Office', 20000);
  await snap('family-moved');
  const familyMove = cli(['devices', 'move', 'porch', 'light', '--to', 'Office'], familyToken);
  expect(familyMove.code === 0 && familyMove.out === 'Moved Porch light to Office.', `family from totem: ${familyMove.code} ${familyMove.out} ${familyMove.err}`);
  await allAgree('family moved both');

  // 10. A guest token sees rooms and is refused, with one plain sentence each.
  await signIn(guestToken);
  await openRow('Guest mode');
  await p.click('Move to room, now in Office');
  await p.click('No room', { role: 'radio' });
  await p.waitText(NOT_ALLOWED_APP, 20000);
  await p.waitText('Guest mode stayed in Office.', 5000);
  expect((await device('Guest mode')).room_id === 'office', 'the guest moved the device');
  expect(!(await p.text()).includes("didn't change"), 'signing in as a guest raises a "didn\'t change" banner');
  await snap('guest-refused');
  const guestMove = cli(['devices', 'move', 'guest', 'mode', '--no-room'], guestToken);
  expect(guestMove.code === 4 && guestMove.err === NOT_ALLOWED_HUB,
    `guest from totem: exit ${guestMove.code}, said ${JSON.stringify(guestMove.err || guestMove.out)}`);
  const guestList = cli(['devices'], guestToken);
  expect(guestList.code === 0 && /Office\s+Guest mode/.test(guestList.out), `a guest lists: ${guestList.out}`);
  console.log(`    guest from totem: exit 4, "${guestMove.err}"`);

  // Back to the hub's own token for the steps after this one.
  await signIn(token);
}

// Run on its own: sign in with the hub's token and go through every rooms step.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [base, tokenFile, out] = process.argv.slice(2);
  const need = ['CHROME', 'TOTEM_CLI', 'FAMILY_TOKEN_FILE', 'GUEST_TOKEN_FILE', 'CHECK_HOME'];
  if (!base || !tokenFile || !out || need.some((name) => !process.env[name])) {
    console.error(`Usage: ${need.map((n) => `${n}=...`).join(' ')} node rooms.mjs <hub address> <token file> <screenshot folder>`);
    process.exit(2);
  }
  const read = (file) => readFileSync(file, 'utf8').trim();
  const token = read(tokenFile);
  const { session, close } = await launch(process.env.CHROME);
  const p = new Page(session);
  let step = 0;
  const snap = async (name) => {
    step += 1;
    const file = `rooms-${String(step).padStart(2, '0')}-${name}.png`;
    await p.screenshot(join(out, file));
    console.log(`ok  ${file}`);
  };
  const expect = (cond, message) => { if (!cond) throw new Error(message); };
  const hubSays = async (what, check, timeoutMs = 20000) => {
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      if (await check()) return;
      await p.frame();
    }
    throw new Error(`the hub does not report ${what}`);
  };
  try {
    await p.goto(`${base}/#token=${encodeURIComponent(token)}`);
    await p.until("document.querySelector('[data-rune-a11y]')", 'the app to start', 30000);
    await p.find('Settings', { role: 'tab', timeoutMs: 20000 });
    await roomsFlow({
      p, base, token, snap, expect, hubSays,
      cli: process.env.TOTEM_CLI,
      familyToken: read(process.env.FAMILY_TOKEN_FILE),
      guestToken: read(process.env.GUEST_TOKEN_FILE),
      home: process.env.CHECK_HOME,
    });
    console.log(`\nAll rooms steps passed. ${step} screenshots in ${out}`);
  } catch (error) {
    await snap('failed').catch(() => {});
    console.error(`\nFAILED at rooms step ${step + 1}: ${error.message}`);
    if (p.console.length) console.error(`Browser console:\n${p.console.slice(-20).join('\n')}`);
    process.exitCode = 1;
  } finally {
    await close();
  }
}
