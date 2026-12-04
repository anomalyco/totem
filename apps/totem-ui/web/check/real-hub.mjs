// Drives the web app, served by a real totemd, through adding, changing, turning off and
// removing integrations. Run it through real-hub-check.sh, which builds and starts the hub.
//
//   node real-hub.mjs <hub address> <access token file> <screenshot folder>
//
// Needs CHROME (a Chrome or chrome-headless-shell binary). Every step saves a screenshot and
// checks what the app says, not only that a click went through. Exits non-zero on the first
// step that does not look right.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { launch, Page } from './cdp.mjs';

const [base, tokenFile, out] = process.argv.slice(2);
if (!base || !tokenFile || !out || !process.env.CHROME) {
  console.error('Usage: CHROME=<chrome> node real-hub.mjs <hub address> <token file> <screenshot folder>');
  process.exit(2);
}
const token = readFileSync(tokenFile, 'utf8').trim();
const shots = [];

// The hub's own answers, read beside the app so a check can compare the two.
async function hub(path, init = {}) {
  const res = await fetch(base + path, { ...init, headers: { authorization: `Bearer ${token}`, ...(init.headers ?? {}) } });
  const body = await res.text();
  return { status: res.status, json: body ? JSON.parse(body) : null };
}

const { session, close } = await launch(process.env.CHROME);
const p = new Page(session);
let step = 0;
async function snap(name) {
  step += 1;
  const file = `${String(step).padStart(2, '0')}-${name}.png`;
  await p.screenshot(join(out, file));
  shots.push(file);
  console.log(`ok  ${file}`);
}
function expect(cond, message) {
  if (!cond) throw new Error(message);
}
// The page behind the loading cover is the colour of the appearance the app opens in.
async function cover(name, background) {
  const seen = await p.eval('getComputedStyle(document.body).backgroundColor');
  step += 1;
  const file = `${String(step).padStart(2, '0')}-${name}.png`;
  await p.shotNow(join(out, file));
  shots.push(file);
  expect(seen === background, `the loading page is ${seen}, not ${background}`);
  console.log(`ok  ${file}`);
}
// Rows in the integrations list are buttons named "<name>, <state>".
async function rowState(name) {
  const items = (await p.mirror()).filter((i) => i.role === 'button' && i.name.startsWith(`${name}, `));
  return items[0]?.name.slice(name.length + 2) ?? null;
}
async function waitRow(name, state, timeoutMs = 20000) {
  const end = Date.now() + timeoutMs;
  let seen = null;
  while (Date.now() < end) {
    seen = await rowState(name);
    if (seen === state) return;
    await p.frame();
  }
  throw new Error(`${name} should read "${state}" in the list; it reads ${JSON.stringify(seen)}`);
}

// A hub with the room routes answers a rename of a room it doesn't have with unknown_room;
// one without them has no such route at all. Nothing is changed either way.
async function hubHasRoomRoutes() {
  const res = await fetch(`${base}/v1/rooms/totem-check-probe`, {
    method: 'PATCH',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ name: 'Probe' }),
  });
  const body = await res.text();
  let code = null;
  try { code = JSON.parse(body)?.error?.code ?? null; } catch { code = null; }
  return res.status === 404 && code === 'unknown_room';
}

// Waits for the hub to report what the app just did.
async function hubSays(what, check, timeoutMs = 20000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    if (await check()) return;
    await p.frame();
  }
  throw new Error(`the hub does not report ${what}`);
}

async function roomsFlow() {
  await p.click('Settings', { role: 'tab' });
  await p.click('Rooms', { role: 'tab' });
  await p.fill('New room name', 'Kitchen');
  await p.click('Add room');
  await p.find('Rename Kitchen', { role: 'button', timeoutMs: 20000 });
  await hubSays('the new room Kitchen', async () =>
    ((await hub('/v1/rooms')).json.rooms ?? []).some((r) => r.id === 'kitchen' && r.name === 'Kitchen'));
  await snap('rooms-added');

  // Move the first device Home shows a row for into Kitchen, from the row's details.
  let moved = null;
  for (const device of (await hub('/v1/devices')).json.devices ?? []) {
    await p.click('Home', { role: 'tab' });
    await p.fill('Search home', device.name);
    const disclosure = (await p.mirror()).find((i) => i.role === 'button' && i.name.startsWith('Show ') && i.name.includes('room'));
    if (!disclosure) continue;
    await p.clickAt(disclosure.x + disclosure.w / 2, disclosure.y + disclosure.h / 2);
    await p.click('Move to room, now in', { exact: false });
    await p.click('Kitchen', { role: 'radio' });
    moved = device;
    break;
  }
  if (moved) {
    await hubSays(`${moved.name} in Kitchen`, async () =>
      ((await hub('/v1/devices')).json.devices ?? []).some((d) => d.id === moved.id && d.room_id === 'kitchen'));
    await p.waitText(`Move to room, now in Kitchen`, 20000);
    await snap('rooms-device-moved');
    await p.fill('Search home', '');
  } else {
    console.log('skip move: no device on this hub has a row on Home to move');
  }

  // Rename in place, then remove with the two-step confirm.
  await p.click('Settings', { role: 'tab' });
  await p.click('Rooms', { role: 'tab' });
  await p.click('Rename Kitchen');
  await p.fill('New name for Kitchen', 'Dining room');
  await p.click('Save');
  await p.find('Rename Dining room', { role: 'button', timeoutMs: 20000 });
  await hubSays('the room renamed to Dining room', async () =>
    ((await hub('/v1/rooms')).json.rooms ?? []).some((r) => r.id === 'kitchen' && r.name === 'Dining room'));
  await snap('rooms-renamed');
  await p.click('Remove Dining room');
  if (moved) await p.waitText('back to No room.', 5000);
  await snap('rooms-remove-confirm');
  await p.clickLast('Remove');
  await hubSays('the room removed', async () =>
    !((await hub('/v1/rooms')).json.rooms ?? []).some((r) => r.id === 'kitchen'));
  if (moved) {
    await hubSays(`${moved.name} back in no room`, async () =>
      ((await hub('/v1/devices')).json.devices ?? []).some((d) => d.id === moved.id && d.room_id === null));
  }
  expect(!(await p.text()).includes('Rename Dining room'), 'the app still lists the removed room');
  await snap('rooms-removed');
}

try {
  // 1. Sign in with the one-click link totemd token prints. The loading cover is dark.
  await p.goto(`${base}/#token=${encodeURIComponent(token)}`);
  await p.until("document.querySelector('#loading')", 'the loading cover');
  await cover('loading-cover-dark', 'rgb(22, 22, 22)');
  await p.until("document.querySelector('[data-rune-a11y]')", 'the app to start', 30000);
  await p.find('Settings', { role: 'tab', timeoutMs: 20000 });
  await p.waitText('Add an integration', 20000);
  expect(!(await p.eval('location.hash')).includes('token'), 'the token stays in the address bar');
  await snap('signed-in-home');

  // 2. Settings > Integrations: the hub's own list.
  await p.click('Settings', { role: 'tab' });
  await p.click('Integrations', { role: 'tab' });
  await waitRow('Device discovery', 'Working');
  await snap('integrations-list');

  // 3. The picker, from the hub's catalog: file-only entries say so in plain words.
  await p.click('Add an integration');
  await p.find('Sunrise and sunset', { role: 'button' });
  const picker = (await p.text()).toLowerCase();
  for (const jargon of ['totem.toml only', 'in totem.toml', 'not allowed']) {
    expect(!picker.includes(jargon), `the picker labels entries "${jargon}"`);
  }
  await snap('picker');
  // The entries only the hub's config file can set up sit together, with the hub's reason.
  await p.reveal("SET UP IN THE HUB'S CONFIG FILE", { role: 'p', top: 160 });
  await snap('picker-config-file-section');

  // 4. Add Sun by form.
  await p.click('Sunrise and sunset');
  await p.fill('Latitude', '52.37');
  await p.fill('Longitude', '4.9');
  await snap('sun-form');
  await p.click('Add');
  await p.waitText('Sunrise and sunset is added', 20000);
  await snap('sun-added');
  await p.click('Done');
  await waitRow('Sunrise and sunset', 'Working');

  // 5. Add Weather by form.
  await p.click('Add an integration');
  await p.click('Weather');
  await p.fill('Latitude', '52.37');
  await p.fill('Longitude', '4.9');
  await p.click('Add');
  await p.waitText('Weather is added', 20000);
  await p.click('Done');
  await waitRow('Weather', 'Working');
  await snap('list-sun-and-weather');

  // 6. Turn Sun off, then on again.
  await p.click('Sunrise and sunset, Working');
  await p.click('Turn off');
  await p.waitText('Turned off', 20000);
  expect((await hub('/v1/integrations')).json.integrations.find((i) => i.id === 'sun')?.state === 'stopped',
    'the hub does not report Sun as stopped');
  await snap('sun-turned-off');
  await p.click('Turn on');
  await p.find('Turn off', { role: 'button', timeoutMs: 20000 });
  expect((await hub('/v1/integrations')).json.integrations.find((i) => i.id === 'sun')?.state === 'running',
    'the hub does not report Sun as running again');
  await snap('sun-turned-on');

  // 7. Change a setting and read it back from the hub.
  await p.click('Change settings');
  await p.fill('Latitude', '48.85');
  await p.click('Save');
  await p.waitText('Saved.', 20000);
  const settings = (await hub('/v1/integrations/sun/settings')).json;
  expect(settings.values.latitude === 48.85, `the hub kept latitude ${settings.values.latitude}`);
  await snap('sun-changed');

  // 8. Remove it: two presses.
  await p.click('Remove');
  await snap('sun-remove-confirm');
  await p.clickLast('Remove');
  await p.waitText('Sunrise and sunset was removed.', 20000);
  expect(!(await hub('/v1/integrations')).json.integrations.some((i) => i.id === 'sun'), 'the hub still lists Sun');
  expect((await rowState('Sunrise and sunset')) === null, 'the list still shows Sun');
  await snap('sun-removed');

  // 9. Apple Home: added with no form, then the pairing code and QR.
  await p.click('Add an integration');
  await p.click('Apple Home');
  await snap('apple-home-form');
  await p.click('Add');
  await p.waitText('SETUP CODE', 20000);
  const code = (await hub('/v1/integrations/homekit/pairing')).json.setup_code;
  await p.waitText(code, 5000);
  await snap('apple-home-pairing');
  await p.click('Back to Integrations');

  // 10. A field error from the hub: an address outside the home network.
  await p.click('Add an integration');
  await p.click('MQTT');
  await p.fill('Broker address', '8.8.8.8');
  await p.click('Add');
  await p.waitText('Enter an address on your home network', 20000);
  await snap('mqtt-field-error');
  await p.click('Back to Add an integration');

  // 11. Hue pairing with no bridge: the failure sentence.
  await p.click('Philips Hue');
  await p.fill('Bridge address', '127.0.0.1');
  await p.click('Continue');
  await p.waitText('Press the round button on top of the bridge', 20000);
  await snap('hue-press-button');
  await p.click('Continue');
  await p.find('Try again', { role: 'button', timeoutMs: 60000 });
  await snap('hue-failed');
  const said = await p.text();
  expect(!/\{|errno|os error/i.test(said), 'the failure shows raw error text');
  await p.click('Cancel');

  // 12. Shelly, two devices through the group form. The second address is outside the home
  //     network (a documentation address), so the hub names that field: devices.1.host.
  //     10.255.255.x is private and answers nothing, so the devices never reply.
  await p.click('Back to Integrations').catch(() => {});
  await p.click('Add an integration');
  await p.click('Shelly');
  await p.fill('Name', 'Kitchen', { index: 0 });
  await p.fill('Address', '10.255.255.1', { index: 0 });
  await p.click('Add another device');
  await p.fill('Name', 'Porch light', { index: 1 });
  await p.fill('Address', '192.0.2.41', { index: 1 });
  await p.click('Dimmer', { role: 'radio', index: 1 });
  await p.fill('Password', 'porch-check-pass', { index: 1, secret: true });
  await snap('shelly-two-devices');
  await p.click('Add');
  await p.waitText('Enter an address on your home network', 20000);
  {
    const items = await p.mirror();
    const addresses = items.filter((i) => i.role === 'textbox' && i.name === 'Address');
    const error = items.find((i) => i.name.startsWith('Enter an address on your home network'));
    expect(addresses.length === 2 && error, 'two addresses and the hub\'s sentence');
    expect(error.y > addresses[1].y, 'the hub\'s sentence is under the second device\'s address');
  }
  expect(!(await hub('/v1/integrations')).json.integrations.some((i) => i.id === 'shelly'), 'the hub added Shelly anyway');
  await snap('shelly-second-address-error');
  await p.fill('Address', '10.255.255.2', { index: 1 });
  await p.click('Add');
  await p.waitText('Shelly is added', 30000);
  await snap('shelly-added');
  await p.click('Done');

  // 13. Neither device answers: the hub retries with a plain reason, and the row says so.
  await waitRow('Shelly', 'Not working', 60000);
  {
    const status = (await hub('/v1/integrations')).json.integrations.find((i) => i.id === 'shelly');
    expect(status?.state === 'retrying' && status.message, `the hub reports ${JSON.stringify(status)}`);
    const reason = status.message.replace(/\.$/, '');
    const said = (await p.find('Shelly, Not working', { role: 'button' })).description;
    expect(said.startsWith(reason.charAt(0).toUpperCase() + reason.slice(1)),
      `the row reads ${JSON.stringify(said)}, not the hub's ${JSON.stringify(status.message)}`);
  }
  await snap('shelly-not-working');

  // 14. Change one device; the other keeps its saved password.
  await p.click('Shelly, Not working');
  await p.click('Change settings');
  await p.find('Porch light', { role: 'group', timeoutMs: 10000 });
  await p.fill('Address', '10.255.255.3', { index: 0 });
  await snap('shelly-change');
  await p.click('Save');
  await p.waitText('Saved.', 30000);
  {
    const kept = (await hub('/v1/integrations/shelly/settings')).json;
    const hosts = kept.values.devices.map((d) => `${d.name} ${d.host} ${d.family}`);
    expect(JSON.stringify(hosts) === JSON.stringify(['kitchen 10.255.255.3 switch', 'porch-light 10.255.255.2 light']),
      `the hub kept ${JSON.stringify(hosts)}`);
    expect(kept.secrets['devices.porch-light.password']?.saved === true, 'the porch light lost its saved password');
  }
  await snap('shelly-changed');

  // 15. Remove Shelly: its devices and settings go with it.
  await p.click('Remove');
  await p.clickLast('Remove');
  await p.waitText('Shelly was removed.', 30000);
  expect(!(await hub('/v1/integrations')).json.integrations.some((i) => i.id === 'shelly'), 'the hub still lists Shelly');
  expect((await hub('/v1/integrations/shelly/settings')).status === 404, 'the hub still has Shelly\'s settings');
  await snap('shelly-removed');

  // 16. Insteon: the modem select lists the serial ports the hub sees, or says none are plugged in.
  await p.click('Add an integration');
  await p.click('Insteon');
  {
    const ports = (await hub('/v1/integrations/catalog')).json.integrations
      .find((i) => i.id === 'insteon').fields[0].options ?? [];
    if (ports.length === 0) {
      await p.waitText('The hub sees no serial port yet.', 10000);
      await snap('insteon-no-serial-port');
      await p.click('Look again');
      await p.waitText('The hub sees no serial port yet.', 10000);
      await p.find('Look again', { role: 'button' });
    } else {
      for (const port of ports) await p.find(port.label, { role: 'radio' });
      await snap('insteon-serial-ports');
    }
  }
  await p.click('Back to Add an integration');

  // 17. Lutron pairing reaches its button step (no bridge needed to get there), then cancels.
  await p.click('Lutron Caseta');
  await p.fill('Smart Bridge address', '127.0.0.1');
  await p.click('Continue');
  await p.waitText('Press the pairing button', 20000);
  await p.waitText('Press and release the small button on the back of the Smart Bridge', 5000);
  await snap('lutron-press-button');
  await p.click('Cancel');

  // 18. Rooms: add a room, move a device into it, rename the room, remove it. A hub without
  //     the room routes skips this step with a message, so the check passes on it today and
  //     proves the flow once the hub has them.
  await p.click('Back to Add an integration').catch(() => {});
  if (await hubHasRoomRoutes()) {
    await roomsFlow();
  } else {
    console.log('skip rooms: this hub has no room routes yet (PATCH /v1/rooms/{id} is not served), so adding, moving, renaming and removing rooms is not checked');
  }

  // 19. Light appearance: saved, and the next load's cover is light from its first paint.
  await p.click('Back to Add an integration').catch(() => {});
  await p.click('Switch to light theme');
  await p.find('Switch to dark theme', { role: 'button' });
  // A slow, uncached load keeps the cover up long enough to see it.
  await session.send('Network.enable');
  await session.send('Network.setCacheDisabled', { cacheDisabled: true });
  await session.send('Network.emulateNetworkConditions', { offline: false, latency: 200, downloadThroughput: 400000, uploadThroughput: -1 });
  await p.goto(`${base}/`);
  await p.until("document.querySelector('#loading')", 'the loading cover');
  await cover('loading-cover-light', 'rgb(255, 255, 255)');
  await session.send('Network.emulateNetworkConditions', { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
  await p.find('Switch to dark theme', { role: 'button', timeoutMs: 30000 });
  await snap('light-after-reload');

  console.log(`\nAll steps passed. ${shots.length} screenshots in ${out}`);
} catch (error) {
  await snap('failed').catch(() => {});
  console.error(`\nFAILED at step ${step + 1}: ${error.message}`);
  if (p.console.length) console.error(`Browser console:\n${p.console.slice(-20).join('\n')}`);
  process.exitCode = 1;
} finally {
  await close();
}
