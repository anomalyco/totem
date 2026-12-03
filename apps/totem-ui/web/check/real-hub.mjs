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

  // 12. Light appearance: saved, and the next load's cover is light from its first paint.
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
