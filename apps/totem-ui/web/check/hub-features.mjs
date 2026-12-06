// What the hub gained, through the real app on a real hub of its own (real-hub-check.sh starts it
// with numbers, a choice, a counter, a timer and a group in Helpers, the hub's alarm, a Shelly
// relay played by fake-shelly.mjs, and a home time zone far from this computer's):
//
//   node hub-features.mjs <hub address> <access token file> <screenshot folder>
//
// with CHROME, TOTEM_CLI, CHECK_HOME, SHELLY_PORT, HOME_ZONE and FAMILY_TOKEN_FILE,
// GUEST_TOKEN_FILE and AGENT_TOKEN_FILE (tokens minted with totemd access mint) set.
//
// Each step compares what the app says with what the hub, or `totem` beside it, says:
//  1. numbers, a choice, a counter and a timer in the hub show their value and can be set;
//  2. a group shows its members' combined state and switches them all;
//  3. Activity's day header and times are the home's, not this computer's;
//  4. a routine's last run is in the routines list, in the hub's words;
//  5. an approval a routine asked for says who asked, the routine's name, the change and when
//     it expires, with Allow and Deny; one answered elsewhere leaves; one allowed here happens;
//  6. disarming still asks the owner to confirm;
//  7. an approval no one answers leaves the app once it expires;
//  8. a scene names the device that did not answer; that device then reads "Not answering
//     since" the hub's time, takes no input, and its integration's row says the hub's reason;
//  9. a family member's change to the alarm shows as waiting for approval, and the owner's app
//     allows it; family, a guest and an assistant are each offered only what they may do;
// 10. a form shows a field only for the type it belongs to (TP-Link, Frigate);
// 11. one device of an integration's list is added, then another removed, without retyping
//     the rest, and search finds a name typed with or without its accent.

import { spawn, spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { launch, Page } from './cdp.mjs';

const [base, tokenFile, out] = process.argv.slice(2);
const need = ['CHROME', 'TOTEM_CLI', 'CHECK_HOME', 'SHELLY_PORT', 'HOME_ZONE', 'FAMILY_TOKEN_FILE', 'GUEST_TOKEN_FILE', 'AGENT_TOKEN_FILE'];
if (!base || !tokenFile || !out || need.some((name) => !process.env[name])) {
  console.error(`Usage: ${need.map((n) => `${n}=...`).join(' ')} node hub-features.mjs <hub address> <token file> <screenshot folder>`);
  process.exit(2);
}
const read = (file) => readFileSync(file, 'utf8').trim();
const token = read(tokenFile);
const familyToken = read(process.env.FAMILY_TOKEN_FILE);
const guestToken = read(process.env.GUEST_TOKEN_FILE);
const agentToken = read(process.env.AGENT_TOKEN_FILE);
const relay = `http://127.0.0.1:${process.env.SHELLY_PORT}`;
// This computer is put in a zone 25 hours from the home's, so a day or time read in the wrong
// one can never pass for the right one.
const BROWSER_ZONE = 'Pacific/Pago_Pago';
const ARM_ROUTINE = 'Arm the alarm when the porch light goes on';

async function hub(path, init = {}, tok = token) {
  const res = await fetch(base + path, {
    ...init,
    headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/json', ...(init.headers ?? {}) },
  });
  const body = await res.text();
  return { status: res.status, json: body ? JSON.parse(body) : null };
}
function cli(args, tok = token) {
  const run = spawnSync(process.env.TOTEM_CLI, args, {
    env: { ...process.env, HOME: process.env.CHECK_HOME, TOTEM_URL: base, TOTEM_TOKEN: tok },
    encoding: 'utf8',
  });
  return { code: run.status, out: run.stdout.trim(), err: run.stderr.trim() };
}
function cliOk(args, tok = token) {
  const run = cli(args, tok);
  if (run.code !== 0) throw new Error(`totem ${args.join(' ')} exited ${run.code}: ${run.err || run.out}`);
  return run.out;
}
const devices = async () => (await hub('/v1/devices')).json.devices ?? [];
const device = async (name) => (await devices()).find((d) => d.name === name);
const approvals = async () => (await hub('/v1/approvals')).json.approvals ?? [];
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

let step = 0;
const pages = [];
async function open(name) {
  const { session, close } = await launch(process.env.CHROME);
  await session.send('Emulation.setTimezoneOverride', { timezoneId: BROWSER_ZONE });
  const p = new Page(session);
  p.label = name;
  pages.push({ p, close });
  return p;
}
async function snap(p, name) {
  step += 1;
  const file = `features-${String(step).padStart(2, '0')}-${name}.png`;
  await p.screenshot(join(out, file));
  console.log(`ok  ${file}`);
}
async function signIn(p, tok) {
  await p.goto(`${base}/#token=${encodeURIComponent(tok)}`);
  await p.until("!location.href.includes('token=')", 'the sign-in link to leave the address bar', 5000);
  await p.eval('location.reload()');
  await p.until("document.querySelector('[data-rune-a11y]')", 'the app to start', 30000);
  await p.find('Settings', { role: 'tab', timeoutMs: 20000 });
  await p.settle();
}
// The state line under a device's name on Home.
async function line(p, name) {
  const items = await p.mirror();
  const at = items.findIndex((i) => i.role === 'button' && i.name === `Show room and name for ${name}`);
  return at < 0 ? null : items.slice(at + 1).find((i) => i.role === 'p')?.name ?? null;
}
async function waitLine(p, name, wanted, timeoutMs = 20000) {
  const end = Date.now() + timeoutMs;
  let seen = null;
  while (Date.now() < end) {
    seen = await line(p, name);
    if (typeof wanted === 'function' ? wanted(seen) : seen === wanted) return seen;
    await p.frame();
  }
  throw new Error(`${p.label}: ${name} should read ${wanted}; it reads ${JSON.stringify(seen)}`);
}
// The controls on a device's row: everything between its name and the next device's name.
async function rowControls(p, name) {
  const items = await p.mirror();
  const at = items.findIndex((i) => i.role === 'button' && i.name === `Show room and name for ${name}`);
  const rest = items.slice(at + 1);
  const end = rest.findIndex((i) => i.role === 'button' && i.name.startsWith('Show room and name for '));
  return (end < 0 ? rest : rest.slice(0, end - 1)).filter((i) => ['button', 'switch', 'radio'].includes(i.role) && !i.disabled);
}
// "11:42:28" from `totem watch` as the app writes it: "11:42 AM".
function clock12(hms) {
  const [h, m] = hms.split(':').map(Number);
  return `${h % 12 === 0 ? 12 : h % 12}:${String(m).padStart(2, '0')} ${h >= 12 ? 'PM' : 'AM'}`;
}

let watcher = null;
let status = 0;
try {
  // 0. The routines: one from a sentence, one that arms the alarm when the porch light goes on
  //    (the app's routine builder can arm an alarm; a sentence can't, so it is saved through the
  //    hub's routines route, as the builder would).
  await hubSays('the Shelly relay answering', async () => (await device('Kitchen Lamp'))?.summary === 'On', 60000);
  cliOk(['routines', 'add', 'When Hall turns on, turn on Porch', '--yes']);
  const armed = await hub('/v1/requests', {
    method: 'POST',
    body: JSON.stringify({
      path: '/adapters/flow', schema: 'flow.upsert.request@1', payload: { spec: {
        id: 'flow-arm-when-porch', name: ARM_ROUTINE, enabled: true, filter_predicates: [],
        emit_actions: [{ kind: 'emit_request', target_path: '/security/panel', schema: 'security_system.request@1',
          deadline_ms: 5000, payload_override: { target_state: 'armed_away' } }],
        transform: { kind: 'hold', duration_ms: 1, retrigger: false, predicate: { op: 'field_equals', pointer: 'on', value: true } },
        trigger_route: { delivery: { capacity: 64, class: 'latest' }, execution_mode: { mode: 'single' },
          filter: { include_retained: false, schema: { kind: 'exact', value: 'switch@1' }, target: { kind: 'exact_path', value: '/helpers/porch' } } },
      } },
    }),
  });
  expect(armed.status === 200 && armed.json.outcome.payload.ok, `saving the alarm routine: ${JSON.stringify(armed.json)}`);

  const owner = await open('owner');
  await signIn(owner, token);

  // 1. Numbers, a choice, a counter and a timer in the hub: their value, as the hub says it.
  for (const name of ['Volume', 'House mode', 'Visits', 'Tea timer']) {
    const said = (await device(name)).summary;
    await waitLine(owner, name, said);
  }
  await snap(owner, 'helpers');
  await owner.click('Increase Volume');
  await hubSays('Volume at 43', async () => (await device('Volume')).state.value === 43);
  await waitLine(owner, 'Volume', '43');
  await owner.click('Away', { role: 'radio' });
  await hubSays('House mode on away', async () => (await device('House mode')).state.option === 'away');
  await waitLine(owner, 'House mode', 'Away');
  await owner.click('Increase Visits');
  await hubSays('Visits at 1', async () => (await device('Visits')).state.value === 1);
  await waitLine(owner, 'Visits', '1');
  await owner.click('Start');
  await hubSays('the tea timer running', async () => (await device('Tea timer')).state.timer === 'active');
  await waitLine(owner, 'Tea timer', (s) => s?.startsWith('Running, '));
  await snap(owner, 'helpers-set');

  // 2. A group: on while any member is on, how many are on, and one switch for all of them.
  const group = (await devices()).find((d) => d.path === '/helpers/all-lights').name;
  await waitLine(owner, group, (await device(group)).summary);
  expect((await device(group)).summary === 'On, 1 of 2 on', `the hub says ${(await device(group)).summary}`);
  await owner.click(`${group} power`, { role: 'switch' });
  await hubSays('both lights off', async () => (await device('Hall')).state.on === false && (await device('Porch')).state.on === false);
  await waitLine(owner, group, 'Off');
  await snap(owner, 'group-switched');

  // 3. Activity in the home's zone. Turning the hall light on also sets off both routines: the
  //    porch light follows, and the alarm routine asks for approval (step 5).
  const watched = [];
  watcher = spawn(process.env.TOTEM_CLI, ['watch'], {
    env: { ...process.env, HOME: process.env.CHECK_HOME, TOTEM_URL: base, TOTEM_TOKEN: token },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  // What happens on stdout; "Watching activity at ..." on stderr.
  watcher.stdout.on('data', (d) => watched.push(...String(d).split('\n')));
  watcher.stderr.on('data', (d) => watched.push(...String(d).split('\n')));
  await hubSays('totem watch listening', async () => watched.some((l) => l.startsWith('Watching')), 10000);
  await owner.click('Hall power', { role: 'switch' });
  await hubSays('totem watch telling the hall light', async () => watched.some((l) => /^\d\d:\d\d:\d\d\s+No room\s+Hall\s+On$/.test(l.trim())));
  const hallAt = clock12(watched.find((l) => /^\d\d:\d\d:\d\d\s+No room\s+Hall\s+On$/.test(l.trim())).trim().slice(0, 8));
  await owner.click('Activity', { role: 'tab' });
  await owner.waitText(hallAt, 20000);
  {
    const items = await owner.mirror();
    const firstHeader = items.find((i) => i.role === 'p' && /^(Today|Yesterday|Tomorrow|\w{3} \d)/.test(i.name));
    expect(firstHeader?.name === 'Today', `Activity's first day reads ${JSON.stringify(firstHeader?.name)}, not Today in the home's zone`);
  }
  await snap(owner, 'activity-home-zone');
  console.log(`    the hall light: ${hallAt} in ${process.env.HOME_ZONE}, as totem watch says`);

  // 4. A routine's last run, as `totem routines` says it.
  await hubSays('the porch light on', async () => (await device('Porch')).state.on === true);
  await owner.click('Routines', { role: 'tab' });
  {
    const listed = JSON.parse(cliOk(['--json', 'routines'])).routines;
    const porch = listed.find((r) => r.name.toLowerCase().includes('hall turns on'));
    await hubSays('the routine\'s last run', async () => {
      const again = JSON.parse(cliOk(['--json', 'routines'])).routines.find((r) => r.id === porch.id);
      return again.last_run?.summary;
    });
    const summary = JSON.parse(cliOk(['--json', 'routines'])).routines.find((r) => r.id === porch.id).last_run.summary;
    await owner.click('Refresh routines');
    // Drawn under the routine's name and read with it, as part of its row's button.
    const end = Date.now() + 20000;
    let said = '';
    while (Date.now() < end && !said.endsWith(summary)) {
      said = (await owner.find(`Edit ${porch.name}`, { role: 'button' })).description;
      await owner.frame();
    }
    expect(said.endsWith(`. ${summary}`), `the routine's row reads ${JSON.stringify(said)}, totem says ${JSON.stringify(summary)}`);
    console.log(`    ${porch.name}: "${summary}"`);
  }
  await snap(owner, 'routine-last-run');

  // 5. The alarm routine's approval: who asked (the routine, by name), the change, when it
  //    expires, Allow and Deny.
  await hubSays('the routine\'s approval', async () => (await approvals()).length === 1);
  let [asked] = await approvals();
  expect(asked.requested_by === `Routine ${ARM_ROUTINE}` && asked.change === 'Arm away', `the hub lists ${JSON.stringify(asked)}`);
  await owner.click('Home', { role: 'tab' });
  await owner.waitText(`${asked.requested_by} wants to update Panel`, 20000);
  await owner.waitText('Arm away, expires in 5 min', 5000);
  await owner.find('Allow', { role: 'button' });
  await owner.find('Deny', { role: 'button' });
  await snap(owner, 'routine-approval');
  // Answered with `totem`: it leaves the app.
  cliOk(['approvals', 'deny', asked.id]);
  await hubSays('nothing waiting', async () => (await approvals()).length === 0);
  await owner.until(`!document.body.innerText.includes(${JSON.stringify(asked.requested_by)})`, 'the denied approval to leave', 20000).catch(() => {});
  {
    const end = Date.now() + 20000;
    while (Date.now() < end && (await owner.text()).includes(`${asked.requested_by} wants`)) await owner.frame();
    expect(!(await owner.text()).includes(`${asked.requested_by} wants`), 'an approval answered with totem is still shown');
  }
  await snap(owner, 'approval-answered-elsewhere');
  // Asked again, and allowed here: the alarm arms.
  cliOk(['off', 'Porch']);
  cliOk(['on', 'Porch']);
  await hubSays('the routine asking again', async () => (await approvals()).length === 1);
  [asked] = await approvals();
  await owner.waitText(`${asked.requested_by} wants to update Panel`, 20000);
  await owner.clickLast('Allow');
  await hubSays('the alarm arming away', async () => ['armed_away', 'arming'].includes((await device('Panel')).state.state)
    || (await device('Panel')).state.target_state === 'armed_away');
  await hubSays('nothing waiting', async () => (await approvals()).length === 0);
  await snap(owner, 'approval-allowed');

  // 6. The owner's own disarm still asks to confirm, and only then is sent.
  await owner.click('Disarm');
  await owner.find('Confirm disarm', { role: 'button' });
  expect((await device('Panel')).state.state !== 'disarmed', 'disarm was sent before it was confirmed');
  await snap(owner, 'disarm-confirm');
  await owner.click('Confirm disarm');
  await hubSays('the alarm disarmed', async () => (await device('Panel')).state.state === 'disarmed');

  // 7. An approval no one answers leaves once it has expired.
  const shortAsk = spawn(process.env.TOTEM_CLI, ['arm', 'night', '--wait', '6', '--yes'], {
    env: { ...process.env, HOME: process.env.CHECK_HOME, TOTEM_URL: base, TOTEM_TOKEN: familyToken },
    stdio: 'ignore',
  });
  await hubSays('the family member\'s approval', async () => (await approvals()).length === 1);
  [asked] = await approvals();
  await owner.waitText(`${asked.requested_by} wants to update Panel`, 20000);
  await snap(owner, 'approval-expiring');
  {
    const end = Date.now() + 30000;
    while (Date.now() < end && (await owner.text()).includes(`${asked.requested_by} wants`)) await owner.frame();
    expect(!(await owner.text()).includes(`${asked.requested_by} wants`), 'an expired approval is still shown');
  }
  await new Promise((resolve) => (shortAsk.exitCode !== null ? resolve() : shortAsk.once('exit', resolve)));
  expect((await device('Panel')).state.state === 'disarmed', 'the expired change happened');
  await snap(owner, 'approval-expired');

  // 8. A scene whose relay stops answering names it; the relay then reads as not answering
  //    since the hub's time, takes no input, and Shelly's row says the hub's reason.
  cliOk(['scenes', 'save', 'Evening']);
  // Off, so bringing the scene back has something to change on the relay.
  cliOk(['off', 'Kitchen Lamp']);
  await fetch(`${relay}/silent?v=1`);
  await owner.click('Routines', { role: 'tab' });
  await owner.click('Scenes', { role: 'tab' });
  await owner.click('Activate Evening');
  // The relay's request times out, or, when the hub has already found it silent, the hub
  // refuses it at once: either way the scene says which device, by name.
  {
    const said = /^Scene set, but Kitchen Lamp didn't (answer in time, so it may not have changed|change)\. Check it on Home\.$/;
    const end = Date.now() + 30000;
    while (Date.now() < end && !(await owner.text()).split('\n').some((l) => said.test(l))) await owner.frame();
    expect((await owner.text()).split('\n').some((l) => said.test(l)), `the scene's answer does not name Kitchen Lamp:\n${await owner.text()}`);
  }
  await snap(owner, 'scene-not-answered');
  {
    let last = null;
    await hubSays('the relay not answering', async () => {
      last = (await device('Kitchen Lamp'))?.summary;
      return last?.startsWith('Not answering');
    }, 120000).catch((e) => { throw new Error(`${e.message}: it reads ${JSON.stringify(last)}`); });
  }
  // Since when, as `totem devices` says it in the home's zone ("since 23:37"), written the way
  // the app writes a time ("since 11:37 PM").
  const listed = cliOk(['devices']).split('\n').find((l) => /\sKitchen Lamp\s/.test(l));
  const since = listed?.match(/Not answering since (\d\d?:\d\d)\s*$/)?.[1];
  expect(since, `totem devices lists ${JSON.stringify(listed)}`);
  const notAnswering = `Not answering since ${clock12(`${since}:00`)}`;
  await owner.click('Home', { role: 'tab' });
  await waitLine(owner, 'Kitchen Lamp', notAnswering);
  console.log(`    Kitchen Lamp: "${notAnswering}", as totem devices says`);
  expect((await rowControls(owner, 'Kitchen Lamp')).length === 0, 'a device that is not answering still takes input');
  await snap(owner, 'device-not-answering');
  await owner.click('Settings', { role: 'tab' });
  await owner.click('Integrations', { role: 'tab' });
  {
    const status = (await hub('/v1/integrations')).json.integrations.find((i) => i.id === 'shelly');
    const said = (await owner.find('Shelly, Not working', { role: 'button', timeoutMs: 30000 })).description;
    const reason = status.message.replace(/\.$/, '');
    expect(said.startsWith(reason.charAt(0).toUpperCase() + reason.slice(1)), `Shelly's row reads ${JSON.stringify(said)}, the hub ${JSON.stringify(status.message)}`);
  }
  await snap(owner, 'integration-not-answering');
  await fetch(`${relay}/silent?v=0`);

  // 9. A family member's change to the alarm waits for approval; the owner's app allows it.
  const family = await open('family');
  await signIn(family, familyToken);
  await family.click('Night', { role: 'button' });
  await waitLine(family, 'Panel', 'Waiting for approval');
  await family.waitText('Your change to Panel is waiting for approval', 20000);
  expect(!(await family.mirror()).some((i) => i.role === 'button' && i.name === 'Allow'), 'a family member is offered Allow');
  await snap(family, 'family-waiting');
  await owner.click('Home', { role: 'tab' });
  [asked] = await approvals();
  await owner.waitText(`${asked.requested_by} wants to update Panel`, 20000);
  await owner.waitText('Arm night', 5000);
  await snap(owner, 'owner-sees-family-ask');
  await owner.clickLast('Allow');
  await hubSays('the alarm arming for the night', async () => ['armed_night', 'arming'].includes((await device('Panel')).state.state)
    || (await device('Panel')).state.target_state === 'armed_night');
  await waitLine(family, 'Panel', (s) => s !== 'Waiting for approval');
  await snap(family, 'family-allowed');
  cliOk(['disarm', '--yes']);
  // What a family member may not do is not offered, or the screen says why.
  await family.click('Routines', { role: 'tab' });
  await family.waitText("Only the hub's owner or an admin can add, change or run routines and save scenes.", 20000);
  expect(!(await family.text()).includes('New routine') && !(await family.mirror()).some((i) => i.name === 'Run now' || i.name.startsWith('Run ')),
    'a family member is offered New routine or Run now');
  await snap(family, 'family-routines');
  await family.click('Scenes', { role: 'tab' });
  await family.find('Activate Evening', { role: 'button' });
  expect(!(await family.text()).includes('New scene'), 'a family member is offered New scene');
  await snap(family, 'family-scenes');
  await family.click('Settings', { role: 'tab' });
  await family.waitText("This access token can't change integrations.", 20000);
  await snap(family, 'family-settings');

  // A guest never sees the alarm, routines or integration changes.
  const guest = await open('guest');
  await signIn(guest, guestToken);
  await waitLine(guest, 'Hall', (s) => !!s);
  expect((await line(guest, 'Panel')) === null, 'a guest sees the alarm');
  await snap(guest, 'guest-home');
  await guest.click('Routines', { role: 'tab' });
  await guest.waitText("This access token can't see or change routines.", 20000);
  await snap(guest, 'guest-routines');
  await guest.click('Settings', { role: 'tab' });
  await guest.waitText("This access token can't change integrations.", 20000);
  await snap(guest, 'guest-settings');

  // An assistant reads routines and is refused the alarm, in the hub's words.
  const agent = await open('assistant');
  await signIn(agent, agentToken);
  await agent.click('Away', { role: 'button' });
  await agent.waitText('Your access does not allow that change', 20000);
  await agent.settle();
  // Said on the alarm's row (the row's own Dismiss message), not again in the page's banner.
  expect(!(await agent.mirror()).some((i) => i.role === 'button' && i.name === 'Dismiss'), 'the refusal is said in the banner too');
  await agent.find('Dismiss message', { role: 'button' });
  expect((await device('Panel')).state.state === 'disarmed', 'an assistant armed the alarm');
  await snap(agent, 'assistant-refused');
  await agent.click('Routines', { role: 'tab' });
  await agent.waitText("Only the hub's owner or an admin can add, change or run routines and save scenes.", 20000);
  await snap(agent, 'assistant-routines');

  // 10. A field of one type only: TP-Link's account for Tapo, Frigate's token or Reolink's login.
  await owner.click('Settings', { role: 'tab' });
  await owner.click('Integrations', { role: 'tab' });
  await owner.click('Add an integration');
  await owner.click('TP-Link Kasa and Tapo');
  expect(!(await owner.text()).includes('TP-Link account email'), 'Older Kasa asks for an account');
  await owner.click('Tapo or newer Kasa', { role: 'radio' });
  await owner.waitText('TP-Link account email', 5000);
  await owner.find('TP-Link account password', { role: 'textbox' });
  await snap(owner, 'form-tapo-account');
  await owner.click('Older Kasa', { role: 'radio' });
  await owner.settle();
  expect(!(await owner.text()).includes('TP-Link account email'), 'the Tapo account stays for Older Kasa');
  await owner.click('Back to Add an integration');
  await owner.click('Frigate cameras');
  await owner.find('Access token', { role: 'textbox' });
  expect(!(await owner.text()).includes('User name'), 'Frigate asks for a Reolink login');
  await owner.click('Reolink camera', { role: 'radio' });
  await owner.find('User name', { role: 'textbox' });
  expect(!(await owner.mirror()).some((i) => i.role === 'textbox' && i.name === 'Access token'), 'Reolink asks for a Frigate token');
  await snap(owner, 'form-reolink-login');
  await owner.click('Back to Add an integration');

  // 11. One device of a list added, then another removed, without retyping the rest.
  await owner.click('TP-Link Kasa and Tapo');
  await owner.fill('Name', 'Café Strip');
  await owner.fill('Address', '10.255.255.9');
  await owner.click('Add');
  await owner.waitText('TP-Link Kasa and Tapo is added', 30000);
  await owner.click('Done');
  await owner.click('TP-Link Kasa and Tapo', { exact: false });
  await owner.click('Change settings');
  await owner.click('Add another device');
  await owner.fill('Name', 'Desk', { index: 1 });
  await owner.fill('Address', '10.255.255.10', { index: 1 });
  await owner.click('Save');
  await owner.waitText('Saved.', 30000);
  const kept = async () => (await hub('/v1/integrations/tplink/settings')).json.values.devices.map((d) => `${d.id} ${d.name} ${d.host}`);
  expect(JSON.stringify(await kept()) === JSON.stringify(['cafe-strip Café Strip 10.255.255.9', 'desk Desk 10.255.255.10']), `the hub kept ${JSON.stringify(await kept())}`);
  await snap(owner, 'list-added');
  // Search reads a name the same in either Unicode form, with or without its accent.
  await owner.click('Home', { role: 'tab' });
  for (const query of ['cafe strip', 'CAFÉ', 'Cafe\u0301']) {
    await owner.fill('Search home', query);
    await owner.settle();
    expect((await line(owner, 'Café Strip')) !== null, `searching ${JSON.stringify(query)} does not find Café Strip`);
    await owner.key('Tab');
  }
  await snap(owner, 'search');
  await owner.fill('Search home', '');
  await owner.key('Tab');
  await owner.click('Settings', { role: 'tab' });
  await owner.click('Integrations', { role: 'tab' });
  // Settings opens where it was left: on TP-Link's page, or on the list.
  await owner.settle();
  if (!(await owner.mirror()).some((i) => i.role === 'button' && i.name === 'Change settings')) {
    await owner.click('TP-Link Kasa and Tapo', { exact: false });
  }
  await owner.click('Change settings');
  await owner.click('Remove', { index: 0 });
  await owner.click('Save');
  await owner.waitText('Saved.', 30000);
  expect(JSON.stringify(await kept()) === JSON.stringify(['desk Desk 10.255.255.10']), `the hub kept ${JSON.stringify(await kept())}`);
  await snap(owner, 'list-removed');

  for (const { p } of pages) {
    const errors = p.console.filter((l) => l.startsWith('exception') || l.startsWith('error'));
    expect(!errors.length, `${p.label}'s page logged errors:\n${errors.join('\n')}`);
  }
  console.log('hub features: every step passed');
} catch (error) {
  for (const { p } of pages) await p.screenshot(join(out, `features-failed-${p.label}.png`)).catch(() => {});
  console.error(`FAILED at hub features step ${step + 1}: ${error.message}`);
  status = 1;
} finally {
  if (watcher) watcher.kill();
  for (const { close } of pages) await close();
}
process.exit(status);
