// A small Chrome DevTools Protocol driver for the real-hub check. No dependencies: Node 22+
// has fetch and WebSocket built in.
//
// The app draws on a canvas, but Rune keeps an accessibility mirror of every control in the
// DOM (`[data-rune-a11y]`), each at its element's place. The driver finds a control by its
// role and accessible name there, then clicks the middle of its box with real mouse events,
// the same way a person's click reaches the canvas.

import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// `args` are more Chrome switches, put before the first page.
export async function launch(chrome, { width = 1180, height = 820, args = [] } = {}) {
  const profile = mkdtempSync(join(tmpdir(), 'totem-check-chrome-'));
  const proc = spawn(chrome, [
    '--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
    '--no-first-run', '--no-default-browser-check', '--hide-scrollbars',
    '--enable-unsafe-webgpu', `--window-size=${width},${height}`, ...args, 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'pipe'] });
  const wsUrl = await new Promise((resolve, reject) => {
    let buf = '';
    const timer = setTimeout(() => reject(new Error('Chrome did not start')), 20000);
    proc.stderr.on('data', (d) => {
      buf += d;
      const m = buf.match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) { clearTimeout(timer); resolve(m[1]); }
    });
    proc.on('exit', (code) => reject(new Error(`Chrome exited (${code}): ${buf.slice(-400)}`)));
  });
  const port = new URL(wsUrl).port;
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const page = targets.find((t) => t.type === 'page');
  const session = await connect(page.webSocketDebuggerUrl);
  await session.send('Page.enable');
  await session.send('Runtime.enable');
  await session.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
  const close = async () => {
    try { session.ws.close(); } catch { /* already closed */ }
    const exited = new Promise((resolve) => proc.once('exit', resolve));
    proc.kill('SIGKILL');
    await exited;
    try { rmSync(profile, { recursive: true, force: true, maxRetries: 5 }); } catch { /* left in the temp folder */ }
  };
  return { session, close };
}

async function connect(url) {
  const ws = new WebSocket(url);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  let next = 1;
  const waiting = new Map();
  const listeners = [];
  ws.onmessage = (event) => {
    const msg = JSON.parse(event.data);
    if (msg.id && waiting.has(msg.id)) {
      const { resolve, reject } = waiting.get(msg.id);
      waiting.delete(msg.id);
      if (msg.error) reject(new Error(msg.error.message)); else resolve(msg.result);
    } else if (msg.method) {
      for (const l of listeners) l(msg);
    }
  };
  return {
    ws,
    send(method, params = {}) {
      const id = next++;
      ws.send(JSON.stringify({ id, method, params }));
      return new Promise((resolve, reject) => waiting.set(id, { resolve, reject }));
    },
    on(fn) { listeners.push(fn); },
  };
}

/** The page, as the check sees it. */
export class Page {
  constructor(session) {
    this.s = session;
    this.console = [];
    session.on((m) => {
      if (m.method === 'Runtime.consoleAPICalled') {
        this.console.push(`${m.params.type}: ${m.params.args.map((a) => a.value ?? a.description).join(' ')}`);
      } else if (m.method === 'Runtime.exceptionThrown') {
        this.console.push(`exception: ${m.params.exceptionDetails.exception?.description ?? m.params.exceptionDetails.text}`);
      }
    });
  }

  async eval(expression) {
    const r = await this.s.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
    return r.result.value;
  }

  async goto(url) {
    await this.s.send('Page.navigate', { url });
  }

  /** Waits until `predicate` (a JS expression) is true in the page. */
  async until(expression, what, timeoutMs = 15000) {
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      if (await this.eval(`(() => { try { return !!(${expression}); } catch { return false; } })()`)) return;
      await this.frame();
    }
    throw new Error(`Timed out waiting for ${what}`);
  }

  /** Lets the page draw: resolves after two animation frames. */
  async frame() {
    await this.eval('new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(r, 30))))');
  }

  /** Every visible control and line of text in the mirror: [{role, name, x, y, w, h, disabled}]. */
  async mirror() {
    return this.eval(`(() => {
      const root = document.querySelector('[data-rune-a11y]');
      if (!root) return [];
      const out = [];
      for (const el of root.querySelectorAll('*')) {
        if (el.tagName === 'STYLE') continue;
        const r = el.getBoundingClientRect();
        if (r.width < 1 || r.height < 1) continue;
        const role = el.getAttribute('role') || el.tagName.toLowerCase();
        const own = [...el.childNodes].filter(n => n.nodeType === 3).map(n => n.textContent).join('').trim();
        const name = (el.getAttribute('aria-label') || own || '').trim();
        if (!name && !['button','switch','checkbox','textbox','combobox','option','tab','link','a'].includes(role)) continue;
        out.push({ role, name, x: r.x, y: r.y, w: r.width, h: r.height,
          disabled: el.getAttribute('aria-disabled') === 'true',
          checked: el.getAttribute('aria-checked'), selected: el.getAttribute('aria-selected'),
          description: el.getAttribute('aria-description') || '' });
      }
      return out;
    })()`);
  }

  /** All the text the app shows, one string, for "does it say X" checks. */
  async text() {
    const items = await this.mirror();
    return items.map((i) => i.name).filter(Boolean).join('\n');
  }

  async waitText(fragment, timeoutMs = 15000) {
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      if ((await this.text()).includes(fragment)) return;
      await this.frame();
    }
    throw new Error(`Timed out waiting for the app to say "${fragment}".\nIt says:\n${(await this.text()).slice(0, 3000)}`);
  }

  async find(name, { role = null, exact = true, index = 0, timeoutMs = 10000 } = {}) {
    const end = Date.now() + timeoutMs;
    for (;;) {
      const items = (await this.mirror()).filter((i) =>
        (exact ? i.name === name : i.name.includes(name)) && (!role || i.role === role));
      if (items.length > index) return items[index];
      if (Date.now() > end) {
        const seen = (await this.mirror()).filter((i) => i.role === (role ?? 'button')).map((i) => i.name);
        throw new Error(`No ${role ?? 'control'} named "${name}". Seen: ${JSON.stringify(seen)}`);
      }
      await this.frame();
    }
  }

  async clickAt(x, y) {
    for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) {
      await this.s.send('Input.dispatchMouseEvent', { type, x, y, button: 'left', buttons: type === 'mousePressed' ? 1 : 0, clickCount: 1 });
    }
    await this.frame();
  }

  /** Waits until the page stops moving: two identical captures in a row. */
  async settle() {
    let last = null;
    for (let i = 0; i < 30; i += 1) {
      await this.frame();
      const { data } = await this.s.send('Page.captureScreenshot', { format: 'png' });
      if (data === last) return;
      last = data;
    }
  }

  /** Scrolls with the mouse wheel until the control is inside the window. */
  async reveal(name, opts = {}) {
    await this.settle();
    let el = await this.find(name, opts);
    const { innerHeight } = await this.eval('({ innerHeight })');
    const top = opts.top ?? 64;
    const outside = (e) => e.y < top || e.y + e.h > innerHeight - 4;
    // A wheel scroll can keep gliding after the control first comes into view, so its place
    // is read again once the page has stopped moving, and scrolled once more if it slid out.
    for (let round = 0; round < 6 && outside(el); round += 1) {
      for (let i = 0; i < 40 && outside(el); i += 1) {
        const deltaY = el.y < top ? -120 : 120;
        await this.s.send('Input.dispatchMouseEvent', { type: 'mouseWheel', x: el.x + el.w / 2, y: innerHeight / 2, deltaX: 0, deltaY });
        await this.frame();
        el = await this.find(name, opts);
      }
      await this.settle();
      el = await this.find(name, opts);
    }
    return el;
  }

  async click(name, opts = {}) {
    const el = await this.reveal(name, { role: 'button', ...opts });
    if (el.disabled) throw new Error(`"${name}" is disabled`);
    await this.clickAt(el.x + el.w / 2, el.y + el.h / 2);
    return el;
  }

  /** Focuses a text field by its label and replaces what it holds. A `secret` field keeps its
   *  value out of the page, so only the hub's answer can show it arrived. */
  async fill(name, value, { secret = false, ...opts } = {}) {
    const el = await this.reveal(name, { role: 'textbox', ...opts });
    await this.clickAt(el.x + Math.min(el.w / 2, 40), el.y + el.h / 2);
    await this.key('a', { modifiers: process.platform === 'darwin' ? 4 : 2 });
    await this.key('Backspace');
    await this.s.send('Input.insertText', { text: value });
    await this.frame();
    // The focused field holds what was typed; anything else means the click missed it.
    const held = await this.eval('document.activeElement && document.activeElement.value');
    if (!secret && held !== value) throw new Error(`"${name}" holds ${JSON.stringify(held)} after typing ${JSON.stringify(value)}`);
  }

  async key(key, { modifiers = 0 } = {}) {
    const code = key.length === 1 ? `Key${key.toUpperCase()}` : key;
    const vk = { Backspace: 8, Enter: 13, Tab: 9, Escape: 27 }[key] ?? key.toUpperCase().charCodeAt(0);
    await this.s.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key, code, modifiers, windowsVirtualKeyCode: vk });
    await this.s.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, modifiers, windowsVirtualKeyCode: vk });
    await this.frame();
  }

  /** Saves a screenshot once the page has stopped moving (two identical captures in a row). */
  async screenshot(path) {
    let last = null;
    let data = null;
    for (let i = 0; i < 30; i += 1) {
      await this.frame();
      ({ data } = await this.s.send('Page.captureScreenshot', { format: 'png' }));
      if (data === last) break;
      last = data;
    }
    writeFileSync(path, Buffer.from(data, 'base64'));
  }
}

/** Clicks the last control with this name (the confirm button below the first press). */
Page.prototype.clickLast = async function clickLast(name) {
  const all = (await this.mirror()).filter((i) => i.role === 'button' && i.name === name && !i.disabled);
  if (!all.length) return this.click(name);
  const el = all[all.length - 1];
  await this.clickAt(el.x + el.w / 2, el.y + el.h / 2);
  return el;
};

/** Saves what is on screen right now, without waiting for it to settle (the loading cover). */
Page.prototype.shotNow = async function shotNow(path) {
  const { data } = await this.s.send('Page.captureScreenshot', { format: 'png' });
  writeFileSync(path, Buffer.from(data, 'base64'));
};
