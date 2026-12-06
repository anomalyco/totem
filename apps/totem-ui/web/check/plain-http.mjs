// The app opened over plain http on the home network (#2), the way a hub on another computer
// is opened as http://<its address>:8787, draws with WebGL2 on the GPU and sits still when
// nothing changes.
//
//   node plain-http.mjs <hub base url> <access token file> <screenshot folder>
//
// Such a page is not a secure context, so the browser offers no WebGPU: navigator.gpu is
// missing. WebGL2 needs no secure context, so the app should hand its first CPU-drawn frames
// over to WebGL2 instead of drawing every frame on the CPU, which in a browser running wasm
// without its JIT (Safari over plain http) keeps a core busy and the app laggy.
//
// Chrome resolves totem.home.arpa (a home-network name) to the hub, which lists the name in
// allowed_hosts, so the page's origin is that name over plain http: a real insecure context,
// not a hidden API. chrome-headless-shell has no WebGL at all unless it is told which GL to use;
// on macOS --use-angle=metal gives it ANGLE on Metal, the same path Safari takes. Where the only WebGL2 is a
// software one (SwiftShader, llvmpipe), Rune turns it down on purpose and stays on the CPU; the
// check then only requires that WebGL2 was tried. Set PLAIN_HTTP_GL to the switches that give
// this machine's headless Chrome a GPU (default: --use-angle=metal on macOS).
// Needs CHROME, like real-hub.mjs.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { launch, Page } from './cdp.mjs';

const [base, tokenFile, out] = process.argv.slice(2);
if (!base || !tokenFile || !out || !process.env.CHROME) {
  console.error('Usage: CHROME=<chrome> node plain-http.mjs <hub base url> <access token file> <screenshot folder>');
  process.exit(2);
}
const token = readFileSync(tokenFile, 'utf8').trim();
const name = 'totem.home.arpa';
const port = new URL(base).port;
const gl = (process.env.PLAIN_HTTP_GL ?? (process.platform === 'darwin' ? '--use-angle=metal' : ''))
  .split(/\s+/).filter(Boolean);

// What the page asks of the browser, counted from before the app's first line runs.
const counters = `(() => {
  const c = window.__check = { contexts: {}, raf: 0, glDraws: 0, cpuPuts: 0 };
  const getContext = HTMLCanvasElement.prototype.getContext;
  HTMLCanvasElement.prototype.getContext = function (type, ...rest) {
    const ctx = getContext.call(this, type, ...rest);
    if (this.hasAttribute('data-check')) return ctx;
    const key = type + (ctx ? '' : ' (refused)') + (this.hasAttribute('data-rune-cpu') ? ' cpu canvas' : '');
    c.contexts[key] = (c.contexts[key] || 0) + 1;
    return ctx;
  };
  const raf = window.requestAnimationFrame;
  window.requestAnimationFrame = function (fn) { c.raf += 1; return raf.call(window, fn); };
  if (window.WebGL2RenderingContext) {
    for (const m of ['drawArrays', 'drawElements', 'drawArraysInstanced', 'drawElementsInstanced', 'drawRangeElements']) {
      const f = WebGL2RenderingContext.prototype[m];
      if (f) WebGL2RenderingContext.prototype[m] = function (...a) { c.glDraws += 1; return f.apply(this, a); };
    }
  }
  const put = CanvasRenderingContext2D.prototype.putImageData;
  CanvasRenderingContext2D.prototype.putImageData = function (...a) { c.cpuPuts += 1; return put.apply(this, a); };
})();`;

const { session, close } = await launch(process.env.CHROME, {
  args: [`--host-resolver-rules=MAP ${name} 127.0.0.1`, ...gl],
});
const p = new Page(session);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const expect = (cond, message) => { if (!cond) throw new Error(message); };
const said = (fragment) => p.console.filter((line) => line.includes(fragment));
let status = 0;
try {
  await session.send('Page.addScriptToEvaluateOnNewDocument', { source: counters });
  await session.send('Performance.enable');
  await p.goto(`http://${name}:${port}/#token=${token}`);
  await p.until("document.querySelector('[data-rune-a11y]')", 'the app to start', 30000);
  await p.waitText('Add an integration', 20000);

  const page = await p.eval(`({ secure: isSecureContext, gpu: typeof navigator.gpu, origin: location.origin })`);
  expect(!page.secure && page.gpu === 'undefined',
    `the page is not like plain http on the home network: ${JSON.stringify(page)}`);
  // The browser's own WebGL2, read from a canvas of the check's, not the app's.
  const browserGl = await p.eval(`(() => {
    const canvas = document.createElement('canvas');
    canvas.setAttribute('data-check', '');
    const ctx = canvas.getContext('webgl2');
    if (!ctx) return null;
    const info = ctx.getExtension('WEBGL_debug_renderer_info');
    return info ? ctx.getParameter(info.UNMASKED_RENDERER_WEBGL) : ctx.getParameter(ctx.RENDERER);
  })()`);
  const software = !browserGl || /swiftshader|llvmpipe|softpipe|software/i.test(browserGl);

  // Rune hands over from the CPU canvas once WebGL2 is ready (or says why it can't). What went
  // wrong is reported after the idle numbers, which are worth seeing either way.
  const cpuOnly = 'HTTPS and WebGPU are required';
  const settledExpr = software
    ? `__check.contexts['webgl2'] || __check.contexts['webgl2 (refused)']`
    : `!document.querySelector('canvas[data-rune-cpu]') && __check.contexts['webgl2']`;
  const problems = [];
  try {
    await p.until(settledExpr, 'the app to move from the CPU canvas to WebGL2', 20000);
  } catch (error) {
    problems.push(error.message);
  }
  if (said(cpuOnly).length) problems.push(`Rune gave up on the GPU without trying WebGL2: ${said(cpuOnly)[0]}`);
  if (!software && said('the page draws on the CPU').length) problems.push(`the app draws on the CPU: ${said('the page draws on the CPU')[0]}`);
  await p.settle();
  await p.screenshot(join(out, 'plain-http-1-home.png'));

  // Nothing changes on the page for two seconds: the app should not draw. A clock tick from the
  // hub can land in the window and draw once; anything near the display's rate is a loop.
  await sleep(500);
  const metric = async () => Object.fromEntries((await session.send('Performance.getMetrics')).metrics.map((m) => [m.name, m.value]));
  const before = { ...(await p.eval('({ ...__check, contexts: undefined })')), ...(await metric()) };
  const windowMs = 2000;
  await sleep(windowMs);
  const after = { ...(await p.eval('({ ...__check, contexts: undefined })')), ...(await metric()) };
  const idle = {
    raf: after.raf - before.raf,
    glDraws: after.glDraws - before.glDraws,
    cpuPuts: after.cpuPuts - before.cpuPuts,
    busyMs: Math.round((after.TaskDuration - before.TaskDuration) * 1000),
  };
  const contexts = await p.eval('__check.contexts');
  const onCpu = await p.eval("!!document.querySelector('canvas[data-rune-cpu]')");
  const drawnOn = onCpu ? `the CPU canvas (the browser's WebGL2: ${browserGl ?? 'none'})` : `WebGL2 on ${browserGl}`;
  console.log(`    plain http: ${page.origin}, isSecureContext ${page.secure}, navigator.gpu ${page.gpu}; draws with ${drawnOn}; contexts asked for ${JSON.stringify(contexts)}`);
  console.log(`    idle ${windowMs} ms: ${idle.raf} animation frames asked for, ${idle.glDraws} WebGL2 draw calls, ${idle.cpuPuts} CPU canvas writes, main thread busy ${idle.busyMs} ms`);
  if (problems.length) {
    const why = p.console.filter((l) => l.includes('rune:')).join('\n  ') || '(nothing in the console)';
    throw new Error(`${problems.join('; ')}\nConsole:\n  ${why}`);
  }
  expect(idle.raf <= 3 && idle.cpuPuts <= 3, `the app keeps drawing while nothing changes: ${JSON.stringify(idle)}`);
  expect(idle.busyMs < windowMs / 4, `the page keeps the main thread busy while nothing changes: ${JSON.stringify(idle)}`);
  const moved = onCpu
    ? `tried WebGL2 (this browser's is ${browserGl ? 'software' : 'missing'}, so it stays on the CPU)`
    : 'moved to WebGL2';
  console.log(`ok  plain http: no WebGPU, the app ${moved} and sat still while nothing changed`);
} catch (error) {
  console.error(`FAILED: ${error.message}`);
  await p.screenshot(join(out, 'plain-http-failed.png')).catch(() => {});
  status = 1;
} finally {
  await close();
}
process.exit(status);
