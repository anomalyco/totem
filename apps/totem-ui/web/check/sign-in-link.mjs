// The one-click sign-in link (`#token=...`) on a slow load: the page's first script takes the
// token out of the address bar and the tab's history entry before anything else runs, so it is
// gone while the app is still loading, and signing in still works once it has.
//
// `watchAddressBar` goes before the first load (it records the address at every element the
// page adds); `signInWithHeldApp` opens the link with the app's wasm held back, checks the
// address bar, the history entry and every recorded address after the first script, then lets
// the wasm load. Once the app is up it has taken the token: the key it waited under is gone.

export async function watchAddressBar(session) {
  await session.send('Page.addScriptToEvaluateOnNewDocument', {
    source: `window.__addresses = [];
      new MutationObserver((records) => {
        for (const record of records) for (const node of record.addedNodes) {
          if (node.nodeType === 1) window.__addresses.push({ tag: node.tagName, href: location.href });
        }
      }).observe(document, { childList: true, subtree: true });
      document.addEventListener('readystatechange', () =>
        window.__addresses.push({ tag: 'readystate ' + document.readyState, href: location.href }));`,
  });
}

export async function signInWithHeldApp({ p, session, url, token, expect, whileHeld = async () => {} }) {
  const held = [];
  let holding = true;
  session.on((m) => {
    if (m.method !== 'Fetch.requestPaused') return;
    if (holding) held.push(m.params.requestId);
    else session.send('Fetch.continueRequest', { requestId: m.params.requestId }).catch(() => {});
  });
  await session.send('Fetch.enable', { patterns: [{ urlPattern: '*app_bg.wasm*', requestStage: 'Request' }] });
  await p.goto(url);
  await p.until("document.querySelector('#loading') && document.readyState !== 'loading'", 'the loading cover');
  for (let n = 0; n < 300 && held.length === 0; n += 1) await p.frame();
  const secret = [token, encodeURIComponent(token)];
  const shows = (text) => secret.some((s) => text.includes(s)) || /[#&]token=/.test(text);
  // The wasm has not arrived: the app has not run a line, and the token is already gone.
  expect(held.length > 0, 'the app never asked for its wasm');
  expect(!(await p.eval("document.querySelector('[data-rune-a11y]')")), 'the app started while its wasm was held');
  const href = await p.eval('location.href');
  expect(!shows(href), `while the app loads, the address bar shows ${href}`);
  const { entries } = await session.send('Page.getNavigationHistory');
  for (const entry of entries) expect(!shows(entry.url), `the tab's history keeps ${entry.url}`);
  const addresses = await p.eval('window.__addresses');
  const first = addresses.findIndex((a) => a.tag === 'SCRIPT');
  expect(first >= 0, `no script seen: ${JSON.stringify(addresses)}`);
  for (const a of addresses.slice(first + 1)) {
    expect(!shows(a.href), `after the first script, at ${a.tag}, the address bar showed the token`);
  }
  // The token waits for the app where the app keeps its connection, under a key of its own.
  const kept = await p.eval("localStorage.getItem('totem.signInLink')");
  expect(kept === `#token=${encodeURIComponent(token)}`, `the token was not kept for the app: ${kept}`);
  await whileHeld();
  holding = false;
  for (const requestId of held.splice(0)) await session.send('Fetch.continueRequest', { requestId });
  await session.send('Fetch.disable');
  await p.until("localStorage.getItem('totem.signInLink') === null", 'the app to take the token', 30000);
  console.log(`    the address bar was ${href} while the app loaded (${addresses.length - first - 1} reads after the first script)`);
}
