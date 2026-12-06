// A Shelly Gen2 relay on this computer, for the hub-features steps of the real-hub check: it
// answers Shelly.GetStatus and Switch.Set the way a Shelly Plus 1 does (see the Shelly codec in
// crates/totem-adapter-shelly/src/codec.rs), until it is told to stop answering, so the hub sees
// a device that answered once and then went silent.
//
//   node fake-shelly.mjs <port>
//
// GET /silent?v=1 makes it stop answering (requests hang, like a relay that lost its network);
// /silent?v=0 brings it back. Nothing else is served.

import { createServer } from 'node:http';

const port = Number(process.argv[2]);
if (!port) {
  console.error('Usage: node fake-shelly.mjs <port>');
  process.exit(2);
}
let on = true;
let silent = false;
createServer((req, res) => {
  const url = new URL(req.url, 'http://relay');
  if (url.pathname === '/silent') {
    silent = url.searchParams.get('v') === '1';
    res.end('ok');
    return;
  }
  if (silent) return;
  res.setHeader('content-type', 'application/json');
  if (url.pathname === '/rpc/Shelly.GetStatus') {
    res.end(JSON.stringify({ 'switch:0': { id: 0, output: on, source: 'http' } }));
  } else if (url.pathname === '/rpc/Switch.Set') {
    const was = on;
    on = url.searchParams.get('on') === 'true';
    res.end(JSON.stringify({ was_on: was }));
  } else {
    res.statusCode = 404;
    res.end('{}');
  }
}).listen(port, '127.0.0.1');
