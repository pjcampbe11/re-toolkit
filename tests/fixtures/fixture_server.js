// tests/fixtures/fixture_server.js
//
// Loopback-only HTTPS server used to record the test capture. It speaks
// HTTP/2 and falls back to HTTP/1.1 (allowHTTP1), answers every request with
// a small JSON reply, and exits on SIGTERM. Cert and key paths come from the
// environment so make_fixture.sh can generate a throwaway pair each run.

'use strict';

const fs = require('node:fs');
const http2 = require('node:http2');

const server = http2.createSecureServer({
  key: fs.readFileSync(process.env.FIXTURE_KEY),
  cert: fs.readFileSync(process.env.FIXTURE_CERT),
  allowHTTP1: true,
});

server.on('request', (req, res) => {
  // Drain the request body, then reply. The reply content is irrelevant to
  // the tests; only the outbound requests are checked.
  req.on('data', () => {});
  req.on('end', () => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });
});

server.listen(Number(process.env.DEMO_PORT || 8443), '127.0.0.1', () => {
  console.log('fixture server listening');
});

process.on('SIGTERM', () => server.close(() => process.exit(0)));
