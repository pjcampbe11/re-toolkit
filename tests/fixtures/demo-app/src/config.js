// demo-app/src/config.js
//
// A tiny stand-in for "an app you already trust". It exists only so the
// test fixture has real traffic AND real source code that built that traffic,
// which lets the repo test the whole "packet -> file:line" path offline.
//
// Hosts end in .demo.test (a reserved test TLD, never resolves on the
// internet). The fixture script points them all at 127.0.0.1.

'use strict';

// Where the app thinks it is talking to. The SNI (TLS server name) and the
// HTTP Host header both carry these names, so they show up in the capture.
const ENDPOINTS = {
  telemetry: 'telemetry.demo.test', // analytics events (HTTP/2)
  config: 'cfg.demo.test',          // remote config fetch (HTTP/1.1)
  crash: 'crash.demo.test',         // crash report upload (HTTP/1.1)
};

// One port for everything: the fixture server listens here on loopback.
const PORT = Number(process.env.DEMO_PORT || 8443);

module.exports = { ENDPOINTS, PORT };
