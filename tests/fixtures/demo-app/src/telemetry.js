// demo-app/src/telemetry.js
//
// Sends an analytics batch over HTTP/2. This is the kind of request the repo
// is built to find: it carries identifiers (device_id, install_id) in a JSON
// body, on a connection the user never sees.

'use strict';

const http2 = require('node:http2');
const { ENDPOINTS, PORT } = require('./config');

function sendTelemetry(deviceId) {
  return new Promise((resolve, reject) => {
    // Connect to loopback but present the telemetry host name as SNI.
    // rejectUnauthorized:false is ONLY because the fixture server uses a
    // throwaway self-signed certificate. Never copy this into real code.
    const session = http2.connect(`https://127.0.0.1:${PORT}`, {
      servername: ENDPOINTS.telemetry,
      rejectUnauthorized: false,
    });
    session.on('error', reject);

    const body = JSON.stringify({
      device_id: deviceId,
      install_id: 'inst-7f3a',
      events: [{ name: 'app_open', ts: 1766160000 }],
    });

    const req = session.request({
      ':method': 'POST',
      ':path': '/v1/collect',
      ':authority': ENDPOINTS.telemetry,
      'content-type': 'application/json',
      'x-sdk-version': '4.2.0',
    });
    req.on('response', () => {});
    req.on('data', () => {});
    req.on('end', () => { session.close(); resolve(); });
    req.on('error', reject);
    req.end(body);
  });
}

module.exports = { sendTelemetry };
