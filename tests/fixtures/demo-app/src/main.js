// demo-app/src/main.js
//
// Entry point. Runs the three outbound calls one after another so the
// capture has a predictable order: config (GET), telemetry (POST, HTTP/2),
// crash (PUT). A fourth call, a plain health check, carries no data on
// purpose so the tooling can show it filters "no data" requests out.

'use strict';

const https = require('node:https');
const { ENDPOINTS, PORT } = require('./config');
const { fetchConfig } = require('./remote_config');
const { sendTelemetry } = require('./telemetry');
const { uploadCrash } = require('./crash');

function healthCheck() {
  return new Promise((resolve, reject) => {
    const req = https.request({
      host: '127.0.0.1', port: PORT, method: 'GET', path: '/healthz',
      servername: ENDPOINTS.config, headers: { Host: ENDPOINTS.config },
      rejectUnauthorized: false, agent: false,
    }, (res) => { res.resume(); res.on('end', resolve); });
    req.on('error', reject);
    req.end();
  });
}

async function main() {
  const deviceId = 'dev-0000-demo';
  await fetchConfig('3.1.4', 'en-US');
  await sendTelemetry(deviceId);
  await uploadCrash(deviceId, 'TypeError at render()');
  await healthCheck();
}

main().catch((err) => { console.error(err); process.exit(1); });
