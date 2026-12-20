// demo-app/src/crash.js
//
// Uploads a crash report over HTTP/1.1 with a form-encoded body and a bearer
// token. The capture tooling should flag both: a body that carries data, and
// an Authorization header (presence only; the value is never printed).

'use strict';

const https = require('node:https');
const { ENDPOINTS, PORT } = require('./config');

function uploadCrash(deviceId, stack) {
  return new Promise((resolve, reject) => {
    const body = new URLSearchParams({ device_id: deviceId, stack }).toString();
    const req = https.request({
      host: '127.0.0.1',
      port: PORT,
      method: 'PUT',
      path: '/api/crash-reports',
      servername: ENDPOINTS.crash,
      headers: {
        Host: ENDPOINTS.crash,
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': Buffer.byteLength(body),
        Authorization: 'Bearer fixture-not-a-real-token',
      },
      rejectUnauthorized: false, // fixture-only, self-signed cert
      agent: false,
    }, (res) => { res.resume(); res.on('end', resolve); });
    req.on('error', reject);
    req.end(body);
  });
}

module.exports = { uploadCrash };
