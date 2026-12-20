// demo-app/src/remote_config.js
//
// Fetches remote config over HTTP/1.1. The data it sends rides in the query
// string (app_version, locale), which is easy to miss when you only look at
// request bodies.

'use strict';

const https = require('node:https');
const { ENDPOINTS, PORT } = require('./config');

function fetchConfig(appVersion, locale) {
  return new Promise((resolve, reject) => {
    const query = new URLSearchParams({ app_version: appVersion, locale });
    const req = https.request({
      host: '127.0.0.1',
      port: PORT,
      method: 'GET',
      path: `/config?${query}`,
      servername: ENDPOINTS.config,      // SNI
      headers: { Host: ENDPOINTS.config }, // HTTP Host header
      rejectUnauthorized: false,           // fixture-only, self-signed cert
      agent: false,                        // new connection, so SNI is per-request
    }, (res) => { res.resume(); res.on('end', resolve); });
    req.on('error', reject);
    req.end();
  });
}

module.exports = { fetchConfig };
