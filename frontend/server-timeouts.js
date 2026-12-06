/*
 * Node's http.Server applies a default 5-minute `requestTimeout` (and a
 * 60s `headersTimeout`) to every incoming request. Large / slow uploads that
 * are proxied through Next's `/api/:path*` rewrite (e.g. a multi-GB code-audit
 * zip) can take longer than that to be fully received, at which point Node
 * aborts the socket and the browser sees a gateway timeout.
 *
 * This preload (loaded via `node --require ./server-timeouts.js server.js`)
 * wraps http/https `createServer` so every server the Next standalone entry
 * creates has those receive-side timeouts disabled. It only affects how long
 * a request may take to arrive — it does not change response handling.
 */
'use strict';

const http = require('http');
const https = require('https');

function patch(mod) {
  const original = mod.createServer;
  if (typeof original !== 'function' || original.__siorfPatched) return;

  const wrapped = function (...args) {
    const server = original.apply(this, args);
    // 0 = no limit on receiving the full request / headers.
    server.requestTimeout = 0;
    server.headersTimeout = 0;
    // No per-socket inactivity timeout while a big body streams in.
    server.timeout = 0;
    // Keep idle keep-alive connections around a bit longer than the default.
    server.keepAliveTimeout = 120000;
    return server;
  };
  wrapped.__siorfPatched = true;
  mod.createServer = wrapped;
}

patch(http);
patch(https);
