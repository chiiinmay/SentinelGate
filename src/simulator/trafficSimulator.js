import http from 'node:http';

function sendProxyRequest({ port, path, method = 'GET', headers = {}, body = null }) {
  return new Promise((resolve) => {
    const reqHeaders = { ...headers };
    let payload = null;
    if (body) {
      payload = JSON.stringify(body);
      reqHeaders['Content-Type'] = 'application/json';
      reqHeaders['Content-Length'] = Buffer.byteLength(payload);
    }

    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path,
        method,
        headers: reqHeaders,
      },
      (res) => {
        res.resume();
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            decision: res.headers['x-sentinelgate-decision'] || 'UNKNOWN',
            risk: Number(res.headers['x-sentinelgate-risk'] || 0),
          });
        });
      }
    );

    req.on('error', (err) => resolve({ status: 0, error: err.message }));
    if (payload) req.write(payload);
    req.end();
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const BROWSER_HEADERS = {
  'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36',
  Accept: 'application/json, text/html',
  'Accept-Language': 'en-US,en;q=0.9',
};

function simHeaders(base, client, simulatorToken) {
  const h = { ...base, 'X-Simulator-Client': client };
  if (simulatorToken) h['X-Simulator-Token'] = simulatorToken;
  return h;
}

export const SCENARIOS = {
  normal: {
    name: 'Normal User Browsing',
    description: 'Human-paced browsing, search, and valid login with browser headers.',
    async run(gatewayPort, { simulatorToken = '' } = {}) {
      const client = '10.0.1.15';
      const steps = [
        { path: '/', method: 'GET' },
        { path: '/api/products', method: 'GET' },
        { path: '/api/search?q=router', method: 'GET' },
        { path: '/api/products/1', method: 'GET' },
        { path: '/api/login', method: 'POST', body: { username: 'alice', password: 'sentinel2026' } },
        { path: '/api/profile', method: 'GET' },
      ];
      const results = [];
      for (const s of steps) {
        results.push(
          await sendProxyRequest({
            port: gatewayPort,
            path: s.path,
            method: s.method,
            headers: simHeaders(BROWSER_HEADERS, client, simulatorToken),
            body: s.body,
          })
        );
        await sleep(350 + Math.random() * 250);
      }
      return { scenario: 'normal', client, count: results.length, results };
    },
  },

  legitimate_burst: {
    name: 'Legitimate Unusual Activity',
    description: 'Authenticated user rapidly opening multiple product tabs (tests false-positive avoidance).',
    async run(gatewayPort, { simulatorToken = '' } = {}) {
      const client = '10.0.1.44';
      const paths = [
        '/api/products',
        '/api/products/1',
        '/api/products/3',
        '/api/search?q=networking',
        '/api/profile',
        '/',
      ];
      const results = [];
      for (const path of paths) {
        results.push(
          await sendProxyRequest({
            port: gatewayPort,
            path,
            method: 'GET',
            headers: simHeaders(BROWSER_HEADERS, client, simulatorToken),
          })
        );
        await sleep(240);
      }
      return { scenario: 'legitimate_burst', client, count: results.length, results };
    },
  },

  bruteforce: {
    name: 'Credential Brute-Force',
    description: 'Rapid repeated POST /api/login attempts with invalid passwords.',
    async run(gatewayPort, { simulatorToken = '' } = {}) {
      const client = '192.168.1.99';
      const results = [];
      for (let i = 0; i < 12; i++) {
        results.push(
          await sendProxyRequest({
            port: gatewayPort,
            path: '/api/login',
            method: 'POST',
            headers: simHeaders(BROWSER_HEADERS, client, simulatorToken),
            body: { username: 'alice', password: `wrong-pass-${i}` },
          })
        );
        await sleep(90);
      }
      return { scenario: 'bruteforce', client, count: results.length, results };
    },
  },

  scraper: {
    name: 'Automated Bot Scraper',
    description: 'High-cadence sequential scraping using python-requests UA and low inter-arrival jitter.',
    async run(gatewayPort, { simulatorToken = '' } = {}) {
      const client = '172.16.4.42';
      const results = [];
      for (let i = 0; i < 16; i++) {
        const id = (i % 5) + 1;
        results.push(
          await sendProxyRequest({
            port: gatewayPort,
            path: `/api/products/${id}`,
            method: 'GET',
            headers: simHeaders({ 'User-Agent': 'python-requests/2.31.0' }, client, simulatorToken),
          })
        );
        await sleep(75);
      }
      return { scenario: 'scraper', client, count: results.length, results };
    },
  },

  recon: {
    name: 'Endpoint Recon & Probing',
    description: 'Probing sensitive paths (/.env, /admin, /wp-login.php, /.git/config).',
    async run(gatewayPort, { simulatorToken = '' } = {}) {
      const client = '203.0.113.77';
      const paths = ['/.env', '/admin', '/wp-login.php', '/.git/config', '/config.json', '/etc/passwd'];
      const results = [];
      for (const path of paths) {
        results.push(
          await sendProxyRequest({
            port: gatewayPort,
            path,
            method: 'GET',
            headers: simHeaders({ 'User-Agent': 'Nikto/2.1.6' }, client, simulatorToken),
          })
        );
        await sleep(110);
      }
      return { scenario: 'recon', client, count: results.length, results };
    },
  },

  flood: {
    name: 'HTTP Burst Flood',
    description: 'High-volume burst of concurrent/rapid requests to /api/products.',
    async run(gatewayPort, { simulatorToken = '' } = {}) {
      const client = '198.51.100.12';
      const results = [];
      for (let i = 0; i < 24; i++) {
        results.push(
          await sendProxyRequest({
            port: gatewayPort,
            path: '/api/products',
            method: 'GET',
            headers: simHeaders({ 'User-Agent': 'Go-http-client/1.1' }, client, simulatorToken),
          })
        );
        await sleep(30);
      }
      return { scenario: 'flood', client, count: results.length, results };
    },
  },
};
