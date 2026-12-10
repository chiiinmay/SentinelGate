import http from 'node:http';
import { performance } from 'node:perf_hooks';
import { startSentinelGate } from '../server.js';
import { runEvaluationBenchmark } from './benchmark.js';

function requestOnce({ port, path, method = 'GET', headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const reqHeaders = { ...headers };
    let payload = null;
    if (body) {
      payload = JSON.stringify(body);
      reqHeaders['Content-Type'] = 'application/json';
      reqHeaders['Content-Length'] = Buffer.byteLength(payload);
    }
    const t0 = performance.now();
    const req = http.request(
      { hostname: '127.0.0.1', port, path, method, headers: reqHeaders },
      (res) => {
        let raw = '';
        res.on('data', (c) => (raw += c));
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            latencyMs: performance.now() - t0,
            decision: res.headers['x-sentinelgate-decision'] || 'NONE',
            risk: Number(res.headers['x-sentinelgate-risk'] || 0),
            body: raw,
          });
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[idx];
}

function summarizeLatencies(latencies) {
  const sorted = latencies.slice().sort((a, b) => a - b);
  const avg = latencies.reduce((a, b) => a + b, 0) / latencies.length;
  return {
    count: latencies.length,
    avgMs: Number(avg.toFixed(3)),
    p95Ms: Number(percentile(sorted, 95).toFixed(3)),
    p99Ms: Number(percentile(sorted, 99).toFixed(3)),
  };
}

async function runAudit() {
  const app = await startSentinelGate({ targetPort: 0, gatewayPort: 0, dashboardPort: 0, silent: true });
  const token = app.gateway.simulatorToken;

  try {
    // Warmup 20 requests
    for (let i = 0; i < 20; i++) {
      await requestOnce({ port: app.ports.target, path: '/api/products' });
      await requestOnce({
        port: app.ports.gateway,
        path: '/api/products',
        headers: {
          'User-Agent': 'Mozilla/5.0 Chrome/126.0',
          'Accept-Language': 'en-US',
          Accept: 'application/json',
          'X-Simulator-Client': `warmup-${i}`,
          'X-Simulator-Token': token,
        },
      });
    }

    // 1. Direct vs Proxy 1000-request latency benchmark (spread across simulated normal clients so AI pipeline runs every request without banning)
    const directLatencies = [];
    for (let i = 0; i < 1000; i++) {
      const r = await requestOnce({ port: app.ports.target, path: '/api/products' });
      directLatencies.push(r.latencyMs);
    }

    const proxyLatencies = [];
    for (let i = 0; i < 1000; i++) {
      const r = await requestOnce({
        port: app.ports.gateway,
        path: '/api/products',
        headers: {
          'User-Agent': 'Mozilla/5.0 Chrome/126.0',
          'Accept-Language': 'en-US',
          Accept: 'application/json',
          'X-Simulator-Client': `bench-client-${i % 250}`,
          'X-Simulator-Token': token,
        },
      });
      proxyLatencies.push(r.latencyMs);
    }

    // 2. Sanity checks on live proxy
    app.gateway.clearStats();

    // 5 normal requests
    const normal5 = [];
    for (let i = 0; i < 5; i++) {
      normal5.push(
        await requestOnce({
          port: app.ports.gateway,
          path: '/api/products',
          headers: {
            'User-Agent': 'Mozilla/5.0 Chrome/126.0',
            'Accept-Language': 'en-US',
            Accept: 'application/json',
            'X-Simulator-Client': 'sanity-normal',
            'X-Simulator-Token': token,
          },
        })
      );
    }

    // 30 failed logins (brute-force escalation)
    const bf30 = [];
    for (let i = 0; i < 30; i++) {
      bf30.push(
        await requestOnce({
          port: app.ports.gateway,
          path: '/api/login',
          method: 'POST',
          headers: {
            'User-Agent': 'Mozilla/5.0 Chrome/126.0',
            'Accept-Language': 'en-US',
            Accept: 'application/json',
            'X-Simulator-Client': 'sanity-bf',
            'X-Simulator-Token': token,
          },
          body: { username: 'alice', password: `wrong-${i}` },
        })
      );
    }

    // Sequential scraper hitting /api/products/1..25 quickly
    const seqScraper = [];
    for (let i = 1; i <= 25; i++) {
      seqScraper.push(
        await requestOnce({
          port: app.ports.gateway,
          path: `/api/products/${((i - 1) % 5) + 1}`,
          headers: {
            'User-Agent': 'python-requests/2.31.0',
            'X-Simulator-Client': 'sanity-scraper',
            'X-Simulator-Token': token,
          },
        })
      );
    }

    // Flood of 200 requests rapidly
    const flood200 = [];
    for (let i = 0; i < 200; i++) {
      flood200.push(
        await requestOnce({
          port: app.ports.gateway,
          path: '/api/products',
          headers: {
            'User-Agent': 'Go-http-client/1.1',
            'X-Simulator-Client': 'sanity-flood',
            'X-Simulator-Token': token,
          },
        })
      );
    }

    // Recon probe
    const reconLogs = [];
    for (const p of ['/.env', '/admin', '/wp-login.php']) {
      reconLogs.push(
        await requestOnce({
          port: app.ports.gateway,
          path: p,
          headers: {
            'User-Agent': 'Nikto/2.1.6',
            'X-Simulator-Client': 'sanity-recon',
            'X-Simulator-Token': token,
          },
        })
      );
    }

    // Collect 5 distinct blocked log entries with exact explanations & features
    const blockedSamples = app.gateway.logs
      .filter((l) => l.decision === 'BLOCK')
      .reduce((acc, entry) => {
        if (!acc.some((x) => x.clientId === entry.clientId && x.path === entry.path) && acc.length < 5) {
          acc.push({
            id: entry.id,
            clientId: entry.clientId,
            method: entry.method,
            path: entry.path,
            riskScore: entry.riskScore,
            riskTier: entry.riskTier,
            aiDetails: entry.aiDetails,
            explanations: entry.explanations,
            features: entry.features,
          });
        }
        return acc;
      }, []);

    const evaluation = runEvaluationBenchmark();

    console.log(
      JSON.stringify(
        {
          latencyBenchmark1000: {
            directTarget: summarizeLatencies(directLatencies),
            throughProxy: summarizeLatencies(proxyLatencies),
          },
          sanityResults: {
            normal5Decisions: normal5.map((r) => `${r.status}:${r.decision}(${r.risk})`),
            bruteForce30Progression: bf30.slice(0, 14).map((r) => `${r.status}:${r.decision}(${r.risk})`),
            scraper25Summary: {
              allowed: seqScraper.filter((r) => r.decision === 'ALLOW').length,
              monitored: seqScraper.filter((r) => r.decision === 'MONITOR').length,
              rateLimited: seqScraper.filter((r) => r.decision === 'RATE_LIMIT').length,
              blocked: seqScraper.filter((r) => r.decision === 'BLOCK').length,
            },
            flood200Summary: {
              allowed: flood200.filter((r) => r.decision === 'ALLOW').length,
              monitored: flood200.filter((r) => r.decision === 'MONITOR').length,
              rateLimited: flood200.filter((r) => r.decision === 'RATE_LIMIT').length,
              blocked: flood200.filter((r) => r.decision === 'BLOCK').length,
              http429: flood200.filter((r) => r.status === 429).length,
              http403: flood200.filter((r) => r.status === 403).length,
            },
          },
          fiveBlockedExamples: blockedSamples,
          evaluation,
        },
        null,
        2
      )
    );
  } finally {
    await app.stop();
  }
}

runAudit().catch((err) => {
  console.error(err);
  process.exit(1);
});
