import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { IsolationForest } from '../src/ml/isolationForest.js';
import { LocalOutlierFactor } from '../src/ml/localOutlierFactor.js';
import { StatisticalDetector } from '../src/ml/statisticalDetector.js';
import { BehaviourTracker, FEATURE_NAMES } from '../src/ml/featureExtractor.js';
import { RiskEngine, classifyRisk } from '../src/ml/riskEngine.js';
import { runEvaluationBenchmark } from '../src/eval/benchmark.js';
import { startSentinelGate } from '../src/server.js';
import { startCloudServer } from '../src/cloudServer.js';
import { SCENARIOS } from '../src/simulator/trafficSimulator.js';

test('AI Ensemble (IsolationForest, LOF, StatisticalDetector) distinguishes normal vs anomalous vectors', () => {
  const normalData = Array.from({ length: 100 }, () => [
    5 + Math.random() * 6,
    2500 + Math.random() * 1500,
    700 + Math.random() * 400,
    1.1 + Math.random() * 0.5,
    0,
    0,
    0.05,
    0,
  ]);

  const forest = new IsolationForest({ numTrees: 50, sampleSize: 64 });
  forest.fit(normalData);

  const lof = new LocalOutlierFactor({ k: 8 });
  lof.fit(normalData);

  const stat = new StatisticalDetector(FEATURE_NAMES);
  stat.fit(normalData);

  const typical = [7, 3000, 800, 1.2, 0, 0, 0.05, 0];
  const anomaly = [180, 35, 10, 0.2, 0.9, 0.9, 0.95, 0.8];

  assert.ok(forest.score(anomaly) > forest.score(typical));
  assert.ok(lof.score(anomaly).lof > lof.score(typical).lof);
  assert.ok(stat.score(anomaly).score > stat.score(typical).score);
  assert.ok(stat.score(anomaly).maxZ > 3);
});

test('Edge cases: empty request, missing User-Agent, 5KB query string, and concurrent clients', async () => {
  const tracker = new BehaviourTracker({ maxTrackedClients: 10 });
  const engine = new RiskEngine();

  // 1. Empty reqInfo
  const emptyRes = tracker.recordAndExtract('edge-empty', {});
  assert.equal(emptyRes.event.path, '/');
  assert.equal(emptyRes.event.method, 'GET');
  assert.ok(Number.isFinite(emptyRes.features.requestsPerMinute));
  const emptyEval = engine.evaluate('edge-empty', emptyRes.features, tracker.toVector(emptyRes.features), {});
  assert.ok(Number.isFinite(emptyEval.riskScore));

  // 2. Missing User-Agent increases botSignalScore
  const noUa = tracker.recordAndExtract('edge-noua', { path: '/api/products', headers: {} });
  assert.ok(noUa.features.botSignalScore >= 0.5);

  // 3. Very long query string (5000 chars) is bounded and flagged without ReDoS
  const longQuery = 'q=' + 'a'.repeat(5000);
  const longRes = tracker.recordAndExtract('edge-longq', {
    path: '/api/search',
    query: longQuery,
    headers: { 'user-agent': 'Mozilla/5.0 Chrome/126.0', 'accept-language': 'en-US', accept: '*/*' },
  });
  assert.equal(longRes.features.maxQueryLength, 5002);
  const longEval = engine.evaluate('edge-longq', longRes.features, tracker.toVector(longRes.features), {
    path: '/api/search',
  });
  assert.ok(longEval.explanations.some((e) => e.factor === 'Oversized Query String'));

  // 4. Memory bound enforcement (maxTrackedClients = 10)
  for (let i = 0; i < 25; i++) {
    tracker.recordAndExtract(`mem-client-${i}`, { path: '/' });
  }
  assert.ok(tracker.clients.size <= 10, `Expected <= 10 clients, got ${tracker.clients.size}`);

  // 5. Concurrent clients remain isolated
  await Promise.all(
    Array.from({ length: 8 }, async (_, idx) => {
      const cid = `concurrent-${idx}`;
      const { features } = tracker.recordAndExtract(cid, {
        path: idx % 2 === 0 ? '/api/products' : '/.env',
        headers: { 'user-agent': 'Mozilla/5.0 Chrome/126.0', 'accept-language': 'en-US', accept: '*/*' },
      });
      const ev = engine.evaluate(cid, features, tracker.toVector(features), {
        path: idx % 2 === 0 ? '/api/products' : '/.env',
      });
      if (idx % 2 === 0) assert.equal(ev.decision, 'ALLOW');
      else assert.ok(ev.riskScore >= 26);
    })
  );
});

test('ML model failure degrades gracefully to heuristic rules and disabling ML changes scores', () => {
  const tracker = new BehaviourTracker();
  const engine = new RiskEngine();

  const probeReq = {
    ts: Date.now(),
    path: '/api/products',
    method: 'GET',
    headers: { 'user-agent': 'Mozilla/5.0 Chrome/126.0', 'accept-language': 'en-US', accept: '*/*' },
  };
  const features = {
    requestsPerMinute: 25,
    avgInterArrivalMs: 650,
    interArrivalJitter: 180,
    endpointEntropy: 2.2,
    authFailureRate: 0.2,
    errorRate: 0.25,
    botSignalScore: 0.2,
    sensitivePathRatio: 0,
    sequentialAccessRatio: 0.1,
    maxQueryLength: 0,
    windowCount: 6,
  };
  const vec = tracker.toVector(features);

  engine.updatePolicy({ detectionMode: 'hybrid' });
  const hybridEval = engine.evaluate('ablate-1', features, vec, probeReq);

  engine.updatePolicy({ detectionMode: 'rules_only' });
  const rulesEval = engine.evaluate('ablate-1', features, vec, probeReq);

  assert.notEqual(
    hybridEval.riskScore,
    rulesEval.riskScore,
    'ML ensemble must actively influence risk scores when enabled'
  );

  // Simulate ML failure (untrained forest)
  engine.updatePolicy({ detectionMode: 'hybrid' });
  engine.forest.trained = false;
  const fallbackEval = engine.evaluate('ablate-1', features, vec, probeReq);
  assert.equal(fallbackEval.aiDetails.mlFallback, true);
  assert.ok(Number.isFinite(fallbackEval.riskScore));
});

test('RiskEngine classifies risk tiers, supports temp blocks with expiry recovery, and overrides', async () => {
  assert.equal(classifyRisk(15), 'Low');
  assert.equal(classifyRisk(35), 'Moderate');
  assert.equal(classifyRisk(60), 'High');
  assert.equal(classifyRisk(85), 'Critical');

  const tracker = new BehaviourTracker();
  const engine = new RiskEngine({
    onTempBlockExpired: (cid) => tracker.clearClient(cid),
  });

  const normalReq = {
    ts: Date.now(),
    path: '/api/products',
    query: '',
    method: 'GET',
    headers: {
      'user-agent': 'Mozilla/5.0 Chrome/126.0',
      'accept-language': 'en-US',
      accept: 'application/json',
    },
  };
  const { features: nf } = tracker.recordAndExtract('10.0.0.1', normalReq);
  const normalEval = engine.evaluate('10.0.0.1', nf, tracker.toVector(nf), normalReq);
  assert.equal(normalEval.decision, 'ALLOW');
  assert.equal(normalEval.riskTier, 'Low');

  // Short 0.15s temp block recovers automatically
  engine.tempBlockClient('10.0.0.1', 0.15, 'Short test ban');
  const blocked = engine.evaluate('10.0.0.1', nf, tracker.toVector(nf), normalReq);
  assert.equal(blocked.decision, 'BLOCK');

  await new Promise((r) => setTimeout(r, 220));
  const nowAfterWait = Date.now();
  engine.pruneExpired(nowAfterWait);
  const afterReq = { ...normalReq, ts: nowAfterWait };
  const afterWait = tracker.recordAndExtract('10.0.0.1', afterReq);
  const restored = engine.evaluate('10.0.0.1', afterWait.features, tracker.toVector(afterWait.features), afterReq);
  assert.equal(restored.decision, 'ALLOW');
});

test('Evaluation benchmark compares Hybrid vs Rules-Only vs ML-Only vs Static-Rule Baseline', () => {
  const report = runEvaluationBenchmark();
  assert.ok(report.datasetSize >= 90);
  assert.ok(report.sentinelGate.f1Score > report.staticBaseline.f1Score);
  assert.ok(report.sentinelGate.f1Score >= report.rulesOnly.f1Score);
  assert.ok(report.sentinelGate.falsePositiveRate < report.staticBaseline.falsePositiveRate);
});

test('End-to-end proxy parity, anti-spoofing, simulator, analytics, and benchmark APIs', async () => {
  const app = await startSentinelGate({
    targetPort: 0,
    gatewayPort: 0,
    dashboardPort: 0,
    silent: true,
  });

  try {
    // 1. Direct target vs through proxy return identical body
    const directRes = await fetch(`http://127.0.0.1:${app.ports.target}/api/products`);
    const proxyRes = await fetch(`http://127.0.0.1:${app.ports.gateway}/api/products`);
    assert.equal(directRes.status, proxyRes.status);
    assert.deepEqual(await directRes.json(), await proxyRes.json());

    // 2. X-Forwarded-For & X-Simulator-Client spoofing without token are ignored
    const spoofRes = await fetch(`http://127.0.0.1:${app.ports.gateway}/api/products`, {
      headers: {
        'X-Forwarded-For': '9.9.9.9',
        'X-Simulator-Client': '8.8.8.8',
      },
    });
    assert.equal(spoofRes.status, 200);
    const summaryAfterSpoof = await (await fetch(`http://127.0.0.1:${app.ports.dashboard}/api/summary`)).json();
    const clientIds = summaryAfterSpoof.clients.map((c) => c.clientId);
    assert.ok(!clientIds.includes('9.9.9.9'), 'Untrusted X-Forwarded-For must not be trusted');
    assert.ok(!clientIds.includes('8.8.8.8'), 'X-Simulator-Client without valid token must be ignored');

    // 3. Normal user browsing should be ALLOWED with 200 OK
    const token = app.gateway.simulatorToken;
    const normalRes = await SCENARIOS.normal.run(app.ports.gateway, { simulatorToken: token });
    assert.ok(
      normalRes.results.every((r) => r.status === 200 && r.decision === 'ALLOW'),
      `Expected all normal requests to be 200 ALLOW, got: ${JSON.stringify(normalRes.results)}`
    );

    // 4. Legitimate unusual burst should NOT be blocked or rate-limited
    const burstRes = await SCENARIOS.legitimate_burst.run(app.ports.gateway, { simulatorToken: token });
    assert.ok(
      burstRes.results.every((r) => r.status === 200),
      `Expected legitimate burst to pass without 403/429, got: ${JSON.stringify(burstRes.results)}`
    );

    // 5. Recon probing should be BLOCKED (403)
    const reconRes = await SCENARIOS.recon.run(app.ports.gateway, { simulatorToken: token });
    assert.ok(reconRes.results.some((r) => r.status === 403 && r.decision === 'BLOCK'));

    // 6. Brute-force should escalate to RATE_LIMIT or BLOCK
    const bfRes = await SCENARIOS.bruteforce.run(app.ports.gateway, { simulatorToken: token });
    assert.ok(bfRes.results.some((r) => r.decision === 'RATE_LIMIT' || r.decision === 'BLOCK'));

    // 7. Sequential scraper should be flagged (RATE_LIMIT or BLOCK)
    const scraperRes = await SCENARIOS.scraper.run(app.ports.gateway, { simulatorToken: token });
    assert.ok(scraperRes.results.some((r) => r.decision === 'RATE_LIMIT' || r.decision === 'BLOCK'));

    // 8. Analytics & Benchmark endpoints work
    const analyticsResp = await fetch(`http://127.0.0.1:${app.ports.dashboard}/api/analytics`);
    assert.equal(analyticsResp.status, 200);
    const analytics = await analyticsResp.json();
    assert.ok(analytics.totalRequests >= 30);

    const benchResp = await fetch(`http://127.0.0.1:${app.ports.dashboard}/api/benchmark`, { method: 'POST' });
    assert.equal(benchResp.status, 200);
  } finally {
    await app.stop();
  }
});

test('Single-port cloud server exposes /health, /proxy/* gateway, and /api/summary', async () => {
  const cloud = await startCloudServer({ port: 0, silent: true });
  const base = `http://127.0.0.1:${cloud.ports.public}`;
  try {
    const health = await fetch(`${base}/health`);
    assert.equal(health.status, 200);
    assert.equal((await health.json()).ok, true);

    const allowed = await fetch(`${base}/proxy/api/products`, {
      headers: {
        'User-Agent': 'Mozilla/5.0 Chrome/126.0',
        'Accept-Language': 'en-US',
        Accept: 'application/json',
      },
    });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.headers.get('x-sentinelgate-decision'), 'ALLOW');

    await fetch(`${base}/proxy/.env`, {
      headers: {
        'User-Agent': 'Nikto/2.1.6',
        'X-Forwarded-For': '203.0.113.55',
      },
    });
    const blocked = await fetch(`${base}/proxy/admin`, {
      headers: {
        'User-Agent': 'Nikto/2.1.6',
        'X-Forwarded-For': '203.0.113.55',
      },
    });
    assert.equal(blocked.status, 403);

    const summary = await (await fetch(`${base}/api/summary`)).json();
    assert.ok(summary.totalRequests >= 2);
    assert.ok(summary.blocked >= 1);

    const pdfRes = await fetch(`${base}/api/report/export/pdf`);
    assert.equal(pdfRes.status, 200);
    assert.equal(pdfRes.headers.get('content-type'), 'application/pdf');
    assert.match(pdfRes.headers.get('content-disposition') || '', /sentinelgate-report\.pdf/);
    const pdfBytes = Buffer.from(await pdfRes.arrayBuffer());
    assert.equal(pdfBytes.subarray(0, 5).toString('utf8'), '%PDF-');

    const pdfQueryRes = await fetch(`${base}/api/report/export?format=pdf`);
    assert.equal(pdfQueryRes.status, 200);
    assert.equal(pdfQueryRes.headers.get('content-type'), 'application/pdf');

    const jsonRes = await fetch(`${base}/api/report/export`);
    assert.equal(jsonRes.status, 200);
    const jsonReport = await jsonRes.json();
    assert.equal(jsonReport.title, 'SentinelGate Security & Performance Evaluation Report');
  } finally {
    await cloud.stop();
  }
});
