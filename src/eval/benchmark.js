import { performance } from 'node:perf_hooks';
import { RiskEngine } from '../ml/riskEngine.js';

const STATIC_PATH_SIGNATURES = [/\/admin/i, /\/\.env/i, /\/\.git/i, /\/wp-login/i, /\/etc\/passwd/i, /union\s+select/i, /<script/i];
const STATIC_UA_SIGNATURES = [/sqlmap/i, /nikto/i, /nmap/i, /masscan/i];

/**
 * Traditional Static-Rule WAF Baseline for comparative evaluation.
 * Relies solely on static signatures and a rigid request-rate threshold.
 */
export class StaticRuleWaf {
  constructor({ staticRpmLimit = 22 } = {}) {
    this.staticRpmLimit = staticRpmLimit;
  }

  evaluate(features, reqInfo) {
    const ua = String(reqInfo.headers?.['user-agent'] || '');
    const path = reqInfo.path || '';

    if (STATIC_PATH_SIGNATURES.some((rx) => rx.test(path))) {
      return { flagged: true, action: 'BLOCK', reason: 'Static path signature match' };
    }
    if (STATIC_UA_SIGNATURES.some((rx) => rx.test(ua))) {
      return { flagged: true, action: 'BLOCK', reason: 'Static scanner UA match' };
    }
    if (features.requestsPerMinute > this.staticRpmLimit) {
      return { flagged: true, action: 'RATE_LIMIT', reason: `Static rate limit > ${this.staticRpmLimit} rpm` };
    }
    return { flagged: false, action: 'ALLOW', reason: 'No static rule triggered' };
  }
}

/**
 * Generates an independent, realistic, overlapping evaluation dataset
 * (distinct from the baseline training generator) including borderline legitimate
 * bursts, mobile/API clients, and stealthy low-rate attacks.
 */
function buildEvaluationDataset() {
  const browserHeaders = {
    'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0',
    accept: 'application/json',
    'accept-language': 'en-US,en;q=0.9',
  };
  const apiHeaders = {
    'user-agent': 'AcmeMobileApp/2.4 (iOS 18.0)',
    accept: 'application/json',
  };

  const cases = [];

  // 1. Normal browsing (25 samples)
  for (let i = 0; i < 25; i++) {
    cases.push({
      category: 'Normal browsing',
      malicious: false,
      clientId: `norm-${i}`,
      reqInfo: { ts: 1000 + i * 1000, path: '/api/products', query: '', method: 'GET', headers: browserHeaders },
      features: {
        requestsPerMinute: 4 + (i % 10),
        avgInterArrivalMs: 2000 + (i % 6) * 550,
        interArrivalJitter: 550 + (i % 4) * 280,
        endpointEntropy: 1.0 + (i % 3) * 0.35,
        authFailureRate: 0,
        errorRate: i % 8 === 0 ? 0.1 : 0,
        botSignalScore: 0,
        sensitivePathRatio: 0,
        sequentialAccessRatio: 0,
        windowCount: 5,
      },
    });
  }

  // 2. Normal user login & occasional expired session (10 samples)
  for (let i = 0; i < 10; i++) {
    cases.push({
      category: 'Normal user login',
      malicious: false,
      clientId: `login-${i}`,
      reqInfo: { ts: 2000 + i * 1000, path: '/api/login', query: '', method: 'POST', headers: browserHeaders },
      features: {
        requestsPerMinute: 3 + (i % 5),
        avgInterArrivalMs: 2800,
        interArrivalJitter: 850,
        endpointEntropy: 0.9,
        authFailureRate: i % 4 === 0 ? 0.25 : 0,
        errorRate: i % 4 === 0 ? 0.25 : 0,
        botSignalScore: 0,
        sensitivePathRatio: 0,
        sequentialAccessRatio: 0,
        windowCount: 4,
      },
    });
  }

  // 3. Legitimate unusual / heavy power-user burst (12 samples, borderline high rate/low jitter)
  for (let i = 0; i < 12; i++) {
    const heavyNoise = i >= 10; // 2 extreme power-user outliers to reflect real-world ambiguity
    cases.push({
      category: 'Legitimate unusual activity',
      malicious: false,
      clientId: `burst-legit-${i}`,
      reqInfo: {
        ts: 3000 + i * 350,
        path: `/api/products/${(i % 5) + 1}`,
        query: '',
        method: 'GET',
        headers: i % 3 === 0 ? apiHeaders : browserHeaders,
      },
      features: {
        requestsPerMinute: heavyNoise ? 44 : 24 + (i % 4),
        avgInterArrivalMs: heavyNoise ? 310 : 540 + (i % 3) * 80,
        interArrivalJitter: heavyNoise ? 110 : 280,
        endpointEntropy: 2.0,
        authFailureRate: 0,
        errorRate: 0,
        botSignalScore: i % 3 === 0 ? 0.2 : 0,
        sensitivePathRatio: 0,
        sequentialAccessRatio: 0.1,
        windowCount: 7,
      },
    });
  }

  // 4. Excessive request frequency / HTTP Flood (12 samples)
  for (let i = 0; i < 12; i++) {
    cases.push({
      category: 'Excessive request frequency',
      malicious: true,
      clientId: `flood-${i}`,
      reqInfo: { ts: 4000 + i * 50, path: '/api/products', query: '', method: 'GET', headers: { 'user-agent': 'Go-http-client/1.1' } },
      features: {
        requestsPerMinute: 95 + i * 8,
        avgInterArrivalMs: 45,
        interArrivalJitter: 12,
        endpointEntropy: 0.1,
        authFailureRate: 0,
        errorRate: 0,
        botSignalScore: 0.65,
        sensitivePathRatio: 0,
        sequentialAccessRatio: 0,
        windowCount: 20,
      },
    });
  }

  // 5. Repeated authentication failures — including stealth low-rate brute-force (12 samples)
  for (let i = 0; i < 12; i++) {
    const stealth = i >= 9; // slow brute force: 8 req/min, browser headers, 50% failure
    cases.push({
      category: 'Repeated authentication failures',
      malicious: true,
      clientId: `bf-${i}`,
      reqInfo: { ts: 5000 + i * 400, path: '/api/login', query: '', method: 'POST', headers: browserHeaders },
      features: {
        requestsPerMinute: stealth ? 8 : 16 + (i % 5),
        avgInterArrivalMs: stealth ? 950 : 320,
        interArrivalJitter: stealth ? 220 : 45,
        endpointEntropy: 0.0,
        authFailureRate: stealth ? 0.5 : 0.85,
        errorRate: stealth ? 0.5 : 0.85,
        botSignalScore: stealth ? 0 : 0.15,
        sensitivePathRatio: 0,
        sequentialAccessRatio: 0,
        windowCount: 8,
      },
    });
  }

  // 6. Unusual endpoint access / Recon (10 samples)
  for (let i = 0; i < 10; i++) {
    const paths = ['/.env', '/admin', '/wp-login.php', '/.git/config', '/config.json'];
    cases.push({
      category: 'Unusual endpoint access',
      malicious: true,
      clientId: `recon-${i}`,
      reqInfo: { ts: 6000 + i * 200, path: paths[i % paths.length], query: '', method: 'GET', headers: { 'user-agent': 'Nikto/2.1.6' } },
      features: {
        requestsPerMinute: 18,
        avgInterArrivalMs: 180,
        interArrivalJitter: 35,
        endpointEntropy: 2.3,
        authFailureRate: 0,
        errorRate: 0.9,
        botSignalScore: 0.85,
        sensitivePathRatio: 0.8,
        sequentialAccessRatio: 0,
        windowCount: 6,
      },
    });
  }

  // 7. Automated scraping pattern — including browser-spoofed sequential scrapers (12 samples)
  for (let i = 0; i < 12; i++) {
    const spoofedSlow = i >= 9; // spoofed browser UA, moderate pace, sequential IDs
    cases.push({
      category: 'Automated scraping pattern',
      malicious: true,
      clientId: `scrape-${i}`,
      reqInfo: {
        ts: 7000 + i * 300,
        path: `/api/products/${(i % 5) + 1}`,
        query: '',
        method: 'GET',
        headers: spoofedSlow ? browserHeaders : { 'user-agent': 'python-requests/2.31.0' },
      },
      features: {
        requestsPerMinute: spoofedSlow ? 14 : 19,
        avgInterArrivalMs: spoofedSlow ? 620 : 140,
        interArrivalJitter: spoofedSlow ? 140 : 18,
        endpointEntropy: 2.2,
        authFailureRate: 0,
        errorRate: 0,
        botSignalScore: spoofedSlow ? 0 : 0.85,
        sensitivePathRatio: 0,
        sequentialAccessRatio: spoofedSlow ? 0.75 : 0.9,
        windowCount: 12,
      },
    });
  }

  return cases;
}

function computeMetrics(predictions, latenciesMs) {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  for (const p of predictions) {
    if (p.actual && p.predicted) tp++;
    else if (!p.actual && p.predicted) fp++;
    else if (!p.actual && !p.predicted) tn++;
    else if (p.actual && !p.predicted) fn++;
  }

  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1Score = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const falsePositiveRate = fp + tn > 0 ? fp / (fp + tn) : 0;
  const accuracy = (tp + tn) / Math.max(1, predictions.length);
  const totalMs = latenciesMs.reduce((a, b) => a + b, 0);
  const avgDetectionLatencyMs = totalMs / Math.max(1, latenciesMs.length);
  const throughputReqPerSec = totalMs > 0 ? (predictions.length / totalMs) * 1000 : 0;

  return {
    totalSamples: predictions.length,
    confusionMatrix: { tp, fp, tn, fn },
    precision: Number((precision * 100).toFixed(2)),
    recall: Number((recall * 100).toFixed(2)),
    f1Score: Number((f1Score * 100).toFixed(2)),
    falsePositiveRate: Number((falsePositiveRate * 100).toFixed(2)),
    accuracy: Number((accuracy * 100).toFixed(2)),
    avgDetectionLatencyMs: Number(avgDetectionLatencyMs.toFixed(4)),
    throughputReqPerSec: Math.round(throughputReqPerSec),
  };
}

function toVector(f) {
  return [
    f.requestsPerMinute,
    f.avgInterArrivalMs,
    f.interArrivalJitter,
    f.endpointEntropy,
    f.authFailureRate,
    f.errorRate,
    f.botSignalScore,
    f.sensitivePathRatio,
  ];
}

function evaluateMode(dataset, mode) {
  const engine = new RiskEngine();
  engine.updatePolicy({ detectionMode: mode, tempBlockSeconds: 0 });
  const preds = [];
  const lats = [];

  for (const sample of dataset) {
    const t0 = performance.now();
    const res = engine.evaluate(sample.clientId, sample.features, toVector(sample.features), sample.reqInfo);
    lats.push(performance.now() - t0);
    preds.push({
      actual: sample.malicious,
      predicted: res.decision !== 'ALLOW',
      decision: res.decision,
      category: sample.category,
    });
  }
  return { metrics: computeMetrics(preds, lats), preds };
}

/**
 * Run comparative evaluation benchmark:
 * Hybrid (SentinelGate AI + Behavioural Rules) vs Rules-Only vs ML-Only vs Static-Rule WAF.
 */
export function runEvaluationBenchmark() {
  const dataset = buildEvaluationDataset();

  const hybrid = evaluateMode(dataset, 'hybrid');
  const rulesOnly = evaluateMode(dataset, 'rules_only');
  const mlOnly = evaluateMode(dataset, 'ml_only');

  const staticWaf = new StaticRuleWaf({ staticRpmLimit: 22 });
  const staticPreds = [];
  const staticLats = [];

  for (const sample of dataset) {
    const t0 = performance.now();
    const res = staticWaf.evaluate(sample.features, sample.reqInfo);
    staticLats.push(performance.now() - t0);
    staticPreds.push({
      actual: sample.malicious,
      predicted: res.flagged,
      decision: res.action,
      category: sample.category,
    });
  }
  const staticBaseline = computeMetrics(staticPreds, staticLats);

  const categoryBreakdown = {};
  for (let i = 0; i < dataset.length; i++) {
    const sample = dataset[i];
    if (!categoryBreakdown[sample.category]) {
      categoryBreakdown[sample.category] = {
        category: sample.category,
        expected: sample.malicious ? 'Flag / Block' : 'Allow',
        samples: 0,
        sentinelCorrect: 0,
        rulesOnlyCorrect: 0,
        staticCorrect: 0,
        sampleSentinelDecision: hybrid.preds[i].decision,
        sampleStaticDecision: staticPreds[i].decision,
      };
    }
    const cb = categoryBreakdown[sample.category];
    cb.samples++;
    if (hybrid.preds[i].predicted === sample.malicious) cb.sentinelCorrect++;
    if (rulesOnly.preds[i].predicted === sample.malicious) cb.rulesOnlyCorrect++;
    if (staticPreds[i].predicted === sample.malicious) cb.staticCorrect++;
  }

  return {
    generatedAt: new Date().toISOString(),
    datasetSize: dataset.length,
    sentinelGate: hybrid.metrics,
    rulesOnly: rulesOnly.metrics,
    mlOnly: mlOnly.metrics,
    staticBaseline,
    testCases: Object.values(categoryBreakdown),
  };
}
