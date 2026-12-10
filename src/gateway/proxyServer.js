import http from 'node:http';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import { performance } from 'node:perf_hooks';

/**
 * SentinelGate Reverse Proxy Security Gateway.
 * Intercepts all incoming HTTP requests, extracts behavioural features,
 * evaluates ensemble AI anomaly & risk score, enforces policy (ALLOW / MONITOR / RATE_LIMIT / BLOCK),
 * measures detection latency, and forwards permitted traffic to the protected upstream application.
 */
export class GatewayServer extends EventEmitter {
  constructor({
    targetHost = '127.0.0.1',
    targetPort,
    tracker,
    riskEngine,
    maxLogs = 250,
    trustProxy = false,
    simulatorToken = crypto.randomBytes(16).toString('hex'),
  }) {
    super();
    this.targetHost = targetHost;
    this.targetPort = targetPort;
    this.tracker = tracker;
    this.riskEngine = riskEngine;
    this.maxLogs = maxLogs;
    this.trustProxy = trustProxy;
    this.simulatorToken = simulatorToken;

    this._initStats();
    this.server = http.createServer((req, res) => this._handleRequest(req, res));
  }

  _initStats() {
    this.logs = [];
    this.stats = {
      totalRequests: 0,
      allowed: 0,
      monitored: 0,
      rateLimited: 0,
      blocked: 0,
      riskSum: 0,
      detectionLatencySumMs: 0,
      totalLatencySumMs: 0,
      riskTiers: { Low: 0, Moderate: 0, High: 0, Critical: 0 },
      threatFactors: {},
    };
  }

  _extractClientId(req) {
    const remote = (req.socket?.remoteAddress || '127.0.0.1').replace(/^::ffff:/, '');
    const isLoopback = remote === '127.0.0.1' || remote === '::1';

    // Only accept simulated client IDs when accompanied by the internal simulator token
    const simClient = req.headers['x-simulator-client'];
    const simToken = req.headers['x-simulator-token'];
    if (simClient && simToken && simToken === this.simulatorToken) {
      return String(simClient).slice(0, 64);
    }

    // Only trust X-Forwarded-For when explicitly configured behind a trusted local proxy
    if (this.trustProxy && isLoopback) {
      const xff = req.headers['x-forwarded-for'];
      if (xff) return String(xff).split(',')[0].trim().slice(0, 64);
    }

    return remote;
  }

  _recordLog(entry) {
    this.logs.unshift(entry);
    if (this.logs.length > this.maxLogs) {
      this.logs.pop();
    }

    this.stats.totalRequests++;
    this.stats.riskSum += entry.riskScore;
    this.stats.detectionLatencySumMs += entry.detectionLatencyMs || 0;
    this.stats.totalLatencySumMs += entry.latencyMs || 0;

    if (entry.riskTier && this.stats.riskTiers[entry.riskTier] !== undefined) {
      this.stats.riskTiers[entry.riskTier]++;
    }

    for (const exp of entry.explanations || []) {
      if (exp.impact > 0) {
        this.stats.threatFactors[exp.factor] = (this.stats.threatFactors[exp.factor] || 0) + 1;
      }
    }

    if (entry.decision === 'ALLOW') this.stats.allowed++;
    else if (entry.decision === 'MONITOR') this.stats.monitored++;
    else if (entry.decision === 'RATE_LIMIT') this.stats.rateLimited++;
    else if (entry.decision === 'BLOCK') this.stats.blocked++;

    this.emit('traffic', entry);
  }

  getSummary() {
    const n = this.stats.totalRequests;
    const avgRisk = n > 0 ? Number((this.stats.riskSum / n).toFixed(1)) : 0;
    const avgDetectionLatencyMs = n > 0 ? Number((this.stats.detectionLatencySumMs / n).toFixed(3)) : 0;
    const avgLatencyMs = n > 0 ? Number((this.stats.totalLatencySumMs / n).toFixed(2)) : 0;

    return {
      totalRequests: this.stats.totalRequests,
      allowed: this.stats.allowed,
      monitored: this.stats.monitored,
      rateLimited: this.stats.rateLimited,
      blocked: this.stats.blocked,
      avgRiskScore: avgRisk,
      avgDetectionLatencyMs,
      avgLatencyMs,
      riskTiers: this.stats.riskTiers,
      threatFactors: this.stats.threatFactors,
      recentLogs: this.logs.slice(0, 80),
      clients: this.tracker.getClientSummaries(),
      policy: this.riskEngine.getPolicy(),
    };
  }

  clearStats() {
    this._initStats();
    this.tracker.clients.clear();
    this.riskEngine.tempBlocks.clear();
    this.emit('reset');
  }

  _handleRequest(req, res) {
    const startTime = Date.now();
    const detectStart = performance.now();

    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const clientId = this._extractClientId(req);
    const payloadBytes = Number(req.headers['content-length'] || 0);

    const reqInfo = {
      ts: startTime,
      path: urlObj.pathname,
      query: urlObj.search.replace(/^\?/, ''),
      method: req.method || 'GET',
      headers: req.headers,
      payloadBytes,
    };

    this.riskEngine.pruneExpired(startTime);
    const { event, features } = this.tracker.recordAndExtract(clientId, reqInfo);
    const vector = this.tracker.toVector(features);
    const evaluation = this.riskEngine.evaluate(clientId, features, vector, reqInfo);
    const detectionLatencyMs = Number((performance.now() - detectStart).toFixed(3));
    const requestId = crypto.randomUUID().slice(0, 8);

    res.setHeader('X-SentinelGate-ID', requestId);
    res.setHeader('X-SentinelGate-Risk', String(evaluation.riskScore));
    res.setHeader('X-SentinelGate-Tier', evaluation.riskTier);
    res.setHeader('X-SentinelGate-Decision', evaluation.decision);

    if (evaluation.decision === 'BLOCK') {
      this.tracker.updateEventStatus(event, 403);
      const entry = {
        id: requestId,
        ts: startTime,
        clientId,
        method: reqInfo.method,
        path: reqInfo.path,
        status: 403,
        latencyMs: Date.now() - startTime,
        detectionLatencyMs,
        features,
        ...evaluation,
      };
      this._recordLog(entry);

      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          blockedBy: 'SentinelGate AI Web Firewall',
          requestId,
          decision: 'BLOCK',
          riskScore: evaluation.riskScore,
          riskTier: evaluation.riskTier,
          anomalyScore: evaluation.anomalyScore,
          aiDetails: evaluation.aiDetails,
          reasons: evaluation.explanations,
        })
      );
      return;
    }

    if (evaluation.decision === 'RATE_LIMIT' && evaluation.throttled) {
      this.tracker.updateEventStatus(event, 429);
      const entry = {
        id: requestId,
        ts: startTime,
        clientId,
        method: reqInfo.method,
        path: reqInfo.path,
        status: 429,
        latencyMs: Date.now() - startTime,
        detectionLatencyMs,
        features,
        ...evaluation,
      };
      this._recordLog(entry);

      res.writeHead(429, {
        'Content-Type': 'application/json',
        'Retry-After': '10',
      });
      res.end(
        JSON.stringify({
          throttledBy: 'SentinelGate AI Web Firewall',
          requestId,
          decision: 'RATE_LIMIT',
          riskScore: evaluation.riskScore,
          riskTier: evaluation.riskTier,
          reasons: evaluation.explanations,
        })
      );
      return;
    }

    const proxyHeaders = { ...req.headers };
    proxyHeaders['x-forwarded-for'] = clientId;
    proxyHeaders['x-sentinelgate-risk'] = String(evaluation.riskScore);

    const proxyReq = http.request(
      {
        hostname: this.targetHost,
        port: this.targetPort,
        path: req.url,
        method: req.method,
        headers: proxyHeaders,
      },
      (proxyRes) => {
        const status = proxyRes.statusCode || 200;
        this.tracker.updateEventStatus(event, status);

        const entry = {
          id: requestId,
          ts: startTime,
          clientId,
          method: reqInfo.method,
          path: reqInfo.path,
          status,
          latencyMs: Date.now() - startTime,
          detectionLatencyMs,
          features,
          ...evaluation,
        };
        this._recordLog(entry);

        res.writeHead(status, proxyRes.headers);
        proxyRes.pipe(res, { end: true });
      }
    );

    proxyReq.on('error', (err) => {
      this.tracker.updateEventStatus(event, 502);
      const entry = {
        id: requestId,
        ts: startTime,
        clientId,
        method: reqInfo.method,
        path: reqInfo.path,
        status: 502,
        latencyMs: Date.now() - startTime,
        detectionLatencyMs,
        features,
        ...evaluation,
      };
      this._recordLog(entry);

      if (!res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Bad Gateway', detail: err.message }));
      }
    });

    req.pipe(proxyReq, { end: true });
  }

  listen(port, host = '127.0.0.1') {
    return new Promise((resolve) => {
      this.server.listen(port, host, () => resolve(this.server.address()));
    });
  }

  close() {
    return new Promise((resolve) => this.server.close(resolve));
  }
}
