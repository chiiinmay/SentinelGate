import { IsolationForest } from './isolationForest.js';
import { LocalOutlierFactor } from './localOutlierFactor.js';
import { StatisticalDetector } from './statisticalDetector.js';
import { FEATURE_NAMES } from './featureExtractor.js';

/**
 * Generate realistic baseline vectors representing normal human web application usage.
 * Note: This is synthetic baseline calibration data; online normal traffic adapts the baseline.
 */
function generateBaselineDataset(samples = 180) {
  const data = [];
  for (let i = 0; i < samples; i++) {
    const rpm = 2 + Math.random() * 14; // 2–16 req/min
    const avgIat = 1800 + Math.random() * 5500; // 1.8s–7.3s between requests
    const jitter = 400 + Math.random() * 2200; // natural human variance
    const entropy = 0.5 + Math.random() * 1.8; // browsing a few endpoints
    const authFail = Math.random() < 0.08 ? Math.random() * 0.15 : 0;
    const errRate = Math.random() < 0.15 ? Math.random() * 0.12 : 0;
    const botSignal = Math.random() * 0.15;
    const sensitiveRatio = 0;
    data.push([rpm, avgIat, jitter, entropy, authFail, errRate, botSignal, sensitiveRatio]);
  }
  return data;
}

export function classifyRisk(riskScore) {
  if (riskScore <= 25) return 'Low';
  if (riskScore <= 50) return 'Moderate';
  if (riskScore <= 75) return 'High';
  return 'Critical';
}

export class RiskEngine {
  /**
   * @param {{ maxTrackedClients?: number, onTempBlockExpired?: (clientId: string) => void }} options
   */
  constructor({ maxTrackedClients = 5000, onTempBlockExpired = null } = {}) {
    this.forest = new IsolationForest({ numTrees: 65, sampleSize: 128 });
    this.lof = new LocalOutlierFactor({ k: 10 });
    this.statistical = new StatisticalDetector(FEATURE_NAMES);

    this.maxTrackedClients = maxTrackedClients;
    this.onTempBlockExpired = onTempBlockExpired;
    this.mlHealthy = true;

    this.baselineData = generateBaselineDataset(180);
    this._fitAllModels();

    this.policy = {
      monitorThreshold: 26,
      rateLimitThreshold: 51,
      blockThreshold: 76,
      learningMode: false,
      rateLimitMaxPer10s: 4,
      tempBlockSeconds: 30,
      detectionMode: 'hybrid', // 'hybrid' | 'rules_only' | 'ml_only'
    };

    this.allowlist = new Set();
    this.blocklist = new Set();
    /** @type {Map<string, { expiresAt: number, reason: string }>} */
    this.tempBlocks = new Map();
    /** @type {Map<string, number[]>} */
    this.rateLimitBuckets = new Map();
    this.adaptiveBuffer = [];
  }

  _fitAllModels() {
    try {
      this.forest.fit(this.baselineData);
      this.lof.fit(this.baselineData);
      this.statistical.fit(this.baselineData);
      this.mlHealthy = true;
    } catch {
      this.mlHealthy = false;
    }
  }

  getPolicy() {
    this._pruneTempBlocks();
    return {
      ...this.policy,
      mlHealthy: this.mlHealthy,
      allowlist: Array.from(this.allowlist),
      blocklist: Array.from(this.blocklist),
      tempBlocks: this.getTempBlocks(),
      baselineSize: this.baselineData.length,
    };
  }

  getTempBlocks() {
    this._pruneTempBlocks();
    const now = Date.now();
    return Array.from(this.tempBlocks.entries()).map(([clientId, info]) => ({
      clientId,
      remainingSec: Math.max(0, Math.ceil((info.expiresAt - now) / 1000)),
      reason: info.reason,
    }));
  }

  pruneExpired(now = Date.now()) {
    this._pruneTempBlocks(now);
  }

  _pruneTempBlocks(now = Date.now()) {
    for (const [cid, info] of this.tempBlocks.entries()) {
      if (info.expiresAt <= now) {
        this.tempBlocks.delete(cid);
        if (typeof this.onTempBlockExpired === 'function') {
          this.onTempBlockExpired(cid);
        }
      }
    }
  }

  _pruneRateLimitBuckets(now = Date.now()) {
    const cutoff = now - 10_000;
    for (const [cid, tsList] of this.rateLimitBuckets.entries()) {
      while (tsList.length > 0 && tsList[0] < cutoff) tsList.shift();
      if (tsList.length === 0) this.rateLimitBuckets.delete(cid);
    }
    while (this.rateLimitBuckets.size > this.maxTrackedClients) {
      const oldest = this.rateLimitBuckets.keys().next().value;
      if (oldest === undefined) break;
      this.rateLimitBuckets.delete(oldest);
    }
  }

  updatePolicy(patch = {}) {
    if (typeof patch.monitorThreshold === 'number') {
      this.policy.monitorThreshold = Math.max(5, Math.min(90, patch.monitorThreshold));
    }
    if (typeof patch.rateLimitThreshold === 'number') {
      this.policy.rateLimitThreshold = Math.max(10, Math.min(95, patch.rateLimitThreshold));
    }
    if (typeof patch.blockThreshold === 'number') {
      this.policy.blockThreshold = Math.max(20, Math.min(100, patch.blockThreshold));
    }
    if (typeof patch.learningMode === 'boolean') {
      this.policy.learningMode = patch.learningMode;
    }
    if (typeof patch.rateLimitMaxPer10s === 'number') {
      this.policy.rateLimitMaxPer10s = Math.max(1, Math.min(50, patch.rateLimitMaxPer10s));
    }
    if (typeof patch.tempBlockSeconds === 'number') {
      this.policy.tempBlockSeconds = Math.max(5, Math.min(600, patch.tempBlockSeconds));
    }
    if (['hybrid', 'rules_only', 'ml_only'].includes(patch.detectionMode)) {
      this.policy.detectionMode = patch.detectionMode;
    }
    return this.getPolicy();
  }

  allowClient(clientId) {
    this.blocklist.delete(clientId);
    this.tempBlocks.delete(clientId);
    this.allowlist.add(clientId);
  }

  blockClient(clientId) {
    this.allowlist.delete(clientId);
    this.tempBlocks.delete(clientId);
    this.blocklist.add(clientId);
  }

  tempBlockClient(clientId, seconds = this.policy.tempBlockSeconds, reason = 'High-confidence threat') {
    this.allowlist.delete(clientId);
    this.tempBlocks.set(clientId, {
      expiresAt: Date.now() + seconds * 1000,
      reason,
    });
  }

  clearClientOverride(clientId) {
    this.allowlist.delete(clientId);
    this.blocklist.delete(clientId);
    this.tempBlocks.delete(clientId);
  }

  observeNormalVector(vector) {
    if (!Array.isArray(vector) || vector.some((v) => !Number.isFinite(v))) return;
    this.adaptiveBuffer.push(vector);
    if (this.adaptiveBuffer.length >= 40) {
      this.baselineData = this.baselineData.slice(-220).concat(this.adaptiveBuffer);
      this.adaptiveBuffer = [];
      this._fitAllModels();
    }
  }

  _checkRateLimit(clientId, now) {
    if (this.rateLimitBuckets.size >= this.maxTrackedClients) {
      this._pruneRateLimitBuckets(now);
    }
    const windowMs = 10_000;
    if (!this.rateLimitBuckets.has(clientId)) {
      this.rateLimitBuckets.set(clientId, []);
    }
    const timestamps = this.rateLimitBuckets.get(clientId);
    const cutoff = now - windowMs;
    while (timestamps.length > 0 && timestamps[0] < cutoff) {
      timestamps.shift();
    }
    if (timestamps.length >= this.policy.rateLimitMaxPer10s) {
      return false;
    }
    timestamps.push(now);
    return true;
  }

  _scoreMLSafe(vector) {
    const cleanVec = (vector || []).map((v) => (Number.isFinite(v) ? v : 0));
    try {
      if (!this.forest.trained || !this.lof.trained || !this.statistical.trained) {
        throw new Error('ML model not trained');
      }
      const ifScore = Number(this.forest.score(cleanVec).toFixed(3));
      const lofRes = this.lof.score(cleanVec);
      const statRes = this.statistical.score(cleanVec);

      if (!Number.isFinite(ifScore) || !Number.isFinite(lofRes.score) || !Number.isFinite(statRes.score)) {
        throw new Error('Non-finite ML score');
      }

      const ensembleScore = Number((ifScore * 0.4 + lofRes.score * 0.3 + statRes.score * 0.3).toFixed(3));
      return {
        ok: true,
        ifScore,
        lofRaw: lofRes.lof,
        lofScore: lofRes.score,
        statScore: statRes.score,
        maxZ: statRes.maxZ,
        topFeature: statRes.topFeature,
        ensembleScore,
      };
    } catch {
      return {
        ok: false,
        ifScore: 0.5,
        lofRaw: 1,
        lofScore: 0,
        statScore: 0,
        maxZ: 0,
        topFeature: 'ml-unavailable',
        ensembleScore: 0,
      };
    }
  }

  /**
   * Evaluate a request using configured detectionMode ('hybrid', 'rules_only', or 'ml_only').
   */
  evaluate(clientId, features, vector, reqInfo = {}) {
    const now = Number.isFinite(reqInfo.ts) ? reqInfo.ts : Date.now();
    this._pruneTempBlocks(now);

    // 1. Explicit overrides & active temporary blocks
    if (this.blocklist.has(clientId)) {
      return {
        riskScore: 100,
        riskTier: 'Critical',
        anomalyScore: 1,
        aiDetails: {
          isolationForestScore: 1,
          lofRaw: 5,
          lofScore: 1,
          statisticalScore: 1,
          maxZScore: 5,
          topDeviatingFeature: 'blocklist',
          ensembleScore: 1,
          mlFallback: false,
        },
        decision: 'BLOCK',
        throttled: false,
        explanations: [
          {
            factor: 'Manual Blocklist',
            impact: 100,
            detail: `Client ${clientId} is explicitly listed on the SentinelGate blocklist.`,
          },
        ],
      };
    }

    if (this.allowlist.has(clientId)) {
      return {
        riskScore: 0,
        riskTier: 'Low',
        anomalyScore: 0,
        aiDetails: {
          isolationForestScore: 0,
          lofRaw: 1,
          lofScore: 0,
          statisticalScore: 0,
          maxZScore: 0,
          topDeviatingFeature: 'none',
          ensembleScore: 0,
          mlFallback: false,
        },
        decision: 'ALLOW',
        throttled: false,
        explanations: [
          {
            factor: 'Manual Allowlist',
            impact: 0,
            detail: `Client ${clientId} is explicitly trusted on the SentinelGate allowlist.`,
          },
        ],
      };
    }

    if (this.tempBlocks.has(clientId)) {
      const tb = this.tempBlocks.get(clientId);
      const remaining = Math.max(1, Math.ceil((tb.expiresAt - now) / 1000));
      return {
        riskScore: 95,
        riskTier: 'Critical',
        anomalyScore: 0.95,
        aiDetails: {
          isolationForestScore: 0.9,
          lofRaw: 3.5,
          lofScore: 0.9,
          statisticalScore: 0.95,
          maxZScore: 4.5,
          topDeviatingFeature: 'tempBlock',
          ensembleScore: 0.95,
          mlFallback: false,
        },
        decision: 'BLOCK',
        throttled: false,
        explanations: [
          {
            factor: 'Active Temporary Block',
            impact: 95,
            detail: `Client ${clientId} is temporarily restricted for ${remaining}s (${tb.reason}).`,
          },
        ],
      };
    }

    const mode = this.policy.detectionMode || 'hybrid';
    const useML = mode === 'hybrid' || mode === 'ml_only';
    const useRules = mode === 'hybrid' || mode === 'rules_only';

    const ml = useML ? this._scoreMLSafe(vector) : {
      ok: false,
      ifScore: 0,
      lofRaw: 1,
      lofScore: 0,
      statScore: 0,
      maxZ: 0,
      topFeature: 'disabled',
      ensembleScore: 0,
    };

    const aiDetails = {
      isolationForestScore: ml.ifScore,
      lofRaw: ml.lofRaw,
      lofScore: ml.lofScore,
      statisticalScore: ml.statScore,
      maxZScore: ml.maxZ,
      topDeviatingFeature: ml.topFeature,
      ensembleScore: ml.ensembleScore,
      mlFallback: useML && !ml.ok,
    };

    const explanations = [];
    let risk = 0;

    // 2. ML Ensemble contributions
    if (useML && ml.ok) {
      const mlScale = mode === 'ml_only' ? 1.9 : 1.0;

      if (ml.ifScore > 0.55) {
        const ifPts = Math.round(Math.min(20 * mlScale, (ml.ifScore - 0.52) * 60 * mlScale));
        if (ifPts > 0) {
          risk += ifPts;
          explanations.push({
            factor: 'Isolation Forest Anomaly',
            impact: ifPts,
            detail: `Isolation Forest score ${ml.ifScore} isolates this request from the normal traffic baseline.`,
          });
        }
      }

      if (ml.lofScore > 0.35) {
        const lofPts = Math.round(Math.min(16 * mlScale, ml.lofScore * 18 * mlScale));
        if (lofPts > 0) {
          risk += lofPts;
          explanations.push({
            factor: 'Local Outlier Factor (LOF)',
            impact: lofPts,
            detail: `LOF density ratio ${ml.lofRaw} (norm ${ml.lofScore}) differs from neighboring normal sessions.`,
          });
        }
      }

      if (ml.statScore > 0.35) {
        const statPts = Math.round(Math.min(16 * mlScale, ml.statScore * 18 * mlScale));
        if (statPts > 0) {
          risk += statPts;
          explanations.push({
            factor: 'Statistical Z-Score Deviation',
            impact: statPts,
            detail: `Max Z-score ${ml.maxZ}σ observed on ${ml.topFeature} (stat score ${ml.statScore}).`,
          });
        }
      }
    }

    // 3. Behavioural & Rule Indicators
    if (useRules) {
      if (features.requestsPerMinute > 28) {
        const ratePoints = Math.round(Math.min(28, (features.requestsPerMinute - 24) * 0.42));
        risk += ratePoints;
        explanations.push({
          factor: 'Elevated Request Rate',
          impact: ratePoints,
          detail: `Observed ${features.requestsPerMinute} req/min in sliding window (normal baseline ~8 req/min).`,
        });
      }

      if (features.windowCount >= 4 && features.avgInterArrivalMs < 450) {
        const timingPoints = features.interArrivalJitter < 150 ? 16 : 10;
        risk += timingPoints;
        explanations.push({
          factor: 'Automated Timing Pattern',
          impact: timingPoints,
          detail: `Mean inter-arrival ${features.avgInterArrivalMs}ms (jitter ${features.interArrivalJitter}ms) indicates non-human cadence.`,
        });
      }

      if (features.authFailureRate >= 0.35) {
        const authPoints = Math.round(Math.min(34, features.authFailureRate * 36));
        risk += authPoints;
        explanations.push({
          factor: 'Repeated Auth Failures',
          impact: authPoints,
          detail: `${Math.round(features.authFailureRate * 100)}% of authentication attempts failed (401/403).`,
        });
      }

      if (features.sensitivePathRatio > 0) {
        const sensPoints = Math.round(Math.min(38, 18 + features.sensitivePathRatio * 24));
        risk += sensPoints;
        explanations.push({
          factor: 'Sensitive Endpoint Probing',
          impact: sensPoints,
          detail: `Accessed sensitive or suspicious path (${reqInfo.path}); ${Math.round(features.sensitivePathRatio * 100)}% of recent requests targeted restricted paths.`,
        });
      }

      if ((features.sequentialAccessRatio || 0) >= 0.45 && features.windowCount >= 4) {
        const seqPoints = Math.round(Math.min(28, features.sequentialAccessRatio * 30));
        risk += seqPoints;
        explanations.push({
          factor: 'Sequential Scraping Pattern',
          impact: seqPoints,
          detail: `${Math.round(features.sequentialAccessRatio * 100)}% of requests followed sequential resource IDs (${reqInfo.path}).`,
        });
      }

      if (features.botSignalScore >= 0.45) {
        const botPoints = Math.round(features.botSignalScore * 18);
        risk += botPoints;
        explanations.push({
          factor: 'Automated Client Fingerprint',
          impact: botPoints,
          detail: `Client headers match automated tool/bot profile (score ${features.botSignalScore}).`,
        });
      }

      if (features.windowCount >= 4 && features.errorRate >= 0.45 && features.authFailureRate < 0.35) {
        const errPoints = Math.round(features.errorRate * 16);
        risk += errPoints;
        explanations.push({
          factor: 'High Error Ratio',
          impact: errPoints,
          detail: `${Math.round(features.errorRate * 100)}% of requests resulted in 4xx/5xx responses (possible scanning).`,
        });
      }

      if ((features.maxQueryLength || 0) > 1024) {
        risk += 14;
        explanations.push({
          factor: 'Oversized Query String',
          impact: 14,
          detail: `Query string length ${features.maxQueryLength} chars exceeds normal threshold (1024).`,
        });
      }
    }

    const riskScore = Math.max(0, Math.min(100, Math.round(risk)));
    const riskTier = classifyRisk(riskScore);

    if (explanations.length === 0) {
      explanations.push({
        factor: 'Normal Behaviour',
        impact: 0,
        detail: `Request aligns with learned baseline (IF=${ml.ifScore}, LOF=${ml.lofRaw}, Z=${ml.maxZ}σ).`,
      });
    }

    let decision = 'ALLOW';
    let throttled = false;

    if (!this.policy.learningMode) {
      if (riskScore >= this.policy.blockThreshold) {
        decision = 'BLOCK';
        if (this.policy.tempBlockSeconds > 0 && features.windowCount >= 3) {
          this.tempBlockClient(
            clientId,
            this.policy.tempBlockSeconds,
            explanations[0]?.factor || 'Critical risk score'
          );
        }
      } else if (riskScore >= this.policy.rateLimitThreshold) {
        decision = 'RATE_LIMIT';
        const allowedNow = this._checkRateLimit(clientId, now);
        if (!allowedNow) {
          throttled = true;
        }
      } else if (riskScore >= this.policy.monitorThreshold) {
        decision = 'MONITOR';
      }
    } else if (riskScore >= this.policy.monitorThreshold) {
      decision = 'MONITOR';
    }

    if (riskScore < 15 && features.windowCount >= 3 && mode === 'hybrid') {
      this.observeNormalVector(vector);
    }

    return {
      riskScore,
      riskTier,
      anomalyScore: ml.ensembleScore,
      aiDetails,
      decision,
      throttled,
      explanations,
      featureNames: FEATURE_NAMES,
    };
  }
}
