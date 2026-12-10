/**
 * Real-time sliding-window HTTP behavioural feature extractor.
 * Tracks per-client traffic patterns with bounded memory and computes behavioural & network features.
 */

const SENSITIVE_PATTERNS = [
  /\/admin/i,
  /\/\.env/i,
  /\/\.git/i,
  /\/wp-login/i,
  /\/wp-admin/i,
  /\/phpmyadmin/i,
  /\/config/i,
  /\.\.\//,
  /\/etc\/passwd/i,
  /union\s+select/i,
  /<script/i,
];

const BOT_UA_PATTERNS = [
  /python-requests/i,
  /curl\//i,
  /wget\//i,
  /httpclient/i,
  /scrapy/i,
  /sqlmap/i,
  /nikto/i,
  /nmap/i,
  /masscan/i,
  /go-http-client/i,
  /bot\b/i,
  /crawler/i,
  /spider/i,
  /headless/i,
];

const AUTH_PATH_PATTERNS = [/\/login/i, /\/signin/i, /\/auth/i, /\/token/i];

export const FEATURE_NAMES = [
  'requestsPerMinute',
  'avgInterArrivalMs',
  'interArrivalJitter',
  'endpointEntropy',
  'authFailureRate',
  'errorRate',
  'botSignalScore',
  'sensitivePathRatio',
];

function shannonEntropy(items) {
  if (items.length === 0) return 0;
  const counts = new Map();
  for (const item of items) {
    counts.set(item, (counts.get(item) || 0) + 1);
  }
  let entropy = 0;
  const total = items.length;
  for (const count of counts.values()) {
    const p = count / total;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function parseSequentialEndpoint(path = '') {
  const m = String(path).match(/^(.*\/)(\d+)(?:\/)?$/);
  if (!m) return null;
  return { prefix: m[1], id: Number(m[2]) };
}

export function computeBotSignal(headers = {}) {
  const ua = String(headers['user-agent'] || '').slice(0, 512);
  let score = 0;

  if (!ua || ua.length < 8) {
    score += 0.55;
  } else if (BOT_UA_PATTERNS.some((rx) => rx.test(ua))) {
    score += 0.65;
  }

  if (!headers['accept-language']) score += 0.2;
  if (!headers['accept']) score += 0.15;

  return Math.min(1, Number(score.toFixed(3)));
}

export function isSensitiveRequest(path = '', query = '') {
  // Bound inspected length to prevent regex CPU spikes / ReDoS on huge query strings
  const bounded = `${String(path).slice(0, 512)}?${String(query).slice(0, 1536)}`;
  return SENSITIVE_PATTERNS.some((rx) => rx.test(bounded));
}

export function isAuthPath(path = '') {
  return AUTH_PATH_PATTERNS.some((rx) => rx.test(String(path).slice(0, 512)));
}

export class BehaviourTracker {
  /**
   * @param {{ windowMs?: number, maxEventsPerClient?: number, maxTrackedClients?: number }} options
   */
  constructor({ windowMs = 60_000, maxEventsPerClient = 400, maxTrackedClients = 5000 } = {}) {
    this.windowMs = windowMs;
    this.maxEventsPerClient = maxEventsPerClient;
    this.maxTrackedClients = maxTrackedClients;
    /** @type {Map<string, Array<{ ts: number, path: string, method: string, status: number, payloadBytes: number, queryLen: number, botSignal: number, sensitive: boolean, isAuth: boolean }>>} */
    this.clients = new Map();
    this._opCount = 0;
  }

  _prune(events, now) {
    const cutoff = now - this.windowMs;
    let idx = 0;
    while (idx < events.length && events[idx].ts < cutoff) {
      idx++;
    }
    if (idx > 0) events.splice(0, idx);
    if (events.length > this.maxEventsPerClient) {
      events.splice(0, events.length - this.maxEventsPerClient);
    }
  }

  /**
   * Evict stale clients and enforce maxTrackedClients LRU bound to prevent unbounded memory growth.
   */
  _evictStaleClients(now) {
    const cutoff = now - this.windowMs;
    for (const [cid, events] of this.clients.entries()) {
      if (events.length === 0 || events[events.length - 1].ts < cutoff) {
        this.clients.delete(cid);
      }
    }
    while (this.clients.size > this.maxTrackedClients) {
      const oldestKey = this.clients.keys().next().value;
      if (oldestKey === undefined) break;
      this.clients.delete(oldestKey);
    }
  }

  clearClient(clientId) {
    this.clients.delete(clientId);
  }

  /**
   * Record an incoming request and extract the current behavioural feature vector for this client.
   */
  recordAndExtract(clientId, reqInfo = {}) {
    const now = Number.isFinite(reqInfo.ts) ? reqInfo.ts : Date.now();
    this._opCount++;

    if (this._opCount % 200 === 0) {
      this._evictStaleClients(now);
    }

    let events;
    if (this.clients.has(clientId)) {
      // Refresh LRU insertion order
      events = this.clients.get(clientId);
      this.clients.delete(clientId);
      this.clients.set(clientId, events);
    } else {
      if (this.clients.size >= this.maxTrackedClients) {
        this._evictStaleClients(now);
        while (this.clients.size >= this.maxTrackedClients) {
          const oldestKey = this.clients.keys().next().value;
          if (oldestKey === undefined) break;
          this.clients.delete(oldestKey);
        }
      }
      events = [];
      this.clients.set(clientId, events);
    }

    this._prune(events, now);

    const path = String(reqInfo.path || '/').slice(0, 512);
    const query = String(reqInfo.query || '');
    const botSignal = computeBotSignal(reqInfo.headers);
    const sensitive = isSensitiveRequest(path, query);
    const isAuth = isAuthPath(path);

    const event = {
      ts: now,
      path,
      method: String(reqInfo.method || 'GET').toUpperCase().slice(0, 16),
      status: 200,
      payloadBytes: Number.isFinite(reqInfo.payloadBytes) ? Math.max(0, reqInfo.payloadBytes) : 0,
      queryLen: query.length,
      botSignal,
      sensitive,
      isAuth,
    };
    events.push(event);

    const features = this._computeFeatures(events, now);
    return { event, features };
  }

  updateEventStatus(event, statusCode) {
    if (event && Number.isFinite(statusCode)) {
      event.status = statusCode;
    }
  }

  _computeFeatures(events, now) {
    const count = events.length;
    const windowSeconds = Math.max(15, Math.min(this.windowMs, now - events[0].ts + 1000) / 1000);
    const requestsPerMinute = count <= 2 ? count * 2 : (count / windowSeconds) * 60;

    const iats = [];
    for (let i = 1; i < events.length; i++) {
      iats.push(Math.max(1, events[i].ts - events[i - 1].ts));
    }

    let avgInterArrivalMs = 3000;
    let interArrivalJitter = 800;
    if (iats.length > 0) {
      avgInterArrivalMs = iats.reduce((a, b) => a + b, 0) / iats.length;
      const variance =
        iats.reduce((acc, v) => acc + Math.pow(v - avgInterArrivalMs, 2), 0) / iats.length;
      interArrivalJitter = Math.sqrt(variance);
    }

    const paths = events.map((e) => e.path);
    const endpointEntropy = shannonEntropy(paths);

    // Detect sequential ID enumeration (e.g. /item/1 -> /item/2 -> /item/3)
    let sequentialPairs = 0;
    for (let i = 1; i < events.length; i++) {
      const prev = parseSequentialEndpoint(events[i - 1].path);
      const curr = parseSequentialEndpoint(events[i].path);
      if (prev && curr && prev.prefix === curr.prefix && curr.id !== prev.id && Math.abs(curr.id - prev.id) <= 5) {
        sequentialPairs++;
      }
    }
    const sequentialAccessRatio = count > 2 ? sequentialPairs / (count - 1) : 0;

    const authEvents = events.filter((e) => e.isAuth);
    const authFailures = authEvents.filter((e) => e.status === 401 || e.status === 403).length;
    const authFailureRate = authEvents.length > 0 ? authFailures / authEvents.length : 0;

    const errors = events.filter((e) => e.status >= 400).length;
    const errorRate = count > 0 ? errors / count : 0;

    const avgBotSignal = events.reduce((a, e) => a + e.botSignal, 0) / count;
    const sensitiveCount = events.filter((e) => e.sensitive).length;
    const sensitivePathRatio = sensitiveCount / count;
    const maxQueryLength = events.reduce((m, e) => Math.max(m, e.queryLen || 0), 0);

    return {
      requestsPerMinute: Number(requestsPerMinute.toFixed(2)),
      avgInterArrivalMs: Number(avgInterArrivalMs.toFixed(1)),
      interArrivalJitter: Number(interArrivalJitter.toFixed(1)),
      endpointEntropy: Number(endpointEntropy.toFixed(3)),
      authFailureRate: Number(authFailureRate.toFixed(3)),
      errorRate: Number(errorRate.toFixed(3)),
      botSignalScore: Number(avgBotSignal.toFixed(3)),
      sensitivePathRatio: Number(sensitivePathRatio.toFixed(3)),
      sequentialAccessRatio: Number(sequentialAccessRatio.toFixed(3)),
      maxQueryLength,
      windowCount: count,
    };
  }

  toVector(features) {
    const raw = [
      features.requestsPerMinute,
      features.avgInterArrivalMs,
      features.interArrivalJitter,
      features.endpointEntropy,
      features.authFailureRate,
      features.errorRate,
      features.botSignalScore,
      features.sensitivePathRatio,
    ];
    return raw.map((v) => (Number.isFinite(v) ? v : 0));
  }

  getClientSummaries() {
    const now = Date.now();
    this._evictStaleClients(now);
    const summaries = [];
    for (const [clientId, events] of this.clients.entries()) {
      this._prune(events, now);
      if (events.length === 0) continue;
      const f = this._computeFeatures(events, now);
      const methodDistribution = {};
      for (const e of events) {
        methodDistribution[e.method] = (methodDistribution[e.method] || 0) + 1;
      }
      summaries.push({
        clientId,
        lastSeen: events[events.length - 1].ts,
        methodDistribution,
        ...f,
      });
    }
    return summaries.sort((a, b) => b.lastSeen - a.lastSeen);
  }
}
