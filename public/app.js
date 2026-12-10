const state = {
  logs: [],
  clients: [],
  policy: { monitorThreshold: 26, rateLimitThreshold: 51, blockThreshold: 76, learningMode: false, tempBlocks: [] },
  stats: {
    totalRequests: 0,
    allowed: 0,
    monitored: 0,
    rateLimited: 0,
    blocked: 0,
    avgRiskScore: 0,
    avgDetectionLatencyMs: 0,
    riskTiers: { Low: 0, Moderate: 0, High: 0, Critical: 0 },
    threatFactors: {},
  },
  selectedId: null,
};

const DECISION_COLORS = {
  ALLOW: '#10b981',
  MONITOR: '#f59e0b',
  RATE_LIMIT: '#f97316',
  BLOCK: '#ef4444',
};

const TIER_COLORS = {
  Low: '#10b981',
  Moderate: '#f59e0b',
  High: '#f97316',
  Critical: '#ef4444',
};

function fmtTime(ts) {
  return new Date(ts).toLocaleTimeString([], { hour12: false });
}

function renderKPIs() {
  document.getElementById('kpi-total').textContent = state.stats.totalRequests;
  document.getElementById('kpi-allow').textContent = state.stats.allowed;
  document.getElementById('kpi-monitor').textContent = state.stats.monitored;
  document.getElementById('kpi-ratelimit').textContent = state.stats.rateLimited;
  document.getElementById('kpi-block').textContent = state.stats.blocked;
  document.getElementById('kpi-avgrisk').textContent = (state.stats.avgRiskScore || 0).toFixed(1);
  document.getElementById('kpi-detect-lat').textContent = `${(state.stats.avgDetectionLatencyMs || 0).toFixed(2)} ms`;
}

function renderTrafficTable() {
  const tbody = document.getElementById('traffic-tbody');
  tbody.innerHTML = '';
  for (const entry of state.logs.slice(0, 60)) {
    const tr = document.createElement('tr');
    if (entry.id === state.selectedId) tr.classList.add('selected');
    const tier = entry.riskTier || 'Low';
    tr.innerHTML = `
      <td>${fmtTime(entry.ts)}</td>
      <td><code>${entry.clientId}</code></td>
      <td><strong>${entry.method}</strong> ${entry.path}</td>
      <td>${entry.status}</td>
      <td><strong>${entry.riskScore}</strong> <span class="tier-${tier}">(${tier})</span></td>
      <td>${entry.anomalyScore}</td>
      <td><span class="badge badge-${entry.decision}">${entry.decision}</span></td>
    `;
    tr.addEventListener('click', () => {
      state.selectedId = entry.id;
      renderTrafficTable();
      renderInspector(entry);
    });
    tbody.appendChild(tr);
  }
}

function renderInspector(entry) {
  const headerId = document.getElementById('inspector-id');
  const body = document.getElementById('inspector-body');
  if (!entry) {
    headerId.textContent = 'Select a request';
    body.className = 'inspector-empty';
    body.textContent =
      'Click a row in the Live Traffic table to inspect Isolation Forest, Local Outlier Factor (LOF), Statistical Z-Score outputs, risk factor contributions, and extracted behavioural features.';
    return;
  }

  headerId.textContent = `Request #${entry.id} (${entry.clientId})`;
  body.className = '';

  const reasonsHtml = (entry.explanations || [])
    .map(
      (r) => `
      <div class="reason-card ${r.impact >= 18 ? 'high' : ''}">
        <div class="reason-header">
          <span>${r.factor}</span>
          <span>+${r.impact} risk</span>
        </div>
        <div class="reason-detail">${r.detail}</div>
      </div>`
    )
    .join('');

  const ai = entry.aiDetails || {};
  const f = entry.features || {};

  body.innerHTML = `
    <div class="inspector-meta">
      <div class="meta-box"><span>Risk Score</span><strong>${entry.riskScore} / 100 (${entry.riskTier || 'Low'})</strong></div>
      <div class="meta-box"><span>Ensemble AI</span><strong>${entry.anomalyScore}</strong></div>
      <div class="meta-box"><span>Decision</span><strong class="badge badge-${entry.decision}">${entry.decision}</strong></div>
    </div>
    <h3 style="font-size:13px;margin-bottom:6px;">AI Anomaly Models (Detection: ${entry.detectionLatencyMs ?? '-'} ms)</h3>
    <div class="feature-grid" style="margin-bottom:12px;margin-top:0;">
      <div class="feature-item"><span>Isolation Forest</span><strong>${ai.isolationForestScore ?? '-'}</strong></div>
      <div class="feature-item"><span>Local Outlier Factor</span><strong>${ai.lofRaw ?? '-'} (norm ${ai.lofScore ?? '-'})</strong></div>
      <div class="feature-item"><span>Statistical Z-Score</span><strong>${ai.maxZScore ?? '-'}&sigma; (${ai.statisticalScore ?? '-'})</strong></div>
      <div class="feature-item"><span>Top Deviating Feature</span><strong>${ai.topDeviatingFeature ?? '-'}</strong></div>
    </div>
    <h3 style="font-size:13px;margin-bottom:8px;">Explainable Risk Factors</h3>
    ${reasonsHtml}
    <h3 style="font-size:13px;margin:12px 0 6px;">Extracted Behavioural Features</h3>
    <div class="feature-grid">
      <div class="feature-item"><span>Req / Min</span><strong>${f.requestsPerMinute ?? '-'}</strong></div>
      <div class="feature-item"><span>Mean IAT</span><strong>${f.avgInterArrivalMs ?? '-'} ms</strong></div>
      <div class="feature-item"><span>IAT Jitter</span><strong>${f.interArrivalJitter ?? '-'} ms</strong></div>
      <div class="feature-item"><span>Path Entropy</span><strong>${f.endpointEntropy ?? '-'}</strong></div>
      <div class="feature-item"><span>Auth Fail Rate</span><strong>${Math.round((f.authFailureRate || 0) * 100)}%</strong></div>
      <div class="feature-item"><span>Bot Fingerprint</span><strong>${f.botSignalScore ?? '-'}</strong></div>
    </div>
  `;
}

function renderAnalytics() {
  const tiersEl = document.getElementById('analytics-tiers');
  const factorsEl = document.getElementById('analytics-factors');
  const tempEl = document.getElementById('temp-blocks-list');

  const tiers = state.stats.riskTiers || { Low: 0, Moderate: 0, High: 0, Critical: 0 };
  const total = Math.max(1, state.stats.totalRequests);

  tiersEl.innerHTML = ['Low', 'Moderate', 'High', 'Critical']
    .map((tier) => {
      const count = tiers[tier] || 0;
      const pct = Math.round((count / total) * 100);
      return `
        <div class="tier-row">
          <span class="tier-${tier}"><strong>${tier}</strong></span>
          <div class="tier-track">
            <div class="tier-fill" style="width:${pct}%;background:${TIER_COLORS[tier]}"></div>
          </div>
          <span>${count} (${pct}%)</span>
        </div>`;
    })
    .join('');

  const factors = Object.entries(state.stats.threatFactors || {}).sort((a, b) => b[1] - a[1]);
  factorsEl.innerHTML = factors.length
    ? factors.map(([name, count]) => `<span class="factor-chip">${name}: <strong>${count}</strong></span>`).join('')
    : '<span class="hint">No threat factors recorded yet.</span>';

  const tempBlocks = state.policy.tempBlocks || [];
  if (tempBlocks.length === 0) {
    tempEl.className = 'temp-blocks-empty';
    tempEl.textContent = 'No active temporary blocks.';
  } else {
    tempEl.className = '';
    tempEl.innerHTML = tempBlocks
      .map(
        (tb) => `
      <div class="temp-block-item">
        <div>
          <code>${tb.clientId}</code> &mdash; <span>${tb.reason}</span>
        </div>
        <div>
          <strong>${tb.remainingSec}s</strong>
          <button class="btn btn-sm" onclick="clientAction('${tb.clientId}','clear')">Release</button>
        </div>
      </div>`
      )
      .join('');
  }
}

function renderClients() {
  const tbody = document.getElementById('clients-tbody');
  tbody.innerHTML = '';
  for (const c of state.clients) {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><code>${c.clientId}</code></td>
      <td>${c.requestsPerMinute}</td>
      <td>${c.avgInterArrivalMs}</td>
      <td>${c.interArrivalJitter}</td>
      <td>${c.endpointEntropy}</td>
      <td>${Math.round(c.authFailureRate * 100)}%</td>
      <td>${c.botSignalScore}</td>
      <td>
        <button class="btn btn-sm" onclick="clientAction('${c.clientId}','allow')">Allow</button>
        <button class="btn btn-sm" onclick="clientAction('${c.clientId}','temp-block')">Temp Block</button>
        <button class="btn btn-sm" onclick="clientAction('${c.clientId}','block')">Block</button>
        <button class="btn btn-sm" onclick="clientAction('${c.clientId}','clear')">Auto</button>
      </td>
    `;
    tbody.appendChild(tr);
  }
}

window.clientAction = async (clientId, action) => {
  await fetch(`/api/clients/${encodeURIComponent(clientId)}/${action}`, { method: 'POST' });
  await refreshSummary();
};

function renderChart() {
  const canvas = document.getElementById('risk-chart');
  const ctx = canvas.getContext('2d');
  const w = canvas.width;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  const drawThreshold = (val, color, label) => {
    const y = h - (val / 100) * (h - 24) - 12;
    ctx.save();
    ctx.strokeStyle = color;
    ctx.setLineDash([5, 5]);
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(w, y);
    ctx.stroke();
    ctx.fillStyle = color;
    ctx.font = '11px sans-serif';
    ctx.fillText(`${label} (${val})`, 8, y - 4);
    ctx.restore();
  };

  drawThreshold(state.policy.monitorThreshold, 'rgba(245,158,11,0.5)', 'Monitor');
  drawThreshold(state.policy.rateLimitThreshold, 'rgba(249,115,22,0.5)', 'Rate-Limit');
  drawThreshold(state.policy.blockThreshold, 'rgba(239,68,68,0.55)', 'Block');

  const points = state.logs.slice(0, 60).reverse();
  if (points.length === 0) return;

  const stepX = points.length > 1 ? (w - 30) / (points.length - 1) : 0;

  ctx.strokeStyle = '#38bdf8';
  ctx.lineWidth = 2;
  ctx.beginPath();
  points.forEach((p, idx) => {
    const x = 15 + idx * stepX;
    const y = h - (p.riskScore / 100) * (h - 24) - 12;
    if (idx === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.stroke();

  points.forEach((p, idx) => {
    const x = 15 + idx * stepX;
    const y = h - (p.riskScore / 100) * (h - 24) - 12;
    ctx.fillStyle = DECISION_COLORS[p.decision] || '#38bdf8';
    ctx.beginPath();
    ctx.arc(x, y, 4, 0, Math.PI * 2);
    ctx.fill();
  });
}

function renderBenchmark(data) {
  const el = document.getElementById('benchmark-output');
  el.className = '';

  const card = (title, m, highlight) => `
    <div class="bench-card ${highlight ? 'highlight' : ''}">
      <h3>${title}</h3>
      <div class="bench-metrics">
        <div class="bench-metric"><span>Precision</span><strong>${m.precision}%</strong></div>
        <div class="bench-metric"><span>Recall</span><strong>${m.recall}%</strong></div>
        <div class="bench-metric"><span>F1-Score</span><strong>${m.f1Score}%</strong></div>
        <div class="bench-metric"><span>False Positive Rate</span><strong>${m.falsePositiveRate}%</strong></div>
        <div class="bench-metric"><span>Detection Latency</span><strong>${m.avgDetectionLatencyMs} ms</strong></div>
        <div class="bench-metric"><span>Throughput</span><strong>${m.throughputReqPerSec.toLocaleString()} req/s</strong></div>
      </div>
    </div>`;

  const rows = (data.testCases || [])
    .map(
      (tc) => `
      <tr>
        <td><strong>${tc.category}</strong></td>
        <td>${tc.expected}</td>
        <td>${tc.samples}</td>
        <td style="color:var(--allow)">${tc.sentinelCorrect} / ${tc.samples} (${tc.sampleSentinelDecision})</td>
        <td style="color:${tc.staticCorrect < tc.samples ? 'var(--monitor)' : 'var(--text)'}">${tc.staticCorrect} / ${tc.samples} (${tc.sampleStaticDecision})</td>
      </tr>`
    )
    .join('');

  el.innerHTML = `
    <div class="benchmark-grid">
      ${card('SentinelGate AI Ensemble (IF + LOF + Z-Score)', data.sentinelGate, true)}
      ${card('Static-Rule Baseline WAF (Signatures + Rigid RPM)', data.staticBaseline, false)}
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Test Case Category</th>
            <th>Expected</th>
            <th>Samples</th>
            <th>SentinelGate AI Accuracy</th>
            <th>Static-Rule Baseline Accuracy</th>
          </tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  `;
}

function syncPolicyUI(policy) {
  state.policy = policy;
  document.getElementById('range-monitor').value = policy.monitorThreshold;
  document.getElementById('val-monitor').textContent = policy.monitorThreshold;
  document.getElementById('range-ratelimit').value = policy.rateLimitThreshold;
  document.getElementById('val-ratelimit').textContent = policy.rateLimitThreshold;
  document.getElementById('range-block').value = policy.blockThreshold;
  document.getElementById('val-block').textContent = policy.blockThreshold;
  document.getElementById('learning-mode-toggle').checked = !!policy.learningMode;
}

async function refreshSummary() {
  const res = await fetch('/api/summary');
  const data = await res.json();
  state.logs = data.recentLogs || [];
  state.clients = data.clients || [];
  state.stats = {
    totalRequests: data.totalRequests,
    allowed: data.allowed,
    monitored: data.monitored,
    rateLimited: data.rateLimited,
    blocked: data.blocked,
    avgRiskScore: data.avgRiskScore,
    avgDetectionLatencyMs: data.avgDetectionLatencyMs,
    riskTiers: data.riskTiers || { Low: 0, Moderate: 0, High: 0, Critical: 0 },
    threatFactors: data.threatFactors || {},
  };
  syncPolicyUI(data.policy);
  renderKPIs();
  renderTrafficTable();
  renderAnalytics();
  renderClients();
  renderChart();
}

function setupControls() {
  ['monitor', 'ratelimit', 'block'].forEach((k) => {
    const input = document.getElementById(`range-${k}`);
    const val = document.getElementById(`val-${k}`);
    input.addEventListener('input', () => {
      val.textContent = input.value;
    });
  });

  document.getElementById('save-policy-btn').addEventListener('click', async () => {
    const payload = {
      monitorThreshold: Number(document.getElementById('range-monitor').value),
      rateLimitThreshold: Number(document.getElementById('range-ratelimit').value),
      blockThreshold: Number(document.getElementById('range-block').value),
    };
    const res = await fetch('/api/policy', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    syncPolicyUI(data.policy);
    renderChart();
  });

  document.getElementById('learning-mode-toggle').addEventListener('change', async (e) => {
    const res = await fetch('/api/policy', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ learningMode: e.target.checked }),
    });
    const data = await res.json();
    syncPolicyUI(data.policy);
  });

  document.getElementById('reset-btn').addEventListener('click', async () => {
    await fetch('/api/reset', { method: 'POST' });
    state.selectedId = null;
    renderInspector(null);
    await refreshSummary();
  });

  document.querySelectorAll('[data-scenario]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const scenario = btn.getAttribute('data-scenario');
      const feedback = document.getElementById('sim-feedback');
      feedback.textContent = `Running "${scenario}" simulation...`;
      await fetch(`/api/simulate/${scenario}`, { method: 'POST' });
      setTimeout(() => refreshSummary(), 1200);
    });
  });

  document.getElementById('run-benchmark-btn').addEventListener('click', async () => {
    const res = await fetch('/api/benchmark', { method: 'POST' });
    const data = await res.json();
    renderBenchmark(data);
  });
}

function connectSSE() {
  const statusEl = document.getElementById('sse-status');
  const es = new EventSource('/api/events');

  es.addEventListener('connected', () => {
    statusEl.textContent = 'LIVE';
    statusEl.className = 'status-pill live';
  });

  es.addEventListener('traffic', (ev) => {
    const entry = JSON.parse(ev.data);
    state.logs.unshift(entry);
    if (state.logs.length > 100) state.logs.pop();

    state.stats.totalRequests++;
    if (entry.decision === 'ALLOW') state.stats.allowed++;
    else if (entry.decision === 'MONITOR') state.stats.monitored++;
    else if (entry.decision === 'RATE_LIMIT') state.stats.rateLimited++;
    else if (entry.decision === 'BLOCK') state.stats.blocked++;

    if (entry.riskTier) {
      state.stats.riskTiers[entry.riskTier] = (state.stats.riskTiers[entry.riskTier] || 0) + 1;
    }

    const prevSum = state.stats.avgRiskScore * (state.stats.totalRequests - 1);
    state.stats.avgRiskScore = (prevSum + entry.riskScore) / state.stats.totalRequests;

    const prevLat = state.stats.avgDetectionLatencyMs * (state.stats.totalRequests - 1);
    state.stats.avgDetectionLatencyMs = (prevLat + (entry.detectionLatencyMs || 0)) / state.stats.totalRequests;

    renderKPIs();
    renderTrafficTable();
    renderAnalytics();
    renderChart();
  });

  es.addEventListener('reset', () => {
    refreshSummary();
  });

  es.onerror = () => {
    statusEl.textContent = 'RECONNECTING';
    statusEl.className = 'status-pill connecting';
  };
}

setupControls();
refreshSummary();
connectSSE();
setInterval(refreshSummary, 2500);
