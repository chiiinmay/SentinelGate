import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SCENARIOS } from '../simulator/trafficSimulator.js';
import { runEvaluationBenchmark } from '../eval/benchmark.js';
import { generatePdfReport } from './reportPdf.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '../../public');

/**
 * Creates the SentinelGate Management API & Interactive Dashboard server.
 */
export function createDashboardApp({ gateway, riskEngine, gatewayPort }) {
  const app = express();
  app.use(express.json());
  app.use(express.static(PUBLIC_DIR));

  let lastBenchmark = null;

  /** @type {Set<import('express').Response>} */
  const sseClients = new Set();

  gateway.on('traffic', (entry) => {
    const payload = `event: traffic\ndata: ${JSON.stringify(entry)}\n\n`;
    for (const res of sseClients) {
      res.write(payload);
    }
  });

  gateway.on('reset', () => {
    const payload = `event: reset\ndata: {}\n\n`;
    for (const res of sseClients) {
      res.write(payload);
    }
  });

  app.get('/api/events', (req, res) => {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true })}\n\n`);
    sseClients.add(res);
    req.on('close', () => sseClients.delete(res));
  });

  app.get('/api/summary', (req, res) => {
    res.json(gateway.getSummary());
  });

  app.post('/api/policy', (req, res) => {
    const updated = riskEngine.updatePolicy(req.body || {});
    res.json({ policy: updated });
  });

  app.post('/api/clients/:clientId/allow', (req, res) => {
    riskEngine.allowClient(req.params.clientId);
    res.json({ ok: true, policy: riskEngine.getPolicy() });
  });

  app.post('/api/clients/:clientId/block', (req, res) => {
    riskEngine.blockClient(req.params.clientId);
    res.json({ ok: true, policy: riskEngine.getPolicy() });
  });

  app.post('/api/clients/:clientId/clear', (req, res) => {
    riskEngine.clearClientOverride(req.params.clientId);
    res.json({ ok: true, policy: riskEngine.getPolicy() });
  });

  app.post('/api/clients/:clientId/temp-block', (req, res) => {
    const seconds = Number(req.body?.seconds || riskEngine.policy.tempBlockSeconds || 30);
    riskEngine.tempBlockClient(req.params.clientId, seconds, 'Manual administrator temporary restriction');
    res.json({ ok: true, policy: riskEngine.getPolicy() });
  });

  app.get('/api/analytics', (req, res) => {
    const summary = gateway.getSummary();
    res.json({
      riskTiers: summary.riskTiers,
      threatFactors: summary.threatFactors,
      avgDetectionLatencyMs: summary.avgDetectionLatencyMs,
      avgLatencyMs: summary.avgLatencyMs,
      tempBlocks: summary.policy.tempBlocks,
      totalRequests: summary.totalRequests,
    });
  });

  app.get('/api/benchmark', (req, res) => {
    if (!lastBenchmark) {
      lastBenchmark = runEvaluationBenchmark();
    }
    res.json(lastBenchmark);
  });

  app.post('/api/benchmark', (req, res) => {
    lastBenchmark = runEvaluationBenchmark();
    res.json(lastBenchmark);
  });

  function buildReport() {
    if (!lastBenchmark) {
      lastBenchmark = runEvaluationBenchmark();
    }
    return {
      title: 'SentinelGate Security & Performance Evaluation Report',
      exportedAt: new Date().toISOString(),
      summary: gateway.getSummary(),
      benchmark: lastBenchmark,
    };
  }

  async function sendPdfReport(res) {
    try {
      const report = buildReport();
      const pdfBuffer = await generatePdfReport(report);
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', 'attachment; filename="sentinelgate-report.pdf"');
      res.setHeader('Content-Length', pdfBuffer.length);
      res.send(pdfBuffer);
    } catch (err) {
      console.error('PDF report generation error:', err);
      res.status(500).json({ error: 'Failed to generate PDF report' });
    }
  }

  app.get('/api/report/export', async (req, res) => {
    if (String(req.query.format || '').toLowerCase() === 'pdf') {
      return sendPdfReport(res);
    }
    const report = buildReport();
    res.setHeader('Content-Disposition', 'attachment; filename="sentinelgate-report.json"');
    res.json(report);
  });

  app.get('/api/report/export/pdf', (req, res) => sendPdfReport(res));

  app.post('/api/simulate/:scenario', async (req, res) => {
    const scenario = SCENARIOS[req.params.scenario];
    if (!scenario) {
      return res.status(404).json({ error: 'Unknown scenario', available: Object.keys(SCENARIOS) });
    }
    // Run asynchronously so the UI gets immediate feedback while SSE streams live traffic
    res.json({ started: true, scenario: req.params.scenario, name: scenario.name });
    scenario.run(gatewayPort, { simulatorToken: gateway.simulatorToken }).catch((err) => {
      console.error(`Simulator error (${req.params.scenario}):`, err);
    });
  });

  app.post('/api/reset', (req, res) => {
    gateway.clearStats();
    res.json({ ok: true });
  });

  return app;
}
