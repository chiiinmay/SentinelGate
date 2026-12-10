import http from 'node:http';
import { BehaviourTracker } from './ml/featureExtractor.js';
import { RiskEngine } from './ml/riskEngine.js';
import { GatewayServer } from './gateway/proxyServer.js';
import { createTargetApp } from './target-app/targetServer.js';
import { createDashboardApp } from './dashboard/dashboardServer.js';

/**
 * Single-port cloud entrypoint for platforms like Render, Railway, or Fly.io.
 * Runs the Target App and SentinelGate Reverse Proxy on internal loopback ports,
 * and exposes the Dashboard, Management API (/api/*), Health Check (/health),
 * and Reverse Proxy Gateway (/proxy/*) on the single public process.env.PORT.
 */
export async function startCloudServer({ port = Number(process.env.PORT || 3000), silent = false } = {}) {
  const tracker = new BehaviourTracker({ windowMs: 60_000 });
  const riskEngine = new RiskEngine({
    onTempBlockExpired: (clientId) => tracker.clearClient(clientId),
  });

  // 1. Internal Target App on ephemeral loopback port
  const targetApp = createTargetApp();
  const targetServer = await new Promise((resolve) => {
    const s = targetApp.listen(0, '127.0.0.1', () => resolve(s));
  });
  const targetPort = targetServer.address().port;

  // 2. Internal Reverse Proxy Gateway on ephemeral loopback port (trusts local cloud router X-Forwarded-For)
  const gateway = new GatewayServer({
    targetHost: '127.0.0.1',
    targetPort,
    tracker,
    riskEngine,
    trustProxy: true,
  });
  const gatewayAddr = await gateway.listen(0, '127.0.0.1');
  const gatewayPort = gatewayAddr.port;

  // 3. Dashboard + API + /proxy/* mount on public PORT
  const app = createDashboardApp({
    gateway,
    riskEngine,
    gatewayPort,
  });

  app.get('/health', (req, res) => {
    res.json({ ok: true, service: 'sentinelgate', uptimeSec: Math.round(process.uptime()) });
  });

  // Expose the Reverse Proxy publicly under /proxy/* on the same PORT
  app.use('/proxy', (req, res) => {
    const forwardPath = req.url || '/';
    const headers = { ...req.headers };
    const clientIp =
      (req.headers['x-forwarded-for'] ? String(req.headers['x-forwarded-for']).split(',')[0].trim() : null) ||
      req.socket?.remoteAddress?.replace(/^::ffff:/, '') ||
      '127.0.0.1';
    headers['x-forwarded-for'] = clientIp;

    const proxyReq = http.request(
      {
        hostname: '127.0.0.1',
        port: gatewayPort,
        path: forwardPath,
        method: req.method,
        headers,
      },
      (proxyRes) => {
        res.writeHead(proxyRes.statusCode || 200, proxyRes.headers);
        proxyRes.pipe(res, { end: true });
      }
    );

    proxyReq.on('error', (err) => {
      if (!res.headersSent) {
        res.status(502).json({ error: 'Gateway forwarding error', detail: err.message });
      }
    });

    req.pipe(proxyReq, { end: true });
  });

  const publicServer = await new Promise((resolve) => {
    const s = app.listen(port, '0.0.0.0', () => resolve(s));
  });
  const actualPort = publicServer.address().port;

  if (!silent) {
    console.log(`SentinelGate Cloud Server listening on 0.0.0.0:${actualPort}`);
    console.log(`  Dashboard & API : http://0.0.0.0:${actualPort}/`);
    console.log(`  Protected Proxy : http://0.0.0.0:${actualPort}/proxy/`);
    console.log(`  Health Check    : http://0.0.0.0:${actualPort}/health`);
  }

  return {
    tracker,
    riskEngine,
    gateway,
    ports: { public: actualPort, gateway: gatewayPort, target: targetPort },
    async stop() {
      await gateway.close();
      await new Promise((r) => targetServer.close(r));
      await new Promise((r) => publicServer.close(r));
    },
  };
}

const isMain = process.argv[1]?.endsWith('cloudServer.js');
if (isMain) {
  startCloudServer().catch((err) => {
    console.error('Failed to start SentinelGate Cloud Server:', err);
    process.exit(1);
  });
}
