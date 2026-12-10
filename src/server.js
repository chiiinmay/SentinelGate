import { BehaviourTracker } from './ml/featureExtractor.js';
import { RiskEngine } from './ml/riskEngine.js';
import { GatewayServer } from './gateway/proxyServer.js';
import { createTargetApp } from './target-app/targetServer.js';
import { createDashboardApp } from './dashboard/dashboardServer.js';

const TARGET_PORT = Number(process.env.TARGET_PORT || 4000);
const GATEWAY_PORT = Number(process.env.GATEWAY_PORT || 8080);
const DASHBOARD_PORT = Number(process.env.DASHBOARD_PORT || 3000);

export async function startSentinelGate({
  targetPort = TARGET_PORT,
  gatewayPort = GATEWAY_PORT,
  dashboardPort = DASHBOARD_PORT,
  silent = false,
} = {}) {
  const tracker = new BehaviourTracker({ windowMs: 60_000 });
  const riskEngine = new RiskEngine({
    onTempBlockExpired: (clientId) => tracker.clearClient(clientId),
  });

  // 1. Start Protected Target Web App
  const targetApp = createTargetApp();
  const targetServer = await new Promise((resolve) => {
    const s = targetApp.listen(targetPort, '127.0.0.1', () => resolve(s));
  });
  const actualTargetPort = targetServer.address().port;

  // 2. Start SentinelGate Reverse Proxy Gateway
  const gateway = new GatewayServer({
    targetHost: '127.0.0.1',
    targetPort: actualTargetPort,
    tracker,
    riskEngine,
  });
  const gatewayAddr = await gateway.listen(gatewayPort, '127.0.0.1');
  const actualGatewayPort = gatewayAddr.port;

  // 3. Start Management & Real-Time Dashboard Server
  const dashboardApp = createDashboardApp({
    gateway,
    riskEngine,
    gatewayPort: actualGatewayPort,
  });
  const dashboardServer = await new Promise((resolve) => {
    const s = dashboardApp.listen(dashboardPort, '127.0.0.1', () => resolve(s));
  });
  const actualDashboardPort = dashboardServer.address().port;

  if (!silent) {
    console.log('');
    console.log('  ============================================================');
    console.log('   SENTINELGATE - AI-Powered Behaviour-Based Web Firewall');
    console.log('  ============================================================');
    console.log(`   Interactive Dashboard : http://127.0.0.1:${actualDashboardPort}`);
    console.log(`   Reverse Proxy Gateway : http://127.0.0.1:${actualGatewayPort}`);
    console.log(`   Protected Target App  : http://127.0.0.1:${actualTargetPort}`);
    console.log('  ============================================================');
    console.log('');
  }

  return {
    tracker,
    riskEngine,
    gateway,
    ports: {
      target: actualTargetPort,
      gateway: actualGatewayPort,
      dashboard: actualDashboardPort,
    },
    async stop() {
      await gateway.close();
      await new Promise((r) => targetServer.close(r));
      await new Promise((r) => dashboardServer.close(r));
    },
  };
}

// Run when executed directly
const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop());
if (isMain || process.argv[1]?.endsWith('server.js')) {
  startSentinelGate().catch((err) => {
    console.error('Failed to start SentinelGate:', err);
    process.exit(1);
  });
}
