import express from 'express';

/**
 * Creates a realistic protected demo web application (e.g. an online store & user portal)
 * running behind SentinelGate on port 4000.
 */
export function createTargetApp() {
  const app = express();
  app.use(express.json());

  const products = [
    { id: 1, name: 'Zero-Trust Router X1', category: 'Networking', price: 299 },
    { id: 2, name: 'PacketInspect Pro License', category: 'Software', price: 149 },
    { id: 3, name: 'Hardware Security Key', category: 'Auth', price: 59 },
    { id: 4, name: 'Cloud Mesh Gateway', category: 'Networking', price: 499 },
    { id: 5, name: 'TLS 1.3 Accelerator', category: 'Hardware', price: 899 },
  ];

  app.get('/', (req, res) => {
    res.json({
      service: 'AcmeCorp Protected Web Portal',
      status: 'online',
      message: 'Welcome! Traffic to this application is protected by SentinelGate.',
      endpoints: ['/api/products', '/api/search?q=...', '/api/login', '/api/profile'],
    });
  });

  app.get('/api/products', (req, res) => {
    res.json({ count: products.length, items: products });
  });

  app.get('/api/products/:id', (req, res) => {
    const item = products.find((p) => p.id === Number(req.params.id));
    if (!item) return res.status(404).json({ error: 'Product not found' });
    res.json(item);
  });

  app.get('/api/search', (req, res) => {
    const q = String(req.query.q || '').toLowerCase();
    const results = products.filter(
      (p) => p.name.toLowerCase().includes(q) || p.category.toLowerCase().includes(q)
    );
    res.json({ query: q, count: results.length, results });
  });

  app.post('/api/login', (req, res) => {
    const { username, password } = req.body || {};
    if (username === 'alice' && password === 'sentinel2026') {
      return res.json({
        authenticated: true,
        user: 'alice',
        token: 'demo-jwt-token-alice',
      });
    }
    return res.status(401).json({
      authenticated: false,
      error: 'Invalid username or password',
    });
  });

  app.get('/api/profile', (req, res) => {
    res.json({
      user: 'alice',
      role: 'customer',
      lastLogin: new Date().toISOString(),
    });
  });

  app.use((req, res) => {
    res.status(404).json({ error: 'Endpoint not found', path: req.path });
  });

  return app;
}
