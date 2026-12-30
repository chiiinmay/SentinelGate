# SentinelGate — AI-Powered Behaviour-Based Intelligent Web Firewall

SentinelGate is a software-based reverse proxy security gateway that monitors, analyses, and controls incoming HTTP traffic using **real-time behavioural feature extraction**, an **AI anomaly detection ensemble** (**Isolation Forest + Local Outlier Factor + Statistical Z-Score**), **intelligent risk scoring**, and **explainable security alerts**.

## Live Deployment

- **Dashboard (Vercel)**: https://sentinelgate-tau.vercel.app
- **Backend & Proxy (Render)**: https://sentinelgate-backend.onrender.com

## Architecture

- **Protected Target Web App** (`http://127.0.0.1:4000`): Demo e-commerce/portal API (`/api/products`, `/api/search`, `/api/login`, `/api/profile`).
- **SentinelGate Reverse Proxy Gateway** (`http://127.0.0.1:8080`): Intercepts all incoming HTTP traffic, extracts sliding-window behavioural features per client, scores requests with the AI ensemble + Risk Engine, enforces `ALLOW`, `MONITOR`, `RATE_LIMIT` (`429`), or `BLOCK` (`403`), and forwards safe traffic upstream.
- **Interactive Real-Time Dashboard** (`http://127.0.0.1:3000`): Live SSE traffic stream, risk timeline chart, Explainable AI Inspector, adaptive policy sliders, client behavioural profiles, evaluation benchmark, and built-in Traffic & Attack Simulator.

## Run Locally (Multi-Port Mode)

Requires **Node.js 20+**.

```bash
git clone https://github.com/chiiinmay/SentinelGate.git
cd SentinelGate
npm install
npm start
```

Open **http://127.0.0.1:3000** in your browser.
- Reverse Proxy endpoint: `http://127.0.0.1:8080`
- Protected Target App: `http://127.0.0.1:4000`

## Run Locally (Single-Port Cloud Mode)

```bash
npm run start:cloud
```

Exposes Dashboard (`/`), API (`/api/*`), Health (`/health`), and Reverse Proxy (`/proxy/*`) on port `3000` (or `process.env.PORT`).

## Run Automated Tests & Benchmarks

```bash
npm test
node src/eval/auditScript.js
```
