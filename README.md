# SentinelGate — AI-Powered Behaviour-Based Intelligent Web Firewall

SentinelGate is a software-based reverse proxy security gateway that monitors, analyses, and controls incoming HTTP traffic using **real-time behavioural feature extraction**, **Isolation Forest ML anomaly detection**, **intelligent risk scoring**, and **explainable security alerts**.

## Architecture

- **Protected Target Web App** (`http://127.0.0.1:4000`): Demo e-commerce/portal API (`/api/products`, `/api/search`, `/api/login`, `/api/profile`).
- **SentinelGate Reverse Proxy Gateway** (`http://127.0.0.1:8080`): Intercepts all incoming HTTP traffic, extracts sliding-window behavioural features per client, scores requests with the Isolation Forest + Risk Engine, enforces `ALLOW`, `MONITOR`, `RATE_LIMIT` (`429`), or `BLOCK` (`403`), and forwards safe traffic upstream.
- **Interactive Real-Time Dashboard** (`http://127.0.0.1:3000`): Live SSE traffic stream, risk timeline chart, Explainable AI Inspector, adaptive policy sliders, client behavioural profiles, and built-in Traffic & Attack Simulator.

## Quick Start

```bash
npm install
npm start
```

Then open **http://127.0.0.1:3000** in your browser.

## Run Automated Tests

```bash
npm test
```
