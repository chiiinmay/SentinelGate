import PDFDocument from 'pdfkit';

const COLORS = {
  primary: '#0f172a',
  accent: '#0ea5e9',
  muted: '#475569',
  border: '#cbd5e1',
  headerBg: '#f1f5f9',
  rowAlt: '#f8fafc',
  allow: '#059669',
  monitor: '#d97706',
  block: '#dc2626',
};

function ensureSpace(doc, neededHeight) {
  const bottomLimit = doc.page.height - doc.page.margins.bottom;
  if (doc.y + neededHeight > bottomLimit) {
    doc.addPage();
  }
}

function drawSectionTitle(doc, title) {
  ensureSpace(doc, 36);
  doc.moveDown(0.6);
  doc
    .font('Helvetica-Bold')
    .fontSize(13)
    .fillColor(COLORS.primary)
    .text(title);
  const lineY = doc.y + 3;
  doc
    .moveTo(doc.page.margins.left, lineY)
    .lineTo(doc.page.width - doc.page.margins.right, lineY)
    .strokeColor(COLORS.accent)
    .lineWidth(1.2)
    .stroke();
  doc.moveDown(0.5);
}

function drawTable(doc, headers, rows, colWidths) {
  const startX = doc.page.margins.left;
  const rowHeight = 20;
  const paddingX = 5;

  const renderHeader = () => {
    ensureSpace(doc, rowHeight * 2);
    const y = doc.y;
    const totalWidth = colWidths.reduce((a, b) => a + b, 0);
    doc.rect(startX, y, totalWidth, rowHeight).fill(COLORS.headerBg);
    doc.font('Helvetica-Bold').fontSize(8.5).fillColor(COLORS.primary);
    let x = startX;
    headers.forEach((h, i) => {
      doc.text(String(h), x + paddingX, y + 6, {
        width: colWidths[i] - paddingX * 2,
        ellipsis: true,
        lineBreak: false,
      });
      x += colWidths[i];
    });
    doc.y = y + rowHeight;
  };

  renderHeader();

  rows.forEach((row, rowIdx) => {
    if (doc.y + rowHeight > doc.page.height - doc.page.margins.bottom) {
      doc.addPage();
      renderHeader();
    }
    const y = doc.y;
    const totalWidth = colWidths.reduce((a, b) => a + b, 0);
    if (rowIdx % 2 === 1) {
      doc.rect(startX, y, totalWidth, rowHeight).fill(COLORS.rowAlt);
    }
    doc
      .moveTo(startX, y + rowHeight)
      .lineTo(startX + totalWidth, y + rowHeight)
      .strokeColor(COLORS.border)
      .lineWidth(0.5)
      .stroke();

    doc.font('Helvetica').fontSize(8.5).fillColor(COLORS.primary);
    let x = startX;
    row.forEach((cell, i) => {
      doc.text(String(cell ?? '-'), x + paddingX, y + 6, {
        width: colWidths[i] - paddingX * 2,
        ellipsis: true,
        lineBreak: false,
      });
      x += colWidths[i];
    });
    doc.y = y + rowHeight;
  });

  doc.moveDown(0.4);
}

function drawKeyValueGrid(doc, items, cols = 2) {
  const startX = doc.page.margins.left;
  const usableWidth = doc.page.width - doc.page.margins.left - doc.page.margins.right;
  const colWidth = usableWidth / cols;
  const rowHeight = 18;

  for (let i = 0; i < items.length; i += cols) {
    ensureSpace(doc, rowHeight);
    const y = doc.y;
    for (let c = 0; c < cols; c++) {
      const item = items[i + c];
      if (!item) continue;
      const x = startX + c * colWidth;
      doc
        .font('Helvetica-Bold')
        .fontSize(9)
        .fillColor(COLORS.muted)
        .text(`${item.label}: `, x, y, { continued: true, width: colWidth - 8 });
      doc
        .font('Helvetica')
        .fontSize(9)
        .fillColor(COLORS.primary)
        .text(String(item.value));
    }
    doc.y = y + rowHeight;
  }
}

/**
 * Generates a PDF report buffer from SentinelGate summary and benchmark data.
 * @param {{ title: string, exportedAt: string, summary: object, benchmark: object }} report
 * @returns {Promise<Buffer>}
 */
export function generatePdfReport(report) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({
      size: 'A4',
      margin: 42,
      info: {
        Title: report.title || 'SentinelGate Security & Performance Evaluation Report',
        Author: 'SentinelGate AI Web Firewall',
      },
    });

    const chunks = [];
    doc.on('data', (chunk) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const summary = report.summary || {};
    const benchmark = report.benchmark || {};
    const policy = summary.policy || {};
    const thresholds = policy.thresholds || {};

    // Title Header
    doc
      .font('Helvetica-Bold')
      .fontSize(18)
      .fillColor(COLORS.primary)
      .text(report.title || 'SentinelGate Security & Performance Evaluation Report');
    doc
      .font('Helvetica')
      .fontSize(9.5)
      .fillColor(COLORS.muted)
      .text(`Exported At: ${report.exportedAt || new Date().toISOString()}`);
    doc.moveDown(0.5);

    // 1. Gateway Traffic Summary
    drawSectionTitle(doc, '1. Live Gateway Traffic Summary');
    drawKeyValueGrid(doc, [
      { label: 'Total Requests', value: summary.totalRequests ?? 0 },
      { label: 'Allowed', value: summary.allowed ?? 0 },
      { label: 'Monitored', value: summary.monitored ?? 0 },
      { label: 'Rate-Limited', value: summary.rateLimited ?? 0 },
      { label: 'Blocked', value: summary.blocked ?? 0 },
      { label: 'Average Risk Score', value: summary.avgRiskScore ?? 0 },
      { label: 'Avg AI Detection Latency', value: `${summary.avgDetectionLatencyMs ?? 0} ms` },
      { label: 'Avg Total Proxy Latency', value: `${summary.avgLatencyMs ?? 0} ms` },
    ]);

    // Policy Configuration
    drawSectionTitle(doc, '2. Active Policy Configuration');
    drawKeyValueGrid(doc, [
      { label: 'Detection Mode', value: policy.detectionMode || 'hybrid' },
      { label: 'Learning Mode', value: policy.learningMode ? 'Enabled (Observe Only)' : 'Disabled (Enforcing)' },
      { label: 'Monitor Threshold', value: thresholds.monitor ?? '-' },
      { label: 'Rate-Limit Threshold', value: thresholds.rateLimit ?? '-' },
      { label: 'Block Threshold', value: thresholds.block ?? '-' },
      { label: 'Active Temp Blocks', value: policy.tempBlocks ?? 0 },
    ]);

    // Risk Tiers & Threat Factors
    const riskTierEntries = Object.entries(summary.riskTiers || {});
    if (riskTierEntries.length > 0) {
      drawSectionTitle(doc, '3. Risk Tier & Threat Factor Distribution');
      drawTable(
        doc,
        ['Risk Tier', 'Request Count'],
        riskTierEntries.map(([tier, count]) => [tier.toUpperCase(), count]),
        [260, 250]
      );
    }

    const threatEntries = Object.entries(summary.threatFactors || {}).sort((a, b) => b[1] - a[1]);
    if (threatEntries.length > 0) {
      drawTable(
        doc,
        ['Detected Threat Factor', 'Occurrences'],
        threatEntries.slice(0, 12).map(([factor, count]) => [factor, count]),
        [360, 150]
      );
    }

    // 4. Comparative Evaluation Benchmark
    if (benchmark && benchmark.sentinelGate) {
      drawSectionTitle(doc, `4. Evaluation Benchmark (Dataset Size: ${benchmark.datasetSize ?? '-'})`);
      const models = [
        ['Hybrid (SentinelGate)', benchmark.sentinelGate],
        ['Rules-Only', benchmark.rulesOnly],
        ['ML-Only', benchmark.mlOnly],
        ['Static-Rule Baseline', benchmark.staticBaseline],
      ].filter(([, m]) => Boolean(m));

      drawTable(
        doc,
        ['Engine / Mode', 'Accuracy', 'Precision', 'Recall', 'F1 Score', 'FPR', 'Avg Latency', 'Throughput'],
        models.map(([name, m]) => [
          name,
          `${m.accuracy}%`,
          `${m.precision}%`,
          `${m.recall}%`,
          `${m.f1Score}%`,
          `${m.falsePositiveRate}%`,
          `${m.avgDetectionLatencyMs} ms`,
          `${m.throughputReqPerSec} req/s`,
        ]),
        [120, 52, 54, 50, 52, 46, 66, 70]
      );

      if (Array.isArray(benchmark.testCases) && benchmark.testCases.length > 0) {
        drawTable(
          doc,
          ['Traffic Category', 'Expected', 'Samples', 'SentinelGate', 'Rules-Only', 'Static WAF'],
          benchmark.testCases.map((tc) => [
            tc.category,
            tc.expected,
            tc.samples,
            `${tc.sentinelCorrect}/${tc.samples}`,
            `${tc.rulesOnlyCorrect}/${tc.samples}`,
            `${tc.staticCorrect}/${tc.samples}`,
          ]),
          [175, 75, 55, 70, 68, 67]
        );
      }
    }

    // 5. Recent Traffic Logs
    const recentLogs = Array.isArray(summary.recentLogs) ? summary.recentLogs.slice(0, 15) : [];
    drawSectionTitle(doc, '5. Recent Security Events (Latest 15)');
    if (recentLogs.length === 0) {
      doc
        .font('Helvetica-Oblique')
        .fontSize(9.5)
        .fillColor(COLORS.muted)
        .text('No live traffic recorded yet.');
    } else {
      drawTable(
        doc,
        ['Timestamp', 'Client', 'Method & Path', 'Risk', 'Decision'],
        recentLogs.map((log) => [
          log.timestamp ? String(log.timestamp).replace('T', ' ').slice(0, 19) : '-',
          log.clientId || log.ip || '-',
          `${log.method || 'GET'} ${log.path || '/'}`,
          log.riskScore ?? '-',
          log.decision || '-',
        ]),
        [115, 95, 180, 45, 75]
      );
    }

    doc.end();
  });
}
