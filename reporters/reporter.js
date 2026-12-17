'use strict';

/**
 * Report builder and renderers for pretty console output, JSON, Markdown, and
 * SARIF 2.1.0 (for GitHub code scanning and other SARIF consumers).
 */

const fs = require('fs');
const path = require('path');

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[90m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  gray: '\x1b[90m',
};

function severityRank(severity) {
  const index = SEVERITIES.indexOf(severity);
  return index === -1 ? SEVERITIES.length : index;
}

function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    return (
      severityRank(a.severity) - severityRank(b.severity) ||
      String(a.engine || '').localeCompare(String(b.engine || '')) ||
      String(a.file || '').localeCompare(String(b.file || '')) ||
      (Number(a.line) || 0) - (Number(b.line) || 0) ||
      String(a.id || '').localeCompare(String(b.id || ''))
    );
  });
}

function summarize(findings) {
  const bySeverity = {};
  const byEngine = {};
  for (const severity of SEVERITIES) bySeverity[severity] = 0;

  for (const finding of findings) {
    const severity = finding.severity || 'info';
    bySeverity[severity] = (bySeverity[severity] || 0) + 1;
    const engine = finding.engine || 'unknown';
    byEngine[engine] = (byEngine[engine] || 0) + 1;
  }

  return {
    total: findings.length,
    bySeverity,
    byEngine,
    staticFindings: findings.filter((finding) => finding.engine !== 'simulator').length,
    simulationFindings: findings.filter((finding) => finding.engine === 'simulator').length,
  };
}

/**
 * Build the report data model. The summary always describes the findings that
 * are present in the report (after any CLI severity filter).
 */
function createReport({ tool = 'firebase-deep-shield', version = '0.0.0', target = '.', findings = [], simulation = null }) {
  const sorted = sortFindings(findings);
  const report = {
    tool,
    version,
    generatedAt: new Date().toISOString(),
    target,
    summary: summarize(sorted),
    findings: sorted,
  };
  if (simulation) report.simulation = simulation;
  return report;
}

function paint(text, color, bold, enabled) {
  if (!enabled) return text;
  const code = ANSI[color] || '';
  return `${bold ? ANSI.bold : ''}${code}${text}${ANSI.reset}`;
}

function wrapText(text, width = 96) {
  const words = String(text == null ? '' : text).split(/\s+/).filter(Boolean);
  if (words.length === 0) return [''];
  const lines = [];
  let current = '';
  for (const word of words) {
    if (current && current.length + 1 + word.length > width) {
      lines.push(current);
      current = word;
    } else {
      current = current ? `${current} ${word}` : word;
    }
  }
  if (current) lines.push(current);
  return lines;
}

function severityColor(severity) {
  if (severity === 'critical' || severity === 'high') return 'red';
  if (severity === 'medium') return 'yellow';
  if (severity === 'low') return 'cyan';
  return 'gray';
}

function formatCounts(bySeverity) {
  return SEVERITIES.filter((severity) => bySeverity[severity] > 0)
    .map((severity) => `${bySeverity[severity]} ${severity}`)
    .join(', ');
}

function renderPretty(report, options = {}) {
  const color = Boolean(options.color);
  const lines = [];

  lines.push(paint(`Firebase Deep Shield v${report.version}`, 'cyan', true, color));
  lines.push(`${paint('Target:', 'dim', false, color)} ${report.target}`);
  lines.push(`${paint('Generated:', 'dim', false, color)} ${report.generatedAt}`);

  const severityText = formatCounts(report.summary.bySeverity);
  lines.push(
    `${paint('Findings:', 'dim', false, color)} ${report.summary.total}${severityText ? ` (${severityText})` : ''}`,
  );

  if (report.simulation && report.simulation.ran) {
    const sim = report.simulation;
    lines.push('');
    lines.push(paint('Dynamic simulation', 'cyan', true, color));
    lines.push(
      `  Emulator: ${sim.host}:${sim.port}  Project: ${sim.projectId}  Rules: ${sim.rulesFile}`,
    );
    lines.push(
      `  Checks: ${sim.summary.total}  Vulnerable: ${sim.summary.vulnerable}  Passed: ${sim.summary.passed}  Errors: ${sim.summary.errors}`,
    );
    for (const scenario of sim.scenarios) {
      const vulnerable = scenario.status === 'vulnerable';
      const status = vulnerable ? 'VULNERABLE' : scenario.status === 'passed' ? 'PASS' : 'ERROR';
      const statusText = paint(status.padEnd(10), vulnerable ? 'red' : 'green', vulnerable, color);
      const detail = `${scenario.id} ${scenario.title}`;
      lines.push(`  ${statusText} ${detail}`);
    }
  }

  lines.push('');
  if (report.findings.length === 0) {
    lines.push(paint('No findings. The project matches the current rule set.', 'green', true, color));
  } else {
    lines.push(paint('Findings', 'cyan', true, color));
    lines.push('');
    for (const finding of report.findings) {
      const colorName = severityColor(finding.severity);
      const badge = paint(String(finding.severity || 'info').toUpperCase().padEnd(8), colorName, true, color);
      lines.push(`${badge} ${paint(`[${finding.id}]`, 'dim', false, color)} ${paint(finding.title, 'bold', true, color)}`);

      const location = `${finding.file || '<unknown>'}:${finding.line || 1}`;
      const pathInfo = finding.path && finding.path !== '/' ? `  ${finding.path}` : '';
      lines.push(`  ${paint(location, 'cyan', false, color)}  ${paint(finding.engine || 'unknown', 'dim', false, color)}${pathInfo}`);

      for (const line of wrapText(finding.message, 92)) lines.push(`  ${line}`);
      if (finding.evidence) lines.push(`  ${paint('Evidence:', 'dim', false, color)} ${finding.evidence}`);
      if (finding.remediation) {
        const fixLines = wrapText(finding.remediation, 88);
        lines.push(`  ${paint('Fix:', 'dim', false, color)} ${fixLines[0]}`);
        for (const extra of fixLines.slice(1)) lines.push(`       ${extra}`);
      }
      lines.push('');
    }
  }

  const engines = Object.entries(report.summary.byEngine)
    .map(([engine, count]) => `${engine}: ${count}`)
    .join(', ');
  lines.push(paint('Summary', 'cyan', true, color));
  lines.push(`  Total: ${report.summary.total}${severityText ? ` (${severityText})` : ''}`);
  if (engines) lines.push(`  By engine: ${engines}`);
  if (report.summary.simulationFindings > 0) {
    lines.push(`  Simulation findings: ${report.summary.simulationFindings}`);
  }

  return `${lines.join('\n')}\n`;
}

function mdCell(value) {
  return String(value == null ? '' : value).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function mdCode(value) {
  return `\`${String(value == null ? '' : value).replace(/`/g, "'")}\``;
}

function renderMarkdown(report) {
  const lines = [];
  lines.push('# Firebase Deep Shield Security Report');
  lines.push('');
  lines.push(`- **Tool:** ${mdCode(`${report.tool} v${report.version}`)}`);
  lines.push(`- **Target:** ${mdCode(report.target)}`);
  lines.push(`- **Generated:** ${report.generatedAt}`);
  lines.push(`- **Total findings:** ${report.summary.total}`);
  lines.push('');

  lines.push('## Summary');
  lines.push('');
  lines.push('| Severity | Count |');
  lines.push('| --- | ---: |');
  for (const severity of SEVERITIES) {
    lines.push(`| ${severity} | ${report.summary.bySeverity[severity] || 0} |`);
  }
  lines.push('');
  lines.push('| Engine | Count |');
  lines.push('| --- | ---: |');
  for (const [engine, count] of Object.entries(report.summary.byEngine)) {
    lines.push(`| ${mdCell(engine)} | ${count} |`);
  }
  lines.push('');

  if (report.simulation && report.simulation.ran) {
    const sim = report.simulation;
    lines.push('## Dynamic Simulation');
    lines.push('');
    lines.push(
      `Local Firestore emulator at ${mdCode(`${sim.host}:${sim.port}`)} with project ${mdCode(sim.projectId)} and rules ${mdCode(sim.rulesFile)}.`,
    );
    lines.push('');
    lines.push(
      `${sim.summary.total} checks: **${sim.summary.vulnerable} vulnerable**, ${sim.summary.passed} passed, ${sim.summary.errors} errors.`,
    );
    lines.push('');
    lines.push('| Check | Category | Actor | Operation | Target | Expected | Actual | Status |');
    lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |');
    for (const scenario of sim.scenarios) {
      lines.push(
        `| ${mdCode(scenario.id)} ${mdCell(scenario.title)} | ${mdCell(scenario.category)} | ${mdCell(scenario.actor)} | ${mdCell(scenario.operation)} | ${mdCode(scenario.target)} | ${mdCell(scenario.expected)} | ${mdCell(scenario.actual)} | **${mdCell(scenario.status)}** |`,
      );
    }
    lines.push('');
  }

  lines.push('## Findings');
  lines.push('');
  if (report.findings.length === 0) {
    lines.push('No findings.');
    lines.push('');
  }

  for (const severity of SEVERITIES) {
    const group = report.findings.filter((finding) => finding.severity === severity);
    if (group.length === 0) continue;
    lines.push(`### ${severity.charAt(0).toUpperCase()}${severity.slice(1)}`);
    lines.push('');
    for (const finding of group) {
      lines.push(`#### ${mdCode(finding.id)} ${finding.title}`);
      lines.push('');
      lines.push(`- **Location:** ${mdCode(`${finding.file || '<unknown>'}:${finding.line || 1}`)}`);
      lines.push(`- **Engine:** ${mdCode(finding.engine || 'unknown')}`);
      if (finding.path && finding.path !== '/') lines.push(`- **Rule path:** ${mdCode(finding.path)}`);
      if (finding.cwe) lines.push(`- **CWE:** ${mdCode(finding.cwe)}`);
      lines.push(`- **Impact:** ${finding.message}`);
      if (finding.evidence) lines.push(`- **Evidence:** ${mdCode(finding.evidence)}`);
      if (finding.remediation) lines.push(`- **Remediation:** ${finding.remediation}`);
      lines.push('');
    }
  }

  return `${lines.join('\n').trimEnd()}\n`;
}

function sarifLevel(severity) {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function renderSarif(report) {
  const rulesById = new Map();
  for (const finding of report.findings) {
    if (!rulesById.has(finding.id)) {
      rulesById.set(finding.id, {
        id: finding.id,
        name: finding.id.replace(/[^A-Za-z0-9]/g, '_'),
        shortDescription: { text: finding.title || finding.id },
        fullDescription: { text: finding.message || finding.title || finding.id },
        help: { text: finding.remediation || finding.message || 'Review this finding.' },
        defaultConfiguration: { level: sarifLevel(finding.severity) },
        properties: {
          severity: finding.severity,
          engine: finding.engine,
          tags: ['security', finding.engine, finding.severity],
        },
      });
    }
  }

  const results = report.findings.map((finding) => {
    const uri = String(finding.file || 'unknown').split(path.sep).join('/').replace(/^\.\//, '');
    const line = Math.max(1, Number(finding.line) || 1);
    const column = Math.max(1, Number(finding.column) || 1);
    return {
      ruleId: finding.id,
      level: sarifLevel(finding.severity),
      message: { text: `${finding.title}: ${finding.message}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: { startLine: line, startColumn: column },
          },
        },
      ],
      partialFingerprints: {
        'firebaseDeepShield/v1': `${finding.id}:${uri}:${line}:${finding.path || ''}`,
      },
      properties: {
        severity: finding.severity,
        engine: finding.engine,
        path: finding.path || '',
        evidence: finding.evidence || '',
      },
    };
  });

  const projectUri = 'https://github.com/vishundayalarya-dot/firebase-deep-shield';
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: report.tool,
            version: report.version,
            informationUri: projectUri,
            rules: [...rulesById.values()],
          },
        },
        automationDetails: { id: `${report.tool}/${report.target}` },
        originalUriBaseIds: {
          '%SRCROOT%': { uri: 'file:///' },
        },
        results,
        properties: {
          generatedAt: report.generatedAt,
          target: report.target,
          summary: report.summary,
        },
      },
    ],
  };

  return `${JSON.stringify(sarif, null, 2)}\n`;
}

function renderJson(report) {
  return `${JSON.stringify(report, null, 2)}\n`;
}

/**
 * Render a report in the selected format.
 *
 * @param {object} report Report from createReport().
 * @param {'pretty'|'json'|'markdown'|'sarif'} [format]
 * @param {{color?: boolean}} [options]
 */
function renderReport(report, format = 'pretty', options = {}) {
  switch (format) {
    case 'pretty':
      return renderPretty(report, options);
    case 'json':
      return renderJson(report);
    case 'markdown':
    case 'md':
      return renderMarkdown(report);
    case 'sarif':
      return renderSarif(report);
    default:
      throw new Error(`Unsupported report format "${format}". Use pretty, json, markdown, or sarif.`);
  }
}

function writeReportFile(outputPath, content) {
  const absolute = path.resolve(outputPath);
  fs.mkdirSync(path.dirname(absolute), { recursive: true });
  fs.writeFileSync(absolute, content, 'utf8');
  return absolute;
}

module.exports = {
  SEVERITIES,
  severityRank,
  sortFindings,
  summarize,
  createReport,
  renderReport,
  renderPretty,
  renderMarkdown,
  renderJson,
  renderSarif,
  writeReportFile,
};
