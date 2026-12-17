'use strict';

/**
 * firebase.json auditor. Checks every hosting configuration for global
 * security headers.
 */

const fs = require('fs');
const { lineAt, compact } = require('./rules-logic-analyzer');

const ENGINE = 'firebase-config';

const REQUIRED_HEADERS = [
  {
    id: 'FDS-CFG-001',
    key: 'content-security-policy',
    label: 'Content-Security-Policy',
    description: 'Content-Security-Policy limits which scripts and resources the browser can load.',
    remediation:
      "Add {\"key\": \"Content-Security-Policy\", \"value\": \"default-src 'self'; object-src 'none'; base-uri 'self'\"} to a global headers entry.",
  },
  {
    id: 'FDS-CFG-002',
    key: 'x-frame-options',
    label: 'X-Frame-Options',
    description: 'X-Frame-Options stops other sites from embedding the app in a frame (clickjacking).',
    remediation:
      'Add {"key": "X-Frame-Options", "value": "DENY"} (or "SAMEORIGIN") to a global headers entry.',
  },
  {
    id: 'FDS-CFG-003',
    key: 'x-content-type-options',
    label: 'X-Content-Type-Options',
    description: 'X-Content-Type-Options stops browsers from guessing a file type (MIME sniffing).',
    remediation: 'Add {"key": "X-Content-Type-Options", "value": "nosniff"} to a global headers entry.',
  },
];

function isGlobalSource(source) {
  const value = String(source == null ? '' : source).trim();
  return value === '**' || value === '/**';
}

/**
 * Audit a firebase.json file.
 *
 * @param {string} configPath Path to firebase.json.
 * @param {{file?: string}} [options]
 * @returns {Array<object>} Findings with stable FDS-CFG-* identifiers.
 */
function analyzeFirebaseConfig(configPath, options = {}) {
  let raw;
  try {
    raw = fs.readFileSync(configPath, 'utf8');
  } catch (error) {
    if (error && error.code === 'ENOENT') return [];
    throw error;
  }

  const file = options.file || 'firebase.json';
  let config;
  try {
    config = JSON.parse(raw);
  } catch (error) {
    return [
      {
        id: 'FDS-CFG-004',
        engine: ENGINE,
        severity: 'high',
        title: 'Invalid firebase.json prevents a full configuration audit',
        message: `firebase.json could not be parsed as JSON: ${compact(error.message, 180)}`,
        file,
        line: 1,
        column: 1,
        evidence: 'Invalid JSON document',
        remediation: 'Fix the JSON syntax error and run the audit again.',
        cwe: 'CWE-20',
      },
    ];
  }

  const hostings = [];
  if (Array.isArray(config.hosting)) hostings.push(...config.hosting);
  else if (config.hosting && typeof config.hosting === 'object') hostings.push(config.hosting);

  if (hostings.length === 0) return [];

  const findings = [];
  const hostingLine = Math.max(1, lineAt(raw, Math.max(0, raw.indexOf('"hosting"'))));

  hostings.forEach((hosting, index) => {
    if (!hosting || typeof hosting !== 'object') return;

    const label =
      hostings.length > 1
        ? `hosting[${index}]${hosting.target ? ` (${hosting.target})` : hosting.site ? ` (${hosting.site})` : ''}`
        : hosting.target || hosting.site
          ? `hosting (${hosting.target || hosting.site})`
          : 'hosting';

    const headers = new Map();
    if (Array.isArray(hosting.headers)) {
      for (const entry of hosting.headers) {
        if (!entry || typeof entry !== 'object' || !isGlobalSource(entry.source)) continue;
        if (!Array.isArray(entry.headers)) continue;
        for (const header of entry.headers) {
          if (!header || typeof header.key !== 'string') continue;
          headers.set(header.key.trim().toLowerCase(), String(header.value == null ? '' : header.value).trim());
        }
      }
    }

    for (const required of REQUIRED_HEADERS) {
      const value = headers.get(required.key);
      if (value && value.length > 0) continue;

      const hasEmptyValue = headers.has(required.key);
      findings.push({
        id: required.id,
        engine: ENGINE,
        severity: 'medium',
        title: `Missing ${required.label} header in ${label}`,
        message: hasEmptyValue
          ? `${label} defines ${required.label} with an empty value, so the header has no effect. ${required.description}`
          : `${label} has no global headers entry for ${required.label}. ${required.description}`,
        file,
        line: hostingLine,
        column: 1,
        path: label,
        evidence: hasEmptyValue
          ? `${required.label} header value is empty`
          : `No "${required.label}" header under a source of "**"`,
        remediation: required.remediation,
        cwe: 'CWE-693',
      });
    }
  });

  return findings;
}

module.exports = {
  analyzeFirebaseConfig,
  REQUIRED_HEADERS,
  isGlobalSource,
};
