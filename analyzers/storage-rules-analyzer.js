'use strict';

/**
 * Firebase Storage Security Rules analyzer.
 *
 * Reuses the structural rules parser from the Firestore analyzer, then applies
 * Storage-specific checks for public access, file size limits, MIME type
 * validation, and ownership checks.
 */

const {
  parseRulesStructure,
  expandExpression,
  isAdminGated,
  isOpenLiteral,
  expressionMentionsAuth,
  expressionAllowsAnonymous,
  normalizeOps,
  compact,
  escapeRegExp,
} = require('./rules-logic-analyzer');

const ENGINE = 'storage-rules';

const OWNER_METADATA_FIELD =
  '(?:owner|ownerId|owner_id|uid|userId|user_id|uploadedBy|uploaded_by|createdBy|created_by|authorId|author_id)';
const USER_WILDCARD_RE = /^(?:userId|user_id|uid|ownerId|owner_id|accountId|account_id|customerId|customer_id)$/i;

function stripStoragePrefix(path) {
  return String(path || '').replace(/^\/b\/\{[^}]+\}\/o/, '') || '/';
}

function hasStorageOwnership(expanded, path) {
  const shortPath = stripStoragePrefix(path);
  const authUid = 'request\\.auth\\.uid';
  const wildcards = [...shortPath.matchAll(/\{([A-Za-z_][A-Za-z0-9_]*)(?:=\*\*)?\}/g)]
    .map((m) => m[1])
    .filter((name) => name !== 'bucket');

  for (const variable of wildcards) {
    const v = escapeRegExp(variable);
    if (new RegExp(`(?:${authUid}\\s*===?\\s*${v}\\b|\\b${v}\\s*===?\\s*${authUid})`).test(expanded)) {
      return true;
    }
  }

  const metadata = `(?:request|resource)\\.resource\\.metadata\\.${OWNER_METADATA_FIELD}`;
  if (
    new RegExp(`(?:${metadata}\\s*===?\\s*${authUid}|${authUid}\\s*===?\\s*${metadata})`).test(expanded)
  ) {
    return true;
  }

  const firestoreOwner = `firestore\\.get\\([^)]*\\)\\.data\\.${OWNER_METADATA_FIELD}`;
  if (
    new RegExp(`(?:${firestoreOwner}\\s*===?\\s*${authUid}|${authUid}\\s*===?\\s*${firestoreOwner})`).test(
      expanded,
    )
  ) {
    return true;
  }

  return false;
}

function hasSizeLimit(expanded) {
  if (/\brequest\.resource\.size\s*(?:<=|<|===?)\s*[^=]/.test(expanded)) return true;
  if (/\b\d[\d_]*\s*(?:\*\s*\d[\d_]*\s*)*>=?\s*request\.resource\.size\b/.test(expanded)) return true;
  return false;
}

function hasContentTypeCheck(expanded) {
  return (
    /\brequest\.resource\.contentType\s*(?:===?|!=|\.matches\s*\(|\bin\b)/.test(expanded) ||
    /\brequest\.resource\.contentType\s*\.\s*matches\s*\(/.test(expanded)
  );
}

function isUserScopedStoragePath(path) {
  const shortPath = stripStoragePrefix(path);
  if (/\/(?:users?|profiles?|accounts?|customers?|members?|private|vaults?|documents?|uploads?|avatars?)(?:\/|$)/i.test(shortPath)) {
    return true;
  }
  const wildcards = [...shortPath.matchAll(/\{([A-Za-z_][A-Za-z0-9_]*)(?:=\*\*)?\}/g)].map((m) => m[1]);
  return wildcards.some((name) => USER_WILDCARD_RE.test(name));
}

function dedupeFindings(findings) {
  const seen = new Set();
  return findings.filter((finding) => {
    const key = `${finding.id}|${finding.line}|${finding.path}|${finding.title}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/**
 * Analyze Firebase Storage rules source text.
 *
 * @param {string} source Storage rules file text.
 * @param {{file?: string}} [options]
 * @returns {Array<object>} Findings with stable FDS-ST-* identifiers.
 */
function analyzeStorageRules(source, options = {}) {
  const text = String(source == null ? '' : source);
  const file = options.file || 'storage.rules';
  const parsed = parseRulesStructure(text);
  const { functions, allowRules } = parsed;
  const findings = [];

  function add(rule, id, severity, title, message, remediation, extra = {}) {
    findings.push({
      id,
      engine: ENGINE,
      severity,
      title,
      message,
      file,
      line: rule.line,
      column: rule.column || 1,
      path: stripStoragePrefix(rule.path),
      evidence: compact(rule.condition, 220),
      remediation,
      ...extra,
    });
  }

  for (const rule of allowRules) {
    const ops = normalizeOps(rule.ops);
    if (ops.size === 0) continue;

    const hasCreate = ops.has('create');
    const hasUpdate = ops.has('update');
    const hasDelete = ops.has('delete');
    const hasGet = ops.has('get');
    const hasList = ops.has('list');
    const hasRead = hasGet || hasList;
    const hasUpload = hasCreate || hasUpdate;
    const hasWrite = hasUpload || hasDelete;

    const expanded = expandExpression(rule.condition, functions);
    const adminOnly = isAdminGated(expanded, functions);
    if (adminOnly) continue;

    const openLiteral = isOpenLiteral(expanded);
    const mentionsAuth = expressionMentionsAuth(expanded);
    const anonymousAllowed = expressionAllowsAnonymous(expanded);
    const ownership = hasStorageOwnership(expanded, rule.path);
    const shortPath = stripStoragePrefix(rule.path);
    const userScoped = isUserScopedStoragePath(rule.path);
    const opLabel = rule.ops.join(', ');

    const openRead = hasRead && (openLiteral || anonymousAllowed);
    const openWrite = hasWrite && (openLiteral || !mentionsAuth || anonymousAllowed);

    if (openRead) {
      add(
        rule,
        'FDS-ST-001',
        'high',
        'Storage read rule is public',
        `The ${opLabel} rule for "${shortPath}" allows public or anonymous reads. Anyone with a file path or URL can download the files covered by this rule.`,
        'Require request.auth and an ownership check. For intentionally public assets, keep uploads disabled on the same path.',
        { evidence: compact(rule.condition, 220), cwe: 'CWE-284' },
      );
    }

    if (openWrite) {
      add(
        rule,
        'FDS-ST-002',
        'critical',
        'Storage write rule is open to public or unauthenticated users',
        `The ${opLabel} rule for "${shortPath}" lets anyone upload, overwrite, or delete files. This can lead to storage abuse, malware hosting, and data destruction.`,
        'Require request.auth and an ownership check. Restrict writes to trusted backend code when possible.',
        { evidence: compact(rule.condition, 220), cwe: 'CWE-306' },
      );
    }

    if (hasRead && !openRead && !ownership) {
      add(
        rule,
        'FDS-ST-006',
        'high',
        'Storage read rule lacks an ownership check',
        `The ${opLabel} rule for "${shortPath}" lets any signed-in user read files${userScoped ? ' in a user-scoped path' : ''} without comparing request.auth.uid with the owner. One account can read another account's files when it knows the path.`,
        'Compare request.auth.uid with the user path parameter or with a verified owner metadata field.',
        { evidence: compact(rule.condition, 220), cwe: 'CWE-639' },
      );
    }

    if (hasUpload && !hasSizeLimit(expanded)) {
      add(
        rule,
        'FDS-ST-003',
        'medium',
        'Storage upload rule has no file size limit',
        `The ${opLabel} rule for "${shortPath}" does not bound request.resource.size. A client can upload very large files, which increases cost and can exhaust quotas.`,
        'Add an upper bound such as request.resource.size < 5 * 1024 * 1024.',
        { evidence: compact(rule.condition, 220), cwe: 'CWE-770' },
      );
    }

    if (hasUpload && !hasContentTypeCheck(expanded)) {
      add(
        rule,
        'FDS-ST-004',
        'medium',
        'Storage upload rule has no content type validation',
        `The ${opLabel} rule for "${shortPath}" does not validate request.resource.contentType. A client can upload HTML, scripts, or other unexpected file types.`,
        "Validate request.resource.contentType with matches('image/.*') or an explicit allowlist.",
        { evidence: compact(rule.condition, 220), cwe: 'CWE-434' },
      );
    }

    if (hasWrite && !ownership) {
      add(
        rule,
        'FDS-ST-005',
        'high',
        'Storage write rule lacks an ownership check',
        `The ${opLabel} rule for "${shortPath}" allows signed-in users to write or delete files without proving ownership. One user can overwrite or remove another user's files.`,
        'Compare request.auth.uid with the user path parameter or an owner metadata field. Validate owner metadata on create and keep it immutable on update.',
        { evidence: compact(rule.condition, 220), cwe: 'CWE-639' },
      );
    }
  }

  return dedupeFindings(findings);
}

module.exports = {
  analyzeStorageRules,
  hasStorageOwnership,
  hasSizeLimit,
  hasContentTypeCheck,
  stripStoragePrefix,
};

