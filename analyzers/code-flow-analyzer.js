'use strict';

/**
 * Code-flow analyzer for JavaScript, TypeScript, JSX, TSX, and Dart/Flutter.
 *
 * The analyzer uses comment-masked source text and a light parser for function
 * ranges. It detects client writes to sensitive fields, unauthenticated
 * onRequest/onCall functions, hardcoded Admin private keys, and user-controlled
 * Storage paths.
 */

const fs = require('fs');
const path = require('path');
const {
  lineAt,
  columnAt,
  compact,
  findMatching,
  splitTopLevel,
} = require('./rules-logic-analyzer');

const ENGINE = 'code-flow';
const CODE_EXTENSIONS = new Set(['.js', '.ts', '.jsx', '.tsx', '.dart']);
const SKIP_DIRECTORIES = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  '.firebase',
  '.firestore',
  'dist',
  'build',
  'coverage',
  '.next',
  '.nuxt',
  '.dart_tool',
  '.gradle',
  'vendor',
  'Pods',
  'emulator-data',
]);
const MAX_FILE_BYTES = 2 * 1024 * 1024;

const SENSITIVE_KEY_ALIASES = Object.freeze({
  role: 'role',
  isadmin: 'isAdmin',
  is_admin: 'isAdmin',
  credits: 'credits',
  balance: 'balance',
  plan: 'plan',
  verified: 'verified',
});
const CRITICAL_WRITE_FIELDS = new Set(['role', 'isAdmin', 'credits', 'balance']);

const JS_REQUEST_SOURCE =
  /\b(?:req|request|ctx|event)\.(?:query|body|params|headers|rawBody|file|files|nextUrl|searchParams|cookies|url)\b/;
const DART_USER_SOURCE =
  /\b\w*[Cc]ontroller(?:\.\w+)*\.text\b|\b\w*[Ff]ile(?:Info)?\s*\.\s*(?:name|path)\b/;

// ---------------------------------------------------------------------------
// File discovery and masking
// ---------------------------------------------------------------------------

function isIgnoredCodeFile(fileName) {
  const lower = fileName.toLowerCase();
  return (
    lower.endsWith('.d.ts') ||
    lower.endsWith('.min.js') ||
    lower.endsWith('.g.dart') ||
    lower.endsWith('.freezed.dart')
  );
}

function collectCodeFiles(targetPath) {
  const absolute = path.resolve(targetPath);
  let stat;
  try {
    stat = fs.statSync(absolute);
  } catch {
    return [];
  }

  if (stat.isFile()) {
    const ext = path.extname(absolute).toLowerCase();
    return CODE_EXTENSIONS.has(ext) && !isIgnoredCodeFile(absolute) ? [absolute] : [];
  }

  const files = [];
  const stack = [absolute];
  while (stack.length > 0) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRECTORIES.has(entry.name)) stack.push(fullPath);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (!CODE_EXTENSIONS.has(ext) || isIgnoredCodeFile(entry.name)) continue;
        try {
          if (fs.statSync(fullPath).size <= MAX_FILE_BYTES) files.push(fullPath);
        } catch {
          // Ignore files that disappear during the scan.
        }
      }
    }
  }
  return files.sort();
}

/** Replace comments with spaces so line and column numbers stay intact. */
function maskComments(source) {
  const out = source.split('');
  let state = 'code';
  let quote = '';

  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i];
    const next = source[i + 1];

    if (state === 'code') {
      if (ch === '/' && next === '/') {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 1;
        state = 'line';
      } else if (ch === '/' && next === '*') {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 1;
        state = 'block';
      } else if (ch === '"' || ch === "'" || ch === '`') {
        quote = ch;
        state = 'string';
      }
    } else if (state === 'line') {
      if (ch === '\n' || ch === '\r') state = 'code';
      else out[i] = ' ';
    } else if (state === 'block') {
      if (ch === '*' && next === '/') {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 1;
        state = 'code';
      } else if (ch !== '\n' && ch !== '\r') {
        out[i] = ' ';
      }
    } else if (state === 'string') {
      if (ch === '\\') i += 1;
      else if (ch === quote) state = 'code';
    }
  }

  return out.join('');
}

function sourceLine(source, line) {
  const lines = source.split(/\r?\n/);
  return compact(lines[line - 1] || '', 220);
}

// ---------------------------------------------------------------------------
// Helper-function tracing for auth checks
// ---------------------------------------------------------------------------

function extractJsFunctions(code) {
  const functions = Object.create(null);

  function add(name, body) {
    if (name && body != null && !(name in functions)) functions[name] = body;
  }

  let match;
  const fnRe = /\bfunction\s+([A-Za-z_$][\w$]*)\s*\(/g;
  while ((match = fnRe.exec(code))) {
    const openParen = match.index + match[0].length - 1;
    const closeParen = findMatching(code, openParen, '(', ')');
    if (closeParen === -1) continue;
    const openBrace = code.indexOf('{', closeParen + 1);
    if (openBrace === -1) continue;
    const closeBrace = findMatching(code, openBrace, '{', '}');
    if (closeBrace === -1) continue;
    add(match[1], code.slice(openBrace + 1, closeBrace));
  }

  const arrowRe =
    /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[^=;\n]+)?=\s*(?:async\s*)?(?:function\s*)?\(/g;
  while ((match = arrowRe.exec(code))) {
    const openParen = match.index + match[0].length - 1;
    const closeParen = findMatching(code, openParen, '(', ')');
    if (closeParen === -1) continue;

    let j = closeParen + 1;
    while (j < code.length && /\s/.test(code[j])) j += 1;

    let body = null;
    if (code.startsWith('=>', j)) {
      j += 2;
      while (j < code.length && /\s/.test(code[j])) j += 1;
      if (code[j] === '{') {
        const closeBrace = findMatching(code, j, '{', '}');
        if (closeBrace !== -1) {
          body = code.slice(j + 1, closeBrace);
        }
      } else {
        const end = code.indexOf(';', j);
        body = code.slice(j, end === -1 ? Math.min(code.length, j + 300) : end);
      }
    } else if (code[j] === '{') {
      const closeBrace = findMatching(code, j, '{', '}');
      if (closeBrace !== -1) body = code.slice(j + 1, closeBrace);
    }
    add(match[1], body);
  }

  return functions;
}

function collectWithHelpers(fragment, functions, seen = new Set()) {
  let combined = fragment;
  const callRe = /\b([A-Za-z_$][\w$]*)\s*\(/g;
  let match;
  while ((match = callRe.exec(fragment))) {
    const name = match[1];
    if (functions[name] && !seen.has(name)) {
      seen.add(name);
      combined += `\n${collectWithHelpers(functions[name], functions, seen)}`;
    }
  }
  return combined;
}

function hasHttpAuthCheck(fragment) {
  if (/\bverifyIdToken\b/.test(fragment)) return true;
  if (/\bauthorization\b/i.test(fragment) && /\bBearer\b/i.test(fragment)) return true;
  if (/\bverifyAndDecodeIdToken\b/.test(fragment)) return true;
  return false;
}

function hasCallableAuthCheck(fragment) {
  if (/\b(?:request|context|ctx|req)\.auth\b/.test(fragment)) return true;
  if (/\{\s*[^}]*\bauth\b[^}]*\}\s*=\s*(?:request|context|ctx|req|data)\b/.test(fragment)) return true;
  if (/\bauth\s*=\s*(?:request|context|ctx|req)\.auth\b/.test(fragment)) return true;
  // v1/v2 handler that destructures auth from its second parameter.
  if (/,\s*\{[^}]*\bauth\b[^}]*\}\s*\)\s*=>/.test(fragment)) return true;
  return false;
}

function findFunctionName(code, index) {
  const before = code.slice(Math.max(0, index - 500), index);
  const assign = before.match(
    /(?:^|[^\w$])(?:exports\.|export\s+const\s+|export\s+let\s+|export\s+var\s+|module\.exports\.)?([A-Za-z_$][\w$]*)\s*(?::[^=;]+)?=\s*[^;=]*$/,
  );
  if (assign) return assign[1];

  const declaration = before.match(/\bfunction\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{[^{}]*$/);
  if (declaration) return declaration[1];
  return null;
}

// ---------------------------------------------------------------------------
// Direct client-side mutations
// ---------------------------------------------------------------------------

function collectSensitiveKeys(fragment) {
  const found = new Set();
  const keyRe = /(?:^|[,{])\s*(?:['"]([A-Za-z_$][\w$]*)['"]|([A-Za-z_$][\w$]*))\s*:/g;
  let match;
  while ((match = keyRe.exec(fragment))) {
    const raw = (match[1] || match[2] || '').toLowerCase();
    if (Object.prototype.hasOwnProperty.call(SENSITIVE_KEY_ALIASES, raw)) {
      found.add(SENSITIVE_KEY_ALIASES[raw]);
    }
  }

  // Object shorthand such as updateDoc(ref, { role }) still writes the field.
  const shorthandRe = /(?:^|[{,])\s*([A-Za-z_$][\w$]*)\s*(?=[,}])/g;
  while ((match = shorthandRe.exec(fragment))) {
    const raw = String(match[1] || '').toLowerCase();
    if (Object.prototype.hasOwnProperty.call(SENSITIVE_KEY_ALIASES, raw)) {
      found.add(SENSITIVE_KEY_ALIASES[raw]);
    }
  }
  return [...found];
}

function collectSensitiveObjectVars(code) {
  const vars = new Map();
  const objectRe = /\b(?:(?:const|let|var|final)\s+)?([A-Za-z_$][\w$]*)\s*=\s*\{([^{}]*)\}\s*;?/g;
  let match;
  while ((match = objectRe.exec(code))) {
    const fields = collectSensitiveKeys(`{${match[2]}}`);
    if (fields.length > 0) vars.set(match[1], fields);
  }
  return vars;
}

function insideRanges(start, end, ranges) {
  return ranges.some((range) => start < range.end && end > range.start);
}

function scanClientMutations(code, source, file, isDart, findings) {
  const serverFile = isDart
    ? /\bpackage:firebase_admin\b/.test(code)
    : /(?:from\s+['"]firebase-admin|require\(\s*['"]firebase-admin|firebase-admin\/|\badmin\.firestore\s*\()/.test(code);
  if (serverFile) return;

  const callRe = /\b(?:setDoc|updateDoc|addDoc|set|update)\s*\(/g;
  const objectVars = collectSensitiveObjectVars(code);
  const ranges = [];
  let match;

  while ((match = callRe.exec(code))) {
    const openParen = match.index + match[0].length - 1;
    const closeParen = findMatching(code, openParen, '(', ')');
    if (closeParen === -1) continue;
    if (insideRanges(match.index, closeParen, ranges)) continue;

    const callText = code.slice(match.index, closeParen + 1);
    let fields = collectSensitiveKeys(callText);

    if (fields.length === 0 && objectVars.size > 0) {
      for (const [variable, varFields] of objectVars) {
        if (new RegExp(`\\b${variable.replace(/\$/g, '\\$')}\\b`).test(callText)) {
          fields = varFields;
          break;
        }
      }
    }
    if (fields.length === 0) continue;

    const callName = match[0].replace(/\s*\($/, '').replace(/^.*\./, '');
    const line = lineAt(code, match.index);
    const column = columnAt(code, match.index);
    const severity = fields.some((field) => CRITICAL_WRITE_FIELDS.has(field)) ? 'critical' : 'high';
    ranges.push({ start: match.index, end: closeParen });

    findings.push({
      id: 'FDS-CODE-001',
      engine: ENGINE,
      severity,
      title: `Client-side write to sensitive field(s): ${fields.join(', ')}`,
      message: `The client calls ${callName}() with sensitive field(s) ${fields.join(', ')}. A user can change these values directly because the write does not pass through trusted server code.`,
      file,
      line,
      column,
      evidence: sourceLine(source, line),
      remediation:
        'Move writes to sensitive fields into a Cloud Function or another trusted backend. Use Security Rules allowlists so clients can never write these fields.',
      cwe: 'CWE-915',
      fields,
      call: callName,
    });
  }
}

// ---------------------------------------------------------------------------
// Unauthenticated Cloud Functions
// ---------------------------------------------------------------------------

function scanCloudFunctions(code, source, file, functions, findings) {
  const callableTypes = [
    {
      kind: 'onRequest',
      re: /\bonRequest\s*\(/g,
      id: 'FDS-CODE-002',
      cwe: 'CWE-306',
      remediation:
        'Validate the Authorization: Bearer <Firebase ID token> header with admin.auth().verifyIdToken(token), or use an authenticated onCall function.',
      missing: (fragment) => !hasHttpAuthCheck(fragment),
      title: (name, line) =>
        name
          ? `Unauthenticated HTTP function '${name}'`
          : `Unauthenticated HTTP function at line ${line}`,
      message: (name, line) =>
        `${name ? `The onRequest function '${name}'` : `The onRequest function at line ${line}`} does not call verifyIdToken and does not validate a Bearer token. Anyone who can reach the endpoint can run it.`,
    },
    {
      kind: 'onCall',
      re: /\bonCall\s*\(/g,
      id: 'FDS-CODE-003',
      cwe: 'CWE-306',
      remediation:
        'Check request.auth (or context.auth in v1) at the start of the handler and reject missing or anonymous callers.',
      missing: (fragment) => !hasCallableAuthCheck(fragment),
      title: (name, line) =>
        name
          ? `Callable function '${name}' does not check authentication`
          : `Callable function at line ${line} does not check authentication`,
      message: (name, line) =>
        `${name ? `The onCall function '${name}'` : `The onCall function at line ${line}`} never reads request.auth or context.auth. Any caller can invoke it without signing in.`,
    },
  ];

  for (const type of callableTypes) {
    let match;
    while ((match = type.re.exec(code))) {
      const openParen = match.index + match[0].length - 1;
      const closeParen = findMatching(code, openParen, '(', ')');
      if (closeParen === -1) continue;

      const callText = code.slice(match.index, closeParen + 1);
      const hasInlineHandler = /=>|\bfunction\b/.test(callText);
      let handlerBodies = '';

      // A handler passed by name, for example onRequest(handler), is resolved
      // when the handler is declared in the same file.
      if (!hasInlineHandler) {
        const argsText = callText.slice(callText.indexOf('(') + 1, -1);
        for (const arg of splitTopLevel(argsText, ',')) {
          const name = arg.trim();
          if (/^[A-Za-z_$][\w$]*$/.test(name) && functions[name]) {
            handlerBodies += `\n${functions[name]}`;
          }
        }
        if (!handlerBodies) continue;
      }

      const combined = collectWithHelpers(`${callText}\n${handlerBodies}`, functions);
      if (!type.missing(combined)) continue;

      const name = findFunctionName(code, match.index);
      const line = lineAt(code, match.index);
      const column = columnAt(code, match.index);

      findings.push({
        id: type.id,
        engine: ENGINE,
        severity: 'high',
        title: type.title(name, line),
        message: type.message(name, line),
        file,
        line,
        column,
        evidence: sourceLine(source, line),
        remediation: type.remediation,
        cwe: type.cwe,
        functionName: name,
        functionType: type.kind,
      });
    }
  }
}

// ---------------------------------------------------------------------------
// Hardcoded Admin private keys
// ---------------------------------------------------------------------------

function scanHardcodedKeys(code, file, findings) {
  const patterns = [
    /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
    /["']private_key["']\s*:\s*["'][^"']{16,}["']/g,
    /["']privateKey["']\s*:\s*["'][^"']{16,}["']/g,
    /["']private_key["']\s*:\s*`[^`]{16,}`/g,
    /["']privateKey["']\s*:\s*`[^`]{16,}`/g,
    /["']?(?:privateKey|private_key)["']?\s*=\s*["'`][^"'`]{16,}["'`]/g,
  ];
  const ranges = [];

  for (const pattern of patterns) {
    let match;
    while ((match = pattern.exec(code))) {
      const start = match.index;
      const end = start + match[0].length;
      if (insideRanges(start, end, ranges)) continue;
      ranges.push({ start, end });

      const line = lineAt(code, start);
      const column = columnAt(code, start);
      findings.push({
        id: 'FDS-CODE-004',
        engine: ENGINE,
        severity: 'critical',
        title: 'Hardcoded Firebase Admin service account private key',
        message: `Private key material is embedded in ${file} near line ${line}. Anyone with repository or bundle access can use this credential to access Firebase resources.`,
        file,
        line,
        column,
        evidence: `[REDACTED] Private key material of ${match[0].length} characters. The value is not shown in this report.`,
        remediation:
          'Revoke and rotate the exposed key immediately. Load credentials from a secret manager or protected environment variables, and never commit service account keys.',
        cwe: 'CWE-798',
        metadata: { keyType: 'private-key', redacted: true },
      });
    }
  }
}

// ---------------------------------------------------------------------------
// User-controlled Storage paths
// ---------------------------------------------------------------------------

function collectTaintedVars(code, isDart) {
  const tainted = new Map();
  const assignments = [];

  const assignRe =
    /\b(?:const|let|var|final)\s+(?:String\s+)?([A-Za-z_$][\w$]*)\s*(?::\s*[^=;\n]+)?=\s*([^;\n]+)/g;
  let match;
  while ((match = assignRe.exec(code))) {
    assignments.push({ name: match[1], rhs: match[2], line: lineAt(code, match.index) });
  }

  // Plain reassignment, for example: filePath = req.query.path;
  const plainAssignRe = /(^|[^\w$.])([A-Za-z_$][\w$]*)\s*=\s*([^=;\n][^;\n]*)/g;
  while ((match = plainAssignRe.exec(code))) {
    const rhs = match[3];
    if (/^\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>|^\s*(?:async\s*)?function\b/.test(rhs)) continue;
    assignments.push({
      name: match[2],
      rhs,
      line: lineAt(code, match.index + match[1].length),
    });
  }

  // In Dart/Flutter, path-like function parameters (fileName, path, ...) are
  // normally supplied from the UI or a file picker, so treat them as input.
  if (isDart) {
    const dartFnRe =
      /(?<![.\w$])(?!(?:if|for|while|switch|catch|return|throw|assert|super|this)\b)([A-Za-z_$][\w$]*)\s*\(([^()]*)\)\s*(?:async\s*)?\{/g;
    while ((match = dartFnRe.exec(code))) {
      let params = match[2].trim();
      if (params.startsWith('{') || params.startsWith('[')) params = params.slice(1);
      if (params.endsWith('}') || params.endsWith(']')) params = params.slice(0, -1);
      params = params.trim();
      if (!params) continue;
      for (const part of splitTopLevel(params, ',')) {
        const cleaned = part
          .trim()
          .split('=')[0]
          .replace(/@[A-Za-z_]\w*(?:\([^)]*\))?\s*/g, '')
          .replace(/^(?:required|covariant|final|const)\s+/g, '')
          .replace(/\s+/g, ' ')
          .replace(/\?$/, '');
        const nameMatch = cleaned.match(/([A-Za-z_$][\w$]*)$/);
        if (nameMatch && /(?:file|path|name|folder|prefix|key)$/i.test(nameMatch[1])) {
          tainted.set(nameMatch[1], lineAt(code, match.index));
        }
      }
    }
  }

  if (!isDart) {
    const destructureRe =
      /\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*((?:req|request|ctx|event)\.(?:query|body|params|headers|rawBody|file|files|nextUrl|searchParams|cookies|url))\b/g;
    while ((match = destructureRe.exec(code))) {
      for (const part of match[1].split(',')) {
        const cleaned = part.trim().split('=')[0].trim();
        const pieces = cleaned.split(':');
        const local = (pieces[1] || pieces[0] || '').trim();
        if (/^[A-Za-z_$][\w$]*$/.test(local)) tainted.set(local, lineAt(code, match.index));
      }
    }
  }

  const isSource = (text) => JS_REQUEST_SOURCE.test(text) || DART_USER_SOURCE.test(text);
  const containsTainted = (text) => [...tainted.keys()].some((name) => name !== '' && new RegExp(`\\b${name.replace(/\$/g, '\\$')}\\b`).test(text));

  for (let pass = 0; pass < 5; pass += 1) {
    let changed = false;
    for (const assignment of assignments) {
      if (tainted.has(assignment.name)) continue;
      if (isSource(assignment.rhs) || containsTainted(assignment.rhs)) {
        tainted.set(assignment.name, assignment.line);
        changed = true;
      }
    }
    if (!changed) break;
  }

  return tainted;
}

function scanStoragePaths(code, source, file, isDart, findings) {
  const tainted = collectTaintedVars(code, isDart);
  const sinkRe = isDart
    ? /\.(?:ref|child)\s*\(/g
    : /\b(?:ref|uploadBytes|uploadBytesResumable|uploadString|getDownloadURL|deleteObject|getBlob|getBytes)\s*\(|\.(?:file|upload)\s*\(/g;
  const ranges = [];
  let match;

  while ((match = sinkRe.exec(code))) {
    const openParen = match.index + match[0].lastIndexOf('(');
    const closeParen = findMatching(code, openParen, '(', ')');
    if (closeParen === -1) continue;
    if (insideRanges(match.index, closeParen + 1, ranges)) continue;

    const callText = code.slice(match.index, closeParen + 1);
    const directSource = JS_REQUEST_SOURCE.test(callText) || DART_USER_SOURCE.test(callText);
    const variableTaint = [...tainted.keys()].some((name) =>
      new RegExp(`\\b${name.replace(/\$/g, '\\$')}\\b`).test(callText),
    );
    if (!directSource && !variableTaint) continue;

    ranges.push({ start: match.index, end: closeParen + 1 });
    const sinkName = match[0].replace(/\s*\($/, '').trim().replace(/^\./, '');
    const line = lineAt(code, match.index);
    const column = columnAt(code, match.index);

    findings.push({
      id: 'FDS-CODE-005',
      engine: ENGINE,
      severity: 'high',
      title: 'User-controlled input reaches a Storage path',
      message: `The ${sinkName}() call builds a Storage path from request data or user-controlled text. A caller can try path traversal or write to another user's prefix.`,
      file,
      line,
      column,
      evidence: sourceLine(source, line),
      remediation:
        'Derive Storage paths from verified server-side IDs. Allowlist file names, remove path separators and "..", and reject unexpected values before calling Storage.',
      cwe: 'CWE-22',
      sink: sinkName,
    });
  }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/**
 * Analyze all supported code files under a file or directory.
 *
 * @param {string} targetPath File or directory to scan.
 * @param {{cwd?: string}} [options]
 * @returns {Array<object>} Findings with stable FDS-CODE-* identifiers.
 */
function analyzeCodeFlow(targetPath, options = {}) {
  const cwd = options.cwd || process.cwd();
  const findings = [];
  const files = collectCodeFiles(targetPath);

  for (const absoluteFile of files) {
    let source;
    try {
      source = fs.readFileSync(absoluteFile, 'utf8');
    } catch {
      continue;
    }

    const relative = path.relative(cwd, absoluteFile);
    const file = (relative && !path.isAbsolute(relative) ? relative : absoluteFile).split(path.sep).join('/');
    const isDart = path.extname(absoluteFile).toLowerCase() === '.dart';
    const code = maskComments(source);

    scanClientMutations(code, source, file, isDart, findings);

    if (!isDart) {
      const functions = extractJsFunctions(code);
      scanCloudFunctions(code, source, file, functions, findings);
    }

    scanHardcodedKeys(code, file, findings);
    scanStoragePaths(code, source, file, isDart, findings);
  }

  return findings;
}

module.exports = {
  analyzeCodeFlow,
  collectCodeFiles,
  maskComments,
  extractJsFunctions,
  scanClientMutations,
  scanCloudFunctions,
  scanHardcodedKeys,
  scanStoragePaths,
  collectTaintedVars,
};
