'use strict';

/**
 * Firestore Security Rules analyzer.
 *
 * This module contains a small structural parser plus a logic layer. It parses
 * nested match blocks, custom helper functions, and allow statements. It then
 * expands helper calls and evaluates the resulting expressions with security
 * focused checks.
 */

const ENGINE = 'firestore-rules';

const SENSITIVE_FIELDS = Object.freeze([
  'role',
  'isAdmin',
  'credits',
  'balance',
  'plan',
  'verified',
]);

const ADMIN_ROLES = new Set(['admin', 'superadmin', 'super-admin', 'owner', 'staff', 'root']);
const PREMIUM_PLANS = new Set([
  'enterprise',
  'pro',
  'premium',
  'unlimited',
  'business',
  'team',
  'gold',
  'platinum',
]);

const USER_SCOPED_COLLECTION_RE =
  /\/(?:users?|profiles?|accounts?|customers?|members?|private|vaults?|wallets?|payments?|orders?|invoices?|balances?|credits?|messages?|transactions?|records?|secrets?|sessions?|notifications?|subscriptions?)(?:\/|$)/i;

const OWNER_DATA_FIELD = '(?:ownerId|owner_id|userId|user_id|uid|owner|authorId|author_id|createdBy|created_by|customerId|customer_id|accountId|account_id)';
const USER_WILDCARD_RE = /^(?:userId|user_id|uid|ownerId|owner_id|accountId|account_id|customerId|customer_id)$/i;

// ---------------------------------------------------------------------------
// Generic text helpers
// ---------------------------------------------------------------------------

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function lineAt(source, index) {
  let line = 1;
  const limit = Math.max(0, Math.min(index, source.length));
  for (let i = 0; i < limit; i += 1) {
    if (source[i] === '\n') line += 1;
  }
  return line;
}

function columnAt(source, index) {
  const lastNewline = source.lastIndexOf('\n', Math.max(0, index - 1));
  return index - lastNewline;
}

function compact(text, maxLength = 220) {
  const value = String(text == null ? '' : text).replace(/\s+/g, ' ').trim();
  return value.length > maxLength ? `${value.slice(0, maxLength - 3)}...` : value;
}

function skipString(text, start) {
  const quote = text[start];
  let i = start + 1;
  while (i < text.length) {
    if (text[i] === '\\') {
      i += 2;
      continue;
    }
    if (text[i] === quote) return i + 1;
    i += 1;
  }
  return text.length;
}

function stripComments(source) {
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
      } else if (ch === '"' || ch === "'") {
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

function findMatching(text, openIndex, openChar, closeChar) {
  let depth = 0;
  for (let i = openIndex; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      i = skipString(text, i) - 1;
      continue;
    }
    if (ch === openChar) depth += 1;
    else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function splitTopLevel(expr, separator) {
  const parts = [];
  let depth = 0;
  let start = 0;

  for (let i = 0; i < expr.length; i += 1) {
    const ch = expr[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      i = skipString(expr, i) - 1;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    else if (depth === 0 && expr.startsWith(separator, i)) {
      parts.push(expr.slice(start, i).trim());
      i += separator.length - 1;
      start = i + 1;
    }
  }

  parts.push(expr.slice(start).trim());
  return parts;
}

function stripOuterParens(expr) {
  let value = String(expr == null ? '' : expr).trim();
  while (value.startsWith('(') && findMatching(value, 0, '(', ')') === value.length - 1) {
    value = value.slice(1, -1).trim();
  }
  return value;
}

function isKeywordAt(text, index, keyword) {
  const before = index === 0 ? '' : text[index - 1];
  const after = text[index + keyword.length] || '';
  return (
    (index === 0 || !/[A-Za-z0-9_]/.test(before)) &&
    text.startsWith(keyword, index) &&
    !/[A-Za-z0-9_]/.test(after)
  );
}

function findBlockOpen(text, start, limit) {
  for (let i = start; i < limit; i += 1) {
    const ch = text[i];
    if (ch === '"' || ch === "'") {
      i = skipString(text, i) - 1;
      continue;
    }
    if (ch !== '{') continue;

    // A path wildcard such as {id}, {userId}, or {document=**} is not a block.
    const rest = text.slice(i, Math.min(limit, i + 120));
    const wildcard = rest.match(/^\{\s*[A-Za-z_][A-Za-z0-9_]*\s*(?:=\s*\*\*)?\s*\}/);
    if (wildcard) {
      i += wildcard[0].length - 1;
      continue;
    }
    return i;
  }
  return -1;
}

function findSemicolon(text, start, limit) {
  let depth = 0;
  for (let i = start; i < limit; i += 1) {
    const ch = text[i];
    if (ch === '"' || ch === "'") {
      i = skipString(text, i) - 1;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    else if (ch === ';' && depth === 0) return i;
  }
  return -1;
}

function joinPath(parent, child) {
  const normalizedChild = `/${String(child || '').replace(/^\/+|\/+$/g, '')}`;
  if (!parent || parent === '/') return normalizedChild;
  return `${parent.replace(/\/+$/g, '')}${normalizedChild}`;
}

function normalizeFunctionBody(raw) {
  let body = String(raw || '').trim();
  const returnMatch = body.match(/\breturn\b([\s\S]*)$/);
  if (returnMatch) body = returnMatch[1];
  return body.replace(/;\s*$/, '').trim();
}

// ---------------------------------------------------------------------------
// Rules parser: nested matches, helper functions, and allow statements
// ---------------------------------------------------------------------------

function parseRulesStructure(source) {
  const clean = stripComments(source);
  const functions = Object.create(null);
  const allowRules = [];
  const matches = [];
  const parseErrors = [];
  const stats = {
    matchBlocks: 0,
    nestedMatchBlocks: 0,
    allowRules: 0,
    helperFunctions: 0,
  };

  function addError(index, message) {
    parseErrors.push({ line: lineAt(source, index), message });
  }

  function parseScope(start, end, scope) {
    let i = start;
    while (i < end) {
      const ch = clean[i];

      if (ch === '"' || ch === "'") {
        i = skipString(clean, i);
        continue;
      }

      if (isKeywordAt(clean, i, 'match')) {
        const open = findBlockOpen(clean, i + 'match'.length, end);
        if (open === -1) {
          addError(i, 'Unclosed match block: no opening brace found.');
          break;
        }
        const rawPath = compact(clean.slice(i + 5, open).replace(/\s+/g, ''), 300);
        const close = findMatching(clean, open, '{', '}');
        const unclosed = close === -1 || close > end;
        if (unclosed) addError(i, `Unclosed match block for ${rawPath}.`);
        const blockEnd = unclosed ? end : close;
        const path = joinPath(scope.path, rawPath);
        const depth = scope.depth + 1;
        const recursive = scope.recursive || /=\*\*/.test(path);

        stats.matchBlocks += 1;
        if (depth > 1) stats.nestedMatchBlocks += 1;
        matches.push({
          path,
          rawPath,
          depth,
          recursive,
          line: lineAt(source, i),
        });

        parseScope(open + 1, blockEnd, { path, depth, recursive });
        i = unclosed ? end : close + 1;
        continue;
      }

      if (isKeywordAt(clean, i, 'function')) {
        let j = i + 'function'.length;
        while (j < end && /\s/.test(clean[j])) j += 1;
        const nameStart = j;
        while (j < end && /[A-Za-z0-9_]/.test(clean[j])) j += 1;
        const name = clean.slice(nameStart, j);

        let openParen = clean.indexOf('(', j);
        if (!name || openParen === -1 || openParen >= end) {
          i += 1;
          continue;
        }
        const closeParen = findMatching(clean, openParen, '(', ')');
        if (closeParen === -1 || closeParen > end) {
          addError(i, `Unclosed parameter list for helper function ${name}.`);
          break;
        }
        const params = splitTopLevel(clean.slice(openParen + 1, closeParen), ',')
          .map((part) => part.trim())
          .filter(Boolean);
        const openBrace = findBlockOpen(clean, closeParen + 1, end);
        if (openBrace === -1) {
          addError(i, `Unclosed helper function ${name}: no opening brace found.`);
          break;
        }
        const closeBrace = findMatching(clean, openBrace, '{', '}');
        const unclosed = closeBrace === -1 || closeBrace > end;
        if (unclosed) addError(i, `Unclosed helper function ${name}.`);
        const bodyEnd = unclosed ? end : closeBrace;
        const body = normalizeFunctionBody(clean.slice(openBrace + 1, bodyEnd));

        if (!functions[name]) {
          functions[name] = {
            name,
            params,
            body,
            line: lineAt(source, i),
            column: columnAt(source, i),
          };
        }
        i = unclosed ? end : closeBrace + 1;
        continue;
      }

      if (isKeywordAt(clean, i, 'allow')) {
        const semi = findSemicolon(clean, i + 'allow'.length, end);
        const unclosed = semi === -1;
        if (unclosed) addError(i, 'Missing semicolon after allow rule.');
        const stop = unclosed ? end : semi;
        const segment = clean.slice(i + 'allow'.length, stop).trim();
        const colon = segment.indexOf(':');

        if (colon === -1) {
          addError(i, 'Allow rule has no condition after a colon.');
          i = unclosed ? end : semi + 1;
          continue;
        }

        const ops = segment
          .slice(0, colon)
          .split(',')
          .map((op) => op.trim().toLowerCase())
          .filter(Boolean);
        const rawCondition = segment.slice(colon + 1).trim();
        const condition = rawCondition.replace(/^if\b\s*/, '');
        const path = scope.path || '/';

        allowRules.push({
          ops,
          condition,
          path,
          depth: scope.depth,
          recursive: scope.recursive || /=\*\*/.test(path),
          line: lineAt(source, i),
          column: columnAt(source, i),
        });
        stats.allowRules += 1;
        i = unclosed ? end : semi + 1;
        continue;
      }

      i += 1;
    }
  }

  parseScope(0, clean.length, { path: '', depth: 0, recursive: false });
  stats.helperFunctions = Object.keys(functions).length;

  return { clean, functions, allowRules, matches, stats, parseErrors };
}

// ---------------------------------------------------------------------------
// Expression expansion and helper tracing
// ---------------------------------------------------------------------------

function substitutionReplacement(arg) {
  const value = arg.trim();
  if (
    /^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$/.test(value) ||
    /^['"][^'"]*['"]$/.test(value) ||
    /^\d+(?:\.\d+)?$/.test(value)
  ) {
    return value;
  }
  return `(${value})`;
}

function substituteParams(body, params, args) {
  let result = body;
  params.forEach((param, index) => {
    const arg = (args[index] || '').trim();
    if (!arg) return;
    const re = new RegExp(`(?<![\\w.])${escapeRegExp(param)}\\b`, 'g');
    result = result.replace(re, substitutionReplacement(arg));
  });
  return result;
}

function expandExpression(expr, functions, stack = new Set(), depth = 0) {
  const text = String(expr == null ? '' : expr);
  if (depth > 14) return text;

  let out = '';
  let i = 0;
  while (i < text.length) {
    const ch = text[i];

    if (ch === '"' || ch === "'") {
      const end = skipString(text, i);
      out += text.slice(i, end);
      i = end;
      continue;
    }

    const prev = i === 0 ? '' : text[i - 1];
    if (/[A-Za-z_]/.test(ch) && !/[\w.]/.test(prev)) {
      let j = i + 1;
      while (j < text.length && /[A-Za-z0-9_]/.test(text[j])) j += 1;
      const name = text.slice(i, j);
      let k = j;
      while (k < text.length && /\s/.test(text[k])) k += 1;

      if (text[k] === '(' && functions[name] && !stack.has(name)) {
        const close = findMatching(text, k, '(', ')');
        if (close !== -1) {
          const args = splitTopLevel(text.slice(k + 1, close), ',');
          const fn = functions[name];
          const body = substituteParams(fn.body, fn.params, args);
          const expandedBody = expandExpression(body, functions, new Set([...stack, name]), depth + 1);
          out += `(${expandedBody})`;
          i = close + 1;
          continue;
        }
      }

      out += name;
      i = j;
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

function collectHelperNames(expr, functions) {
  const seen = new Set();
  const queue = [String(expr || '')];
  let guard = 0;

  while (queue.length > 0 && guard < 100) {
    guard += 1;
    const chunk = queue.shift();
    for (const [name, fn] of Object.entries(functions)) {
      if (seen.has(name)) continue;
      const callRe = new RegExp(`(?<![\\w.])${escapeRegExp(name)}\\s*\\(`);
      if (callRe.test(chunk)) {
        seen.add(name);
        queue.push(fn.body);
      }
    }
  }

  return [...seen];
}

function isDirectAdminCheck(expr) {
  return [
    /request\.auth\.token\.(?:admin|isAdmin|staff|superuser)\b(?!\s*(?:==?|!=)\s*(?:false|true)\b)/,
    /request\.auth\.token\.(?:admin|isAdmin|staff|superuser)\s*===?\s*true\b/,
    /request\.auth\.token\.get\(\s*['"](?:admin|isAdmin|staff|superuser)['"]\s*,\s*false\s*\)/,
    /request\.auth\.token\.role\s*===?\s*['"](?:admin|superadmin|super-admin|owner|staff|root)['"]/i,
    /['"](?:admin|superadmin|super-admin|owner|staff|root)['"]\s*===?\s*request\.auth\.token\.role/i,
    /request\.auth\.token\.role\s+in\s+\[[^\]]*['"](?:admin|superadmin|super-admin|owner|staff|root)['"][^\]]*\]/i,
    /(?:exists|existsAfter|get|getAfter)\s*\(\s*\/databases\/\$\(database\)\/documents\/(?:admins?|roles?|staff|superadmins?)\b/i,
    /(?:get|getAfter)\([\s\S]{0,300}?\)\.data\.(?:role|isAdmin|admin|staff)\s*===?\s*(?:['"](?:admin|superadmin|super-admin|owner|staff|root)['"]|true\b)/i,
  ].some((pattern) => pattern.test(expr));
}

function parseWholeCall(expr) {
  const value = stripOuterParens(expr);
  const match = value.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
  if (!match) return null;
  const open = match[0].lastIndexOf('(');
  const close = findMatching(value, open, '(', ')');
  if (close !== value.length - 1) return null;
  return {
    name: match[1],
    args: splitTopLevel(value.slice(open + 1, close), ','),
  };
}

/**
 * Returns true only when every path through the expression requires an admin
 * claim or an admin document. The expression can still contain helper calls.
 */
function isAdminGated(expr, functions = {}, stack = new Set(), depth = 0) {
  if (depth > 14) return false;
  const e = stripOuterParens(expr);
  if (!e) return false;

  const ors = splitTopLevel(e, '||');
  if (ors.length > 1) return ors.every((part) => isAdminGated(part, functions, stack, depth + 1));

  const ands = splitTopLevel(e, '&&');
  if (ands.length > 1) return ands.some((part) => isAdminGated(part, functions, stack, depth + 1));

  if (isDirectAdminCheck(e)) return true;

  const call = parseWholeCall(e);
  if (call && functions[call.name] && !stack.has(call.name)) {
    const fn = functions[call.name];
    const body = substituteParams(fn.body, fn.params, call.args);
    return isAdminGated(body, functions, new Set([...stack, call.name]), depth + 1);
  }

  const equalsTrue = e.match(/^([A-Za-z_][A-Za-z0-9_]*\s*\([\s\S]*\))\s*===?\s*true$/);
  if (equalsTrue) return isAdminGated(equalsTrue[1], functions, stack, depth + 1);

  return false;
}

function isOpenLiteral(expanded) {
  return stripOuterParens(expanded).toLowerCase() === 'true';
}

function expressionMentionsAuth(expanded) {
  return /\brequest\.auth\b/.test(expanded);
}

function expressionAllowsAnonymous(expanded) {
  return (
    /\brequest\.auth\s*===?\s*null\b/.test(expanded) ||
    /\bnull\s*===?\s*request\.auth\b/.test(expanded) ||
    /\brequest\.auth\.uid\s*===?\s*null\b/.test(expanded) ||
    /\bnull\s*===?\s*request\.auth\.uid\b/.test(expanded)
  );
}

function normalizeOps(ops) {
  const result = new Set();
  for (const op of ops) {
    if (op === 'read') {
      result.add('get');
      result.add('list');
    } else if (op === 'write') {
      result.add('create');
      result.add('update');
      result.add('delete');
    } else if (['get', 'list', 'create', 'update', 'delete'].includes(op)) {
      result.add(op);
    }
  }
  return result;
}

function stripFirestorePrefix(path) {
  return String(path || '').replace(/^\/databases\/\{database\}\/documents/, '') || '/';
}

function isUserScopedPath(path) {
  const shortPath = stripFirestorePrefix(path);
  if (USER_SCOPED_COLLECTION_RE.test(shortPath)) return true;
  const wildcards = [...shortPath.matchAll(/\{([A-Za-z_][A-Za-z0-9_]*)(?:=\*\*)?\}/g)].map((m) => m[1]);
  return wildcards.some((name) => USER_WILDCARD_RE.test(name));
}

function hasOwnershipCheck(expanded, path) {
  const shortPath = stripFirestorePrefix(path);
  const authUid = 'request\\.auth\\.uid';
  const wildcards = [...shortPath.matchAll(/\{([A-Za-z_][A-Za-z0-9_]*)(?:=\*\*)?\}/g)]
    .map((m) => m[1])
    .filter((name) => name !== 'database');

  for (const variable of wildcards) {
    const v = escapeRegExp(variable);
    const equality = new RegExp(`(?:${authUid}\\s*===?\\s*${v}\\b|\\b${v}\\s*===?\\s*${authUid})`);
    if (equality.test(expanded)) return true;
  }

  const dataCompare = new RegExp(
    `(?:resource\\.data\\.${OWNER_DATA_FIELD}\\s*===?\\s*${authUid}|${authUid}\\s*===?\\s*resource\\.data\\.${OWNER_DATA_FIELD})`,
  );
  if (dataCompare.test(expanded)) return true;

  const membership = new RegExp(
    `${authUid}\\s+in\\s+resource\\.data\\.(?:members|admins|owners|participants|sharedWith)\\b`,
  );
  return membership.test(expanded);
}

function hasListLimit(expanded) {
  return (
    /\brequest\.query\.limit\s*(?:<=|<|===?)\s*\d+/.test(expanded) ||
    /\brequest\.query\.limit\s+in\s+\[[^\]]+\]/.test(expanded) ||
    /\b\d+\s*>=?\s*request\.query\.limit\b/.test(expanded)
  );
}

function parseKeyList(inner) {
  const keys = [];
  const re = /'([^']+)'|"([^"]+)"|([A-Za-z_][A-Za-z0-9_]*)/g;
  let m;
  while ((m = re.exec(inner))) keys.push(m[1] || m[2] || m[3]);
  return keys;
}

/**
 * Finds keys().hasOnly(...) and diff(...).affectedKeys().hasOnly(...) calls.
 * When several calls exist, their key lists are intersected because every
 * call must pass for the request to be allowed.
 */
function extractAllowlist(expanded) {
  const callRe = /(?:keys\(\)|affectedKeys\(\))\s*\.hasOnly\s*\(([^)]*)\)/g;
  const calls = [];
  let m;
  while ((m = callRe.exec(expanded))) calls.push(m[1].trim());

  if (calls.length === 0) return { present: false, keys: null };

  let intersection = null;
  let unknown = false;
  for (const args of calls) {
    const literal = args.match(/^\[([\s\S]*)\]$/);
    if (!literal) {
      unknown = true;
      continue;
    }
    const keys = parseKeyList(literal[1]);
    intersection = intersection === null ? keys : intersection.filter((key) => keys.includes(key));
  }

  return { present: true, keys: unknown ? null : intersection || [] };
}

function fieldAccess(field, base) {
  const f = escapeRegExp(field);
  return `(?:${base}\\.${f}\\b|${base}\\[\\s*['"]${f}['"]\\s*\\])`;
}

function safeLiteralConstraint(field, expanded) {
  const f = escapeRegExp(field);
  const req = `(?:${fieldAccess(field, 'request\\.resource\\.data')}|request\\.resource\\.data\\.get\\(\\s*['"]${f}['"]\\s*(?:,[^)]*)?\\))`;
  const stringLiteral = `(?:'([^']*)'|"([^"]*)")`;

  if (field === 'role' || field === 'plan') {
    const re = new RegExp(`${req}\\s*===?\\s*${stringLiteral}|${stringLiteral}\\s*===?\\s*${req}`, 'g');
    let m;
    while ((m = re.exec(expanded))) {
      const value = String(m[1] || m[2] || m[3] || m[4] || '').toLowerCase();
      if (field === 'role' && !ADMIN_ROLES.has(value)) return true;
      if (field === 'plan' && !PREMIUM_PLANS.has(value)) return true;
    }

    const inRe = new RegExp(`${req}\\s+in\\s+\\[([^\\]]*)\\]`, 'g');
    while ((m = inRe.exec(expanded))) {
      const values = parseKeyList(m[1]).map((value) => value.toLowerCase());
      if (values.length === 0) continue;
      const blocked = field === 'role' ? ADMIN_ROLES : PREMIUM_PLANS;
      if (values.every((value) => !blocked.has(value))) return true;
    }
    return false;
  }

  if (field === 'isAdmin') {
    return (
      new RegExp(`${req}\\s*===?\\s*false\\b`).test(expanded) ||
      new RegExp(`!\\s*${req}`).test(expanded)
    );
  }

  if (field === 'verified') {
    return new RegExp(`${req}\\s*===?\\s*false\\b`).test(expanded);
  }

  if (field === 'credits' || field === 'balance') {
    return (
      new RegExp(`${req}\\s*===?\\s*0(?:\\.0+)?\\b`).test(expanded) ||
      new RegExp(`${req}\\s*<=?\\s*0(?:\\.0+)?\\b`).test(expanded)
    );
  }

  return false;
}

function immutableOnUpdate(field, expanded) {
  const f = escapeRegExp(field);
  const reqGet = `request\\.resource\\.data\\.get\\(\\s*['"]${f}['"]\\s*(?:,[^)]*)?\\)`;
  const resGet = `resource\\.data\\.get\\(\\s*['"]${f}['"]\\s*(?:,[^)]*)?\\)`;
  const req = `(?:${fieldAccess(field, 'request\\.resource\\.data')}|${reqGet})`;
  const res = `(?:${fieldAccess(field, 'resource\\.data')}|${resGet})`;

  if (new RegExp(`(?:${req}\\s*===?\\s*${res}|${res}\\s*===?\\s*${req})`).test(expanded)) return true;
  if (new RegExp(`!\\s*${req}`).test(expanded)) return true;

  const absentGuard = new RegExp(`!\\s*\\(\\s*['"]${f}['"]\\s+in\\s+request\\.resource\\.data\\s*\\)`);
  if (absentGuard.test(expanded)) return true;

  if (
    new RegExp(
      `!\\s*[\\w.()]*affectedKeys\\(\\)\\s*\\.hasAny\\(\\s*\\[[^\\]]*['"]${f}['"][^\\]]*\\]\\s*\\)`,
    ).test(expanded)
  ) {
    return true;
  }

  if (
    new RegExp(
      `!\\s*\\(\\s*['"]${f}['"]\\s+in\\s+request\\.resource\\.data\\.diff\\(\\s*resource\\.data\\s*\\)\\.affectedKeys\\(\\)\\s*\\)`,
    ).test(expanded)
  ) {
    return true;
  }

  return false;
}

function hasTypeChecks(expanded) {
  return /\bis\s+(?:string|int|float|number|bool|timestamp|duration|list|map|latlng|path|bytes|set)\b/.test(
    expanded,
  );
}

// ---------------------------------------------------------------------------
// Firestore rule checks
// ---------------------------------------------------------------------------

function dedupeFindings(findings) {
  const seen = new Set();
  return findings.filter((finding) => {
    const key = `${finding.id}|${finding.file}|${finding.line}|${finding.path}|${finding.title}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/**
 * Analyze Firestore rules source text.
 *
 * @param {string} source Rules file text.
 * @param {{file?: string}} [options]
 * @returns {Array<object>} Findings with stable FDS-FS-* identifiers.
 */
function analyzeFirestoreRules(source, options = {}) {
  const text = String(source == null ? '' : source);
  const file = options.file || 'firestore.rules';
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
      path: stripFirestorePrefix(rule.path),
      evidence: compact(rule.condition, 220),
      remediation,
      ...extra,
    });
  }

  for (const rule of allowRules) {
    const ops = normalizeOps(rule.ops);
    const hasGet = ops.has('get');
    const hasList = ops.has('list');
    const hasRead = hasGet || hasList;
    const hasCreate = ops.has('create');
    const hasUpdate = ops.has('update');
    const hasDelete = ops.has('delete');
    const hasWrite = hasCreate || hasUpdate || hasDelete;

    if (ops.size === 0) continue;

    const expanded = expandExpression(rule.condition, functions);
    const helpers = collectHelperNames(rule.condition, functions);
    const adminOnly = isAdminGated(expanded, functions);
    const openLiteral = isOpenLiteral(expanded);
    const mentionsAuth = expressionMentionsAuth(expanded);
    const anonymousAllowed = expressionAllowsAnonymous(expanded);
    const ownership = hasOwnershipCheck(expanded, rule.path);
    const shortPath = stripFirestorePrefix(rule.path);
    const userScoped = isUserScopedPath(rule.path);
    const helperMeta = helpers.length > 0 ? { helpers } : {};

    if (adminOnly) continue;

    const openRead = openLiteral || (hasRead && anonymousAllowed);
    const openWrite = hasWrite && (openLiteral || !mentionsAuth || anonymousAllowed);
    const publicWrite = openWrite;
    const publicAccess = openRead || publicWrite;

    // 1. Recursive wildcard grants broad access. Owner-scoped or admin-only
    // recursive rules are common for subcollections, so they are not flagged.
    if (rule.recursive && (publicAccess || !ownership)) {
      add(
        rule,
        'FDS-FS-001',
        publicAccess ? 'critical' : 'high',
        'Recursive wildcard rule grants broad access',
        `The "${shortPath}" match block uses a {document=**} wildcard and contains a non-admin rule that is ${publicAccess ? 'open to public or unauthenticated access' : 'not limited to the document owner'}. This can expose or modify documents outside the narrower match block.`,
        'Remove the recursive wildcard, or require an admin check or an ownership check inside it. Add explicit rules for each collection that needs access.',
        {
          evidence: compact(rule.condition, 220),
          cwe: 'CWE-284',
          ...helperMeta,
        },
      );
      continue;
    }

    // 2. Open read/write rules.
    if (openRead || openWrite) {
      const title = openWrite
        ? publicWrite
          ? 'Open write rule permits public or unauthenticated access'
          : 'Write rule permits unauthenticated access'
        : 'Unconditionally public read rule';
      add(
        rule,
        'FDS-FS-002',
        openWrite ? 'critical' : 'high',
        title,
        openWrite
          ? `The ${rule.ops.join(', ')} rule for "${shortPath}" allows writes without a valid authentication gate. Anyone can create, change, or delete data covered by this rule.`
          : `The ${rule.ops.join(', ')} rule for "${shortPath}" evaluates to true (or explicitly allows anonymous users). Anyone can read the covered data.`,
        'Require request.auth, check ownership or an admin claim, and add field and query limits before allowing access.',
        { evidence: compact(rule.condition, 220), cwe: openWrite ? 'CWE-306' : 'CWE-284' },
      );
      continue;
    }

    // 3. BOLA / IDOR on user-scoped document reads.
    if (userScoped && hasRead && !ownership) {
      add(
        rule,
        'FDS-FS-006',
        'high',
        'IDOR/BOLA: read access is not limited to the document owner',
        `The ${rule.ops.join(', ')} rule for "${shortPath}" lets a signed-in user read data that belongs to another user. It does not compare request.auth.uid with the user path parameter or an owner field.`,
        'Add an ownership check such as request.auth.uid == userId or resource.data.ownerId == request.auth.uid. For shared data, check an explicit member list.',
        { evidence: compact(rule.condition, 220), cwe: 'CWE-639', ...helperMeta },
      );
    }

    // 4. Unbounded list queries (collection scraping).
    if (hasList && !hasListLimit(expanded)) {
      add(
        rule,
        'FDS-FS-007',
        ownership ? 'medium' : 'high',
        'Unbounded list rule can be used for data scraping',
        `The list rule for "${shortPath}" does not enforce a maximum on request.query.limit. A client can request large collections in one query, which can leak data at scale or exhaust resources.`,
        'Require request.query.limit <= 50 (or a similar small maximum). Combine the limit with an ownership filter or an admin check.',
        { evidence: compact(rule.condition, 220), cwe: 'CWE-770', ...helperMeta },
      );
    }

    // 5. BOLA / IDOR on delete.
    if (hasDelete && userScoped && !ownership) {
      add(
        rule,
        'FDS-FS-008',
        'high',
        'IDOR/BOLA: delete access is not limited to the document owner',
        `The delete rule for "${shortPath}" does not verify that the caller owns the target document. Any signed-in user can delete another user's document.`,
        'Require request.auth.uid == userId or a matching owner field. Allow admin deletes only through a separate admin check.',
        { evidence: compact(rule.condition, 220), cwe: 'CWE-639', ...helperMeta },
      );
    }

    if (!hasCreate && !hasUpdate) continue;

    const allowlist = extractAllowlist(expanded);

    // 6. Mass assignment on create.
    if (hasCreate && !allowlist.present) {
      add(
        rule,
        'FDS-FS-004',
        'high',
        'Mass assignment: create rule accepts arbitrary fields',
        `The create rule for "${shortPath}" does not restrict the field names with keys().hasOnly() or affectedKeys().hasOnly(). A client can add any field, including fields that the application never intended to accept from a client.`,
        "Add request.resource.data.keys().hasOnly([...]) with the exact list of allowed fields for create requests.",
        { evidence: compact(rule.condition, 220), cwe: 'CWE-915', ...helperMeta },
      );
    }

    // 7. Missing type checks on create.
    if (hasCreate && !hasTypeChecks(expanded)) {
      add(
        rule,
        'FDS-FS-005',
        'medium',
        'Create rule lacks field type validation',
        `The create rule for "${shortPath}" does not validate field types with expressions such as "is string" or "is int". A client can store values with unexpected types and break application logic.`,
        'Validate each allowed field with rules such as request.resource.data.title is string and request.resource.data.count is int.',
        { evidence: compact(rule.condition, 220), cwe: 'CWE-20', ...helperMeta },
      );
    }

    // 8. Privilege escalation through mutable sensitive fields.
    const allowlistExcludes = (field) =>
      allowlist.present && Array.isArray(allowlist.keys) && !allowlist.keys.includes(field);

    const sensitiveExposed = SENSITIVE_FIELDS.filter((field) => {
      if (allowlistExcludes(field)) return false;
      const literalGuard = safeLiteralConstraint(field, expanded);
      const createExposed = hasCreate && !literalGuard;
      const updateExposed =
        hasUpdate && !literalGuard && !immutableOnUpdate(field, expanded);
      return createExposed || updateExposed;
    });

    if (sensitiveExposed.length > 0) {
      add(
        rule,
        'FDS-FS-003',
        'critical',
        'Privilege escalation: sensitive fields are client-writable',
        `The ${rule.ops.join(', ')} rule for "${shortPath}" lets a non-admin caller write sensitive field(s): ${sensitiveExposed.join(', ')}. A user can change their own role, plan, verification state, credits, or balance.`,
        'Exclude these fields from keys().hasOnly(...) for client writes. For updates, require request.resource.data.<field> == resource.data.<field> or !affectedKeys().hasAny([...]). Move sensitive writes to a trusted backend.',
        {
          evidence: compact(rule.condition, 220),
          cwe: 'CWE-915',
          fields: sensitiveExposed,
          allowlist: allowlist.keys,
          ...helperMeta,
        },
      );
    }
  }

  return dedupeFindings(findings);
}

module.exports = {
  analyzeFirestoreRules,
  parseRulesStructure,
  stripComments,
  lineAt,
  columnAt,
  compact,
  skipString,
  findMatching,
  splitTopLevel,
  stripOuterParens,
  escapeRegExp,
  expandExpression,
  isAdminGated,
  isOpenLiteral,
  expressionMentionsAuth,
  expressionAllowsAnonymous,
  normalizeOps,
  hasOwnershipCheck,
  hasListLimit,
  extractAllowlist,
  SENSITIVE_FIELDS,
};
