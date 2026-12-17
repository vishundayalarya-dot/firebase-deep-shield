'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const SAMPLE = path.join(__dirname, 'vulnerable-sample');
const CLI = path.join(ROOT, 'cli', 'index.js');

const { analyzeFirestoreRules, parseRulesStructure } = require('../analyzers/rules-logic-analyzer');
const { analyzeStorageRules } = require('../analyzers/storage-rules-analyzer');
const { analyzeFirebaseConfig } = require('../analyzers/config-auditor');
const { analyzeCodeFlow } = require('../analyzers/code-flow-analyzer');
const { runSimulation } = require('../simulator/emulator-attacker');

function readSample(relativePath) {
  return fs.readFileSync(path.join(SAMPLE, relativePath), 'utf8');
}

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fds-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function runCli(args, options = {}) {
  return spawnSync(process.execPath, [CLI, ...args], {
    cwd: options.cwd || ROOT,
    encoding: 'utf8',
    timeout: 60000,
    env: { ...process.env, NO_COLOR: '1', ...(options.env || {}) },
  });
}

function ids(findings) {
  return findings.map((finding) => finding.id);
}

test('Firestore analyzer finds complex rule flaws in the vulnerable sample', () => {
  const findings = analyzeFirestoreRules(readSample('firestore.rules'), { file: 'firestore.rules' });
  const found = new Set(ids(findings));

  for (const id of ['FDS-FS-001', 'FDS-FS-003', 'FDS-FS-004', 'FDS-FS-005', 'FDS-FS-006', 'FDS-FS-007']) {
    assert.equal(found.has(id), true, `expected ${id}`);
  }
  assert.equal(found.has('FDS-FS-008'), false, 'the delete rule is owner or admin scoped');
  assert.equal(findings.length, 11);

  const recursive = findings.filter((finding) => finding.id === 'FDS-FS-001');
  assert.equal(recursive.length, 1);
  assert.equal(recursive[0].path, '/users/{userId}/{document=**}');
  assert.equal(recursive[0].severity, 'critical');

  // Helper tracing: ownership through isOwner() and isSignedIn() must be
  // visible in the findings, and the admin-only catch-all must not be flagged.
  const bola = findings.filter((finding) => finding.id === 'FDS-FS-006');
  assert.equal(bola.length, 3);
  for (const finding of bola) {
    assert.ok(finding.helpers.includes('isSignedIn'), 'expected traced helper isSignedIn');
  }

  const userEscalations = findings.filter(
    (finding) => finding.id === 'FDS-FS-003' && finding.path === '/users/{userId}',
  );
  assert.equal(userEscalations.length, 2, 'create and update each expose sensitive fields');
  for (const finding of userEscalations) {
    assert.deepEqual(finding.fields, ['role', 'isAdmin', 'credits', 'balance', 'plan', 'verified']);
    assert.ok(finding.helpers.includes('isOwner'));
    assert.ok(finding.helpers.includes('isSignedIn'));
  }

  // The allowlisted, type-checked, ownership-scoped nested notes rule is clean.
  assert.equal(
    findings.filter((finding) => finding.path === '/users/{userId}/notes/{noteId}').length,
    0,
  );

  // The safe posts create rule is not reported as mass assignment.
  assert.equal(
    findings.filter(
      (finding) => finding.path === '/posts/{postId}' && ['FDS-FS-003', 'FDS-FS-004', 'FDS-FS-005'].includes(finding.id),
    ).length,
    0,
  );

  // Only the nested public recursive wildcard is reported, not the admin-only one.
  assert.equal(
    findings.filter((finding) => finding.id === 'FDS-FS-001' && finding.path === '/{document=**}').length,
    0,
  );
});

test('Firestore analyzer traces custom helpers and accepts safe guards', () => {
  const safeRules = `
    rules_version = '2';
    service cloud.firestore {
      match /databases/{database}/documents {
        function signedIn() {
          return request.auth != null;
        }
        function owns(uid) {
          return signedIn() && request.auth.uid == uid;
        }
        function canManage() {
          return signedIn() && request.auth.token.staff == true;
        }
        function validProfileCreate() {
          return request.resource.data.keys().hasOnly(['name', 'bio'])
            && request.resource.data.name is string
            && request.resource.data.bio is string;
        }

        match /profiles/{userId} {
          allow get: if owns(userId) || canManage();
          allow list: if owns(userId) && request.query.limit <= 25;
          allow create: if owns(userId) && validProfileCreate();
          allow update: if owns(userId)
            && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['name', 'bio'])
            && request.resource.data.name is string
            && request.resource.data.bio is string;
          allow delete: if canManage();
        }

        // Admin-only recursive catch-all, reached through a custom helper.
        match /{document=**} {
          allow read, write: if canManage();
        }
      }
    }
  `;

  const parsed = parseRulesStructure(safeRules);
  assert.equal(parsed.parseErrors.length, 0);
  assert.equal(parsed.stats.helperFunctions, 4);
  assert.equal(parsed.stats.matchBlocks, 3);
  assert.equal(parsed.stats.nestedMatchBlocks, 2);
  assert.equal(parsed.allowRules.length, 6);

  const findings = analyzeFirestoreRules(safeRules, { file: 'safe.rules' });
  assert.deepEqual(
    findings.map((finding) => `${finding.id}@${finding.line}`),
    [],
    'safe rules should produce no findings',
  );

  // Admin lookup through a Firestore document is also an admin gate.
  const lookupRules = `
    service cloud.firestore {
      match /databases/{database}/documents {
        function canManage() {
          return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.role == 'admin';
        }
        match /{document=**} {
          allow read, write: if canManage();
        }
      }
    }
  `;
  assert.deepEqual(analyzeFirestoreRules(lookupRules, { file: 'lookup.rules' }), []);
});

test('Firestore analyzer detects delete BOLA and protects sensitive fields with guards', () => {
  const deleteRules = `
    service cloud.firestore {
      match /databases/{database}/documents {
        match /profiles/{userId} {
          allow delete: if request.auth != null;
        }
      }
    }
  `;
  const deleteFindings = analyzeFirestoreRules(deleteRules, { file: 'delete.rules' });
  assert.deepEqual(ids(deleteFindings), ['FDS-FS-008']);
  assert.equal(deleteFindings[0].path, '/profiles/{userId}');

  const guardedRules = `
    service cloud.firestore {
      match /databases/{database}/documents {
        match /accounts/{userId} {
          allow update: if request.auth.uid == userId
            && request.resource.data.role == resource.data.role
            && request.resource.data.isAdmin == resource.data.isAdmin
            && request.resource.data.credits == resource.data.credits
            && request.resource.data.balance == resource.data.balance
            && request.resource.data.plan == resource.data.plan
            && request.resource.data.verified == resource.data.verified;
          allow create: if request.auth.uid == userId
            && request.resource.data.keys().hasOnly(['displayName'])
            && request.resource.data.displayName is string;
        }
      }
    }
  `;
  const guardedFindings = analyzeFirestoreRules(guardedRules, { file: 'guarded.rules' });
  assert.deepEqual(guardedFindings, []);

  const getGuardRules = `
    service cloud.firestore {
      match /databases/{database}/documents {
        match /accounts/{userId} {
          allow update: if request.auth.uid == userId
            && request.resource.data.get('role', 'user') == resource.data.get('role', 'user')
            && request.resource.data.get('isAdmin', false) == resource.data.get('isAdmin', false)
            && request.resource.data.get('credits', 0) == resource.data.get('credits', 0)
            && request.resource.data.get('balance', 0) == resource.data.get('balance', 0)
            && request.resource.data.get('plan', 'free') == resource.data.get('plan', 'free')
            && request.resource.data.get('verified', false) == resource.data.get('verified', false);
        }
      }
    }
  `;
  assert.deepEqual(analyzeFirestoreRules(getGuardRules, { file: 'get-guards.rules' }), []);

  const boundedListRules = `
    service cloud.firestore {
      match /databases/{database}/documents {
        match /posts/{postId} {
          allow list: if request.auth != null && request.query.limit == 10;
        }
      }
    }
  `;
  assert.deepEqual(analyzeFirestoreRules(boundedListRules, { file: 'bounded-list.rules' }), []);
});

test('Storage analyzer finds all Storage rule flaw classes', () => {
  const findings = analyzeStorageRules(readSample('storage.rules'), { file: 'storage.rules' });
  const found = new Set(ids(findings));

  for (const id of ['FDS-ST-001', 'FDS-ST-002', 'FDS-ST-003', 'FDS-ST-004', 'FDS-ST-005', 'FDS-ST-006']) {
    assert.equal(found.has(id), true, `expected ${id}`);
  }
  assert.equal(findings.length, 11);

  const publicRead = findings.find((finding) => finding.id === 'FDS-ST-001');
  assert.equal(publicRead.path, '/public/{allPaths=**}');
  assert.equal(publicRead.severity, 'high');

  const publicWrite = findings.find((finding) => finding.id === 'FDS-ST-002');
  assert.equal(publicWrite.path, '/public/{allPaths=**}');
  assert.equal(publicWrite.severity, 'critical');

  // A public read is reported once, not again as a missing ownership check.
  assert.equal(
    findings.filter((finding) => finding.id === 'FDS-ST-006' && finding.path === '/public/{allPaths=**}').length,
    0,
  );
});

test('Storage analyzer accepts ownership, size, content type, and admin guards', () => {
  const safeStorage = `
    rules_version = '2';
    service firebase.storage {
      match /b/{bucket}/o {
        match /avatars/{userId}/{fileName} {
          allow read: if request.auth != null && request.auth.uid == userId;
          allow write: if request.auth != null
            && request.auth.uid == userId
            && request.resource.size < 2 * 1024 * 1024
            && request.resource.contentType.matches('image/.*');
        }
        match /admin/{allPaths=**} {
          allow read, write: if request.auth.token.admin == true;
        }
      }
    }
  `;
  assert.deepEqual(analyzeStorageRules(safeStorage, { file: 'safe-storage.rules' }), []);
});

test('Config auditor checks hosting headers', (t) => {
  const sampleFindings = analyzeFirebaseConfig(path.join(SAMPLE, 'firebase.json'), {
    file: 'firebase.json',
  });
  assert.deepEqual(ids(sampleFindings), ['FDS-CFG-001', 'FDS-CFG-002']);
  assert.equal(sampleFindings.find((finding) => finding.id === 'FDS-CFG-001').line, 24);

  const dir = tempDir(t);
  const writeConfig = (name, value) => {
    const file = path.join(dir, name);
    fs.writeFileSync(file, typeof value === 'string' ? value : JSON.stringify(value, null, 2));
    return file;
  };

  const allHeaders = ['Content-Security-Policy', 'X-Frame-Options', 'X-Content-Type-Options'].map((key) => ({
    key,
    value: key === 'X-Frame-Options' ? 'DENY' : key === 'X-Content-Type-Options' ? 'nosniff' : "default-src 'self'",
  }));
  const safeFile = writeConfig('safe.json', {
    hosting: { public: 'public', headers: [{ source: '**', headers: allHeaders }] },
  });
  assert.deepEqual(analyzeFirebaseConfig(safeFile, { file: 'safe.json' }), []);

  const scopedFile = writeConfig('scoped.json', {
    hosting: { public: 'public', headers: [{ source: '/admin/**', headers: allHeaders }] },
  });
  assert.deepEqual(ids(analyzeFirebaseConfig(scopedFile, { file: 'scoped.json' })), [
    'FDS-CFG-001',
    'FDS-CFG-002',
    'FDS-CFG-003',
  ]);

  const arrayFile = writeConfig('array.json', {
    hosting: [
      { site: 'one', headers: [{ source: '**', headers: allHeaders }] },
      { site: 'two', headers: [{ source: '**', headers: allHeaders.slice(0, 2) }] },
    ],
  });
  const arrayFindings = analyzeFirebaseConfig(arrayFile, { file: 'array.json' });
  assert.deepEqual(ids(arrayFindings), ['FDS-CFG-003']);
  assert.match(arrayFindings[0].title, /hosting\[1\] \(two\)/);

  const invalidFile = writeConfig('invalid.json', '{ "hosting": ');
  const invalidFindings = analyzeFirebaseConfig(invalidFile, { file: 'invalid.json' });
  assert.deepEqual(ids(invalidFindings), ['FDS-CFG-004']);
  assert.equal(invalidFindings[0].severity, 'high');

  assert.deepEqual(analyzeFirebaseConfig(path.join(dir, 'missing.json'), { file: 'missing.json' }), []);
});

test('Code-flow analyzer finds client mutations, auth gaps, keys, and Storage paths', () => {
  const findings = analyzeCodeFlow(SAMPLE, { cwd: ROOT });
  const found = new Set(ids(findings));
  for (const id of ['FDS-CODE-001', 'FDS-CODE-002', 'FDS-CODE-003', 'FDS-CODE-004', 'FDS-CODE-005']) {
    assert.equal(found.has(id), true, `expected ${id}`);
  }
  assert.equal(findings.length, 7);

  const httpFindings = findings.filter((finding) => finding.id === 'FDS-CODE-002');
  assert.deepEqual(httpFindings.map((finding) => finding.functionName).sort(), ['exportUserData', 'uploadAvatar']);

  const callableFindings = findings.filter((finding) => finding.id === 'FDS-CODE-003');
  assert.deepEqual(callableFindings.map((finding) => finding.functionName), ['grantCredits']);
  assert.equal(callableFindings.some((finding) => finding.functionName === 'whoami'), false);

  const dartMutation = findings.find((finding) => finding.id === 'FDS-CODE-001');
  assert.match(dartMutation.file, /lib\/user_service\.dart$/);
  assert.deepEqual(dartMutation.fields, ['role', 'isAdmin', 'credits', 'plan']);
  assert.equal(dartMutation.severity, 'critical');

  const keyFinding = findings.find((finding) => finding.id === 'FDS-CODE-004');
  assert.match(keyFinding.file, /functions\/index\.js$/);
  assert.equal(keyFinding.severity, 'critical');
  const serialized = JSON.stringify(findings);
  assert.equal(serialized.includes('BEGIN PRIVATE KEY'), false, 'key material must be redacted');
  assert.equal(serialized.includes('VulnerableSampleKeyMaterial'), false, 'key material must be redacted');

  const storageFindings = findings.filter((finding) => finding.id === 'FDS-CODE-005');
  assert.equal(storageFindings.length, 2);
  assert.deepEqual(storageFindings.map((finding) => finding.sink).sort(), ['file', 'ref']);
  assert.ok(storageFindings.some((finding) => /functions\/index\.js$/.test(finding.file)));
  assert.ok(storageFindings.some((finding) => /lib\/user_service\.dart$/.test(finding.file)));
});

test('Code-flow analyzer traces auth helpers and destructured request input', (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, 'handlers.js');
  fs.writeFileSync(
    file,
    `
      'use strict';
      const functions = require('firebase-functions');
      const admin = require('firebase-admin');
      admin.initializeApp();

      function requireUser(req) {
        const header = req.headers.authorization || '';
        const token = header.replace('Bearer ', '');
        return admin.auth().verifyIdToken(token);
      }

      exports.secure = functions.https.onRequest(async (req, res) => {
        await requireUser(req);
        res.send({ ok: true });
      });

      exports.insecure = functions.https.onRequest(async (req, res) => {
        res.send({ ok: true });
      });

      exports.secureCall = functions.https.onCall((data, context) => {
        if (!context.auth) throw new Error('unauthenticated');
        return data;
      });

      exports.badUpload = functions.https.onRequest(async (req, res) => {
        const { path: targetPath } = req.body;
        const bucket = admin.storage().bucket();
        await bucket.file(targetPath).download({ destination: '/tmp/out' });
        res.send({ ok: true });
      });
    `,
  );

  const findings = analyzeCodeFlow(dir, { cwd: dir });
  const http = findings.filter((finding) => finding.id === 'FDS-CODE-002');
  assert.deepEqual(http.map((finding) => finding.functionName), ['insecure', 'badUpload']);
  assert.equal(findings.some((finding) => finding.functionName === 'secure'), false);
  assert.equal(findings.some((finding) => finding.functionName === 'secureCall'), false);
  assert.equal(findings.some((finding) => finding.functionName === 'requireUser'), false);

  const storage = findings.filter((finding) => finding.id === 'FDS-CODE-005');
  assert.equal(storage.length, 1);
  assert.match(storage[0].evidence, /bucket\.file\(targetPath\)/);
});

test('Code-flow analyzer resolves named handlers and taints Dart path parameters', (t) => {
  const dir = tempDir(t);
  fs.writeFileSync(
    path.join(dir, 'named-handlers.js'),
    `
      const functions = require('firebase-functions');
      const admin = require('firebase-admin');

      function openHandler(req, res) {
        res.send({ ok: true });
      }

      function protectedHandler(req, res) {
        const token = (req.headers.authorization || '').replace('Bearer ', '');
        return admin.auth().verifyIdToken(token).then(() => res.send({ ok: true }));
      }

      exports.openBare = functions.https.onRequest(openHandler);
      exports.protectedBare = functions.https.onRequest(protectedHandler);
    `,
  );
  fs.writeFileSync(
    path.join(dir, 'uploader.dart'),
    `
      import 'package:firebase_storage/firebase_storage.dart';

      class Uploader {
        final FirebaseStorage storage = FirebaseStorage.instance;

        Future<void> uploadPickedFile(String userId, String fileName, dynamic file) async {
          final ref = storage.ref('uploads/$userId/$fileName');
          await ref.putFile(file);
        }

        Future<void> uploadFromPicker(dynamic pickedFile) async {
          final path = 'uploads/\${pickedFile.name}';
          await storage.ref(path).putFile(pickedFile);
        }
      }
    `,
  );

  const findings = analyzeCodeFlow(dir, { cwd: dir });

  const http = findings.filter((finding) => finding.id === 'FDS-CODE-002');
  assert.deepEqual(http.map((finding) => finding.functionName), ['openBare']);

  const storage = findings.filter((finding) => finding.id === 'FDS-CODE-005');
  assert.equal(storage.length, 2);
  assert.ok(storage.every((finding) => /uploader\.dart$/.test(finding.file)));
  assert.deepEqual(storage.map((finding) => finding.line), [8, 14]);
});

test('CLI returns JSON, enforces fail-on, and renders markdown and SARIF', (t) => {
  const jsonRun = runCli(['tests/vulnerable-sample', '--format', 'json', '--fail-on', 'never']);
  assert.equal(jsonRun.status, 0, jsonRun.stderr);
  const report = JSON.parse(jsonRun.stdout);
  assert.equal(report.tool, 'firebase-deep-shield');
  assert.equal(report.summary.total, 31);
  assert.deepEqual(report.summary.bySeverity, { critical: 7, high: 17, medium: 7, low: 0, info: 0 });
  assert.deepEqual(report.summary.byEngine, {
    'code-flow': 7,
    'firestore-rules': 11,
    'storage-rules': 11,
    'firebase-config': 2,
  });
  assert.equal(report.simulation, undefined);

  const defaultFailRun = runCli(['audit', 'tests/vulnerable-sample', '--format', 'json']);
  assert.equal(defaultFailRun.status, 1, 'default --fail-on high must return exit code 1');
  assert.equal(JSON.parse(defaultFailRun.stdout).summary.total, 31);

  const neverFailRun = runCli(['tests/vulnerable-sample', '--format', 'json', '--fail-on', 'high', '--min-severity', 'critical']);
  assert.equal(neverFailRun.status, 1);
  const criticalOnly = JSON.parse(neverFailRun.stdout);
  assert.equal(criticalOnly.summary.total, 7);
  assert.ok(criticalOnly.findings.every((finding) => finding.severity === 'critical'));

  const sarifRun = runCli(['tests/vulnerable-sample', '--format', 'sarif', '--fail-on', 'never']);
  assert.equal(sarifRun.status, 0, sarifRun.stderr);
  const sarif = JSON.parse(sarifRun.stdout);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'firebase-deep-shield');
  assert.equal(sarif.runs[0].results.length, 31);
  assert.ok(sarif.runs[0].tool.driver.rules.some((rule) => rule.id === 'FDS-CODE-004'));
  assert.ok(sarif.runs[0].results.every((result) => result.locations[0].physicalLocation.region.startLine >= 1));
  assert.equal(sarif.runs[0].results.some((result) => result.level === 'note'), false);

  const dir = tempDir(t);
  const markdownPath = path.join(dir, 'nested', 'report.md');
  const markdownRun = runCli([
    'tests/vulnerable-sample',
    '--format',
    'markdown',
    '--fail-on',
    'never',
    '--output',
    markdownPath,
  ]);
  assert.equal(markdownRun.status, 0, markdownRun.stderr);
  assert.match(markdownRun.stdout, /Report written to/);
  const markdown = fs.readFileSync(markdownPath, 'utf8');
  assert.match(markdown, /^# Firebase Deep Shield Security Report/);
  assert.match(markdown, /### Critical/);
  assert.match(markdown, /FDS-CODE-004/);
  assert.equal(markdown.includes('BEGIN PRIVATE KEY'), false);

  const prettyRun = runCli(['tests/vulnerable-sample', '--format', 'pretty', '--fail-on', 'never', '--no-color']);
  assert.equal(prettyRun.status, 0, prettyRun.stderr);
  assert.match(prettyRun.stdout, /Firebase Deep Shield v1\.0\.0/);
  assert.equal(/\x1b\[/.test(prettyRun.stdout), false);
});

test('CLI validates arguments and operational errors', () => {
  const help = runCli(['--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /USAGE/);
  assert.match(help.stdout, /--simulate/);

  const version = runCli(['--version']);
  assert.equal(version.status, 0);
  assert.match(version.stdout.trim(), /^\d+\.\d+\.\d+$/);

  const missingTarget = runCli(['does-not-exist']);
  assert.equal(missingTarget.status, 2);
  assert.match(missingTarget.stderr, /Target does not exist/);

  const badFormat = runCli(['tests/vulnerable-sample', '--format', 'xml']);
  assert.equal(badFormat.status, 2);
  assert.match(badFormat.stderr, /Invalid format/);

  const badPort = runCli(['tests/vulnerable-sample', '--simulate', '--emulator-port', '70000']);
  assert.equal(badPort.status, 2);
  assert.match(badPort.stderr, /Invalid --emulator-port/);

  const unsafeHost = runCli([
    'tests/vulnerable-sample',
    '--simulate',
    '--emulator-host',
    'firestore.googleapis.com',
    '--fail-on',
    'never',
  ]);
  assert.equal(unsafeHost.status, 2);
  assert.match(unsafeHost.stderr, /non-loopback host/);

  const unsafeProject = runCli([
    'tests/vulnerable-sample',
    '--simulate',
    '--project-id',
    'real-production-project',
    '--fail-on',
    'never',
  ]);
  assert.equal(unsafeProject.status, 2);
  assert.match(unsafeProject.stderr, /must start with "demo-"/);
});

test('Simulator refuses unsafe options before it loads emulator packages', async () => {
  const rulesPath = path.join(SAMPLE, 'firestore.rules');

  await assert.rejects(
    () => runSimulation({ rulesPath, host: '192.168.1.10' }),
    /non-loopback host/,
  );
  await assert.rejects(
    () => runSimulation({ rulesPath, host: 'firestore.googleapis.com' }),
    /non-loopback host/,
  );
  await assert.rejects(
    () => runSimulation({ rulesPath, projectId: 'my-production-project' }),
    /must start with "demo-"/,
  );
  await assert.rejects(() => runSimulation({ rulesPath, port: 0 }), /Invalid emulator port/);
  await assert.rejects(() => runSimulation({ rulesPath, port: 70000 }), /Invalid emulator port/);
});

test(
  'live simulation finds unauth read, cross-user read, and self privilege escalation',
  { skip: process.env.FDS_RUN_EMULATOR_TEST !== '1' },
  () => {
    const result = runCli(['.', '--simulate', '--format', 'json', '--fail-on', 'never'], {
      cwd: SAMPLE,
    });
    assert.equal(result.status, 0, result.stderr);

    const report = JSON.parse(result.stdout);
    assert.equal(report.simulation.ran, true);
    assert.equal(report.simulation.safeMode, 'local-emulator-only');
    assert.equal(report.simulation.projectId, 'demo-firebase-deep-shield');
    assert.deepEqual(report.simulation.summary, { total: 7, vulnerable: 4, passed: 3, errors: 0 });

    const scenarios = Object.fromEntries(report.simulation.scenarios.map((scenario) => [scenario.id, scenario]));
    assert.equal(scenarios['SIM-001'].actual, 'allowed');
    assert.equal(scenarios['SIM-002'].actual, 'denied');
    assert.equal(scenarios['SIM-003'].actual, 'allowed');
    assert.equal(scenarios['SIM-004'].actual, 'denied');
    assert.equal(scenarios['SIM-005'].actual, 'denied');
    assert.equal(scenarios['SIM-006'].actual, 'allowed');
    assert.equal(scenarios['SIM-007'].actual, 'allowed');

    assert.equal(report.summary.staticFindings, 31);
    assert.equal(report.summary.simulationFindings, 4);
    assert.equal(report.summary.total, 35);
    const simulated = report.findings
      .filter((finding) => finding.engine === 'simulator')
      .map((finding) => finding.id)
      .sort();
    assert.deepEqual(simulated, ['FDS-SIM-001', 'FDS-SIM-003', 'FDS-SIM-006', 'FDS-SIM-007']);
  },
);
