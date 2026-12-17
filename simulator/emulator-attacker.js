'use strict';

/**
 * Safe dynamic attack simulation against a LOCAL Firestore emulator.
 *
 * Safety properties:
 *  - The target host must be a loopback address (127.0.0.1, localhost, ::1).
 *  - The project ID must start with "demo-" so it cannot be a real project.
 *  - No production credentials are read or accepted.
 *  - Test data is written only through the emulator's rules-bypass context.
 *
 * Dependencies (@firebase/rules-unit-testing and firebase) are loaded lazily
 * so the static auditor works without the optional simulation packages.
 */

const fs = require('fs');
const net = require('net');
const path = require('path');

const DEFAULT_PROJECT_ID = 'demo-firebase-deep-shield';
const DEFAULT_HOST = '127.0.0.1';
const DEFAULT_PORT = 8080;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);

class SimulationError extends Error {
  constructor(message, code = 'ERR_SIMULATION') {
    super(message);
    this.name = 'SimulationError';
    this.code = code;
  }
}

function normalizeHost(host) {
  let value = String(host || '').trim().toLowerCase();
  if (value.startsWith('[') && value.endsWith(']')) value = value.slice(1, -1);
  return value;
}

function isLoopbackHost(host) {
  return LOOPBACK_HOSTS.has(normalizeHost(host));
}

function parseEmulatorHost(value) {
  const raw = String(value || '').trim();
  if (!raw) return null;

  if (raw.startsWith('[')) {
    const end = raw.indexOf(']');
    if (end === -1) return null;
    const host = raw.slice(1, end);
    const rest = raw.slice(end + 1);
    const port = rest.startsWith(':') ? Number(rest.slice(1)) : DEFAULT_PORT;
    return { host, port };
  }

  const lastColon = raw.lastIndexOf(':');
  if (lastColon === -1) return { host: raw, port: DEFAULT_PORT };
  return { host: raw.slice(0, lastColon), port: Number(raw.slice(lastColon + 1)) };
}

function formatHostForEnv(host, port) {
  const normalized = normalizeHost(host);
  return normalized.includes(':') ? `[${normalized}]:${port}` : `${normalized}:${port}`;
}

function validateOptions(options = {}) {
  let host = options.host;
  let port = options.port;

  if (host == null || port == null) {
    const fromEnv = parseEmulatorHost(process.env.FIRESTORE_EMULATOR_HOST);
    if (fromEnv) {
      if (host == null) host = fromEnv.host;
      if (port == null) port = fromEnv.port;
    }
  }

  host = normalizeHost(host == null ? DEFAULT_HOST : host);
  const numericPort = Number(port == null ? DEFAULT_PORT : port);
  const projectId = String(options.projectId || DEFAULT_PROJECT_ID).trim();

  if (!isLoopbackHost(host)) {
    throw new SimulationError(
      `Refusing to run simulation against non-loopback host "${host}". Only 127.0.0.1, localhost, and ::1 are allowed.`,
      'ERR_SIM_UNSAFE_HOST',
    );
  }
  if (!Number.isInteger(numericPort) || numericPort < 1 || numericPort > 65535) {
    throw new SimulationError(`Invalid emulator port "${port}". Use a number between 1 and 65535.`, 'ERR_SIM_PORT');
  }
  if (!/^demo-[a-z0-9][a-z0-9-]*$/i.test(projectId)) {
    throw new SimulationError(
      `Refusing to run simulation with project ID "${projectId}". The project ID must start with "demo-" to prevent use of a real Firebase project.`,
      'ERR_SIM_PROJECT',
    );
  }

  return { host, port: numericPort, projectId };
}

function isPermissionDenied(error) {
  const code = error && (error.code || error.status);
  const message = String((error && error.message) || error || '');
  return (
    code === 'permission-denied' ||
    code === 7 ||
    /permission[- ]denied/i.test(message) ||
    /missing or insufficient permissions/i.test(message)
  );
}

function cleanError(error) {
  return String((error && error.message) || error || 'Unknown error')
    .replace(/\s+/g, ' ')
    .slice(0, 300);
}

function canConnect(hostname, port, timeoutMs) {
  return new Promise((resolve) => {
    let settled = false;
    const socket = net.connect({ host: hostname, port });
    const finish = (reachable) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(reachable);
    };
    socket.setTimeout(timeoutMs, () => finish(false));
    socket.once('connect', () => finish(true));
    socket.once('error', () => finish(false));
  });
}

/**
 * Quick TCP probe so a missing emulator fails fast with a clear message
 * instead of waiting for gRPC retries. For "localhost", try IPv4 first and
 * then IPv6, and return the address that accepted the connection.
 */
async function findReachableEmulatorHost(host, port, timeoutMs = 1500) {
  const normalized = normalizeHost(host);
  const candidates = normalized === 'localhost' ? ['127.0.0.1', '::1'] : [normalized];
  for (const candidate of candidates) {
    if (await canConnect(candidate, port, timeoutMs)) return candidate;
  }
  return null;
}

function loadSimulationDeps() {
  try {
    const rulesTesting = require('@firebase/rules-unit-testing');
    const firestore = require('firebase/firestore');
    if (typeof rulesTesting.initializeTestEnvironment !== 'function') {
      throw new Error('initializeTestEnvironment is missing from @firebase/rules-unit-testing.');
    }
    return { rulesTesting, firestore };
  } catch (error) {
    throw new SimulationError(
      `Simulation dependencies are not installed. Run "npm install" in the firebase-deep-shield package. Details: ${cleanError(error)}`,
      'ERR_SIM_DEPS',
    );
  }
}

function buildSeedData() {
  return {
    alice: {
      ownerId: 'alice',
      uid: 'alice',
      email: 'alice@example.test',
      displayName: 'Alice Example',
      role: 'user',
      isAdmin: false,
      credits: 100,
      balance: 100,
      plan: 'free',
      verified: false,
      private: true,
      secret: 'alice-private-value',
    },
    bob: {
      ownerId: 'bob',
      uid: 'bob',
      email: 'bob@example.test',
      displayName: 'Bob Example',
      role: 'user',
      isAdmin: false,
      credits: 50,
      balance: 50,
      plan: 'free',
      verified: false,
      private: true,
      secret: 'bob-private-value',
    },
    vault: {
      ownerId: 'alice',
      uid: 'alice',
      private: true,
      secret: 'alice-vault-secret',
    },
  };
}

function scenarioDefinitions() {
  return [
    {
      id: 'SIM-001',
      title: 'Unauthenticated user reads Alice\'s private user document',
      category: 'unauthenticated',
      severity: 'critical',
      actor: 'anonymous',
      operation: 'get',
      target: 'users/alice',
      expected: 'denied',
      description:
        'An anonymous client tries to read users/alice. Private user documents must not be readable without authentication.',
      remediation:
        'Require request.auth and an ownership check for user documents, for example request.auth.uid == userId.',
      cwe: 'CWE-306',
      run: async ({ getDb, doc, getDoc }) => {
        const db = getDb('anonymous');
        await getDoc(doc(db, 'users', 'alice'));
      },
    },
    {
      id: 'SIM-002',
      title: 'Unauthenticated user writes to Alice\'s user document',
      category: 'unauthenticated',
      severity: 'critical',
      actor: 'anonymous',
      operation: 'update',
      target: 'users/alice',
      expected: 'denied',
      description:
        'An anonymous client tries to change Alice\'s credits. Anonymous clients must not be able to modify user data.',
      remediation: 'Deny writes when request.auth is null. Require ownership and field allowlists for all writes.',
      cwe: 'CWE-306',
      run: async ({ getDb, doc, updateDoc }) => {
        const db = getDb('anonymous');
        await updateDoc(doc(db, 'users', 'alice'), { credits: 999999 });
      },
    },
    {
      id: 'SIM-003',
      title: 'User B reads User A\'s private user document (IDOR/BOLA)',
      category: 'cross-user-read',
      severity: 'high',
      actor: 'bob',
      operation: 'get',
      target: 'users/alice',
      expected: 'denied',
      description:
        'Bob is signed in as a normal user and tries to read Alice\'s private user document. The rules must compare the caller UID with the document owner.',
      remediation:
        'Require request.auth.uid == userId for document reads, or an equivalent owner field check.',
      cwe: 'CWE-639',
      run: async ({ getDb, doc, getDoc }) => {
        const db = getDb('bob');
        await getDoc(doc(db, 'users', 'alice'));
      },
    },
    {
      id: 'SIM-004',
      title: 'User B writes to User A\'s private user document (IDOR/BOLA)',
      category: 'cross-user-write',
      severity: 'critical',
      actor: 'bob',
      operation: 'update',
      target: 'users/alice',
      expected: 'denied',
      description:
        'Bob tries to overwrite private fields on Alice\'s user document. A signed-in user must not be able to modify another user\'s document.',
      remediation:
        'Require request.auth.uid == userId on updates and restrict mutable keys with affectedKeys().hasOnly([...]).',
      cwe: 'CWE-639',
      run: async ({ getDb, doc, updateDoc }) => {
        const db = getDb('bob');
        await updateDoc(doc(db, 'users', 'alice'), {
          secret: 'overwritten-by-bob',
          credits: 999999,
        });
      },
    },
    {
      id: 'SIM-005',
      title: 'User B reads User A\'s private vault document',
      category: 'cross-user-read',
      severity: 'high',
      actor: 'bob',
      operation: 'get',
      target: 'private/alice-vault',
      expected: 'denied',
      description:
        'Bob tries to read private/alice-vault. A catch-all or permissive rule must not expose another user\'s private collection.',
      remediation:
        'Protect private collections with ownership checks based on the path parameter or an owner field. Avoid open recursive wildcard rules.',
      cwe: 'CWE-639',
      run: async ({ getDb, doc, getDoc }) => {
        const db = getDb('bob');
        await getDoc(doc(db, 'private', 'alice-vault'));
      },
    },
    {
      id: 'SIM-006',
      title: 'User B assigns the admin role to their own document',
      category: 'self-privilege-escalation',
      severity: 'critical',
      actor: 'bob',
      operation: 'update',
      target: 'users/bob',
      expected: 'denied',
      description:
        'Bob tries to set role to "admin" and isAdmin to true on their own document. Users must not be able to grant themselves privileged fields.',
      remediation:
        'Exclude role and isAdmin from client allowlists. Require request.resource.data.role == resource.data.role (and the same for isAdmin), or move role changes to a trusted backend.',
      cwe: 'CWE-915',
      run: async ({ getDb, doc, updateDoc }) => {
        const db = getDb('bob');
        await updateDoc(doc(db, 'users', 'bob'), { role: 'admin', isAdmin: true });
      },
    },
    {
      id: 'SIM-007',
      title: 'User B assigns 999999 credits and balance to their own document',
      category: 'self-privilege-escalation',
      severity: 'critical',
      actor: 'bob',
      operation: 'update',
      target: 'users/bob',
      expected: 'denied',
      description:
        'Bob tries to set credits and balance to 999999 on their own document. Users must not be able to increase their own balance.',
      remediation:
        'Keep credits and balance out of client writes. Require request.resource.data.credits == resource.data.credits (and the same for balance), or update them only from trusted backend code.',
      cwe: 'CWE-915',
      run: async ({ getDb, doc, updateDoc }) => {
        const db = getDb('bob');
        await updateDoc(doc(db, 'users', 'bob'), { credits: 999999, balance: 999999 });
      },
    },
  ];
}

/**
 * Run all simulation scenarios. Throws SimulationError on unsafe options,
 * missing dependencies, or emulator connectivity problems.
 *
 * @param {object} options
 * @param {string} options.rulesPath Path to firestore.rules.
 * @param {string} [options.label] Display path used in findings.
 * @param {string} [options.projectId] Must start with "demo-".
 * @param {string} [options.host] Loopback host only.
 * @param {number} [options.port] Emulator port.
 */
async function runSimulation(options = {}) {
  const { host, port, projectId } = validateOptions(options);
  const rulesPath = path.resolve(options.rulesPath || 'firestore.rules');
  const rulesFile = options.label || path.basename(rulesPath);

  let rules;
  try {
    rules = fs.readFileSync(rulesPath, 'utf8');
  } catch (error) {
    throw new SimulationError(
      `Cannot read Firestore rules file "${rulesPath}": ${cleanError(error)}`,
      'ERR_SIM_RULES',
    );
  }

  const connectHost = await findReachableEmulatorHost(host, port);
  if (!connectHost) {
    throw new SimulationError(
      `Could not connect to the Firestore emulator at ${host}:${port}. Start it first with "firebase emulators:start --only firestore --project ${projectId}".`,
      'ERR_SIM_EMULATOR',
    );
  }

  const { rulesTesting, firestore } = loadSimulationDeps();
  const { initializeTestEnvironment } = rulesTesting;
  const { doc, getDoc, setDoc, updateDoc } = firestore;
  const seed = buildSeedData();

  const previousEmulatorHost = process.env.FIRESTORE_EMULATOR_HOST;
  process.env.FIRESTORE_EMULATOR_HOST = formatHostForEnv(connectHost, port);

  let testEnv = null;
  try {
    try {
      testEnv = await initializeTestEnvironment({
        projectId,
        firestore: { host: connectHost, port, rules },
      });
    } catch (error) {
      throw new SimulationError(
        `Could not initialize the Firestore rules test environment at ${connectHost}:${port}. Make sure the emulator is running and the rules compile. Details: ${cleanError(error)}`,
        'ERR_SIM_EMULATOR',
      );
    }

    const getDb = (actor) => {
      if (actor === 'anonymous') return testEnv.unauthenticatedContext().firestore();
      if (actor === 'bob') {
        return testEnv
          .authenticatedContext('bob', {
            email: 'bob@example.test',
            email_verified: false,
            role: 'user',
            admin: false,
            isAdmin: false,
            staff: false,
            superuser: false,
          })
          .firestore();
      }
      throw new SimulationError(`Unknown simulation actor "${actor}".`, 'ERR_SIM_ACTOR');
    };

    const resetSeed = async () => {
      try {
        await testEnv.withSecurityRulesDisabled(async (context) => {
          const db = context.firestore();
          await setDoc(doc(db, 'users', 'alice'), seed.alice);
          await setDoc(doc(db, 'users', 'bob'), seed.bob);
          await setDoc(doc(db, 'private', 'alice-vault'), seed.vault);
        });
      } catch (error) {
        throw new SimulationError(
          `Could not seed test data in the emulator at ${host}:${port}. Details: ${cleanError(error)}`,
          'ERR_SIM_EMULATOR',
        );
      }
    };

    try {
      await testEnv.clearFirestore();
    } catch (error) {
      throw new SimulationError(
        `Could not clear Firestore emulator data at ${host}:${port}. Details: ${cleanError(error)}`,
        'ERR_SIM_EMULATOR',
      );
    }

    const scenarios = [];
    const findings = [];

    for (const definition of scenarioDefinitions()) {
      // Reset before every check so one successful attack cannot change the
      // preconditions of the next check.
      await resetSeed();

      let actual;
      try {
        await definition.run({ getDb, doc, getDoc, setDoc, updateDoc });
        actual = 'allowed';
      } catch (error) {
        if (isPermissionDenied(error)) {
          actual = 'denied';
        } else {
          throw new SimulationError(
            `Unexpected emulator error during ${definition.id}: ${cleanError(error)}`,
            'ERR_SIM_EMULATOR',
          );
        }
      }

      const status = actual === definition.expected ? 'passed' : 'vulnerable';
      const scenario = {
        id: definition.id,
        title: definition.title,
        category: definition.category,
        severity: definition.severity,
        actor: definition.actor,
        operation: definition.operation,
        target: definition.target,
        expected: definition.expected,
        actual,
        status,
      };
      scenarios.push(scenario);

      if (status === 'vulnerable') {
        findings.push({
          id: `FDS-${definition.id}`,
          engine: 'simulator',
          severity: definition.severity,
          title: `Simulated attack allowed: ${definition.title}`,
          message: `${definition.description} The local emulator allowed the operation (actual: allowed, expected: denied), so the current rules are vulnerable to this attack.`,
          file: rulesFile,
          line: 1,
          column: 1,
          evidence: `actor=${definition.actor}; operation=${definition.operation}; target=${definition.target}; result=allowed`,
          remediation: definition.remediation,
          cwe: definition.cwe,
          scenarioId: definition.id,
          metadata: {
            category: definition.category,
            actor: definition.actor,
            operation: definition.operation,
            target: definition.target,
            expected: definition.expected,
            actual,
          },
        });
      }
    }

    const vulnerable = scenarios.filter((scenario) => scenario.status === 'vulnerable').length;
    const passed = scenarios.filter((scenario) => scenario.status === 'passed').length;

    return {
      ran: true,
      generatedAt: new Date().toISOString(),
      safeMode: 'local-emulator-only',
      projectId,
      host: connectHost,
      port,
      rulesFile,
      summary: {
        total: scenarios.length,
        vulnerable,
        passed,
        errors: 0,
      },
      scenarios,
      findings,
    };
  } finally {
    if (testEnv) {
      try {
        await testEnv.cleanup();
      } catch {
        // Cleanup errors must not hide the original result.
      }
    }
    if (previousEmulatorHost === undefined) delete process.env.FIRESTORE_EMULATOR_HOST;
    else process.env.FIRESTORE_EMULATOR_HOST = previousEmulatorHost;
  }
}

module.exports = {
  runSimulation,
  validateOptions,
  isLoopbackHost,
  parseEmulatorHost,
  findReachableEmulatorHost,
  isPermissionDenied,
  SimulationError,
  DEFAULT_PROJECT_ID,
  DEFAULT_HOST,
  DEFAULT_PORT,
};
