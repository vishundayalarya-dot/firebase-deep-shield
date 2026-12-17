#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');

const pkg = require('../package.json');
const { analyzeFirestoreRules } = require('../analyzers/rules-logic-analyzer');
const { analyzeStorageRules } = require('../analyzers/storage-rules-analyzer');
const { analyzeCodeFlow } = require('../analyzers/code-flow-analyzer');
const { analyzeFirebaseConfig } = require('../analyzers/config-auditor');
const { runSimulation } = require('../simulator/emulator-attacker');
const {
  SEVERITIES,
  createReport,
  renderReport,
  writeReportFile,
} = require('../reporters/reporter');

const HELP = `
firebase-deep-shield v${pkg.version}
Multi-engine defensive security auditor for Firebase projects.

USAGE
  firebase-deep-shield [audit] [target] [options]

ARGUMENTS
  target                    Firebase project directory to audit (default: current directory)

OPTIONS
  -f, --format <format>     Report format: pretty, json, markdown, sarif (default: pretty)
  -o, --output <file>       Write the report to a file instead of stdout
      --simulate            Run safe attack simulation against the local Firestore emulator
      --rules <file>        Firestore rules file for simulation (default: <target>/firestore.rules)
      --project-id <id>     Demo project ID for the emulator (must start with "demo-")
      --emulator-host <h>   Emulator host: 127.0.0.1, localhost, or ::1 only
      --emulator-port <p>   Emulator port (default: 8080)
      --fail-on <level>     Exit 1 on this level or higher: critical, high, medium, low, info, never
                            (default: high)
      --min-severity <lvl>  Hide findings below this level: critical, high, medium, low, info
                            (default: low)
      --no-color            Disable ANSI colors in pretty output
  -h, --help                Show this help
  -v, --version             Show the version

EXIT CODES
  0  No finding at or above --fail-on (or --fail-on never)
  1  At least one finding at or above --fail-on
  2  Invalid arguments, missing files, missing simulation packages, or emulator failure

EXAMPLES
  firebase-deep-shield ./my-app
  firebase-deep-shield ./my-app --format json --output audit.json
  firebase-deep-shield ./my-app --format sarif --output audit.sarif --fail-on high
  firebase-deep-shield ./my-app --simulate --project-id demo-my-app
  firebase-deep-shield tests/vulnerable-sample --fail-on never
`.trimStart();

class CliError extends Error {
  constructor(message, code = 'ERR_CLI') {
    super(message);
    this.name = 'CliError';
    this.code = code;
  }
}

const VALUE_OPTIONS = new Set([
  '-f',
  '--format',
  '-o',
  '--output',
  '--fail-on',
  '--min-severity',
  '--rules',
  '--project-id',
  '--emulator-host',
  '--emulator-port',
]);

function parseArgs(argv) {
  const options = {
    target: null,
    format: 'pretty',
    output: null,
    simulate: false,
    rules: null,
    projectId: null,
    emulatorHost: null,
    emulatorPort: null,
    failOn: 'high',
    minSeverity: 'low',
    color: true,
    help: false,
    version: false,
  };

  let commandSeen = false;
  let i = 0;

  function setValue(flag, value) {
    if (value === '' || value == null) throw new CliError(`Option ${flag} needs a value.`);

    switch (flag) {
      case '-f':
      case '--format': {
        const normalized = value.toLowerCase() === 'md' ? 'markdown' : value.toLowerCase();
        if (!['pretty', 'json', 'markdown', 'sarif'].includes(normalized)) {
          throw new CliError(`Invalid format "${value}". Use pretty, json, markdown, or sarif.`);
        }
        options.format = normalized;
        break;
      }
      case '-o':
      case '--output':
        options.output = value;
        break;
      case '--fail-on': {
        const normalized = value.toLowerCase();
        if (normalized !== 'never' && !SEVERITIES.includes(normalized)) {
          throw new CliError(`Invalid --fail-on value "${value}". Use critical, high, medium, low, info, or never.`);
        }
        options.failOn = normalized;
        break;
      }
      case '--min-severity': {
        const normalized = value.toLowerCase();
        if (!SEVERITIES.includes(normalized)) {
          throw new CliError(`Invalid --min-severity value "${value}". Use critical, high, medium, low, or info.`);
        }
        options.minSeverity = normalized;
        break;
      }
      case '--rules':
        options.rules = value;
        break;
      case '--project-id':
        options.projectId = value;
        break;
      case '--emulator-host':
        options.emulatorHost = value;
        break;
      case '--emulator-port': {
        const port = Number(value);
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
          throw new CliError(`Invalid --emulator-port value "${value}". Use a number between 1 and 65535.`);
        }
        options.emulatorPort = port;
        break;
      }
      default:
        throw new CliError(`Unknown option ${flag}.`);
    }
  }

  while (i < argv.length) {
    let arg = argv[i];

    if (arg === 'audit' && !commandSeen && options.target === null) {
      commandSeen = true;
      i += 1;
      continue;
    }

    if (!arg.startsWith('-') || arg === '-') {
      if (options.target !== null) {
        throw new CliError(`Unexpected extra argument "${arg}". Only one target directory is allowed.`);
      }
      options.target = arg;
      i += 1;
      continue;
    }

    let inlineValue = null;
    if (arg.startsWith('--') && arg.includes('=')) {
      const equals = arg.indexOf('=');
      inlineValue = arg.slice(equals + 1);
      arg = arg.slice(0, equals);
    }

    switch (arg) {
      case '-h':
      case '--help':
        if (inlineValue !== null) throw new CliError(`Option ${arg} does not take a value.`);
        options.help = true;
        break;
      case '-v':
      case '--version':
        if (inlineValue !== null) throw new CliError(`Option ${arg} does not take a value.`);
        options.version = true;
        break;
      case '--simulate':
        if (inlineValue !== null) throw new CliError('Option --simulate does not take a value.');
        options.simulate = true;
        break;
      case '--no-color':
        if (inlineValue !== null) throw new CliError('Option --no-color does not take a value.');
        options.color = false;
        break;
      default: {
        if (!VALUE_OPTIONS.has(arg)) throw new CliError(`Unknown option ${arg}. Run with --help for usage.`);
        let value = inlineValue;
        if (value === null) {
          if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
            throw new CliError(`Option ${arg} needs a value.`);
          }
          i += 1;
          value = argv[i];
        }
        setValue(arg, value);
        break;
      }
    }

    i += 1;
  }

  return options;
}

function displayPath(filePath, cwd) {
  const relative = path.relative(cwd, filePath);
  return String(relative || path.basename(filePath)).split(path.sep).join('/');
}

function readTextIfExists(filePath) {
  try {
    return fs.readFileSync(filePath, 'utf8');
  } catch (error) {
    if (error && error.code === 'ENOENT') return null;
    throw error;
  }
}

function readFirebaseConfig(configPath) {
  const raw = readTextIfExists(configPath);
  if (raw === null) return null;
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    // The config auditor reports invalid JSON as FDS-CFG-004.
    return null;
  }
}

function configuredRulesPath(config, key, fallback) {
  if (config && config[key] && typeof config[key] === 'object' && typeof config[key].rules === 'string') {
    return config[key].rules;
  }
  return fallback;
}

async function main(argv) {
  const options = parseArgs(argv);

  if (options.help) {
    process.stdout.write(`${HELP}\n`);
    return;
  }
  if (options.version) {
    process.stdout.write(`${pkg.version}\n`);
    return;
  }

  const cwd = process.cwd();
  const targetLabel = options.target || '.';
  const targetDir = path.resolve(cwd, targetLabel);

  let targetStat;
  try {
    targetStat = fs.statSync(targetDir);
  } catch {
    throw new CliError(`Target does not exist: ${targetLabel}`, 'ERR_CLI_TARGET');
  }
  if (!targetStat.isDirectory()) {
    throw new CliError(`Target must be a project directory, not a file: ${targetLabel}`, 'ERR_CLI_TARGET');
  }

  const configPath = path.join(targetDir, 'firebase.json');
  const firebaseConfig = readFirebaseConfig(configPath);

  const firestoreRulesRel = configuredRulesPath(firebaseConfig, 'firestore', 'firestore.rules');
  const storageRulesRel = configuredRulesPath(firebaseConfig, 'storage', 'storage.rules');
  const firestoreRulesPath = path.join(targetDir, firestoreRulesRel);
  const storageRulesPath = path.join(targetDir, storageRulesRel);

  const findings = [];

  const firestoreRulesText = readTextIfExists(firestoreRulesPath);
  if (firestoreRulesText !== null) {
    findings.push(
      ...analyzeFirestoreRules(firestoreRulesText, { file: displayPath(firestoreRulesPath, cwd) }),
    );
  }

  const storageRulesText = readTextIfExists(storageRulesPath);
  if (storageRulesText !== null) {
    findings.push(
      ...analyzeStorageRules(storageRulesText, { file: displayPath(storageRulesPath, cwd) }),
    );
  }

  findings.push(...analyzeFirebaseConfig(configPath, { file: displayPath(configPath, cwd) }));
  findings.push(...analyzeCodeFlow(targetDir, { cwd }));

  let simulation = null;
  if (options.simulate) {
    const rulesPath = options.rules ? path.resolve(cwd, options.rules) : firestoreRulesPath;
    const simulationOptions = {
      rulesPath,
      label: displayPath(rulesPath, cwd),
      projectId: options.projectId || undefined,
    };
    if (options.emulatorHost !== null) simulationOptions.host = options.emulatorHost;
    if (options.emulatorPort !== null) simulationOptions.port = options.emulatorPort;

    simulation = await runSimulation(simulationOptions);
    findings.push(...simulation.findings);
  }

  const minRank = SEVERITIES.indexOf(options.minSeverity);
  const visibleFindings = findings.filter(
    (finding) => SEVERITIES.indexOf(finding.severity) !== -1 && SEVERITIES.indexOf(finding.severity) <= minRank,
  );

  const report = createReport({
    tool: pkg.name,
    version: pkg.version,
    target: targetLabel,
    findings: visibleFindings,
  });

  if (simulation) {
    const { findings: simulationFindings, ...simulationMeta } = simulation;
    void simulationFindings;
    report.simulation = simulationMeta;
  }

  const useColor =
    options.color &&
    options.format === 'pretty' &&
    !options.output &&
    Boolean(process.stdout.isTTY) &&
    !process.env.NO_COLOR;

  const rendered = renderReport(report, options.format, { color: useColor });

  if (options.output) {
    const writtenPath = writeReportFile(path.resolve(cwd, options.output), rendered);
    process.stdout.write(`Report written to ${displayPath(writtenPath, cwd)} (${report.findings.length} findings)\n`);
  } else {
    process.stdout.write(rendered);
  }

  if (options.failOn !== 'never') {
    const failRank = SEVERITIES.indexOf(options.failOn);
    if (visibleFindings.some((finding) => SEVERITIES.indexOf(finding.severity) <= failRank)) {
      process.exitCode = 1;
    }
  }
}

if (require.main === module) {
  main(process.argv.slice(2)).catch((error) => {
    process.stderr.write(`firebase-deep-shield: ${error.message}\n`);
    if (process.env.FDS_DEBUG && error && error.stack) process.stderr.write(`${error.stack}\n`);
    process.exitCode = 2;
  });
}

module.exports = { parseArgs, main, HELP };
