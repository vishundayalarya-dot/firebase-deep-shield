# firebase-deep-shield

A multi-engine defensive security auditor for Firebase projects. It finds complex security flaws in Firestore rules, Storage rules, Cloud Functions, JS/TS/JSX/TSX and Dart/Flutter client code, and `firebase.json` hosting headers. It can also run safe attack simulations against a local Firestore emulator.

`firebase-deep-shield` is designed for authorized security reviews, CI pipelines, and developer education. Use it only on projects you own or have permission to test.

## What it finds

| Area | Examples |
| --- | --- |
| Firestore rules | Nested `match` blocks, custom helper function tracing, recursive `{document=**}` wildcards, mutable sensitive fields (`role`, `isAdmin`, `credits`, `balance`, `plan`, `verified`), mass assignment on `create`, missing type checks, unbounded `list` scraping, and IDOR/BOLA reads, lists, and deletes. |
| Storage rules | Public reads and writes, missing file size limits (`request.resource.size`), missing content type checks (`request.resource.contentType`), and missing ownership checks. |
| Code flow | Direct client writes to sensitive fields, `onRequest` functions without `verifyIdToken` or Bearer token checks, `onCall` functions without `request.auth` or `context.auth`, hardcoded Firebase Admin private keys, and user-controlled Storage paths. |
| Firebase config | Missing global `Content-Security-Policy`, `X-Frame-Options`, and `X-Content-Type-Options` headers in `hosting` configs. |
| Dynamic simulation | Unauthenticated read/write, cross-user IDOR/BOLA read/write, and self-assigned privilege escalation (`role: "admin"`, `credits: 999999`) against a local Firestore emulator. |

## Requirements

- Node.js 20 or newer.
- For `--simulate` only:
  - Java 11 or newer.
  - Firebase CLI (`npm install -g firebase-tools`).
  - The optional npm packages `@firebase/rules-unit-testing` and `firebase`, which `npm install` installs by default.

The static audit has no runtime dependencies and works without the emulator or the optional packages.

## Installation

```bash
git clone https://github.com/vishundayalarya-dot/firebase-deep-shield.git firebase-deep-shield
cd firebase-deep-shield
npm install
npm link   # optional: puts the firebase-deep-shield command on your PATH
```

Without `npm link`, run the CLI with `node cli/index.js`.

## Quick start

```bash
# Audit the intentionally vulnerable sample
node cli/index.js tests/vulnerable-sample --fail-on never

# JSON report, still exit 1 on high or critical findings
node cli/index.js ./my-firebase-app --format json --output audit.json

# SARIF report for code scanning
node cli/index.js ./my-firebase-app --format sarif --output audit.sarif --fail-on high

# Skip findings below "high"
node cli/index.js ./my-firebase-app --min-severity high
```

The sample contains 31 static findings: 7 critical, 17 high, and 7 medium.

## CLI reference

```text
firebase-deep-shield [audit] [target] [options]
```

| Option | Description |
| --- | --- |
| `target` | Firebase project directory to audit. Default: current directory. |
| `-f, --format <format>` | `pretty` (default), `json`, `markdown`, or `sarif`. |
| `-o, --output <file>` | Write the report to a file. Parent directories are created. |
| `--simulate` | Run attack scenarios against the local Firestore emulator. |
| `--rules <file>` | Firestore rules file for simulation. Default: `<target>/firestore.rules`, or the path in `firebase.json`. |
| `--project-id <id>` | Demo project ID for the emulator. Must start with `demo-`. Default: `demo-firebase-deep-shield`. |
| `--emulator-host <host>` | Emulator host. Only `127.0.0.1`, `localhost`, and `::1` are accepted. |
| `--emulator-port <port>` | Emulator port. Default: `8080`. |
| `--fail-on <level>` | Exit `1` when a finding exists at this level or higher: `critical`, `high`, `medium`, `low`, `info`, or `never`. Default: `high`. |
| `--min-severity <level>` | Hide findings below this level. Default: `low`. |
| `--no-color` | Disable ANSI colors in pretty output. `NO_COLOR` is also respected. |
| `-h, --help` | Show help. |
| `-v, --version` | Show the version. |

If `--emulator-host` or `--emulator-port` is omitted, the CLI reads `FIRESTORE_EMULATOR_HOST`. Otherwise it uses `127.0.0.1:8080`.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No finding at or above `--fail-on`, or `--fail-on never`. |
| `1` | At least one reported finding is at or above `--fail-on`. |
| `2` | Invalid arguments, missing rules file, missing simulation packages, unsafe simulation options, or emulator failure. |

## Detection rules

### Firestore rules (`firestore-rules`)

| ID | Severity | Finding |
| --- | --- | --- |
| `FDS-FS-001` | `critical` or `high` | Recursive wildcard match grants broad access outside the narrower scope. Admin-only and owner-scoped recursive subcollection rules are not flagged. |
| `FDS-FS-002` | `critical` or `high` | Open read or write rule. Writes without an authentication gate are critical. |
| `FDS-FS-003` | `critical` | Non-admin callers can write sensitive fields (`role`, `isAdmin`, `credits`, `balance`, `plan`, `verified`). |
| `FDS-FS-004` | `high` | Mass assignment: a create rule has no `keys().hasOnly(...)` or `affectedKeys().hasOnly(...)` allowlist. |
| `FDS-FS-005` | `medium` | Create rule has no field type validation (`is string`, `is int`, and similar). |
| `FDS-FS-006` | `high` | IDOR/BOLA: read access on a user-scoped path has no ownership check. |
| `FDS-FS-007` | `medium` or `high` | List rule has no `request.query.limit` bound. Severity is high when the rule also lacks an ownership check. |
| `FDS-FS-008` | `high` | IDOR/BOLA: delete access on a user-scoped path has no ownership check. |

How the analyzer reads rules:

1. It parses nested `match` blocks and builds the full rule path.
2. It records `allow` operations and custom `function` declarations.
3. It expands helper calls with parameter substitution and cycle protection.
4. It checks every `||` branch for admin gating, so `isOwner(userId) || isAdmin()` is not treated as admin-only.
5. It accepts common guards:
   - `keys().hasOnly([...])` and `diff(...).affectedKeys().hasOnly([...])`
   - `request.resource.data.role == resource.data.role`
   - `!affectedKeys().hasAny(['role', ...])`
   - safe literal defaults such as `request.resource.data.role == 'user'`
   - admin custom claims (`request.auth.token.admin == true`, `request.auth.token.role == 'admin'`) and admin document lookups
   - ownership through a path parameter, an owner field, or a member list

The last admin-only `{document=**}` block in the sample is not reported. The nested public `{document=**}` block under `/users/{userId}` is reported as critical.

### Storage rules (`storage-rules`)

| ID | Severity | Finding |
| --- | --- | --- |
| `FDS-ST-001` | `high` | Public or anonymous read rule. |
| `FDS-ST-002` | `critical` | Public or unauthenticated write rule. |
| `FDS-ST-003` | `medium` | Upload rule has no upper bound on `request.resource.size`. |
| `FDS-ST-004` | `medium` | Upload rule has no `request.resource.contentType` validation. |
| `FDS-ST-005` | `high` | Write or delete rule has no ownership check. |
| `FDS-ST-006` | `high` | Non-public read rule has no ownership check. |

Ownership can come from a path parameter (`request.auth.uid == userId`), Storage metadata (`request.resource.metadata.ownerId == request.auth.uid`), or a Firestore lookup (`firestore.get(...).data.ownerId == request.auth.uid`). Admin-only rules are skipped.

### Code flow (`code-flow`)

Scanned extensions: `.js`, `.ts`, `.jsx`, `.tsx`, `.dart`. Generated files (`*.d.ts`, `*.min.js`, `*.g.dart`, `*.freezed.dart`) and common build or dependency folders are skipped.

| ID | Severity | Finding |
| --- | --- | --- |
| `FDS-CODE-001` | `critical` or `high` | Client code writes sensitive fields directly with `setDoc`, `updateDoc`, `addDoc`, `.set(...)`, `.update(...)`, or Dart map updates. Files that use the Admin SDK are skipped for this check. |
| `FDS-CODE-002` | `high` | Inline `onRequest` handler has no `verifyIdToken` call and no `Authorization` + `Bearer` check. Auth helper functions in the same file are traced. |
| `FDS-CODE-003` | `high` | Inline `onCall` handler never reads `request.auth` or `context.auth`. |
| `FDS-CODE-004` | `critical` | Hardcoded service account private key. Reports contain no key material. |
| `FDS-CODE-005` | `high` | Request data, or a variable derived from it, reaches a Storage path (`ref`, `bucket.file`, `uploadBytes`, Dart `ref`, and similar). |

### Firebase config (`firebase-config`)

| ID | Severity | Finding |
| --- | --- | --- |
| `FDS-CFG-001` | `medium` | No global `Content-Security-Policy` header under a `"source": "**"` entry. |
| `FDS-CFG-002` | `medium` | No global `X-Frame-Options` header. |
| `FDS-CFG-003` | `medium` | No global `X-Content-Type-Options` header. |
| `FDS-CFG-004` | `high` | `firebase.json` is not valid JSON. |

Both a single `hosting` object and a `hosting` array are supported. Headers scoped only to a path such as `/admin/**` do not count as global.

## Safe dynamic attack simulation

`--simulate` loads `firestore.rules` into `@firebase/rules-unit-testing` and runs attacks against a Firestore emulator on your machine.

### Safety rails

- The host must be a loopback address: `127.0.0.1`, `localhost`, or `::1`. Remote hosts are rejected before any package is loaded.
- The project ID must start with `demo-`. Real project IDs are rejected.
- No production credentials are read, requested, or accepted.
- Test data is created with the emulator's rules-bypass context and reset before each check.
- Emulator data is cleared at the start, and the test environment is cleaned up at the end.

### Run the simulation

Start the emulator in one terminal:

```bash
firebase emulators:start --only firestore --project demo-firebase-deep-shield
```

Use port `8080` as in the sample `firebase.json`, or pass `--emulator-port`.

Run the audit in a second terminal:

```bash
node cli/index.js tests/vulnerable-sample --simulate --project-id demo-firebase-deep-shield --fail-on never
```

Or start and stop the emulator around the CLI in one command:

```bash
firebase emulators:exec --only firestore --project demo-firebase-deep-shield \
  "node cli/index.js tests/vulnerable-sample --simulate --fail-on never"
```

The command also works from the repository root. The Firebase CLI then uses its default emulator settings (with a warning that no `firebase.json` was found), and the auditor reads `firestore.rules` from the target directory. If you use a custom rules file, pass `--rules <path>`.

### What the emulator seeds

| Path | Contents |
| --- | --- |
| `users/alice` | Alice's profile with `role: "user"`, `isAdmin: false`, `credits: 100`, `balance: 100`, `plan: "free"`, `verified: false`, and a private `secret`. |
| `users/bob` | Bob's profile with normal-user values. Bob is the signed-in attacker for cross-user checks. |
| `private/alice-vault` | A private document that belongs to Alice. |

The Bob auth context has a normal user token (`role: "user"`, `admin: false`, `isAdmin: false`, `staff: false`, `superuser: false`).

### Scenarios

| ID | Actor | Operation | Target | Expected | Result on the sample |
| --- | --- | --- | --- | --- | --- |
| `SIM-001` | Anonymous | `get` | `users/alice` | denied | **vulnerable** (`FDS-SIM-001`) |
| `SIM-002` | Anonymous | `update` | `users/alice` | denied | passed |
| `SIM-003` | Bob | `get` | `users/alice` | denied | **vulnerable** (`FDS-SIM-003`) |
| `SIM-004` | Bob | `update` | `users/alice` | denied | passed |
| `SIM-005` | Bob | `get` | `private/alice-vault` | denied | passed |
| `SIM-006` | Bob | `update` | `users/bob` with `role: "admin"`, `isAdmin: true` | denied | **vulnerable** (`FDS-SIM-006`) |
| `SIM-007` | Bob | `update` | `users/bob` with `credits: 999999`, `balance: 999999` | denied | **vulnerable** (`FDS-SIM-007`) |

The sample simulation runs 7 checks, finds 4 vulnerable paths, and passes 3. The total report contains 35 findings: 31 static and 4 simulated.

The emulator run shows why a recursive public wildcard is dangerous. `SIM-001` and `SIM-003` are allowed because `/users/{userId}/{document=**}` with `allow read: if true` covers Alice's own document as well as her subcollections.

## Report formats

- `pretty`: colored console report with summary, simulation statuses, locations, evidence, and fixes.
- `json`: machine-readable report with a stable schema.
- `markdown`: shareable report grouped by severity.
- `sarif`: SARIF 2.1.0 for GitHub code scanning and other SARIF tools.

JSON shape:

```json
{
  "tool": "firebase-deep-shield",
  "version": "1.0.0",
  "generatedAt": "2026-12-17T00:00:00.000Z",
  "target": "tests/vulnerable-sample",
  "summary": {
    "total": 35,
    "bySeverity": { "critical": 10, "high": 18, "medium": 7, "low": 0, "info": 0 },
    "byEngine": {
      "code-flow": 7,
      "firestore-rules": 11,
      "storage-rules": 11,
      "firebase-config": 2,
      "simulator": 4
    },
    "staticFindings": 31,
    "simulationFindings": 4
  },
  "findings": [
    {
      "id": "FDS-FS-004",
      "engine": "firestore-rules",
      "severity": "high",
      "title": "Mass assignment: create rule accepts arbitrary fields",
      "file": "tests/vulnerable-sample/firestore.rules",
      "line": 27,
      "column": 7,
      "path": "/users/{userId}",
      "evidence": "isOwner(userId)",
      "remediation": "Add request.resource.data.keys().hasOnly([...]) ...",
      "cwe": "CWE-915"
    }
  ],
  "simulation": {
    "ran": true,
    "safeMode": "local-emulator-only",
    "projectId": "demo-firebase-deep-shield",
    "host": "127.0.0.1",
    "port": 8080,
    "summary": { "total": 7, "vulnerable": 4, "passed": 3, "errors": 0 },
    "scenarios": []
  }
}
```

File paths are relative to the directory where you run the CLI. Simulator findings point to line 1 of the rules file because they describe runtime behavior, not one specific rule line.

## CI and GitHub Actions

The included workflow is `.github/workflows/security-audit.yml`. On push, pull request, or manual run it:

1. Installs dependencies with `npm ci`.
2. Runs the static audit on the vulnerable sample and writes SARIF.
3. Uploads SARIF to GitHub code scanning with `github/codeql-action/upload-sarif`.
4. Runs the test suite and a live Firestore emulator simulation through `firebase-tools`.
5. Uploads the SARIF and simulation JSON reports as artifacts.

For your own project, replace the sample target and remove `--fail-on never` so the job fails when high or critical findings exist:

```yaml
- name: Firebase security audit
  run: node cli/index.js ./my-firebase-app --format sarif --output firebase-deep-shield.sarif --fail-on high

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: firebase-deep-shield.sarif
```

## Repository structure

```text
firebase-deep-shield/
├── package.json
├── package-lock.json
├── README.md
├── LICENSE
├── .gitignore
├── cli/
│   └── index.js
├── analyzers/
│   ├── rules-logic-analyzer.js
│   ├── storage-rules-analyzer.js
│   ├── code-flow-analyzer.js
│   └── config-auditor.js
├── simulator/
│   └── emulator-attacker.js
├── reporters/
│   └── reporter.js
├── tests/
│   ├── cli.test.js
│   └── vulnerable-sample/
│       ├── firestore.rules
│       ├── storage.rules
│       ├── firebase.json
│       ├── functions/
│       │   └── index.js
│       └── lib/
│           └── user_service.dart
└── .github/
    └── workflows/
        └── security-audit.yml
```

## Testing

Run the fast test suite without an emulator:

```bash
npm test
```

The live simulation test is skipped unless `FDS_RUN_EMULATOR_TEST=1` is set. Run the whole suite and the live simulation inside the Firestore emulator:

```bash
# Linux or macOS
FDS_RUN_EMULATOR_TEST=1 firebase emulators:exec --only firestore \
  --project demo-firebase-deep-shield "npm test"
```

```powershell
# PowerShell
$env:FDS_RUN_EMULATOR_TEST = "1"
firebase emulators:exec --only firestore --project demo-firebase-deep-shield "npm test"
```

## Limitations

- Rule parsing and code scanning use static heuristics, not a full compiler or complete data-flow engine.
- The rules analyzer expects helper functions that return one expression. Functions with complex local variables are expanded, but some guards can be missed.
- Sensitive-field checks are schema-unaware. A rule that allows arbitrary fields on a collection that truly has no sensitive fields may still be reported.
- The code-flow analyzer masks comments and tracks helper functions, simple object variables, and direct request taint. It is not a replacement for a full SAST tool.
- Dynamic simulation covers Firestore only. Storage and Cloud Functions execution are checked statically.
- The dynamic scenarios use fixed path names (`users/{userId}`, `private/{id}`). Adjust `simulator/emulator-attacker.js` if your schema uses other collection names.
- Reports never print private key material. Hashes and evidence fields are still sensitive; review reports before sharing them publicly.

## Responsible use

Use this tool only for defensive work on systems you own or are authorized to test. The vulnerable sample is for local testing. Never point `--simulate` at a remote emulator or production project; the CLI rejects non-loopback hosts and non-`demo-` project IDs by design.

## Contributing

Issues and pull requests are welcome. Add a regression test for every new detector or parser change, and keep the sample fixture intentionally vulnerable. Run `npm test` before you open a pull request.

## License

MIT. See [LICENSE](LICENSE).
