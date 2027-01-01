# qready: Quantum Readiness Scanner

Find quantum-vulnerable cryptography (RSA, ECC, DH, DSA) and already-broken crypto (MD5, SHA-1, DES, RC4) in your
**source code, config files, keys, certificates, dependencies and live TLS endpoints**. Get a prioritised
migration plan and a standard **CycloneDX 1.6 CBOM** (Cryptography Bill of Materials).

Runs 100% locally. Your code never leaves your machine (the optional `--ai` plan sends only an aggregated summary).

## Why

- The EU PQC roadmap and Germany's BSI guideline require high-risk systems to be quantum-safe by **end of 2030**, the rest largely by **2035**.
- Every roadmap starts with the same step: **a cryptographic inventory**.
- NIS2 (in force in Germany since 6 Dec 2025) makes management liable for "state of the art" security.

## Install & run

```bash
pip install -e .            # or: pip install -e ".[ai,dev]"
qready scan path/to/repo
qready scan path/to/repo --tls example.com --tls mail.example.com:465
qready scan --ssh git.example.com          # SSH server: PQC key exchange + weak algorithms (no login)
qready scan . --exclude-tests --fail-on broken        # CI gate
ANTHROPIC_API_KEY=... qready scan . --ai --no-paths   # AI migration plan (summary only)
```

### Survey many domains (e.g. a "Quantum Readiness Index")

```bash
qready index examples/dax40_domains.csv --title "Quantum Readiness Index: DAX 40" --out dax40-index
```

For each domain it does one normal TLS handshake (protocol, cipher, certificate) and one minimal ClientHello that
offers **only** the hybrid post-quantum group X25519MLKEM768, to see whether the server supports it.
Passive and public: no content is requested. Writes `results.csv`, `summary.md` and `summary.json`.

> Run TLS checks from a normal network. Corporate TLS-inspection proxies (Zscaler, Netskope, ...) replace
> certificates; qready detects this and refuses to report wrong results.

Output of `qready scan` in `qready-report/`:

| File | What |
|---|---|
| `report.html` | Readiness score (0-100, A-F), migration plan, top findings |
| `report.md` | Same as Markdown (paste into tickets/wiki) |
| `cbom.json` | CycloneDX 1.6 CBOM (works with Dependency-Track etc.) |
| `findings.json` | Raw findings for your own tooling, including the matching source lines |
| `coverage.json` | Files and folders that were not scanned |

## What it detects

| Status | Examples | Meaning |
|---|---|---|
| broken | MD5, SHA-1, DES/3DES, RC4, AES-ECB, DSA, RSA < 2048, TLS 1.0/1.1 in server settings | Fix now, independent of quantum |
| quantum-vulnerable | RSA, ECDSA, EdDSA, ECDH/X25519, DH, RS256/ES256 JWT, ssh-rsa | Broken by Shor's algorithm |
| weakened | AES-128 | Grover halves security; prefer AES-256 |
| quantum-safe | ML-KEM, ML-DSA, SLH-DSA, AES-256, X25519MLKEM768 | Good |

Prioritisation boosts key exchange ("store now, decrypt later"), deployed assets (certs, TLS, key files) and
**private keys committed to the repo**; test/example code is down-ranked.

## BSI TR-02102 mode

```bash
qready scan path/to/repo --tls example.com --policy bsi
```

Rates every finding against BSI TR-02102-1/-2/-4 (version 2026-01): not recommended, recommended until end of 2031
(classical key agreement), until end of 2035 (classical signatures), hybrid only, or recommended, each with chapter and page.
Writes a German summary to `bsi-report.md`. Automated technical assessment, not a certification or legal advice.

## Quantum Readiness Report (English, client-ready)

```bash
qready report path/to/repo --tls example.com --company "Example Inc." --ai
```

A printable report with a management summary, a roadmap and plain-language explanations.
[See a sample](https://omega1497.github.io/qready/sample-readiness-report.html).

- The rules engine finds and rates everything. With `--ai`, Claude drafts the texts, effort estimates and order within
  each urgency level. Output that does not match the findings is rejected.
- The AI receives algorithm names, ratings and counts: no source code, keys, file names, host names or company name.
- Review `explanations.json`, edit it, and rebuild the report with `--explanations explanations.json`.
- `--findings findings.json` builds the report from an earlier scan, so the scanned files can stay where they are.
  The `findings.json` written by `qready report` contains file names, line numbers, certificate names
  and SSH settings, but no lines of source code. Send
  `coverage.json` with it, so that the report can list what was not scanned.
- **Supplier Evidence Pack:** add `--questions questions.txt` (one customer question per line) and AI also drafts the
  answers. The questions are sent as written, so remove names first. Edit `answers.json`, then rebuild with
  `--explanations explanations.json --answers answers.json --reviewed-by "Name"`. Until then it is marked as a draft.
  [See a sample pack](https://omega1497.github.io/qready/sample-evidence-pack.html).
- `--ai` needs Python 3.10+, `pip install 'qready[ai] @ git+https://github.com/omega1497/qready'` and an
  `ANTHROPIC_API_KEY`. Without `--ai` the report is created locally without explanations.

## US mode (NIST, CNSA 2.0)

```bash
qready scan path/to/repo --tls example.com --policy us
```

Writes an English, printable `us-report.html` (plus `us-report.md` and `us-policy.json`): what to replace now, what to
plan now, and a separate column showing what meets CNSA 2.0 for US national security systems.
Transition dates follow NIST's update of 30 December 2026. The summary of Executive Order 14412 is based on secondary sources; confirm them in the primary
documents. Not a certification, not proof of FIPS or CMMC compliance, and FIPS 140 module validation is not checked.

## Maßnahmenplan / `qready plan`

```bash
qready plan path/to/repo --tls example.com --ssh host.example.com --out plan
# optional version gates: --openssl-version 3.5.1 (from `nginx -V`), --openssh-version 9.9p1 (from `ssh -V`)
```

Turns every finding into a German remediation plan (`fix-plan.md`, `fix-plan.json`), aligned with BSI TR-02102.
Each item gets a tier, a concrete action (*Maßnahme*), a verification step (*Prüfung*), the BSI reference and
deadline from the policy assessment, and an empty owner field (*Verantwortlich*) for the customer:

- **Tier A – sicher automatisierbar:** additive, reversible, version-gated config changes that keep the classical
  fallback, e.g. `ssl_ecdh_curve ?X25519MLKEM768/X25519:prime256v1;` (only with OpenSSL ≥ 3.5) or prepending
  `mlkem768x25519-sha256` to sshd `KexAlgorithms` (OpenSSH ≥ 9.9), or `usedforsecurity=False` for non-security MD5.
- **Tier B – Patch mit Prüfung:** upgrades, removing weak algorithms, hash swaps, live endpoints without hybrid key exchange.
- **Tier C – Planung/Beratung:** RSA/ECC in application code, JWT, certificates/PKI, password hashing, re-encrypting data.

`qready scan --policy bsi` adds the same *Maßnahmenplan* section to `bsi-report.html`/`bsi-report.md`, and the
CycloneDX CBOM carries `qready:tier` and `qready:frist` properties. This phase only plans: qready never modifies
scanned files.

## Demo

`examples/demo-mittelstand` is a deliberately flawed sample project (fictional "Musterfirma GmbH"):

```bash
qready scan examples/demo-mittelstand --policy bsi --out demo-report
# open demo-report/bsi-report.html and print it to PDF
```

## Tests

```bash
pip install -e ".[dev]" && pytest -q
```

## Known limitations (MVP)

- Python hashes marked `usedforsecurity=False` are trusted, not listed as findings, and counted in `coverage.json`.
- Files over 1 MB, lines over 2,000 characters, hidden folders and folders such as `vendor`, `build` and `node_modules`
  are skipped and listed in `coverage.json`.
- Pattern-based detection: comments and switched-off ciphers (`!RC4`) are ignored, and Python import names are resolved,
  but indirect use (algorithm names in variables, wrappers) is missed. Accuracy has not been measured on a labelled
  sample, so check findings before acting on them. Next step: data-flow analysis or plug in PQCA CBOMkit / sonar-cryptography as additional engines.
- TLS check measures *support* for hybrid X25519MLKEM768, not what every client negotiates.
- No binary/container scanning yet (CBOMkit-theia can be integrated).

## Roadmap to paid product

1. Multi-repo dashboard with history (score over time) and GitHub/GitLab app
2. Network/TLS inventory of all company domains + certificate expiry
3. NIS2 / BSI report templates in German, supplier questionnaire generator
4. Code-fix suggestions as pull requests (crypto-agility wrappers, hybrid ML-KEM)
